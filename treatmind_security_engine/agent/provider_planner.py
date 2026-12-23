"""Optional provider-assisted planning constrained by deterministic policy output."""
from __future__ import annotations

from dataclasses import replace
import json
import math
from threading import BoundedSemaphore, Event, Lock, Thread
from time import monotonic

from .enums import PlanningMode
from .models import AgentPlan, TargetReference
from .schemas import validate_identifier
from .planner import DeterministicPlanner, PlanningDecision, PlanningResult
from ..core import credentials
from .providers import (PlanCandidate, PlanProposal, PlannerProvider, PlannerUnavailableError, PlanningRequest,
                        ProviderError, ProviderTimeoutError)
from .ai_providers import classify_provider_exception
from ..policy.engine import AssessmentContext, ExecutionConstraints, RequestedExecutionMode


class LLMPlanner(DeterministicPlanner):
    """Ask an optional provider to select from already policy-approved candidates.

    The provider cannot create operations, parameters, target/scope values, or
    timeouts. Invalid responses either use the explicitly configured deterministic
    fallback or fail planning with a safe reason code.
    """

    def __init__(self, registry, provider: PlannerProvider | None = None, *,
                 maximum_steps: int = 32, fallback_enabled: bool = True,
                 execution_policy=None, policy_engine=None, provider_timeout_seconds: float | None = None,
                 tool_fallback_enabled: bool = True, max_concurrent_provider_calls: int = 2,
                 provider_configuration_error: str | None = None):
        if not isinstance(fallback_enabled, bool):
            raise TypeError("fallback_enabled must be a boolean")
        if provider is not None and not callable(getattr(provider, "propose", None)):
            raise TypeError("provider must implement propose(request) or be None")
        if provider_timeout_seconds is not None and (
                isinstance(provider_timeout_seconds, bool) or not isinstance(provider_timeout_seconds, (int, float))
                or not math.isfinite(provider_timeout_seconds) or not 0 < provider_timeout_seconds <= 600):
            raise ValueError("provider_timeout_seconds must be between 0 and 600 seconds")
        if (isinstance(max_concurrent_provider_calls, bool) or not isinstance(max_concurrent_provider_calls, int)
                or not 1 <= max_concurrent_provider_calls <= 16):
            raise ValueError("max_concurrent_provider_calls must be an integer between 1 and 16")
        super().__init__(registry, policy_engine=policy_engine, maximum_steps=maximum_steps,
                         execution_policy=execution_policy, tool_fallback_enabled=tool_fallback_enabled)
        self.provider = provider
        self.fallback_enabled = fallback_enabled
        self.provider_timeout_seconds = provider_timeout_seconds
        self.max_concurrent_provider_calls = max_concurrent_provider_calls
        if provider_configuration_error is not None:
            validate_identifier(provider_configuration_error, "provider_configuration_error")
        self.provider_configuration_error = provider_configuration_error
        # A slot is held until the provider call really returns, including calls
        # abandoned after the planning deadline, so abandoned calls are bounded.
        self._provider_slots = BoundedSemaphore(max_concurrent_provider_calls)
        self._stats_lock = Lock()
        self._late_responses_discarded = 0

    @property
    def provider_configured(self) -> bool:
        return self.provider is not None

    def provider_status(self) -> dict:
        """Secret-free provider configuration for dashboards and APIs."""
        describe = getattr(self.provider, "describe", None)
        details = describe() if callable(describe) else {}
        return {"provider_configured": self.provider is not None,
                "provider": details.get("provider", "custom" if self.provider is not None else "none"),
                "provider_model": details.get("model"),
                "provider_timeout_seconds": self.provider_timeout_seconds,
                "provider_max_concurrency": self.max_concurrent_provider_calls,
                "provider_fallback_enabled": self.fallback_enabled,
                "provider_configuration_error": self.provider_configuration_error,
                "late_responses_discarded": self.late_responses_discarded}

    @property
    def late_responses_discarded(self) -> int:
        """Provider calls that finished after their deadline; their results were dropped."""
        with self._stats_lock:
            return self._late_responses_discarded

    def _propose(self, request: PlanningRequest):
        """Call the provider within a concurrency slot and an optional deadline.

        Python threads cannot be killed, so a call that misses the deadline keeps
        running in its daemon thread until the provider's own network timeout ends
        it. Its slot stays taken until then, which bounds the number of such
        threads. Its result is recorded only as a discarded late response and can
        never reach a plan, an event or assessment state.
        """
        if not self._provider_slots.acquire(blocking=False):
            raise ProviderError("provider_busy")
        if self.provider_timeout_seconds is None:
            try:
                return self.provider.propose(request)
            finally:
                self._provider_slots.release()
        done = Event()
        outcome: dict = {}
        state = {"abandoned": False}
        state_lock = Lock()

        def call():
            try:
                outcome["value"] = self.provider.propose(request)
            except BaseException as exc:  # classified by the waiting caller
                outcome["error"] = exc
            finally:
                with state_lock:
                    abandoned = state["abandoned"]
                    done.set()
                if abandoned:
                    with self._stats_lock:
                        self._late_responses_discarded += 1
                    outcome.clear()
                self._provider_slots.release()

        worker = Thread(target=call, name="treatmind-planner-provider", daemon=True)
        try:
            worker.start()
        except Exception:
            self._provider_slots.release()
            raise
        finished = done.wait(self.provider_timeout_seconds)
        with state_lock:
            if not finished and not done.is_set():
                state["abandoned"] = True
                raise ProviderTimeoutError()
        if "error" in outcome:
            raise outcome["error"]
        return outcome.get("value")

    def plan(self, context: AssessmentContext, objective: str, *,
             mode: RequestedExecutionMode = RequestedExecutionMode.AUTOMATIC,
             constraints: ExecutionConstraints = ExecutionConstraints()) -> PlanningResult:
        baseline = super().plan(context, objective, mode=mode, constraints=constraints)
        if self.provider is None:
            return self._unavailable(baseline, "provider_unavailable")

        request = PlanningRequest(
            context.assessment_id, objective,
            # The provider receives only the target reference and exact authorized
            # scope, never the mutable target object or credentials/configuration.
            TargetReference(context.target.target_id, context.target.target_type),
            context.authorized_scope,
            tuple(PlanCandidate(step.step_id, step.tool_id, step.operation_id) for step in baseline.plan.steps),
        )
        try:
            for text in (objective, *context.authorized_scope):
                credentials.require_no_secret(text, "text for the AI provider")
            credentials.require_absent(json.dumps(request.to_dict(), ensure_ascii=False), "a request to the AI provider")
        except credentials.CredentialMisplaced:
            return self._unavailable(baseline, "provider_secret_blocked")
        admission, refused = self._admit(context, bool(request.candidates))
        if refused is not None:
            return self._unavailable(baseline, refused)
        started, outcome = monotonic(), "COMPLETED"
        try:
            raw_proposal = self._propose(request)
        except Exception as exc:
            # Only a fixed reason code survives; exception details are dropped.
            outcome = classify_provider_exception(exc).reason_code
            return self._unavailable(baseline, outcome)
        finally:
            if admission is not None:
                admission.finish(outcome, seconds=monotonic() - started)

        try:
            proposal = raw_proposal if isinstance(raw_proposal, PlanProposal) else PlanProposal.from_dict(raw_proposal)
            by_id = {step.step_id: step for step in baseline.plan.steps}
            if any(step_id not in by_id for step_id in proposal.selected_step_ids):
                raise ValueError("provider selected a step outside the deterministic candidate set")
            rationale_by_id = dict(proposal.rationales)
            selected_steps = []
            for order, step_id in enumerate(proposal.selected_step_ids):
                step = by_id[step_id]
                decision = self.policy_engine.evaluate(
                    context, step.tool_id, step.operation_id, step.step_id,
                    mode=mode, constraints=constraints, parameters=step.parameters,
                )
                if decision.decision.value != "ALLOW":
                    raise ValueError("selected operation no longer satisfies active policy")
                selected_steps.append(replace(
                    step, execution_order=order,
                    rationale=rationale_by_id.get(step_id, step.rationale),
                ))

            chosen = set(proposal.selected_step_ids)
            candidate_id_by_operation = {(step.tool_id, step.operation_id): step.step_id
                                         for step in baseline.plan.steps}
            decisions = []
            for item in baseline.decisions:
                candidate_id = candidate_id_by_operation.get((item.tool_id, item.operation_id))
                if candidate_id is None:
                    decisions.append(item)
                elif candidate_id in chosen:
                    decisions.append(PlanningDecision(item.tool_id, item.operation_id, True,
                                                      "provider_selected", "Selected from policy-approved candidates."))
                else:
                    decisions.append(PlanningDecision(item.tool_id, item.operation_id, False,
                                                      "provider_not_selected", "Not selected by the provider proposal."))

            plan = AgentPlan(
                assessment_id=baseline.plan.assessment_id,
                objective=baseline.plan.objective,
                target_ref=baseline.plan.target_ref,
                authorized_scope_ref=baseline.plan.authorized_scope_ref,
                planning_mode=PlanningMode.LLM,
                steps=tuple(selected_steps),
            )
            coverage = self.coverage_for(context, plan, decisions, baseline.capabilities, baseline.tool_fallbacks)
            return PlanningResult(plan, tuple(decisions), PlanningMode.LLM, capabilities=baseline.capabilities,
                                  tool_fallbacks=baseline.tool_fallbacks, coverage=coverage)
        except Exception:
            return self._unavailable(baseline, "invalid_provider_proposal")

    def _admit(self, context: AssessmentContext, contacts_provider: bool):
        """(admission, None) after consent and a written audit record, or (None, reason code). No record, no request."""
        rules = self.policy_engine.operation_rules
        if rules is None or not contacts_provider:
            return None, None
        from ..policy.audit import AuditError
        from ..policy.operation_risk import NotAdmitted
        try:
            admission = rules.gate(context.assessment_id).admit_provider(self.provider, context.target)
            admission.begin()
            return admission, None
        except NotAdmitted as exc:
            return None, "provider_audit_failed" if exc.code.startswith("audit") else "provider_consent_required"
        except AuditError:
            return None, "provider_audit_failed"

    def _unavailable(self, baseline: PlanningResult, reason_code: str) -> PlanningResult:
        if not self.fallback_enabled:
            raise PlannerUnavailableError(reason_code)
        # The deterministic baseline is returned unchanged and labelled as such;
        # it is never presented as provider-assisted output.
        return PlanningResult(baseline.plan, baseline.decisions, PlanningMode.DETERMINISTIC, reason_code,
                              capabilities=baseline.capabilities, tool_fallbacks=baseline.tool_fallbacks,
                              coverage=baseline.coverage)
