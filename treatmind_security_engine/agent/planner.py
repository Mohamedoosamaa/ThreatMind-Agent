"""Deterministic plan construction from registered metadata and policy decisions."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .coverage import CoverageReport, build_coverage
from .enums import PlanningMode
from .evidence import redact_secrets
from .fallback import RECOVERABLE_CAPABILITY_FAILURES, ToolFallbackDecision, ToolFallbackSelector
from .models import AgentPlan, AgentPlanStep, TargetReference
from ..policy.engine import AssessmentContext, ExecutionConstraints, ExecutionPolicyConfig, PolicyEngine, RequestedExecutionMode
from ..registry.capabilities import CapabilityRecord, CapabilityService
from ..registry.service import ToolRegistry

PROVIDER_FALLBACK_REASON_CODES = frozenset({
    "provider_unavailable", "provider_error", "provider_timeout", "invalid_provider_proposal",
    # Phase 26: distinct, secret-free classifications of provider failures.
    "provider_auth_failed", "provider_connection_failed", "provider_rate_limited",
    "provider_refused", "provider_busy",
    # The provider was not contacted: nobody consented, no audit record was possible, or a secret would have been sent.
    "provider_consent_required", "provider_audit_failed", "provider_secret_blocked",
})


@dataclass(frozen=True)
class PlanningDecision:
    tool_id: str
    operation_id: str
    selected: bool
    reason_code: str
    explanation: str


@dataclass(frozen=True)
class PlanningResult:
    plan: AgentPlan
    decisions: tuple[PlanningDecision, ...]
    planning_source: PlanningMode | None = None
    fallback_reason_code: str | None = None
    capabilities: tuple[CapabilityRecord, ...] = ()
    tool_fallbacks: tuple[ToolFallbackDecision, ...] = ()
    coverage: CoverageReport | None = None

    def __post_init__(self):
        if not isinstance(self.plan, AgentPlan):
            raise TypeError("plan must be an AgentPlan")
        if not isinstance(self.decisions, (tuple, list)) or any(not isinstance(item, PlanningDecision) for item in self.decisions):
            raise TypeError("decisions must be a sequence of PlanningDecision values")
        object.__setattr__(self, "decisions", tuple(self.decisions))
        source = self.plan.planning_mode if self.planning_source is None else self.planning_source
        if not isinstance(source, PlanningMode) or source is not self.plan.planning_mode:
            raise ValueError("planning_source must match the plan's planning_mode")
        object.__setattr__(self, "planning_source", source)
        if self.fallback_reason_code is not None and self.fallback_reason_code not in PROVIDER_FALLBACK_REASON_CODES:
            raise ValueError("fallback_reason_code is not a supported provider status")
        if self.fallback_reason_code is not None and source is not PlanningMode.DETERMINISTIC:
            raise ValueError("a provider fallback always produces a deterministic plan")
        for name, kind in (("capabilities", CapabilityRecord), ("tool_fallbacks", ToolFallbackDecision)):
            values = getattr(self, name)
            if not isinstance(values, (tuple, list)) or any(not isinstance(item, kind) for item in values):
                raise TypeError(f"{name} must be a sequence of {kind.__name__} values")
            object.__setattr__(self, name, tuple(values))
        if self.coverage is not None and not isinstance(self.coverage, CoverageReport):
            raise TypeError("coverage must be a CoverageReport")

    @property
    def selected_tool_ids(self) -> tuple[str, ...]:
        return tuple(step.tool_id for step in self.plan.steps)


class DeterministicPlanner:
    """Produces plans only. It has no scanner or shell execution path."""

    def __init__(self, registry: ToolRegistry, policy_engine: PolicyEngine | None = None,
                 maximum_steps: int = 32, execution_policy: ExecutionPolicyConfig | None = None,
                 *, tool_fallback_enabled: bool = True):
        if not isinstance(registry, ToolRegistry):
            raise TypeError("registry must be a ToolRegistry")
        if isinstance(maximum_steps, bool) or not isinstance(maximum_steps, int) or not 1 <= maximum_steps <= 64:
            raise ValueError("maximum_steps must be an integer between 1 and 64")
        self.registry = registry
        if policy_engine is not None and execution_policy is not None:
            raise ValueError("provide policy_engine or execution_policy, not both")
        self.policy_engine = policy_engine or PolicyEngine(registry, execution_policy)
        self.maximum_steps = maximum_steps
        self.fallback_selector = ToolFallbackSelector(registry, self.policy_engine, enabled=tool_fallback_enabled)
        self.capability_service = CapabilityService(registry)

    def plan(self, context: AssessmentContext, objective: str, *,
             mode: RequestedExecutionMode = RequestedExecutionMode.AUTOMATIC,
             constraints: ExecutionConstraints = ExecutionConstraints()) -> PlanningResult:
        if not isinstance(context, AssessmentContext):
            raise TypeError("context must be an AssessmentContext")
        accepted: list[AgentPlanStep] = []
        decisions: list[PlanningDecision] = []
        considered = set()
        definitions = sorted(self.registry.definitions(), key=lambda item: item.tool_id)
        for definition in definitions:
            for operation_id in sorted(definition.supported_operation_ids):
                identity = (definition.tool_id, operation_id)
                if identity in considered:
                    continue
                considered.add(identity)
                step_id = f"step-{len(decisions) + 1:03d}-{definition.tool_id}"
                policy_decision = self.policy_engine.evaluate(
                    context, definition.tool_id, operation_id, step_id,
                    mode=mode, constraints=constraints, parameters={},
                )
                selected = policy_decision.decision.value == "ALLOW" and len(accepted) < self.maximum_steps
                explanation = policy_decision.explanation
                reason_code = policy_decision.reason_code
                if policy_decision.decision.value == "ALLOW" and not selected:
                    reason_code = "planner_step_limit"
                    explanation = f"Excluded because planner maximum_steps={self.maximum_steps} was reached."
                decisions.append(PlanningDecision(definition.tool_id, operation_id, selected, reason_code, explanation))
                if selected:
                    accepted.append(AgentPlanStep(
                        step_id=step_id, tool_id=definition.tool_id, operation_id=operation_id,
                        parameters={}, dependencies=(), timeout_seconds=definition.default_timeout_seconds,
                        execution_order=len(accepted), rationale=explanation[:512],
                        expected_output_category=definition.category.value,
                    ))
        # Capability-aware pass: only operations applicable to this target type are
        # "requested"; only recoverable capability failures are offered a fallback.
        target_type = context.target.target_type
        capabilities = self.capability_service.inspect_all(target_type=target_type)
        fallbacks: list[ToolFallbackDecision] = []
        for item in tuple(decisions):
            if item.selected or item.reason_code not in RECOVERABLE_CAPABILITY_FAILURES:
                continue
            if target_type not in self.registry.get(item.tool_id).supported_target_types:
                continue
            fallback = self.fallback_selector.select(context, item.tool_id, item.operation_id, item.reason_code,
                                                     mode=mode, constraints=constraints)
            # Every registered operation was already evaluated above, so a selected
            # alternative is either already planned or excluded by the step limit;
            # the plan is never widened here, and coverage reports either case.
            fallbacks.append(fallback)
        plan = AgentPlan(
            assessment_id=context.assessment_id,
            objective=objective,
            target_ref=TargetReference(context.target.target_id, context.target.target_type),
            authorized_scope_ref=context.authorized_scope,
            planning_mode=PlanningMode.DETERMINISTIC,
            steps=tuple(accepted),
        )
        return PlanningResult(plan, tuple(decisions), capabilities=capabilities, tool_fallbacks=tuple(fallbacks),
                              coverage=self.coverage_for(context, plan, decisions, capabilities, fallbacks))

    def coverage_for(self, context: AssessmentContext, plan: AgentPlan, decisions, capabilities,
                     fallbacks) -> CoverageReport:
        target_type = context.target.target_type
        requested = [(definition.tool_id, operation_id)
                     for definition in sorted(self.registry.definitions(), key=lambda item: item.tool_id)
                     if target_type in definition.supported_target_types
                     for operation_id in sorted(definition.supported_operation_ids)]
        reasons, explanations = {}, {}
        for item in decisions:
            reasons.setdefault((item.tool_id, item.operation_id), item.reason_code)
            explanations.setdefault((item.tool_id, item.operation_id), str(redact_secrets(item.explanation))[:600])
        return build_coverage(target_type, plan.planning_mode.value, requested,
                              ((step.tool_id, step.operation_id) for step in plan.steps), reasons, fallbacks,
                              {record.tool_id: record.status.value for record in capabilities}, explanations)
