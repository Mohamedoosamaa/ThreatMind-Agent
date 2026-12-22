"""Controlled *tool capability* fallback, evaluated only before execution.

Provider planning fallback is a separate mechanism that lives in
``LLMPlanner`` (``fallback_enabled``) and always falls back to the
DeterministicPlanner baseline. This module never contacts a provider.

Rules enforced here:
* Only a pre-execution capability failure can be recovered (see
  ``RECOVERABLE_CAPABILITY_FAILURES``). Authorization, scope, target, policy,
  restricted-operation, and integrity denials are hard stops.
* Alternatives come only from the immutable reviewed catalog in
  ``registry.defaults`` and must also be registered, compatible with the same
  target type and operation, ready, and ALLOWED by the *same* PolicyEngine for
  the *same* AssessmentContext. The target and scope are never changed.
* Nothing here executes a tool, runs a shell, or imports a module by name.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from .enums import PlanningMode
from ..policy.engine import (AssessmentContext, ExecutionConstraints, PolicyEngine, RequestedExecutionMode,
                             scope_digest)
from ..policy.models import PolicyDecisionType
from ..registry.defaults import reviewed_fallbacks
from ..registry.models import OperationalReadiness, ToolAvailabilityState
from ..registry.service import ToolRegistry

# Policy reason codes that describe a missing *capability*, not a security decision.
RECOVERABLE_CAPABILITY_FAILURES = frozenset({
    "tool_unavailable",                # dependency / executable / configuration / credential / privilege missing
    "operational_readiness_unknown",   # caller required VERIFIED readiness
    "operational_readiness_failed",    # offline self-test failed
    "target_incompatible",             # tool does not support this target type
})


class FallbackOutcome(str, Enum):
    SELECTED = "SELECTED"
    NO_ALTERNATIVE = "NO_ALTERNATIVE"
    HARD_STOP = "HARD_STOP"
    DISABLED = "DISABLED"


@dataclass(frozen=True)
class RejectedAlternative:
    tool_id: str
    operation_id: str
    reason_code: str

    def to_dict(self) -> dict[str, str]:
        return {"tool_id": self.tool_id, "operation_id": self.operation_id, "reason_code": self.reason_code}


@dataclass(frozen=True)
class ToolFallbackDecision:
    assessment_id: str
    target_id: str
    scope_digest: str
    original_tool_id: str
    original_operation_id: str
    failure_reason_code: str
    outcome: FallbackOutcome
    planning_source: PlanningMode
    candidates: tuple[tuple[str, str], ...] = ()
    rejected: tuple[RejectedAlternative, ...] = ()
    selected_tool_id: str | None = None
    selected_operation_id: str | None = None
    policy_result: str | None = None
    policy_decision_id: str | None = None
    coverage: str = "NONE"
    covers: tuple[str, ...] = ()
    does_not_cover: tuple[str, ...] = ()
    fallback_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def __post_init__(self):
        if not isinstance(self.outcome, FallbackOutcome):
            raise TypeError("outcome must be a FallbackOutcome")
        selected = self.selected_tool_id is not None
        if selected != (self.outcome is FallbackOutcome.SELECTED) or selected != (self.selected_operation_id is not None):
            raise ValueError("a selected alternative is required exactly when the outcome is SELECTED")
        if self.outcome is FallbackOutcome.SELECTED and self.policy_result != PolicyDecisionType.ALLOW.value:
            raise ValueError("a selected alternative must carry an ALLOW policy result")

    @property
    def selected(self) -> tuple[str, str] | None:
        return (self.selected_tool_id, self.selected_operation_id) if self.selected_tool_id else None

    def to_payload(self) -> dict[str, Any]:
        """Bounded, secret-free event payload."""
        return {"fallback_id": self.fallback_id, "fallback_type": "tool_capability",
                "original_tool_id": self.original_tool_id, "original_operation_id": self.original_operation_id,
                "target_id": self.target_id, "scope_digest": self.scope_digest,
                "failure_reason_code": self.failure_reason_code, "outcome": self.outcome.value,
                "candidates": [{"tool_id": tool, "operation_id": operation} for tool, operation in self.candidates],
                "rejected": [item.to_dict() for item in self.rejected],
                "selected_tool_id": self.selected_tool_id, "selected_operation_id": self.selected_operation_id,
                "policy_result": self.policy_result, "policy_decision_id": self.policy_decision_id,
                "coverage": self.coverage, "covers": list(self.covers),
                "does_not_cover": list(self.does_not_cover),
                "planning_source": self.planning_source.value, "timestamp": self.timestamp.isoformat()}


class ToolFallbackSelector:
    """Select a reviewed, registered, ready, policy-ALLOWED alternative or explain why none exists."""

    def __init__(self, registry: ToolRegistry, policy_engine: PolicyEngine, *, enabled: bool = True):
        if not isinstance(registry, ToolRegistry):
            raise TypeError("registry must be a ToolRegistry")
        if not isinstance(policy_engine, PolicyEngine):
            raise TypeError("policy_engine must be a PolicyEngine")
        if not isinstance(enabled, bool):
            raise TypeError("enabled must be a boolean")
        self.registry = registry
        self.policy_engine = policy_engine
        self.enabled = enabled

    def select(self, context: AssessmentContext, tool_id: str, operation_id: str, failure_reason_code: str, *,
               mode: RequestedExecutionMode = RequestedExecutionMode.AUTOMATIC,
               constraints: ExecutionConstraints = ExecutionConstraints(),
               planning_source: PlanningMode = PlanningMode.DETERMINISTIC) -> ToolFallbackDecision:
        if not isinstance(context, AssessmentContext):
            raise TypeError("context must be an AssessmentContext")
        digest = scope_digest(context.authorized_scope)
        base = dict(assessment_id=context.assessment_id, target_id=context.target.target_id, scope_digest=digest,
                    original_tool_id=tool_id, original_operation_id=operation_id,
                    failure_reason_code=failure_reason_code, planning_source=planning_source)
        if failure_reason_code not in RECOVERABLE_CAPABILITY_FAILURES:
            # Policy, authorization, scope, and target denials are never recovered.
            return ToolFallbackDecision(**base, outcome=FallbackOutcome.HARD_STOP)
        if not self.enabled:
            return ToolFallbackDecision(**base, outcome=FallbackOutcome.DISABLED)

        alternatives = tuple(reviewed_fallbacks(tool_id, operation_id))
        candidates = tuple((item.tool_id, item.operation_id) for item in alternatives)
        rejected: list[RejectedAlternative] = []
        target_type = context.target.target_type
        for alternative in alternatives:
            alt_tool, alt_operation = alternative.tool_id, alternative.operation_id

            def reject(code: str) -> None:
                rejected.append(RejectedAlternative(alt_tool, alt_operation, code))

            try:
                definition = self.registry.get(alt_tool)
            except KeyError:
                reject("alternative_not_registered")
                continue
            if alt_operation != operation_id or alt_operation not in definition.supported_operation_ids:
                reject("operation_unsupported")
                continue
            if target_type not in definition.supported_target_types:
                reject("target_type_unsupported")
                continue
            try:
                availability = self.registry.availability(alt_tool)
            except Exception:
                availability = None
            if availability is None:
                reject("alternative_availability_unknown")
                continue
            if (availability.state is not ToolAvailabilityState.AVAILABLE
                    or availability.operational_readiness is OperationalReadiness.VERIFICATION_FAILED
                    or (constraints.require_verified_operational_readiness
                        and availability.operational_readiness is not OperationalReadiness.VERIFIED)):
                reject("alternative_not_ready")
                continue
            step_id = f"fallback-{tool_id}-{alt_tool}"[:128]
            decision = self.policy_engine.evaluate(context, alt_tool, alt_operation, step_id,
                                                   mode=mode, constraints=constraints, parameters={})
            if decision.decision is not PolicyDecisionType.ALLOW:
                reject("policy_" + decision.reason_code)
                continue
            if decision.target_id != context.target.target_id or decision.scope_digest != digest:
                reject("scope_binding_mismatch")
                continue
            return ToolFallbackDecision(
                **base, outcome=FallbackOutcome.SELECTED, candidates=candidates, rejected=tuple(rejected),
                selected_tool_id=alt_tool, selected_operation_id=alt_operation,
                policy_result=decision.decision.value, policy_decision_id=decision.decision_id,
                coverage=alternative.coverage, covers=alternative.covers,
                does_not_cover=alternative.does_not_cover)
        return ToolFallbackDecision(**base, outcome=FallbackOutcome.NO_ALTERNATIVE, candidates=candidates,
                                    rejected=tuple(rejected))
