"""Phase 26 (P3-05): human approval is NOT implemented; an authorization reference can never grant execution."""
from datetime import datetime, timezone

from treatmind_security_engine.policy.engine import AssessmentContext, PolicyEngine, scope_digest
from treatmind_security_engine.policy.models import AuthorizationReference, PolicyDecisionType
from treatmind_security_engine.registry.models import (
    OperationalReadiness, ToolAvailability, ToolAvailabilityState,
)
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import WebTarget


class Available:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN, reason="synthetic")


def _reference(context, tool_id, operation_id, step_id):
    return AuthorizationReference("auth-001", context.assessment_id, step_id, operation_id, "operator-1",
                                  datetime.now(timezone.utc), target_id=context.target.target_id,
                                  tool_id=tool_id, scope_digest=scope_digest(context.authorized_scope))


def test_fully_bound_reference_is_never_verified_human_approval():
    target = WebTarget("https://app.example.test", "web", ["app.example.test"])
    context = AssessmentContext("assessment-approval", target, tuple(target.authorized_scope))
    reference = _reference(context, "httpx", "inspect_http", "step-001")
    assert reference.is_fully_bound is True
    assert reference.is_verified_human_approval is False


def test_reference_cannot_enable_an_operation_the_policy_does_not_enable():
    # RESTRICTED httpx is not enabled by the default policy; a matching, fully bound
    # "approval" must not change that, because nothing can verify who issued it.
    registry = build_default_tool_registry(Available())
    target = WebTarget("https://app.example.test", "web", ["app.example.test"])
    context = AssessmentContext("assessment-approval", target, tuple(target.authorized_scope))
    decision = PolicyEngine(registry).evaluate(
        context, "httpx", "inspect_http", "step-001",
        authorization_ref=_reference(context, "httpx", "inspect_http", "step-001"))
    assert decision.decision is PolicyDecisionType.DENY
    assert decision.reason_code == "operation_not_enabled"


def test_mismatched_reference_is_denied():
    registry = build_default_tool_registry(Available())
    target = WebTarget("https://app.example.test", "web", ["app.example.test"])
    context = AssessmentContext("assessment-approval", target, tuple(target.authorized_scope))
    decision = PolicyEngine(registry).evaluate(
        context, "httpx", "inspect_http", "step-002",
        authorization_ref=_reference(context, "httpx", "inspect_http", "step-001"))
    assert decision.decision is PolicyDecisionType.DENY
    assert decision.reason_code == "authorization_binding_mismatch"
