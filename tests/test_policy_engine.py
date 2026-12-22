from datetime import datetime, timezone

import pytest

from treatmind_security_engine.policy.engine import AssessmentContext, ExecutionConstraints, ExecutionPolicyConfig, PolicyEngine, RequestedExecutionMode, scope_digest
from treatmind_security_engine.policy.models import AuthorizationReference, PolicyDecisionType
from treatmind_security_engine.registry.models import SafetyClassification, ToolAvailability, ToolAvailabilityState, ToolCategory, ToolDefinition, TimeoutEnforcement
from treatmind_security_engine.registry.service import ToolRegistry
from treatmind_security_engine.targets import NetworkTarget, WebTarget


class Inspector:
    def __init__(self, state=ToolAvailabilityState.AVAILABLE, readiness="UNKNOWN"):
        self.state = state
        self.readiness = readiness
    def inspect(self, definition):
        from treatmind_security_engine.registry.models import OperationalReadiness
        return ToolAvailability(definition.tool_id, self.state, operational_readiness=OperationalReadiness(self.readiness))


def definition(tool_id="netaddr", safety=SafetyClassification.SAFE_READ_ONLY, targets=("network",), operations=("analyze_range",)):
    return ToolDefinition(tool_id, tool_id, "Reviewed test capability", ToolCategory.ANALYSIS, targets, operations, safety,
                          ("netaddr",), (), 60, 120)


def setup(safety=SafetyClassification.SAFE_READ_ONLY, targets=("network",), state=ToolAvailabilityState.AVAILABLE):
    registry = ToolRegistry(Inspector(state))
    registry.register(definition(safety=safety, targets=targets), "netaddr")
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    context = AssessmentContext("assessment-1", target, ("192.0.2.0/24",))
    return registry, PolicyEngine(registry), context


def test_safe_read_only_operation_allowed_and_timeout_limitation_is_explicit():
    _, policy, context = setup()
    result = policy.evaluate(context, "netaddr", "analyze_range", "step-1")
    assert result.decision is PolicyDecisionType.ALLOW
    assert result.timeout_enforced is False
    assert "metadata is not enforced" in result.explanation
    strict = policy.evaluate(context, "netaddr", "analyze_range", "step-1",
                             constraints=ExecutionConstraints(require_timeout_enforcement=True))
    assert strict.decision is PolicyDecisionType.DENY
    assert strict.reason_code == "timeout_not_enforced"


def test_execution_policy_config_strict_round_trip_preserves_explicit_restricted_operation():
    config = ExecutionPolicyConfig((("requests", "inspect_http"),))
    restored = ExecutionPolicyConfig.from_dict(config.to_dict())
    assert restored.enabled_operations == (("requests", "inspect_http"),)
    with pytest.raises(ValueError, match="exactly"):
        ExecutionPolicyConfig.from_dict({**config.to_dict(), "authorized_scope": ["example.test"]})
    with pytest.raises(ValueError, match="unknown operation"):
        ExecutionPolicyConfig.from_dict({"mode": "AUTOMATIC", "enabled_operations": [
            {"tool_id": "requests", "operation_id": "invented"}]})


def test_nmap_is_restricted_by_default_and_only_explicit_policy_enables_it():
    from treatmind_security_engine.registry.service import build_default_tool_registry

    registry = build_default_tool_registry(Inspector())
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.8/32"])
    context = AssessmentContext("assessment-nmap", target, ("192.0.2.8/32",))

    default_decision = PolicyEngine(registry).evaluate(context, "nmap", "scan_network", "step-nmap")
    assert default_decision.decision is PolicyDecisionType.DENY
    assert default_decision.reason_code == "operation_not_enabled"
    assert registry.get("nmap").safety_classification is SafetyClassification.RESTRICTED

    enabled = ExecutionPolicyConfig((("nmap", "scan_network"),))
    allowed = PolicyEngine(registry, enabled).evaluate(context, "nmap", "scan_network", "step-nmap")
    assert allowed.decision is PolicyDecisionType.ALLOW
    assert registry.get("nmap").safety_classification is SafetyClassification.RESTRICTED


def test_nmap_policy_rejects_incompatible_and_out_of_scope_targets():
    from treatmind_security_engine.registry.service import build_default_tool_registry

    policy = PolicyEngine(build_default_tool_registry(Inspector()),
                          ExecutionPolicyConfig((("nmap", "scan_network"),)))
    web = WebTarget("https://example.test", "web", ["example.test"])
    web_context = AssessmentContext("assessment-nmap", web, ("example.test",))
    assert policy.evaluate(web_context, "nmap", "scan_network", "step-nmap").reason_code == "target_incompatible"

    outside = NetworkTarget("198.51.100.8", "network", ["192.0.2.8/32"])
    outside_context = AssessmentContext("assessment-nmap", outside, ("192.0.2.8/32",))
    assert policy.evaluate(outside_context, "nmap", "scan_network", "step-nmap").reason_code == "invalid_target_or_scope"


def test_public_timeout_metadata_cannot_claim_adapter_enforcement():
    registry = ToolRegistry(Inspector())
    spoofed = ToolDefinition("netaddr", "netaddr", "Reviewed test capability", ToolCategory.ANALYSIS,
                             ("network",), ("analyze_range",), SafetyClassification.SAFE_READ_ONLY,
                             ("netaddr",), (), 60, 120, timeout_enforcement=TimeoutEnforcement.VERIFIED_BY_ADAPTER)
    registry.register(spoofed, "netaddr")
    context = AssessmentContext("assessment-1", NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"]), ("192.0.2.0/24",))
    result = PolicyEngine(registry).evaluate(context, "netaddr", "analyze_range", "step-1")
    assert result.decision is PolicyDecisionType.ALLOW
    assert result.timeout_enforced is False
    assert "not enforced" in result.explanation


def test_registry_caller_cannot_downgrade_trusted_restricted_classification():
    registry = ToolRegistry(Inspector())
    registry.register(ToolDefinition("requests", "HTTP", "Caller downgraded", ToolCategory.RED_TEAM,
                                     ("web",), ("inspect_http",), SafetyClassification.SAFE_READ_ONLY), "requests")
    context = AssessmentContext("assessment-1", WebTarget("https://example.test", "web", ["example.test"]), ("example.test",))
    result = PolicyEngine(registry).evaluate(context, "requests", "inspect_http", "step-1")
    assert result.decision is PolicyDecisionType.DENY
    assert result.reason_code == "tool_definition_mismatch"


@pytest.mark.parametrize("safety", [SafetyClassification.RESTRICTED, SafetyClassification.PROHIBITED])
def test_restricted_and_prohibited_operations_are_denied(safety):
    if safety is SafetyClassification.PROHIBITED:
        registry = ToolRegistry(Inspector())
        # Model corrupted/imported metadata at the policy boundary; normal registry registration rejects it.
        registry._definitions["netaddr"] = definition(safety=safety)
        registry._scanner_ids["netaddr"] = "netaddr"
        target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
        context = AssessmentContext("assessment-1", target, ("192.0.2.0/24",))
        policy = PolicyEngine(registry)
    else:
        _, policy, context = setup(safety=safety)
    result = policy.evaluate(context, "netaddr", "analyze_range", "step-1", mode=RequestedExecutionMode.MANUAL)
    assert result.decision is PolicyDecisionType.DENY
    assert result.authorization_ref is None


def test_unknown_tool_operation_and_incompatible_target_are_denied():
    registry, policy, context = setup()
    assert policy.evaluate(context, "unknown.tool", "run", "step-1").reason_code == "unknown_tool"
    assert policy.evaluate(context, "netaddr", "shell", "step-1").reason_code == "unknown_operation"
    other = WebTarget("https://example.test", "web", ["example.test"])
    other_context = AssessmentContext("assessment-1", other, ("example.test",))
    assert policy.evaluate(other_context, "netaddr", "analyze_range", "step-1").reason_code == "target_incompatible"


def test_scope_mismatch_and_nested_override_are_denied_without_mutation():
    _, policy, context = setup()
    original = tuple(context.target.authorized_scope)
    assert policy.evaluate(context, "netaddr", "analyze_range", "step-1",
                           parameters={"options": [{"scope": ["0.0.0.0/0"]}]}).reason_code == "scope_override"
    invalid = AssessmentContext("assessment-1", context.target, ("0.0.0.0/0",))
    assert policy.evaluate(invalid, "netaddr", "analyze_range", "step-1").reason_code == "scope_mismatch"
    assert tuple(context.target.authorized_scope) == original


def test_authorization_reference_must_bind_assessment_target_scope_tool_operation_and_step():
    _, policy, context = setup()
    digest = scope_digest(context.authorized_scope)
    auth = AuthorizationReference("approval-1", "assessment-1", "step-1", "analyze_range", "reviewer-1",
                                  datetime.now(timezone.utc), target_id=context.target.target_id,
                                  tool_id="netaddr", scope_digest=digest)
    result = policy.evaluate(context, "netaddr", "analyze_range", "step-1", authorization_ref=auth)
    assert result.decision is PolicyDecisionType.ALLOW
    assert result.authorization_ref == auth
    wrong = AuthorizationReference("approval-2", "assessment-1", "step-1", "analyze_range", "reviewer-1",
                                   datetime.now(timezone.utc), target_id=context.target.target_id,
                                   tool_id="netaddr", scope_digest="sha256:" + "0" * 64)
    assert policy.evaluate(context, "netaddr", "analyze_range", "step-1", authorization_ref=wrong).reason_code == "authorization_binding_mismatch"
    incomplete = AuthorizationReference("approval-3", "assessment-1", "step-1", "analyze_range", "reviewer-1", datetime.now(timezone.utc))
    assert policy.evaluate(context, "netaddr", "analyze_range", "step-1", authorization_ref=incomplete).decision is PolicyDecisionType.DENY


def test_missing_availability_or_unverified_readiness_fails_closed_when_required():
    registry = ToolRegistry()
    registry.register(definition(), "netaddr")
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    context = AssessmentContext("assessment-1", target, ("192.0.2.0/24",))
    assert PolicyEngine(registry).evaluate(context, "netaddr", "analyze_range", "step-1").reason_code == "availability_unknown"
    _, policy, context = setup()
    decision = policy.evaluate(context, "netaddr", "analyze_range", "step-1",
                               constraints=ExecutionConstraints(require_verified_operational_readiness=True))
    assert decision.reason_code == "operational_readiness_unknown"
    _, unavailable_policy, unavailable_context = setup(state=ToolAvailabilityState.NOT_INSTALLED)
    assert unavailable_policy.evaluate(unavailable_context, "netaddr", "analyze_range", "step-1").reason_code == "tool_unavailable"


def test_missing_safety_metadata_cannot_be_registered_or_implicitly_allowed():
    with pytest.raises(TypeError):
        definition(safety="SAFE_READ_ONLY")


def test_phase2_authorization_serialization_remains_readable_but_is_not_fully_bound():
    from treatmind_security_engine.policy.models import PolicyDecision
    legacy = AuthorizationReference("approval-1", "assessment-1", "step-1", "analyze_range", "reviewer-1", datetime.now(timezone.utc))
    data = PolicyDecision("assessment-1", "step-1", "analyze_range", PolicyDecisionType.ALLOW,
                          "OK", "Allowed", "1.0", legacy).to_dict()
    for key in ("target_id", "tool_id", "scope_digest", "timeout_enforced"):
        data.pop(key)
    for key in ("target_id", "tool_id", "scope_digest"):
        data["authorization_ref"].pop(key)
    restored = PolicyDecision.from_dict(data)
    assert restored.authorization_ref is not None
    assert not restored.authorization_ref.is_fully_bound
