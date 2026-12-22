"""Provider planning fallback, tool capability fallback, and their security boundaries."""
from threading import Event

import pytest

from treatmind_security_engine.agent.coverage import CoverageItemStatus
from treatmind_security_engine.agent.enums import PlanningMode
from treatmind_security_engine.agent.fallback import (
    RECOVERABLE_CAPABILITY_FAILURES, FallbackOutcome, ToolFallbackSelector,
)
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.provider_planner import LLMPlanner
from treatmind_security_engine.agent.providers import PlanProposal, PlannerUnavailableError
from treatmind_security_engine.agent.workflows import (
    WorkflowCatalog, WorkflowDefinition, WorkflowOperation, WorkflowService,
)
from treatmind_security_engine.policy.engine import (
    AssessmentContext, ExecutionPolicyConfig, PolicyEngine, scope_digest,
)
from treatmind_security_engine.policy.models import PolicyDecisionType
from treatmind_security_engine.registry.defaults import DEFAULT_TOOL_BINDINGS
from treatmind_security_engine.registry.models import (
    OperationalReadiness, SafetyClassification, ToolAvailability, ToolAvailabilityState, ToolCategory,
    ToolDefinition,
)
from treatmind_security_engine.registry.service import ToolRegistry, build_default_tool_registry
from treatmind_security_engine.targets import DomainTarget, NetworkTarget, WebTarget

HTTP_POLICY = ExecutionPolicyConfig((("requests", "inspect_http"), ("httpx", "inspect_http")))
REQUESTS_ONLY_POLICY = ExecutionPolicyConfig((("requests", "inspect_http"),))


class ScriptedInspector:
    """Synthetic availability: every tool AVAILABLE unless scripted otherwise."""

    def __init__(self, **states):
        self.states = states
        self.calls = 0

    def inspect(self, definition):
        self.calls += 1
        state = self.states.get(definition.tool_id, ToolAvailabilityState.AVAILABLE)
        return ToolAvailability(definition.tool_id, state, operational_readiness=OperationalReadiness.UNKNOWN,
                                reason="synthetic")


def web_context(assessment_id="assessment-fallback"):
    target = WebTarget("https://app.example.test", "web", ["app.example.test"])
    return AssessmentContext(assessment_id, target, tuple(target.authorized_scope))


def network_context():
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    return AssessmentContext("assessment-network", target, tuple(target.authorized_scope))


class SpyPolicyEngine(PolicyEngine):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.evaluated = []

    def evaluate(self, context, tool_id, operation_id, step_id, **kwargs):
        self.evaluated.append((tool_id, operation_id))
        return super().evaluate(context, tool_id, operation_id, step_id, **kwargs)


# --------------------------------------------------------------- provider fallback

@pytest.mark.parametrize("behaviour,reason", [
    ("unconfigured", "provider_unavailable"),
    # Phase 26 (P2-04): transport failures are classified, other errors stay generic.
    ("raises", "provider_connection_failed"),
    ("raises-generic", "provider_error"),
    ("malformed", "invalid_provider_proposal"),
    ("invented", "invalid_provider_proposal"),
    ("timeout", "provider_timeout"),
])
def test_provider_fallback_uses_labelled_deterministic_plan(behaviour, reason):
    registry = build_default_tool_registry(ScriptedInspector())
    context = network_context()
    release = Event()

    class Provider:
        def propose(self, request):
            if behaviour == "raises":
                raise ConnectionError("upstream token=must-not-leak")
            if behaviour == "raises-generic":
                raise RuntimeError("upstream token=must-not-leak")
            if behaviour == "malformed":
                return {"selected_step_ids": "not-a-list", "unexpected": True}
            if behaviour == "timeout":
                release.wait(5)
            return PlanProposal(("step-999-invented",))

    provider = None if behaviour == "unconfigured" else Provider()
    planner = LLMPlanner(registry, provider, provider_timeout_seconds=0.2)
    try:
        result = planner.plan(context, "Analyze the authorized range")
    finally:
        release.set()
    baseline = DeterministicPlanner(registry).plan(context, "Analyze the authorized range")
    assert result.planning_source is PlanningMode.DETERMINISTIC
    assert result.plan.planning_mode is PlanningMode.DETERMINISTIC
    assert result.fallback_reason_code == reason
    assert result.plan.fingerprint == baseline.plan.fingerprint
    assert result.coverage is not None and result.coverage.planning_source == "deterministic"
    assert "must-not-leak" not in repr(result)
    # The deterministic fallback plan still passes independent policy validation.
    for step in result.plan.steps:
        decision = planner.policy_engine.evaluate(context, step.tool_id, step.operation_id, step.step_id)
        assert decision.decision is PolicyDecisionType.ALLOW


@pytest.mark.parametrize("behaviour,reason", [("unconfigured", "provider_unavailable"),
                                              ("timeout", "provider_timeout")])
def test_provider_fallback_disabled_fails_closed(behaviour, reason):
    registry = build_default_tool_registry(ScriptedInspector())
    release = Event()

    class Slow:
        def propose(self, request):
            release.wait(5)

    planner = LLMPlanner(registry, None if behaviour == "unconfigured" else Slow(), fallback_enabled=False,
                         provider_timeout_seconds=0.2)
    try:
        with pytest.raises(PlannerUnavailableError) as raised:
            planner.plan(network_context(), "Analyze")
    finally:
        release.set()
    assert raised.value.reason_code == reason


def test_provider_planning_source_and_validation():
    registry = build_default_tool_registry(ScriptedInspector())

    class SelectAll:
        def propose(self, request):
            return {"selected_step_ids": [item.step_id for item in request.candidates], "rationales": []}

    result = LLMPlanner(registry, SelectAll()).plan(network_context(), "Analyze")
    assert result.planning_source is PlanningMode.LLM and result.fallback_reason_code is None
    assert result.coverage.planning_source == "llm"
    with pytest.raises(ValueError):
        LLMPlanner(registry, SelectAll(), provider_timeout_seconds=0)
    with pytest.raises(ValueError, match="deterministic"):
        type(result)(result.plan, result.decisions, PlanningMode.LLM, "provider_error")


def test_provider_cannot_select_steps_outside_capability_filtered_candidates():
    registry = build_default_tool_registry(ScriptedInspector(netaddr=ToolAvailabilityState.NOT_INSTALLED))

    class Greedy:
        def propose(self, request):
            assert request.candidates == ()
            return PlanProposal(("step-001-netaddr",))

    result = LLMPlanner(registry, Greedy()).plan(network_context(), "Analyze")
    assert result.fallback_reason_code == "invalid_provider_proposal"
    assert result.plan.steps == ()


# --------------------------------------------------------------- tool capability fallback

def test_unavailable_tool_uses_reviewed_registered_ready_policy_allowed_alternative():
    registry = build_default_tool_registry(ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED))
    context = web_context()
    result = DeterministicPlanner(registry, execution_policy=HTTP_POLICY).plan(context, "Inspect HTTP metadata")
    fallback = next(item for item in result.tool_fallbacks if item.original_tool_id == "requests")
    assert fallback.outcome is FallbackOutcome.SELECTED
    assert fallback.selected == ("httpx", "inspect_http")
    assert fallback.failure_reason_code == "tool_unavailable"
    assert fallback.policy_result == "ALLOW" and fallback.coverage == "EQUIVALENT"
    # Target and scope are bound to the original context, unchanged.
    assert fallback.target_id == context.target.target_id
    assert fallback.scope_digest == scope_digest(context.authorized_scope)
    assert result.plan.authorized_scope_ref == context.authorized_scope
    assert {(step.tool_id, step.operation_id) for step in result.plan.steps} >= {("httpx", "inspect_http")}
    assert ("requests", "inspect_http") not in {(step.tool_id, step.operation_id) for step in result.plan.steps}
    items = {item.tool_id: item for item in result.coverage.items}
    assert items["requests"].status is CoverageItemStatus.REPLACED_BY_FALLBACK
    assert items["requests"].replaced_by_tool_id == "httpx"
    assert result.coverage.to_payload()["fully_covered_count"] >= 2


def test_reduced_coverage_alternative_is_reported_as_partial():
    registry = build_default_tool_registry(ScriptedInspector(httpx=ToolAvailabilityState.NOT_INSTALLED))
    result = DeterministicPlanner(registry, execution_policy=HTTP_POLICY).plan(web_context(), "Inspect")
    fallback = next(item for item in result.tool_fallbacks if item.original_tool_id == "httpx")
    assert fallback.selected == ("requests", "inspect_http") and fallback.coverage == "REDUCED"
    assert fallback.does_not_cover
    payload = result.coverage.to_payload()
    assert payload["partially_covered_count"] == 1 and payload["reduced"] is True
    assert {"tool_id": "httpx", "operation_id": "inspect_http",
            "reason_code": "fallback_reduced_coverage"} in payload["reduced_reasons"]


def test_no_alternative_stops_the_operation_and_reports_reduced_coverage():
    registry = build_default_tool_registry(ScriptedInspector(dns=ToolAvailabilityState.NOT_INSTALLED))
    target = DomainTarget("example.test", "domain", ["example.test"])
    context = AssessmentContext("assessment-dns", target, ("example.test",))
    result = DeterministicPlanner(registry).plan(context, "Resolve")
    fallback = next(item for item in result.tool_fallbacks if item.original_tool_id == "dns")
    assert fallback.outcome is FallbackOutcome.NO_ALTERNATIVE and fallback.candidates == ()
    assert all(step.tool_id != "dns" for step in result.plan.steps)
    item = next(entry for entry in result.coverage.items if entry.tool_id == "dns")
    assert (item.status, item.reason_code) == (CoverageItemStatus.NOT_COVERED, "tool_unavailable")
    assert result.coverage.reduced


def test_alternative_not_ready_is_rejected():
    registry = build_default_tool_registry(ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED,
                                                             httpx=ToolAvailabilityState.REQUIRES_CONFIGURATION))
    result = DeterministicPlanner(registry, execution_policy=HTTP_POLICY).plan(web_context(), "Inspect")
    fallback = next(item for item in result.tool_fallbacks if item.original_tool_id == "requests")
    assert fallback.outcome is FallbackOutcome.NO_ALTERNATIVE
    assert [(item.tool_id, item.reason_code) for item in fallback.rejected] == [("httpx", "alternative_not_ready")]


def test_alternative_not_registered_is_rejected():
    registry = ToolRegistry(ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED))
    for definition, scanner_id in DEFAULT_TOOL_BINDINGS:
        if definition.tool_id != "httpx":
            registry.register(definition, scanner_id)
    policy = ExecutionPolicyConfig((("requests", "inspect_http"),))
    result = DeterministicPlanner(registry, execution_policy=policy).plan(web_context(), "Inspect")
    fallback = next(item for item in result.tool_fallbacks if item.original_tool_id == "requests")
    assert fallback.outcome is FallbackOutcome.NO_ALTERNATIVE
    assert [(item.tool_id, item.reason_code) for item in fallback.rejected] == [("httpx", "alternative_not_registered")]


def test_alternative_with_unsupported_operation_or_target_is_rejected():
    inspector = ScriptedInspector()
    registry = ToolRegistry(inspector)
    for definition, scanner_id in DEFAULT_TOOL_BINDINGS:
        if definition.tool_id != "httpx":
            registry.register(definition, scanner_id)
    # A same-named registration that does not declare the operation is not an equivalent.
    registry.register(ToolDefinition("httpx", "Lookalike", "Same name, different operation", ToolCategory.RED_TEAM,
                                     ("web",), ("other_operation",), SafetyClassification.RESTRICTED), "httpx")
    selector = ToolFallbackSelector(registry, PolicyEngine(registry, REQUESTS_ONLY_POLICY))
    decision = selector.select(web_context(), "requests", "inspect_http", "tool_unavailable")
    assert [(item.tool_id, item.reason_code) for item in decision.rejected] == [("httpx", "operation_unsupported")]

    default = build_default_tool_registry(inspector)
    domain = DomainTarget("example.test", "domain", ["example.test"])
    context = AssessmentContext("assessment-domain", domain, ("example.test",))
    decision = ToolFallbackSelector(default, PolicyEngine(default, HTTP_POLICY)).select(
        context, "requests", "inspect_http", "target_incompatible")
    assert decision.outcome is FallbackOutcome.NO_ALTERNATIVE
    assert [(item.tool_id, item.reason_code) for item in decision.rejected] == [("httpx", "target_type_unsupported")]


def test_alternative_rejected_by_policy_never_enables_restricted_operation():
    registry = build_default_tool_registry(ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED))
    result = DeterministicPlanner(registry, execution_policy=REQUESTS_ONLY_POLICY).plan(web_context(), "Inspect")
    fallback = next(item for item in result.tool_fallbacks if item.original_tool_id == "requests")
    assert fallback.outcome is FallbackOutcome.NO_ALTERNATIVE
    assert [(item.tool_id, item.reason_code) for item in fallback.rejected] == [
        ("httpx", "policy_operation_not_enabled")]
    assert all(step.tool_id != "httpx" for step in result.plan.steps)


def test_tool_fallback_can_be_disabled():
    registry = build_default_tool_registry(ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED))
    planner = DeterministicPlanner(registry, execution_policy=HTTP_POLICY, tool_fallback_enabled=False)
    result = planner.plan(web_context(), "Inspect")
    fallback = next(item for item in result.tool_fallbacks if item.original_tool_id == "requests")
    assert fallback.outcome is FallbackOutcome.DISABLED
    items = {item.tool_id: item for item in result.coverage.items}
    assert items["requests"].status is CoverageItemStatus.NOT_COVERED


def test_workflow_substitutes_only_a_reviewed_policy_approved_alternative():
    registry = build_default_tool_registry(ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED))
    catalog = WorkflowCatalog((WorkflowDefinition("http-review", "Review HTTP metadata", ("web",),
                                                  (WorkflowOperation("requests", "inspect_http"),)),))
    service = WorkflowService(catalog, DeterministicPlanner(registry, execution_policy=HTTP_POLICY))
    result = service.plan("http-review", web_context())
    assert [(step.tool_id, step.operation_id) for step in result.plan.steps] == [("httpx", "inspect_http")]
    assert result.omitted_operations == ()
    assert result.substitutions[0][:2] == (WorkflowOperation("requests", "inspect_http"),
                                           WorkflowOperation("httpx", "inspect_http"))
    blocked = WorkflowService(catalog, DeterministicPlanner(registry, execution_policy=REQUESTS_ONLY_POLICY))
    with pytest.raises(Exception, match="approved no operations"):
        blocked.plan("http-review", web_context())


# --------------------------------------------------------------- security hard stops

@pytest.mark.parametrize("reason", [
    "authorization_binding_mismatch", "invalid_authorization_reference", "invalid_target_or_scope",
    "scope_mismatch", "scope_override", "operation_not_enabled", "operation_prohibited", "unknown_tool",
    "unknown_operation", "tool_disabled", "untrusted_tool_definition", "tool_definition_mismatch",
    "tool_definition_changed", "execution_policy_changed", "availability_binding_mismatch",
    "execution_mode_not_supported", "timeout_limit_exceeded", "timeout_not_enforced",
])
def test_policy_and_security_denials_are_hard_stops(reason):
    assert reason not in RECOVERABLE_CAPABILITY_FAILURES
    registry = build_default_tool_registry(ScriptedInspector())
    policy = SpyPolicyEngine(registry, HTTP_POLICY)
    decision = ToolFallbackSelector(registry, policy).select(web_context(), "requests", "inspect_http", reason)
    assert decision.outcome is FallbackOutcome.HARD_STOP
    assert decision.selected is None and decision.candidates == ()
    assert policy.evaluated == []


def test_invalid_scope_never_triggers_fallback_in_planning():
    registry = build_default_tool_registry(ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED))
    target = WebTarget("https://outside.example.test", "web", ["app.example.test"])
    context = AssessmentContext("assessment-out-of-scope", target, ("app.example.test",))
    result = DeterministicPlanner(registry, execution_policy=HTTP_POLICY).plan(context, "Inspect")
    assert result.plan.steps == ()
    assert result.tool_fallbacks == ()
    assert {item.reason_code for item in result.decisions} == {"invalid_target_or_scope"}


def test_scope_mismatch_and_restricted_denials_never_trigger_fallback():
    registry = build_default_tool_registry(ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED))
    target = WebTarget("https://app.example.test", "web", ["app.example.test"])
    widened = AssessmentContext("assessment-widened", target, ("app.example.test", "*.example.test"))
    result = DeterministicPlanner(registry, execution_policy=HTTP_POLICY).plan(widened, "Inspect")
    assert result.tool_fallbacks == () and result.plan.steps == ()
    # Default policy: requests/httpx are RESTRICTED and not enabled, so no fallback is attempted.
    default = DeterministicPlanner(registry).plan(web_context(), "Inspect")
    assert all(item.original_tool_id != "requests" for item in default.tool_fallbacks)
    reasons = {(item.tool_id, item.reason_code) for item in default.decisions}
    assert ("requests", "operation_not_enabled") in reasons and ("httpx", "operation_not_enabled") in reasons


def test_fallback_decision_cannot_claim_selection_without_policy_allow():
    from treatmind_security_engine.agent.fallback import ToolFallbackDecision
    with pytest.raises(ValueError, match="ALLOW"):
        ToolFallbackDecision("a-1", "t-1", scope_digest(("x",)), "requests", "inspect_http", "tool_unavailable",
                             FallbackOutcome.SELECTED, PlanningMode.DETERMINISTIC,
                             selected_tool_id="httpx", selected_operation_id="inspect_http", policy_result="DENY")
    with pytest.raises(ValueError):
        ToolFallbackDecision("a-1", "t-1", scope_digest(("x",)), "requests", "inspect_http", "tool_unavailable",
                             FallbackOutcome.NO_ALTERNATIVE, PlanningMode.DETERMINISTIC, selected_tool_id="httpx",
                             selected_operation_id="inspect_http")
