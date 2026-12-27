from treatmind_security_engine.agent.enums import PlanningMode
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.policy.engine import AssessmentContext
from treatmind_security_engine.registry.availability import AvailabilityProbe, ToolAvailabilityInspector
from treatmind_security_engine.registry.defaults import DEFAULT_TOOL_BINDINGS
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.registry.models import ToolAvailabilityState
from treatmind_security_engine.targets import NetworkTarget, WebTarget


def registry_for_all_available():
    class Inspector(ToolAvailabilityInspector):
        def inspect(self, definition):
            from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability
            return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                    operational_readiness=OperationalReadiness.UNKNOWN,
                                    reason="test fixture: prerequisites available; readiness unknown")
    return build_default_tool_registry(Inspector())


def test_planner_is_deterministic_uses_registered_compatible_tools_and_has_no_duplicate_operations():
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    context = AssessmentContext("assessment-1", target, ("192.0.2.0/24",))
    planner = DeterministicPlanner(registry_for_all_available())
    first = planner.plan(context, "Analyze authorized network range")
    second = planner.plan(context, "Analyze authorized network range")
    assert first.plan.planning_mode is PlanningMode.DETERMINISTIC
    assert first.plan.to_dict()["steps"] == second.plan.to_dict()["steps"]
    assert first.selected_tool_ids == ("netaddr",)
    assert len({(step.tool_id, step.operation_id) for step in first.plan.steps}) == len(first.plan.steps)
    assert first.plan.steps[0].dependencies == ()
    assert first.plan.steps[0].execution_order == 0
    assert "Timeout metadata is not enforced" in first.plan.steps[0].rationale
    assert first.plan.fingerprint == second.plan.fingerprint
    assert first.plan.plan_id != second.plan.plan_id
    assert first.plan.created_at <= second.plan.created_at  # equal where the clock is coarse, as on Windows


def test_plan_fingerprint_is_independent_of_registry_insertion_order():
    from treatmind_security_engine.registry.service import ToolRegistry
    bindings = list(DEFAULT_TOOL_BINDINGS)
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    context = AssessmentContext("assessment-1", target, ("192.0.2.0/24",))
    first = DeterministicPlanner(registry_for_all_available()).plan(context, "Analyze")
    reversed_registry = ToolRegistry(registry_for_all_available()._availability_inspector)
    for definition, scanner_id in reversed(bindings):
        reversed_registry.register(definition, scanner_id)
    second = DeterministicPlanner(reversed_registry).plan(context, "Analyze")
    assert first.plan.fingerprint == second.plan.fingerprint
    changed = NetworkTarget("192.0.2.9", "network", ["192.0.2.0/24"])
    different = DeterministicPlanner(registry_for_all_available()).plan(
        AssessmentContext("assessment-1", changed, ("192.0.2.0/24",)), "Analyze")
    assert first.plan.fingerprint != different.plan.fingerprint


def test_plan_fingerprint_changes_for_scope_operation_and_dependency_changes():
    from dataclasses import replace
    from treatmind_security_engine.agent.models import AgentPlan, AgentPlanStep
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24", "192.0.2.8/32"])
    context = AssessmentContext("assessment-1", target, tuple(target.authorized_scope))
    base = DeterministicPlanner(registry_for_all_available()).plan(context, "Analyze").plan
    narrowed_scope = replace(base, authorized_scope_ref=("192.0.2.8/32",))
    assert base.fingerprint != narrowed_scope.fingerprint
    changed_operation = replace(base.steps[0], operation_id="analyze_range_alt")
    operation_plan = replace(base, steps=(changed_operation,))
    assert base.fingerprint != operation_plan.fingerprint
    first = AgentPlanStep("step-a", "netaddr", "analyze_range", dependencies=(), execution_order=0)
    second = AgentPlanStep("step-b", "domain", "normalize_domain", dependencies=(), execution_order=1)
    no_dependency = replace(base, steps=(first, second))
    dependent = replace(base, steps=(first, replace(second, dependencies=("step-a",))))
    assert no_dependency.fingerprint != dependent.fingerprint


def test_planner_excludes_restricted_and_target_incompatible_tools_with_reasons():
    target = WebTarget("https://example.test", "web", ["example.test"])
    result = DeterministicPlanner(registry_for_all_available()).plan(
        AssessmentContext("assessment-1", target, ("example.test",)), "Inspect authorized page")
    assert result.selected_tool_ids == ("domain",)
    excluded = {item.tool_id: item.reason_code for item in result.decisions}
    assert excluded["requests"] == "operation_not_enabled"
    assert excluded["beautifulsoup4"] == "operation_not_enabled"
    assert excluded["netaddr"] == "target_incompatible"


def test_planner_excludes_unavailable_tools_and_returns_empty_plan_when_none_available():
    class MissingInspector:
        def inspect(self, definition):
            from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability
            return ToolAvailability(definition.tool_id, ToolAvailabilityState.NOT_INSTALLED,
                                    operational_readiness=OperationalReadiness.UNKNOWN)
    registry = build_default_tool_registry(MissingInspector())
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    result = DeterministicPlanner(registry).plan(AssessmentContext("assessment-1", target, ("192.0.2.0/24",)), "Analyze")
    assert result.plan.steps == ()
    assert result.plan.steps == ()
    assert next(item for item in result.decisions if item.tool_id == "netaddr").reason_code == "tool_unavailable"


def test_planner_does_not_emit_scanner_names_or_shell_commands():
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    result = DeterministicPlanner(registry_for_all_available()).plan(
        AssessmentContext("assessment-1", target, ("192.0.2.0/24",)), "Analyze")
    assert all(step.tool_id in {definition.tool_id for definition, _ in DEFAULT_TOOL_BINDINGS} for step in result.plan.steps)
    assert all("shell" not in step.operation_id for step in result.plan.steps)
