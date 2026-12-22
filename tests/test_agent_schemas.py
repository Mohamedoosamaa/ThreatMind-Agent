import pytest

from treatmind_security_engine.agent.enums import AgentLifecycleState, PlanningMode
from treatmind_security_engine.agent.models import AgentExecutionConfig, AgentPlan, AgentPlanStep, TargetReference


def make_step(step_id="step-1", order=0, dependencies=(), parameters=None):
    return AgentPlanStep(step_id, "nmap", "safe-scan", parameters or {"profile": "safe"}, dependencies, 30, order, "Check permitted network metadata.", "network_observation")


def make_plan(steps=None):
    return AgentPlan("assessment-1", "Review the authorized host.", TargetReference("target-1", "network"),
                     ("192.0.2.8",), PlanningMode.DETERMINISTIC, tuple(steps or [make_step()]))


def test_agent_plan_round_trip_and_lifecycle_contracts():
    plan = make_plan([make_step("step-a", 0), make_step("step-b", 1, ("step-a",))])
    assert AgentPlan.from_dict(plan.to_dict()) == plan
    assert {item.value for item in AgentLifecycleState} == {
        "PENDING", "PLANNING", "POLICY_BLOCKED", "RUNNING", "COMPLETED", "FAILED",
        "CANCEL_REQUESTED", "CANCELLED", "INTERRUPTED", "AI_PLANNER_UNAVAILABLE",
    }
    assert AgentExecutionConfig().automatic_safe_execution is True


@pytest.mark.parametrize("kwargs", [
    {"step_id": "bad/id"}, {"step_id": "step-1", "timeout_seconds": 0},
    {"step_id": "step-1", "timeout_seconds": -1}, {"step_id": "step-1", "timeout_seconds": True},
])
def test_plan_step_rejects_invalid_identifier_and_timeout(kwargs):
    with pytest.raises((ValueError, TypeError)):
        AgentPlanStep(**{"step_id": "step-1", "tool_id": "nmap", "operation_id": "safe-scan", **kwargs})


def test_plan_rejects_duplicate_ids_unknown_dependencies_and_cycles():
    with pytest.raises(ValueError, match="unique"):
        make_plan([make_step("same", 0), make_step("same", 1)])
    with pytest.raises(ValueError, match="unknown dependency"):
        make_plan([make_step("step-a", 0, ("missing",))])
    with pytest.raises(ValueError, match="cycle"):
        make_plan([make_step("step-a", 0, ("step-b",)), make_step("step-b", 1, ("step-a",))])


def test_plan_limits_order_and_scope_immutability():
    with pytest.raises(ValueError, match="at most"):
        make_plan([make_step(f"step-{index}", index) for index in range(65)])
    with pytest.raises(ValueError, match="ordered"):
        make_plan([make_step("later", 1), make_step("earlier", 0)])
    with pytest.raises(ValueError, match="authorized scope"):
        make_step(parameters={"authorized_scope": ["0.0.0.0/0"]})
    with pytest.raises(ValueError, match="authorized scope"):
        make_step(parameters={"options": [{"nested": {"authorized_scope": ["0.0.0.0/0"]}}]})
    with pytest.raises(ValueError, match="authorized scope"):
        make_step(parameters={"settings": {"target-scope": ["0.0.0.0/0"]}})
    step = make_step(parameters={"options": {"ports": [80, 443]}})
    with pytest.raises(TypeError):
        step.parameters["new"] = 1

