import json

import pytest

from treatmind_security_engine.agent.enums import PlanningMode
from treatmind_security_engine.agent.models import AgentPlan, AgentPlanStep, TargetReference


def test_agent_plan_serialization_is_json_round_trippable():
    plan = AgentPlan("assessment-1", "Check one host", TargetReference("target-1", "network"),
                     ("192.0.2.1",), PlanningMode.LLM,
                     (AgentPlanStep("step-1", "scanner.nmap", "scan.safe", {"profile": "safe"}),))
    assert AgentPlan.from_dict(json.loads(json.dumps(plan.to_dict()))) == plan


@pytest.mark.parametrize("kwargs", [
    {"assessment_id": "bad/id"}, {"objective": " "}, {"planning_mode": "llm"},
])
def test_plan_rejects_invalid_required_fields(kwargs):
    fields = {"assessment_id": "assessment-1", "objective": "Valid objective", "target_ref": TargetReference("target-1", "network"),
              "authorized_scope_ref": ("192.0.2.1",), "planning_mode": PlanningMode.LLM, "steps": ()}
    fields.update(kwargs)
    with pytest.raises((ValueError, TypeError)):
        AgentPlan(**fields)


def test_plan_rejects_naive_and_non_utc_created_at():
    from datetime import datetime, timezone, timedelta
    base = {"assessment_id": "assessment-1", "objective": "Valid", "target_ref": TargetReference("target-1", "network"),
            "authorized_scope_ref": ("192.0.2.1",), "planning_mode": PlanningMode.LLM, "steps": ()}
    with pytest.raises(ValueError, match="timezone-aware"):
        AgentPlan(**base, created_at=datetime(2026, 1, 1))
    with pytest.raises(ValueError, match="UTC"):
        AgentPlan(**base, created_at=datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=2))))
