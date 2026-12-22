from __future__ import annotations

from pathlib import Path

import pytest

from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.enums import PlanningMode
from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.provider_planner import LLMPlanner
from treatmind_security_engine.agent.providers import PlanProposal, PlannerUnavailableError
from treatmind_security_engine.agent.runtime import (
    AgentRuntime, AssessmentLifecycleManager, AssessmentState, EventBus,
    SQLiteAssessmentRepository,
)
from treatmind_security_engine.core.result import AssessmentResult
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.events.models import EventType
from treatmind_security_engine.policy.engine import AssessmentContext
from treatmind_security_engine.registry.models import (
    OperationalReadiness, ToolAvailability, ToolAvailabilityState,
)
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import NetworkTarget


class AvailableInspector:
    def inspect(self, definition):
        return ToolAvailability(
            definition.tool_id, ToolAvailabilityState.AVAILABLE,
            operational_readiness=OperationalReadiness.UNKNOWN,
        )


class RecordingEngine(SecurityEngine):
    def __init__(self):
        self.calls = []

    def run_assessment(self, target, scope=None, scanners=None):
        self.calls.append((target, scope, scanners))
        return AssessmentResult(target.target_id, list(target.authorized_scope))


def make_context(registry):
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    return AssessmentContext("assessment-provider", target, tuple(target.authorized_scope))


def test_provider_selects_only_deterministic_policy_candidates_and_cannot_change_scope():
    registry = build_default_tool_registry(AvailableInspector())
    deterministic = DeterministicPlanner(registry)
    context = make_context(registry)
    baseline = deterministic.plan(context, "Analyze the authorized range")
    assert baseline.plan.steps

    class Provider:
        def propose(self, request):
            assert request.assessment_id == context.assessment_id
            assert request.target_ref == TargetReference(context.target.target_id, context.target.target_type)
            assert request.authorized_scope_ref == tuple(context.authorized_scope)
            assert not hasattr(request, "target")
            assert all(item.tool_id != "requests" or item.operation_id != "inspect_http"
                       for item in request.candidates)
            selected = request.candidates[0]
            return PlanProposal((selected.step_id,), ((selected.step_id, "Relevant to the request."),))

    result = LLMPlanner(registry, Provider()).plan(context, "Analyze the authorized range")
    assert result.planning_source is PlanningMode.LLM
    assert result.plan.planning_mode is PlanningMode.LLM
    assert result.plan.target_ref == baseline.plan.target_ref
    assert result.plan.authorized_scope_ref == baseline.plan.authorized_scope_ref
    assert len(result.plan.steps) == 1
    assert (result.plan.steps[0].tool_id, result.plan.steps[0].operation_id) == (
        baseline.plan.steps[0].tool_id, baseline.plan.steps[0].operation_id,
    )
    assert result.fallback_reason_code is None


@pytest.mark.parametrize("provider,reason", [
    (None, "provider_unavailable"),
    ("raises", "provider_error"),
    ("unknown-step", "invalid_provider_proposal"),
])
def test_unavailable_or_invalid_provider_uses_labeled_deterministic_fallback(provider, reason):
    registry = build_default_tool_registry(AvailableInspector())
    context = make_context(registry)

    class Provider:
        def propose(self, request):
            if provider == "raises":
                raise RuntimeError("credential token=must-not-be-persisted")
            return PlanProposal(("provider-invented-step",))

    adapter = Provider() if provider in {"raises", "unknown-step"} else None
    result = LLMPlanner(registry, adapter, fallback_enabled=True).plan(context, "Analyze")
    deterministic = DeterministicPlanner(registry).plan(context, "Analyze")
    assert result.planning_source is PlanningMode.DETERMINISTIC
    assert result.plan.fingerprint == deterministic.plan.fingerprint
    assert result.fallback_reason_code == reason


def test_disabled_fallback_fails_closed_with_safe_runtime_event(tmp_path: Path):
    registry = build_default_tool_registry(AvailableInspector())
    planner = LLMPlanner(registry, provider=None, fallback_enabled=False)
    engine = RecordingEngine()
    repository = SQLiteAssessmentRepository(tmp_path / "provider-unavailable.db", local_filesystem_confirmed=True)
    bus = EventBus(repository)
    lifecycle = AssessmentLifecycleManager(bus)
    runtime = AgentRuntime(lifecycle, planner, EngineAdapter(registry, engine))

    with pytest.raises(PlannerUnavailableError):
        runtime.prepare(NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"]),
                        "Analyze", "assessment-no-fallback")

    record = repository.get_assessment("assessment-no-fallback")
    events = bus.replay(record.assessment_id)
    unavailable = [event for event in events if event.event_type is EventType.AI_PLANNER_UNAVAILABLE]
    assert record.state is AssessmentState.FAILED
    assert len(unavailable) == 1
    assert unavailable[0].payload == {"reason_code": "provider_unavailable", "fallback_used": False}
    assert "must-not-be-persisted" not in str(events)
    assert engine.calls == []
    repository.close()


def test_runtime_persists_provider_plan_and_records_configured_fallback(tmp_path: Path):
    registry = build_default_tool_registry(AvailableInspector())

    class SelectFirstProvider:
        def propose(self, request):
            return PlanProposal((request.candidates[0].step_id,))

    provider_repository = SQLiteAssessmentRepository(tmp_path / "provider-plan.db", local_filesystem_confirmed=True)
    provider_bus = EventBus(provider_repository)
    provider_lifecycle = AssessmentLifecycleManager(provider_bus)
    provider_runtime = AgentRuntime(
        provider_lifecycle, LLMPlanner(registry, SelectFirstProvider()),
        EngineAdapter(registry, RecordingEngine()),
    )
    prepared = provider_runtime.prepare(
        NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"]),
        "Analyze", "assessment-provider-plan",
    )
    persisted = provider_repository.get_plan(prepared.record.assessment_id)
    assert persisted is not None and persisted.planning_mode is PlanningMode.LLM
    assert provider_repository.get_assessment(prepared.record.assessment_id).state is AssessmentState.READY
    assert not [event for event in provider_bus.replay(prepared.record.assessment_id)
                if event.event_type is EventType.AI_PLANNER_UNAVAILABLE]
    provider_repository.close()

    fallback_repository = SQLiteAssessmentRepository(tmp_path / "provider-fallback.db", local_filesystem_confirmed=True)
    fallback_bus = EventBus(fallback_repository)
    fallback_lifecycle = AssessmentLifecycleManager(fallback_bus)
    fallback_runtime = AgentRuntime(
        fallback_lifecycle, LLMPlanner(registry, provider=None, fallback_enabled=True),
        EngineAdapter(registry, RecordingEngine()),
    )
    fallback = fallback_runtime.prepare(
        NetworkTarget("192.0.2.9", "network", ["192.0.2.0/24"]),
        "Analyze", "assessment-provider-fallback",
    )
    saved = fallback_repository.get_plan(fallback.record.assessment_id)
    events = fallback_bus.replay(fallback.record.assessment_id)
    unavailable = [event for event in events if event.event_type is EventType.AI_PLANNER_UNAVAILABLE]
    assert saved is not None and saved.planning_mode is PlanningMode.DETERMINISTIC
    assert len(unavailable) == 1
    assert unavailable[0].payload == {"reason_code": "provider_unavailable", "fallback_used": True}
    fallback_repository.close()


def test_provider_cannot_add_scope_or_unregistered_operations():
    with pytest.raises(ValueError, match="schema"):
        PlanProposal.from_dict({
            "selected_step_ids": ["step-1"],
            "rationales": [],
            "authorized_scope_ref": ["0.0.0.0/0"],
        })
    with pytest.raises(ValueError, match="duplicates"):
        PlanProposal(("step-1", "step-1"))
    with pytest.raises(ValueError, match="secret"):
        PlanProposal.from_dict({
            "selected_step_ids": ["step-1"],
            "rationales": [{"step_id": "step-1", "rationale": "api_key=private"}],
        })
