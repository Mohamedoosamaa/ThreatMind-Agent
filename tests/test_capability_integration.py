"""End-to-end: capability-aware planning, persisted events, synthetic execution, and dashboard APIs."""
import json
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from _sample_tokens import sample_token

from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.provider_planner import LLMPlanner
from treatmind_security_engine.agent.runtime import (
    AgentRuntime, AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository,
)
from treatmind_security_engine.agent.web_dashboard import create_dashboard_server
from treatmind_security_engine.core.result import AssessmentResult, ExecutionStatus, ToolExecution
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.events.models import EventType
from treatmind_security_engine.policy.engine import ExecutionPolicyConfig
from treatmind_security_engine.registry.availability import AvailabilityProbe, ToolAvailabilityInspector
from treatmind_security_engine.registry.capabilities import CapabilityService
from treatmind_security_engine.registry.models import (
    OperationalReadiness, ToolAvailability, ToolAvailabilityState,
)
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import WebTarget

HTTP_POLICY = ExecutionPolicyConfig((("requests", "inspect_http"), ("httpx", "inspect_http")))
SECRET = "integration-secret-value-must-never-leak"
TOKEN = sample_token("D")


class ScriptedInspector:
    def __init__(self, **states):
        self.states = states

    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, self.states.get(definition.tool_id, ToolAvailabilityState.AVAILABLE),
                                operational_readiness=OperationalReadiness.UNKNOWN, reason="synthetic")


class RecordingEngine(SecurityEngine):
    """Synthetic engine: records calls, never touches the network."""

    def __init__(self, status=ExecutionStatus.COMPLETED, raises=False):
        self.calls = []
        self.status = status
        self.raises = raises

    def run_assessment(self, target, scope=None, scanners=None):
        self.calls.append(tuple(scanners))
        if self.raises:
            raise TimeoutError("engine timed out mid-scan")
        result = AssessmentResult(target.target_id, list(target.authorized_scope))
        result.executions = [ToolExecution(name, self.status, "synthetic") for name in scanners]
        return result


def build_runtime(path, engine, inspector=None, planner_factory=None):
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    bus = EventBus(repository)
    lifecycle = AssessmentLifecycleManager(bus)
    registry = build_default_tool_registry(inspector or ScriptedInspector(requests=ToolAvailabilityState.NOT_INSTALLED))
    planner = (planner_factory or (lambda reg: DeterministicPlanner(reg, execution_policy=HTTP_POLICY)))(registry)
    runtime = AgentRuntime(lifecycle, planner, EngineAdapter(registry, engine, HTTP_POLICY))
    return repository, bus, runtime, registry


def web_target():
    return WebTarget("https://app.example.test", "web", ["app.example.test"])


def kinds(bus, assessment_id):
    return [event.event_type for event in bus.replay(assessment_id)]


def test_full_flow_persists_capability_fallback_and_coverage_before_completion(tmp_path):
    engine = RecordingEngine()
    repository, bus, runtime, _ = build_runtime(tmp_path / "flow.db", engine)
    target = web_target()
    prepared = runtime.prepare(target, "Inspect HTTP metadata", "assessment-flow")
    events = bus.replay("assessment-flow")
    types = [event.event_type for event in events]
    # Existing ordering contract is preserved: the plan is the first event after PLANNING.
    assert types[:5] == [EventType.ASSESSMENT_CREATED, EventType.ASSESSMENT_VALIDATING, EventType.TARGET_VALIDATED,
                         EventType.ASSESSMENT_PLANNING, EventType.PLAN_CREATED]
    ready_index = types.index(EventType.ASSESSMENT_READY)
    for required in (EventType.PLANNING_SOURCE, EventType.CAPABILITY_INSPECTED, EventType.CAPABILITY_UNAVAILABLE,
                     EventType.TOOL_FALLBACK_SELECTED, EventType.COVERAGE_REPORTED):
        assert types.index(required) < ready_index
    by_type = {event.event_type: event for event in events}
    assert by_type[EventType.PLANNING_SOURCE].payload["planning_source"] == "deterministic"
    assert by_type[EventType.PLANNING_SOURCE].payload["provider_assisted"] is False
    assert by_type[EventType.CAPABILITY_UNAVAILABLE].tool_id == "requests"
    selected = by_type[EventType.TOOL_FALLBACK_SELECTED].payload
    assert (selected["original_tool_id"], selected["selected_tool_id"], selected["policy_result"]) == (
        "requests", "httpx", "ALLOW")
    assert selected["target_id"] == target.target_id

    run = runtime.execute("assessment-flow", target, prepared.plan)
    assert run.record.state is AssessmentState.COMPLETED
    assert ("httpx",) in engine.calls and ("requests",) not in engine.calls
    types = kinds(bus, "assessment-flow")
    executed = [event for event in bus.replay("assessment-flow")
                if event.event_type is EventType.COVERAGE_REPORTED and event.payload["phase"] == "executed"]
    assert len(executed) == 1
    assert types.index(EventType.COVERAGE_REPORTED, types.index(EventType.ASSESSMENT_STARTED)) < types.index(
        EventType.ASSESSMENT_COMPLETED)
    items = {item["tool_id"]: item for item in executed[0].payload["items"]}
    assert items["requests"]["status"] == "REPLACED_BY_FALLBACK" and items["requests"]["execution"] == "COMPLETED"
    assert items["httpx"]["execution"] == "COMPLETED"
    repository.close()


@pytest.mark.parametrize("engine", [RecordingEngine(ExecutionStatus.FAILED), RecordingEngine(raises=True)])
def test_uncertain_scanner_failure_is_recorded_and_never_retried_or_replaced(tmp_path, engine):
    inspector = ScriptedInspector()  # requests and httpx both available
    repository, bus, runtime, _ = build_runtime(tmp_path / "uncertain.db", engine, inspector)
    target = web_target()
    prepared = runtime.prepare(target, "Inspect", "assessment-uncertain")
    run = runtime.execute("assessment-uncertain", target, prepared.plan)
    assert run.record.state is AssessmentState.FAILED
    # Every planned tool runs once, also after the failure of another one. None is tried again, and no substitute is chosen.
    assert sorted(engine.calls) == sorted((step.tool_id,) for step in prepared.plan.steps) and len(set(engine.calls)) == len(engine.calls)
    events = bus.replay("assessment-uncertain")
    started = next(index for index, event in enumerate(events) if event.event_type is EventType.ASSESSMENT_STARTED)
    after = events[started:]
    assert not [event for event in after if event.event_type in (
        EventType.TOOL_FALLBACK_SELECTED, EventType.TOOL_FALLBACK_REJECTED)]
    failure = next(event for event in after if event.event_type is EventType.TOOL_FAILED)
    assert failure.payload["outcome_certainty"] == "uncertain"
    assert failure.payload["automatic_retry"] is False
    assert failure.payload["recovery"] == "operator_review_required"
    assert [event.event_type for event in after].count(EventType.TOOL_STARTED) == len(prepared.plan.steps)
    executed = [event for event in after if event.event_type is EventType.COVERAGE_REPORTED]
    assert executed and executed[-1].payload["reduced"] is True
    repository.close()


def test_provider_fallback_and_planning_source_are_persisted(tmp_path):
    def llm(registry):
        return LLMPlanner(registry, None, execution_policy=HTTP_POLICY)

    repository, bus, runtime, _ = build_runtime(tmp_path / "provider.db", RecordingEngine(), planner_factory=llm)
    runtime.prepare(web_target(), "Inspect", "assessment-provider")
    events = bus.replay("assessment-provider")
    unavailable = [event for event in events if event.event_type is EventType.AI_PLANNER_UNAVAILABLE]
    assert unavailable[0].payload == {"reason_code": "provider_unavailable", "fallback_used": True}
    source = next(event for event in events if event.event_type is EventType.PLANNING_SOURCE).payload
    assert source["planning_source"] == "deterministic" and source["provider_assisted"] is False
    assert source["provider_configured"] is False and source["provider_fallback_used"] is True
    assert source["fallback_reason_code"] == "provider_unavailable"
    assert repository.get_plan("assessment-provider").planning_mode.value == "deterministic"
    repository.close()


def _get(base, path, token=TOKEN):
    with urlopen(Request(base + path, headers={"Authorization": "Bearer " + token}), timeout=5) as response:
        return response.status, response.read().decode("utf-8")


def _post(base, path, body):
    request = Request(base + path, data=json.dumps(body).encode(), method="POST",
                      headers={"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"})
    with urlopen(request, timeout=5) as response:
        return response.status, response.read().decode("utf-8")


def test_dashboard_capability_fallback_and_coverage_apis_use_persisted_backend_state(tmp_path, monkeypatch):
    repository, bus, runtime, _ = build_runtime(tmp_path / "dash.db", RecordingEngine())
    target = web_target()
    prepared = runtime.prepare(target, "Inspect", "assessment-dash")
    runtime.execute("assessment-dash", target, prepared.plan)
    repository.close()

    monkeypatch.setenv("TREATMIND_SYNTH_DASH_AUTH", SECRET)
    probes = {"requests": AvailabilityProbe(("treatmind_missing_pkg_for_test",), privileges=()),
              "httpx": AvailabilityProbe(("json",), credentials=("TREATMIND_SYNTH_DASH_AUTH",), privileges=())}
    live = CapabilityService(build_default_tool_registry(ToolAvailabilityInspector(probes, cache_ttl_seconds=30)))
    server = create_dashboard_server(tmp_path / "dash.db", port=0, access_token=TOKEN,
                                     local_filesystem_confirmed=True, capability_service=live)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with pytest.raises(HTTPError) as unauthorized:
            urlopen(base + "/api/capabilities", timeout=5)
        assert unauthorized.value.code == 401
        with pytest.raises(HTTPError) as wrong:
            _get(base, "/api/capabilities", token="X" * 40)
        assert wrong.value.code == 401

        status, body = _get(base, "/api/capabilities")
        payload = json.loads(body)
        expected_tool_ids = {"beautifulsoup4", "dns", "domain", "dpkt", "httpx", "netaddr",
                             "netifaces", "nmap", "passlib", "pefile", "requests"}
        assert status == 200 and payload["overview"]["total"] == len(expected_tool_ids)
        items = {item["tool_id"]: item for item in payload["items"]}
        assert set(items) == expected_tool_ids
        assert items["requests"]["status"] == "UNAVAILABLE"
        assert items["requests"]["missing_dependencies"] == ["treatmind_missing_pkg_for_test"]
        assert items["httpx"]["status"] == "UNVERIFIED" and items["httpx"]["auth_configured"] is True
        assert sum(payload["overview"][key] for key in ("available", "unverified", "misconfigured",
                                                        "unavailable", "unknown")) == len(expected_tool_ids)
        assert SECRET not in body and "TREATMIND_SYNTH_DASH_AUTH" not in body

        status, body = _get(base, "/api/capabilities/httpx")
        assert json.loads(body)["supported_operations"] == ["inspect_http"]
        with pytest.raises(HTTPError) as unknown:
            _get(base, "/api/capabilities/not-registered")
        assert unknown.value.code == 404

        status, body = _post(base, "/api/capabilities/refresh", {"verify": True})
        refreshed = {item["tool_id"]: item for item in json.loads(body)["items"]}
        assert status == 200 and refreshed["netaddr"]["verification"] != "NOT_PERFORMED"
        with pytest.raises(HTTPError) as bad_refresh:
            _post(base, "/api/capabilities/refresh", {"verify": "yes", "extra": 1})
        assert bad_refresh.value.code == 400

        planning = json.loads(_get(base, "/api/assessments/assessment-dash/planning")[1])
        assert planning["planning_source"] == "deterministic"
        assert planning["recorded_source"]["provider_assisted"] is False
        fallbacks = json.loads(_get(base, "/api/assessments/assessment-dash/fallbacks")[1])
        assert fallbacks["tool_fallbacks"][0]["selected_tool_id"] == "httpx"
        coverage = json.loads(_get(base, "/api/assessments/assessment-dash/coverage")[1])
        assert coverage["recorded"] and coverage["executed"]["phase"] == "executed"
        assert coverage["planned"]["requested_count"] == 4

        page = _get(base, "/capabilities")[1]
        assert "Capability details" in page and "Unverified" in page and SECRET not in page
        detail = _get(base, "/assessment/assessment-dash")[1]
        assert "Deterministic planning" in detail and "Tool fallback decisions" in detail
        assert "REPLACED_BY_FALLBACK" in detail and "assessment.created" in detail
        with pytest.raises(HTTPError) as missing:
            _get(base, "/api/assessments/missing-assessment/coverage")
        assert missing.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_reports_unconfigured_capability_service_and_empty_states(tmp_path):
    repository = SQLiteAssessmentRepository(tmp_path / "empty.db", local_filesystem_confirmed=True)
    lifecycle = AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False))
    from treatmind_security_engine.agent.models import TargetReference
    lifecycle.create(TargetReference("legacy-target", "network"), "assessment-legacy")
    repository.close()
    server = create_dashboard_server(tmp_path / "empty.db", port=0, access_token=TOKEN,
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    try:
        with pytest.raises(HTTPError) as unconfigured:
            _get(base, "/api/capabilities")
        assert unconfigured.value.code == 503
        with pytest.raises(HTTPError) as refresh:
            _post(base, "/api/capabilities/refresh", {})
        assert refresh.value.code == 503
        assert "not configured" in _get(base, "/capabilities")[1]
        coverage = json.loads(_get(base, "/api/assessments/assessment-legacy/coverage")[1])
        assert coverage == {"assessment_id": "assessment-legacy", "recorded": False, "planned": None, "executed": None}
        detail = _get(base, "/assessment/assessment-legacy")[1]
        assert "Coverage was not recorded" in detail and "No tool fallback decisions" in detail
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
