from threading import Event
from threading import Thread
import json
from urllib.request import Request, urlopen
import pytest

from _sample_tokens import sample_token

from treatmind_security_engine.agent.dashboard_control import RuntimeDashboardController
from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, AgentRuntime, EventBus, SQLiteAssessmentRepository
from treatmind_security_engine.agent.web_dashboard import create_dashboard_server
import treatmind_security_engine.agent.web_dashboard as web_dashboard
import treatmind_security_engine.agent.engine_adapter as engine_adapter_module
from treatmind_security_engine.core.result import AssessmentResult, ExecutionStatus, ToolExecution
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.policy.engine import ExecutionPolicyConfig
from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability, ToolAvailabilityState
from treatmind_security_engine.registry.service import build_default_tool_registry


class AvailableInspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN)


class RecordingEngine(SecurityEngine):
    def __init__(self, entered=None, release=None):
        self.calls = []
        self.entered = entered
        self.release = release

    def run_assessment(self, target, scope=None, scanners=None):
        self.calls.append(tuple(scanners or ()))
        if self.entered:
            self.entered.set()
        if self.release:
            self.release.wait(5)
        return AssessmentResult(target.target_id, list(target.authorized_scope), [ToolExecution(name, ExecutionStatus.COMPLETED) for name in scanners or ()])


def _runtime(path, engine):
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    bus = EventBus(repository, recover_on_startup=False)
    lifecycle = AssessmentLifecycleManager(bus)
    registry = build_default_tool_registry(AvailableInspector())
    planner = DeterministicPlanner(registry)
    runtime = AgentRuntime(lifecycle, planner, EngineAdapter(registry, engine))
    return repository, runtime


def _request(**overrides):
    value = {"target_type": "network", "identifier": "192.0.2.8",
             "authorized_scope": ["192.0.2.0/24"], "objective": "Inventory authorized network"}
    value.update(overrides)
    return value


def test_dashboard_startup_shares_one_policy_config_with_independent_evaluators(tmp_path, monkeypatch):
    captured = {}

    def planner_builder(registry, environ=None, *, execution_policy=None):
        captured["planner_policy"] = execution_policy
        captured["planner"] = DeterministicPlanner(registry, execution_policy=execution_policy)
        return captured["planner"]

    real_adapter = engine_adapter_module.EngineAdapter

    def adapter_builder(registry, engine=None, execution_policy=None):
        captured["adapter_policy"] = execution_policy
        captured["adapter"] = real_adapter(registry, engine, execution_policy)
        return captured["adapter"]

    class Controller:
        def __init__(self, runtime, *, report_output_dir, maximum_active_assessments):
            captured["runtime"] = runtime

        def close(self):
            pass

    class Server:
        server_port = 0

        def serve_forever(self):
            raise KeyboardInterrupt

        def server_close(self):
            pass

    monkeypatch.setattr(web_dashboard, "build_planner_from_environment", planner_builder)
    monkeypatch.setattr(engine_adapter_module, "EngineAdapter", adapter_builder)
    import treatmind_security_engine.agent.dashboard_control as dashboard_control
    monkeypatch.setattr(dashboard_control, "RuntimeDashboardController", Controller)
    monkeypatch.setattr(web_dashboard, "create_dashboard_server", lambda *args, **kwargs: Server())
    monkeypatch.setenv("TREATMIND_DASHBOARD_TOKEN", sample_token("policy"))

    result = web_dashboard.main([
        "--database", str(tmp_path / "dashboard-policy.db"),
        "--report-directory", str(tmp_path / "reports"),
        "--confirm-local-filesystem",
    ])

    assert result == 0
    assert isinstance(captured["planner_policy"], ExecutionPolicyConfig)
    assert captured["planner_policy"] is captured["adapter_policy"]
    assert captured["planner"].policy_engine.execution_policy is captured["planner_policy"]
    assert captured["adapter"].policy_engine.execution_policy is captured["planner_policy"]
    assert captured["planner"].policy_engine is not captured["adapter"].policy_engine


def test_control_service_runs_only_through_runtime_adapter_and_closes_cleanly(tmp_path):
    engine = RecordingEngine()
    repository, runtime = _runtime(tmp_path / "control.db", engine)
    controller = RuntimeDashboardController(runtime, report_output_dir=tmp_path / "reports")
    assessment_id = controller.start(_request())
    outcome = controller.wait(assessment_id, timeout_seconds=5)
    assert outcome.record.state is AssessmentState.COMPLETED
    assert engine.calls
    with pytest.raises(ValueError):
        controller.start(_request(extra_tool="shell"))
    controller.close()
    with pytest.raises(RuntimeError, match="shutting down"):
        controller.start(_request())
    repository.close()


def test_control_service_cancellation_is_cooperative_and_new_scope_is_validated(tmp_path):
    entered, release = Event(), Event()
    engine = RecordingEngine(entered, release)
    repository, runtime = _runtime(tmp_path / "control-cancel.db", engine)
    controller = RuntimeDashboardController(runtime)
    assessment_id = controller.start(_request())
    assert entered.wait(2)
    assert controller.cancel(assessment_id)
    release.set()
    outcome = controller.wait(assessment_id, timeout_seconds=5)
    assert outcome.record.state is AssessmentState.CANCELLED
    assert len(engine.calls) == 1
    with pytest.raises(ValueError):
        controller.start(_request(authorized_scope=["198.51.100.0/24"]))
    controller.close()
    repository.close()


def test_authenticated_http_control_starts_only_through_injected_runtime(tmp_path):
    engine = RecordingEngine()
    database = tmp_path / "http-control.db"
    repository, runtime = _runtime(database, engine)
    controller = RuntimeDashboardController(runtime, report_output_dir=tmp_path / "reports")
    token = sample_token("C")
    server = create_dashboard_server(database, port=0, access_token=token,
                                     local_filesystem_confirmed=True, control_service=controller)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        request = Request(
            f"http://127.0.0.1:{server.server_port}/api/assessments",
            data=json.dumps(_request()).encode("utf-8"),
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        with urlopen(request, timeout=5) as response:
            created = json.loads(response.read().decode("utf-8"))
            assert response.status == 202
        result = controller.wait(created["assessment_id"], timeout_seconds=5)
        assert result.record.state is AssessmentState.COMPLETED
        assert len(engine.calls) == 1
        report_request = Request(
            f"http://127.0.0.1:{server.server_port}/api/assessments/{created['assessment_id']}/report",
            data=json.dumps({"format": "json"}).encode("utf-8"),
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        with urlopen(report_request, timeout=5) as response:
            report_created = json.loads(response.read().decode("utf-8"))
            assert response.status == 201
        download = Request(
            f"http://127.0.0.1:{server.server_port}/api/assessments/{created['assessment_id']}/report?format=json",
            headers={"Authorization": "Bearer " + token},
        )
        with urlopen(download, timeout=5) as response:
            report = json.loads(response.read().decode("utf-8"))
        assert report["metadata"]["assessment_id"] == created["assessment_id"]
        controller.close()
        restarted_controller = RuntimeDashboardController(runtime, report_output_dir=tmp_path / "reports")
        report_type, report_bytes = restarted_controller.report_bytes(created["assessment_id"], "json")
        assert report_type == "application/json"
        assert json.loads(report_bytes.decode("utf-8"))["metadata"]["assessment_id"] == created["assessment_id"]
        report_file = tmp_path / "reports" / created["assessment_id"] / report_created["file_name"]
        report_file.write_text("tampered", encoding="utf-8")
        with pytest.raises(RuntimeError, match="integrity"):
            restarted_controller.report_bytes(created["assessment_id"], "json")
        restarted_controller.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        repository.close()
def test_dashboard_refuses_control_runtime_bound_to_different_database(tmp_path):
    engine = RecordingEngine()
    database = tmp_path / "runtime.db"
    repository, runtime = _runtime(database, engine)
    other_repository = SQLiteAssessmentRepository(tmp_path / "reader.db", local_filesystem_confirmed=True)
    other_repository.close()
    controller = RuntimeDashboardController(runtime)
    with pytest.raises(ValueError, match="same database"):
        create_dashboard_server(tmp_path / "reader.db", port=0, access_token=sample_token("M"),
                                local_filesystem_confirmed=True, control_service=controller)
    controller.close()
    repository.close()
