"""Phase 26 (P1-05): scanner deadlines are enforced by process isolation."""
from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

import treatmind_security_engine.agent.engine_adapter as engine_adapter_module
from treatmind_security_engine.agent.engine_adapter import EngineAdapter, ToolSelection
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.runtime import (
    AgentRuntime, AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository,
)
from treatmind_security_engine.core import BaseScanner, PluginManager
from treatmind_security_engine.core.isolation import ScannerDeadline, run_scan_isolated
from treatmind_security_engine.core.result import AssessmentResult, ExecutionStatus, Finding, ToolExecution
from treatmind_security_engine.engine import EngineConfig, SecurityEngine
from treatmind_security_engine.events.models import EventType
from treatmind_security_engine.policy.engine import (
    AssessmentContext, ExecutionConstraints, ExecutionPolicyConfig,
)
from treatmind_security_engine.policy.models import PolicyDecisionType
from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability, ToolAvailabilityState
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import WebTarget

HTTP_POLICY = ExecutionPolicyConfig((("requests", "inspect_http"),))


def web_target():
    return WebTarget("https://app.example.test", "web", ["app.example.test"])


def gone(pid, wait=5.0):
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        try:
            with open(f"/proc/{pid}/stat") as handle:
                if handle.read().split(")")[-1].split()[0] == "Z":
                    return True
        except OSError:
            return True
        time.sleep(0.05)
    return False


class HungScanner(BaseScanner):
    name = "requests"
    supported_target_types = {"web"}
    pid_file = None

    def run_scan(self):
        if self.pid_file:
            helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
            with open(self.pid_file, "w") as handle:
                handle.write(f"{os.getpid()} {helper.pid}")
        time.sleep(60)
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, "never reached")


class CountingHungScanner(HungScanner):
    def run_scan(self):
        counter_file = os.environ.get("TREATMIND_TEST_COUNTER")
        if counter_file:
            with open(counter_file, "a") as handle:
                handle.write("x")
        return super().run_scan()


class QuickScanner(BaseScanner):
    name = "requests"
    supported_target_types = {"web"}

    def run_scan(self):
        finding = Finding("Synthetic", "isolated finding", self.target.target_id, self.name)
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, "ok", [finding], 0.01, {"k": "v"})


class RaisingScanner(QuickScanner):
    def run_scan(self):
        raise RuntimeError("scanner exploded")


class CrashingScanner(QuickScanner):
    def run_scan(self):
        os._exit(3)


def initialized(cls, **attrs):
    scanner = cls()
    for key, value in attrs.items():
        setattr(scanner, key, value)
    scanner.initialize(web_target())
    return scanner


@pytest.mark.skipif(os.name == "nt", reason="POSIX process-group termination is covered on POSIX")
def test_hung_scanner_and_its_helper_process_are_terminated(tmp_path):
    pid_file = tmp_path / "pids"
    started = time.monotonic()
    result = run_scan_isolated(initialized(HungScanner, pid_file=str(pid_file)), ScannerDeadline(1.0, 1.0))
    elapsed = time.monotonic() - started
    assert elapsed < 6
    assert result.status is ExecutionStatus.FAILED
    assert result.details["timed_out"] is True and result.details["timeout_enforced"] is True
    assert result.details["outcome_certainty"] == "uncertain" and result.details["automatic_retry"] is False
    assert result.details["termination"] in {"terminated", "killed"}
    child_pid, helper_pid = map(int, pid_file.read_text().split())
    assert gone(child_pid) and gone(helper_pid)


def test_completed_scan_returns_its_result_from_the_isolated_process():
    result = run_scan_isolated(initialized(QuickScanner), ScannerDeadline(10))
    assert result.status is ExecutionStatus.COMPLETED and result.findings[0].description == "isolated finding"
    assert result.details["k"] == "v" and result.details["timeout_enforced"] is True
    assert result.details["timed_out"] is False


def test_exception_and_crash_are_reported_as_uncertain_failures():
    raised = run_scan_isolated(initialized(RaisingScanner), ScannerDeadline(10))
    assert raised.status is ExecutionStatus.FAILED and "scanner exploded" in raised.message
    assert raised.details["outcome_certainty"] == "uncertain"
    crashed = run_scan_isolated(initialized(CrashingScanner), ScannerDeadline(10))
    assert crashed.status is ExecutionStatus.FAILED and crashed.details["exit_code"] == 3


def test_spawn_isolation_runs_picklable_scanners_and_refuses_others():
    result = run_scan_isolated(initialized(QuickScanner), ScannerDeadline(30), start_method="spawn")
    assert result.status is ExecutionStatus.COMPLETED and result.details["isolation"] == "spawn"
    scanner = initialized(QuickScanner)
    scanner.unpicklable = lambda: None
    refused = run_scan_isolated(scanner, ScannerDeadline(30), start_method="spawn")
    assert refused.status is ExecutionStatus.NOT_SUPPORTED
    assert refused.details["outcome_certainty"] == "not_started"


class WindowsTreeHungScanner(BaseScanner):
    name = "requests"
    supported_target_types = {"web"}
    pid_file = None

    def run_scan(self):
        helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        with open(self.pid_file, "w") as handle:
            handle.write(f"{os.getpid()} {helper.pid}")
        time.sleep(120)
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, "unreachable")


class WindowsMarkerScanner(BaseScanner):
    name = "requests"
    supported_target_types = {"web"}
    marker_file = None

    def run_scan(self):
        with open(self.marker_file, "w") as handle:
            handle.write("scanner code ran")
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, "ran")


def _windows_process_exited(pid: int, timeout_seconds: float = 5.0) -> bool:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel32.CloseHandle.restype = wintypes.BOOL
    handle = kernel32.OpenProcess(0x00100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED_INFORMATION
    if not handle:
        return ctypes.get_last_error() == 87  # ERROR_INVALID_PARAMETER: process ID no longer exists
    try:
        return kernel32.WaitForSingleObject(handle, int(timeout_seconds * 1000)) == 0
    finally:
        kernel32.CloseHandle(handle)


def _track_windows_jobs(monkeypatch):
    from treatmind_security_engine.core import isolation

    jobs = []
    original_init = isolation._WindowsJobObject.__init__

    def capture_job(self):
        original_init(self)
        jobs.append(self)

    monkeypatch.setattr(isolation._WindowsJobObject, "__init__", capture_job)
    return isolation, jobs


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object containment")
def test_windows_job_timeout_stops_scanner_child_and_grandchild(tmp_path, monkeypatch):
    isolation, jobs = _track_windows_jobs(monkeypatch)
    pid_file = tmp_path / "windows-process-tree-pids"
    scanner = WindowsTreeHungScanner()
    scanner.pid_file = str(pid_file)

    result = run_scan_isolated(scanner, ScannerDeadline(5.0, 2.0), start_method="spawn")

    assert result.status is ExecutionStatus.FAILED
    assert result.details["timed_out"] is True
    assert result.details["timeout_enforced"] is True
    assert result.details["termination"] == "job_terminated"
    child_pid, grandchild_pid = map(int, pid_file.read_text().split())
    assert _windows_process_exited(child_pid)
    assert _windows_process_exited(grandchild_pid)
    assert len(jobs) == 1 and jobs[0]._handle is None


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object containment")
def test_windows_job_normal_completion_and_handle_cleanup(monkeypatch):
    _, jobs = _track_windows_jobs(monkeypatch)
    result = run_scan_isolated(initialized(QuickScanner), ScannerDeadline(10), start_method="spawn")
    assert result.status is ExecutionStatus.COMPLETED
    assert result.details["timeout_enforced"] is True
    assert result.details["timed_out"] is False
    assert len(jobs) == 1 and jobs[0]._handle is None


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object containment")
def test_windows_job_assignment_failure_fails_closed_without_running_scanner(tmp_path, monkeypatch):
    isolation, jobs = _track_windows_jobs(monkeypatch)
    marker = tmp_path / "scanner-started"
    scanner = WindowsMarkerScanner()
    scanner.marker_file = str(marker)

    def fail_assignment(self, process_handle):
        raise OSError("synthetic Job Object assignment failure")

    monkeypatch.setattr(isolation._WindowsJobObject, "assign", fail_assignment)
    result = run_scan_isolated(scanner, ScannerDeadline(5, 1), start_method="spawn")

    assert result.status is ExecutionStatus.NOT_SUPPORTED
    assert result.details["outcome_certainty"] == "not_started"
    assert result.details["timeout_enforced"] is False
    assert result.details["startup_child_stopped"] is True
    assert not marker.exists()
    assert len(jobs) == 1 and jobs[0]._handle is None


@pytest.mark.skipif(os.name != "nt", reason="Windows Job Object containment")
def test_windows_job_creation_failure_fails_closed_without_starting_child(tmp_path, monkeypatch):
    from treatmind_security_engine.core import isolation

    marker = tmp_path / "scanner-started"
    scanner = WindowsMarkerScanner()
    scanner.marker_file = str(marker)

    def fail_job_creation(self):
        raise OSError("synthetic Job Object creation failure")

    monkeypatch.setattr(isolation._WindowsJobObject, "__init__", fail_job_creation)
    result = run_scan_isolated(scanner, ScannerDeadline(5, 1), start_method="spawn")

    assert result.status is ExecutionStatus.NOT_SUPPORTED
    assert result.details["outcome_certainty"] == "not_started"
    assert result.details["timeout_enforced"] is False
    assert not marker.exists()


def test_deadline_validation():
    for bad in (0, -1, float("nan"), True, 7200):
        with pytest.raises(ValueError):
            ScannerDeadline(bad)


class Inspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN, reason="synthetic")


def engine_with(scanner_cls):
    manager = PluginManager()
    manager.register(scanner_cls)
    return SecurityEngine(EngineConfig(plugin_manager=manager))


def test_adapter_reports_enforcement_truthfully():
    registry = build_default_tool_registry(Inspector())
    adapter = EngineAdapter(registry, engine_with(QuickScanner), HTTP_POLICY)
    assert adapter.timeouts_enforced is True
    target = web_target()
    context = AssessmentContext("assessment-t", target, tuple(target.authorized_scope))
    decision = adapter.policy_engine.evaluate(context, "requests", "inspect_http", "step-001",
                                              constraints=ExecutionConstraints(require_timeout_enforcement=True))
    assert decision.decision is PolicyDecisionType.ALLOW and decision.timeout_enforced is True

    class LegacyEngine(SecurityEngine):
        def run_assessment(self, target, scope=None, scanners=None):
            return AssessmentResult(target.target_id, list(target.authorized_scope))

    legacy = EngineAdapter(registry, LegacyEngine(), HTTP_POLICY)
    assert legacy.timeouts_enforced is False
    denied = legacy.policy_engine.evaluate(context, "requests", "inspect_http", "step-001",
                                           constraints=ExecutionConstraints(require_timeout_enforcement=True))
    assert denied.decision is PolicyDecisionType.DENY and denied.reason_code == "timeout_not_enforced"
    with pytest.raises(ValueError):
        EngineAdapter(registry, LegacyEngine(), HTTP_POLICY, enforce_timeouts=True)
    assert EngineAdapter(registry, engine_with(QuickScanner), HTTP_POLICY, enforce_timeouts=False).timeouts_enforced is False


def test_adapter_uses_trusted_registry_timeout(monkeypatch):
    seen = []
    real = engine_adapter_module.ScannerDeadline

    def capture(timeout_seconds, *args, **kwargs):
        seen.append(timeout_seconds)
        return real(timeout_seconds, *args, **kwargs)

    monkeypatch.setattr(engine_adapter_module, "ScannerDeadline", capture)
    registry = build_default_tool_registry(Inspector())
    adapter = EngineAdapter(registry, engine_with(QuickScanner), HTTP_POLICY)
    result = adapter.run_assessment(web_target(), [ToolSelection("requests", "inspect_http")])
    assert seen == [float(registry.get("requests").default_timeout_seconds)]
    assert result.executions[0].status is ExecutionStatus.COMPLETED


def test_runtime_records_timeout_and_never_retries(tmp_path, monkeypatch):
    real = engine_adapter_module.ScannerDeadline
    monkeypatch.setattr(engine_adapter_module, "ScannerDeadline", lambda seconds: real(4.0, 2.0))

    counter = tmp_path / "count"
    monkeypatch.setenv("TREATMIND_TEST_COUNTER", str(counter))
    repository = SQLiteAssessmentRepository(tmp_path / "timeout.db", local_filesystem_confirmed=True)
    bus = EventBus(repository)
    registry = build_default_tool_registry(Inspector())
    runtime = AgentRuntime(AssessmentLifecycleManager(bus),
                           DeterministicPlanner(registry, execution_policy=HTTP_POLICY),
                           EngineAdapter(registry, engine_with(CountingHungScanner), HTTP_POLICY))
    target = web_target()
    prepared = runtime.prepare(target, "Inspect", "assessment-timeout")
    started = time.monotonic()
    execution = runtime.execute("assessment-timeout", target, prepared.plan)
    assert time.monotonic() - started < 10
    assert execution.record.state is AssessmentState.FAILED
    assert counter.read_text() == "x"  # executed exactly once, never retried
    failed = [event for event in bus.replay("assessment-timeout") if event.event_type is EventType.TOOL_FAILED]
    assert len(failed) == 1
    payload = failed[0].payload
    assert payload["timed_out"] is True and payload["timeout_enforced"] is True
    assert payload["outcome_certainty"] == "uncertain" and payload["automatic_retry"] is False
    assert payload["recovery"] == "operator_review_required"
    repository.close()


def test_recon_cli_scanner_timeout_is_opt_in_and_covers_every_scanner(monkeypatch):
    import treatmind_security_engine.cli as cli
    from treatmind_security_engine.core.result import AssessmentResult

    seen = []

    class CapturingOrchestrator:
        def __init__(self, plugins, deadlines=None):
            seen.append((tuple(plugins.names()), deadlines))

        def assess(self, target):
            return AssessmentResult(target.target_id, list(target.authorized_scope))

    monkeypatch.setattr(cli, "SecurityOrchestrator", CapturingOrchestrator)
    args = ["--target", "example.com", "--type", "domain", "--scope", "example.com", "--output", os.devnull]
    cli.main(args)
    assert seen[-1][1] is None  # default: unchanged, no isolation
    cli.main(args + ["--scanner-timeout", "15"])
    names, deadlines = seen[-1]
    assert set(deadlines) == set(names) and names
    assert all(item.timeout_seconds == 15.0 for item in deadlines.values())
    with pytest.raises(SystemExit) as invalid:
        cli.main(args + ["--scanner-timeout", "0"])
    assert invalid.value.code == 2
