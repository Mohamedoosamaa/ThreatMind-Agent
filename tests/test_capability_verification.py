"""Phase 26 (P2-05): offline HTTP/DNS verification, end-to-end httpx fallback, cache invalidation."""
from __future__ import annotations

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import treatmind_security_engine.registry.availability as availability
from treatmind_security_engine.agent.engine_adapter import EngineAdapter, ToolSelection
from treatmind_security_engine.agent.fallback import FallbackOutcome
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.runtime import (
    AgentRuntime, AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository,
)
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.events.models import EventType
from treatmind_security_engine.policy.engine import AssessmentContext, ExecutionPolicyConfig, PolicyEngine
from treatmind_security_engine.policy.models import PolicyDecisionType
from treatmind_security_engine.registry.availability import (
    DEFAULT_PROBES, AvailabilityProbe, SelfTestPrerequisiteMissing, ToolAvailabilityInspector,
)
from treatmind_security_engine.registry.models import (
    OperationalReadiness, ToolAvailability, ToolAvailabilityState, VerificationStatus,
)
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import WebTarget

HTTP_POLICY = ExecutionPolicyConfig((("requests", "inspect_http"), ("httpx", "inspect_http")))


def definition(tool_id):
    return build_default_tool_registry(ToolAvailabilityInspector()).get(tool_id)


# --------------------------------------------------------------------------- verification

@pytest.mark.parametrize("tool_id,package", [("requests", "requests"), ("httpx", "httpx"),
                                             ("beautifulsoup4", "bs4"), ("dns", "dns")])
def test_http_and_dns_tools_reach_verified_offline(tool_id, package):
    pytest.importorskip(package)
    if tool_id == "beautifulsoup4":
        pytest.importorskip("requests")
    result = ToolAvailabilityInspector().inspect(definition(tool_id), verify=True)
    assert result.state is ToolAvailabilityState.AVAILABLE
    assert result.verification is VerificationStatus.OPERATION_SELF_TEST_PASSED
    assert result.operational_readiness is OperationalReadiness.VERIFIED


def test_missing_loopback_prerequisite_leaves_tool_unverified(monkeypatch):
    pytest.importorskip("httpx")

    def unavailable(self):
        raise SelfTestPrerequisiteMissing("no loopback sockets in this sandbox")

    monkeypatch.setattr(availability._LoopbackHTTP, "__enter__", unavailable)
    result = ToolAvailabilityInspector().inspect(definition("httpx"), verify=True)
    assert result.verification is VerificationStatus.SKIPPED_PREREQUISITES
    assert result.operational_readiness is OperationalReadiness.UNKNOWN


def test_missing_package_skips_self_test_and_stays_unverified():
    probes = dict(DEFAULT_PROBES)
    probes["httpx"] = AvailabilityProbe(("treatmind_missing_httpx_for_test",), privileges=(),
                                        self_test=lambda: True, self_test_covers_operation=True)
    result = ToolAvailabilityInspector(probes).inspect(definition("httpx"), verify=True)
    assert result.verification is VerificationStatus.SKIPPED_PREREQUISITES
    assert result.operational_readiness is not OperationalReadiness.VERIFIED


@pytest.mark.parametrize(
    "package_present,executable_present,expected_state",
    [
        (False, True, ToolAvailabilityState.NOT_INSTALLED),
        (True, False, ToolAvailabilityState.REQUIRES_EXTERNAL_EXECUTABLE),
        (True, True, ToolAvailabilityState.AVAILABLE),
    ],
)
def test_nmap_availability_requires_package_and_executable_but_stays_unverified(
    monkeypatch, package_present, executable_present, expected_state
):
    monkeypatch.setattr(availability.importlib.util, "find_spec",
                        lambda name: object() if name == "nmap" and package_present else None)
    monkeypatch.setattr(availability.shutil, "which",
                        lambda name: "C:/synthetic/nmap.exe" if name == "nmap" and executable_present else None)
    result = ToolAvailabilityInspector().inspect(definition("nmap"), verify=True)
    assert result.state is expected_state
    assert result.python_packages == (("nmap", package_present),)
    assert result.external_executables == (("nmap", executable_present),)
    assert result.operational_readiness is OperationalReadiness.UNKNOWN
    assert result.verification is VerificationStatus.NOT_AVAILABLE


def test_failed_self_test_is_a_policy_denial_not_a_silent_pass():
    pytest.importorskip("httpx")
    probes = dict(DEFAULT_PROBES)
    probes["httpx"] = AvailabilityProbe(("httpx",), privileges=(), self_test=lambda: False,
                                        self_test_covers_operation=True)
    inspector = ToolAvailabilityInspector(probes)
    result = inspector.inspect(definition("httpx"), verify=True)
    assert result.operational_readiness is OperationalReadiness.VERIFICATION_FAILED
    registry = build_default_tool_registry(inspector)
    target = WebTarget("https://app.example.test", "web", ["app.example.test"])
    context = AssessmentContext("assessment-v", target, tuple(target.authorized_scope))
    decision = PolicyEngine(registry, HTTP_POLICY).evaluate(context, "httpx", "inspect_http", "step-001")
    assert decision.decision is PolicyDecisionType.DENY and decision.reason_code == "operational_readiness_failed"


# --------------------------------------------------------------------------- cache invalidation

def test_cache_is_invalidated_by_path_environment_and_import_path_changes(tmp_path, monkeypatch):
    pytest.importorskip("requests")
    pytest.importorskip("httpx")
    pytest.importorskip("dns")
    probes = {"requests": AvailabilityProbe(executables=("treatmind-fake-tool",), privileges=()),
              "httpx": AvailabilityProbe(credentials=("TREATMIND_SYNTHETIC_CACHE_KEY",), privileges=()),
              "dns": AvailabilityProbe(("treatmind_synthetic_pkg",), privileges=())}
    inspector = ToolAvailabilityInspector(probes, cache_ttl_seconds=3600)
    monkeypatch.delenv("TREATMIND_SYNTHETIC_CACHE_KEY", raising=False)

    assert inspector.inspect(definition("requests")).state is not ToolAvailabilityState.AVAILABLE
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    tool_name = "treatmind-fake-tool"
    if os.name == "nt":
        tool = bin_dir / f"{tool_name}.cmd"
        tool.write_text("@exit /b 0\r\n")
    else:
        tool = bin_dir / tool_name
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o755)

    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    assert inspector.inspect(definition("requests")).state is ToolAvailabilityState.AVAILABLE

    before = inspector.inspect(definition("httpx"))
    monkeypatch.setenv("TREATMIND_SYNTHETIC_CACHE_KEY", "synthetic-value")
    after = inspector.inspect(definition("httpx"))
    assert before.state is not after.state and after.state is ToolAvailabilityState.AVAILABLE
    assert "synthetic-value" not in repr(after.to_dict())

    assert inspector.inspect(definition("dns")).state is not ToolAvailabilityState.AVAILABLE
    package_dir = tmp_path / "site"
    (package_dir / "treatmind_synthetic_pkg").mkdir(parents=True)
    (package_dir / "treatmind_synthetic_pkg" / "__init__.py").write_text("")
    monkeypatch.setattr(sys, "path", [str(package_dir), *sys.path])
    import importlib
    importlib.invalidate_caches()
    assert inspector.inspect(definition("dns")).state is ToolAvailabilityState.AVAILABLE


# --------------------------------------------------------------------------- end-to-end httpx fallback

class Inspector:
    """requests is unavailable; every other tool is available (synthetic)."""

    def inspect(self, definition):
        state = (ToolAvailabilityState.NOT_INSTALLED if definition.tool_id == "requests"
                 else ToolAvailabilityState.AVAILABLE)
        return ToolAvailability(definition.tool_id, state, operational_readiness=OperationalReadiness.UNKNOWN,
                                reason="synthetic")


class _Site:
    def __enter__(self):
        class Handler(BaseHTTPRequestHandler):
            def _reply(self, body):
                payload = b"<html><title>loopback</title></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if body:
                    self.wfile.write(payload)

            def do_HEAD(self):
                self._reply(False)

            def do_GET(self):
                self._reply(True)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def no_proxy_env(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)


def test_httpx_fallback_runs_end_to_end_through_engine_adapter(tmp_path, no_proxy_env):
    pytest.importorskip("httpx")
    registry = build_default_tool_registry(Inspector())
    repository = SQLiteAssessmentRepository(tmp_path / "fallback.db", local_filesystem_confirmed=True)
    bus = EventBus(repository)
    adapter = EngineAdapter(registry, SecurityEngine(), HTTP_POLICY)
    runtime = AgentRuntime(AssessmentLifecycleManager(bus),
                           DeterministicPlanner(registry, execution_policy=HTTP_POLICY), adapter)
    with _Site() as site:
        target = WebTarget(f"http://127.0.0.1:{site.port}/", "web", ["127.0.0.1"])
        prepared = runtime.prepare(target, "Inspect the loopback site", "assessment-e2e-fallback")
        tools = [step.tool_id for step in prepared.plan.steps]
        assert "httpx" in tools and "requests" not in tools
        execution = runtime.execute("assessment-e2e-fallback", target, prepared.plan)
    assert execution.record.state is AssessmentState.COMPLETED
    events = bus.replay("assessment-e2e-fallback")
    selected = [event for event in events if event.event_type is EventType.TOOL_FALLBACK_SELECTED]
    assert selected and selected[0].payload["original_tool_id"] == "requests"
    assert selected[0].payload["selected_tool_id"] == "httpx"
    completed = [event for event in events if event.event_type is EventType.TOOL_COMPLETED]
    assert [event.tool_id for event in completed] == ["httpx"]
    httpx_result = next(result for result in execution.engine_results)
    assert httpx_result.executions[0].tool == "httpx"
    assert httpx_result.executions[0].details["timeout_enforced"] is True
    repository.close()


def test_restricted_httpx_is_never_enabled_implicitly():
    registry = build_default_tool_registry(Inspector())
    target = WebTarget("https://app.example.test", "web", ["app.example.test"])
    context = AssessmentContext("assessment-default", target, tuple(target.authorized_scope))
    result = DeterministicPlanner(registry).plan(context, "Inspect")  # default policy: SAFE_READ_ONLY only
    assert all(step.tool_id not in {"httpx", "requests"} for step in result.plan.steps)
    assert all(item.outcome is not FallbackOutcome.SELECTED for item in result.tool_fallbacks)
    adapter = EngineAdapter(registry, SecurityEngine())
    with pytest.raises(PermissionError, match="policy denied httpx.inspect_http"):
        adapter.run_assessment(target, [ToolSelection("httpx", "inspect_http")])


def test_policy_denial_of_the_original_is_a_hard_stop_not_a_fallback():
    # requests is AVAILABLE but not enabled; httpx is enabled. A policy denial must
    # never be "repaired" by substituting the alternative.
    class AllAvailable(Inspector):
        def inspect(self, definition):
            return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                    operational_readiness=OperationalReadiness.UNKNOWN, reason="synthetic")

    registry = build_default_tool_registry(AllAvailable())
    target = WebTarget("https://app.example.test", "web", ["app.example.test"])
    context = AssessmentContext("assessment-hard", target, tuple(target.authorized_scope))
    result = DeterministicPlanner(registry, execution_policy=ExecutionPolicyConfig((("httpx", "inspect_http"),))) \
        .plan(context, "Inspect")
    requests_fallbacks = [item for item in result.tool_fallbacks if item.original_tool_id == "requests"]
    assert all(item.outcome is not FallbackOutcome.SELECTED for item in requests_fallbacks)
    decision = next(item for item in result.decisions if item.tool_id == "requests")
    assert decision.selected is False
