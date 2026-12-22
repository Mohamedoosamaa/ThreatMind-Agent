"""Capability awareness: inspection, readiness, caching, and redaction (no scanners, no network)."""
import socket

import pytest

from treatmind_security_engine.policy.engine import AssessmentContext, ExecutionConstraints, PolicyEngine
from treatmind_security_engine.registry import availability as availability_module
from treatmind_security_engine.registry.availability import AvailabilityProbe, ToolAvailabilityInspector
from treatmind_security_engine.registry.capabilities import CapabilityService, CapabilityStatus
from treatmind_security_engine.registry.models import (
    OperationalReadiness, PermissionStatus, SafetyClassification, ToolAvailability, ToolAvailabilityState,
    ToolCategory, ToolDefinition, VerificationStatus,
)
from treatmind_security_engine.registry.service import ToolRegistry, build_default_tool_registry
from treatmind_security_engine.targets import NetworkTarget

SECRET = "capability-secret-value-must-never-leak"


def tool(tool_id="probe.tool", targets=("binary",), ops=("inspect",)):
    return ToolDefinition(tool_id, "Probe tool", "Synthetic capability fixture", ToolCategory.ANALYSIS,
                          targets, ops, SafetyClassification.SAFE_READ_ONLY)


def registry_with(definition, inspector, scanner_id="pefile"):
    registry = ToolRegistry(inspector)
    registry.register(definition, scanner_id)
    return registry


@pytest.fixture
def packages(monkeypatch):
    installed = set()
    monkeypatch.setattr(availability_module.importlib.util, "find_spec",
                        lambda name: object() if name in installed else None)
    return installed


def test_installed_and_missing_python_dependency(packages):
    inspector = ToolAvailabilityInspector({"probe.tool": AvailabilityProbe(("fake_pkg",), privileges=())})
    service = CapabilityService(registry_with(tool(), inspector))
    missing = service.inspect("probe.tool")
    assert missing.status is CapabilityStatus.UNAVAILABLE
    assert missing.reason_code == "missing_python_dependency"
    assert missing.missing_dependencies == ("fake_pkg",)
    packages.add("fake_pkg")
    installed = service.inspect("probe.tool")
    # Package presence alone never makes a capability AVAILABLE.
    assert installed.status is CapabilityStatus.UNVERIFIED
    assert installed.reason_code == "health_not_verified"
    assert installed.operational_readiness == OperationalReadiness.UNKNOWN.value
    assert installed.missing_dependencies == ()


def test_available_and_missing_executable(packages, monkeypatch):
    packages.add("fake_pkg")
    inspector = ToolAvailabilityInspector({"probe.tool": AvailabilityProbe(("fake_pkg",), ("fake-bin",))})
    service = CapabilityService(registry_with(tool(), inspector))
    monkeypatch.setattr(availability_module.shutil, "which", lambda name: None)
    missing = service.inspect("probe.tool")
    assert (missing.status, missing.reason_code, missing.missing_executables) == (
        CapabilityStatus.UNAVAILABLE, "missing_executable", ("fake-bin",))
    monkeypatch.setattr(availability_module.shutil, "which", lambda name: "/opt/synthetic/" + name)
    present = service.inspect("probe.tool")
    assert present.status is CapabilityStatus.UNVERIFIED and present.missing_executables == ()
    assert "/opt/synthetic" not in str(present.to_dict())


def test_configuration_and_credentials_are_reported_without_values(monkeypatch):
    inspector = ToolAvailabilityInspector({"probe.tool": AvailabilityProbe(
        configuration=("TREATMIND_SYNTH_ENDPOINT",), credentials=("TREATMIND_SYNTH_AUTH",))})
    service = CapabilityService(registry_with(tool(), inspector))
    monkeypatch.delenv("TREATMIND_SYNTH_ENDPOINT", raising=False)
    monkeypatch.delenv("TREATMIND_SYNTH_AUTH", raising=False)
    no_config = service.inspect("probe.tool")
    assert (no_config.status, no_config.reason_code) == (CapabilityStatus.MISCONFIGURED, "missing_configuration")
    assert no_config.missing_configuration == ("TREATMIND_SYNTH_ENDPOINT",)

    monkeypatch.setenv("TREATMIND_SYNTH_ENDPOINT", "https://" + SECRET + ".example.test")
    no_auth = service.inspect("probe.tool")
    assert (no_auth.status, no_auth.reason_code) == (CapabilityStatus.MISCONFIGURED, "missing_credentials")
    assert (no_auth.auth_items_required, no_auth.auth_items_missing) == (1, 1)

    monkeypatch.setenv("TREATMIND_SYNTH_AUTH", SECRET)
    configured = service.inspect("probe.tool")
    assert configured.status is CapabilityStatus.UNVERIFIED
    assert configured.to_dict()["auth_configured"] is True
    for record in (no_config, no_auth, configured):
        serialized = str(record.to_dict())
        assert SECRET not in serialized
        # Credential names are not exposed either, only counts.
        assert "TREATMIND_SYNTH_AUTH" not in serialized
    assert SECRET not in str(inspector.inspect(tool()).to_dict())


def test_missing_permission_is_detected_without_privileged_operations(monkeypatch):
    inspector = ToolAvailabilityInspector({"probe.tool": AvailabilityProbe(privileges=("cap_net_raw",))})
    service = CapabilityService(registry_with(tool(), inspector))
    monkeypatch.setattr(ToolAvailabilityInspector, "_privilege_held", staticmethod(lambda name: False))
    denied = service.inspect("probe.tool")
    assert (denied.status, denied.reason_code) == (CapabilityStatus.UNAVAILABLE, "insufficient_permissions")
    assert denied.permission_status == PermissionStatus.REQUIRES_PERMISSION.value
    assert denied.missing_permissions == ("cap_net_raw",)
    monkeypatch.setattr(ToolAvailabilityInspector, "_privilege_held", staticmethod(lambda name: True))
    assert service.inspect("probe.tool").permission_status == PermissionStatus.AVAILABLE.value
    with pytest.raises(ValueError, match="privilege"):
        ToolAvailabilityInspector({"x": AvailabilityProbe(privileges=("anything_goes",))})


def test_default_probes_declare_reviewed_privileges_as_not_required():
    registry = build_default_tool_registry(ToolAvailabilityInspector())
    for definition in registry.definitions():
        assert registry.availability(definition.tool_id).permissions is PermissionStatus.NOT_REQUIRED


def test_target_and_operation_compatibility():
    service = CapabilityService(build_default_tool_registry(ToolAvailabilityInspector()))
    assert service.compatibility("netaddr", "network", "analyze_range").compatible
    assert service.compatibility("netaddr", "web", "analyze_range").reason_code == "target_type_unsupported"
    assert service.compatibility("netaddr", "network", "shell_exec").reason_code == "operation_unsupported"
    assert service.compatibility("os.system", "network", "run").reason_code == "tool_not_registered"
    assert {item.tool_id for item in service.inspect_all(target_type="web")} == {
        "beautifulsoup4", "domain", "httpx", "requests"}


def test_unknown_readiness_without_inspector_or_when_inspection_raises():
    no_inspector = CapabilityService(build_default_tool_registry())
    record = no_inspector.inspect("netaddr")
    assert (record.status, record.reason_code) == (CapabilityStatus.UNKNOWN, "inspection_not_configured")

    class Exploding:
        def inspect(self, definition):
            raise RuntimeError("inspector failure with " + SECRET)

    failing = CapabilityService(build_default_tool_registry(Exploding())).inspect("netaddr")
    assert (failing.status, failing.reason_code) == (CapabilityStatus.UNKNOWN, "inspection_failed")
    assert SECRET not in str(failing.to_dict())


def test_verification_distinguishes_operation_library_and_failed_self_tests(packages):
    packages.add("fake_pkg")
    probes = {
        "op.tool": AvailabilityProbe(("fake_pkg",), self_test=lambda: True, self_test_covers_operation=True),
        "lib.tool": AvailabilityProbe(("fake_pkg",), self_test=lambda: True),
        "bad.tool": AvailabilityProbe(("fake_pkg",), self_test=lambda: (_ for _ in ()).throw(OSError(SECRET))),
        "none.tool": AvailabilityProbe(("fake_pkg",)),
    }
    inspector = ToolAvailabilityInspector(probes)
    registry = ToolRegistry(inspector)
    for tool_id in probes:
        registry.register(tool(tool_id), "pefile")
    service = CapabilityService(registry)
    unverified = service.inspect_all()
    assert {item.status for item in unverified} == {CapabilityStatus.UNVERIFIED}
    verified = {item.tool_id: item for item in service.inspect_all(verify=True)}
    assert verified["op.tool"].status is CapabilityStatus.AVAILABLE
    assert verified["op.tool"].verification == VerificationStatus.OPERATION_SELF_TEST_PASSED.value
    assert verified["lib.tool"].status is CapabilityStatus.UNVERIFIED
    assert verified["lib.tool"].verification == VerificationStatus.LIBRARY_SELF_TEST_PASSED.value
    assert (verified["bad.tool"].status, verified["bad.tool"].reason_code) == (
        CapabilityStatus.UNAVAILABLE, "self_test_failed")
    assert SECRET not in str(verified["bad.tool"].to_dict())
    assert verified["none.tool"].verification == VerificationStatus.NOT_AVAILABLE.value
    # Verification results are remembered for later non-verifying inspections.
    assert service.inspect("op.tool").status is CapabilityStatus.AVAILABLE
    inspector.invalidate()
    assert service.inspect("op.tool").status is CapabilityStatus.UNVERIFIED


def test_verified_readiness_cannot_be_claimed_without_operation_self_test():
    with pytest.raises(ValueError, match="VERIFIED"):
        ToolAvailability("x", ToolAvailabilityState.AVAILABLE, operational_readiness=OperationalReadiness.VERIFIED)
    with pytest.raises(ValueError, match="VERIFIED"):
        ToolAvailability("x", ToolAvailabilityState.NOT_INSTALLED, operational_readiness=OperationalReadiness.VERIFIED,
                         verification=VerificationStatus.OPERATION_SELF_TEST_PASSED)


def test_failed_self_test_is_denied_by_policy(packages):
    packages.add("netaddr")
    inspector = ToolAvailabilityInspector({"netaddr": AvailabilityProbe(("netaddr",), self_test=lambda: False,
                                                                        self_test_covers_operation=True)})
    registry = build_default_tool_registry(inspector)
    registry.availability("netaddr", verify=True)
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    decision = PolicyEngine(registry).evaluate(AssessmentContext("assessment-selftest", target, ("192.0.2.0/24",)),
                                               "netaddr", "analyze_range", "step-1")
    assert (decision.decision.value, decision.reason_code) == ("DENY", "operational_readiness_failed")


def test_cache_ttl_invalidation_and_configuration_change(packages, monkeypatch):
    packages.add("fake_pkg")
    calls = []
    original = availability_module.importlib.util.find_spec
    monkeypatch.setattr(availability_module.importlib.util, "find_spec",
                        lambda name: calls.append(name) or original(name))
    now = [1000.0]
    inspector = ToolAvailabilityInspector(
        {"probe.tool": AvailabilityProbe(("fake_pkg",), configuration=("TREATMIND_SYNTH_SETTING",))},
        cache_ttl_seconds=30, clock=lambda: now[0])
    monkeypatch.delenv("TREATMIND_SYNTH_SETTING", raising=False)
    first = inspector.inspect(tool())
    assert first.state is ToolAvailabilityState.REQUIRES_CONFIGURATION
    assert inspector.inspect(tool()) is first and len(calls) == 1
    # A configuration change produces a new cache key immediately, even within the TTL.
    monkeypatch.setenv("TREATMIND_SYNTH_SETTING", SECRET)
    changed = inspector.inspect(tool())
    assert changed.state is ToolAvailabilityState.AVAILABLE and len(calls) == 2
    assert SECRET not in repr(inspector._cache)
    assert inspector.inspect(tool()) is changed
    now[0] += 31
    assert inspector.inspect(tool()) is not changed and len(calls) == 3
    inspector.invalidate("probe.tool")
    inspector.inspect(tool())
    assert len(calls) == 4
    with pytest.raises(ValueError):
        ToolAvailabilityInspector(cache_ttl_seconds=-1)


def test_default_cache_is_disabled_so_existing_behavior_is_unchanged(packages):
    packages.add("fake_pkg")
    inspector = ToolAvailabilityInspector({"probe.tool": AvailabilityProbe(("fake_pkg",))})
    assert inspector.inspect(tool()) is not inspector.inspect(tool())


def test_inspection_and_default_self_tests_never_run_scanners_or_open_sockets(monkeypatch):
    from treatmind_security_engine.core.plugin_manager import PluginManager

    def forbidden(*args, **kwargs):
        raise AssertionError("capability inspection must not run scanners or contact the network")

    monkeypatch.setattr(PluginManager, "compatible_entries", forbidden)
    monkeypatch.setattr(PluginManager, "compatible", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    service = CapabilityService(build_default_tool_registry(ToolAvailabilityInspector()))
    records = service.refresh(verify=True)
    assert len(records) == 11
    overview = CapabilityService.overview(records)
    assert overview["total"] == 11
    assert sum(overview[key] for key in ("available", "unverified", "misconfigured", "unavailable", "unknown")) == 11
