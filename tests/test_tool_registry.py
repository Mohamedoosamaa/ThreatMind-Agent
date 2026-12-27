import pytest

from treatmind_security_engine.registry.availability import AvailabilityProbe, ToolAvailabilityInspector
from treatmind_security_engine.registry.defaults import DEFAULT_TOOL_BINDINGS
from treatmind_security_engine.registry.models import SafetyClassification, ToolCategory, ToolDefinition, ToolAvailabilityState
from treatmind_security_engine.registry.service import ToolRegistry, build_default_tool_registry


def make_tool(tool_id="unit.tool", category=ToolCategory.ANALYSIS, targets=("binary",), ops=("inspect",), safety=SafetyClassification.SAFE_READ_ONLY):
    return ToolDefinition(tool_id, "Unit tool", "Read-only fixture tool", category, targets, ops, safety)


def test_default_registry_contains_only_inspected_red_blue_seam_and_query_filters():
    registry = build_default_tool_registry()
    # httpx was added as the reviewed RESTRICTED fallback for requests.inspect_http.
    assert len(registry.definitions()) == len(DEFAULT_TOOL_BINDINGS) == 11
    assert {tool.tool_id for tool in registry.definitions()} == {
        "dns", "domain", "netaddr", "nmap", "dpkt", "netifaces", "requests", "httpx", "beautifulsoup4", "passlib", "pefile"}
    nmap = registry.get("nmap")
    assert registry.scanner_id("nmap") == "nmap"
    assert set(nmap.supported_target_types) == {"network", "ip"}
    assert nmap.supported_operation_ids == ("scan_network",)
    assert nmap.category is ToolCategory.RED_TEAM
    assert nmap.required_dependencies == ("nmap",)
    assert nmap.safety_classification is SafetyClassification.RESTRICTED
    assert (nmap.default_timeout_seconds, nmap.maximum_timeout_seconds) == (180, 1860)  # above Nmap's own longest limit of 1800 s, so that Nmap can say itself why it stopped
    assert registry.get("httpx").safety_classification is SafetyClassification.RESTRICTED
    assert registry.query(category=ToolCategory.BLUE_TEAM) == ()
    assert {tool.tool_id for tool in registry.query(category=ToolCategory.ANALYSIS, target_type="pcap")} == {"dpkt"}
    assert {tool.tool_id for tool in registry.query(target_type="network", operation_id="analyze_range")} == {"netaddr"}
    assert registry.scanner_id("dpkt") == "dpkt"
    assert registry.get("requests").safety_classification is SafetyClassification.RESTRICTED
    assert registry.get("beautifulsoup4").safety_classification is SafetyClassification.RESTRICTED
    assert registry.get("beautifulsoup4").required_dependencies == ("bs4", "requests")
    for tool_id in {"dns", "domain", "netaddr", "dpkt", "netifaces", "passlib", "pefile"}:
        assert registry.get(tool_id).safety_classification is SafetyClassification.SAFE_READ_ONLY


def test_security_engine_default_plugin_manager_registers_nmap_once():
    from treatmind_security_engine.engine import SecurityEngine

    assert SecurityEngine().plugin_manager.names().count("nmap") == 1


def test_registry_rejects_duplicate_malformed_unknown_and_prohibited_entries():
    registry = ToolRegistry()
    definition = make_tool()
    registry.register(definition, "pefile")
    with pytest.raises(ValueError, match="duplicate"):
        registry.register(definition, "pefile")
    with pytest.raises(ValueError, match="explicitly supported"):
        ToolRegistry().register(make_tool("unit.other"), "os.system")
    with pytest.raises(ValueError, match="Blue Team"):
        ToolRegistry().register(make_tool("blue.tool", ToolCategory.BLUE_TEAM), "pefile")
    with pytest.raises(ValueError, match="prohibited"):
        ToolRegistry().register(make_tool("bad.tool", safety=SafetyClassification.PROHIBITED), "pefile")
    with pytest.raises(TypeError):
        registry.register({"tool_id": "x"}, "pefile")
    with pytest.raises(KeyError, match="unknown"):
        registry.get("not.registered")


def test_registry_snapshots_and_definitions_are_immutable():
    registry = build_default_tool_registry()
    with pytest.raises(TypeError):
        registry.snapshot()["new"] = make_tool("new")
    with pytest.raises(Exception):
        registry.get("dpkt").tool_id = "changed"


def test_phase3_tool_definition_serialization_defaults_new_timeout_field_safely():
    tool = make_tool().to_dict()
    tool.pop("timeout_enforcement")
    restored = ToolDefinition.from_dict(tool)
    assert restored.timeout_enforcement.value == "METADATA_ONLY"


def test_availability_distinguishes_missing_package_external_tool_and_configuration(monkeypatch):
    definition = make_tool("probe.tool")
    inspector = ToolAvailabilityInspector({"probe.tool": AvailabilityProbe(("fake_pkg",), ("fake-bin",), ("TOKEN_VALUE",))})
    monkeypatch.setattr("treatmind_security_engine.registry.availability.importlib.util.find_spec", lambda name: None)
    monkeypatch.setattr("treatmind_security_engine.registry.availability.shutil.which", lambda name: None)
    monkeypatch.setenv("TOKEN_VALUE", "super-secret-value")
    missing = inspector.inspect(definition)
    assert missing.state is ToolAvailabilityState.NOT_INSTALLED
    assert "super-secret-value" not in str(missing.to_dict())

    monkeypatch.setattr("treatmind_security_engine.registry.availability.importlib.util.find_spec", lambda name: object())
    executable_missing = inspector.inspect(definition)
    assert executable_missing.state is ToolAvailabilityState.REQUIRES_EXTERNAL_EXECUTABLE
    monkeypatch.setattr("treatmind_security_engine.registry.availability.shutil.which", lambda name: "C:/bin/fake.exe")
    configured = inspector.inspect(definition)
    assert configured.state is ToolAvailabilityState.AVAILABLE
    assert configured.operational_readiness.value == "UNKNOWN"


def test_availability_configuration_missing_is_redacted(monkeypatch):
    tool = make_tool("config.tool")
    inspector = ToolAvailabilityInspector({"config.tool": AvailabilityProbe(configuration=("MISSING_SECRET",))})
    monkeypatch.delenv("MISSING_SECRET", raising=False)
    result = inspector.inspect(tool)
    assert result.state is ToolAvailabilityState.REQUIRES_CONFIGURATION
    assert result.configuration == (("MISSING_SECRET", False),)


def test_availability_checks_credentials_without_exposing_values_and_permissions_stay_unknown(monkeypatch):
    from treatmind_security_engine.registry.models import PermissionStatus
    tool = make_tool("credential.tool")
    inspector = ToolAvailabilityInspector({"credential.tool": AvailabilityProbe(credentials=("SERVICE_TOKEN",))})
    monkeypatch.setenv("SERVICE_TOKEN", "credential-value-must-not-leak")
    result = inspector.inspect(tool)
    assert result.state is ToolAvailabilityState.AVAILABLE
    assert result.credentials == (("SERVICE_TOKEN", True),)
    assert "credential-value-must-not-leak" not in str(result.to_dict())
    assert result.permissions is PermissionStatus.UNKNOWN
    assert result.operational_readiness.value == "UNKNOWN"
    monkeypatch.delenv("SERVICE_TOKEN")
    missing = inspector.inspect(tool)
    assert missing.state is ToolAvailabilityState.REQUIRES_CREDENTIALS


def test_availability_checks_declared_dependencies_for_unlisted_tools(monkeypatch):
    tool = make_tool("custom.tool")
    tool = ToolDefinition(tool.tool_id, tool.display_name, tool.description, tool.category,
                          tool.supported_target_types, tool.supported_operation_ids, tool.safety_classification,
                          required_dependencies=("declared_pkg",))
    monkeypatch.setattr("treatmind_security_engine.registry.availability.importlib.util.find_spec", lambda name: None)
    assert ToolAvailabilityInspector().inspect(tool).state is ToolAvailabilityState.NOT_INSTALLED
