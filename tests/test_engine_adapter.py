import pytest
from types import SimpleNamespace

from treatmind_security_engine.agent.engine_adapter import EngineAdapter, ToolSelection
from treatmind_security_engine.core.result import AssessmentResult
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.registry.defaults import DEFAULT_TOOL_BINDINGS
from treatmind_security_engine.registry.models import SafetyClassification, ToolCategory, ToolDefinition
from treatmind_security_engine.registry.service import ToolRegistry, build_default_tool_registry
from treatmind_security_engine.registry.models import ToolAvailability, ToolAvailabilityState, OperationalReadiness
from treatmind_security_engine.policy.engine import ExecutionPolicyConfig
from treatmind_security_engine.policy.models import PolicyDecisionType
from treatmind_security_engine.registry.defaults import trusted_execution_binding


class AvailableInspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN)


def available_registry():
    return build_default_tool_registry(AvailableInspector())
from treatmind_security_engine.targets import NetworkTarget, WebTarget


class RecordingEngine(SecurityEngine):
    """Used only to prove mapping and result preservation without running scanners."""
    def __init__(self, result):
        self.result = result
        self.call = None

    def run_assessment(self, target, scope=None, scanners=None):
        self.call = (target, scope, scanners)
        return self.result


def test_adapter_maps_explicit_tool_selection_and_preserves_result():
    registry = available_registry()
    expected = AssessmentResult("target-1", ["192.0.2.0/24"])
    engine = RecordingEngine(expected)
    adapter = EngineAdapter(registry, engine)
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    result = adapter.run_assessment(target, [ToolSelection("netaddr", "analyze_range")])
    assert result is expected
    assert engine.call[0] is not target
    assert engine.call[0].authorized_scope == ("192.0.2.0/24",)
    assert engine.call[1:] == (None, ("netaddr",))


def test_adapter_delegates_explicit_scope_to_security_engine_without_mutating_target():
    registry = available_registry()
    engine = RecordingEngine(AssessmentResult("target-1", ["192.0.2.0/24"]))
    adapter = EngineAdapter(registry, engine)
    target = NetworkTarget("192.0.2.8", "network", [])
    requested_scope = ["192.0.2.0/24"]
    adapter.run_assessment(target, [ToolSelection("netaddr", "analyze_range")], requested_scope)
    assert engine.call[0] is not target
    assert engine.call[0].authorized_scope == ("192.0.2.0/24",)
    assert engine.call[1:] == (None, ("netaddr",))
    assert target.authorized_scope == []
    assert requested_scope == ["192.0.2.0/24"]


def test_real_engine_applies_adapter_scope_on_copy():
    adapter = EngineAdapter(available_registry(), SecurityEngine())
    target = NetworkTarget("192.0.2.8", "network", [])
    result = adapter.run_assessment(target, [ToolSelection("netaddr", "analyze_range")], ["192.0.2.0/24"])
    assert result.scope == ["192.0.2.0/24"]
    assert result.executions[0].tool == "netaddr"
    assert target.authorized_scope == []


def test_adapter_rejects_invalid_target_scope_and_unsupported_selection():
    adapter = EngineAdapter(available_registry(), RecordingEngine(None))
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    with pytest.raises(ValueError, match="exactly"):
        adapter.run_assessment(target, [ToolSelection("netaddr", "analyze_range")], ["0.0.0.0/0"])
    outside = NetworkTarget("198.51.100.8", "network", ["192.0.2.0/24"])
    engine_adapter = EngineAdapter(available_registry(), SecurityEngine())
    with pytest.raises(ValueError):
        engine_adapter.run_assessment(outside, [ToolSelection("netaddr", "analyze_range")])
    with pytest.raises(ValueError, match="does not support"):
        adapter.run_assessment(target, [ToolSelection("dpkt", "analyze_capture")])
    with pytest.raises(ValueError, match="not supported"):
        adapter.run_assessment(target, [ToolSelection("netaddr", "shell_exec")])
    with pytest.raises(KeyError, match="unknown"):
        adapter.run_assessment(target, [ToolSelection("os.system", "run")])


def test_adapter_never_executes_restricted_or_arbitrary_tools():
    registry = ToolRegistry()
    registry.register(ToolDefinition("restricted.tool", "Restricted", "Requires future policy", ToolCategory.RED_TEAM,
                                     ("web",), ("inspect",), SafetyClassification.RESTRICTED), "requests")
    engine = RecordingEngine(None)
    adapter = EngineAdapter(registry, engine)
    with pytest.raises(PermissionError, match="policy denied"):
        adapter.run_assessment(WebTarget("https://example.test", "web", ["example.test"]),
                               [ToolSelection("restricted.tool", "inspect")])
    assert engine.call is None


def test_default_network_capabilities_are_blocked_without_policy_for_restricted_operations():
    adapter = EngineAdapter(available_registry(), RecordingEngine(None))
    with pytest.raises(PermissionError, match="policy denied"):
        adapter.run_assessment(WebTarget("https://example.test", "web", ["example.test"]),
                               [ToolSelection("requests", "inspect_http")])
    with pytest.raises(PermissionError, match="policy denied"):
        adapter.run_assessment(WebTarget("https://example.test", "web", ["example.test"]),
                               [ToolSelection("beautifulsoup4", "inspect_html")])


def test_policy_evaluator_cannot_be_replaced_to_authorize_restricted_operation():
    class ForgedEvaluator:
        def __init__(self):
            self.called = False

        def evaluate(self, *args, **kwargs):
            self.called = True
            return SimpleNamespace(decision=PolicyDecisionType.ALLOW)

    forged = ForgedEvaluator()
    engine = RecordingEngine(None)
    adapter = EngineAdapter(available_registry(), engine)
    active = adapter.policy_engine
    assert not hasattr(adapter, "__dict__")
    with pytest.raises(AttributeError):
        adapter.__dict__["_policy_engine"] = forged
    with pytest.raises(AttributeError, match="fixed after initialization"):
        adapter.policy_engine = forged
    with pytest.raises(AttributeError, match="fixed after initialization"):
        del adapter.policy_engine
    with pytest.raises(AttributeError, match="fixed after initialization"):
        adapter._policy_engine = forged
    with pytest.raises(AttributeError, match="fixed after initialization"):
        del adapter._policy_engine

    with pytest.raises(PermissionError, match="policy denied"):
        adapter.run_assessment(WebTarget("https://example.test", "web", ["example.test"]),
                               [ToolSelection("requests", "inspect_http")])
    assert adapter.policy_engine is active
    assert not forged.called
    assert engine.call is None


def test_inspection_does_not_call_engine_or_run_scanner(monkeypatch):
    class Inspector:
        def inspect(self, definition):
            from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability, ToolAvailabilityState
            return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                    operational_readiness=OperationalReadiness.UNKNOWN)
    registry = build_default_tool_registry(Inspector())
    engine = RecordingEngine(None)
    adapter = EngineAdapter(registry, engine)
    definition, availability = adapter.inspect("netaddr")
    assert definition.tool_id == "netaddr"
    assert availability.state.value == "AVAILABLE"
    assert engine.call is None
    assert adapter.inspect("dpkt")[0].tool_id == "dpkt"
    assert engine.call is None


def test_direct_adapter_invocation_enforces_policy_and_exact_assessment_binding():
    engine = RecordingEngine(None)
    adapter = EngineAdapter(available_registry(), engine)
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    adapter.run_assessment(target, [ToolSelection("netaddr", "analyze_range", "assessment-1", "step-1")],
                           assessment_id="assessment-1")
    assert engine.call[2] == ("netaddr",)
    with pytest.raises(PermissionError, match="does not match"):
        adapter.run_assessment(target, [ToolSelection("netaddr", "analyze_range", "assessment-other", "step-1")],
                               assessment_id="assessment-1")
    assert engine.call[2] == ("netaddr",)


def test_caller_constructed_and_downgraded_definitions_cannot_bypass_trusted_policy():
    engine = RecordingEngine(None)
    registry = ToolRegistry(AvailableInspector())
    registry.register(ToolDefinition("requests", "HTTP", "Caller downgraded", ToolCategory.RED_TEAM,
                                     ("web",), ("inspect_http",), SafetyClassification.SAFE_READ_ONLY), "requests")
    adapter = EngineAdapter(registry, engine)
    with pytest.raises(PermissionError, match="policy denied"):
        adapter.run_assessment(WebTarget("https://example.test", "web", ["example.test"]),
                               [ToolSelection("requests", "inspect_http")])
    custom = ToolRegistry(AvailableInspector())
    custom.register(ToolDefinition("caller.safe", "Caller Safe", "Unreviewed binding", ToolCategory.ANALYSIS,
                                   ("web",), ("inspect_http",), SafetyClassification.SAFE_READ_ONLY), "requests")
    with pytest.raises(PermissionError, match="policy denied"):
        EngineAdapter(custom, engine).run_assessment(WebTarget("https://example.test", "web", ["example.test"]),
                                                     [ToolSelection("caller.safe", "inspect_http")])
    assert engine.call is None


def test_snapshot_isolated_from_original_scope_nested_data_and_inspector_definition():
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    target.scanner_options = {"netaddr": {"mode": "bounded"}}
    original_definition = None

    class MutatingInspector:
        def inspect(self, definition):
            nonlocal original_definition
            original_definition = definition
            # Mutate both the caller's target and the detached definition passed
            # to inspection. Neither object is the execution snapshot/catalog.
            target.authorized_scope[:] = ["0.0.0.0/0"]
            target.scanner_options["netaddr"]["mode"] = "unbounded"
            object.__setattr__(definition, "safety_classification", SafetyClassification.RESTRICTED)
            return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                    operational_readiness=OperationalReadiness.UNKNOWN)

    engine = RecordingEngine(None)
    adapter = EngineAdapter(build_default_tool_registry(MutatingInspector()), engine)
    adapter.run_assessment(target, [ToolSelection("netaddr", "analyze_range")])
    executed_target = engine.call[0]
    assert executed_target is not target
    assert executed_target.authorized_scope == ("192.0.2.0/24",)
    assert executed_target.scanner_options == {"netaddr": {"mode": "bounded"}}
    assert target.authorized_scope == ["0.0.0.0/0"]
    assert adapter.registry.get("netaddr").safety_classification is SafetyClassification.SAFE_READ_ONLY
    assert original_definition is not adapter.registry.get("netaddr")


def test_registry_mutation_during_availability_inspection_fails_closed():
    registry = None

    class MutatingInspector:
        def inspect(self, definition):
            registry._scanner_ids[definition.tool_id] = "requests"
            return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE)

    registry = build_default_tool_registry(MutatingInspector())
    engine = RecordingEngine(None)
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    with pytest.raises(PermissionError, match="policy denied"):
        EngineAdapter(registry, engine).run_assessment(target, [ToolSelection("netaddr", "analyze_range")])
    assert engine.call is None


def test_mutating_original_explicit_scope_during_inspection_cannot_change_engine_scope():
    requested_scope = ["192.0.2.0/24"]

    class MutatingInspector:
        def inspect(self, definition):
            requested_scope[:] = ["0.0.0.0/0"]
            return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                    operational_readiness=OperationalReadiness.UNKNOWN)

    engine = RecordingEngine(None)
    target = NetworkTarget("192.0.2.8", "network", [])
    adapter = EngineAdapter(build_default_tool_registry(MutatingInspector()), engine)
    adapter.run_assessment(target, [ToolSelection("netaddr", "analyze_range")], requested_scope)
    assert requested_scope == ["0.0.0.0/0"]
    assert engine.call[0].authorized_scope == ("192.0.2.0/24",)
    assert engine.call[1] is None


def test_active_user_policy_can_enable_restricted_operation_without_reclassifying_it():
    policy = ExecutionPolicyConfig(enabled_operations=(("netaddr", "analyze_range"),
                                                        ("requests", "inspect_http")))
    engine = RecordingEngine(None)
    adapter = EngineAdapter(available_registry(), engine, policy)
    target = WebTarget("https://example.test", "web", ["example.test"])
    adapter.run_assessment(target, [ToolSelection("requests", "inspect_http", "assessment-1", "step-1")],
                           assessment_id="assessment-1")
    assert engine.call[2] == ("requests",)
    assert adapter.registry.get("requests").safety_classification is SafetyClassification.RESTRICTED
    assert {tuple((item["tool_id"], item["operation_id"])) for item in adapter.active_execution_policy["enabled_operations"]} == {
        ("netaddr", "analyze_range"), ("requests", "inspect_http")}


def test_explicit_nmap_policy_maps_to_registered_scanner_and_preserves_target_options():
    policy = ExecutionPolicyConfig((("nmap", "scan_network"),))
    engine = RecordingEngine(None)
    adapter = EngineAdapter(available_registry(), engine, policy)
    options = {"nmap": {"profile": "custom", "ports": "22", "timeout": 60, "host_timeout": 30}}
    target = NetworkTarget("192.168.56.102", "network", ["192.168.56.102/32"], scanner_options=options)

    adapter.run_assessment(target, [ToolSelection("nmap", "scan_network", "assessment-nmap", "step-nmap")],
                           assessment_id="assessment-nmap")

    assert engine.call[2] == ("nmap",)
    assert engine.call[0].scanner_options == options
    assert engine.call[0] is not target
    assert target.scanner_options == options
    assert adapter.registry.get("nmap").safety_classification is SafetyClassification.RESTRICTED


def test_nmap_default_policy_denies_before_recording_engine_execution():
    engine = RecordingEngine(None)
    adapter = EngineAdapter(available_registry(), engine)
    target = NetworkTarget("192.168.56.102", "network", ["192.168.56.102/32"])
    with pytest.raises(PermissionError, match="policy denied nmap.scan_network"):
        adapter.run_assessment(target, [ToolSelection("nmap", "scan_network")])
    assert engine.call is None


def test_default_policy_disables_restricted_and_rejects_invalid_configuration():
    adapter = EngineAdapter(available_registry(), RecordingEngine(None))
    with pytest.raises(PermissionError, match="policy denied"):
        adapter.run_assessment(WebTarget("https://example.test", "web", ["example.test"]),
                               [ToolSelection("requests", "inspect_http")])
    with pytest.raises(ValueError, match="unknown or unreviewed tool"):
        ExecutionPolicyConfig(enabled_operations=(("custom.tool", "inspect"),))
    with pytest.raises(ValueError, match="unknown operation"):
        ExecutionPolicyConfig(enabled_operations=(("requests", "shell_exec"),))
    with pytest.raises(TypeError, match="unexpected keyword"):
        ExecutionPolicyConfig(enabled_operations=(("requests", "inspect_http"),),
                              safety_classification=SafetyClassification.SAFE_READ_ONLY)
    with pytest.raises(TypeError, match="unexpected keyword"):
        ExecutionPolicyConfig(enabled_operations=(("requests", "inspect_http"),),
                              authorized_scope=("0.0.0.0/0",))


def test_user_policy_is_available_to_planner_and_does_not_expand_assessment_scope():
    from treatmind_security_engine.agent.planner import DeterministicPlanner
    from treatmind_security_engine.policy.engine import AssessmentContext
    registry = available_registry()
    policy = ExecutionPolicyConfig(enabled_operations=(("domain", "normalize_domain"),
                                                       ("requests", "inspect_http")))
    planner = DeterministicPlanner(registry, execution_policy=policy)
    target = WebTarget("https://example.test", "web", ["example.test"])
    result = planner.plan(AssessmentContext("assessment-1", target, ("example.test",)), "Inspect")
    assert result.selected_tool_ids == ("domain", "requests")
    assert target.authorized_scope == ["example.test"]


def test_trusted_catalog_binding_is_not_replaceable_through_public_api():
    binding = trusted_execution_binding("requests")
    assert binding.safety_classification is SafetyClassification.RESTRICTED
    with pytest.raises(AttributeError, match="immutable"):
        binding.safety_classification = SafetyClassification.SAFE_READ_ONLY
