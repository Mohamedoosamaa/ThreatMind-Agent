import pytest

from _authorization import allowed, asks
from treatmind_security_engine.core import BaseScanner, ExecutionStatus, Finding, PluginManager, SecurityOrchestrator, Severity, ToolExecution
from treatmind_security_engine.policy import DeclaredBehavior
from treatmind_security_engine.targets import NetworkTarget, WebTarget


class ExampleScanner(BaseScanner):
    name = "example"
    supported_target_types = {"network"}
    declared_behavior = DeclaredBehavior(network=False)
    def run_scan(self):
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, findings=[
            Finding("Observed service", "Example evidence", self.target.target_id, self.name, Severity.INFORMATIONAL)
        ])


def test_network_scope_accepts_exact_ip_and_cidr():
    NetworkTarget("192.168.1.12", "network", ["192.168.1.0/24"]).validate()


def test_scope_rejects_out_of_scope_and_empty_scope():
    with pytest.raises(ValueError): NetworkTarget("192.168.2.2", "network", ["192.168.1.0/24"]).validate()
    with pytest.raises(ValueError): NetworkTarget("192.168.1.2", "network", []).validate()


def test_web_target_validates_url_and_host_scope():
    WebTarget("https://example.test/path", "web", ["example.test"]).validate()
    with pytest.raises(ValueError): WebTarget("https://other.test", "web", ["example.test"]).validate()


def test_plugin_registration_and_orchestrator_execution(tmp_path):
    manager = PluginManager(); manager.register(ExampleScanner)
    target = NetworkTarget("10.0.0.2", "network", ["10.0.0.0/24"])
    result = SecurityOrchestrator(manager, **allowed(tmp_path, approvals=asks("example.run"))).assess(target)
    assert manager.names() == ("example",)
    assert result.executions[0].status is ExecutionStatus.COMPLETED
    assert len(result.findings) == 1
    assert result.to_dict()["target_id"] == target.target_id


def test_plugin_rejects_non_scanner_and_duplicate():
    manager = PluginManager()
    with pytest.raises(TypeError): manager.register(object)
    manager.register(ExampleScanner)
    with pytest.raises(ValueError): manager.register(ExampleScanner)
