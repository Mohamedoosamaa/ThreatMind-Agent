"""The kernel limit, with every way around it that it claims to close. Linux only."""
import socket
import subprocess
import sys

import pytest

from treatmind_security_engine.core import BaseScanner, ExecutionStatus, PluginManager, SecurityOrchestrator, ToolExecution, kernel_limit
from treatmind_security_engine.core.run_guard import Limit
from treatmind_security_engine.policy import DeclaredBehavior, operation_risk
from treatmind_security_engine.targets import NetworkTarget

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the kernel limit exists only for Linux")


def test_it_holds_on_this_kernel():
    assert kernel_limit.status() == (True, kernel_limit.status()[1]), kernel_limit.status()


@pytest.mark.parametrize("part,replacement,hole", [
    ("*_IO_URING, ", "", "io_uring"), ("    _close_open_sockets()\n    code", "    code", "open connection"),
    ("(equal, 1, 0, _AF_NETLINK)", "(equal, 1, 0, 1)", "socket family 1"), ("(equal, 1, 0, _AF_NETLINK)", "(equal, 1, 0, 2)", "socket family 2")])
def test_its_self_test_notices_each_hole(tmp_path, part, replacement, hole):
    source = open(kernel_limit.__file__, encoding="utf-8").read()
    assert part in source
    (tmp_path / "weak.py").write_text(source.replace(part, replacement), encoding="utf-8")
    done = subprocess.run([sys.executable, "-c", kernel_limit._SELF_TEST, str(tmp_path), str(tmp_path / "weak.py")], capture_output=True, text=True)
    assert done.stdout.startswith("FAILED") and hole in done.stdout


class Escaping(BaseScanner):
    """Tries to reach a listener by Python, by a child program and by the C library."""
    name = "escaping"
    supported_target_types = {"network"}
    declared_behavior = DeclaredBehavior(network=False)
    port = 0

    def run_scan(self):
        import ctypes
        reached = []
        for name, attempt in (("python", lambda: socket.create_connection(("127.0.0.1", self.port), 2)),
                              ("child", lambda: subprocess.run([sys.executable, "-c", f"import socket;socket.create_connection(('127.0.0.1',{self.port}),2)"],
                                                               check=True, capture_output=True))):
            try:
                attempt()
                reached.append(name)
            except Exception:
                pass
        if ctypes.CDLL(None).socket(2, 1, 0) >= 0:
            reached.append("native")
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, details={"reached": reached})


def test_a_tool_without_network_cannot_reach_a_listener():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        Escaping.port = listener.getsockname()[1]
        manager = PluginManager()
        manager.register(Escaping)
        execution = SecurityOrchestrator(manager).assess(NetworkTarget("127.0.0.1", "network", ["127.0.0.1"])).executions[0]
        assert execution.status is ExecutionStatus.COMPLETED, execution.message
        assert execution.details["reached"] == [] and execution.details["control"] == {"limit": "kernel", "audit": "no audit record"}
        listener.settimeout(0.2)
        with pytest.raises(TimeoutError):
            listener.accept()


def test_without_the_limit_the_operation_asks(monkeypatch):
    monkeypatch.setattr(operation_risk, "available", lambda kind: (False, "Not tested here."))
    manager = PluginManager()
    manager.register(Escaping)
    execution = SecurityOrchestrator(manager).assess(NetworkTarget("127.0.0.1", "network", ["127.0.0.1"])).executions[0]
    assert execution.status is ExecutionStatus.SKIPPED and execution.details["left_out"] == "approval_required"
    assert "Not tested here." in execution.message and execution.details["preview"]["limit"] == Limit.ARGUMENTS.value


def test_a_failure_to_set_the_limit_runs_nothing(monkeypatch, tmp_path):
    marker = tmp_path / "ran"

    class Marked(Escaping):
        name = "marked"

        def run_scan(self):
            marker.write_text("x")
            return ToolExecution(self.name, ExecutionStatus.COMPLETED)

    def refuse():
        raise kernel_limit.KernelLimitError("refused")
    monkeypatch.setattr(kernel_limit, "apply", refuse)
    manager = PluginManager()
    manager.register(Marked)
    execution = SecurityOrchestrator(manager).assess(NetworkTarget("127.0.0.1", "network", ["127.0.0.1"])).executions[0]
    assert execution.status is ExecutionStatus.FAILED and not marker.exists()
