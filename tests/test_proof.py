"""What ends a proof, and controlled runs under the operation rules."""
import platform
import sys

import pytest

from treatmind_security_engine.core import name_resolution
from treatmind_security_engine.policy import AuditLog
from treatmind_security_engine.verification import environment_fingerprint, verify_in_subprocess
from treatmind_security_engine.verification import runner


@pytest.mark.skipif(sys.platform != "linux", reason="uses Linux release names")
def test_a_new_kernel_build_keeps_the_proof_and_a_new_series_ends_it(monkeypatch):
    def fingerprint(release, version="1", edition=("ubuntu", "24.04")):
        monkeypatch.setattr(platform, "release", lambda: release)
        monkeypatch.setattr(platform, "freedesktop_os_release", lambda: {"ID": edition[0], "VERSION_ID": edition[1]})
        return environment_fingerprint("log-analysis")
    first = fingerprint("6.18.44-build-4990")
    assert fingerprint("6.18.44-build-5705") == first == fingerprint("6.18.51")
    assert fingerprint("6.19.0") != first and fingerprint("6.18.44", edition=("ubuntu", "26.04")) != first
    monkeypatch.setattr(platform, "python_version", lambda: "3.99.0")
    monkeypatch.setattr(sys, "version", "3.99.0 (another build)")
    assert fingerprint("6.18.44-build-4990") != first


def test_the_python_of_an_outside_program_is_reported(tmp_path, monkeypatch):
    from treatmind_security_engine.scanners.blue_team import base
    (tmp_path / "bin").mkdir()
    (tmp_path / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.3\n")
    program = tmp_path / "bin" / "checkov"
    program.write_text(f"#!{tmp_path / 'bin' / 'python'}\n")
    monkeypatch.setattr(base, "find_program", lambda name: str(program))
    assert runner.program_python("checkov") == "3.12.3"
    program.write_text("#!/bin/sh\n")
    assert runner.program_python("checkov") is None


def test_the_dns_tool_is_proven_without_an_outside_server():
    pytest.importorskip("dns")
    if sys.platform != "linux":
        pytest.skip("needs the library gate")
    result = verify_in_subprocess("dns", sample_dns=True)
    assert result.outcome == "VERIFIED", result.reason


def test_a_sample_server_must_be_on_this_machine():
    with pytest.raises(ValueError):
        with name_resolution.sample_servers("192.0.2.53", 53):
            pass
    assert name_resolution.sample_in_use() is None


def test_a_controlled_run_that_asks_is_left_out_and_says_how_to_allow_it(tmp_path):
    pytest.importorskip("requests")
    pytest.importorskip("wafw00f")
    result = verify_in_subprocess("wafw00f")
    assert result.outcome == "SKIPPED" and "--approve wafw00f.fingerprint_waf" in result.reason
    assert result.needs["code"] == "approval_required"
    result = verify_in_subprocess("wafw00f", approvals=["wafw00f.fingerprint_waf"], audit_database=tmp_path / "audit.db")
    assert result.outcome == "VERIFIED", result.reason
    with AuditLog(tmp_path / "audit.db") as log:
        assert [item["kind"] for item in log.records()] == ["decision", "start", "end"]


def test_reading_a_version_contacts_nobody(tmp_path, monkeypatch):
    """``checkov --version`` asks pypi.org for updates. TreatMind reads the version from files and never starts it for that."""
    from treatmind_security_engine.scanners.blue_team import base
    packages = tmp_path / "lib" / "python3.12" / "site-packages" / "checkov-3.4.15.dist-info"
    packages.mkdir(parents=True)
    (packages / "METADATA").write_text("Metadata-Version: 2.1\nName: checkov\nVersion: 3.4.15\n")
    (tmp_path / "pyvenv.cfg").write_text("version = 3.12.3\n")
    (tmp_path / "bin").mkdir()
    program = tmp_path / "bin" / "checkov"
    program.write_text(f"#!{tmp_path / 'bin' / 'python'}\n")
    monkeypatch.setattr(base, "find_program", lambda name: str(program))
    monkeypatch.setattr(runner.subprocess, "run", lambda *_, **__: pytest.fail("a program was started"))
    assert runner.program_versions("checkov") == {"checkov": "3.4.15"}


@pytest.mark.skipif(sys.platform != "linux", reason="uses the kernel limit")
def test_version_queries_of_other_programs_run_without_network(tmp_path):
    import socket
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        program = tmp_path / "nmap"
        program.write_text(f"#!{sys.executable}\nimport socket\ntry: socket.create_connection(('127.0.0.1', {listener.getsockname()[1]}), 1)\n"
                           "except PermissionError: pass\nprint('Nmap version 7.94')\n")
        program.chmod(0o755)
        assert runner._program_version(str(program), "nmap", 1) == "7.94"
        listener.settimeout(0.2)
        with pytest.raises(TimeoutError):
            listener.accept()


def test_the_sample_dns_test_never_falls_back_to_the_real_server(monkeypatch):
    """On Windows the tool's process starts anew and would not know the sample server."""
    pytest.importorskip("dns")
    from treatmind_security_engine.core import isolation
    monkeypatch.setattr(isolation, "default_start_method", lambda: "spawn")
    result = runner.verify_tool("dns", sample_dns=True)
    assert result.outcome == "SKIPPED" and "sample DNS server" in result.reason
