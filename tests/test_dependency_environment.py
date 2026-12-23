"""Looking at a machine and at environments. The real parts run on this machine; simulated parts say so."""
import os
import sys
import venv

import pytest

from treatmind_security_engine.dependencies import environment as e
from treatmind_security_engine.registry import availability


def test_this_machine_is_described_without_changing_it(tmp_path):
    before = sorted(tmp_path.iterdir())
    machine = e.discover(tmp_path)
    assert machine.free_disk > 0 and machine.architecture and machine.release
    assert sys.version_info[:3] in {item.version for item in machine.pythons}
    assert set(machine.programs) >= {"nmap", "tshark", "docker", "checkov"}
    assert all(path is None or os.path.isfile(path) for path in machine.programs.values())
    assert sorted(tmp_path.iterdir()) == before


def test_environments_are_recognized(tmp_path):
    assert not e.inspect_environment(tmp_path / "missing").exists
    (tmp_path / "folder").mkdir()
    assert "not a virtual environment" in e.inspect_environment(tmp_path / "folder").problem
    venv.create(tmp_path / "real", with_pip=False, symlinks=os.name != "nt")
    real = e.inspect_environment(tmp_path / "real")
    assert real.python.version == sys.version_info[:3] and not real.ours and not real.problem
    (tmp_path / "real" / e.MARKER).write_text("{}")
    assert e.inspect_environment(tmp_path / "real").ours
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "pyvenv.cfg").write_text("version = 3.13\n")
    assert "does not start" in e.inspect_environment(tmp_path / "broken").problem


def test_a_program_that_is_not_python_is_not_taken_for_one(tmp_path):
    path = tmp_path / "python3"
    path.write_text("not a program")
    assert e.inspect_python(path) is None


@pytest.mark.skipif(os.name == "nt", reason="uses a shell script")
def test_checkov_is_found_in_its_own_environment(tmp_path, monkeypatch):
    own = tmp_path / ".venv-checkov" / "bin"
    own.mkdir(parents=True)
    (own / "checkov").write_text("#!/bin/sh\n")
    monkeypatch.setattr(sys, "prefix", str(tmp_path / ".venv"))
    monkeypatch.setattr(availability.shutil, "which", lambda name: None)
    assert availability.locate_program("checkov") == str(own / "checkov")
    assert availability.locate_program("nmap") is None


def test_a_windows_start_file_uses_the_python_beside_it(tmp_path):
    """checkov.cmd takes the first Python on PATH, where Checkov is not installed."""
    from treatmind_security_engine.scanners.blue_team.base import start_command
    command = tmp_path / "checkov.cmd"
    command.write_text("@echo off")
    assert start_command(str(command)) == [str(command)] and start_command("/usr/bin/nmap") == ["/usr/bin/nmap"]
    for name in ("checkov", "python.exe"):
        (tmp_path / name).write_text("")
    assert start_command(str(command)) == [str(tmp_path / "python.exe"), str(tmp_path / "checkov")]
