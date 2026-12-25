"""The installer with a stand-in for pip. The real installation is tested in CI."""
import dataclasses
import json
import subprocess
import sys
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace

import pytest

from _fake_pip import FakePip, fake_installed
from test_dependency_compatibility import machine
from treatmind_security_engine.dependencies import environment, installer, planner
from treatmind_security_engine.dependencies.environment import MARKER, Environment, Interpreter, python_in

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project folder with the real lock files, and a simulated pip."""
    (tmp_path / "requirements").symlink_to(ROOT / "requirements", target_is_directory=True)
    pip = FakePip()
    monkeypatch.setattr(installer, "run", pip)
    monkeypatch.setattr(installer, "installed_packages", fake_installed)

    def look(path):
        path = Path(path)
        if not path.exists():
            return Environment(path)
        return Environment(path, True, Interpreter("x", (3, 13, 0)), (path / MARKER).is_file(), fake_installed(path))
    monkeypatch.setattr(planner, "inspect_environment", look)
    pip.root, pip.said, pip.waited = tmp_path, [], []
    pip.plan = lambda *groups, **options: planner.make_plan(tmp_path, groups, machine=machine(), check_conflicts=False, **options)
    pip.apply = lambda plan: installer.apply(plan, tell=pip.said.append, sleep=pip.waited.append)
    return pip


def pip_installs(pip):
    return [call for call in pip.calls if "-r" in call]


def test_a_plan_changes_nothing(project):
    text = planner.render(project.plan("all"))
    assert "to install" in text and not (project.root / ".venv").exists() and project.calls == []


def test_it_installs_locked_files_with_hashes_into_the_environment_only(project):
    states = project.apply(project.plan("blue-team-siem"))
    assert states["main"]["groups"]["blue-team-siem"]["status"] == "installed" and states["main"]["groups"]["treatmind"]["status"] == "installed"
    for call in project.calls:
        assert call[0].startswith(str(project.root / ".venv"))
    for call in pip_installs(project):
        assert {"--require-hashes", "--no-deps", "--no-build-isolation", "--only-binary"} <= set(call) and "--no-input" in call
        assert not {"--user", "--break-system-packages", "--force-reinstall", "--index-url", "--extra-index-url"} & set(call)
    assert {"requests", "pysigma", "setuptools"} <= set(fake_installed(project.root / ".venv"))


def test_a_second_run_installs_nothing(project):
    project.apply(project.plan("blue-team-siem"))
    project.calls.clear()
    plan = project.plan("blue-team-siem")
    assert not plan.create and not any(group.pending() for group in plan.groups)
    project.apply(plan)
    assert pip_installs(project) == []


def test_an_interrupted_run_continues(project):
    project.crash_at = "cryptography"
    with pytest.raises(KeyboardInterrupt):
        project.apply(project.plan("blue-team-siem", "blue-team-cryptography"))
    state = installer.read_state(project.root / ".venv")
    assert set(state["groups"]) == {"core", "treatmind", "blue-team-siem"}
    project.crash_at = None
    plan = project.plan("blue-team-siem", "blue-team-cryptography")
    assert [group.name for group in plan.groups if group.pending()] == ["blue-team-cryptography"]
    assert project.apply(plan)["main"]["groups"]["blue-team-cryptography"]["status"] == "installed"


def test_one_broken_package_does_not_stop_the_others(project):
    project.broken = {"yara-x"}
    groups = project.apply(project.plan("blue-team-malware", "blue-team-cryptography"))["main"]["groups"]
    assert groups["blue-team-malware"]["status"] == "partly installed" and set(groups["blue-team-malware"]["failed"]) == {"yara-x"}
    assert "Log: treatmind-logs/blue-team-malware-yara-x.log" in groups["blue-team-malware"]["failed"]["yara-x"]
    assert (project.root / ".venv/treatmind-logs/blue-team-malware-yara-x.log").is_file()
    assert groups["blue-team-cryptography"]["status"] == "installed" and "oletools" in fake_installed(project.root / ".venv")


def test_only_network_errors_are_repeated_at_most_twice(project):
    project.network_errors = 2
    assert project.apply(project.plan("blue-team-cryptography"))["main"]["groups"]["core"]["status"] == "installed"
    assert project.waited == [2.0, 4.0]
    project.waited.clear()
    project.network_errors = 3
    result = project.apply(project.plan("reporting"))["main"]["groups"]["reporting"]
    assert result["status"] == "failed" and "index could not be reached" in str(result["failed"]) and project.waited == [2.0, 4.0]
    project.broken = {"httpx"}
    project.waited.clear()
    project.apply(project.plan("web"))
    assert project.waited == []


def test_logs_contain_no_sign_in(project, monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "synthetic-0123456789")
    project.network_errors = 1
    project.apply(project.plan("blue-team-cryptography"))
    text = "".join(path.read_text() for path in (project.root / ".venv/treatmind-logs").iterdir())
    assert "user:word" not in text and "[sign-in]@index.example" in text
    assert "synthetic-0123456789" not in installer.clean("failed with synthetic-0123456789")


def test_an_environment_of_somebody_else_only_gets_additions(project):
    (project.root / ".venv").mkdir()
    (project.root / ".venv/fake-packages.json").write_text(json.dumps({"requests": "0.0.1"}))
    plan = project.plan("blue-team-siem")
    assert plan.environment.path.name == ".venv-py313" and "stays as it is" in plan.notes[0]
    project.apply(plan)
    assert fake_installed(project.root / ".venv") == {"requests": "0.0.1"} and not (project.root / ".venv" / MARKER).exists()


def test_checkov_goes_into_its_own_environment(project):
    states = project.apply(project.plan("blue-team-cloud"))
    assert set(states) == {"main", "checkov"} and "checkov" in fake_installed(project.root / ".venv-checkov")
    assert "checkov" not in fake_installed(project.root / ".venv")


def test_a_blocked_plan_is_not_applied(project):
    with pytest.raises(RuntimeError, match="inside the project"):
        project.apply(project.plan("web", environment="../x"))


def test_a_damaged_state_file_starts_again(tmp_path):
    (tmp_path / installer.STATE).write_text("{broken")
    assert installer.read_state(tmp_path) == {"groups": {}}


def test_programs_are_started_without_a_shell():
    for path in (ROOT / "treatmind_security_engine/dependencies").glob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "shell=True" not in text and "os.system" not in text, path.name
    assert environment.run(["python3" if environment.os.name != "nt" else "python", "-c", "print('$HOME; x')"]).stdout.strip() == "$HOME; x"


def test_without_a_lock_file_the_build_tool_comes_first(project):
    """TreatMind itself is linked into the environment with it. Without it, that step failed on Kali."""
    plan = planner.make_plan(project.root, ["web"], machine=machine(pythons=((3, 14),)), python="3.14", without_lock=True, check_conflicts=False)
    assert [step.name for step in plan.groups[0].steps] == ["setuptools"]
    project.apply(plan)
    assert "setuptools" in project.calls[0][-1] or "setuptools" in fake_installed(project.root / ".venv")
    assert "--editable" in project.calls[1] and "--require-hashes" not in project.calls[0]


# ---------------------------------------------------------------- python-nmap 0.8 renamed its module
def environment_with(folder, module):
    """A real, empty environment with one module, so that the import check really starts Python."""
    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(folder)], check=True, timeout=60)
    site = subprocess.run([str(python_in(folder)), "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"],
                          capture_output=True, text=True, check=True, timeout=60).stdout.strip()
    Path(site, module).mkdir()
    Path(site, module, "__init__.py").write_text("class PortScanner: pass\n")
    return SimpleNamespace(environment=SimpleNamespace(path=folder))


@pytest.mark.parametrize("module, works", [("nmap", True), ("python_nmap", False)])
def test_the_import_check_needs_the_module_that_treatmind_uses(tmp_path, module, works):
    failed = installer.check_imports(environment_with(tmp_path / "env", module), SimpleNamespace(name="network"), {"python-nmap": "0"})
    assert failed == {} if works else "No module named 'nmap'" in failed["python-nmap"]


def test_the_installed_python_nmap_offers_the_expected_module():
    nmap = pytest.importorskip("nmap")
    assert planner.version_key(metadata.version("python-nmap")) < (0, 8) and callable(nmap.PortScanner)


def on_python_3_14(project, monkeypatch):
    look = planner.inspect_environment
    monkeypatch.setattr(planner, "inspect_environment", lambda path: dataclasses.replace(look(path), python=Interpreter("x", (3, 14, 0))))
    return planner.make_plan(project.root, ["network"], machine=machine(pythons=((3, 14),)), python="3.14", without_lock=True, check_conflicts=False)


def test_on_python_3_14_pip_is_asked_for_a_version_below_the_limit(project, monkeypatch):
    requested = []
    real = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *args, **options: requested.append(real(self, *args, **options)) or requested[-1])
    states = project.apply(on_python_3_14(project, monkeypatch))
    assert any("python-nmap>=0.7.1,<0.8\n" in text for text in requested)
    assert states["main"]["groups"]["network"]["status"] == "installed"


def test_an_installed_version_above_the_limit_is_reported_and_never_downgraded(project, monkeypatch):
    project.apply(on_python_3_14(project, monkeypatch))
    store = project.root / ".venv" / "fake-packages.json"
    store.write_text(json.dumps({**fake_installed(store.parent), "python-nmap": "0.8.3", "scapy": "2.0"}))
    problem = "It is installed but cannot be imported. ModuleNotFoundError: No module named 'nmap'"
    monkeypatch.setattr(installer, "check_imports", lambda plan, group, present: {"python-nmap": problem} if group.name == "network" else {})
    project.calls.clear()
    plan = on_python_3_14(project, monkeypatch)
    assert "python-nmap 0.8.3: left out. Version 0.8.3 is installed, and TreatMind needs one below 0.8." in planner.render(plan)
    group = project.apply(plan)["main"]["groups"]["network"]
    after = fake_installed(store.parent)
    assert after["python-nmap"] == "0.8.3" and after["scapy"] == "2.5"  # the rest of the group is still brought up to date
    assert group["status"] != "installed" and group["left_out"]["python-nmap"].startswith("Version 0.8.3 is installed")
    assert group["failed"]["python-nmap"].startswith("Version 0.8.3 is installed") and group["failed"]["python-nmap"].endswith(problem)
