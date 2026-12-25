"""Versions, markers, lock files and conflicts."""
import re
from pathlib import Path

import pytest

from treatmind_security_engine.dependencies import compatibility as c
from treatmind_security_engine.dependencies import planner
from treatmind_security_engine.dependencies.environment import Environment, Interpreter, Machine
from treatmind_security_engine.registry import dependency_manifest as m

ROOT = Path(__file__).resolve().parents[1]
LOCKS = {target[:3]: ROOT / "requirements" / "locks" / c.lock_name(*target[:3]) for target in c.LOCK_TARGETS}


def machine(system="Linux", architecture="x86_64", pythons=((3, 13),), compiler="/usr/bin/cc", programs=None):
    """Simulated: a machine with these properties."""
    return Machine(system, f"simulated {system}", architecture, None, 10 ** 12, None, compiler,
                   tuple(Interpreter(f"/simulated/python{a}.{b}", (a, b, 0)) for a, b in pythons), programs or {})


@pytest.mark.parametrize("target", LOCKS)
def test_lock_files_are_complete_and_satisfy_the_manifest(target):
    system, python, label = target
    lock = c.read_lock(LOCKS[target])
    wanted = [item for item in m.PACKAGES.values() if item.environment == label and c.marker_applies(item.marker, python)]
    for package in wanted:
        entry = lock[c.normalized(package.name)]
        assert planner.version_key(entry.version) >= planner.version_key(package.minimum) and entry.groups, package.name
        assert not package.below or planner.version_key(entry.version) < planner.version_key(package.below), package.name
    assert all(re.search(r"--hash=sha256:[0-9a-f]{64}", item.text) and "# groups" not in item.text for item in lock.values())
    assert "://" not in LOCKS[target].read_text(encoding="utf-8")  # no address of a private index


def test_only_named_packages_may_be_built_from_source():
    python = (3, 13)
    assert c.source_build("netifaces", python) == "compiler" and c.source_build("python_nmap", python) == "python" and c.source_build("requests", python) == ""
    assert c.source_build("yara-python", python) == "" and c.source_build("yara-python", (3, 14)) == "compiler"  # ready-made up to 3.13


def test_a_lock_file_counts_only_for_its_own_system():
    assert c.find_lock(ROOT, "Linux", "x86_64", (3, 13)) and c.find_lock(ROOT, "Windows", "AMD64", (3, 13))
    for other in (("Linux", "aarch64", (3, 13)), ("Linux", "x86_64", (3, 12)), ("Darwin", "x86_64", (3, 13))):
        assert c.find_lock(ROOT, *other) is None
    plan = planner.make_plan(ROOT, ["web"], machine=machine(architecture="aarch64"), environment=".venv-simulated")
    assert plan.lock is None and "--without-lock" in plan.blockers[0]


def test_a_lock_entry_without_a_hash_is_refused(tmp_path):
    (tmp_path / "lock.txt").write_text("sample==1.0\n    # groups: web\n")
    with pytest.raises(ValueError, match="no hash"):
        c.read_lock(tmp_path / "lock.txt")


def test_the_baseline_is_preferred_and_untested_versions_need_a_wish():
    chosen, _ = planner.choose_python(machine(pythons=((3, 14), (3, 13), (3, 12))), None)
    assert chosen.series == (3, 13)
    chosen, _ = planner.choose_python(machine(pythons=((3, 14), (3, 11))), None)
    assert chosen.series == (3, 11)
    chosen, problem = planner.choose_python(machine(pythons=((3, 14),)), None)
    assert chosen is None and "not tested" in problem and "--python 3.14 --without-lock" in problem
    assert planner.choose_python(machine(pythons=((3, 14),)), "3.14")[0].series == (3, 14)
    plan = planner.make_plan(ROOT, ["binary"], machine=machine(pythons=((3, 14),)), python="3.14", without_lock=True, check_conflicts=False,
                             environment=".venv-simulated")
    ropper, = [step for group in plan.groups for step in group.steps if step.name == "ropper"]
    assert ropper.action == "left out" and "Not offered for Python 3.14" in ropper.reason and "NOT_VERIFIED" in " ".join(plan.notes)


def test_without_a_compiler_only_that_package_is_left_out():
    plan = planner.make_plan(ROOT, ["interface-inventory", "network"], machine=machine(compiler=None), environment=".venv-simulated")
    steps = {step.name: step for group in plan.groups for step in group.steps}
    assert steps["netifaces"].action == "left out" and "C compiler" in steps["netifaces"].reason
    assert steps["python-nmap"].action == "install" and "plain Python" in steps["python-nmap"].reason


def test_python_3_14_gets_a_python_nmap_that_can_be_imported():
    """Version 0.8 needs Python 3.14 and renamed its module, so only 3.14 was offered it."""
    from packaging.requirements import Requirement
    entry = m.PACKAGES["python-nmap"].requirement
    published = ["0.6.4", "0.7.1", "0.8", "0.8.1", "0.8.2", "0.8.3", "0.9", "1.0"]
    assert list(Requirement(entry).specifier.filter(published)) == ["0.7.1"]
    plan = planner.make_plan(ROOT, ["network"], machine=machine(pythons=((3, 14),)), python="3.14", without_lock=True, check_conflicts=False,
                             environment=".venv-simulated")
    nmap, = [step for group in plan.groups for step in group.steps if step.name == "python-nmap"]
    assert nmap.action == "install" and nmap.entry == entry and entry in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


@pytest.mark.parametrize("present, action", [("0.6.4", "update"), ("0.7.1", "present"), ("0.7.9", "present"), ("0.8", "left out"), ("0.8.3", "left out")])
def test_a_version_that_no_longer_works_is_named_and_not_downgraded(monkeypatch, present, action):
    """python-nmap 0.8 has another module name. It needs Python 3.14, where no lock file fixes the version."""
    monkeypatch.setattr(planner, "inspect_environment", lambda path: Environment(path, True, Interpreter("x", (3, 14, 0)), True, {"python-nmap": present}))
    plan = planner.make_plan(ROOT, ["network"], machine=machine(pythons=((3, 14),)), python="3.14", without_lock=True, check_conflicts=False,
                             environment=".venv-simulated")
    nmap, = [step for group in plan.groups for step in group.steps if step.name == "python-nmap"]
    assert nmap.action == action
    if action == "left out":
        assert f"Version {present} is installed" in nmap.reason and "below 0.8. Nothing is downgraded" in nmap.reason
        assert "Uninstall python-nmap" in nmap.reason and nmap.version == present and not nmap.entry


def test_missing_programs_are_named_with_their_tools():
    plan = planner.make_plan(ROOT, ["network", "blue-team-network"], machine=machine(), environment=".venv-simulated")
    assert {item["program"]: item["tools"] for item in plan.programs} == {"nmap": ["nmap"], "tshark": ["pyshark"], "suricata": ["suricata"]}


def test_checkov_always_gets_its_own_environment_and_the_conflict_is_explained(monkeypatch):
    asked = []

    def answer(python, versions):
        asked.append(versions)
        return c.Resolution(False, {}, "checkov 3 depends on packaging<24")
    monkeypatch.setattr(planner, "fit_together", answer)
    plan = planner.make_plan(ROOT, ["blue-team"], machine=machine(), environment=".venv-simulated")
    own, = plan.own
    assert own.environment.path.name == ".venv-simulated-checkov" and own.conflicts[0]["tools"] == ["checkov", "sigma"]
    assert own.conflicts[0]["alternatives"] and "own environment" in own.conflicts[0]["recommendation"]
    assert set(asked[0]) == {"checkov", "pysigma"} and all(asked[0].values())  # exact versions, or pip would pick years-old ones
    assert "checkov" not in {step.name for group in plan.groups for step in group.steps}


def test_a_conflict_without_a_lock_file_stops_the_plan(monkeypatch):
    monkeypatch.setattr(planner, "resolve", lambda *_, **__: c.Resolution(False, {}, "The conflict is caused by: a and b"))
    plan = planner.make_plan(ROOT, ["web"], machine=machine(pythons=((3, 12),)), without_lock=True, environment=".venv-simulated")
    assert plan.conflicts and "requests" in plan.conflicts[0]["tools"] and plan.blockers


@pytest.mark.parametrize("installed,ours,python,expected", [
    ({}, True, (3, 13), ".venv"), ({"requests": "0.0.1"}, True, (3, 13), ".venv"),
    ({"requests": "0.0.1"}, False, (3, 13), ".venv-py313"),   # somebody else's environment is never changed
    ({}, False, (3, 13), ".venv"), ({}, True, (3, 12), ".venv-py313")])
def test_which_environment_is_used(monkeypatch, installed, ours, python, expected):
    def look(path):
        path = Path(path)
        return Environment(path, True, Interpreter("x", (*python, 0)), ours, installed) if path.name == ".venv" else Environment(path)
    monkeypatch.setattr(planner, "inspect_environment", look)
    plan = planner.make_plan(ROOT, ["web"], machine=machine())
    assert plan.environment.path.name == expected and not plan.blockers


@pytest.mark.parametrize("path", ["..", "../other", "/tmp/elsewhere", "."])
def test_an_environment_outside_the_project_is_refused(path):
    plan = planner.make_plan(ROOT, ["web"], machine=machine(), environment=path)
    assert "inside the project" in plan.blockers[0]


def test_nothing_is_downgraded(monkeypatch):
    monkeypatch.setattr(planner, "inspect_environment", lambda path: Environment(
        Path(path), True, Interpreter("x", (3, 13, 0)), True, {"requests": "999.0", "httpx": "0.1"}))
    plan = planner.make_plan(ROOT, ["web"], machine=machine())
    steps = {step.name: step for group in plan.groups for step in group.steps}
    assert steps["requests"].action == "left out" and "Nothing is downgraded" in steps["requests"].reason and steps["httpx"].action == "update"


def test_network_errors_are_told_apart():
    assert c.is_network_error("ReadTimeoutError: Read timed out.") and not c.is_network_error("ERROR: No matching distribution found for sample")


def test_a_python_without_pip_is_not_called_a_conflict(monkeypatch):
    """Debian and Kali leave pip out of the system's Python."""
    import subprocess
    calls = []

    def run(arguments, **_):
        calls.append([str(item) for item in arguments])
        if arguments[0] == "/usr/bin/python3" and "pip" in arguments:
            return subprocess.CompletedProcess(arguments, 1, "", "/usr/bin/python3: No module named pip")
        if "install" in arguments:
            return subprocess.CompletedProcess(arguments, 1, "", "ERROR: something else")
        return subprocess.CompletedProcess(arguments, 0, "", "")
    monkeypatch.setattr(c, "run", run)
    with pytest.raises(RuntimeError, match="could not check"):
        c.resolve(Interpreter("/usr/bin/python3", (3, 14, 0)), ["requests"])
    assert calls[1][1:3] == ["-m", "venv"] and calls[2][0] != "/usr/bin/python3"
    plan = planner.make_plan(ROOT, ["web"], machine=machine(pythons=((3, 12),)), without_lock=True, environment=".venv-simulated")
    assert plan.conflicts == [] and "could not be checked" in plan.blockers[0]
