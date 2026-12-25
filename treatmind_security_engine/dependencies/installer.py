"""Carries out a plan inside virtual environments of this project. It deletes nothing and downgrades nothing."""
from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ..registry.dependency_manifest import GROUPS, PACKAGES, source_builds
from .compatibility import is_network_error
from .environment import MARKER, installed_packages, normalized, python_in, run
from .planner import GroupPlan, Plan

STATE = "treatmind-state.json"
LOGS = "treatmind-logs"
NETWORK_RETRIES = 2


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean(text: str) -> str:
    """Remove sign-ins of private package indexes and configured credentials from a log."""
    from ..core.credentials import scrub
    return scrub(re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s:@]+(?::[^/\s@]*)?@", r"\1[sign-in]@", text))


def read_state(environment: Path) -> dict[str, Any]:
    try:
        value = json.loads(Path(environment, STATE).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) and isinstance(value.get("groups"), dict) else {"groups": {}}
    except (OSError, ValueError):
        return {"groups": {}}


def write_state(environment: Path, state: dict[str, Any]) -> None:
    """Written completely or not at all, so that an interrupted run can continue."""
    partial = Path(environment, STATE + ".part")
    partial.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    partial.replace(Path(environment, STATE))


def create_environment(plan: Plan) -> None:
    path = plan.environment.path
    done = run([plan.python.path, "-m", "venv", str(path)], timeout=300)
    if done.returncode:
        raise RuntimeError("The environment could not be created: " + clean((done.stderr or done.stdout).strip())[-600:])
    Path(path, MARKER).write_text(json.dumps({"created": _now(), "created_by": "tools/install_dependencies.py", "label": plan.label}) + "\n", encoding="utf-8")


def _pip(environment: Path, arguments: list[str], log: Path, sleep: Callable[[float], None], timeout: float = 3600) -> tuple[bool, str]:
    """Run pip. Only network errors are repeated, at most twice."""
    text = ""
    for attempt in range(1 + NETWORK_RETRIES):
        try:
            done = run([str(python_in(environment)), "-m", "pip", "--disable-pip-version-check", "--no-input", *arguments], timeout=timeout)
            output, passed = done.stdout + done.stderr, done.returncode == 0
        except subprocess.TimeoutExpired:
            output, passed = "pip did not finish in time.", False
        text += f"--- attempt {attempt + 1}\n{clean(output)}\n"
        log.parent.mkdir(exist_ok=True)
        log.write_text(text, encoding="utf-8")
        if passed or not is_network_error(output):
            return passed, text
        if attempt < NETWORK_RETRIES:
            sleep(2.0 * 2 ** attempt)
    return False, text


def install_group(plan: Plan, group: GroupPlan, sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    environment, pending = plan.environment.path, group.pending()
    log = Path(environment, LOGS, group.name + ".log")
    result: dict[str, Any] = {"status": "installed", "finished": _now(), "failed": {}, "left_out": {
        item.name: item.reason for item in group.steps if item.action == "left out"}}
    if pending:
        with tempfile.TemporaryDirectory(prefix="treatmind-install-") as folder:
            source = Path(folder, "requirements.txt")

            def attempt(steps, target: Path) -> tuple[bool, str]:
                source.write_text("\n".join(item.entry.rstrip("\n") for item in steps) + "\n", encoding="utf-8")
                options = ["install", "--only-binary", ":all:", "--no-binary", ",".join(sorted(source_builds(plan.python.series))), "-r", str(source)]
                if plan.lock:
                    # Exactly the locked files. Source packages are built with the locked setuptools, not with a new download.
                    options[1:1] = ["--require-hashes", "--no-deps", "--no-build-isolation"]
                return _pip(environment, options, target, sleep)
            passed, text = attempt(pending, log)
            if not passed and len(pending) > 1 and not is_network_error(text.rpartition("--- attempt")[2]):
                # Find out which package fails, so that the others of the group are still installed.
                for item in pending:
                    alone, _ = attempt([item], Path(environment, LOGS, f"{group.name}-{normalized(item.name)}.log"))
                    if not alone:
                        result["failed"][item.name] = f"The installation failed. Log: {LOGS}/{group.name}-{normalized(item.name)}.log"
            elif not passed:
                reason = "The package index could not be reached." if is_network_error(text.rpartition("--- attempt")[2]) else "The installation failed."
                result["failed"] = {item.name: f"{reason} Log: {LOGS}/{group.name}.log" for item in pending}
    present = installed_packages(environment)
    for item in pending:
        if item.name not in result["failed"] and (normalized(item.name) not in present or (plan.lock and present[normalized(item.name)] != item.version)):
            result["failed"][item.name] = "It is not installed in the expected version."
    for name, problem in check_imports(plan, group, present).items():
        # A package that was left out on purpose can be the cause, so say that first.
        result["failed"][name] = " ".join(filter(None, (result["left_out"].get(name), problem)))
    if result["failed"]:
        result["status"] = "failed" if len(result["failed"]) >= len(pending) else "partly installed"
    result["finished"] = _now()
    return result


def check_imports(plan: Plan, group: GroupPlan, present: dict[str, str]) -> dict[str, str]:
    """Import the group's own packages in the new environment. This shows that they start, not that a tool works."""
    names = GROUPS[group.name].packages if group.name in GROUPS else ()
    modules = {PACKAGES[name.lower()].name: PACKAGES[name.lower()].modules for name in names if normalized(name) in present}
    code = ("import importlib,json,sys;r={}\nfor n,ms in json.loads(sys.argv[1]).items():\n for m in ms:\n  try: importlib.import_module(m)\n"
            "  except BaseException as e: r[n]=type(e).__name__+': '+str(e)[:200]\nprint('\\n'+json.dumps(r))")
    if not modules:
        return {}
    try:
        done = run([str(python_in(plan.environment.path)), "-c", code, json.dumps(modules)], timeout=300)
        return {name: "It is installed but cannot be imported. " + clean(text) for name, text in json.loads(done.stdout.splitlines()[-1]).items()}
    except (subprocess.TimeoutExpired, ValueError, IndexError):
        return {name: "The import check did not finish." for name in modules}


def install_treatmind(plan: Plan, sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """Add TreatMind itself as a link to this project folder, with its commands."""
    options = ["install", "--no-deps", "--no-build-isolation", "--editable", str(plan.root)]
    passed, _ = _pip(plan.environment.path, options, Path(plan.environment.path, LOGS, "treatmind.log"), sleep)
    return {"status": "installed" if passed else "failed", "finished": _now(), "left_out": {},
            "failed": {} if passed else {"treatmind-security-engine": f"The installation failed. Log: {LOGS}/treatmind.log"}}


def apply(plan: Plan, *, tell: Callable[[str], None] = print, sleep: Callable[[float], None] = time.sleep) -> dict[str, Any]:
    """Install group by group. The state is saved after each one; a failed group does not stop the others."""
    if plan.blockers:
        raise RuntimeError("; ".join(plan.blockers))
    if plan.create:
        tell(f"Creating {plan.environment.path}")
        create_environment(plan)
    environment = plan.environment.path
    state = read_state(environment)
    for group in plan.groups:
        tell(f"{group.name}: {len(group.pending())} to install")
        state["groups"][group.name] = result = install_group(plan, group, sleep)
        write_state(environment, state)
        for name, reason in result["failed"].items():
            tell(f"  {name}: {reason}")
        if group.name == "core" and plan.label == "main":
            state["groups"]["treatmind"] = own = install_treatmind(plan, sleep)
            for name, reason in own["failed"].items():
                tell(f"  {name}: {reason}")
            write_state(environment, state)
    done = run([str(python_in(environment)), "-m", "pip", "check"], timeout=120)
    state["consistent"] = done.returncode == 0
    state["consistency"] = [] if done.returncode == 0 else clean(done.stdout).strip().splitlines()[:20]
    for line in state["consistency"]:
        tell(f"  pip check: {line}")
    write_state(environment, state)
    states = {plan.label: state}
    for item in plan.own:
        if item.blockers:
            tell(f"{item.label}: left out. {'; '.join(item.blockers)}")
        else:
            states.update(apply(item, tell=tell, sleep=sleep))
    return states
