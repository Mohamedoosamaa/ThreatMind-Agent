"""Turns a choice of groups into a plan that a person can read before anything changes."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..registry.dependency_manifest import (BASELINE_PYTHON, BUILD_PACKAGE, PACKAGES, PROGRAMS, SUPPORTED_PYTHON, group_closure, group_name, group_packages,
                                            tools_using)
from .compatibility import find_lock, fit_together, locked_for, python_is_tested, read_lock, resolve, source_build, split_by_python
from .environment import Environment, Interpreter, Machine, discover, inspect_environment, normalized

NEEDED_DISK = 6 * 1024 ** 3
DEFAULT_ENVIRONMENT = ".venv"


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(item) for item in re.findall(r"\d+", version.partition("+")[0]))


@dataclass(frozen=True)
class Step:
    """One package of a group."""
    name: str
    version: str                           # exact version, or the limit when there is no lock file
    action: str                            # install | update | present | left out
    reason: str = ""
    entry: str = ""                        # text for pip


@dataclass
class GroupPlan:
    name: str
    description: str
    steps: list[Step] = field(default_factory=list)

    def pending(self) -> list[Step]:
        return [item for item in self.steps if item.action in ("install", "update")]


@dataclass
class Plan:
    root: Path
    machine: Machine
    python: Interpreter | None
    environment: Environment
    groups: list[GroupPlan] = field(default_factory=list)
    lock: Path | None = None
    own: list["Plan"] = field(default_factory=list)        # further environments, such as the one for Checkov
    label: str = "main"
    blockers: list[str] = field(default_factory=list)
    conflicts: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    programs: list[dict[str, Any]] = field(default_factory=list)

    @property
    def create(self) -> bool:
        return not self.environment.exists

    def to_dict(self) -> dict[str, Any]:
        return {"environment": str(self.environment.path), "create_environment": self.create, "label": self.label,
                "python": ".".join(map(str, self.python.version)) if self.python else None,
                "lock_file": str(self.lock.relative_to(self.root)) if self.lock else None, "blockers": self.blockers, "conflicts": self.conflicts,
                "notes": self.notes, "programs": self.programs, "machine": self.machine.to_dict(),
                "groups": [{"name": item.name, "description": item.description, "steps": [
                    {"package": step.name, "version": step.version, "action": step.action, "reason": step.reason} for step in item.steps]} for item in self.groups],
                "own_environments": [item.to_dict() for item in self.own]}


def choose_python(machine: Machine, wanted: str | None) -> tuple[Interpreter | None, str]:
    """(interpreter, problem). Without a wish: the baseline, else the newest tested version."""
    usable = [item for item in machine.pythons if item.has_venv]
    if wanted:
        parts = tuple(int(item) for item in re.findall(r"\d+", wanted)[:2])
        found = next((item for item in usable if item.series == parts), None)
        if found is None:
            missing = any(item.series == parts for item in machine.pythons)
            return None, f"Python {wanted} was not found." if not missing else f"Python {wanted} cannot create environments. Install its venv package."
        return found, ""
    found = next((item for item in usable if item.series == BASELINE_PYTHON), None) or next((item for item in usable if python_is_tested(item.series)), None)
    if found is not None:
        return found, ""
    low, high = (".".join(map(str, item)) for item in SUPPORTED_PYTHON)
    other = next((".".join(map(str, item.series)) for item in usable), None)
    return None, f"No Python from {low} to {high} that can create environments was found." + (
        f" Python {other} is present, but not tested. To use it anyway, add: --python {other} --without-lock" if other else " Install one with its venv package.")


def choose_environment(root: Path, wanted: str | None, python: Interpreter, lock: dict | None) -> tuple[Environment, str, str]:
    """(environment, note, problem). An environment that somebody else made is used only if nothing in it has to change."""
    path = Path(root, wanted or DEFAULT_ENVIRONMENT)
    path = path if path.is_symlink() else path.resolve()
    if path.is_symlink() or not path.resolve().is_relative_to(root) or path == root:
        return Environment(path), "", "The environment must be a folder of its own inside the project."
    found = inspect_environment(path)
    if not found.exists:
        return found, "", ""
    if found.problem and wanted:
        return found, "", f"{path.name}: {found.problem} Nothing was changed. Name another folder with --environment."

    def why_not(item: Environment) -> str:
        if item.problem:
            return item.problem
        if item.python.series != python.series:
            return f"it uses Python {'.'.join(map(str, item.python.version))}"
        if not item.ours and lock is not None:
            other = [name for name, entry in lock.items() if name in item.packages and item.packages[name] != entry.version]
            if other:
                return f"the installer did not create it, and {len(other)} of its packages would change, for example {other[0]}"
        return ""
    reason = why_not(found)
    if not reason:
        return found, "" if found.ours else f"{path.name} was not made by this installer. Packages are only added to it.", ""
    if wanted:
        return found, "", f"{path.name} is not used, because {reason}. Nothing was changed. Name another folder with --environment."
    for name in (f".venv-py{python.series[0]}{python.series[1]}", f".venv-treatmind-py{python.series[0]}{python.series[1]}"):
        other = inspect_environment(root / name)
        if not other.exists or not why_not(other):
            return other, f"{path.name} stays as it is, because {reason}. {name} is used instead.", ""
    return found, "", f"{path.name} is not used, because {reason}. Name another folder with --environment."


def _present_step(name: str, versions: str, entry: str, environment: Environment) -> Step | None:
    """Without a lock file: whether the installed version, if there is one, is within the limits."""
    present = environment.packages.get(normalized(name))
    if present is None:
        return None
    lowest, _, limit = versions.partition(",<")
    if limit and version_key(present) >= version_key(limit):
        return Step(name, present, "left out", f"Version {present} is installed, and TreatMind needs one below {limit}. Nothing is downgraded. Uninstall {name} from this environment "
                                               "and run the installer again.")
    fine = version_key(present) >= version_key(lowest)
    return Step(name, present if fine else versions, "present" if fine else "update", "" if fine else f"Now {present}.", entry)


def _step(name: str, version: str, entry: str, environment: Environment, machine: Machine, python: tuple[int, int]) -> Step:
    present = environment.packages.get(normalized(name))
    if present == version:
        return Step(name, version, "present")
    build = source_build(name, python)
    if build == "compiler" and machine.compiler is None:
        return Step(name, version, "left out", "It needs a C compiler.")
    if present is None:
        return Step(name, version, "install", {"python": "Built from source, plain Python.", "compiler": "Built from source with the C compiler."}.get(build, ""), entry)
    if version_key(present) > version_key(version):
        return Step(name, present, "left out", f"Version {present} is installed and newer than {version}. Nothing is downgraded.")
    return Step(name, version, "update", f"Now {present}.", entry)


def make_plan(root: str | Path, groups, *, environment: str | None = None, python: str | None = None, without_lock: bool = False,
              check_conflicts: bool = True, machine: Machine | None = None) -> Plan:
    root = Path(root).resolve()
    machine = machine or discover(root)
    names = [group_name(item) for item in groups]
    chosen = group_closure(["core", *names])
    interpreter, problem = choose_python(machine, python)
    if interpreter is None:
        return Plan(root, machine, None, Environment(root / (environment or DEFAULT_ENVIRONMENT)), blockers=[problem])
    lock_path = None if without_lock else find_lock(root, machine.system, machine.architecture, interpreter.series)
    lock = read_lock(lock_path) if lock_path else None
    place, note, problem = choose_environment(root, environment, interpreter, lock)
    plan = Plan(root, machine, interpreter, place, lock=lock_path, blockers=[problem] if problem else [], notes=[note] if note else [])
    if not python_is_tested(interpreter.series):
        plan.notes.append(f"Python {interpreter.series[0]}.{interpreter.series[1]} is not tested. The status of every tool stays NOT_VERIFIED.")
    if lock is None:
        plan.notes.append("There is no lock file for this system and Python version. pip chooses the versions, and no hashes are checked.")
        if not without_lock:
            plan.blockers.append("No lock file fits this system and Python version. Use --without-lock to let pip choose the versions.")
    if machine.free_disk < NEEDED_DISK:
        plan.notes.append(f"Only {machine.free_disk / 1024 ** 3:.1f} GB are free. All groups together need about {NEEDED_DISK // 1024 ** 3} GB.")
    fits, excluded = split_by_python(group_packages(names), interpreter.series) if names else ((), ())
    done: set[str] = set()
    for group in chosen:
        if group.includes and not group.packages:
            continue
        item = GroupPlan(group.name, group.description)
        if lock is not None:
            entries = [(entry.name, entry.version, entry.text) for entry in locked_for(lock, [group.name])]
        else:
            own = (BUILD_PACKAGE,) if group.name == "core" else tuple(entry for entry in fits if entry.name in group.packages)
            entries = [(entry.name, entry.versions, entry.requirement) for entry in own]
        for name, version, entry in entries:
            if name not in done:
                done.add(name)
                step = _present_step(name, version, entry, place) if lock is None else None
                item.steps.append(step or _step(name, version, entry, place, machine, interpreter.series))
        item.steps += [Step(entry.name, entry.versions, "left out", f"Not offered for Python {interpreter.series[0]}.{interpreter.series[1]}. {entry.reason}")
                       for entry in excluded if entry.name in group.packages]
        plan.groups.append(item)
    for name in dict.fromkeys(program for group in chosen for program in group.programs):
        program = PROGRAMS[name]
        offered = program.windows if machine.system == "Windows" else program.apt
        if not program.package and offered and not machine.programs.get(name):
            plan.programs.append({"program": name, "tools": list(tools_of_program(name)), "apt": list(program.apt), "windows": program.windows})
    for label in dict.fromkeys(PACKAGES[PROGRAMS[program].package].environment for group in chosen for program in group.programs if PROGRAMS[program].package):
        if label != "main":
            plan.own.append(_own_plan(plan, label, interpreter, without_lock, check_conflicts and not plan.blockers, fits))
    left_out = {step.name for group in plan.groups for step in group.steps if step.action == "left out"}
    if check_conflicts and lock is None and not plan.blockers and fits:
        try:
            answer = resolve(interpreter, [item.requirement for item in fits if item.name not in left_out])
        except (ConnectionError, RuntimeError) as exc:
            plan.blockers.append(f"The versions could not be checked. {exc}")
            return plan
        if not answer.possible:
            plan.conflicts.append({"packages": [item.name for item in fits], "tools": sorted({tool for item in fits for tool in tools_using(item.name)}),
                                   "explanation": answer.message, "alternatives": ["choose fewer groups", "use Python 3.13, for which a lock file exists"],
                                   "recommendation": "Use Python 3.13."})
            plan.blockers.append("The chosen packages have a version conflict.")
    return plan


def tools_of_program(name: str) -> tuple[str, ...]:
    from ..registry.dependency_manifest import TOOLS
    return tuple(tool for tool, needs in TOOLS.items() if name in needs.programs or needs.service == name)


def _own_plan(main: Plan, label: str, python: Interpreter, without_lock: bool, check: bool, others) -> Plan:
    """A separate environment for packages whose versions conflict with the rest."""
    packages = [item for item in PACKAGES.values() if item.environment == label]
    lock_path = None if without_lock else find_lock(main.root, main.machine.system, main.machine.architecture, python.series, label)
    place = inspect_environment(Path(f"{main.environment.path}-{label}"))
    plan = Plan(main.root, main.machine, python, place, lock=lock_path, label=label)
    if place.exists and (place.problem or not place.ours or place.python.series != python.series):
        plan.blockers.append(f"{place.path.name} exists and was not made for this. Nothing was changed.")
    group = GroupPlan(label, ", ".join(item.reason for item in packages))
    for item in ([(entry.name, entry.version, entry.text) for entry in read_lock(lock_path).values()] if lock_path else
                 [(entry.name, entry.versions, entry.requirement) for entry in packages]):
        group.steps.append((None if lock_path else _present_step(*item, place)) or _step(*item, place, main.machine, python.series))
    plan.groups.append(group)
    if check:
        for item in packages:
            partner = [other for other in others if other.name == "pysigma"]
            if not partner or not lock_path or not main.lock:
                continue
            versions = {item.name: read_lock(lock_path)[item.name].version, partner[0].name: read_lock(main.lock)[partner[0].name].version}
            try:
                answer = fit_together(python, versions)
            except (ConnectionError, RuntimeError) as exc:
                plan.notes.append(f"Whether the conflict still exists was not checked. {exc}")
                continue
            if answer.possible:
                plan.notes.append(f"{' and '.join(f'{name} {version}' for name, version in versions.items())} fit together today. The separate environment is still used.")
            else:
                plan.conflicts.append({"packages": [item.name, partner[0].name], "tools": [*tools_using(item.name), *tools_using(partner[0].name)],
                                       "explanation": answer.message, "alternatives": ["an older pysigma, which the Sigma tool does not support", "an older Checkov from 2023"],
                                       "recommendation": f"Keep {item.name} in its own environment, as planned here."})
    return plan


def render(plan: Plan) -> str:
    """The plan as text."""
    lines = []
    machine = plan.machine
    if plan.label == "main":
        lines += [f"System: {machine.release}, {machine.architecture}; {machine.free_disk / 1024 ** 3:.1f} GB free"
                  + (f", {machine.memory / 1024 ** 3:.1f} GB memory" if machine.memory else "") + f"; C compiler: {machine.compiler or 'none'}"]
    lines.append(f"Environment: {plan.environment.path} ({'new' if plan.create else 'exists'})"
                 + (f", Python {'.'.join(map(str, plan.python.version))}" if plan.python else ""))
    lines.append(f"Versions: {plan.lock.relative_to(plan.root)}, with hashes" if plan.lock else "Versions: chosen by pip")
    for group in plan.groups:
        pending, present = group.pending(), sum(item.action == "present" for item in group.steps)
        lines.append(f"  {group.name}: {len(pending)} to install, {present} present. {group.description}")
        for item in group.steps:
            if item.action in ("update", "left out") or "source" in item.reason:
                lines.append(f"      {item.name} {item.version}: {item.action}. {item.reason}".rstrip())
    for item in plan.programs:
        lines.append(f"  Program missing: {item['program']} (needed by {', '.join(item['tools'])}). This installer does not install programs; see tools/setup_kali.sh or tools/setup_windows.ps1.")
    for item in plan.conflicts:
        lines += [f"  Conflict: {' and '.join(item['packages'][:4])}; affected tools: {', '.join(item['tools'][:8])}", *(f"      {line}" for line in item["explanation"].splitlines()[:6]),
                  f"      Alternatives: {'; '.join(item['alternatives'])}", f"      Recommended: {item['recommendation']}"]
    lines += [f"  Note: {item}" for item in plan.notes]
    lines += [f"  Cannot continue: {item}" for item in plan.blockers]
    for item in plan.own:
        lines += ["", render(item)]
    return "\n".join(lines)
