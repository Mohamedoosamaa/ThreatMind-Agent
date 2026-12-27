#!/usr/bin/env python3
"""Install what TreatMind's tools depend on, in a virtual environment inside this project.

    python tools/install_dependencies.py --dry-run --groups all      # show the plan, change nothing
    python tools/install_dependencies.py --groups red_team           # show the plan, ask, install
    python tools/install_dependencies.py --status                    # look at an environment again

It needs only Python. It never installs globally, never installs system programs, never asks for or stores a
credential, and never deletes or downgrades anything. Run it again after an interruption; it continues.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from treatmind_security_engine.dependencies import compatibility, installer, planner, report, verification  # noqa: E402
from treatmind_security_engine.dependencies.environment import inspect_environment, python_in, run  # noqa: E402
from treatmind_security_engine.registry.dependency_manifest import GROUPS, PROGRAMS, group_closure, group_packages  # noqa: E402

DONE, FAILED, NOT_STARTED = 0, 1, 2


def parse(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--groups", nargs="+", default=[], metavar="GROUP", help="what to install; see --list-groups")
    parser.add_argument("--list-groups", action="store_true")
    parser.add_argument("--dry-run", action="store_true", help="show the plan and stop")
    parser.add_argument("--yes", action="store_true", help="do not ask before installing what the plan shows")
    parser.add_argument("--environment", help="folder inside the project (default: .venv, or a new one beside it)")
    parser.add_argument("--python", help="version to use, for example 3.12 (default: 3.13 if present)")
    parser.add_argument("--without-lock", action="store_true", help="let pip choose versions where no lock file exists; no hashes are checked")
    parser.add_argument("--status", action="store_true", help="only write the report for an existing environment")
    parser.add_argument("--verify", action="store_true", help="afterwards run the controlled tests; tests that need an answer are skipped without it")
    parser.add_argument("--approve", action="append", default=[], metavar="TOOL.OPERATION", help="approve one controlled test; repeat for more")
    parser.add_argument("--consent", action="append", default=[], metavar="RECIPIENT", help="allow one recipient for the controlled tests; repeat for more")
    parser.add_argument("--json", action="store_true", help="print the plan or the status as JSON")
    parser.add_argument("--no-reports", action="store_true", help="do not write docs/INSTALLATION_REPORT.md and reports/dependency_status.json")
    parser.add_argument("--missing-programs", choices=("apt", "windows"), help="only list missing system programs for the groups, one per line")
    parser.add_argument("--update-locks", action="store_true", help="for maintainers: write the lock files again (needs uv)")
    return parser, parser.parse_args(argv)


def missing_programs(groups, system: str) -> list[str]:
    """What the platform script would have to install: package names for apt, product names for Windows."""
    from treatmind_security_engine.dependencies.environment import find_compiler, find_programs
    source_build = compatibility.source_build
    present, names = find_programs(), []
    chosen = group_closure(groups)
    for name in dict.fromkeys(program for group in chosen for program in group.programs):
        if not PROGRAMS[name].package and not present[name]:
            names += PROGRAMS[name].apt if system == "apt" else filter(None, [PROGRAMS[name].windows])
    if any(source_build(item.name, sys.version_info[:2]) == "compiler" for item in group_packages(groups)) and find_compiler() is None:
        names += ("gcc", "python3-dev") if system == "apt" else ("Microsoft C++ Build Tools",)
    return names


def status(environment: Path, options) -> dict:
    """Ask the environment's own Python, because packages are visible only there."""
    done = run([str(python_in(environment)), "-m", "treatmind_security_engine.dependencies.report", "--json"], timeout=300, cwd=ROOT, treatmind=True)
    if done.returncode:
        raise RuntimeError("The status could not be read: " + (done.stderr.strip().splitlines() or ["no output"])[-1][:300])
    value = json.loads(done.stdout.splitlines()[-1])
    if not options.no_reports:
        written = report.write_reports(ROOT, value)
        print("Reports: " + ", ".join(str(item.relative_to(ROOT)) for item in written), file=sys.stderr)
    if options.json:
        print(json.dumps(value, indent=1))
    else:
        for item in value["tools"]:
            if item["summary"] in ("INCOMPATIBLE", "INSTALLATION_FAILED", "NOT_INSTALLED", "NOT_VERIFIED"):
                print(f"  {item['tool_id']}: {item['summary']}. {item['reason'].splitlines()[0][:200]}")
        print("\n".join(f"{count:3} {name}" for name, count in value["summary"].items() if count))
    return value


def main(argv=None) -> int:
    parser, options = parse(argv)
    if options.list_groups:
        for item in GROUPS.values():
            print(f"{item.name:32} {item.description}")
        return DONE
    if options.missing_programs:
        print("\n".join(missing_programs(options.groups or ["all"], options.missing_programs)))
        return DONE
    if options.update_locks:
        for target in compatibility.LOCK_TARGETS:
            print(compatibility.write_lock(ROOT, *target).relative_to(ROOT))
        return DONE
    try:
        if options.status:
            environment = inspect_environment((ROOT / (options.environment or planner.DEFAULT_ENVIRONMENT)).resolve())
            if not environment.exists or environment.problem:
                print(environment.problem or f"{environment.path} does not exist.", file=sys.stderr)
                return NOT_STARTED
            path = environment.path
        else:
            if not options.groups:
                parser.error("name at least one group with --groups; --list-groups shows them")
            plan = planner.make_plan(ROOT, options.groups, environment=options.environment, python=options.python, without_lock=options.without_lock)
            if options.json and options.dry_run:
                print(json.dumps(plan.to_dict(), indent=1))
            else:
                print(planner.render(plan))
            if plan.blockers:
                print("Nothing was changed.", file=sys.stderr)
                return NOT_STARTED
            if options.dry_run:
                print("Dry run: nothing was changed.", file=sys.stderr)
                return DONE
            if not options.yes:
                if not sys.stdin.isatty():
                    print("Nothing was changed. Start it in a terminal, or add --yes to accept this plan.", file=sys.stderr)
                    return NOT_STARTED
                print("\nInstall exactly this? Type yes or no: ", end="", flush=True)
                if sys.stdin.readline().strip().casefold() not in ("yes", "y"):
                    print("Nothing was changed.")
                    return NOT_STARTED
            states = installer.apply(plan, tell=lambda text: print(text, file=sys.stderr))
            path = plan.environment.path
        if options.verify:
            print("Running the controlled tests", file=sys.stderr)
            verification.prove(ROOT, path, approvals=options.approve, consents=options.consent,
                               audit_database=Path(path, "treatmind-audit.db"))
        status(path, options)
        if not options.status and (any(group["failed"] for state in states.values() for group in state["groups"].values())
                                   or not all(state.get("consistent") for state in states.values())):
            return FAILED
        return DONE
    except (OSError, RuntimeError, ValueError, ConnectionError) as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        return FAILED


if __name__ == "__main__":
    raise SystemExit(main())
