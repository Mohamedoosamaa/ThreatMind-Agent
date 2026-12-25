"""Compare the lock files with the advisory database of PyPI. Fails for every weakness that nobody explained.

Sends the names and versions of the locked public packages to pypi.org, nothing else. Run by the workflow "security":

    python scripts/audit_dependencies.py
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
KNOWN = ROOT / "requirements" / "known-advisories.json"


def read_known(path: Path = KNOWN) -> list[dict]:
    entries = json.loads(path.read_text(encoding="utf-8"))["accepted"]
    for entry in entries:
        if set(entry) != {"package", "ids", "review_by", "reason"} or not entry["ids"] or len(entry["reason"]) < 40:
            raise ValueError(f"incomplete entry for {entry.get('package')}")
        date.fromisoformat(entry["review_by"])
    return entries


def compare(found: list[tuple[str, str, set[str]]], accepted: list[dict], today: date) -> tuple[list[str], list[str]]:
    """(problems, notes). ``found`` holds package, version and all names of one weakness."""
    problems, used = [], set()
    for package, version, names in found:
        entry = next((item for item in accepted if item["package"] == package and names & set(item["ids"])), None)
        if entry is None:
            problems.append(f"{package} {version}: {', '.join(sorted(names))} is new. Update the package, or explain it in {KNOWN.name}.")
        else:
            used.add(package)
            if date.fromisoformat(entry["review_by"]) < today:
                problems.append(f"{package} {version}: the explanation for {', '.join(sorted(names))} was to be reviewed by {entry['review_by']}.")
    notes = [f"{item['package']}: no longer reported. Remove its entry from {KNOWN.name}." for item in accepted if item["package"] not in used]
    return list(dict.fromkeys(problems)), notes


def audit(lock: Path) -> list[tuple[str, str, set[str]]]:
    from treatmind_security_engine.core.tool_environment import for_installer
    done = subprocess.run([sys.executable, "-m", "pip_audit", "--requirement", str(lock), "--no-deps", "--disable-pip", "--format", "json",
                           "--progress-spinner", "off"], capture_output=True, text=True, timeout=600, env=for_installer())
    try:
        packages = json.loads(done.stdout)["dependencies"]
    except (ValueError, KeyError):
        raise SystemExit(f"{lock.name} could not be checked: {done.stderr.strip()[-500:]}") from None
    skipped = [item["name"] for item in packages if "skip_reason" in item]
    if skipped:
        raise SystemExit(f"{lock.name}: not checked: {', '.join(skipped)}")
    print(f"{lock.name}: {len(packages)} packages checked")
    return [(item["name"], item["version"], {weakness["id"], *weakness["aliases"]}) for item in packages for weakness in item["vulns"]]


def main() -> int:
    locks = [*sorted((ROOT / "requirements" / "locks").glob("*.txt")), ROOT / "requirements" / "security-tools.txt"]
    problems, notes = compare([item for lock in locks for item in audit(lock)], read_known(), date.today())
    for note in notes:
        print("Note:", note)
    for problem in problems:
        print("PROBLEM:", problem)
    print(f"{len(problems)} open, {len(read_known())} explained packages")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
