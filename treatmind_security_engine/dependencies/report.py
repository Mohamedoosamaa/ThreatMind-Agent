"""Seven separate answers for each tool, and one summary that is derived from them.

Run inside the environment it describes:  python -m treatmind_security_engine.dependencies.report --json
"""
from __future__ import annotations

import glob
import json
import os
import platform
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..registry.availability import ToolAvailabilityInspector, locate_program
from ..registry.dependency_manifest import PACKAGES, PROGRAMS, SETTINGS, TOOLS, package_of, tool_needs
from ..registry.platform_catalog import build_platform_tool_registry, platform_probes, tool_profile
from .compatibility import marker_applies, python_is_tested
from .installer import read_state
from .verification import read_proofs

SUMMARIES = ("INCOMPATIBLE", "INSTALLATION_FAILED", "NOT_INSTALLED", "REQUIRES_CREDENTIALS", "REQUIRES_EXTERNAL_SERVICE", "REQUIRES_INPUT",
             "INSTALLED_BUT_NOT_CONFIGURED", "NOT_VERIFIED", "INSTALLED_AND_VERIFIED")


def _is_set(name: str) -> bool:
    return bool(os.environ.get(name, "").strip())


def service_state(service: str) -> tuple[bool, str]:
    """Whether a running part or browser is there. Files and settings are looked at; nothing is started or contacted."""
    if service == "chrome":
        browser = next(filter(None, map(shutil.which, ("google-chrome", "chromium", "chromium-browser", "chrome", "msedge"))), None)
        if browser is None and os.name == "nt":
            browser = next((path for root in ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData") if os.path.isfile(
                path := os.path.join(os.environ.get(root, ""), "Google", "Chrome", "Application", "chrome.exe"))), None)
        return bool(browser), f"Browser: {browser}" if browser else "No Chrome or Chromium was found."
    if service == "browser":
        folder = os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or {
            "win32": os.path.join(os.environ.get("LOCALAPPDATA", ""), "ms-playwright"), "darwin": os.path.expanduser("~/Library/Caches/ms-playwright")}.get(
            sys.platform, os.path.expanduser("~/.cache/ms-playwright"))
        found = bool(glob.glob(os.path.join(folder, "chromium*")))
        return found, "Playwright's browser is present." if found else "Playwright's browser is missing. Get it with: playwright install chromium"
    if service == "docker":
        address = os.environ.get("DOCKER_HOST", "")
        found = bool(address) or os.path.exists(r"\\.\pipe\docker_engine" if os.name == "nt" else "/var/run/docker.sock")
        return found, ("The Docker service has an address. Whether it answers is checked when the tool runs." if found else "The Docker service is not running.")
    return True, ""


def tool_status(definition, availability, *, failed: dict[str, str] | None = None, proof: dict[str, Any] | None = None) -> dict[str, Any]:
    """The seven answers. ``failed`` maps package names to the installer's reason; ``proof`` is the newest controlled run."""
    from ..policy.operation_risk import usual_answer
    needs, profile = tool_needs(definition.tool_id), tool_profile(definition.tool_id)
    python = sys.version_info[:2]
    packages = {item.name: item for item in (package_of(module) for module in needs.modules)}
    packages.update({PACKAGES[PROGRAMS[name].package].name: PACKAGES[PROGRAMS[name].package] for name in needs.programs if PROGRAMS[name].package})
    absent = [name for name, present in availability.python_packages if not present]
    excluded = [item for item in packages.values() if not marker_applies(item.marker, python)]
    broken = {name: reason for name, reason in (failed or {}).items() if name.lower() in {item.lower() for item in packages}}
    missing_programs = [name for name, present in availability.external_executables if not present]
    offered_here = profile is None or any(sys.platform.startswith(item) for item in profile.platforms)
    unset = [name for name, present in availability.configuration if not present]
    kinds = {kind: [name for name in unset if (SETTINGS[name].kind if name in SETTINGS else "option") == kind] for kind in ("service", "input", "option")}
    credentials = [name for name, present in availability.credentials if not present]
    service_present, service_text = service_state(needs.service)
    if proof is None or proof.get("outcome") == "SKIPPED":
        proven, proof_text = "missing", ("The last controlled run was skipped: " + proof["reason"] if proof else "No controlled run is recorded.")
    else:
        from ..verification.runner import environment_fingerprint
        current = proof.get("environment") == environment_fingerprint(definition.tool_id)
        proven = ("passed" if proof["outcome"] == "VERIFIED" else "failed") if current else "ended"
        proof_text = proof.get("reason", "") if current else "Something that the controlled run depended on has changed since."
    hints = lambda names: "; ".join(f"{name}: {SETTINGS[name].description}" if name in SETTINGS else name for name in names)
    if any(item.excluded_by_publisher for item in excluded):
        summary, reason = "INCOMPATIBLE", " ".join(item.reason for item in excluded)
    elif broken:
        summary, reason = "INSTALLATION_FAILED", " ".join(f"{name}: {text}" for name, text in broken.items())
    elif not offered_here:
        summary, reason = "NOT_INSTALLED", f"TreatMind does not offer this tool on {platform.system()}."
    elif absent or missing_programs:
        named = [package_of(name).name if name in {m for item in PACKAGES.values() for m in item.modules} else name for name in absent]
        summary, reason = "NOT_INSTALLED", "Missing: " + ", ".join(dict.fromkeys([*named, *(f"program {name}" for name in missing_programs)])) + "."
        if excluded:
            reason += " " + " ".join(item.reason for item in excluded)
    elif credentials:
        summary, reason = "REQUIRES_CREDENTIALS", hints(credentials)
    elif not service_present or kinds["service"]:
        summary, reason = "REQUIRES_EXTERNAL_SERVICE", hints(kinds["service"]) or service_text
    elif kinds["input"]:
        summary, reason = "REQUIRES_INPUT", hints(kinds["input"])
    elif kinds["option"]:
        summary, reason = "INSTALLED_BUT_NOT_CONFIGURED", hints(kinds["option"])
    elif proven != "passed":
        summary, reason = "NOT_VERIFIED", proof_text
    else:
        summary, reason = "INSTALLED_AND_VERIFIED", proof_text
    permission = usual_answer(definition.tool_id)
    return {"tool_id": definition.tool_id, "name": definition.display_name, "team": profile.team.value if profile else "shared", "summary": summary, "reason": reason,
            "answers": {"package": "failed" if broken else "missing" if absent else "present" if needs.modules else "not needed",
                        "program": "missing" if missing_programs else "present" if needs.programs else "not needed",
                        "configuration": "missing" if kinds["option"] or credentials else "complete",
                        "service": "missing" if not service_present or kinds["service"] else "present" if needs.service or any(
                            name in SETTINGS and SETTINGS[name].kind == "service" for name in needs.configuration) else "not needed",
                        "input": "missing" if kinds["input"] else "complete", "proof": proven, "permission": permission["answer"]},
            "proof": None if proof is None else {key: proof.get(key) for key in ("outcome", "finished_at", "runtime", "version", "build")}}


def inspect_tools(environment: str | Path | None = None) -> dict[str, Any]:
    """Status of every registered tool in the running environment."""
    environment = Path(environment or sys.prefix)
    state, proofs = read_state(environment), read_proofs(environment)
    failed = {name: reason for group in state["groups"].values() for name, reason in group.get("failed", {}).items()}
    for label in {item.environment for item in PACKAGES.values()} - {"main"}:
        failed.update({name: reason for group in read_state(Path(f"{environment}-{label}"))["groups"].values() for name, reason in group.get("failed", {}).items()})
    registry = build_platform_tool_registry(ToolAvailabilityInspector(platform_probes()))
    tools = [tool_status(item, registry.availability(item.tool_id), failed=failed, proof=proofs.get(item.tool_id))
             for item in sorted(registry.definitions(), key=lambda item: item.tool_id)]
    return {"created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "system": {"name": platform.system(), "release": platform.release(), "architecture": platform.machine(), "python": platform.python_version(),
                       "python_tested": python_is_tested(sys.version_info[:2]), "environment": str(environment)},
            "summary": {name: sum(item["summary"] == name for item in tools) for name in SUMMARIES}, "tools": tools,
            "groups": {name: {key: value.get(key) for key in ("status", "finished", "failed", "left_out")} for name, value in state["groups"].items()},
            "consistent": state.get("consistent")}


def render_markdown(value: dict[str, Any]) -> str:
    system = value["system"]
    lines = ["# Installation report", "", "Generated by `tools/install_dependencies.py`. It describes one environment on one machine and says nothing about others.", "",
             f"- Created: {value['created']}", f"- System: {system['name']} {system['release']}, {system['architecture']}",
             f"- Python: {system['python']}" + ("" if system["python_tested"] else " (not a tested version)"), "", "| Status | Tools |", "|---|---|"]
    lines += [f"| `{name}` | {count} |" for name, count in value["summary"].items()]
    lines += ["", "`INSTALLED_AND_VERIFIED` means that the real tool passed a controlled run in this environment. An installed package alone never counts as verified.", "",
              "| Tool | Team | Status | Reason | Package | Program | Configuration | Service | Input | Proof | Permission |", "|---|---|---|---|---|---|---|---|---|---|---|"]
    for item in value["tools"]:
        answers = item["answers"]
        reason = item["reason"].replace("|", "/").replace("\n", " ")[:220]
        lines.append(f"| `{item['tool_id']}` | {item['team']} | `{item['summary']}` | {reason} | " + " | ".join(answers[key] for key in (
            "package", "program", "configuration", "service", "input", "proof", "permission")) + " |")
    trouble = {name: group for name, group in value["groups"].items() if group.get("failed") or group.get("left_out")}
    if trouble:
        lines += ["", "## Packages that were not installed", "", "| Group | Package | Reason |", "|---|---|---|"]
        lines += [f"| {name} | `{package}` | {reason} |" for name, group in trouble.items() for package, reason in {**(group.get("failed") or {}), **(group.get("left_out") or {})}.items()]
    return "\n".join(lines) + "\n"


def write_reports(root: str | Path, value: dict[str, Any]) -> tuple[Path, Path]:
    markdown, data = Path(root, "docs", "INSTALLATION_REPORT.md"), Path(root, "reports", "dependency_status.json")
    for path, text in ((markdown, render_markdown(value)), (data, json.dumps(value, indent=1) + "\n")):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return markdown, data


def main(argv=None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Status of every tool in this environment")
    parser.add_argument("--json", action="store_true", help="print the complete status as JSON instead of a table")
    value = inspect_tools()
    print(json.dumps(value) if parser.parse_args(argv).json else render_markdown(value))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
