"""Why a tool can or cannot run here, in words, with the next step. Names of settings appear, never their values.

``category`` answers one question at a time:

* ready                supported here, complete, and it runs without a question
* needs_approval       supported here and complete, but a person has to answer something before every run
* needs_configuration  supported here, but a setting, key or file is missing
* not_installed        supported here, but a package or program is missing
* unsupported          TreatMind does not offer it on this operating system
* unavailable          installed, but a part that has to run beside it does not
"""
from __future__ import annotations

import platform
import sys
from dataclasses import dataclass

from .dependency_manifest import PACKAGES, PROGRAMS, SETTINGS, tool_needs
from .platform_catalog import tool_profile

CATEGORIES = ("ready", "needs_approval", "needs_configuration", "not_installed", "unsupported", "unavailable")
# What people have to know beyond the description of the setting.
_ADVICE = {
    "TREATMIND_LDAP_URL": "for example ldaps://192.0.2.10:636. The host must be the target itself. Without a user name and password, only the connection is tested; "
                          "TREATMIND_LDAP_ALLOW_ANONYMOUS=1 also allows an anonymous sign-in",
}


@dataclass(frozen=True)
class Readiness:
    category: str
    reason: str
    steps: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"category": self.category, "reason": self.reason, "steps": list(self.steps)}


def _system() -> str:
    return {"Darwin": "macOS"}.get(platform.system(), platform.system())


def _packages(modules) -> str:
    named = {module: item.name for item in PACKAGES.values() for module in item.modules}
    return ", ".join(dict.fromkeys(named.get(module, module) for module in modules))


def _settings(names) -> tuple[str, ...]:
    where = "Set {name} in the file .env, then restart TreatMind"
    return tuple(where.format(name=name) + (f": {SETTINGS[name].description}" if name in SETTINGS else "") + (f"; {_ADVICE[name]}" if name in _ADVICE else "") + "." for name in names)


def explain(tool_id: str, availability) -> Readiness:
    """From an availability check (``ToolAvailability``). Whether a person has to answer something is added by ``with_question``."""
    profile, needs = tool_profile(tool_id), tool_needs(tool_id)
    if profile is not None and not any(sys.platform.startswith(item) for item in profile.platforms):
        return Readiness("unsupported", f"TreatMind does not offer this tool on {_system()}.")
    missing = availability.missing_requirements
    if missing["python_packages"] or missing["external_executables"]:
        steps, parts = [], []
        if missing["python_packages"]:
            parts.append("package " + _packages(missing["python_packages"]))
            steps.append("Run the installer again: install_windows.ps1 on Windows, tools/install_dependencies.py elsewhere.")
        for name in missing["external_executables"]:
            parts.append("program " + name)
            hint = PROGRAMS[name].windows if name in PROGRAMS and sys.platform == "win32" else ", ".join(PROGRAMS[name].apt) if name in PROGRAMS else ""
            steps.append(f"Install {hint or name} yourself, then restart TreatMind.")
        return Readiness("not_installed", "Missing: " + ", ".join(parts) + ".", tuple(steps))
    unset = (*missing["configuration"], *missing["credentials"])
    if unset:
        return Readiness("needs_configuration", "Not set: " + ", ".join(unset) + ".", _settings(unset))
    if availability.state.value != "AVAILABLE":
        return Readiness("unavailable", availability.reason or "A requirement is missing.")
    from ..dependencies.report import service_state
    running, text = service_state(needs.service)
    if not running:
        return Readiness("unavailable", text)
    return Readiness("ready", "Installed and configured.")


def with_question(readiness: Readiness, answer: str, text: str) -> Readiness:
    """``answer`` and ``text`` of ``policy.operation_risk.usual_answer``."""
    if readiness.category != "ready" or answer == "run":
        return readiness
    return Readiness("needs_approval", readiness.reason + " It asks before every run. " + text)
