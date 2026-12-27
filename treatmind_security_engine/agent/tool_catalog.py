"""One honest view of every registered tool.

Each fact has its own field, because they are different questions:

* installation  - are the packages and programs present?
* configuration - are the required settings and credentials present?
* permission    - does it run by itself, or does a person have to answer something first?
* readiness     - could a run start now?
* operational   - has the real tool been run under control, in this exact setup, and
                  produced the expected result?
* execution     - is it running in an assessment now?

Nothing here grants permission. The policy engine decides again for every execution.
"""
from __future__ import annotations

import sys
from threading import RLock
from time import monotonic
from typing import Any

from ..dependencies.installer import read_state
from ..dependencies.report import service_state, tool_status
from ..policy.engine import ExecutionPolicyConfig
from ..policy.operation_risk import usual_answer
from ..registry.dependency_manifest import tool_needs
from ..registry.models import ToolAvailabilityState
from ..registry.platform_catalog import tool_profile
from ..registry.readiness import CATEGORIES, Readiness, explain, with_question
from ..registry.service import ToolRegistry
from ..verification.runner import CASES, environment_fingerprint, program_versions, system_build, tool_version
from .platform_store import PlatformStore

INTEGRATION_LABELS = {"python_library": "Python library", "executable": "External program",
                      "external_service": "External service", "built_in": "Built in"}


class ToolCatalog:
    def __init__(self, registry: ToolRegistry, policy: ExecutionPolicyConfig, store: PlatformStore, *,
                 cache_seconds: float = 30.0):
        self.registry, self.policy, self.store = registry, policy, store
        self._cache_seconds = cache_seconds
        self._lock = RLock()
        self._static: dict[str, tuple[float, dict[str, Any]]] = {}
        self._dependencies: dict[str, tuple[float, str | None, dict[str, Any]]] = {}

    def invalidate(self) -> None:
        with self._lock:
            self._static.clear()
            self._dependencies.clear()

    def _setup(self, definition) -> dict[str, Any]:
        """Installation, configuration and policy facts. Cached briefly because it touches the file system."""
        with self._lock:
            cached = self._static.get(definition.tool_id)
            if cached and monotonic() - cached[0] < self._cache_seconds:
                return cached[1]
            value = self._inspect(definition)
            self._static[definition.tool_id] = (monotonic(), value)
            return value

    def _inspect(self, definition) -> dict[str, Any]:
        profile = tool_profile(definition.tool_id)
        availability = self.registry.availability(definition.tool_id)
        missing = availability.missing_requirements
        platform_supported = profile is None or any(sys.platform.startswith(item) for item in profile.platforms)
        requirements = [{"name": name, "kind": kind, "present": present} for kind, items in (
            ("package", availability.python_packages), ("program", availability.external_executables),
            ("setting", availability.configuration), ("credential", availability.credentials),
            ("privilege", availability.permission_requirements)) for name, present in items]
        optional = [{"name": name, "present": _is_set(name)} for name in (profile.optional_configuration if profile else ())]
        absent = missing["python_packages"] or missing["external_executables"]
        needs_setup = missing["configuration"] or missing["credentials"]
        if not platform_supported:
            installation = "NOT_SUPPORTED"
        else:
            installation = "NOT_INSTALLED" if absent else "INSTALLED"
        if not (availability.configuration or availability.credentials):
            configuration = "NOT_REQUIRED"
        else:
            configuration = "REQUIRES_CONFIGURATION" if needs_setup else "CONFIGURED"
        rules = self.policy.operation_rules
        enabled = definition.enabled and (rules is not None or all(self.policy.permits(definition.tool_id, item)
                                                                   for item in definition.supported_operation_ids))
        permission = usual_answer(definition.tool_id)
        permission["standing_approval"] = bool(rules) and any(
            f"{definition.tool_id}.{item}" in rules.base.standing for item in definition.supported_operation_ids)
        if installation != "INSTALLED":
            readiness, reason = installation, ("Not available on this operating system." if not platform_supported else
                                               "Missing: " + ", ".join(absent) + ".")
        elif needs_setup:
            readiness, reason = "REQUIRES_CONFIGURATION", "Set " + ", ".join(needs_setup) + "."
        elif availability.state is not ToolAvailabilityState.AVAILABLE:
            readiness, reason = "UNAVAILABLE", availability.reason
        elif not service_state(tool_needs(definition.tool_id).service)[0]:
            readiness, reason = "UNAVAILABLE", service_state(tool_needs(definition.tool_id).service)[1]
        elif not enabled:
            readiness, reason = "DISABLED", ("Installed and configured, but the execution policy does not allow it. Start the "
                                             "dashboard with --enable-operation to allow it.")
        else:
            readiness, reason = "READY", "Installed and configured. " + permission["text"]
        explained = with_question(explain(definition.tool_id, availability), permission["answer"], permission["text"])
        if readiness == "DISABLED":
            explained = Readiness("unavailable", reason)
        return {
            "availability": explained.to_dict(),
            "tool_id": definition.tool_id, "name": definition.display_name, "description": definition.description,
            "team": profile.team.value if profile else "shared", "category": profile.function if profile else definition.category.value,
            "type": INTEGRATION_LABELS.get(profile.integration, profile.integration) if profile else "Custom",
            "version": tool_version(definition.tool_id), "program_versions": program_versions(definition.tool_id),
            "safety": definition.safety_classification.value, "operations": list(definition.supported_operation_ids),
            "target_types": list(definition.supported_target_types), "timeout_seconds": definition.default_timeout_seconds,
            "network_access": profile.network if profile else "unknown", "platforms": list(profile.platforms) if profile else [],
            "notes": profile.notes if profile else "", "requirements": requirements, "optional_settings": optional,
            "installation_status": installation, "registration_status": "REGISTERED", "configuration_status": configuration,
            "policy_status": "ENABLED" if enabled else "DISABLED", "permission": permission, "readiness_status": readiness, "readiness_reason": reason,
            "checked_at": availability.inspected_at.isoformat() if availability.inspected_at else None,
            "verification_case": definition.tool_id in CASES,
            "verification_expected": CASES[definition.tool_id].expected if definition.tool_id in CASES else None,
            "verification_external": CASES[definition.tool_id].external if definition.tool_id in CASES else False,
            "_environment": environment_fingerprint(definition.tool_id) if installation == "INSTALLED" else None,
        }

    def _dependency_status(self, definition, verification: dict[str, Any] | None) -> dict[str, Any]:
        """The seven answers of the installation report, with the controlled runs that this dashboard stored."""
        finished = verification["finished_at"] if verification else None
        with self._lock:
            cached = self._dependencies.get(definition.tool_id)
            if cached and cached[1] == finished and monotonic() - cached[0] < self._cache_seconds:
                return cached[2]
        failed = {name: reason for group in read_state(sys.prefix)["groups"].values() for name, reason in group.get("failed", {}).items()}
        value = tool_status(definition, self.registry.availability(definition.tool_id), failed=failed, proof=verification)
        value = {key: value[key] for key in ("summary", "reason", "answers")}
        with self._lock:
            self._dependencies[definition.tool_id] = (monotonic(), finished, value)
        return value

    def _compose(self, definition, verification: dict[str, Any] | None, activity: dict[str, Any]) -> dict[str, Any]:
        value = dict(self._setup(definition))
        environment = value.pop("_environment")
        outcome = verification["outcome"] if verification else None
        stale = bool(verification) and outcome != "SKIPPED" and verification["environment"] != environment
        if outcome in (None, "SKIPPED"):
            operational, reason = "NEVER_TESTED", (
                "The last attempt was skipped: " + verification["reason"] if verification else "No controlled run is recorded.")
        elif stale:
            operational, reason = "NOT_VERIFIED", "The tool or its environment changed after the last controlled run."
        elif outcome == "VERIFIED":
            operational, reason = "OPERATIONAL", "A controlled run in this setup returned the expected result."
        else:
            operational, reason = "FAILED", verification["reason"]
        updated = bool(verification) and not stale and outcome != "SKIPPED" and bool(verification.get("build")) and verification["build"] != system_build()
        if updated:
            reason += " The system was updated since, within the same kernel series."
        running = activity.get("running_in")
        if value["readiness_status"] != "READY":
            status = value["readiness_status"]
        elif running:
            status = "RUNNING"
        elif operational in ("OPERATIONAL", "FAILED"):
            status = operational
        else:
            status = "READY"
        value.update({
            "dependency_status": self._dependency_status(definition, verification), "status": status, "operational_status": operational, "operational_reason": reason, "system_updated_since": updated,
            "execution_status": "RUNNING" if running else "IDLE", "running_in": running,
            "last_verified_at": verification["finished_at"] if verification and outcome != "SKIPPED" else None,
            "last_execution": activity.get("last_execution"), "last_success": activity.get("last_success"),
            "last_failure": activity.get("last_failure"), "last_skipped": activity.get("last_skipped"),
            "run_counts": {"started": activity.get("started_count", 0), "completed": activity.get("completed_count", 0),
                           "failed": activity.get("failed_count", 0), "skipped": activity.get("skipped_count", 0)}})
        return value

    def tools(self) -> list[dict[str, Any]]:
        verifications, activity = self.store.latest_verifications(), self.store.tool_activity()
        return [self._compose(item, verifications.get(item.tool_id), activity.get(item.tool_id, {}))
                for item in sorted(self.registry.definitions(), key=lambda item: item.display_name.casefold())]

    def tool(self, tool_id: str) -> dict[str, Any]:
        definition = self.registry.get(tool_id)
        value = self._compose(definition, self.store.latest_verifications().get(tool_id), self.store.tool_activity().get(tool_id, {}))
        value["verifications"] = self.store.verification_history(tool_id)
        value["runs"] = self.store.tool_runs(tool_id)
        return value

    @staticmethod
    def summary(tools: list[dict[str, Any]]) -> dict[str, Any]:
        """Separate counts. They overlap by design and must not be added together."""
        def count(**expected):
            return sum(all(item[key] == value for key, value in expected.items()) for item in tools)
        names = lambda key: {value: sum(item[key] == value for item in tools) for value in sorted({item[key] for item in tools})}
        return {"total": len(tools), "red": count(team="red"), "blue": count(team="blue"), "shared": count(team="shared"),
                "registered": count(registration_status="REGISTERED"), "installed": count(installation_status="INSTALLED"),
                "ready": count(readiness_status="READY"), "operational": count(operational_status="OPERATIONAL"),
                "operational_and_ready": count(operational_status="OPERATIONAL", readiness_status="READY"),
                "verification_failed": count(operational_status="FAILED"), "never_tested": count(operational_status="NEVER_TESTED"),
                "stale_verification": count(operational_status="NOT_VERIFIED"),
                "requires_configuration": count(configuration_status="REQUIRES_CONFIGURATION"),
                "asks": sum(item["permission"]["answer"] != "run" for item in tools), "disabled_by_policy": count(policy_status="DISABLED"), "not_installed": count(installation_status="NOT_INSTALLED"),
                "not_supported": count(installation_status="NOT_SUPPORTED"), "running": count(execution_status="RUNNING"),
                "availability": {value: sum(item["availability"]["category"] == value for item in tools) for value in CATEGORIES},
                "readiness": names("readiness_status"), "operational_statuses": names("operational_status"),
                "categories": names("category")}


def _is_set(name: str) -> bool:
    import os
    return bool(os.environ.get(name))
