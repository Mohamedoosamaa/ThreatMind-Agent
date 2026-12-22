"""Structured, secret-free capability view over ToolRegistry + ToolAvailabilityInspector.

This module adds no second registry or inspector. It summarizes what the
existing inspector reported into one status per tool so the planner, runtime,
API, dashboard, and reports share the same, honest vocabulary.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any

from .models import (OperationalReadiness, PermissionStatus, ToolAvailability, ToolAvailabilityState,
                     ToolDefinition, VerificationStatus)
from .service import ToolRegistry


class CapabilityStatus(str, Enum):
    AVAILABLE = "AVAILABLE"          # prerequisites present and an offline operation self-test passed
    UNVERIFIED = "UNVERIFIED"        # prerequisites present; no operation self-test has passed
    MISCONFIGURED = "MISCONFIGURED"  # configuration or credentials missing
    UNAVAILABLE = "UNAVAILABLE"      # dependency/executable/privilege missing, disabled, or self-test failed
    UNKNOWN = "UNKNOWN"              # no inspector configured or inspection itself failed


_UNAVAILABLE_REASONS = {
    ToolAvailabilityState.NOT_INSTALLED: "missing_python_dependency",
    ToolAvailabilityState.REQUIRES_EXTERNAL_EXECUTABLE: "missing_executable",
    ToolAvailabilityState.REQUIRES_PERMISSION: "insufficient_permissions",
}
_MISCONFIGURED_REASONS = {
    ToolAvailabilityState.REQUIRES_CONFIGURATION: "missing_configuration",
    ToolAvailabilityState.REQUIRES_CREDENTIALS: "missing_credentials",
}


@dataclass(frozen=True)
class CapabilityRecord:
    tool_id: str
    display_name: str
    category: str
    safety_classification: str
    enabled: bool
    status: CapabilityStatus
    reason_code: str
    reason: str
    availability_state: str | None
    operational_readiness: str
    verification: str
    permission_status: str
    missing_dependencies: tuple[str, ...]
    missing_executables: tuple[str, ...]
    missing_configuration: tuple[str, ...]
    missing_permissions: tuple[str, ...]
    auth_items_required: int
    auth_items_missing: int
    supported_target_types: tuple[str, ...]
    supported_operations: tuple[str, ...]
    inspected_at: datetime | None

    @property
    def prerequisites_met(self) -> bool:
        return self.status in (CapabilityStatus.AVAILABLE, CapabilityStatus.UNVERIFIED)

    def supports(self, target_type: str | None = None, operation_id: str | None = None) -> bool:
        return ((target_type is None or target_type in self.supported_target_types)
                and (operation_id is None or operation_id in self.supported_operations))

    def to_dict(self) -> dict[str, Any]:
        # Keys deliberately avoid words such as "credential" or "token": event
        # payload validation rejects secret-bearing field names, and only counts
        # of missing authentication items are exposed, never their names or values.
        return {"tool_id": self.tool_id, "display_name": self.display_name, "category": self.category,
                "safety_classification": self.safety_classification, "enabled": self.enabled,
                "status": self.status.value, "reason_code": self.reason_code, "reason": self.reason,
                "availability_state": self.availability_state,
                "operational_readiness": self.operational_readiness, "verification": self.verification,
                "permission_status": self.permission_status,
                "missing_dependencies": list(self.missing_dependencies),
                "missing_executables": list(self.missing_executables),
                "missing_configuration": list(self.missing_configuration),
                "missing_permissions": list(self.missing_permissions),
                "auth_items_required": self.auth_items_required,
                "auth_items_missing": self.auth_items_missing,
                "auth_configured": self.auth_items_missing == 0,
                "supported_target_types": list(self.supported_target_types),
                "supported_operations": list(self.supported_operations),
                "inspected_at": self.inspected_at.isoformat() if self.inspected_at else None}


@dataclass(frozen=True)
class CapabilityCompatibility:
    tool_id: str
    target_type: str
    operation_id: str
    compatible: bool
    reason_code: str

    def to_dict(self) -> dict[str, Any]:
        return {"tool_id": self.tool_id, "target_type": self.target_type, "operation_id": self.operation_id,
                "compatible": self.compatible, "reason_code": self.reason_code}


def summarize(definition: ToolDefinition, availability: ToolAvailability | None,
              inspection_error: bool = False) -> CapabilityRecord:
    """Classify one inspected tool. Package presence alone never yields AVAILABLE."""
    missing = availability.missing_requirements if availability is not None else {
        "python_packages": (), "external_executables": (), "configuration": (), "credentials": (), "permissions": ()}
    if not definition.enabled:
        status, code, reason = CapabilityStatus.UNAVAILABLE, "tool_disabled", "The registered tool is disabled."
    elif availability is None:
        status = CapabilityStatus.UNKNOWN
        code = "inspection_failed" if inspection_error else "inspection_not_configured"
        reason = ("Capability inspection raised an error; availability is unknown." if inspection_error
                  else "No availability inspector is configured; availability is unknown.")
    elif availability.state in _UNAVAILABLE_REASONS:
        status, code, reason = CapabilityStatus.UNAVAILABLE, _UNAVAILABLE_REASONS[availability.state], availability.reason
    elif availability.state in _MISCONFIGURED_REASONS:
        status, code, reason = CapabilityStatus.MISCONFIGURED, _MISCONFIGURED_REASONS[availability.state], availability.reason
    elif availability.operational_readiness is OperationalReadiness.VERIFICATION_FAILED:
        status, code, reason = CapabilityStatus.UNAVAILABLE, "self_test_failed", availability.reason
    elif availability.operational_readiness is OperationalReadiness.VERIFIED:
        status, code, reason = CapabilityStatus.AVAILABLE, "operation_self_test_passed", availability.reason
    else:
        status, code = CapabilityStatus.UNVERIFIED, "health_not_verified"
        reason = availability.reason
    return CapabilityRecord(
        tool_id=definition.tool_id, display_name=definition.display_name, category=definition.category.value,
        safety_classification=definition.safety_classification.value, enabled=definition.enabled,
        status=status, reason_code=code, reason=reason,
        availability_state=availability.state.value if availability is not None else None,
        operational_readiness=(availability.operational_readiness.value if availability is not None
                               else OperationalReadiness.UNKNOWN.value),
        verification=(availability.verification.value if availability is not None
                      else VerificationStatus.NOT_PERFORMED.value),
        permission_status=(availability.permissions.value if availability is not None
                           else PermissionStatus.UNKNOWN.value),
        missing_dependencies=missing["python_packages"], missing_executables=missing["external_executables"],
        missing_configuration=missing["configuration"], missing_permissions=missing["permissions"],
        auth_items_required=len(availability.credentials) if availability is not None else 0,
        auth_items_missing=len(missing["credentials"]),
        supported_target_types=definition.supported_target_types,
        supported_operations=definition.supported_operation_ids,
        inspected_at=availability.inspected_at if availability is not None else None,
    )


class CapabilityService:
    """Read-only facade used by planning, the runtime, and the dashboard API."""

    def __init__(self, registry: ToolRegistry):
        if not isinstance(registry, ToolRegistry):
            raise TypeError("registry must be a ToolRegistry")
        self.registry = registry

    def inspect(self, tool_id: str, *, verify: bool = False) -> CapabilityRecord:
        definition = self.registry.get(tool_id)
        try:
            availability = self.registry.availability(tool_id, verify=verify)
        except Exception:
            return summarize(definition, None, inspection_error=True)
        if availability is not None and availability.tool_id != tool_id:
            return summarize(definition, None, inspection_error=True)
        return summarize(definition, availability)

    def inspect_all(self, *, target_type: str | None = None, verify: bool = False) -> tuple[CapabilityRecord, ...]:
        definitions = sorted(self.registry.definitions(), key=lambda item: item.tool_id)
        return tuple(self.inspect(item.tool_id, verify=verify) for item in definitions
                     if target_type is None or target_type in item.supported_target_types)

    def compatibility(self, tool_id: str, target_type: str, operation_id: str) -> CapabilityCompatibility:
        try:
            definition = self.registry.get(tool_id)
        except KeyError:
            return CapabilityCompatibility(tool_id, target_type, operation_id, False, "tool_not_registered")
        if operation_id not in definition.supported_operation_ids:
            return CapabilityCompatibility(tool_id, target_type, operation_id, False, "operation_unsupported")
        if target_type not in definition.supported_target_types:
            return CapabilityCompatibility(tool_id, target_type, operation_id, False, "target_type_unsupported")
        return CapabilityCompatibility(tool_id, target_type, operation_id, True, "compatible")

    def refresh(self, *, verify: bool = False) -> tuple[CapabilityRecord, ...]:
        """Invalidate cached inspection results, then re-inspect every tool."""
        inspector = self.registry.availability_inspector
        if inspector is not None and callable(getattr(inspector, "invalidate", None)):
            inspector.invalidate()
        return self.inspect_all(verify=verify)

    @staticmethod
    def overview(records: tuple[CapabilityRecord, ...]) -> dict[str, int]:
        counts = {status.value.lower(): 0 for status in CapabilityStatus}
        for record in records:
            counts[record.status.value.lower()] += 1
        counts["total"] = len(records)
        return counts
