from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any

from ..agent.schemas import validate_identifier


class ToolCategory(str, Enum):
    RED_TEAM = "red_team"
    BLUE_TEAM = "blue_team"
    ANALYSIS = "analysis"
    SHARED = "shared"


class SafetyClassification(str, Enum):
    SAFE_READ_ONLY = "SAFE_READ_ONLY"
    RESTRICTED = "RESTRICTED"
    PROHIBITED = "PROHIBITED"


class TimeoutEnforcement(str, Enum):
    METADATA_ONLY = "METADATA_ONLY"
    VERIFIED_BY_ADAPTER = "VERIFIED_BY_ADAPTER"


@dataclass(frozen=True)
class ToolDefinition:
    tool_id: str
    display_name: str
    description: str
    category: ToolCategory
    supported_target_types: tuple[str, ...]
    supported_operation_ids: tuple[str, ...]
    safety_classification: SafetyClassification
    required_dependencies: tuple[str, ...] = ()
    required_configuration: tuple[str, ...] = ()
    default_timeout_seconds: int = 60
    maximum_timeout_seconds: int = 300
    enabled: bool = True
    schema_version: str = "1.0"
    timeout_enforcement: TimeoutEnforcement = TimeoutEnforcement.METADATA_ONLY

    def __post_init__(self):
        for key in ("tool_id", "schema_version"):
            validate_identifier(getattr(self, key), key)
        if not isinstance(self.category, ToolCategory):
            raise TypeError("category must be a ToolCategory")
        if not isinstance(self.safety_classification, SafetyClassification):
            raise TypeError("safety_classification must be a SafetyClassification")
        if not isinstance(self.timeout_enforcement, TimeoutEnforcement):
            raise TypeError("timeout_enforcement must be a TimeoutEnforcement")
        for key in ("display_name", "description"):
            value = getattr(self, key)
            if not isinstance(value, str) or not value.strip() or len(value) > (200 if key == "display_name" else 2000):
                raise ValueError(f"{key} must be nonempty and within its size limit")
        for key in ("supported_target_types", "supported_operation_ids", "required_dependencies", "required_configuration"):
            value = getattr(self, key)
            if not isinstance(value, (tuple, list)):
                raise TypeError(f"{key} must be a sequence")
            normalized = tuple(validate_identifier(item, key) for item in value)
            if len(set(normalized)) != len(normalized):
                raise ValueError(f"{key} entries must be unique")
            object.__setattr__(self, key, normalized)
        if not self.supported_target_types or not self.supported_operation_ids:
            raise ValueError("supported_target_types and supported_operation_ids must not be empty")
        if any(isinstance(value, bool) or not isinstance(value, int) for value in (self.default_timeout_seconds, self.maximum_timeout_seconds)):
            raise TypeError("timeouts must be integers")
        if not (1 <= self.default_timeout_seconds <= self.maximum_timeout_seconds <= 3600):
            raise ValueError("timeouts must satisfy 1 <= default <= maximum <= 3600 seconds")
        if not isinstance(self.enabled, bool):
            raise TypeError("enabled must be a boolean")

    def to_dict(self):
        return {"tool_id": self.tool_id, "display_name": self.display_name, "description": self.description,
                "category": self.category.value, "supported_target_types": list(self.supported_target_types),
                "supported_operation_ids": list(self.supported_operation_ids),
                "safety_classification": self.safety_classification.value,
                "required_dependencies": list(self.required_dependencies),
                "required_configuration": list(self.required_configuration),
                "default_timeout_seconds": self.default_timeout_seconds,
                "maximum_timeout_seconds": self.maximum_timeout_seconds,
                "enabled": self.enabled, "schema_version": self.schema_version,
                "timeout_enforcement": self.timeout_enforcement.value}

    @classmethod
    def from_dict(cls, data):
        expected = {"tool_id", "display_name", "description", "category", "supported_target_types", "supported_operation_ids", "safety_classification", "required_dependencies", "required_configuration", "default_timeout_seconds", "maximum_timeout_seconds", "enabled", "schema_version", "timeout_enforcement"}
        legacy = expected - {"timeout_enforcement"}
        if not isinstance(data, dict) or set(data) not in (expected, legacy):
            raise ValueError("tool definition data fields do not match the ToolDefinition schema")
        values = dict(data)
        values["category"] = ToolCategory(values["category"])
        values["safety_classification"] = SafetyClassification(values["safety_classification"])
        values["timeout_enforcement"] = TimeoutEnforcement(values.get("timeout_enforcement", TimeoutEnforcement.METADATA_ONLY.value))
        return cls(**values)


class ToolAvailabilityState(str, Enum):
    AVAILABLE = "AVAILABLE"
    NOT_INSTALLED = "NOT_INSTALLED"
    REQUIRES_EXTERNAL_EXECUTABLE = "REQUIRES_EXTERNAL_EXECUTABLE"
    REQUIRES_CONFIGURATION = "REQUIRES_CONFIGURATION"
    REQUIRES_CREDENTIALS = "REQUIRES_CREDENTIALS"
    REQUIRES_PERMISSION = "REQUIRES_PERMISSION"


class PermissionStatus(str, Enum):
    """UNKNOWN means the probe declares no reviewed privilege requirement."""
    UNKNOWN = "UNKNOWN"
    AVAILABLE = "AVAILABLE"
    REQUIRES_PERMISSION = "REQUIRES_PERMISSION"
    NOT_REQUIRED = "NOT_REQUIRED"


class OperationalReadiness(str, Enum):
    """VERIFIED is set only after a local, offline self-test that exercises the
    operation's library path has passed. Package presence alone stays UNKNOWN."""
    UNKNOWN = "UNKNOWN"
    VERIFIED = "VERIFIED"
    VERIFICATION_FAILED = "VERIFICATION_FAILED"


class VerificationStatus(str, Enum):
    """What kind of health check was actually performed during inspection."""
    NOT_PERFORMED = "NOT_PERFORMED"
    NOT_AVAILABLE = "NOT_AVAILABLE"          # no safe offline self-test exists for this tool
    SKIPPED_PREREQUISITES = "SKIPPED_PREREQUISITES"
    LIBRARY_SELF_TEST_PASSED = "LIBRARY_SELF_TEST_PASSED"   # library works; the operation needs a live target
    OPERATION_SELF_TEST_PASSED = "OPERATION_SELF_TEST_PASSED"  # offline operation path exercised end to end
    SELF_TEST_FAILED = "SELF_TEST_FAILED"


@dataclass(frozen=True)
class ToolAvailability:
    tool_id: str
    state: ToolAvailabilityState
    python_packages: tuple[tuple[str, bool], ...] = ()
    external_executables: tuple[tuple[str, bool], ...] = ()
    configuration: tuple[tuple[str, bool], ...] = ()
    credentials: tuple[tuple[str, bool], ...] = ()
    permissions: PermissionStatus = PermissionStatus.UNKNOWN
    operational_readiness: OperationalReadiness = OperationalReadiness.UNKNOWN
    reason: str = ""
    permission_requirements: tuple[tuple[str, bool], ...] = ()
    verification: VerificationStatus = VerificationStatus.NOT_PERFORMED
    inspected_at: datetime | None = None

    def __post_init__(self):
        validate_identifier(self.tool_id, "tool_id")
        for field_name in ("python_packages", "external_executables", "configuration", "credentials", "permission_requirements"):
            values = getattr(self, field_name)
            if not isinstance(values, tuple) or any(not isinstance(item, tuple) or len(item) != 2 or not isinstance(item[0], str) or not isinstance(item[1], bool) for item in values):
                raise TypeError(f"{field_name} must be immutable pairs of name and availability")
        if not isinstance(self.state, ToolAvailabilityState):
            raise TypeError("state must be ToolAvailabilityState")
        if not isinstance(self.operational_readiness, OperationalReadiness):
            raise TypeError("operational_readiness must be OperationalReadiness")
        if not isinstance(self.permissions, PermissionStatus):
            raise TypeError("permissions must be a PermissionStatus")
        if not isinstance(self.reason, str):
            raise TypeError("reason must be a string")
        if not isinstance(self.verification, VerificationStatus):
            raise TypeError("verification must be a VerificationStatus")
        if self.operational_readiness is OperationalReadiness.VERIFIED and (
                self.state is not ToolAvailabilityState.AVAILABLE
                or self.verification is not VerificationStatus.OPERATION_SELF_TEST_PASSED):
            raise ValueError("VERIFIED readiness requires available prerequisites and a passed operation self-test")
        if self.inspected_at is not None:
            from ..agent.schemas import validate_utc_datetime
            object.__setattr__(self, "inspected_at", validate_utc_datetime(self.inspected_at, "inspected_at"))

    @property
    def missing_requirements(self) -> dict[str, tuple[str, ...]]:
        """Names (never values) of every unmet prerequisite, grouped by kind."""
        def missing(pairs):
            return tuple(name for name, present in pairs if not present)
        return {"python_packages": missing(self.python_packages),
                "external_executables": missing(self.external_executables),
                "configuration": missing(self.configuration),
                "credentials": missing(self.credentials),
                "permissions": missing(self.permission_requirements)}

    def to_dict(self) -> dict[str, Any]:
        return {"tool_id": self.tool_id, "state": self.state.value,
                "python_packages": {name: installed for name, installed in self.python_packages},
                "external_executables": {name: available for name, available in self.external_executables},
                "configuration": {name: present for name, present in self.configuration},
                "credentials": {name: present for name, present in self.credentials},
                "permissions": self.permissions.value, "operational_readiness": self.operational_readiness.value,
                "reason": self.reason,
                "permission_requirements": {name: held for name, held in self.permission_requirements},
                "verification": self.verification.value,
                "inspected_at": self.inspected_at.isoformat() if self.inspected_at else None}
