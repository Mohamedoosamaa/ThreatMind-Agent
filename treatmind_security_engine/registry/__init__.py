"""Descriptive tool registry contracts and read-only capability inspection."""

from .availability import AvailabilityProbe, ToolAvailabilityInspector
from .capabilities import CapabilityCompatibility, CapabilityRecord, CapabilityService, CapabilityStatus
from .models import (OperationalReadiness, PermissionStatus, SafetyClassification, TimeoutEnforcement, ToolAvailability,
                     ToolAvailabilityState, ToolCategory, ToolDefinition, VerificationStatus)
from .service import ToolRegistry, build_default_tool_registry
from .platform_catalog import build_platform_tool_registry

__all__ = ["AvailabilityProbe", "ToolAvailabilityInspector", "CapabilityCompatibility", "CapabilityRecord",
           "CapabilityService", "CapabilityStatus", "OperationalReadiness", "PermissionStatus",
           "SafetyClassification", "TimeoutEnforcement", "ToolAvailability", "ToolAvailabilityState", "ToolCategory",
           "ToolDefinition", "VerificationStatus", "ToolRegistry", "build_default_tool_registry",
           "build_platform_tool_registry"]
