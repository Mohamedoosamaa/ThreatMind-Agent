"""In-memory allowlisted tool registry for inspected engine scanner capabilities."""
from __future__ import annotations

from copy import deepcopy
from types import MappingProxyType
from typing import Iterable

from .platform_catalog import BLUE_TEAM_SCANNER_IDS, PLATFORM_SCANNER_IDS
from .models import SafetyClassification, ToolAvailability, ToolDefinition


class ToolRegistry:
    """Stores metadata and explicit scanner-name bindings, never import paths."""

    def __init__(self, availability_inspector=None):
        self._definitions: dict[str, ToolDefinition] = {}
        self._scanner_ids: dict[str, str] = {}
        self._availability_inspector = availability_inspector

    def register(self, definition: ToolDefinition, scanner_id: str) -> None:
        if not isinstance(definition, ToolDefinition):
            raise TypeError("definition must be a ToolDefinition")
        if definition.tool_id in self._definitions:
            raise ValueError(f"duplicate tool_id: {definition.tool_id}")
        if not isinstance(scanner_id, str) or scanner_id not in _ENGINE_SCANNER_ALLOWLIST:
            raise ValueError("scanner_id is not an explicitly supported engine scanner")
        if (definition.category.value == "blue_team") is not (scanner_id in BLUE_TEAM_SCANNER_IDS):
            raise ValueError("Blue Team tools must be bound to a reviewed Blue Team scanner, and only they may be")
        if definition.safety_classification is SafetyClassification.PROHIBITED:
            raise ValueError("prohibited tools cannot be registered for execution")
        self._definitions[definition.tool_id] = definition
        self._scanner_ids[definition.tool_id] = scanner_id

    def get(self, tool_id: str) -> ToolDefinition:
        try:
            return self._definitions[tool_id]
        except KeyError as exc:
            raise KeyError(f"unknown tool_id: {tool_id}") from exc

    def scanner_id(self, tool_id: str) -> str:
        self.get(tool_id)
        return self._scanner_ids[tool_id]

    @property
    def availability_inspector(self):
        return self._availability_inspector

    def availability(self, tool_id: str, *, verify: bool = False):
        definition = self.get(tool_id)
        if self._availability_inspector is None:
            return None
        # Inspector code is an extension point. Give it detached metadata so a
        # callback cannot mutate the registry's definition during evaluation.
        if verify:
            return self._availability_inspector.inspect(deepcopy(definition), verify=True)
        return self._availability_inspector.inspect(deepcopy(definition))

    def definitions(self) -> tuple[ToolDefinition, ...]:
        return tuple(self._definitions.values())

    def snapshot(self):
        return MappingProxyType(dict(self._definitions))

    def query(self, *, category=None, target_type=None, operation_id=None, available=None) -> tuple[ToolDefinition, ...]:
        result = []
        for definition in self._definitions.values():
            if category is not None and definition.category != category:
                continue
            if target_type is not None and target_type not in definition.supported_target_types:
                continue
            if operation_id is not None and operation_id not in definition.supported_operation_ids:
                continue
            if available is not None:
                if self._availability_inspector is None:
                    raise RuntimeError("availability inspection is not configured")
                is_available = self.availability(definition.tool_id).state.value == "AVAILABLE"
                if is_available is not available:
                    continue
            result.append(definition)
        return tuple(result)


_ENGINE_SCANNER_ALLOWLIST = frozenset({
    "dns", "domain", "netaddr", "nmap", "dpkt", "netifaces", "requests", "httpx", "beautifulsoup4", "passlib", "pefile",
}) | PLATFORM_SCANNER_IDS


def build_default_tool_registry(availability_inspector=None) -> ToolRegistry:
    """Build the original reviewed set of eleven tools.

    ``build_platform_tool_registry`` adds the other scanners and Blue Team.
    """
    from .defaults import DEFAULT_TOOL_BINDINGS

    registry = ToolRegistry(availability_inspector)
    for definition, scanner_id in DEFAULT_TOOL_BINDINGS:
        registry.register(definition, scanner_id)
    return registry
