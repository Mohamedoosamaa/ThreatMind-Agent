"""Stable synchronous integration API for TreatMind assessment consumers."""
from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Iterable

from .core import PluginManager, ScopeManager, SecurityOrchestrator
from .reporting import ReportGenerator
from .scanners.api import register_api_plugins
from .scanners.authentication import register_authentication_plugins
from .scanners.binary import register_binary_plugins
from .scanners.infrastructure import register_infrastructure_plugins
from .scanners.network import register_network_plugins
from .scanners.reconnaissance import register_reconnaissance_plugins
from .scanners.web import register_web_plugins


def build_default_plugin_manager(registerers=None) -> PluginManager:
    """Build the same default scanner registry used by the CLI."""
    manager = PluginManager()
    selected_registerers = registerers or (
        register_reconnaissance_plugins, register_network_plugins, register_web_plugins,
        register_api_plugins, register_infrastructure_plugins,
        register_authentication_plugins, register_binary_plugins,
    )
    for register in selected_registerers:
        manager = register(manager)
    return manager


@dataclass
class EngineConfig:
    """Optional dependencies/configuration for a SecurityEngine instance."""
    plugin_manager: PluginManager | None = None
    scope_manager: ScopeManager | None = None


class SecurityEngine:
    """Public synchronous facade over PluginManager and SecurityOrchestrator."""

    def __init__(self, config: EngineConfig | None = None):
        self.config = config or EngineConfig()
        self.plugin_manager = self.config.plugin_manager or build_default_plugin_manager()
        if not isinstance(self.plugin_manager, PluginManager):
            raise TypeError("config.plugin_manager must be a PluginManager")

    def run_assessment(self, target: Any, scope: Iterable[str] | None = None,
                       scanners: Iterable[str] | None = None, *, deadlines=None):
        """Run one scoped assessment and return the existing AssessmentResult.

        ``deadlines`` optionally maps scanner names to ``ScannerDeadline`` values;
        those scanners run in an isolated process stopped at the deadline.
        """
        if target is None:
            raise TypeError("target is required")
        candidate = target
        if scope is not None:
            requested_scope = list(scope)
            current_scope = list(getattr(target, "authorized_scope", []) or [])
            if current_scope and current_scope != requested_scope:
                raise ValueError("provided scope must match the target's existing authorized_scope")
            if not current_scope:
                candidate = copy.copy(target)
                candidate.authorized_scope = requested_scope
        manager = self.plugin_manager.select(scanners) if scanners is not None else self.plugin_manager
        return SecurityOrchestrator(manager, self.config.scope_manager, deadlines=deadlines).assess(candidate)

    def generate_report(self, assessment: Any, format: str = "json",
                        output_dir: str = "./reports"):
        """Generate and return the path to a report beneath output_dir."""
        return ReportGenerator().generate(assessment, format=format, output_dir=output_dir)
