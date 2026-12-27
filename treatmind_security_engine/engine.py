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
from .scanners.blue_team import BLUE_TEAM_SCANNERS, DEFENSIVE_TARGET_TYPES, register_blue_team_plugins


def build_default_plugin_manager(registerers=None) -> PluginManager:
    """Build the same default scanner registry used by the CLI."""
    manager = PluginManager()
    selected_registerers = registerers or (
        register_reconnaissance_plugins, register_network_plugins, register_web_plugins,
        register_api_plugins, register_infrastructure_plugins,
        register_authentication_plugins, register_binary_plugins,
        register_blue_team_plugins,
    )
    for register in selected_registerers:
        manager = register(manager)
    return manager


@dataclass
class EngineConfig:
    """Optional dependencies/configuration for a SecurityEngine instance."""
    plugin_manager: PluginManager | None = None
    scope_manager: ScopeManager | None = None
    # Standing entries, own services and the question function for every assessment (``policy.Authorization``).
    authorization: Any = None
    # Where audit records go (``policy.AuditLog``). Operations that need a record do not run without it.
    audit: Any = None


class SecurityEngine:
    """Public synchronous facade over PluginManager and SecurityOrchestrator."""

    def __init__(self, config: EngineConfig | None = None):
        self.config = config or EngineConfig()
        self.plugin_manager = self.config.plugin_manager or build_default_plugin_manager()
        self._uses_default_plugins = self.config.plugin_manager is None
        if not isinstance(self.plugin_manager, PluginManager):
            raise TypeError("config.plugin_manager must be a PluginManager")

    def run_assessment(self, target: Any, scope: Iterable[str] | None = None,
                       scanners: Iterable[str] | None = None, *, deadlines=None, authorization=None, audit=None,
                       entry_point: str = "library", assessment_id: str | None = None, monitor=None):
        """Run one scoped assessment and return the existing AssessmentResult.

        Every operation passes the operation rules. ``authorization`` holds the approvals, consents and acknowledged
        requests for this assessment only, and ``audit`` the destination of their records. What is not allowed is left
        out and named in the result with status SKIPPED and ``details["left_out"]``.

        ``deadlines`` optionally maps scanner names to ``ScannerDeadline`` values;
        those scanners run in an isolated process stopped at the deadline.

        ``monitor`` (``core.execution_monitor.ExecutionMonitor``) receives each command and line of output while a tool runs.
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
        manager = self.plugin_manager.select(scanners) if scanners is not None else self._implicit_plugins(candidate)
        if authorization is None and self.config.authorization is not None:
            authorization = self.config.authorization.for_new_assessment()
        return SecurityOrchestrator(manager, self.config.scope_manager, deadlines=deadlines, authorization=authorization,
                                    audit=audit if audit is not None else self.config.audit, entry_point=entry_point, monitor=monitor,
                                    ).assess(candidate, assessment_id=assessment_id)

    def _implicit_plugins(self, target) -> PluginManager:
        """Plugins to run when the caller names none.

        Callers that assessed an IP address, domain, capture, or binary before the
        Blue Team adapters existed keep the same scanner set. Name the adapters in
        ``scanners`` to add them; evidence-only targets always use them.
        """
        if not self._uses_default_plugins or getattr(target, "target_type", None) in DEFENSIVE_TARGET_TYPES:
            return self.plugin_manager
        defensive = {scanner.name for scanner in BLUE_TEAM_SCANNERS}
        return self.plugin_manager.select(name for name in self.plugin_manager.names() if name not in defensive)

    def generate_report(self, assessment: Any, format: str = "json",
                        output_dir: str = "./reports"):
        """Generate and return the path to a report beneath output_dir."""
        return ReportGenerator().generate(assessment, format=format, output_dir=output_dir)
