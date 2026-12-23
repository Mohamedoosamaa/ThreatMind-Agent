"""TreatMind independent security assessment engine public API.

Supported ways to run a tool from a program: ``SecurityEngine``, ``SecurityOrchestrator`` (with your own scanners) and
``create_runtime()`` (with the agent). They apply the same operation rules as the command line and the dashboard.
Scanner classes, ``EngineAdapter``, ``PolicyEngine``, the planners and ``core.isolation`` are internal parts.
"""

from .core import AssessmentResult, ExecutionStatus, Finding, PluginManager, ScopeManager, SecurityOrchestrator, Severity, ToolExecution
from .engine import EngineConfig, SecurityEngine
from .policy import AuditLog, Authorization, DeclaredBehavior
from .reporting import ReportGenerationError, ReportGenerator

__all__ = ["AssessmentResult", "ExecutionStatus", "Finding", "PluginManager", "ScopeManager",
           "SecurityOrchestrator", "Severity", "ToolExecution", "EngineConfig", "SecurityEngine",
           "ReportGenerationError", "ReportGenerator", "AuditLog", "Authorization", "DeclaredBehavior", "create_runtime"]


def __getattr__(name):
    # Loaded on demand, so that programs without the agent do not load it.
    if name == "create_runtime":
        from .agent.runtime import create_runtime
        return create_runtime
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
