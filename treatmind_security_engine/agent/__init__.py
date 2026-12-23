"""Typed contracts for the TreatMind agent layer.

Public names are resolved lazily. Importing a leaf module such as
``agent.schemas`` (which ``registry.models`` and ``events.models`` depend on)
must not eagerly import the planner/policy/registry chain, otherwise importing
``treatmind_security_engine.registry`` first produces a circular import.
"""
from importlib import import_module

_EXPORTS = {
    "AgentLifecycleState": ".enums", "PlanningMode": ".enums",
    "AgentPlan": ".models", "AgentPlanStep": ".models", "TargetReference": ".models",
    "AgentExecutionConfig": ".models",
    "EvidenceReference": ".evidence", "EvidenceRecord": ".evidence",
    "WorkflowCatalog": ".workflows", "WorkflowDefinition": ".workflows",
    "WorkflowOperation": ".workflows", "WorkflowService": ".workflows",
    "default_workflow_catalog": ".workflows",
    "AssessmentHistoryCursor": ".runtime", "AssessmentPage": ".runtime",
    "RuntimeDashboardController": ".dashboard_control",
    "create_runtime": ".runtime",
}

__all__ = list(_EXPORTS)


def __getattr__(name):
    module_name = _EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(module_name, __name__), name)
    globals()[name] = value
    return value
