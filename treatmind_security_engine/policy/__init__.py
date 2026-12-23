"""Operation rules, approvals and audit records.

``Authorization``, ``AuditLog`` and ``DeclaredBehavior`` are for programs that use TreatMind. ``PolicyEngine`` and
``ExecutionPolicyConfig`` are internal parts; see their descriptions.
"""

from .approvals import Approval, Authorization
from .audit import AuditError, AuditLog
from .engine import AssessmentContext, ExecutionConstraints, ExecutionPolicyConfig, PolicyEngine, RequestedExecutionMode, scope_digest
from .models import AuthorizationReference, PolicyDecision, PolicyDecisionType

__all__ = ["Approval", "Authorization", "AuditError", "AuditLog", "AuthorizationReference", "PolicyDecision", "PolicyDecisionType",
           "AssessmentContext", "ExecutionConstraints", "ExecutionPolicyConfig", "PolicyEngine", "RequestedExecutionMode", "scope_digest",
           "DeclaredBehavior", "OperationPreview", "OperationRules"]


def __getattr__(name):
    # Loaded on demand: it needs the registry, which imports this package.
    if name in ("DeclaredBehavior", "OperationPreview", "OperationRules"):
        from . import operation_risk
        return getattr(operation_risk, name)
    raise AttributeError(name)
