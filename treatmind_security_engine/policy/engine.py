"""Central fail-closed policy evaluation for deterministic agent plans."""
from __future__ import annotations

import hashlib
import json
import warnings
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping

from ..agent.schemas import contains_scope_override
from ..registry.models import OperationalReadiness, SafetyClassification, ToolAvailabilityState
from ..registry.defaults import default_safe_execution_operations, trusted_execution_binding
from ..registry.service import ToolRegistry
from ..targets.base_target import BaseTarget
from .models import AuthorizationReference, PolicyDecision, PolicyDecisionType


class RequestedExecutionMode(str, Enum):
    AUTOMATIC = "AUTOMATIC"
    MANUAL = "MANUAL"


@dataclass(frozen=True)
class ExecutionConstraints:
    require_timeout_enforcement: bool = False
    require_verified_operational_readiness: bool = False
    maximum_timeout_seconds: int | None = None

    def __post_init__(self):
        for name in ("require_timeout_enforcement", "require_verified_operational_readiness"):
            if not isinstance(getattr(self, name), bool):
                raise TypeError(f"{name} must be a boolean")
        if self.maximum_timeout_seconds is not None and (isinstance(self.maximum_timeout_seconds, bool) or not isinstance(self.maximum_timeout_seconds, int) or self.maximum_timeout_seconds < 1):
            raise ValueError("maximum_timeout_seconds must be a positive integer")


@dataclass(frozen=True)
class AssessmentContext:
    assessment_id: str
    target: BaseTarget
    authorized_scope: tuple[str, ...]

    def __post_init__(self):
        if not isinstance(self.target, BaseTarget):
            raise TypeError("target must be a TreatMind BaseTarget")
        if not isinstance(self.authorized_scope, (tuple, list)) or not self.authorized_scope:
            raise ValueError("authorized_scope must be a nonempty sequence")
        object.__setattr__(self, "authorized_scope", tuple(self.authorized_scope))


def scope_digest(scope: tuple[str, ...]) -> str:
    payload = json.dumps(list(scope), ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ExecutionPolicyConfig:
    """User-selected automatic operation capabilities; not approval evidence.

    An internal part, see ``PolicyEngine``. At a supported entry point an explicit list is a standing approval.

    Omitted operations use the conservative default of reviewed SAFE_READ_ONLY
    operations. Explicitly listing a reviewed RESTRICTED operation enables that
    capability for automatic execution without changing its classification.
    Scope is intentionally absent: each evaluation binds the policy to its exact
    AssessmentContext and the target snapshot used for execution.
    """
    enabled_operations: tuple[tuple[str, str], ...] | None = None
    mode: RequestedExecutionMode = RequestedExecutionMode.AUTOMATIC
    # ``operation_risk.OperationRules``. With it, an operation is decided by what it does and no list applies.
    # Planner and adapter receive the same configuration, so they always use the same rules.
    operation_rules: Any = field(default=None, compare=False, repr=False)

    def __post_init__(self):
        if self.operation_rules is not None:
            from .operation_risk import OperationRules
            if not isinstance(self.operation_rules, OperationRules):
                raise TypeError("operation_rules must be OperationRules")
        if self.mode is not RequestedExecutionMode.AUTOMATIC:
            raise ValueError("only AUTOMATIC execution mode is currently supported")
        requested = default_safe_execution_operations() if self.enabled_operations is None else self.enabled_operations
        if not isinstance(requested, (tuple, list)):
            raise TypeError("enabled_operations must be a sequence of (tool_id, operation_id) pairs")
        normalized = []
        for pair in requested:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise ValueError("enabled_operations entries must be (tool_id, operation_id) pairs")
            tool_id, operation_id = pair
            binding = trusted_execution_binding(tool_id) if isinstance(tool_id, str) else None
            if binding is None:
                raise ValueError(f"unknown or unreviewed tool in execution policy: {tool_id!r}")
            if operation_id not in binding.operation_ids:
                raise ValueError(f"unknown operation for {tool_id}: {operation_id!r}")
            if binding.safety_classification is SafetyClassification.PROHIBITED:
                raise ValueError("prohibited operations cannot be enabled")
            normalized.append((tool_id, operation_id))
        if len(set(normalized)) != len(normalized):
            raise ValueError("enabled_operations must not contain duplicates")
        object.__setattr__(self, "enabled_operations", tuple(sorted(normalized)))

    def permits(self, tool_id: str, operation_id: str) -> bool:
        return (tool_id, operation_id) in self.enabled_operations

    def to_dict(self) -> dict[str, Any]:
        return {"mode": self.mode.value,
                "enabled_operations": [{"tool_id": tool_id, "operation_id": operation_id}
                                       for tool_id, operation_id in self.enabled_operations]}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ExecutionPolicyConfig":
        """Load explicit user configuration through the same trusted catalog validation."""
        if not isinstance(data, Mapping) or set(data) != {"mode", "enabled_operations"}:
            raise ValueError("execution policy data must contain exactly mode and enabled_operations")
        try:
            mode = RequestedExecutionMode(data["mode"])
        except (TypeError, ValueError) as exc:
            raise ValueError("execution policy mode is unsupported") from exc
        values = data["enabled_operations"]
        if not isinstance(values, list):
            raise TypeError("enabled_operations must be a list")
        operations = []
        for value in values:
            if not isinstance(value, Mapping) or set(value) != {"tool_id", "operation_id"}:
                raise ValueError("each enabled operation must contain exactly tool_id and operation_id")
            if not isinstance(value["tool_id"], str) or not isinstance(value["operation_id"], str):
                raise TypeError("tool_id and operation_id must be strings")
            operations.append((value["tool_id"], value["operation_id"]))
        return cls(tuple(operations), mode)


def _missing(tool_id: str, availability) -> str:
    """The reason and the next step for people. Names only."""
    from ..registry.readiness import explain
    try:
        readiness = explain(tool_id, availability)
    except Exception:  # an inspector of a program's own may return something else; the decision does not depend on the text
        return ""
    return " ".join((readiness.reason, *readiness.steps)) if readiness.category != "ready" else ""


_NO_POLICY = ("No policy was named. This internal part allows only its built-in list. Use create_runtime() or SecurityEngine.")


class PolicyEngine:
    """Evaluates one registered operation. It does not execute tools or approve restricted work.

    An internal part. Programs use ``SecurityEngine`` or ``create_runtime()``, which apply the operation rules to all
    tools. Built by hand without ``execution_policy``, it allows only a short built-in list.
    """

    POLICY_VERSION = "1.0"

    def __init__(self, registry: ToolRegistry, execution_policy: ExecutionPolicyConfig | None = None, *,
                 timeout_enforcement: bool = False):
        """``timeout_enforcement`` states whether the executor bound to this
        evaluator really bounds tool execution time. Only ``EngineAdapter`` sets
        it, when it runs scanners in deadline-bounded isolated processes."""
        if not isinstance(registry, ToolRegistry):
            raise TypeError("registry must be a ToolRegistry")
        if not isinstance(timeout_enforcement, bool):
            raise TypeError("timeout_enforcement must be a boolean")
        self.timeout_enforcement = timeout_enforcement
        self.registry = registry
        if execution_policy is not None and not isinstance(execution_policy, ExecutionPolicyConfig):
            raise TypeError("execution_policy must be an ExecutionPolicyConfig")
        if execution_policy is None:
            warnings.warn(_NO_POLICY, stacklevel=2)
        self._execution_policy = execution_policy or ExecutionPolicyConfig()

    @property
    def execution_policy(self) -> ExecutionPolicyConfig:
        """The immutable user-selected capability set currently in force."""
        return self._execution_policy

    @property
    def operation_rules(self):
        """The operation rules in force, or None for an internal part with its own list."""
        return self._execution_policy.operation_rules

    def evaluate(self, context: AssessmentContext, tool_id: str, operation_id: str, step_id: str,
                 *, mode: RequestedExecutionMode = RequestedExecutionMode.AUTOMATIC,
                 constraints: ExecutionConstraints = ExecutionConstraints(),
                 parameters: Mapping[str, Any] | None = None,
                 authorization_ref: AuthorizationReference | None = None) -> PolicyDecision:
        if not isinstance(context, AssessmentContext):
            raise TypeError("context must be an AssessmentContext")
        if not isinstance(mode, RequestedExecutionMode):
            raise TypeError("mode must be a RequestedExecutionMode")
        if mode is not RequestedExecutionMode.AUTOMATIC:
            return PolicyDecision(context.assessment_id, step_id, operation_id, PolicyDecisionType.DENY,
                                  "execution_mode_not_supported", "The active policy supports automatic execution only.",
                                  self.POLICY_VERSION, target_id=context.target.target_id,
                                  tool_id=tool_id, scope_digest=scope_digest(context.authorized_scope))
        if not isinstance(constraints, ExecutionConstraints):
            raise TypeError("constraints must be ExecutionConstraints")
        target = context.target
        digest = scope_digest(context.authorized_scope)

        def decision(kind, code, explanation, tool=None, timeout=False, ref=None):
            return PolicyDecision(context.assessment_id, step_id, operation_id, kind, code, explanation,
                                  self.POLICY_VERSION, ref, target_id=target.target_id,
                                  tool_id=tool.tool_id if tool is not None else tool_id,
                                  scope_digest=digest, timeout_enforced=timeout)

        try:
            if tuple(target.authorized_scope) != context.authorized_scope:
                return decision(PolicyDecisionType.DENY, "scope_mismatch", "Assessment context scope must exactly match the target's authorized scope.")
            target.validate()
        except Exception as exc:
            return decision(PolicyDecisionType.DENY, "invalid_target_or_scope", f"Target or authorized scope validation failed: {type(exc).__name__}.")

        if parameters is not None and contains_scope_override(parameters):
            return decision(PolicyDecisionType.DENY, "scope_override", "Tool parameters cannot redefine the target or authorized scope.")
        if authorization_ref is not None:
            if not isinstance(authorization_ref, AuthorizationReference):
                return decision(PolicyDecisionType.DENY, "invalid_authorization_reference", "Authorization reference must use the validated typed model.")
            matches = authorization_ref.is_fully_bound and (
                authorization_ref.assessment_id == context.assessment_id
                and authorization_ref.step_id == step_id
                and authorization_ref.operation_id == operation_id
                and authorization_ref.target_id == target.target_id
                and authorization_ref.tool_id == tool_id
                and authorization_ref.scope_digest == digest
            )
            if not matches:
                return decision(PolicyDecisionType.DENY, "authorization_binding_mismatch", "Authorization reference is missing or does not match this exact assessment, target, scope, tool, operation, and step.")

        try:
            definition = self.registry.get(tool_id)
        except (KeyError, TypeError):
            return decision(PolicyDecisionType.DENY, "unknown_tool", "Tool is not registered.")
        if not definition.enabled:
            return decision(PolicyDecisionType.DENY, "tool_disabled", "Registered tool is disabled.", definition)
        if operation_id not in definition.supported_operation_ids:
            return decision(PolicyDecisionType.DENY, "unknown_operation", "Operation is not declared by this tool.", definition)
        if target.target_type not in definition.supported_target_types:
            return decision(PolicyDecisionType.DENY, "target_incompatible", "Tool does not support this target type.", definition)
        trusted = trusted_execution_binding(tool_id)
        if trusted is None:
            return decision(PolicyDecisionType.DENY, "untrusted_tool_definition", "Tool has no reviewed execution classification.", definition)
        if not self._definition_matches_trusted(tool_id, definition, trusted):
            return decision(PolicyDecisionType.DENY, "tool_definition_mismatch", "Registry security metadata does not match the immutable reviewed tool catalog.", definition)
        if not isinstance(definition.safety_classification, SafetyClassification):
            return decision(PolicyDecisionType.DENY, "safety_classification_unknown", "Tool safety classification is missing or invalid.", definition)
        if definition.safety_classification is SafetyClassification.PROHIBITED:
            return decision(PolicyDecisionType.DENY, "operation_prohibited", "Prohibited operations cannot execute.", definition)
        active_policy = self._execution_policy
        rules = self.operation_rules
        if rules is None and not active_policy.permits(tool_id, operation_id):
            return decision(PolicyDecisionType.DENY, "operation_not_enabled", "This registered operation is not enabled by the active user execution policy.", definition)

        availability = self.registry.availability(tool_id)
        if availability is None:
            return decision(PolicyDecisionType.DENY, "availability_unknown", "Tool availability could not be inspected; policy fails closed.", definition)
        if availability.state is not ToolAvailabilityState.AVAILABLE:
            return decision(PolicyDecisionType.DENY, "tool_unavailable", f"Tool prerequisites are unavailable: {availability.state.value}. {_missing(tool_id, availability)}".strip(), definition)
        # Inspector callbacks may mutate the registry through a closure. Re-read
        # the binding after the callback and fail closed on any metadata change.
        current = self.registry.get(tool_id)
        if self._execution_policy is not active_policy or (
                rules is None and not active_policy.permits(tool_id, operation_id)):
            return decision(PolicyDecisionType.DENY, "execution_policy_changed", "Active user execution policy changed during evaluation.", current)
        if not self._definition_matches_trusted(tool_id, current, trusted):
            return decision(PolicyDecisionType.DENY, "tool_definition_changed", "Registry metadata changed during availability inspection.", current)
        if availability.tool_id != tool_id:
            return decision(PolicyDecisionType.DENY, "availability_binding_mismatch", "Availability result does not match the selected tool.", current)
        if constraints.maximum_timeout_seconds is not None and trusted.default_timeout_seconds > constraints.maximum_timeout_seconds:
            return decision(PolicyDecisionType.DENY, "timeout_limit_exceeded", "Tool default timeout exceeds the requested maximum.", definition)
        # True only when the bound executor terminates tools at their registry
        # deadline (EngineAdapter with process isolation); otherwise metadata only.
        timeout_enforced = self.timeout_enforcement
        if constraints.require_timeout_enforcement and not timeout_enforced:
            return decision(PolicyDecisionType.DENY, "timeout_not_enforced", "Registry timeout is metadata only; the current adapter cannot guarantee timeout enforcement.", definition)
        if availability.operational_readiness is OperationalReadiness.VERIFICATION_FAILED:
            return decision(PolicyDecisionType.DENY, "operational_readiness_failed", "The tool's offline self-test failed; it is not operationally ready.", definition, timeout_enforced)
        if constraints.require_verified_operational_readiness and availability.operational_readiness is not OperationalReadiness.VERIFIED:
            return decision(PolicyDecisionType.DENY, "operational_readiness_unknown", "Operational readiness has not been verified.", definition, timeout_enforced)
        if rules is not None:
            code, sentence, _ = rules.evaluate(context.assessment_id, tool_id, operation_id, target)
            if code in ("approval_required", "consent_required", "acknowledgement_required"):
                return decision(PolicyDecisionType.REQUIRE_AUTHORIZATION, code, sentence[:2000], definition, timeout_enforced)
            if code is not None:
                return decision(PolicyDecisionType.DENY, code, sentence[:2000], definition, timeout_enforced)
        readiness_note = " Operational readiness remains UNKNOWN." if availability.operational_readiness is OperationalReadiness.UNKNOWN else ""
        timeout_note = (" Timeout metadata is not enforced by the adapter." if not timeout_enforced
                        else " The registry timeout is enforced by process isolation.")
        return decision(PolicyDecisionType.ALLOW, "safe_operation_allowed",
                        f"Registered operation is enabled by the active user policy and its declared prerequisites are available.{readiness_note}{timeout_note}",
                        current, timeout_enforced, authorization_ref)

    def _definition_matches_trusted(self, tool_id, definition, trusted) -> bool:
        try:
            return (self.registry.scanner_id(tool_id) == trusted.scanner_id
                    and definition.safety_classification is trusted.safety_classification
                    and set(definition.supported_operation_ids).issubset(trusted.operation_ids)
                    and set(definition.supported_target_types).issubset(trusted.target_types)
                    and definition.required_dependencies == trusted.required_dependencies
                    and definition.required_configuration == trusted.required_configuration
                    and definition.default_timeout_seconds == trusted.default_timeout_seconds
                    and definition.maximum_timeout_seconds == trusted.maximum_timeout_seconds)
        except (AttributeError, KeyError, TypeError):
            return False
