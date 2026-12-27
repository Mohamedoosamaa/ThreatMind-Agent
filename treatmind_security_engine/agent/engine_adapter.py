"""Narrow, allowlisted bridge from agent tool IDs to the existing engine API."""
from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from copy import deepcopy
import inspect
from typing import Iterable

from ..core.base_scanner import BaseScanner
from ..core.isolation import ScannerDeadline, isolation_available
from ..engine import SecurityEngine
from ..registry.service import ToolRegistry
from ..policy.approvals import CHECKED_BY_INTERNAL_POLICY
from ..policy.engine import AssessmentContext, ExecutionPolicyConfig, PolicyEngine, RequestedExecutionMode, scope_digest
from ..policy.models import PolicyDecisionType
from ..registry.defaults import trusted_execution_binding
from ..targets.base_target import BaseTarget
from .schemas import validate_identifier


@dataclass(frozen=True)
class ToolSelection:
    tool_id: str
    operation_id: str
    assessment_id: str | None = None
    step_id: str | None = None

    def __post_init__(self):
        validate_identifier(self.tool_id, "tool_id")
        validate_identifier(self.operation_id, "operation_id")
        if self.assessment_id is not None:
            validate_identifier(self.assessment_id, "assessment_id")
        if self.step_id is not None:
            validate_identifier(self.step_id, "step_id")


OWN_LIMIT_MARGIN_SECONDS = 30.0
# The rules' answers that concern one operation only. The rest of the assessment goes on without it.
LEFT_OUT_CODES = frozenset({"operation_refused", "approval_required", "consent_required", "acknowledgement_required", "audit_missing"})


class OperationLeftOut(PermissionError):
    """Nothing was started, because the rules need an answer that nobody gave, or refuse the operation."""

    def __init__(self, reason_code: str, message: str):
        super().__init__(message)
        self.reason_code = reason_code


class EngineAdapter:
    __slots__ = ("registry", "engine", "_policy_engine", "_policy_locked", "_timeouts_enforced", "decision_observer", "__weakref__")

    def __setattr__(self, name, value):
        if (name in {"policy_engine", "_policy_engine", "_policy_locked", "_timeouts_enforced"}
                and getattr(self, "_policy_locked", False)):
            raise AttributeError("the adapter policy evaluator is fixed after initialization")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        if name in {"policy_engine", "_policy_engine", "_policy_locked", "_timeouts_enforced"} and getattr(self, "_policy_locked", False):
            raise AttributeError("the adapter policy evaluator is fixed after initialization")
        object.__delattr__(self, name)

    def __init__(self, registry: ToolRegistry, engine: SecurityEngine | None = None,
                 execution_policy: ExecutionPolicyConfig | None = None, *, enforce_timeouts: bool | None = None):
        """An internal part. Programs use ``create_runtime()`` or ``SecurityEngine``.

        ``enforce_timeouts``: None (default) enforces registry timeouts whenever
        the engine accepts deadlines and process isolation is available; True
        requires enforcement (ValueError if impossible); False disables it."""
        self._policy_locked = False
        # Told about each decision after it is made. It receives the immutable decision and cannot change it.
        self.decision_observer = None
        if not isinstance(registry, ToolRegistry):
            raise TypeError("registry must be a ToolRegistry")
        if engine is not None and not isinstance(engine, SecurityEngine):
            raise TypeError("engine must be a SecurityEngine")
        if enforce_timeouts is not None and not isinstance(enforce_timeouts, bool):
            raise TypeError("enforce_timeouts must be a boolean or None")
        self.registry = registry
        self.engine = engine or SecurityEngine()
        possible = _engine_accepts_deadlines(self.engine) and isolation_available()
        if enforce_timeouts and not possible:
            raise ValueError("timeout enforcement requires an engine that accepts deadlines and process isolation")
        self._timeouts_enforced = possible if enforce_timeouts is None else enforce_timeouts
        self._policy_engine = PolicyEngine(registry, execution_policy, timeout_enforcement=self._timeouts_enforced)
        self._policy_locked = True

    @property
    def timeouts_enforced(self) -> bool:
        """Whether each scanner runs in an isolated process stopped at its registry timeout."""
        return self._timeouts_enforced

    @property
    def policy_engine(self) -> PolicyEngine:
        """Read-only view of the validated evaluator fixed during initialization."""
        return self._policy_engine

    @property
    def execution_policy(self) -> ExecutionPolicyConfig:
        return self.policy_engine.execution_policy

    @property
    def active_execution_policy(self) -> dict:
        """Detached, inspectable view of the immutable active user policy."""
        return self.policy_engine.execution_policy.to_dict()

    def inspect(self, tool_id: str):
        """Return registry metadata and read-only availability without scanner execution."""
        definition = self.registry.get(tool_id)
        availability = self.registry.availability(tool_id)
        return definition, availability

    def time_limit(self, trusted, target) -> float:
        """Seconds after which the process of a tool is stopped.

        It comes from the reviewed catalog. A tool that calculates a limit of its own for this target, such as Nmap, gets a little
        longer than that, so that its own limit always ends first and the tool can say what happened. The reviewed maximum is never exceeded.
        """
        own = self._own_time_limit(trusted.scanner_id, target)
        return float(min(trusted.maximum_timeout_seconds, max(trusted.default_timeout_seconds, (own + OWN_LIMIT_MARGIN_SECONDS) if own else 0)))

    def _own_time_limit(self, scanner_id, target) -> float | None:
        try:
            scanner = next(iter(self.engine.plugin_manager.select([scanner_id]).compatible(target)), None)
            if scanner is None or type(scanner).own_time_limit is BaseScanner.own_time_limit:
                return None
            scanner.initialize(target)
            return scanner.own_time_limit()
        except Exception:
            return None  # the scan itself will report what is wrong with its settings

    def run_assessment(self, target, selections: Iterable[ToolSelection], scope=None, *, assessment_id=None, monitor=None):
        """Policy-check every selection before mapping it to the existing engine. ``monitor`` sees what the tools do while they run."""
        if not isinstance(target, BaseTarget):
            raise TypeError("target must be an existing TreatMind BaseTarget")
        if not isinstance(selections, (tuple, list)) or not selections:
            raise ValueError("selections must be a nonempty sequence of ToolSelection values")
        if any(not isinstance(item, ToolSelection) for item in selections):
            raise TypeError("selections must contain only ToolSelection values")
        if assessment_id is not None:
            validate_identifier(assessment_id, "assessment_id")
        normalized_scope = None
        try:
            if scope is not None:
                if type(scope) not in (tuple, list) or not scope:
                    raise ValueError("scope must be a nonempty sequence when provided")
                normalized_scope = tuple(deepcopy(scope))
                if any(not isinstance(item, str) for item in normalized_scope):
                    raise TypeError("scope entries must be strings")
            execution_target = deepcopy(target)
            if execution_target is target or type(execution_target) is not type(target):
                raise TypeError("target snapshot did not preserve an isolated target instance")
            if _mutable_graph_ids(target) & _mutable_graph_ids(execution_target):
                raise TypeError("target snapshot shares mutable nested data with the caller")
            existing = tuple(execution_target.authorized_scope or ())
            if existing and normalized_scope is not None and normalized_scope != existing:
                raise ValueError("adapter scope must match target.authorized_scope exactly")
            effective_scope = tuple(normalized_scope if normalized_scope is not None else existing)
            # Scope is immutable on the owned target passed to both policy and engine.
            execution_target.authorized_scope = effective_scope
            execution_target.validate()
            baseline = _target_state(execution_target)
        except ValueError as exc:
            if str(exc) == "adapter scope must match target.authorized_scope exactly":
                raise
            raise ValueError(f"could not create a stable validated execution target snapshot: {type(exc).__name__}") from exc
        except Exception as exc:
            raise ValueError(f"could not create a stable validated execution target snapshot: {type(exc).__name__}") from exc
        effective_assessment_id = assessment_id or next((item.assessment_id for item in selections if item.assessment_id), None)
        effective_assessment_id = effective_assessment_id or f"assessment-{execution_target.target_id}"
        context = AssessmentContext(effective_assessment_id, execution_target, effective_scope)
        scanner_ids = []
        deadlines = {}
        seen_steps = set()
        for index, selection in enumerate(selections, 1):
            if selection.assessment_id is not None and selection.assessment_id != effective_assessment_id:
                raise PermissionError("selection assessment_id does not match the execution assessment")
            step_id = selection.step_id or f"step-{index:03d}"
            if step_id in seen_steps:
                raise ValueError(f"duplicate step_id: {step_id}")
            seen_steps.add(step_id)
            registered = self.registry.get(selection.tool_id)
            if selection.operation_id not in registered.supported_operation_ids:
                raise ValueError(f"operation {selection.operation_id} is not supported by tool {selection.tool_id}")
            if execution_target.target_type not in registered.supported_target_types:
                raise ValueError(f"tool {selection.tool_id} does not support target type {execution_target.target_type}")
            decision = self._policy_engine.evaluate(
                context, selection.tool_id, selection.operation_id, step_id,
                mode=RequestedExecutionMode.AUTOMATIC, parameters={},
            )
            if self.decision_observer is not None:
                try:
                    self.decision_observer(effective_assessment_id, step_id, decision)
                except Exception:
                    pass  # an observer problem must neither block nor permit an execution
            if decision.decision is not PolicyDecisionType.ALLOW and decision.reason_code in LEFT_OUT_CODES:
                raise OperationLeftOut(decision.reason_code, decision.explanation)
            if decision.decision is not PolicyDecisionType.ALLOW:
                raise PermissionError(f"policy denied {selection.tool_id}.{selection.operation_id}: {decision.reason_code}")
            trusted = trusted_execution_binding(selection.tool_id)
            if trusted is None:
                raise PermissionError(f"policy denied unreviewed tool {selection.tool_id}")
            scanner_id = trusted.scanner_id
            if scanner_id in scanner_ids:
                raise ValueError(f"duplicate engine scanner selection: {scanner_id}")
            scanner_ids.append(scanner_id)
            deadlines[scanner_id] = ScannerDeadline(self.time_limit(trusted, execution_target))
        try:
            execution_target.validate()
            if (execution_target.target_id != context.target.target_id
                    or execution_target.target_type != context.target.target_type
                    or tuple(execution_target.authorized_scope) != effective_scope
                    or scope_digest(tuple(execution_target.authorized_scope)) != scope_digest(effective_scope)
                    or _target_state(execution_target) != baseline):
                raise ValueError("execution target changed after policy evaluation")
        except Exception as exc:
            raise PermissionError("execution target snapshot failed its pre-execution integrity check") from exc
        # The engine receives the owned snapshot itself; no caller-owned target or
        # separate mutable scope is passed across the boundary.
        options = {"deadlines": deadlines} if self._timeouts_enforced else {}
        if monitor is not None and _engine_accepts(self.engine, "monitor"):
            options["monitor"] = monitor
        if _engine_accepts(self.engine, "authorization"):
            rules = self._policy_engine.operation_rules
            if rules is None:
                options["authorization"] = CHECKED_BY_INTERNAL_POLICY
            else:
                options.update(authorization=rules.authorization(effective_assessment_id), audit=rules.audit,
                               entry_point=rules.entry_point, assessment_id=effective_assessment_id)
        elif self._policy_engine.operation_rules is not None:
            raise PermissionError("this engine cannot apply the operation rules")
        return self.engine.run_assessment(execution_target, scope=None, scanners=tuple(scanner_ids), **options)


def _engine_accepts_deadlines(engine) -> bool:
    return _engine_accepts(engine, "deadlines")


def _engine_accepts(engine, name: str) -> bool:
    try:
        parameters = inspect.signature(engine.run_assessment).parameters
    except (TypeError, ValueError):
        return False
    return name in parameters or any(item.kind is inspect.Parameter.VAR_KEYWORD
                                            for item in parameters.values())


def _mutable_graph_ids(value, seen=None):
    """Collect mutable object identities to verify deepcopy detached target data."""
    if seen is None:
        seen = set()
    identity = id(value)
    if identity in seen:
        return set()
    seen.add(identity)
    result = set()
    if isinstance(value, (list, dict, set, bytearray)):
        result.add(identity)
        children = list(value.items()) if isinstance(value, dict) else list(value)
        for child in children:
            if isinstance(value, dict):
                result.update(_mutable_graph_ids(child[0], seen))
                result.update(_mutable_graph_ids(child[1], seen))
            else:
                result.update(_mutable_graph_ids(child, seen))
    elif is_dataclass(value):
        result.add(identity)
        for item in fields(value):
            result.update(_mutable_graph_ids(getattr(value, item.name), seen))
    elif isinstance(value, (tuple, frozenset)):
        for child in value:
            result.update(_mutable_graph_ids(child, seen))
    elif hasattr(value, "__dict__"):
        result.add(identity)
        result.update(_mutable_graph_ids(vars(value), seen))
    return result


def _target_state(value):
    """Canonical, detached structural state for a last-moment snapshot check."""
    if value is None or isinstance(value, (str, int, float, bool, bytes)):
        return value
    if is_dataclass(value):
        return (type(value).__module__, type(value).__qualname__,
                tuple((item.name, _target_state(getattr(value, item.name))) for item in fields(value)))
    if isinstance(value, dict):
        return tuple(sorted((_target_state(key), _target_state(item)) for key, item in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_target_state(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return tuple(sorted(_target_state(item) for item in value))
    if hasattr(value, "__fspath__"):
        return (type(value).__qualname__, str(value))
    raise TypeError(f"unsupported mutable target field: {type(value).__name__}")
