from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Mapping
from uuid import uuid4

from .enums import PlanningMode
from .schemas import MAX_PARAMETER_BYTES, MAX_PLAN_STEPS, contains_scope_override, freeze_json_object, thaw_json, validate_identifier, validate_utc_datetime


@dataclass(frozen=True)
class TargetReference:
    target_id: str
    target_type: str

    def __post_init__(self):
        validate_identifier(self.target_id, "target_id")
        validate_identifier(self.target_type, "target_type")

    def to_dict(self) -> dict[str, Any]:
        return {"target_id": self.target_id, "target_type": self.target_type}


@dataclass(frozen=True)
class AgentPlanStep:
    step_id: str
    tool_id: str
    operation_id: str
    parameters: Mapping[str, Any] = field(default_factory=dict)
    dependencies: tuple[str, ...] = ()
    timeout_seconds: int = 60
    execution_order: int = 0
    rationale: str = ""
    expected_output_category: str = "observation"

    def __post_init__(self):
        for field_name in ("step_id", "tool_id", "operation_id", "expected_output_category"):
            validate_identifier(getattr(self, field_name), field_name)
        if isinstance(self.timeout_seconds, bool) or not isinstance(self.timeout_seconds, int) or not 1 <= self.timeout_seconds <= 3600:
            raise ValueError("timeout_seconds must be an integer between 1 and 3600")
        if isinstance(self.execution_order, bool) or not isinstance(self.execution_order, int) or self.execution_order < 0:
            raise ValueError("execution_order must be a nonnegative integer")
        if not isinstance(self.rationale, str) or len(self.rationale) > 512:
            raise ValueError("rationale must be a string of at most 512 characters")
        if not isinstance(self.dependencies, (tuple, list)):
            raise TypeError("dependencies must be a sequence of step IDs")
        dependencies = tuple(validate_identifier(item, "dependency step_id") for item in self.dependencies)
        if len(set(dependencies)) != len(dependencies):
            raise ValueError("dependencies must not contain duplicates")
        object.__setattr__(self, "dependencies", dependencies)
        frozen_parameters = freeze_json_object(self.parameters, "parameters", MAX_PARAMETER_BYTES)
        if contains_scope_override(frozen_parameters):
            raise ValueError("step parameters cannot redefine the assessment target or authorized scope")
        object.__setattr__(self, "parameters", frozen_parameters)

    def to_dict(self) -> dict[str, Any]:
        return {"step_id": self.step_id, "tool_id": self.tool_id, "operation_id": self.operation_id,
                "parameters": thaw_json(self.parameters), "dependencies": list(self.dependencies),
                "timeout_seconds": self.timeout_seconds, "execution_order": self.execution_order,
                "rationale": self.rationale, "expected_output_category": self.expected_output_category}


@dataclass(frozen=True)
class AgentPlan:
    assessment_id: str
    objective: str
    target_ref: TargetReference
    authorized_scope_ref: tuple[str, ...]
    planning_mode: PlanningMode
    steps: tuple[AgentPlanStep, ...]
    plan_id: str = field(default_factory=lambda: str(uuid4()))
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    schema_version: str = "1.0"

    def __post_init__(self):
        for field_name in ("plan_id", "assessment_id", "schema_version"):
            validate_identifier(getattr(self, field_name), field_name)
        if not isinstance(self.objective, str) or not self.objective.strip() or len(self.objective) > 2000:
            raise ValueError("objective must contain 1-2000 non-whitespace characters")
        if not isinstance(self.target_ref, TargetReference):
            raise TypeError("target_ref must be a TargetReference")
        if not isinstance(self.planning_mode, PlanningMode):
            raise TypeError("planning_mode must be a PlanningMode")
        if not isinstance(self.steps, (tuple, list)) or len(self.steps) > MAX_PLAN_STEPS:
            raise ValueError(f"steps must contain at most {MAX_PLAN_STEPS} AgentPlanStep items")
        steps = tuple(self.steps)
        if any(not isinstance(step, AgentPlanStep) for step in steps):
            raise TypeError("steps must contain only AgentPlanStep values")
        step_ids = [step.step_id for step in steps]
        if len(set(step_ids)) != len(step_ids):
            raise ValueError("plan step IDs must be unique")
        orders = [step.execution_order for step in steps]
        if len(set(orders)) != len(orders):
            raise ValueError("plan execution_order values must be unique")
        by_id = {step.step_id: step for step in steps}
        visiting, visited = set(), set()
        def visit(step_id):
            if step_id in visiting:
                raise ValueError("plan dependencies contain a cycle")
            if step_id in visited:
                return
            visiting.add(step_id)
            for dependency in by_id[step_id].dependencies:
                if dependency not in by_id:
                    raise ValueError(f"step {step_id} has unknown dependency {dependency}")
                visit(dependency)
            visiting.remove(step_id)
            visited.add(step_id)
        for step_id in step_ids:
            visit(step_id)
        for step in steps:
            for dependency in step.dependencies:
                if dependency not in by_id:
                    raise ValueError(f"step {step.step_id} has unknown dependency {dependency}")
                if dependency == step.step_id:
                    raise ValueError(f"step {step.step_id} cannot depend on itself")
                if by_id[dependency].execution_order >= step.execution_order:
                    raise ValueError(f"dependency {dependency} must precede step {step.step_id}")
        total = sum(len(str(thaw_json(step.parameters)).encode("utf-8")) for step in steps)
        if total > MAX_PARAMETER_BYTES * 4:
            raise ValueError("combined plan parameters exceed maximum size")
        scope = tuple(self.authorized_scope_ref) if isinstance(self.authorized_scope_ref, (tuple, list)) else None
        if scope is None or not scope:
            raise ValueError("authorized_scope_ref must contain at least one scope entry")
        if any(not isinstance(item, str) or not item.strip() or len(item) > 512 for item in scope):
            raise ValueError("authorized_scope_ref entries must be nonempty strings up to 512 characters")
        if len(set(scope)) != len(scope):
            raise ValueError("authorized_scope_ref entries must be unique")
        object.__setattr__(self, "authorized_scope_ref", scope)
        object.__setattr__(self, "steps", steps)
        object.__setattr__(self, "created_at", validate_utc_datetime(self.created_at, "created_at"))
        if tuple(step.execution_order for step in steps) != tuple(sorted(orders)):
            raise ValueError("steps must be ordered by execution_order")

    def to_dict(self) -> dict[str, Any]:
        return {"plan_id": self.plan_id, "assessment_id": self.assessment_id, "objective": self.objective,
                "target_ref": self.target_ref.to_dict(), "authorized_scope_ref": list(self.authorized_scope_ref),
                "planning_mode": self.planning_mode.value, "steps": [step.to_dict() for step in self.steps],
                "created_at": self.created_at.isoformat(), "schema_version": self.schema_version,
                "plan_fingerprint": self.fingerprint}

    @property
    def fingerprint(self) -> str:
        """Stable SHA-256 identity for logical plan content, excluding instance metadata."""
        content = {"assessment_id": self.assessment_id, "objective": self.objective,
                   "target_ref": self.target_ref.to_dict(),
                   "authorized_scope_ref": list(self.authorized_scope_ref),
                   "planning_mode": self.planning_mode.value,
                   "steps": [step.to_dict() for step in self.steps],
                   "schema_version": self.schema_version}
        canonical = json.dumps(content, ensure_ascii=False, sort_keys=True,
                               separators=(",", ":"), allow_nan=False).encode("utf-8")
        return "sha256:" + hashlib.sha256(canonical).hexdigest()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AgentPlan":
        if not isinstance(data, Mapping):
            raise TypeError("plan data must be a mapping")
        expected = {"plan_id", "assessment_id", "objective", "target_ref", "authorized_scope_ref", "planning_mode", "steps", "created_at", "schema_version"}
        if set(data) not in (expected, expected | {"plan_fingerprint"}):
            raise ValueError("plan data fields do not match the AgentPlan schema")
        target_data = data["target_ref"]
        if not isinstance(target_data, Mapping) or set(target_data) != {"target_id", "target_type"}:
            raise ValueError("target_ref fields do not match the TargetReference schema")
        steps = []
        step_fields = {"step_id", "tool_id", "operation_id", "parameters", "dependencies", "timeout_seconds", "execution_order", "rationale", "expected_output_category"}
        for value in data["steps"]:
            if not isinstance(value, Mapping) or set(value) != step_fields:
                raise ValueError("step fields do not match the AgentPlanStep schema")
            steps.append(AgentPlanStep(**dict(value)))
        created = datetime.fromisoformat(data["created_at"])
        plan = cls(data["assessment_id"], data["objective"], TargetReference(**dict(target_data)),
                   tuple(data["authorized_scope_ref"]), PlanningMode(data["planning_mode"]), tuple(steps),
                   data["plan_id"], created, data["schema_version"])
        if "plan_fingerprint" in data and data["plan_fingerprint"] != plan.fingerprint:
            raise ValueError("plan_fingerprint does not match canonical plan content")
        return plan


@dataclass(frozen=True)
class AgentExecutionConfig:
    automatic_safe_execution: bool = True
    deterministic_fallback_enabled: bool = True
    default_timeout_seconds: int = 60
    maximum_plan_steps: int = MAX_PLAN_STEPS
    maximum_follow_up_steps: int = 4
    event_payload_limit_bytes: int = 64 * 1024

    def __post_init__(self):
        for key in ("automatic_safe_execution", "deterministic_fallback_enabled"):
            if not isinstance(getattr(self, key), bool):
                raise TypeError(f"{key} must be a boolean")
        bounds = {"default_timeout_seconds": (1, 3600), "maximum_plan_steps": (1, MAX_PLAN_STEPS),
                  "maximum_follow_up_steps": (0, 32), "event_payload_limit_bytes": (1024, 1024 * 1024)}
        for key, (minimum, maximum) in bounds.items():
            value = getattr(self, key)
            if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                raise ValueError(f"{key} must be an integer from {minimum} to {maximum}")

    def to_dict(self):
        return {"automatic_safe_execution": self.automatic_safe_execution,
                "deterministic_fallback_enabled": self.deterministic_fallback_enabled,
                "default_timeout_seconds": self.default_timeout_seconds,
                "maximum_plan_steps": self.maximum_plan_steps,
                "maximum_follow_up_steps": self.maximum_follow_up_steps,
                "event_payload_limit_bytes": self.event_payload_limit_bytes}
