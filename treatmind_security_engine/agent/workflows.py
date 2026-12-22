"""Reusable deterministic workflow definitions constrained by the active planner."""
from __future__ import annotations

from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Mapping

from .models import AgentPlan, AgentPlanStep
from .planner import DeterministicPlanner
from .schemas import validate_identifier
from ..policy.engine import AssessmentContext


@dataclass(frozen=True, order=True)
class WorkflowOperation:
    tool_id: str
    operation_id: str

    def __post_init__(self):
        validate_identifier(self.tool_id, "tool_id")
        validate_identifier(self.operation_id, "operation_id")


@dataclass(frozen=True)
class WorkflowDefinition:
    workflow_id: str
    objective: str
    supported_target_types: tuple[str, ...]
    operations: tuple[WorkflowOperation, ...]

    def __post_init__(self):
        validate_identifier(self.workflow_id, "workflow_id")
        if not isinstance(self.objective, str) or not self.objective.strip() or len(self.objective) > 2000:
            raise ValueError("workflow objective must contain 1-2000 characters")
        targets = tuple(self.supported_target_types)
        if not targets:
            raise ValueError("workflow must support at least one target type")
        for target_type in targets:
            validate_identifier(target_type, "target_type")
        if len(set(targets)) != len(targets):
            raise ValueError("workflow target types must be unique")
        operations = tuple(self.operations)
        if not operations or any(not isinstance(item, WorkflowOperation) for item in operations):
            raise ValueError("workflow must declare WorkflowOperation values")
        if len(set(operations)) != len(operations):
            raise ValueError("workflow operations must be unique")
        object.__setattr__(self, "supported_target_types", targets)
        object.__setattr__(self, "operations", operations)


class WorkflowUnavailableError(RuntimeError):
    """A workflow cannot be safely planned for this target and active policy."""


class WorkflowCatalog:
    def __init__(self, definitions: tuple[WorkflowDefinition, ...] | list[WorkflowDefinition]):
        by_id = {}
        for definition in definitions:
            if not isinstance(definition, WorkflowDefinition):
                raise TypeError("definitions must contain WorkflowDefinition values")
            if definition.workflow_id in by_id:
                raise ValueError(f"duplicate workflow_id: {definition.workflow_id}")
            by_id[definition.workflow_id] = definition
        self._definitions: Mapping[str, WorkflowDefinition] = MappingProxyType(by_id)

    def get(self, workflow_id: str) -> WorkflowDefinition:
        validate_identifier(workflow_id, "workflow_id")
        try:
            return self._definitions[workflow_id]
        except KeyError as exc:
            raise KeyError(f"unknown workflow_id: {workflow_id}") from exc

    def definitions(self) -> tuple[WorkflowDefinition, ...]:
        return tuple(self._definitions[key] for key in sorted(self._definitions))


@dataclass(frozen=True)
class WorkflowPlanResult:
    plan: AgentPlan
    omitted_operations: tuple[WorkflowOperation, ...]
    # (requested operation, substituted operation, fallback_id) for reviewed tool fallbacks.
    substitutions: tuple[tuple[WorkflowOperation, WorkflowOperation, str], ...] = ()
    tool_fallbacks: tuple = ()


class WorkflowService:
    """Filter deterministic policy-approved planner output to a reusable workflow."""

    def __init__(self, catalog: WorkflowCatalog, planner: DeterministicPlanner):
        if not isinstance(catalog, WorkflowCatalog):
            raise TypeError("catalog must be a WorkflowCatalog")
        if not isinstance(planner, DeterministicPlanner):
            raise TypeError("planner must be a DeterministicPlanner")
        self.catalog = catalog
        self.planner = planner

    def plan(self, workflow_id: str, context: AssessmentContext) -> WorkflowPlanResult:
        if not isinstance(context, AssessmentContext):
            raise TypeError("context must be an AssessmentContext")
        workflow = self.catalog.get(workflow_id)
        if context.target.target_type not in workflow.supported_target_types:
            raise WorkflowUnavailableError("workflow does not support this target type")
        for item in workflow.operations:
            try:
                definition = self.planner.registry.get(item.tool_id)
            except KeyError as exc:
                raise WorkflowUnavailableError("workflow refers to an unregistered tool") from exc
            if item.operation_id not in definition.supported_operation_ids:
                raise WorkflowUnavailableError("workflow refers to an undeclared operation")

        base_result = self.planner.plan(context, workflow.objective)
        approved = {(step.tool_id, step.operation_id): step for step in base_result.plan.steps}
        fallbacks = {(item.original_tool_id, item.original_operation_id): item
                     for item in base_result.tool_fallbacks}
        selected = []
        omitted = []
        substitutions = []
        for operation in workflow.operations:
            step = approved.get((operation.tool_id, operation.operation_id))
            if step is None:
                # Only a reviewed fallback that the same planner already approved for the
                # same target, scope, and policy can stand in for the requested operation.
                fallback = fallbacks.get((operation.tool_id, operation.operation_id))
                step = approved.get(fallback.selected) if fallback is not None and fallback.selected else None
                if step is None or step in selected:
                    omitted.append(operation)
                    continue
                substitutions.append((operation, WorkflowOperation(step.tool_id, step.operation_id),
                                      fallback.fallback_id))
            if step not in selected:
                selected.append(step)
        if not selected:
            raise WorkflowUnavailableError("active policy approved no operations in this workflow")
        selected_ids = {step.step_id for step in selected}
        if any(not set(step.dependencies).issubset(selected_ids) for step in selected):
            raise WorkflowUnavailableError("workflow selection would omit a required dependency")
        ordered = tuple(replace(step, execution_order=index) for index, step in enumerate(
            sorted(selected, key=lambda item: item.execution_order)))
        base = base_result.plan
        plan = AgentPlan(base.assessment_id, workflow.objective, base.target_ref,
                         base.authorized_scope_ref, base.planning_mode, ordered)
        return WorkflowPlanResult(plan, tuple(omitted), tuple(substitutions),
                                  tuple(item for item in base_result.tool_fallbacks
                                        if (item.original_tool_id, item.original_operation_id)
                                        in {(op.tool_id, op.operation_id) for op in workflow.operations}))


def default_workflow_catalog() -> WorkflowCatalog:
    """Return built-in templates limited to the existing safe network inventory operation."""
    return WorkflowCatalog((WorkflowDefinition(
        "safe-network-inventory",
        "Inventory the explicitly authorized network range",
        ("network",),
        (WorkflowOperation("netaddr", "analyze_range"),),
    ),))
