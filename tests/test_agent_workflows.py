import pytest

from treatmind_security_engine.agent.workflows import (
    WorkflowCatalog, WorkflowDefinition, WorkflowOperation, WorkflowService,
    WorkflowUnavailableError,
)
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.policy.engine import AssessmentContext
from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability, ToolAvailabilityState
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import NetworkTarget


class AvailableInspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN)


def _service(definition):
    registry = build_default_tool_registry(AvailableInspector())
    return WorkflowService(WorkflowCatalog((definition,)), DeterministicPlanner(registry))


def _context():
    target = NetworkTarget("192.0.2.7", "network", ["192.0.2.0/24"])
    return AssessmentContext("workflow-assessment", target, tuple(target.authorized_scope))


def test_workflow_plan_uses_only_policy_approved_registered_operations_and_exact_scope():
    workflow = WorkflowDefinition(
        "network-inventory", "Inventory the authorized network", ("network",),
        (WorkflowOperation("netaddr", "analyze_range"),
         WorkflowOperation("requests", "inspect_http")),
    )
    result = _service(workflow).plan(workflow.workflow_id, _context())
    assert [(step.tool_id, step.operation_id) for step in result.plan.steps] == [("netaddr", "analyze_range")]
    assert result.plan.authorized_scope_ref == ("192.0.2.0/24",)
    assert result.omitted_operations == (WorkflowOperation("requests", "inspect_http"),)


def test_workflow_rejects_target_mismatch_unknown_operation_and_empty_policy_result():
    workflow = WorkflowDefinition("web-review", "Review authorized web behavior", ("web",),
                                  (WorkflowOperation("requests", "inspect_http"),))
    service = _service(workflow)
    with pytest.raises(WorkflowUnavailableError, match="target type"):
        service.plan("web-review", _context())

    invalid = WorkflowDefinition("bad-workflow", "Bad", ("network",),
                                 (WorkflowOperation("netaddr", "shell_exec"),))
    with pytest.raises(WorkflowUnavailableError, match="undeclared operation"):
        _service(invalid).plan("bad-workflow", _context())


def test_workflow_catalog_is_immutable_and_rejects_duplicate_ids():
    workflow = WorkflowDefinition("one", "One", ("network",),
                                  (WorkflowOperation("netaddr", "analyze_range"),))
    with pytest.raises(ValueError, match="duplicate"):
        WorkflowCatalog((workflow, workflow))
    catalog = WorkflowCatalog((workflow,))
    with pytest.raises(TypeError):
        catalog._definitions["two"] = workflow
