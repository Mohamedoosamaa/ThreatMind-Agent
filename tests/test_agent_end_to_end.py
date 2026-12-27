from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, AgentRuntime, EventBus, SQLiteAssessmentRepository
from treatmind_security_engine.agent.workflows import WorkflowService, default_workflow_catalog
from treatmind_security_engine.core.result import AssessmentResult, ExecutionStatus, ToolExecution
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.policy.engine import AssessmentContext
from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability, ToolAvailabilityState
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.reporting import ReportGenerator
from treatmind_security_engine.targets import NetworkTarget


class AvailableInspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN)


class EvidenceRecordingEngine(SecurityEngine):
    def __init__(self):
        self.bus = None
        self.assessment_id = None
        self.evidence = None

    def run_assessment(self, target, scope=None, scanners=None):
        self.evidence = self.bus.collect_evidence(
            self.assessment_id, "netaddr", {"summary": "synthetic engine result"})
        return AssessmentResult(target.target_id, list(target.authorized_scope), [ToolExecution(name, ExecutionStatus.COMPLETED) for name in scanners or ()], assessment_id=self.assessment_id)


def test_synthetic_workflow_to_persisted_evidence_report_flow(tmp_path):
    repository = SQLiteAssessmentRepository(tmp_path / "end-to-end.db", local_filesystem_confirmed=True)
    bus = EventBus(repository, recover_on_startup=False)
    lifecycle = AssessmentLifecycleManager(bus)
    registry = build_default_tool_registry(AvailableInspector())
    planner = DeterministicPlanner(registry)
    target = NetworkTarget("192.0.2.9", "network", ["192.0.2.0/24"])
    record = lifecycle.create(TargetReference(target.target_id, target.target_type), "assessment-end-to-end")
    lifecycle.transition(record.assessment_id, AssessmentState.VALIDATING)
    lifecycle.transition(record.assessment_id, AssessmentState.PLANNING)
    workflow_service = WorkflowService(default_workflow_catalog(), planner)
    plan = workflow_service.plan(
        "safe-network-inventory",
        AssessmentContext(record.assessment_id, target, tuple(target.authorized_scope)),
    ).plan
    bus.save_plan(plan)
    lifecycle.transition(record.assessment_id, AssessmentState.READY)

    engine = EvidenceRecordingEngine()
    engine.bus = bus
    engine.assessment_id = record.assessment_id
    adapter = EngineAdapter(registry, engine)
    runtime = AgentRuntime(lifecycle, planner, adapter)
    execution = runtime.execute(record.assessment_id, target, plan)

    assert execution.record.state is AssessmentState.COMPLETED
    assert engine.evidence.reference.assessment_id == record.assessment_id
    events = repository.events(record.assessment_id)
    assert [event.sequence for event in events] == list(range(len(events)))
    assert any(event.event_type.value == "evidence.collected" for event in events)
    report = ReportGenerator().generate(
        execution.engine_results[0], "json", tmp_path / "reports",
        evidence_references=(engine.evidence.reference,),
    )
    assert report.is_file()
    repository.close()
