
from pathlib import Path

from treatmind_security_engine.targets.base_target import NetworkTarget
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.agent.runtime import (
    SQLiteAssessmentRepository,
    EventBus,
    AssessmentLifecycleManager,
    AgentRuntime,
    AssessmentState,
)
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.engine_adapter import EngineAdapter


class SafeTestAdapter(EngineAdapter):
    """Detect any unexpected scanner execution."""

    def __init__(self, registry):
        super().__init__(registry)
        self.execution_calls = 0

    def run_assessment(self, *args, **kwargs):
        self.execution_calls += 1
        raise AssertionError("Scanner execution is forbidden in prepare-only test")


def main():
    output_dir = Path("verification/prepare-only").resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    database = output_dir / "prepare_only.sqlite3"

    if database.exists():
        raise FileExistsError(
            f"Database already exists. Preserve it and choose a new path: {database}"
        )

    print("[1] Building default tool registry...")
    registry = build_default_tool_registry()

    print("[2] Creating SQLite repository...")
    repository = SQLiteAssessmentRepository(database)

    try:
        event_bus = EventBus(repository)
        lifecycle = AssessmentLifecycleManager(event_bus)

        print("[3] Creating deterministic planner...")
        planner = DeterministicPlanner(registry)

        adapter = SafeTestAdapter(registry)

        runtime = AgentRuntime(
            lifecycle=lifecycle,
            planner=planner,
            adapter=adapter,
        )

        target = NetworkTarget(
            identifier="192.168.56.102/32",
            authorized_scope=["192.168.56.102/32"],
        )

        print("[4] Preparing assessment...")
        prepared = runtime.prepare(
            target,
            objective="Perform a scoped security assessment of the authorized Kali VM.",
        )

        assessment_id = prepared.record.assessment_id

        print("\n--- PREPARATION RESULTS ---")
        print("Assessment ID:", assessment_id)
        print("State:", prepared.record.state.value)
        print("Planning mode:", prepared.plan.planning_mode.value)
        print("Plan ID:", prepared.plan.plan_id)
        print("Planned steps:", len(prepared.plan.steps))

        print("\nPlanned tools:")
        for step in prepared.plan.steps:
            print(f" - {step.tool_id}.{step.operation_id}")

        saved_plan = repository.get_plan(assessment_id)
        events = repository.events(assessment_id)

        print("\nPersistence checks:")
        print("Plan persisted:", saved_plan is not None)
        print("Event count:", len(events))
        print("Execution calls:", adapter.execution_calls)

        assert prepared.record.state is AssessmentState.READY
        assert saved_plan is not None
        assert adapter.execution_calls == 0

        print("\n[PASS] Assessment prepared successfully.")
        print("[PASS] Plan persisted in SQLite.")
        print("[PASS] No scanner execution occurred.")

    finally:
        repository.close()


if __name__ == "__main__":
    main()
