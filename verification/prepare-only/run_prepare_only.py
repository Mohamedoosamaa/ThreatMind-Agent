from pathlib import Path

import os

from treatmind_security_engine.targets.base_target import NetworkTarget
from treatmind_security_engine.registry.availability import ToolAvailabilityInspector
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.registry.capabilities import CapabilityService
from treatmind_security_engine.agent.runtime import (
    SQLiteAssessmentRepository,
    EventBus,
    AssessmentLifecycleManager,
    AgentRuntime,
    AssessmentState,
)
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.events.models import EventType


class SafeTestAdapter(EngineAdapter):
    def __init__(self, registry):
        super().__init__(registry)
        self.execution_calls = 0

    def run_assessment(self, *args, **kwargs):
        self.execution_calls += 1
        raise AssertionError("Scanner execution is forbidden")


def main():
    nmap_directory = r"C:\Program Files (x86)\Nmap"
    current_path = os.environ.get("PATH", "")
    path_entries = [entry for entry in current_path.split(os.pathsep) if entry]
    nmap_path_key = os.path.normcase(os.path.abspath(nmap_directory))
    if not any(os.path.normcase(os.path.abspath(entry)) == nmap_path_key for entry in path_entries):
        os.environ["PATH"] = os.pathsep.join((nmap_directory, *path_entries))

    output_dir = Path("verification/prepare-only").resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    database = output_dir / "prepare_only_verified_live_20261221.sqlite3"

    if database.exists():
        raise FileExistsError(f"Database already exists: {database}")

    print("[1] Building registry...", flush=True)
    inspector = ToolAvailabilityInspector()
    registry = build_default_tool_registry(availability_inspector=inspector)
    capabilities = CapabilityService(registry)
    netaddr_capability = capabilities.inspect("netaddr", verify=True)
    nmap_capability = capabilities.inspect("nmap", verify=True)

    print("[2] Opening SQLite repository...", flush=True)
    repository = SQLiteAssessmentRepository(database)

    try:
        event_bus = EventBus(repository)
        lifecycle = AssessmentLifecycleManager(event_bus)
        planner = DeterministicPlanner(registry)
        adapter = SafeTestAdapter(registry)

        runtime = AgentRuntime(lifecycle, planner, adapter)

        target = NetworkTarget(
            identifier="192.168.56.102/32",
            authorized_scope=["192.168.56.102/32"],
        )

        print("[3] Preparing assessment only...", flush=True)
        prepared = runtime.prepare(
            target,
            "Prepare a scoped security assessment of the authorized Kali VM.",
        )

        assessment_id = prepared.record.assessment_id
        saved_plan = repository.get_plan(assessment_id)
        events = repository.events(assessment_id)
        netaddr_decisions = [
            event for event in events
            if event.event_type is EventType.AGENT_DECISION and event.tool_id == "netaddr"
        ]
        netaddr_selected = any(event.payload.get("selected") is True for event in netaddr_decisions)

        print("\n--- RESULTS ---")
        print("Assessment ID:", assessment_id)
        print("State:", prepared.record.state.value)
        print("Planning mode:", prepared.plan.planning_mode.value)
        print("Plan persisted:", saved_plan is not None)
        print("Persisted plan ID matches:", saved_plan is not None and saved_plan.plan_id == prepared.plan.plan_id)
        print("Planned steps:", len(prepared.plan.steps))
        print("Events:", len(events))
        print("netaddr capability:", netaddr_capability.status.value)
        print("nmap capability:", nmap_capability.status.value)
        print("nmap Python package present:", "nmap" not in nmap_capability.missing_dependencies)
        print("nmap executable detected:", "nmap" not in nmap_capability.missing_executables)
        print("nmap missing Python dependencies:", nmap_capability.missing_dependencies)
        print("nmap missing executables:", nmap_capability.missing_executables)
        if not netaddr_selected:
            rejection_reasons = [event.payload.get("reason_code") for event in netaddr_decisions]
            print("netaddr was not selected; agent.decision rejection reason(s):", rejection_reasons)
        print("Scanner execution calls:", adapter.execution_calls)

        assert prepared.record.state is AssessmentState.READY
        assert saved_plan is not None
        assert saved_plan.plan_id == prepared.plan.plan_id
        assert netaddr_capability.status.value == "AVAILABLE"
        assert nmap_capability.status.value == "UNVERIFIED"
        assert not nmap_capability.missing_dependencies
        assert not nmap_capability.missing_executables
        assert adapter.execution_calls == 0

        print("\nPASS: Prepare-only test succeeded.")

    finally:
        repository.close()


if __name__ == "__main__":
    main()

