import json
import traceback
import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from dataclasses import asdict, is_dataclass
from enum import Enum

from treatmind_security_engine.targets.base_target import NetworkTarget
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.registry.availability import ToolAvailabilityInspector
from treatmind_security_engine.agent.runtime import (
    SQLiteAssessmentRepository,
    EventBus,
    AssessmentLifecycleManager,
    AgentRuntime,
)
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.reporting.generator import ReportGenerator

ROOT = Path(__file__).resolve().parent
DB = ROOT / "database" / "runtime.sqlite3"
REPORTS = ROOT / "reports"
LOGS = ROOT / "logs"

for folder in (DB.parent, REPORTS, LOGS, ROOT / "evidence"):
    folder.mkdir(parents=True, exist_ok=True)

manifest_path = ROOT / "manifest.json"
manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
manifest["execution_started"] = datetime.now(timezone.utc).isoformat()
manifest["scanner_execution_confirmed"] = False

def save_manifest():
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

def plain(value):
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return asdict(value)
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, Path):
        return str(value)
    return str(value)

save_manifest()
repository = None

try:
    inspector = ToolAvailabilityInspector(cache_ttl_seconds=30.0)
    registry = build_default_tool_registry(inspector)

    # Require the capability to be reported AVAILABLE before planning.
    availability = registry.availability("netaddr")
    print("NETADDR_AVAILABILITY:", availability.state.value)

    if availability.state.value != "AVAILABLE":
        raise RuntimeError("netaddr is not AVAILABLE; refusing to execute")

    target = NetworkTarget(
        identifier="192.168.56.102/32",
        authorized_scope=["192.168.56.102/32"]
    )

    repository = SQLiteAssessmentRepository(
        DB,
        local_filesystem_confirmed=True
    )
    event_bus = EventBus(repository)
    lifecycle = AssessmentLifecycleManager(event_bus)
    planner = DeterministicPlanner(registry, maximum_steps=1)
    adapter = EngineAdapter(registry, SecurityEngine())
    runtime = AgentRuntime(lifecycle, planner, adapter)

    prepared = runtime.prepare(
        target,
        objective="Perform local scoped IP range analysis only."
    )

    steps = prepared.plan.steps
    plan_summary = [
        {
            "step_id": step.step_id,
            "tool_id": step.tool_id,
            "operation_id": step.operation_id,
            "execution_order": step.execution_order
        }
        for step in steps
    ]
    manifest["assessment_id"] = prepared.record.assessment_id
    manifest["plan"] = plan_summary
    manifest["planning_source"] = prepared.plan.planning_mode.value
    save_manifest()

    print("ASSESSMENT_ID:", prepared.record.assessment_id)
    print("PLAN:", json.dumps(plan_summary))

    # Fail closed unless the plan is exactly the intended single operation.
    if len(steps) != 1:
        raise RuntimeError(f"Expected exactly one plan step, got {len(steps)}")
    if steps[0].tool_id != "netaddr" or steps[0].operation_id != "analyze_range":
        raise RuntimeError("Unexpected tool or operation; refusing execution")

    execution = runtime.execute(prepared.record.assessment_id, target, prepared.plan)

    if len(execution.engine_results) != 1:
        raise RuntimeError(
            f"Expected one engine result, got {len(execution.engine_results)}"
        )

    manifest["scanner_execution_confirmed"] = True
    manifest["assessment_state"] = execution.record.state.value
    manifest["execution_result_count"] = len(execution.engine_results)
    save_manifest()

    # The engine result is the consolidated assessment report input.
    result = execution.engine_results[0]
    report_generator = ReportGenerator()
    json_report = report_generator.generate(
        result, format="json", output_dir=str(REPORTS)
    )
    html_report = report_generator.generate(
        result, format="html", output_dir=str(REPORTS)
    )

    manifest["reports"] = {
        "json": str(json_report),
        "html": str(html_report)
    }
    manifest["verification_finished"] = datetime.now(timezone.utc).isoformat()
    manifest["status"] = "COMPLETED"
    save_manifest()

    print("FINAL_STATE:", execution.record.state.value)
    print("JSON_REPORT:", json_report)
    print("HTML_REPORT:", html_report)
    print("RESULT:", json.dumps(plain(result), default=str, ensure_ascii=False)[:12000])

except Exception as exc:
    manifest["status"] = "FAILED_OR_INCOMPLETE"
    manifest["error"] = f"{type(exc).__name__}: {exc}"
    manifest["traceback"] = traceback.format_exc()
    manifest["verification_finished"] = datetime.now(timezone.utc).isoformat()
    save_manifest()
    print("VERIFICATION_ERROR:", repr(exc))
    traceback.print_exc()
    raise

finally:
    if repository is not None:
        close = getattr(repository, "close", None)
        if callable(close):
            close()
