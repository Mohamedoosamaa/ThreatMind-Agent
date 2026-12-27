"""The result of one finished assessment: how it ended, what it covered, and the content of its report."""
from __future__ import annotations

from typing import Any, Mapping

from ..core.assessment import FindingCorrelator, FindingDeduplicator, FindingNormalizer, RiskAssessmentEngine
from ..core.coverage import CoverageReport
from ..core.result import AssessmentResult
from ..events.models import EventType
from ..reporting.generator import report_data
from .evidence import EvidenceReference
from .runtime import AssessmentExecution, AssessmentState
from .schemas import thaw_json

OUTCOMES = ("COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED", "INTERRUPTED")


def outcome_of_assessment(state: str, coverage: Mapping[str, Any] | None) -> str:
    """The state of the assessment, but a failed one with usable results counts as partly completed."""
    usable = bool(coverage) and (coverage.get("successful", 0) + coverage.get("partial", 0)) > 0
    return "PARTIALLY_COMPLETED" if state == "FAILED" and usable else state


def coverage_of(events) -> CoverageReport | None:
    """The last coverage that was recorded: with the outcomes if the assessment ran, else as planned."""
    found = [event for event in events if event.event_type is EventType.COVERAGE_REPORTED]
    return CoverageReport.from_payload(thaw_json(found[-1].payload)) if found else None


def build_result(repository, assessment_id: str, target, execution: AssessmentExecution) -> dict[str, Any]:
    """The cleaned content that every report format shows. It is made for each assessment that ran, however it ended."""
    record, events = execution.record, repository.events(assessment_id)
    coverage = coverage_of(events)
    engine_results = [item for item in execution.engine_results if isinstance(item, AssessmentResult)]
    merged = AssessmentResult(target.target_id, list(target.authorized_scope), started_at=(record.started_at or record.created_at).isoformat(),
                              completed_at=(record.ended_at or record.updated_at).isoformat(), assessment_id=assessment_id)
    merged.executions = [item for result in engine_results for item in result.executions]
    deduplicated = FindingDeduplicator().deduplicate(FindingNormalizer().normalize(merged.executions, target))
    correlated = FindingCorrelator().correlate(deduplicated)
    summary = coverage.summary() if coverage is not None else None
    merged.consolidated = RiskAssessmentEngine().assess(
        deduplicated, assessment_id, target, list(target.authorized_scope), merged.started_at, merged.completed_at, merged.executions, correlated, coverage=coverage,
        lifecycle={"assessment_state": record.state.value, "outcome": outcome_of_assessment(record.state.value, summary), "assessment_completed": record.state is AssessmentState.COMPLETED,
                   "failure_code": record.failure_code, "failure_message": record.failure_message})
    references = tuple(EvidenceReference(event.payload["evidence_id"], assessment_id, event.tool_id, event.payload["sha256"], event.payload["byte_size"], event.timestamp)
                       for event in events if event.event_type is EventType.EVIDENCE_COLLECTED)
    return report_data(merged, references)
