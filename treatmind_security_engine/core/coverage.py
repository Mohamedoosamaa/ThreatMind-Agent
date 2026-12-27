"""Honest assessment-coverage accounting derived from plans, decisions, and events.

One model for the dashboard, the command line and every report format. Each registered operation that suits the target is
one item, and each item is counted under exactly one of these:

* successful   it ran and did everything it was meant to
* partial      it ran, but gave up a part, for example a host at its time limit; or a reduced substitute ran for it
* failed       it was started and failed or was stopped at its time limit
* cancelled    it was stopped or never started, because a person cancelled the assessment
* skipped      it was allowed, but did not start or declined this target
* not_approved nobody gave the approval, consent or acknowledgement it needs
* unavailable  its package, program or setting is missing, or it does not work on this system
* refused      the rules do not allow it with this target and these settings

``planned`` counts what the plan contains, ``approved`` what was allowed to run, ``executed`` what was started. The coverage is
*complete* only if every item is successful. That an assessment ended, or that all tools that ran finished, says nothing about it.

"Requested" capabilities are every registered (tool, operation) whose declared
target types include the assessment target type. Percentages are reported
only when that set is nonempty, and partially covered (REDUCED fallback)
items are never counted as fully covered.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, Iterable, Mapping


class CoverageItemStatus(str, Enum):
    PLANNED = "PLANNED"
    REPLACED_BY_FALLBACK = "REPLACED_BY_FALLBACK"
    NOT_COVERED = "NOT_COVERED"


class ExecutionOutcome(str, Enum):
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    SKIPPED = "SKIPPED"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_APPROVED = "NOT_APPROVED"
    NOT_EXECUTED = "NOT_EXECUTED"


CATEGORIES = ("successful", "partial", "failed", "cancelled", "skipped", "not_approved", "unavailable", "refused")
UNANSWERED_CODES = frozenset({"approval_required", "consent_required", "acknowledgement_required", "audit_missing", "audit_failed"})
_UNAVAILABLE_CODES = frozenset({"tool_unavailable", "availability_unknown", "availability_binding_mismatch", "tool_disabled", "operation_not_enabled",
                                "readiness_not_verified", "timeout_not_enforced", "timeout_limit_exceeded", "not_installed", "not_supported", "requires_configuration"})
_CATEGORY_BY_OUTCOME = {ExecutionOutcome.COMPLETED: "successful", ExecutionOutcome.PARTIAL: "partial", ExecutionOutcome.FAILED: "failed",
                        ExecutionOutcome.CANCELLED: "cancelled", ExecutionOutcome.SKIPPED: "skipped", ExecutionOutcome.UNAVAILABLE: "unavailable",
                        ExecutionOutcome.NOT_APPROVED: "not_approved", ExecutionOutcome.NOT_EXECUTED: "skipped"}


@dataclass(frozen=True)
class CoverageItem:
    tool_id: str
    operation_id: str
    status: CoverageItemStatus
    reason_code: str
    capability_status: str | None = None
    replaced_by_tool_id: str | None = None
    replacement_coverage: str | None = None
    does_not_cover: tuple[str, ...] = ()
    execution: ExecutionOutcome | None = None
    explanation: str = ""                        # for people: why it is not covered, or what is missing
    started: bool = False

    @property
    def category(self) -> str | None:
        """One of ``CATEGORIES``, or None while a planned operation has not ended."""
        if self.status is CoverageItemStatus.NOT_COVERED:
            return "not_approved" if self.reason_code in UNANSWERED_CODES else "unavailable" if self.reason_code in _UNAVAILABLE_CODES else "refused"
        if self.execution is None:
            return None
        found = _CATEGORY_BY_OUTCOME[self.execution]
        reduced = self.status is CoverageItemStatus.REPLACED_BY_FALLBACK and self.replacement_coverage != "EQUIVALENT"
        return "partial" if found == "successful" and reduced else found

    @property
    def executing_tool_id(self) -> str | None:
        if self.status is CoverageItemStatus.PLANNED:
            return self.tool_id
        if self.status is CoverageItemStatus.REPLACED_BY_FALLBACK:
            return self.replaced_by_tool_id
        return None

    def to_dict(self) -> dict[str, Any]:
        return {"tool_id": self.tool_id, "operation_id": self.operation_id, "status": self.status.value,
                "reason_code": self.reason_code, "capability_status": self.capability_status,
                "replaced_by_tool_id": self.replaced_by_tool_id,
                "replacement_coverage": self.replacement_coverage,
                "does_not_cover": list(self.does_not_cover),
                "execution": self.execution.value if self.execution else None, "category": self.category, "explanation": self.explanation, "started": self.started}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CoverageItem":
        return cls(data["tool_id"], data["operation_id"], CoverageItemStatus(data["status"]), data["reason_code"],
                   data.get("capability_status"), data.get("replaced_by_tool_id"),
                   data.get("replacement_coverage"), tuple(data.get("does_not_cover") or ()),
                   ExecutionOutcome(data["execution"]) if data.get("execution") else None, data.get("explanation") or "", data.get("started") is True)


@dataclass(frozen=True)
class CoverageReport:
    target_type: str
    planning_source: str
    items: tuple[CoverageItem, ...]
    phase: str = "planned"

    @property
    def requested_count(self) -> int:
        return len(self.items)

    def _count(self, predicate) -> int:
        return sum(1 for item in self.items if predicate(item))

    @property
    def fully_covered_count(self) -> int:
        return self._count(lambda item: item.status is CoverageItemStatus.PLANNED or (
            item.status is CoverageItemStatus.REPLACED_BY_FALLBACK and item.replacement_coverage == "EQUIVALENT"))

    @property
    def partially_covered_count(self) -> int:
        return self._count(lambda item: item.status is CoverageItemStatus.REPLACED_BY_FALLBACK
                           and item.replacement_coverage != "EQUIVALENT")

    @property
    def not_covered_count(self) -> int:
        return self._count(lambda item: item.status is CoverageItemStatus.NOT_COVERED)

    @property
    def reduced(self) -> bool:
        return self.not_covered_count > 0 or self.partially_covered_count > 0 or self._count(
            lambda item: item.execution not in (None, ExecutionOutcome.COMPLETED)) > 0

    @property
    def complete(self) -> bool:
        """Every suitable operation ran and succeeded. Known only at the end."""
        return self.phase == "executed" and bool(self.items) and all(item.category == "successful" for item in self.items)

    def summary(self) -> dict[str, Any]:
        """The counts that the dashboard and every report show. The categories add up to ``requested`` when the assessment has ended."""
        counts = {name: self._count(lambda item, name=name: item.category == name) for name in CATEGORIES}
        planned = self._count(lambda item: item.status is not CoverageItemStatus.NOT_COVERED)
        return {"requested": self.requested_count, "planned": planned, "approved": planned - self._count(lambda item: item.execution is ExecutionOutcome.NOT_APPROVED),
                "executed": counts["successful"] + counts["partial"] + counts["failed"] + self._count(lambda item: item.execution is ExecutionOutcome.CANCELLED and item.started),
                **counts, "complete": self.complete, "ended": self.phase == "executed"}

    @property
    def reduced_reasons(self) -> tuple[dict[str, str], ...]:
        reasons = []
        for item in self.items:
            if item.status is CoverageItemStatus.NOT_COVERED:
                reasons.append({"tool_id": item.tool_id, "operation_id": item.operation_id,
                                "reason_code": item.reason_code})
            elif item.status is CoverageItemStatus.REPLACED_BY_FALLBACK and item.replacement_coverage != "EQUIVALENT":
                reasons.append({"tool_id": item.tool_id, "operation_id": item.operation_id,
                                "reason_code": "fallback_reduced_coverage"})
            if item.execution not in (None, ExecutionOutcome.COMPLETED):
                reasons.append({"tool_id": item.tool_id, "operation_id": item.operation_id,
                                "reason_code": "execution_" + item.execution.value.lower()})
        return tuple(reasons)

    def percentage(self, numerator: int) -> float | None:
        # A ratio is only meaningful when there was something to cover.
        return round(100.0 * numerator / self.requested_count, 1) if self.requested_count else None

    def with_execution(self, outcomes_by_tool: Mapping[str, ExecutionOutcome], explanations: Mapping[str, str] | None = None,
                       started: Iterable[str] = (), otherwise: ExecutionOutcome = ExecutionOutcome.NOT_EXECUTED) -> "CoverageReport":
        """``otherwise``: what happened to planned tools without an outcome of their own."""
        items, explanations, started = [], explanations or {}, frozenset(started)
        for item in self.items:
            tool = item.executing_tool_id
            if tool is None:
                items.append(item)
            else:
                items.append(replace(item, execution=outcomes_by_tool.get(tool, otherwise), explanation=explanations.get(tool, item.explanation),
                                     started=tool in started))
        return replace(self, items=tuple(items), phase="executed")

    def to_payload(self) -> dict[str, Any]:
        executed = self._count(lambda item: item.execution is ExecutionOutcome.COMPLETED)
        return {"phase": self.phase, "target_type": self.target_type, "planning_source": self.planning_source,
                "requested_count": self.requested_count,
                "fully_covered_count": self.fully_covered_count,
                "partially_covered_count": self.partially_covered_count,
                "not_covered_count": self.not_covered_count,
                "fully_covered_percent": self.percentage(self.fully_covered_count),
                "executed_completed_count": executed if self.phase == "executed" else None,
                "executed_completed_percent": self.percentage(executed) if self.phase == "executed" else None,
                "reduced": self.reduced, "reduced_reasons": list(self.reduced_reasons),
                "summary": self.summary(), "complete": self.complete, "items": [item.to_dict() for item in self.items]}

    @classmethod
    def from_payload(cls, data: Mapping[str, Any]) -> "CoverageReport":
        return cls(data["target_type"], data["planning_source"],
                   tuple(CoverageItem.from_dict(item) for item in data["items"]), data.get("phase", "planned"))


def build_coverage(target_type: str, planning_source: str, requested: Iterable[tuple[str, str]],
                   planned: Iterable[tuple[str, str]], reasons: Mapping[tuple[str, str], str],
                   fallbacks: Iterable[Any] = (), capability_status: Mapping[str, str] | None = None,
                   explanations: Mapping[tuple[str, str], str] | None = None) -> CoverageReport:
    planned_set, explanations = set(planned), explanations or {}
    capability_status = capability_status or {}
    selected = {(item.original_tool_id, item.original_operation_id): item
                for item in fallbacks if item.selected is not None}
    items = []
    for identity in requested:
        tool_id, operation_id = identity
        status_value = capability_status.get(tool_id)
        if identity in planned_set:
            items.append(CoverageItem(tool_id, operation_id, CoverageItemStatus.PLANNED, "planned", status_value))
            continue
        fallback = selected.get(identity)
        if fallback is not None and fallback.selected in planned_set:
            items.append(CoverageItem(tool_id, operation_id, CoverageItemStatus.REPLACED_BY_FALLBACK,
                                      reasons.get(identity, fallback.failure_reason_code), status_value,
                                      fallback.selected_tool_id, fallback.coverage, fallback.does_not_cover, explanation=explanations.get(identity, "")))
            continue
        items.append(CoverageItem(tool_id, operation_id, CoverageItemStatus.NOT_COVERED,
                                  reasons.get(identity, "not_planned"), status_value, explanation=explanations.get(identity, "")))
    return CoverageReport(target_type, planning_source, tuple(items))


# How one execution counts. The scanner itself reports the last three before it starts anything.
_BY_STATUS = {"COMPLETED": ExecutionOutcome.COMPLETED, "FAILED": ExecutionOutcome.FAILED, "SKIPPED": ExecutionOutcome.SKIPPED,
              "NOT_TESTED": ExecutionOutcome.SKIPPED, "NOT_INSTALLED": ExecutionOutcome.UNAVAILABLE, "NOT_SUPPORTED": ExecutionOutcome.UNAVAILABLE,
              "REQUIRES_CONFIGURATION": ExecutionOutcome.UNAVAILABLE}


def outcome_of(status: str, details: Mapping[str, Any] | None = None) -> ExecutionOutcome:
    details = details or {}
    if details.get("cancelled"):
        return ExecutionOutcome.CANCELLED
    if details.get("left_out"):
        return ExecutionOutcome.NOT_APPROVED if details["left_out"] in UNANSWERED_CODES else ExecutionOutcome.SKIPPED
    if status == "COMPLETED" and details.get("incomplete"):
        return ExecutionOutcome.PARTIAL
    return _BY_STATUS.get(status, ExecutionOutcome.FAILED)


def coverage_from_executions(target_type: str, executions: Iterable[Any]) -> CoverageReport:
    """For an assessment without a plan (command line and Python): every suitable scanner reports itself, also those that did not run."""
    items = []
    for execution in executions:
        status = str(getattr(execution.status, "value", execution.status))
        details = execution.details if isinstance(execution.details, Mapping) else {}
        outcome = outcome_of(status, details)
        items.append(CoverageItem(execution.tool, "run", CoverageItemStatus.PLANNED, str(details.get("left_out") or status.lower()), execution=outcome,
                                  explanation="" if outcome is ExecutionOutcome.COMPLETED else str(execution.message)[:500],
                                  started=outcome in (ExecutionOutcome.COMPLETED, ExecutionOutcome.PARTIAL, ExecutionOutcome.FAILED)))
    return CoverageReport(target_type or "unknown", "scanners", tuple(items), "executed")
