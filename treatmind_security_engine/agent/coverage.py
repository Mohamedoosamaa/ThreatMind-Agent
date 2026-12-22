"""Honest assessment-coverage accounting derived from plans, decisions, and events.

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
    FAILED = "FAILED"
    NOT_EXECUTED = "NOT_EXECUTED"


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
                "execution": self.execution.value if self.execution else None}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "CoverageItem":
        return cls(data["tool_id"], data["operation_id"], CoverageItemStatus(data["status"]), data["reason_code"],
                   data.get("capability_status"), data.get("replaced_by_tool_id"),
                   data.get("replacement_coverage"), tuple(data.get("does_not_cover") or ()),
                   ExecutionOutcome(data["execution"]) if data.get("execution") else None)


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
            lambda item: item.execution in (ExecutionOutcome.FAILED, ExecutionOutcome.NOT_EXECUTED)) > 0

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
            if item.execution in (ExecutionOutcome.FAILED, ExecutionOutcome.NOT_EXECUTED):
                reasons.append({"tool_id": item.tool_id, "operation_id": item.operation_id,
                                "reason_code": "execution_" + item.execution.value.lower()})
        return tuple(reasons)

    def percentage(self, numerator: int) -> float | None:
        # A ratio is only meaningful when there was something to cover.
        return round(100.0 * numerator / self.requested_count, 1) if self.requested_count else None

    def with_execution(self, outcomes_by_tool: Mapping[str, ExecutionOutcome]) -> "CoverageReport":
        items = []
        for item in self.items:
            tool = item.executing_tool_id
            if tool is None:
                items.append(item)
            else:
                items.append(replace(item, execution=outcomes_by_tool.get(tool, ExecutionOutcome.NOT_EXECUTED)))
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
                "items": [item.to_dict() for item in self.items]}

    @classmethod
    def from_payload(cls, data: Mapping[str, Any]) -> "CoverageReport":
        return cls(data["target_type"], data["planning_source"],
                   tuple(CoverageItem.from_dict(item) for item in data["items"]), data.get("phase", "planned"))


def build_coverage(target_type: str, planning_source: str, requested: Iterable[tuple[str, str]],
                   planned: Iterable[tuple[str, str]], reasons: Mapping[tuple[str, str], str],
                   fallbacks: Iterable[Any] = (), capability_status: Mapping[str, str] | None = None) -> CoverageReport:
    planned_set = set(planned)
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
                                      fallback.selected_tool_id, fallback.coverage, fallback.does_not_cover))
            continue
        items.append(CoverageItem(tool_id, operation_id, CoverageItemStatus.NOT_COVERED,
                                  reasons.get(identity, "not_planned"), status_value))
    return CoverageReport(target_type, planning_source, tuple(items))
