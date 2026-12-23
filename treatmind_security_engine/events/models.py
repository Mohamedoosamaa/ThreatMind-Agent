from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping
from uuid import uuid4

from ..agent.schemas import MAX_EVENT_PAYLOAD_BYTES, freeze_json_object, thaw_json, validate_identifier, validate_utc_datetime


class EventSeverity(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


class EventType(str, Enum):
    ASSESSMENT_CREATED = "assessment.created"
    ASSESSMENT_VALIDATING = "assessment.validating"
    ASSESSMENT_PLANNING = "assessment.planning"
    ASSESSMENT_READY = "assessment.ready"
    ASSESSMENT_STARTED = "assessment.started"
    ASSESSMENT_COMPLETED = "assessment.completed"
    ASSESSMENT_FAILED = "assessment.failed"
    ASSESSMENT_CANCEL_REQUESTED = "assessment.cancel_requested"
    ASSESSMENT_CANCELLING = "assessment.cancelling"
    ASSESSMENT_CANCELLED = "assessment.cancelled"
    # Phase 26: a process stopped while the assessment was active (crash recovery).
    ASSESSMENT_INTERRUPTED = "assessment.interrupted"
    TARGET_VALIDATED = "target.validated"
    DEPENDENCIES_CHECKED = "dependencies.checked"
    PLAN_CREATED = "plan.created"
    AGENT_DECISION = "agent.decision"
    AI_PLANNER_UNAVAILABLE = "agent.planner_unavailable"
    POLICY_ALLOWED = "policy.allowed"
    POLICY_BLOCKED = "policy.blocked"
    TOOL_SELECTED = "tool.selected"
    TOOL_STARTED = "tool.started"
    TOOL_OUTPUT = "tool.output"
    TOOL_PROGRESS = "tool.progress"
    TOOL_COMPLETED = "tool.completed"
    TOOL_FAILED = "tool.failed"
    # The scanner declined this input before starting (for example a PE parser given an ELF file).
    TOOL_SKIPPED = "tool.skipped"
    # Phase 26: a step was started but its outcome was never recorded (crash recovery).
    TOOL_INTERRUPTED = "tool.interrupted"
    EVIDENCE_COLLECTED = "evidence.collected"
    FINDING_CREATED = "finding.created"
    RISK_UPDATED = "risk.updated"
    REPORT_GENERATED = "report.generated"
    PLANNING_SOURCE = "plan.source"
    CAPABILITY_INSPECTED = "capability.inspected"
    CAPABILITY_UNAVAILABLE = "capability.unavailable"
    CAPABILITY_MISCONFIGURED = "capability.misconfigured"
    TOOL_FALLBACK_SELECTED = "fallback.tool_selected"
    TOOL_FALLBACK_REJECTED = "fallback.tool_rejected"
    COVERAGE_REPORTED = "coverage.reported"
    COVERAGE_REDUCED = "coverage.reduced"


@dataclass(frozen=True)
class AgentEvent:
    assessment_id: str
    sequence: int
    event_type: EventType
    source_component: str
    payload: Mapping[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    tool_id: str | None = None
    severity: EventSeverity | None = None
    schema_version: str = "1.0"

    def __post_init__(self):
        for key in ("event_id", "assessment_id", "source_component", "schema_version"):
            validate_identifier(getattr(self, key), key)
        try:
            event_type = self.event_type if isinstance(self.event_type, EventType) else EventType(self.event_type)
        except (TypeError, ValueError) as exc:
            raise ValueError("event_type must be a supported EventType") from exc
        object.__setattr__(self, "event_type", event_type)
        if isinstance(self.sequence, bool) or not isinstance(self.sequence, int) or self.sequence < 0:
            raise ValueError("sequence must be a nonnegative integer")
        object.__setattr__(self, "timestamp", validate_utc_datetime(self.timestamp))
        if self.tool_id is not None:
            validate_identifier(self.tool_id, "tool_id")
        if self.severity is not None and not isinstance(self.severity, EventSeverity):
            raise TypeError("severity must be an EventSeverity")
        payload = freeze_json_object(self.payload, "payload", MAX_EVENT_PAYLOAD_BYTES)
        if event_type is EventType.TOOL_OUTPUT:
            allowed = {"output_ref", "preview", "truncated", "stream"}
            if set(payload) - allowed or "output_ref" not in payload:
                raise ValueError("tool.output payload must use an output_ref and may contain only a bounded preview")
            validate_identifier(payload["output_ref"], "output_ref")
            preview = payload.get("preview", "")
            if not isinstance(preview, str) or len(preview) > 512:
                raise ValueError("tool.output preview must be at most 512 characters")
            if "truncated" in payload and not isinstance(payload["truncated"], bool):
                raise TypeError("tool.output truncated must be a boolean")
            if "stream" in payload and payload["stream"] not in {"stdout", "stderr", "combined"}:
                raise ValueError("tool.output stream must be stdout, stderr, or combined")
        object.__setattr__(self, "payload", payload)

    def to_dict(self):
        return {"event_id": self.event_id, "assessment_id": self.assessment_id, "sequence": self.sequence,
                "timestamp": self.timestamp.isoformat(), "event_type": self.event_type.value,
                "source_component": self.source_component, "tool_id": self.tool_id,
                "severity": self.severity.value if self.severity else None,
                "schema_version": self.schema_version, "payload": thaw_json(self.payload)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AgentEvent":
        expected = {"event_id", "assessment_id", "sequence", "timestamp", "event_type", "source_component", "tool_id", "severity", "schema_version", "payload"}
        if not isinstance(data, Mapping) or set(data) != expected:
            raise ValueError("event data fields do not match the AgentEvent schema")
        timestamp = datetime.fromisoformat(data["timestamp"])
        severity = EventSeverity(data["severity"]) if data["severity"] is not None else None
        return cls(assessment_id=data["assessment_id"], sequence=data["sequence"], event_type=data["event_type"],
                   source_component=data["source_component"], payload=data["payload"], event_id=data["event_id"],
                   timestamp=timestamp, tool_id=data["tool_id"], severity=severity, schema_version=data["schema_version"])
