"""Shared, serializable assessment result types."""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import re
from typing import Any
from uuid import uuid4


class ExecutionStatus(str, Enum):
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    NOT_INSTALLED = "NOT_INSTALLED"
    NOT_SUPPORTED = "NOT_SUPPORTED"
    REQUIRES_CONFIGURATION = "REQUIRES_CONFIGURATION"
    NOT_TESTED = "NOT_TESTED"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class FindingKind(str, Enum):
    """How far the evidence goes. An open port is an observation, however severe a weakness behind it could be."""
    OBSERVATION = "observation"
    POTENTIAL = "potential_vulnerability"            # for example a version for which a weakness is documented
    STRONG_INDICATION = "strong_indication"          # a check points to the weakness, but other causes are possible
    CONFIRMED = "confirmed_vulnerability"            # a check observed the weakness itself


@dataclass
class Finding:
    title: str
    description: str
    target_id: str
    tool: str
    severity: Severity = Severity.INFORMATIONAL
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""
    confidence: float = 1.0
    classification: str = "observation"
    cwe: str | None = None
    cve: str | None = None
    finding_id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    # Only what the evidence contains. A value that nobody measured or published stays None.
    kind: str = FindingKind.OBSERVATION.value
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    affected_product: str | None = None
    affected_version: str | None = None
    detection_method: str = ""
    verification_status: str = ""
    references: list[str] = field(default_factory=list)

    def __post_init__(self):
        if not 0 <= self.confidence <= 1:
            raise ValueError("confidence must be between 0 and 1")
        self.kind = FindingKind(self.kind).value
        if self.cvss_score is not None and not (0 <= self.cvss_score <= 10 and self.cvss_version):
            raise ValueError("a CVSS score is between 0 and 10 and needs its version")
        if self.cve and not re.fullmatch(r"CVE-\d{4}-\d{4,}", self.cve, flags=re.IGNORECASE):
            raise ValueError("cve must match CVE-YYYY-NNNN syntax; existence is not verified by this model")


@dataclass
class ToolExecution:
    tool: str
    status: ExecutionStatus
    message: str = ""
    findings: list[Finding] = field(default_factory=list)
    duration_seconds: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)
    # What the tool itself wrote, unchanged: [{"name", "media_type", "text"}]. Kept as evidence, not shown in reports.
    raw_evidence: list[dict[str, str]] = field(default_factory=list)


@dataclass
class AssessmentResult:
    target_id: str
    scope: list[str]
    executions: list[ToolExecution] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: str | None = None
    assessment_id: str = field(default_factory=lambda: str(uuid4()))
    consolidated: Any = None

    @property
    def findings(self) -> list[Finding]:
        # Deduplicate equivalent reports from multiple plugins, preserving first evidence.
        unique: dict[tuple, Finding] = {}
        for execution in self.executions:
            for finding in execution.findings:
                key = (finding.target_id, finding.title.casefold(), finding.description.casefold())
                unique.setdefault(key, finding)
        return list(unique.values())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
