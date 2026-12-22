from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import re

from ..agent.schemas import validate_identifier, validate_utc_datetime


class PolicyDecisionType(str, Enum):
    ALLOW = "ALLOW"
    REQUIRE_AUTHORIZATION = "REQUIRE_AUTHORIZATION"
    DENY = "DENY"


@dataclass(frozen=True)
class AuthorizationReference:
    """Unsigned structured binding metadata; it is not proof of human approval.

    ``approved_by`` is a caller-supplied identifier. Verification requires a
    future trusted issuer/signature mechanism and is intentionally not implied.
    """
    authorization_id: str
    assessment_id: str
    step_id: str
    operation_id: str
    approved_by: str
    issued_at: datetime
    expires_at: datetime | None = None
    target_id: str | None = None
    tool_id: str | None = None
    scope_digest: str | None = None

    def __post_init__(self):
        for key in ("authorization_id", "assessment_id", "step_id", "operation_id", "approved_by"):
            validate_identifier(getattr(self, key), key)
        issued = validate_utc_datetime(self.issued_at, "issued_at")
        object.__setattr__(self, "issued_at", issued)
        if self.expires_at is not None:
            expires = validate_utc_datetime(self.expires_at, "expires_at")
            if expires <= issued:
                raise ValueError("expires_at must be later than issued_at")
            object.__setattr__(self, "expires_at", expires)
        for key in ("target_id", "tool_id"):
            value = getattr(self, key)
            if value is not None:
                validate_identifier(value, key)
        if self.scope_digest is not None and not re.fullmatch(r"sha256:[0-9a-f]{64}", self.scope_digest):
            raise ValueError("scope_digest must be a lowercase SHA-256 digest")

    @property
    def is_fully_bound(self) -> bool:
        """Whether execution-binding fields are present, not whether approval is verified."""
        return self.target_id is not None and self.tool_id is not None and self.scope_digest is not None

    @property
    def is_verified_human_approval(self) -> bool:
        """Always false until a trusted signature/issuer validation exists."""
        return False

    def to_dict(self):
        return {"authorization_id": self.authorization_id, "assessment_id": self.assessment_id,
                "step_id": self.step_id, "operation_id": self.operation_id, "approved_by": self.approved_by,
                "issued_at": self.issued_at.isoformat(), "expires_at": self.expires_at.isoformat() if self.expires_at else None,
                "target_id": self.target_id, "tool_id": self.tool_id, "scope_digest": self.scope_digest}


@dataclass(frozen=True)
class PolicyDecision:
    assessment_id: str
    step_id: str
    operation_id: str
    decision: PolicyDecisionType
    reason_code: str
    explanation: str
    policy_version: str
    authorization_ref: AuthorizationReference | None = None
    decision_id: str = ""
    timestamp: datetime | None = None
    target_id: str | None = None
    tool_id: str | None = None
    scope_digest: str | None = None
    timeout_enforced: bool = False

    def __post_init__(self):
        for key in ("assessment_id", "step_id", "operation_id", "reason_code", "policy_version"):
            validate_identifier(getattr(self, key), key)
        if not isinstance(self.decision, PolicyDecisionType):
            raise TypeError("decision must be a PolicyDecisionType")
        if not isinstance(self.explanation, str) or not self.explanation.strip() or len(self.explanation) > 2000:
            raise ValueError("explanation must be nonempty and at most 2000 characters")
        if not self.decision_id:
            from uuid import uuid4
            object.__setattr__(self, "decision_id", str(uuid4()))
        validate_identifier(self.decision_id, "decision_id")
        if self.target_id is not None:
            validate_identifier(self.target_id, "target_id")
        if self.tool_id is not None:
            validate_identifier(self.tool_id, "tool_id")
        if self.scope_digest is not None and not re.fullmatch(r"sha256:[0-9a-f]{64}", self.scope_digest):
            raise ValueError("scope_digest must be a lowercase SHA-256 digest")
        if not isinstance(self.timeout_enforced, bool):
            raise TypeError("timeout_enforced must be a boolean")
        stamp = self.timestamp or datetime.now(timezone.utc)
        object.__setattr__(self, "timestamp", validate_utc_datetime(stamp))
        if self.authorization_ref is not None and not isinstance(self.authorization_ref, AuthorizationReference):
            raise TypeError("authorization_ref must be an AuthorizationReference")
        if self.decision is PolicyDecisionType.DENY and self.authorization_ref is not None:
            raise ValueError("DENY decisions cannot contain an authorization reference")
        if self.authorization_ref is not None:
            if (self.authorization_ref.assessment_id, self.authorization_ref.step_id, self.authorization_ref.operation_id) != (self.assessment_id, self.step_id, self.operation_id):
                raise ValueError("authorization reference must match the exact assessment, step, and operation")
            if self.target_id is not None and self.authorization_ref.target_id != self.target_id:
                raise ValueError("authorization reference must match the exact target")
            if self.tool_id is not None and self.authorization_ref.tool_id != self.tool_id:
                raise ValueError("authorization reference must match the exact tool")
            if self.scope_digest is not None and self.authorization_ref.scope_digest != self.scope_digest:
                raise ValueError("authorization reference must match the exact authorized scope")
            if self.decision is PolicyDecisionType.REQUIRE_AUTHORIZATION:
                raise ValueError("REQUIRE_AUTHORIZATION decisions cannot contain an authorization reference")

    def to_dict(self):
        return {"decision_id": self.decision_id, "assessment_id": self.assessment_id, "step_id": self.step_id, "operation_id": self.operation_id,
                "decision": self.decision.value, "reason_code": self.reason_code, "explanation": self.explanation,
                "policy_version": self.policy_version, "timestamp": self.timestamp.isoformat(),
                "authorization_ref": self.authorization_ref.to_dict() if self.authorization_ref else None,
                "target_id": self.target_id, "tool_id": self.tool_id, "scope_digest": self.scope_digest,
                "timeout_enforced": self.timeout_enforced}

    @classmethod
    def from_dict(cls, data):
        expected = {"decision_id", "assessment_id", "step_id", "operation_id", "decision", "reason_code", "explanation", "policy_version", "timestamp", "authorization_ref", "target_id", "tool_id", "scope_digest", "timeout_enforced"}
        legacy = expected - {"target_id", "tool_id", "scope_digest", "timeout_enforced"}
        if not isinstance(data, dict) or set(data) not in (expected, legacy):
            raise ValueError("policy decision data fields do not match the PolicyDecision schema")
        ref_data = data["authorization_ref"]
        if ref_data is not None:
            ref_fields = {"authorization_id", "assessment_id", "step_id", "operation_id", "approved_by", "issued_at", "expires_at", "target_id", "tool_id", "scope_digest"}
            legacy_ref_fields = ref_fields - {"target_id", "tool_id", "scope_digest"}
            if not isinstance(ref_data, dict) or set(ref_data) not in (ref_fields, legacy_ref_fields):
                raise ValueError("authorization reference fields do not match the schema")
            ref_data = dict(ref_data)
            ref_data["issued_at"] = datetime.fromisoformat(ref_data["issued_at"])
            ref_data["expires_at"] = datetime.fromisoformat(ref_data["expires_at"]) if ref_data["expires_at"] else None
            ref_data = AuthorizationReference(**ref_data)
        return cls(data["assessment_id"], data["step_id"], data["operation_id"], PolicyDecisionType(data["decision"]),
                   data["reason_code"], data["explanation"], data["policy_version"], ref_data,
                   data["decision_id"], datetime.fromisoformat(data["timestamp"]), data.get("target_id"),
                   data.get("tool_id"), data.get("scope_digest"), data.get("timeout_enforced", False))
