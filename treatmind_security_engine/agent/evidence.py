"""Bounded immutable evidence records and references for persisted assessments."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from typing import Any, Mapping

from .schemas import MAX_EVENT_PAYLOAD_BYTES, freeze_json_object, thaw_json, validate_identifier, validate_utc_datetime


MAX_EVIDENCE_BYTES = MAX_EVENT_PAYLOAD_BYTES


def canonical_evidence_bytes(payload: Mapping[str, Any]) -> tuple[Mapping[str, Any], bytes]:
    frozen = freeze_json_object(payload, "evidence payload", MAX_EVIDENCE_BYTES)
    encoded = json.dumps(thaw_json(frozen), ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    return frozen, encoded


@dataclass(frozen=True)
class EvidenceReference:
    evidence_id: str
    assessment_id: str
    tool_id: str
    sha256: str
    byte_size: int
    created_at: datetime

    def __post_init__(self):
        validate_identifier(self.evidence_id, "evidence_id")
        validate_identifier(self.assessment_id, "assessment_id")
        validate_identifier(self.tool_id, "tool_id")
        if (not isinstance(self.sha256, str) or len(self.sha256) != 71 or
                not self.sha256.startswith("sha256:") or
                any(character not in "0123456789abcdef" for character in self.sha256[7:])):
            raise ValueError("sha256 must contain a lowercase SHA-256 digest")
        if isinstance(self.byte_size, bool) or not isinstance(self.byte_size, int) or not 0 <= self.byte_size <= MAX_EVIDENCE_BYTES:
            raise ValueError(f"byte_size must be an integer between 0 and {MAX_EVIDENCE_BYTES}")
        object.__setattr__(self, "created_at", validate_utc_datetime(self.created_at, "created_at"))

    def to_dict(self) -> dict[str, Any]:
        return {"evidence_id": self.evidence_id, "assessment_id": self.assessment_id,
                "tool_id": self.tool_id, "sha256": self.sha256,
                "byte_size": self.byte_size, "created_at": self.created_at.isoformat()}


@dataclass(frozen=True)
class EvidenceRecord:
    reference: EvidenceReference
    payload: Mapping[str, Any]

    def __post_init__(self):
        if not isinstance(self.reference, EvidenceReference):
            raise TypeError("reference must be an EvidenceReference")
        frozen, encoded = canonical_evidence_bytes(self.payload)
        expected_digest = "sha256:" + hashlib.sha256(encoded).hexdigest()
        if len(encoded) != self.reference.byte_size or expected_digest != self.reference.sha256:
            raise ValueError("evidence payload does not match its reference digest and size")
        object.__setattr__(self, "payload", frozen)
