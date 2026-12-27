"""Bounded immutable evidence records and references for persisted assessments."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
import math
from typing import Any, Mapping

from .schemas import MAX_EVENT_PAYLOAD_BYTES, MAX_JSON_DEPTH, _SECRET_KEY, _SECRET_TEXT, freeze_json_object, thaw_json, validate_identifier, validate_utc_datetime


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


def redact_secrets(value: Any, *, depth: int = 0, items: int = 200, text: int = 2000) -> Any:
    """A bounded JSON copy without secret-like fields or text. Removed content is marked, not dropped silently."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        if depth >= MAX_JSON_DEPTH - 2:
            return "[nested data omitted]"
        result, removed = {}, 0
        for key, item in list(value.items())[:items]:
            if _SECRET_KEY.search(str(key)):
                removed += 1
            else:
                result[str(key)] = redact_secrets(item, depth=depth + 1, items=items, text=text)
        if removed:
            result["redacted_fields"] = removed
        if len(value) > items:
            result["omitted_fields"] = len(value) - items
        return result
    if isinstance(value, (list, tuple, set, frozenset)):
        if depth >= MAX_JSON_DEPTH - 2:
            return "[nested data omitted]"
        values = list(value)
        result = [redact_secrets(item, depth=depth + 1, items=items, text=text) for item in values[:items]]
        return result + [f"[{len(values) - items} more omitted]"] if len(values) > items else result
    from ..reporting.generator import _sanitize
    rendered = _sanitize(str(getattr(value, "value", value)))
    rendered = rendered if len(rendered) <= text else rendered[:text] + " [truncated]"
    return "[redacted]" if _SECRET_TEXT.search(rendered) else rendered


RAW_PART_BYTES = 45_000             # as JSON; one evidence record may have 64 KiB
RAW_LINE_CHARACTERS = 4000
MAXIMUM_RAW_PARTS = 64


def raw_evidence_parts(item: Mapping[str, str]) -> list[dict[str, Any]]:
    """What a tool wrote, cut into records. ``sha256`` belongs to the complete text; secrets are removed from the parts, which is then stated."""
    from ..core.credentials import redact_text
    text = item["text"]
    clean = redact_text(text)
    for match in {found.group() for found in _SECRET_TEXT.finditer(clean)}:
        clean = clean.replace(match, "[redacted]")
    pieces, size = [[]], 0
    for line in (clean[start:start + RAW_LINE_CHARACTERS] for start in range(0, len(clean), RAW_LINE_CHARACTERS)):
        length = len(json.dumps(line, ensure_ascii=False).encode("utf-8"))
        if pieces[-1] and size + length > RAW_PART_BYTES:
            pieces.append([])
            size = 0
        pieces[-1].append(line)
        size += length
    return [{"record": "raw output", "name": item["name"], "media_type": item["media_type"], "part": number, "parts": len(pieces), "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
             "characters": len(text), "redacted": clean != text, "parts_not_stored": max(0, len(pieces) - MAXIMUM_RAW_PARTS),
             "content": piece} for number, piece in enumerate(pieces[:MAXIMUM_RAW_PARTS], 1)]


def execution_evidence(execution: Any) -> dict[str, Any]:
    """What one completed tool run reported, small and clean enough to persist."""
    base = {"scanner": execution.tool, "status": getattr(execution.status, "value", str(execution.status)),
            "duration_seconds": round(max(0.0, float(execution.duration_seconds)), 3),
            "summary": redact_secrets(execution.message),
            "findings": [{"finding_id": item.finding_id, "title": redact_secrets(item.title),
                          "severity": getattr(item.severity, "value", str(item.severity))} for item in execution.findings[:200]]}
    details = getattr(execution, "details", None) or {}
    for items, text in ((200, 2000), (50, 500), (15, 200), (5, 100)):
        candidate = {**base, "details": redact_secrets(details, items=items, text=text)}
        try:
            canonical_evidence_bytes(candidate)
            return candidate
        except (TypeError, ValueError):
            continue
    base["findings"] = base["findings"][:20]
    return {**base, "details": "Output was too large to store as evidence."}
