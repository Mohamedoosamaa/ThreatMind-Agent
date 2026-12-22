"""Shared validation and JSON serialization helpers for agent contracts."""
from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any


MAX_IDENTIFIER_LENGTH = 128
MAX_PLAN_STEPS = 64
MAX_PARAMETER_BYTES = 16 * 1024
MAX_EVENT_PAYLOAD_BYTES = 64 * 1024
MAX_JSON_DEPTH = 8
MAX_STRING_LENGTH = 4096
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_EVENT_TYPE = re.compile(r"^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9_]*)+$")
_SECRET_KEY = re.compile(r"password|passwd|secret|token|authorization|api[_-]?key|private[_-]?key|credential|cookie|raw[_-]?output|raw[_-]?body", re.I)
_SECRET_TEXT = re.compile(r"(?i)(?:bearer\s+[A-Za-z0-9._~+/-]{8,}|(?:password|secret|token|api[_-]?key)\s*[=:]\s*\S+|-----BEGIN [^-]*PRIVATE KEY-----)")
_SCOPE_KEYS = {"target", "targetref", "targetid", "targetscope", "scope", "scoperef", "authorizedscope"}


def validate_identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ValueError(f"{field} must be a valid identifier (1-{MAX_IDENTIFIER_LENGTH} safe characters)")
    return value


def validate_utc_datetime(value: Any, field: str = "timestamp") -> datetime:
    if not isinstance(value, datetime):
        raise TypeError(f"{field} must be a datetime")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field} must be timezone-aware UTC")
    if value.utcoffset().total_seconds() != 0:
        raise ValueError(f"{field} must use UTC")
    return value.astimezone(timezone.utc)


def _validate_json(value: Any, path: str, depth: int) -> Any:
    if depth > MAX_JSON_DEPTH:
        raise ValueError(f"{path} exceeds maximum JSON nesting depth {MAX_JSON_DEPTH}")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{path} contains a non-finite number")
        return value
    if isinstance(value, str):
        if len(value) > MAX_STRING_LENGTH:
            raise ValueError(f"{path} string exceeds {MAX_STRING_LENGTH} characters")
        if _SECRET_TEXT.search(value):
            raise ValueError(f"{path} appears to contain a secret; store a redacted reference instead")
        return value
    if isinstance(value, Mapping):
        frozen = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{path} object keys must be strings")
            if _SECRET_KEY.search(key):
                raise ValueError(f"{path}.{key} is a secret-bearing or raw-output field")
            frozen[key] = _validate_json(item, f"{path}.{key}", depth + 1)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        return tuple(_validate_json(item, f"{path}[{index}]", depth + 1) for index, item in enumerate(value))
    raise TypeError(f"{path} contains a non-JSON-compatible value: {type(value).__name__}")


def freeze_json_object(value: Any, field: str, max_bytes: int) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{field} must be a JSON object")
    frozen = _validate_json(value, field, 0)
    try:
        size = len(json.dumps(thaw_json(frozen), ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field} is not valid JSON data") from exc
    if size > max_bytes:
        raise ValueError(f"{field} exceeds maximum size of {max_bytes} bytes")
    return frozen


def thaw_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [thaw_json(item) for item in value]
    return value


def contains_scope_override(value: Any) -> bool:
    """Find target/scope override keys at any depth in JSON-like parameters."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            normalized = re.sub(r"[-_]", "", key).casefold()
            if normalized in _SCOPE_KEYS or contains_scope_override(item):
                return True
    elif isinstance(value, (list, tuple)):
        return any(contains_scope_override(item) for item in value)
    return False


def json_roundtrip(value: Any) -> Any:
    """Return a detached JSON representation suitable for stable serialization."""
    return json.loads(json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False))
