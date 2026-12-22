from datetime import datetime, timezone, timedelta

import pytest

from treatmind_security_engine.events.models import AgentEvent, EventSeverity


def event(**kwargs):
    payload = kwargs.pop("payload", {"mode": "deterministic"})
    event_type = kwargs.pop("event_type", "assessment.created")
    return AgentEvent("assessment-1", 0, event_type, "agent.service", payload, **kwargs)


def test_event_serialization_immutability_and_event_types():
    item = event(severity=EventSeverity.INFO)
    assert AgentEvent.from_dict(item.to_dict()) == item
    with pytest.raises(TypeError):
        item.payload["mode"] = "llm"
    with pytest.raises(ValueError, match="event_type"):
        event(event_type="Assessment.Created")


@pytest.mark.parametrize("kwargs", [
    {"sequence": -1}, {"sequence": True}, {"assessment_id": "bad/id"},
])
def test_event_rejects_invalid_sequence_and_identifiers(kwargs):
    fields = {"assessment_id": "assessment-1", "sequence": 0, "event_type": "tool.started", "source_component": "agent.service"}
    fields.update(kwargs)
    with pytest.raises((ValueError, TypeError)):
        AgentEvent(**fields)


def test_event_rejects_naive_non_utc_oversized_and_deep_payloads():
    with pytest.raises(ValueError, match="timezone-aware"):
        event(timestamp=datetime(2026, 1, 1))
    with pytest.raises(ValueError, match="UTC"):
        event(timestamp=datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=1))))
    with pytest.raises(ValueError, match="maximum size"):
        event(payload={f"text-{index}": "x" * 4000 for index in range(20)})
    nested = value = {}
    for _ in range(10):
        child = {}
        value["child"] = child
        value = child
    with pytest.raises(ValueError, match="nesting depth"):
        event(payload=nested)


def test_event_rejects_secrets_raw_output_and_non_json_values():
    with pytest.raises(ValueError, match="secret-bearing"):
        event(payload={"api_key": "do-not-store"})
    with pytest.raises(ValueError, match="secret"):
        event(payload={"message": "Bearer abcdefghijklmnop"})
    with pytest.raises(TypeError, match="non-JSON-compatible"):
        event(payload={"value": object()})


def test_event_nonnegative_sequence_and_numeric_payload_round_trip():
    item = event(payload={"count": 2, "confidence": 0.5, "ok": True, "items": ["a", "b"]})
    assert AgentEvent.from_dict(item.to_dict()) == item


def test_tool_output_event_requires_reference_and_bounds_preview():
    with pytest.raises(ValueError, match="output_ref"):
        event(event_type="tool.output", payload={"text": "arbitrary raw output"})
    with pytest.raises(ValueError, match="512"):
        event(event_type="tool.output", payload={"output_ref": "evidence-1", "preview": "x" * 513})
    item = event(event_type="tool.output", payload={"output_ref": "evidence-1", "preview": "3 packets", "truncated": False})
    assert item.payload["output_ref"] == "evidence-1"
