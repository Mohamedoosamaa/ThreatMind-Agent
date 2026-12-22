from datetime import datetime, timezone

import pytest

from treatmind_security_engine.agent.enums import PlanningMode
from treatmind_security_engine.agent.models import AgentPlan, AgentPlanStep, TargetReference
from treatmind_security_engine.agent.evidence import EvidenceRecord, EvidenceReference
from treatmind_security_engine.agent.runtime import (
    AssessmentLifecycleManager, AssessmentState, EventBus, PersistenceError, SQLiteAssessmentRepository,
)
from treatmind_security_engine.events.models import EventType


def _running_assessment(path):
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    bus = EventBus(repository, recover_on_startup=False)
    lifecycle = AssessmentLifecycleManager(bus)
    target = TargetReference("target-evidence", "network")
    record = lifecycle.create(target, "assessment-evidence")
    lifecycle.transition(record.assessment_id, AssessmentState.VALIDATING)
    lifecycle.transition(record.assessment_id, AssessmentState.PLANNING)
    plan = AgentPlan(
        record.assessment_id,
        "Inspect the authorized target",
        target,
        ("192.0.2.0/24",),
        PlanningMode.DETERMINISTIC,
        (AgentPlanStep("evidence-step", "netaddr", "analyze_range"),),
    )
    bus.save_plan(plan)
    lifecycle.transition(record.assessment_id, AssessmentState.READY)
    lifecycle.start_execution(record.assessment_id, plan)
    return repository, bus, record.assessment_id


def test_evidence_is_immutable_persisted_and_published_by_reference(tmp_path):
    repository, bus, assessment_id = _running_assessment(tmp_path / "evidence.db")
    observed = []
    bus.subscribe(observed.append)
    source = {"summary": "Two hosts observed", "counts": {"hosts": 2}}

    record = bus.collect_evidence(assessment_id, "netaddr", source)
    source["counts"]["hosts"] = 999

    restored = repository.get_evidence(record.reference.evidence_id)
    assert restored.reference == record.reference
    assert restored.payload["counts"]["hosts"] == 2
    assert observed[-1].event_type is EventType.EVIDENCE_COLLECTED
    assert observed[-1].payload["evidence_id"] == record.reference.evidence_id
    assert "summary" not in observed[-1].payload
    with pytest.raises(TypeError):
        restored.payload["counts"]["hosts"] = 10
    repository.close()


def test_invalid_evidence_does_not_publish_or_persist(tmp_path):
    repository, bus, assessment_id = _running_assessment(tmp_path / "invalid-evidence.db")
    observed = []
    bus.subscribe(observed.append)
    start_count = len(repository.events(assessment_id))

    with pytest.raises(ValueError, match="secret-bearing"):
        bus.collect_evidence(assessment_id, "netaddr", {"api_key": "hidden"})
    with pytest.raises(ValueError):
        bus.collect_evidence(assessment_id, "netaddr", {"large": "x" * 65_000})

    assert len(repository.events(assessment_id)) == start_count
    assert not any(event.event_type is EventType.EVIDENCE_COLLECTED for event in observed)
    repository.close()


def test_evidence_row_rolls_back_when_reference_event_cannot_be_persisted(tmp_path):
    repository, bus, assessment_id = _running_assessment(tmp_path / "rollback-evidence.db")
    with repository._lock:
        repository._connection.execute(
            "CREATE TRIGGER reject_evidence_event BEFORE INSERT ON events "
            "WHEN NEW.event_type='evidence.collected' BEGIN SELECT RAISE(ABORT,'injected failure'); END"
        )
    start_count = len(repository.events(assessment_id))

    with pytest.raises(PersistenceError):
        bus.collect_evidence(assessment_id, "netaddr", {"summary": "synthetic"})

    assert repository._connection.execute("SELECT count(*) FROM evidence").fetchone()[0] == 0
    assert len(repository.events(assessment_id)) == start_count
    repository.close()


def test_evidence_read_detects_persisted_payload_tampering(tmp_path):
    repository, bus, assessment_id = _running_assessment(tmp_path / "tampered-evidence.db")
    evidence = bus.collect_evidence(assessment_id, "netaddr", {"summary": "synthetic"})
    with repository._lock:
        repository._connection.execute(
            "UPDATE evidence SET payload_json=? WHERE evidence_id=?",
            ('{"summary":"changed"}', evidence.reference.evidence_id),
        )
    with pytest.raises(PersistenceError, match="integrity"):
        repository.get_evidence(evidence.reference.evidence_id)
    repository.close()


def test_evidence_record_rejects_payload_reference_digest_mismatch():
    reference = EvidenceReference("evidence-mismatch", "assessment-mismatch", "netaddr",
                                  "sha256:" + "0" * 64, 12,
                                  datetime.now(timezone.utc))
    with pytest.raises(ValueError, match="does not match"):
        EvidenceRecord(reference, {"summary": "different"})
