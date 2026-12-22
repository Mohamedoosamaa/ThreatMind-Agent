"""Phase 26: INTERRUPTED recovery (P1-04) and versioned SQLite migrations (P2-06)."""
from __future__ import annotations

import sqlite3

import pytest

import treatmind_security_engine.agent.runtime as runtime_module
from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.runtime import (
    SCHEMA_VERSION, TERMINAL_STATES, AgentRuntime, AssessmentLifecycleManager, AssessmentState, EventBus,
    InvalidTransitionError, LifecycleError, PersistenceError, SQLiteAssessmentRepository,
)
from treatmind_security_engine.agent.web_dashboard import SQLiteAssessmentReader
from treatmind_security_engine.core.result import AssessmentResult
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.events.models import EventType
from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability, ToolAvailabilityState
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import NetworkTarget


class Inspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN, reason="synthetic")


class CountingEngine(SecurityEngine):
    def __init__(self):
        self.calls = 0

    def run_assessment(self, target, scope=None, scanners=None):
        self.calls += 1
        return AssessmentResult(target.target_id, list(target.authorized_scope))


def open_repo(path):
    return SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)


def lifecycle_for(repository):
    return AssessmentLifecycleManager(EventBus(repository))


def to_running(lifecycle, assessment_id):
    lifecycle.create(TargetReference("target-" + assessment_id, "network"), assessment_id)
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING):
        lifecycle.transition(assessment_id, state)


# --------------------------------------------------------------------------- recovery

def test_active_assessment_is_recovered_as_interrupted(tmp_path):
    database = tmp_path / "active.db"
    owner = open_repo(database)
    lifecycle = lifecycle_for(owner)
    lifecycle.create(TargetReference("target-a", "network"), "assessment-ready")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY):
        lifecycle.transition("assessment-ready", state)
    owner.close()

    recovered = open_repo(database)
    EventBus(recovered)  # the event bus runs crash recovery when a runtime starts
    record = recovered.get_assessment("assessment-ready")
    assert record.state is AssessmentState.INTERRUPTED and record.state in TERMINAL_STATES
    assert record.interrupted is True and record.failure_code == "process_interrupted"
    last = EventBus(recovered).replay("assessment-ready")[-1]
    assert last.event_type is EventType.ASSESSMENT_INTERRUPTED
    assert last.payload["previous_state"] == "READY" and tuple(last.payload["uncertain_steps"]) == ()
    assert last.payload["automatic_retry"] is False
    recovered.close()


def test_unfinished_tool_execution_is_marked_uncertain_and_finished_steps_are_not(tmp_path):
    database = tmp_path / "unfinished.db"
    owner = open_repo(database)
    lifecycle = lifecycle_for(owner)
    to_running(lifecycle, "assessment-run")
    assert lifecycle.begin_step("assessment-run", "step-001", "netaddr", "analyze_network_range")
    lifecycle.event_bus.emit("assessment-run", EventType.TOOL_COMPLETED,
                             {"step_id": "step-001", "status": "COMPLETED"}, tool_id="netaddr")
    lifecycle.end_step("assessment-run")
    assert lifecycle.begin_step("assessment-run", "step-002", "dpkt", "parse_capture")
    owner.close()  # the process "stops" while step-002 is running

    recovered = open_repo(database)
    events = EventBus(recovered).replay("assessment-run")  # recovery runs on EventBus start
    interrupted_steps = [event for event in events if event.event_type is EventType.TOOL_INTERRUPTED]
    assert len(interrupted_steps) == 1
    step = interrupted_steps[0]
    assert step.tool_id == "dpkt" and step.payload["step_id"] == "step-002"
    assert step.payload["outcome_certainty"] == "uncertain" and step.payload["automatic_retry"] is False
    assert step.payload["recovery"] == "operator_review_required"
    final = events[-1]
    assert final.event_type is EventType.ASSESSMENT_INTERRUPTED
    assert final.payload["previous_state"] == "RUNNING" and tuple(final.payload["uncertain_steps"]) == ("step-002",)
    assert recovered.get_assessment("assessment-run").state is AssessmentState.INTERRUPTED
    recovered.close()


def test_interrupted_assessment_is_never_executed_again_and_recovery_is_idempotent(tmp_path):
    database = tmp_path / "nodup.db"
    owner = open_repo(database)
    registry = build_default_tool_registry(Inspector())
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    runtime = AgentRuntime(lifecycle_for(owner), DeterministicPlanner(registry),
                           EngineAdapter(registry, CountingEngine()))
    prepared = runtime.prepare(target, "Analyze", "assessment-nodup")
    owner.close()

    engine = CountingEngine()
    recovered = open_repo(database)
    runtime = AgentRuntime(lifecycle_for(recovered), DeterministicPlanner(registry), EngineAdapter(registry, engine))
    assert recovered.get_assessment("assessment-nodup").state is AssessmentState.INTERRUPTED
    with pytest.raises(InvalidTransitionError):
        runtime.execute("assessment-nodup", target, prepared.plan)
    with pytest.raises(LifecycleError):
        runtime.lifecycle.transition("assessment-nodup", AssessmentState.RUNNING)
    assert engine.calls == 0
    before = len(EventBus(recovered).replay("assessment-nodup"))
    assert recovered.recover_interrupted() == ()
    assert len(EventBus(recovered).replay("assessment-nodup")) == before
    recovered.close()


def test_dashboard_reader_lists_and_filters_interrupted_assessments(tmp_path):
    database = tmp_path / "reader.db"
    owner = open_repo(database)
    to_running(lifecycle_for(owner), "assessment-view")
    owner.close()
    recovering = open_repo(database)
    EventBus(recovering)
    recovering.close()
    reader = SQLiteAssessmentReader(database, local_filesystem_confirmed=True)
    try:
        page = reader.list_assessments_page(state=AssessmentState.INTERRUPTED)
        assert [record.assessment_id for record in page.records] == ["assessment-view"]
        assert reader.schema_version == SCHEMA_VERSION
    finally:
        reader.close()


# --------------------------------------------------------------------------- migrations

LEGACY_SCHEMA = """
CREATE TABLE assessments (assessment_id TEXT PRIMARY KEY, state TEXT NOT NULL, target_id TEXT NOT NULL,
    target_type TEXT NOT NULL, plan_id TEXT, current_step TEXT, created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL, started_at TEXT, ended_at TEXT, failure_code TEXT, failure_message TEXT,
    interrupted INTEGER NOT NULL DEFAULT 0 CHECK (interrupted IN (0,1)));
CREATE TABLE plans (assessment_id TEXT PRIMARY KEY REFERENCES assessments(assessment_id),
    plan_id TEXT NOT NULL UNIQUE, fingerprint TEXT NOT NULL, plan_json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE events (event_id TEXT PRIMARY KEY, assessment_id TEXT NOT NULL REFERENCES assessments(assessment_id),
    sequence INTEGER NOT NULL CHECK (sequence >= 0), timestamp TEXT NOT NULL, event_type TEXT NOT NULL,
    source_component TEXT NOT NULL, tool_id TEXT, severity TEXT, event_json TEXT NOT NULL,
    UNIQUE (assessment_id, sequence));
INSERT INTO assessments VALUES ('assessment-legacy','COMPLETED','target-1','network',NULL,NULL,
    '2026-01-01T00:00:00+00:00','2026-01-01T00:05:00+00:00',NULL,'2026-01-01T00:05:00+00:00',NULL,NULL,0);
INSERT INTO assessments VALUES ('assessment-old-failed','FAILED','target-2','network',NULL,NULL,
    '2026-01-02T00:00:00+00:00','2026-01-02T00:05:00+00:00',NULL,'2026-01-02T00:05:00+00:00',
    'process_interrupted','legacy interruption',1);
"""


def make_legacy(path):
    connection = sqlite3.connect(path)
    connection.executescript(LEGACY_SCHEMA)
    connection.commit()
    connection.close()


def snapshot(path, table):
    connection = sqlite3.connect(path)
    try:
        return connection.execute(f"SELECT assessment_id,state,failure_code,interrupted FROM {table} "
                                  "ORDER BY assessment_id").fetchall()
    finally:
        connection.close()


def inspect_db(path):
    connection = sqlite3.connect(path)
    try:
        return {
            "version": connection.execute("PRAGMA user_version").fetchone()[0],
            "integrity": connection.execute("PRAGMA integrity_check").fetchone()[0],
            "foreign_keys": connection.execute("PRAGMA foreign_key_check").fetchall(),
            "migrations": connection.execute("SELECT version,name FROM schema_migrations ORDER BY version").fetchall(),
            "columns": {row[1] for row in connection.execute("PRAGMA table_info(assessments)")},
            "indexes": {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='index'")},
        }
    finally:
        connection.close()


def test_migration_from_unversioned_legacy_schema_preserves_data(tmp_path):
    database = tmp_path / "legacy.db"
    make_legacy(database)
    before = snapshot(database, "assessments")
    repository = open_repo(database)
    assert repository.schema_version() == SCHEMA_VERSION
    # Historical rows are preserved exactly; legacy FAILED+interrupted rows are not rewritten.
    assert repository.get_assessment("assessment-old-failed").state is AssessmentState.FAILED
    repository.close()
    after = snapshot(database, "assessments")
    assert after == before
    state = inspect_db(database)
    assert state["version"] == SCHEMA_VERSION and state["integrity"] == "ok" and state["foreign_keys"] == []
    assert state["migrations"] == [(1, "base_schema"), (2, "assessment_state_index")]
    assert "owner_id" in state["columns"] and "assessments_state" in state["indexes"]


def test_repeated_migration_runs_are_idempotent(tmp_path):
    database = tmp_path / "repeat.db"
    for _ in range(3):
        repository = open_repo(database)
        lifecycle_for(repository).create(TargetReference("target-r", "network")) if _ == 0 else None
        repository.close()
    state = inspect_db(database)
    assert state["version"] == SCHEMA_VERSION and len(state["migrations"]) == SCHEMA_VERSION
    assert state["integrity"] == "ok"


def test_interrupted_migration_rolls_back_completely_and_reapplies(tmp_path, monkeypatch):
    database = tmp_path / "interrupted-migration.db"
    open_repo(database).close()
    before = inspect_db(database)

    def broken(connection):
        connection.execute("CREATE TABLE partial_migration (x INTEGER)")
        connection.execute("ALTER TABLE assessments ADD COLUMN partial_column TEXT")
        raise RuntimeError("process stopped mid-migration")

    def fixed(connection):
        connection.execute("CREATE TABLE partial_migration (x INTEGER)")
        connection.execute("ALTER TABLE assessments ADD COLUMN partial_column TEXT")

    monkeypatch.setattr(runtime_module, "SCHEMA_VERSION", 3)
    monkeypatch.setattr(runtime_module, "MIGRATIONS", runtime_module.MIGRATIONS + ((3, "future", broken),))
    with pytest.raises(RuntimeError, match="mid-migration"):
        open_repo(database)
    after_failure = inspect_db(database)
    assert after_failure["version"] == before["version"] == 2
    assert after_failure["columns"] == before["columns"] and after_failure["integrity"] == "ok"
    connection = sqlite3.connect(database)
    assert connection.execute("SELECT name FROM sqlite_master WHERE name='partial_migration'").fetchone() is None
    connection.close()

    monkeypatch.setattr(runtime_module, "MIGRATIONS", runtime_module.MIGRATIONS[:2] + ((3, "future", fixed),))
    open_repo(database).close()
    final = inspect_db(database)
    assert final["version"] == 3 and "partial_column" in final["columns"]


def test_newer_schema_is_refused_by_runtime_and_dashboard(tmp_path):
    database = tmp_path / "newer.db"
    open_repo(database).close()
    connection = sqlite3.connect(database)
    connection.execute(f"PRAGMA user_version={SCHEMA_VERSION + 7}")
    connection.commit()
    connection.close()
    with pytest.raises(PersistenceError, match="newer than the supported"):
        open_repo(database)
    with pytest.raises(ValueError, match="newer"):
        SQLiteAssessmentReader(database, local_filesystem_confirmed=True)
