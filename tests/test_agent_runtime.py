from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import subprocess
import sys
from threading import Event, Thread

import pytest

from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.models import AgentPlan, AgentPlanStep, TargetReference
from treatmind_security_engine.agent.enums import PlanningMode
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.runtime import (
    AgentRuntime, AssessmentLifecycleManager, AssessmentState, EventBus,
    InvalidTransitionError, LifecycleError, PersistenceError, SQLiteAssessmentRepository,
)
from treatmind_security_engine.agent import runtime as runtime_module
from treatmind_security_engine.core.result import AssessmentResult, ExecutionStatus, ToolExecution
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.events.models import EventType
from treatmind_security_engine.policy.engine import AssessmentContext
from treatmind_security_engine.registry.models import (
    OperationalReadiness, ToolAvailability, ToolAvailabilityState,
)
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.registry.defaults import trusted_execution_binding
from treatmind_security_engine.targets import NetworkTarget


class AvailableInspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN)


class RecordingEngine(SecurityEngine):
    def __init__(self, result=None):
        self.calls = []
        self.result = result or AssessmentResult("target-1", ["192.0.2.0/24"], [ToolExecution("netaddr", ExecutionStatus.COMPLETED)])

    def run_assessment(self, target, scope=None, scanners=None):
        self.calls.append((target, scope, scanners))
        return self.result


def setup_runtime(path, engine=None):
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    bus = EventBus(repository)
    lifecycle = AssessmentLifecycleManager(bus)
    registry = build_default_tool_registry(AvailableInspector())
    planner = DeterministicPlanner(registry)
    adapter = EngineAdapter(registry, engine or RecordingEngine())
    return repository, bus, lifecycle, AgentRuntime(lifecycle, planner, adapter)


def prepare_two_step_assessment(runtime, lifecycle, repository):
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    record = lifecycle.create(TargetReference(target.target_id, target.target_type), "assessment-two")
    lifecycle.transition(record.assessment_id, AssessmentState.VALIDATING)
    target.validate()
    lifecycle.transition(record.assessment_id, AssessmentState.PLANNING)
    plan = AgentPlan(record.assessment_id, "Analyze the authorized range",
                     TargetReference(target.target_id, target.target_type), tuple(target.authorized_scope),
                     runtime.planner.plan(AssessmentContext(record.assessment_id, target,
                                                             tuple(target.authorized_scope)), "Analyze").plan.planning_mode,
                     (AgentPlanStep("step-one", "netaddr", "analyze_range", execution_order=0),
                      AgentPlanStep("step-two", "netaddr", "analyze_range", dependencies=("step-one",), execution_order=1)))
    bus = lifecycle.event_bus
    bus.save_plan(plan)
    lifecycle.transition(record.assessment_id, AssessmentState.READY)
    return target, plan


def test_lifecycle_transitions_timestamps_and_invalid_transition(tmp_path):
    repository, bus, lifecycle, _ = setup_runtime(tmp_path / "life.db")
    record = lifecycle.create(TargetReference("target-1", "network"), "assessment-life")
    with pytest.raises(InvalidTransitionError):
        lifecycle.transition(record.assessment_id, AssessmentState.READY)
    lifecycle.transition(record.assessment_id, AssessmentState.VALIDATING)
    lifecycle.transition(record.assessment_id, AssessmentState.PLANNING)
    lifecycle.transition(record.assessment_id, AssessmentState.READY)
    running = lifecycle.transition(record.assessment_id, AssessmentState.RUNNING)
    done = lifecycle.transition(record.assessment_id, AssessmentState.COMPLETED)
    assert running.started_at is not None
    assert done.ended_at is not None
    assert done.state is AssessmentState.COMPLETED
    assert [event.event_type for event in bus.replay(record.assessment_id)] == [
        EventType.ASSESSMENT_CREATED, EventType.ASSESSMENT_VALIDATING,
        EventType.ASSESSMENT_PLANNING, EventType.ASSESSMENT_READY,
        EventType.ASSESSMENT_STARTED, EventType.ASSESSMENT_COMPLETED]
    repository.close()


def test_assessment_ids_are_unique_and_independent_assessments_can_be_created_concurrently(tmp_path):
    repository, _, lifecycle, _ = setup_runtime(tmp_path / "concurrent.db")
    lifecycle.create(TargetReference("target-1", "network"), "assessment-same")
    with pytest.raises(PersistenceError):
        lifecycle.create(TargetReference("target-2", "network"), "assessment-same")
    with ThreadPoolExecutor(max_workers=8) as pool:
        records = tuple(pool.map(lambda index: lifecycle.create(
            TargetReference(f"target-{index}", "network"), f"assessment-{index}"), range(10)))
    assert len({record.assessment_id for record in records}) == 10
    assert len(repository.list_assessments()) == 11
    repository.close()


def test_event_persists_before_publish_subscriber_failures_are_isolated_and_replay_is_ordered(tmp_path):
    repository, bus, lifecycle, _ = setup_runtime(tmp_path / "events.db")
    record = lifecycle.create(TargetReference("target-1", "network"), "assessment-events")
    observed = []

    def subscriber(event):
        persisted = repository.events(event.assessment_id)
        assert persisted[-1].event_id == event.event_id
        observed.append(event.sequence)
        if event.event_type is EventType.TOOL_PROGRESS:
            raise RuntimeError("subscriber failure")

    bus.subscribe(subscriber)
    with ThreadPoolExecutor(max_workers=5) as pool:
        tuple(pool.map(lambda n: bus.emit(record.assessment_id, EventType.TOOL_PROGRESS,
                                          {"step_index": n}), range(12)))
    persisted = bus.replay(record.assessment_id)
    sequences = [event.sequence for event in persisted]
    assert sequences == list(range(len(sequences)))
    assert observed == sorted(observed)
    assert len(bus.subscriber_errors) == 12
    assert [event.sequence for event in bus.replay(record.assessment_id, 5)] == list(range(5, len(sequences)))
    repository.close()


def test_persistence_failure_rolls_back_and_does_not_publish(tmp_path):
    repository, bus, lifecycle, _ = setup_runtime(tmp_path / "rollback.db")
    record = lifecycle.create(TargetReference("target-1", "network"), "assessment-rollback")
    called = []
    bus.subscribe(called.append)
    repository._connection.execute("CREATE TRIGGER reject_progress BEFORE INSERT ON events "
                                   "WHEN NEW.event_type='tool.progress' BEGIN SELECT RAISE(ABORT,'blocked'); END")
    with pytest.raises(PersistenceError):
        bus.emit(record.assessment_id, EventType.TOOL_PROGRESS, {"step_index": 1})
    assert called == []
    assert len(repository.events(record.assessment_id)) == 1
    repository._connection.execute("DROP TRIGGER reject_progress")
    event = bus.emit(record.assessment_id, EventType.TOOL_STARTED, {"step_id": "step-1"}, tool_id="netaddr")
    assert event.sequence == 1
    repository.close()


def test_plan_and_events_survive_restart_and_active_assessments_are_marked_interrupted(tmp_path):
    database = tmp_path / "recovery.db"
    repository, bus, lifecycle, _ = setup_runtime(database)
    active = lifecycle.create(TargetReference("target-active", "network"), "assessment-active")
    lifecycle.transition(active.assessment_id, AssessmentState.VALIDATING)
    completed = lifecycle.create(TargetReference("target-complete", "network"), "assessment-complete")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING, AssessmentState.COMPLETED):
        lifecycle.transition(completed.assessment_id, state)
    old_events = bus.replay(active.assessment_id)
    repository.close()

    reopened = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    replaying_bus = EventBus(reopened)
    interrupted = reopened.get_assessment(active.assessment_id)
    # Phase 26 (P1-04): recovery uses the distinct terminal INTERRUPTED state.
    assert interrupted.state is AssessmentState.INTERRUPTED
    assert interrupted.interrupted is True
    assert interrupted.failure_code == "process_interrupted"
    assert reopened.get_assessment(completed.assessment_id).state is AssessmentState.COMPLETED
    events = replaying_bus.replay(active.assessment_id)
    assert events[:len(old_events)] == old_events
    assert events[-1].event_type is EventType.ASSESSMENT_INTERRUPTED
    assert events[-1].payload["previous_state"] == "VALIDATING"
    reopened.close()


@pytest.mark.parametrize("change", ["target", "scope", "tool_selection", "execution_config"])
def test_runtime_rejects_modified_plan_before_running_or_scanner_invocation(tmp_path, change):
    engine = RecordingEngine()
    repository, _, _, runtime = setup_runtime(tmp_path / f"modified-{change}.db", engine)
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    prepared = runtime.prepare(target, "Analyze authorized range")
    plan = prepared.plan
    if change == "target":
        altered = replace(plan, target_ref=TargetReference("target-other", "network"))
    elif change == "scope":
        altered = replace(plan, authorized_scope_ref=("198.51.100.0/24",))
    elif change == "tool_selection":
        changed_step = replace(plan.steps[0], tool_id="requests", operation_id="inspect_http")
        altered = replace(plan, steps=(changed_step, *plan.steps[1:]))
    else:
        changed_step = replace(plan.steps[0], timeout_seconds=plan.steps[0].timeout_seconds + 1)
        altered = replace(plan, steps=(changed_step, *plan.steps[1:]))
    with pytest.raises(ValueError):
        runtime.execute(prepared.record.assessment_id, target, altered)
    assert repository.get_assessment(prepared.record.assessment_id).state is AssessmentState.READY
    assert engine.calls == []
    repository.close()


@pytest.mark.parametrize("event_type", [EventType.ASSESSMENT_STARTED, EventType.TOOL_STARTED])
def test_event_subscriber_mutation_cannot_change_plan_bound_execution_snapshot(tmp_path, event_type):
    engine = RecordingEngine()
    repository, bus, _, runtime = setup_runtime(tmp_path / f"snapshot-{event_type.value}.db", engine)
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    target.scanner_options = {"nested": {"values": ["original"]}}
    prepared = runtime.prepare(target, "Analyze authorized range")

    def mutate_original(event):
        if event.event_type is event_type:
            target.identifier = "198.51.100.8"
            target.authorized_scope[:] = ["198.51.100.0/24"]
            target.scanner_options["nested"]["values"].append("subscriber-change")

    bus.subscribe(mutate_original)
    result = runtime.execute(prepared.record.assessment_id, target, prepared.plan)
    assert result.record.state is AssessmentState.COMPLETED
    assert engine.calls
    assert all(call[0].identifier == "192.0.2.8" for call in engine.calls)
    assert all(tuple(call[0].authorized_scope) == prepared.plan.authorized_scope_ref for call in engine.calls)
    assert all(call[0].scanner_options["nested"]["values"] == ["original"] for call in engine.calls)
    expected_scanners = tuple((trusted_execution_binding(step.tool_id).scanner_id,) for step in prepared.plan.steps)
    assert tuple(call[2] for call in engine.calls) == expected_scanners
    assert target.identifier == "198.51.100.8"
    repository.close()


def test_close_waits_for_active_execution_and_blocks_new_work_until_owner_release(tmp_path):
    entered, release = Event(), Event()

    class BlockingRecordingEngine(RecordingEngine):
        def run_assessment(self, target, scope=None, scanners=None):
            self.calls.append((target, scope, scanners))
            entered.set()
            assert release.wait(5)
            return self.result

    engine = BlockingRecordingEngine()
    repository, _, lifecycle, runtime = setup_runtime(tmp_path / "close-active.db", engine)
    target, plan = prepare_two_step_assessment(runtime, lifecycle, repository)
    outcomes, close_errors = [], []
    executor = Thread(target=lambda: outcomes.append(runtime.execute("assessment-two", target, plan)))
    executor.start()
    assert entered.wait(5)
    with pytest.raises(InvalidTransitionError):
        runtime.execute("assessment-two", target, plan)
    assert len(engine.calls) == 1

    close_started = Event()
    def close_runtime():
        close_started.set()
        try:
            runtime.close()
        except Exception as exc:
            close_errors.append(exc)
    closer_one = Thread(target=close_runtime)
    closer_two = Thread(target=close_runtime)
    closer_one.start()
    close_started.wait(2)
    for _ in range(1000):
        if repository._closing:
            break
        Event().wait(0.001)
    assert repository._closing is True
    closer_two.start()
    with pytest.raises(LifecycleError, match="shutting down"):
        runtime.execute("assessment-two", target, plan)

    # Force lease expiry: the still-held OS lock must keep recovery unresolved.
    repository._connection.execute("UPDATE runtime_leases SET lease_expires_at=? WHERE owner_id=?",
                                   ("2000-01-01T00:00:00+00:00", repository.runtime_id))
    contender = SQLiteAssessmentRepository(repository.database, local_filesystem_confirmed=True)
    EventBus(contender)
    assert contender.get_assessment("assessment-two").state is AssessmentState.RUNNING
    assert "assessment-two" in contender.unresolved_recoveries

    release.set()
    executor.join(5)
    closer_one.join(5)
    closer_two.join(5)
    assert not executor.is_alive() and not closer_one.is_alive() and not closer_two.is_alive()
    assert not close_errors
    assert outcomes[0].record.state is AssessmentState.COMPLETED
    assert contender.get_assessment("assessment-two").state is AssessmentState.COMPLETED
    contender.close()


def test_close_releases_lock_and_closes_connection_even_when_lease_update_fails(tmp_path):
    repository = SQLiteAssessmentRepository(tmp_path / "close-failure.db", local_filesystem_confirmed=True)
    owner_lock = repository._lease_lock
    repository._connection.execute(
        "CREATE TRIGGER reject_lease_release BEFORE UPDATE OF lease_expires_at ON runtime_leases "
        "BEGIN SELECT RAISE(ABORT,'blocked'); END")
    with pytest.raises(PersistenceError, match="lease cleanup"):
        repository.close()
    assert owner_lock is not None and not owner_lock.acquired
    assert repository._closed is True
    repository.close()  # Concurrent/ repeated cleanup is idempotent after the failure.


def test_inconsistent_valid_owner_mapping_is_preserved_as_unresolved(tmp_path):
    database = tmp_path / "owner-corruption.db"
    first, _, lifecycle, _ = setup_runtime(database)
    record = lifecycle.create(TargetReference("target-first", "network"), "assessment-first-owner")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING):
        lifecycle.transition(record.assessment_id, state)
    second = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    second_owner = second.runtime_id
    second.close()
    first._connection.execute("UPDATE assessment_owners SET owner_id=? WHERE assessment_id=?",
                              (second_owner, record.assessment_id))
    recovering = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    EventBus(recovering)
    assert recovering.get_assessment(record.assessment_id).state is AssessmentState.RUNNING
    assert record.assessment_id in recovering.unresolved_recoveries
    with pytest.raises(LifecycleError, match="owned by another runtime"):
        lifecycle.transition(record.assessment_id, AssessmentState.FAILED)
    recovering.close()
    first.close()


def test_local_filesystem_requirement_fails_closed_when_detection_is_unknown(tmp_path, monkeypatch):
    monkeypatch.setattr(runtime_module, "_filesystem_kind", lambda _path: None)
    with pytest.raises(PersistenceError, match="verified local filesystem"):
        SQLiteAssessmentRepository(tmp_path / "unverified.db")
    monkeypatch.setattr(runtime_module, "_filesystem_kind", lambda _path: "remote")
    with pytest.raises(PersistenceError, match="verified local filesystem"):
        SQLiteAssessmentRepository(tmp_path / "known-remote.db", local_filesystem_confirmed=True)
    monkeypatch.setattr(runtime_module, "_filesystem_kind", lambda _path: None)
    repository = SQLiteAssessmentRepository(tmp_path / "explicit-local.db", local_filesystem_confirmed=True)
    repository.close()


def test_sqlite_initialization_fails_when_wal_mode_is_not_effective(monkeypatch, tmp_path):
    class Cursor:
        def fetchone(self):
            return ("delete",)

    class Connection:
        row_factory = None
        closed = False
        def execute(self, _sql):
            return Cursor()
        def close(self):
            self.closed = True

    connection = Connection()
    monkeypatch.setattr(runtime_module.sqlite3, "connect", lambda *args, **kwargs: connection)
    with pytest.raises(PersistenceError, match="WAL journal mode"):
        SQLiteAssessmentRepository(tmp_path / "journal-mode.db", local_filesystem_confirmed=True)
    assert connection.closed is True


def test_sqlite_initialization_closes_connection_when_wal_configuration_raises(monkeypatch, tmp_path):
    class Connection:
        row_factory = None
        closed = False
        def execute(self, sql):
            if sql == "PRAGMA journal_mode=WAL":
                raise sqlite3.OperationalError("journal mode unavailable")
        def close(self):
            self.closed = True

    connection = Connection()
    monkeypatch.setattr(runtime_module.sqlite3, "connect", lambda *args, **kwargs: connection)
    with pytest.raises(PersistenceError, match="could not initialize"):
        SQLiteAssessmentRepository(tmp_path / "journal-error.db", local_filesystem_confirmed=True)
    assert connection.closed is True


def test_second_runtime_does_not_recover_an_active_owner_even_after_lease_expiry(tmp_path):
    database = tmp_path / "two-runtimes.db"
    owner, _, lifecycle, _ = setup_runtime(database)
    record = lifecycle.create(TargetReference("target-owner", "network"), "assessment-owner")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING):
        lifecycle.transition(record.assessment_id, state)
    # Expiry alone is insufficient evidence while the original runtime holds its OS lock.
    owner._connection.execute("UPDATE runtime_leases SET lease_expires_at=? WHERE owner_id=?",
                              ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(), owner.runtime_id))
    second = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        renew = pool.submit(owner.renew_lease)
        recover = pool.submit(second.recover_interrupted)
        renew.result()
        recover.result()
    owner._connection.execute("UPDATE runtime_leases SET lease_expires_at=? WHERE owner_id=?",
                              ((datetime.now(timezone.utc) - timedelta(days=1)).isoformat(), owner.runtime_id))
    second_bus = EventBus(second)
    assert second.get_assessment(record.assessment_id).state is AssessmentState.RUNNING
    assert record.assessment_id in second.unresolved_recoveries
    assert second_bus.replay(record.assessment_id)[-1].event_type is EventType.ASSESSMENT_STARTED
    with pytest.raises(LifecycleError, match="owned by another runtime"):
        second.transition(record.assessment_id, AssessmentState.FAILED)
    second.close()
    owner.close()


def test_separate_process_owner_is_not_recovered_by_second_process(tmp_path):
    database = tmp_path / "process-owner.db"
    script = "\n".join((
        "import sys",
        "from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository",
        "from treatmind_security_engine.agent.models import TargetReference",
        "repository = SQLiteAssessmentRepository(sys.argv[1], local_filesystem_confirmed=True)",
        "lifecycle = AssessmentLifecycleManager(EventBus(repository))",
        "record = lifecycle.create(TargetReference('target-process', 'network'), 'assessment-process')",
        "for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY, AssessmentState.RUNNING): lifecycle.transition(record.assessment_id, state)",
        "repository._connection.execute('UPDATE runtime_leases SET lease_expires_at=? WHERE owner_id=?', ('2000-01-01T00:00:00+00:00', repository.runtime_id))",
        "print('owner-ready', flush=True)",
        "sys.stdin.readline()",
        "repository.close()",
    ))
    process = subprocess.Popen([sys.executable, "-c", script, str(database)], cwd=Path(__file__).resolve().parents[1],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert process.stdout.readline().strip() == "owner-ready"
        second = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
        bus = EventBus(second)
        assert second.get_assessment("assessment-process").state is AssessmentState.RUNNING
        assert "assessment-process" in second.unresolved_recoveries
        assert bus.replay("assessment-process")[-1].event_type is EventType.ASSESSMENT_STARTED
        second.close()
    finally:
        if process.stdin and not process.stdin.closed:
            process.stdin.write("\n")
            process.stdin.flush()
            process.stdin.close()
        process.wait(timeout=10)
    assert process.returncode == 0, process.stderr.read() if process.stderr else "owner process failed"


def test_crashed_owner_is_recovered_only_after_lease_expiry(tmp_path):
    database = tmp_path / "crashed-owner.db"
    script = "\n".join((
        "import sys",
        "from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository",
        "from treatmind_security_engine.agent.models import TargetReference",
        "repository = SQLiteAssessmentRepository(sys.argv[1], lease_seconds=5, heartbeat_interval_seconds=0.1, local_filesystem_confirmed=True)",
        "lifecycle = AssessmentLifecycleManager(EventBus(repository))",
        "record = lifecycle.create(TargetReference('target-crashed', 'network'), 'assessment-crashed')",
        "for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY, AssessmentState.RUNNING): lifecycle.transition(record.assessment_id, state)",
        "repository._lease_stop.set(); repository._lease_thread.join()",
        "repository._connection.close()",
        "print('owner-running', flush=True)",
        "import os; os._exit(0)",
    ))
    process = subprocess.Popen([sys.executable, "-c", script, str(database)], cwd=Path(__file__).resolve().parents[1],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert process.stdout.readline().strip() == "owner-running"
        process.wait(timeout=10)
        early = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
        EventBus(early)
        assert early.get_assessment("assessment-crashed").state is AssessmentState.RUNNING
        early.close()
        Event().wait(5.1)
        recovered = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
        bus = EventBus(recovered)
        assert recovered.get_assessment("assessment-crashed").state is AssessmentState.INTERRUPTED
        assert bus.replay("assessment-crashed")[-1].event_type is EventType.ASSESSMENT_INTERRUPTED
        recovered.close()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)


def test_expired_released_owner_is_recovered_without_scanner_restart(tmp_path):
    database = tmp_path / "released-owner.db"
    owner, _, lifecycle, _ = setup_runtime(database)
    record = lifecycle.create(TargetReference("target-owner", "network"), "assessment-expired")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING):
        lifecycle.transition(record.assessment_id, state)
    owner.close()
    recovered = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    bus = EventBus(recovered)
    result = recovered.get_assessment(record.assessment_id)
    assert result.state is AssessmentState.INTERRUPTED
    assert result.interrupted is True
    assert result.failure_code == "process_interrupted"
    assert [event.event_type for event in bus.replay(record.assessment_id)].count(EventType.ASSESSMENT_STARTED) == 1
    assert bus.replay(record.assessment_id)[-1].event_type is EventType.ASSESSMENT_INTERRUPTED
    recovered.close()


def test_concurrent_recovery_attempts_persist_only_one_interruption_event(tmp_path):
    database = tmp_path / "concurrent-recovery.db"
    owner, _, lifecycle, _ = setup_runtime(database)
    record = lifecycle.create(TargetReference("target-owner", "network"), "assessment-recovery-race")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING):
        lifecycle.transition(record.assessment_id, state)
    owner.close()
    first = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    second = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        buses = tuple(pool.map(EventBus, (first, second)))
    events = first.events(record.assessment_id)
    assert first.get_assessment(record.assessment_id).state is AssessmentState.INTERRUPTED
    assert len([event for event in events if event.event_type is EventType.ASSESSMENT_INTERRUPTED]) == 1
    first.close()
    second.close()


def test_runtime_lease_renews_and_is_released_on_close(tmp_path):
    database = tmp_path / "lease.db"
    repository = SQLiteAssessmentRepository(database, lease_seconds=30, heartbeat_interval_seconds=5,
                                            local_filesystem_confirmed=True)
    owner_id = repository.runtime_id
    now = datetime.now(timezone.utc).isoformat()
    repository._connection.execute("UPDATE runtime_leases SET lease_expires_at=? WHERE owner_id=?",
                                   (now, owner_id))
    repository.renew_lease()
    renewed = repository._connection.execute(
        "SELECT lease_expires_at FROM runtime_leases WHERE owner_id=?", (owner_id,)).fetchone()[0]
    assert renewed > now
    repository.close()
    with sqlite3.connect(database) as connection:
        released = connection.execute(
            "SELECT lease_expires_at FROM runtime_leases WHERE owner_id=?", (owner_id,)).fetchone()[0]
    assert released <= datetime.now(timezone.utc).isoformat()


def test_cancellation_before_execution_prevents_all_steps(tmp_path):
    engine = RecordingEngine()
    repository, _, lifecycle, runtime = setup_runtime(tmp_path / "cancel-before.db", engine)
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    prepared = runtime.prepare(target, "Analyze")
    assert lifecycle.request_cancellation(prepared.record.assessment_id) is True
    result = runtime.execute(prepared.record.assessment_id, target, prepared.plan)
    assert result.record.state is AssessmentState.CANCELLED
    assert engine.calls == []
    assert EventType.ASSESSMENT_CANCELLING in [x.event_type for x in lifecycle.event_bus.replay(prepared.record.assessment_id)]
    repository.close()


def test_cancellation_during_synchronous_step_waits_for_return_and_starts_no_next_step(tmp_path):
    entered = Event()
    release = Event()

    class BlockingRecordingEngine(RecordingEngine):
        def run_assessment(self, target, scope=None, scanners=None):
            self.calls.append((target, scope, scanners))
            entered.set()
            assert release.wait(5)
            return self.result

    engine = BlockingRecordingEngine()
    repository, _, lifecycle, runtime = setup_runtime(tmp_path / "cancel-during.db", engine)
    target, plan = prepare_two_step_assessment(runtime, lifecycle, repository)
    outcomes = []
    worker = Thread(target=lambda: outcomes.append(runtime.execute("assessment-two", target, plan)))
    worker.start()
    assert entered.wait(5)
    assert lifecycle.request_cancellation("assessment-two") is True
    assert repository.get_assessment("assessment-two").state is AssessmentState.CANCELLING
    # A repeated request must not mark the still-running synchronous scanner done.
    assert lifecycle.request_cancellation("assessment-two") is True
    assert repository.get_assessment("assessment-two").state is AssessmentState.CANCELLING
    release.set()
    worker.join(5)
    assert not worker.is_alive()
    assert outcomes[0].record.state is AssessmentState.CANCELLED
    assert len(engine.calls) == 1
    assert len([event for event in lifecycle.event_bus.replay("assessment-two")
                if event.event_type is EventType.TOOL_STARTED]) == 1
    repository.close()


def test_runtime_lifecycle_tool_and_risk_events_are_persisted_without_fake_progress(tmp_path):
    finding_result = AssessmentResult("target-1", ["192.0.2.0/24"],
                                       executions=[ToolExecution("netaddr", ExecutionStatus.COMPLETED,
                                                                 findings=[], duration_seconds=0.01)])
    repository, bus, _, runtime = setup_runtime(tmp_path / "runtime.db", RecordingEngine(finding_result))
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    prepared = runtime.prepare(target, "Analyze authorized range")
    run = runtime.execute(prepared.record.assessment_id, target, prepared.plan)
    events = bus.replay(prepared.record.assessment_id)
    kinds = [event.event_type for event in events]
    assert run.record.state is AssessmentState.COMPLETED
    assert kinds[:5] == [EventType.ASSESSMENT_CREATED, EventType.ASSESSMENT_VALIDATING,
                         EventType.TARGET_VALIDATED, EventType.ASSESSMENT_PLANNING,
                         EventType.PLAN_CREATED]
    assert EventType.TOOL_STARTED in kinds and EventType.TOOL_COMPLETED in kinds
    assert EventType.ASSESSMENT_COMPLETED in kinds
    assert EventType.TOOL_PROGRESS not in kinds
    assert [event.sequence for event in events] == list(range(len(events)))
    repository.close()


def test_secret_payloads_and_plan_text_are_rejected_and_sql_injection_is_parameterized(tmp_path):
    repository, bus, lifecycle, _ = setup_runtime(tmp_path / "secure.db")
    record = lifecycle.create(TargetReference("target-1", "network"), "assessment-secure")
    with pytest.raises(ValueError, match="secret-bearing"):
        bus.emit(record.assessment_id, EventType.AGENT_DECISION, {"api_key": "hidden"})
    secret_plan = AgentPlan(record.assessment_id, "api_key=private-value",
                            TargetReference("target-1", "network"), ("192.0.2.0/24",),
                            PlanningMode.DETERMINISTIC, ())
    with pytest.raises(ValueError, match="secret"):
        repository.save_plan(secret_plan)
    payload = "'; DROP TABLE assessments; --"
    event = bus.emit(record.assessment_id, EventType.AGENT_DECISION, {"note": payload})
    assert event.payload["note"] == payload
    assert repository.get_assessment(record.assessment_id).state is AssessmentState.CREATED
    lifecycle.fail(record.assessment_id, RuntimeError("Bearer abcdefghijklmnop"))
    failed = repository.get_assessment(record.assessment_id)
    assert failed.failure_message == "An internal error stopped the assessment (RuntimeError). Its details were not stored, because they could contain private data."
    assert "abcdefghijklmnop" not in str(repository.events(record.assessment_id))
    repository.close()

