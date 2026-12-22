"""Subprocess fault-injection tests for Phase 5 SQLite crash consistency."""
from __future__ import annotations

from pathlib import Path
import json
import queue
import sqlite3
import subprocess
import sys
from threading import Event, Thread
import time

import pytest

from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.runtime import (
    AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository,
)
from treatmind_security_engine.events.models import EventType


def test_heartbeat_operational_error_does_not_release_active_owner(tmp_path):
    database = tmp_path / "heartbeat-error.db"
    owner = SQLiteAssessmentRepository(
        database, lease_seconds=0.5, heartbeat_interval_seconds=0.1,
        local_filesystem_confirmed=True,
    )
    lifecycle = AssessmentLifecycleManager(EventBus(owner))
    record = lifecycle.create(TargetReference("198.51.100.19", "network"), "heartbeat-error")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING,
                  AssessmentState.READY, AssessmentState.RUNNING):
        lifecycle.transition(record.assessment_id, state)

    operation_entered = Event()
    release_operation = Event()

    def synchronous_operation():
        with owner.active_operation():
            operation_entered.set()
            assert release_operation.wait(5)

    operation = Thread(target=synchronous_operation)
    operation.start()
    assert operation_entered.wait(5)

    def disk_failure():
        raise sqlite3.OperationalError("injected heartbeat disk I/O error")

    owner._connection.create_function("fail_heartbeat", 0, disk_failure)
    owner._connection.execute(
        "CREATE TEMP TRIGGER fail_heartbeat_update BEFORE UPDATE OF lease_expires_at "
        f"ON runtime_leases WHEN NEW.owner_id='{owner.runtime_id}' "
        "BEGIN SELECT fail_heartbeat(); END"
    )
    assert owner._lease_stop.wait(2), "heartbeat did not report the injected write failure"
    time.sleep(0.6)  # let the last successful lease expire while the operation is active

    contender = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    try:
        EventBus(contender)
        assert contender.get_assessment(record.assessment_id).state is AssessmentState.RUNNING
        assert record.assessment_id in contender.unresolved_recoveries
        assert owner._lease_lock is not None and owner._lease_lock.acquired
    finally:
        contender.close()
        owner._connection.execute("DROP TRIGGER fail_heartbeat_update")
        release_operation.set()
        operation.join(timeout=5)
        owner.close()
    assert not operation.is_alive()


def _run_child_until_marker(database: Path, script: str, marker: str) -> subprocess.Popen:
    process = subprocess.Popen(
        [sys.executable, "-u", "-c", script, str(database)],
        cwd=Path(__file__).resolve().parents[1],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    lines: queue.Queue[str] = queue.Queue()

    def read_lines() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            lines.put(line.rstrip("\r\n"))

    reader = Thread(target=read_lines, daemon=True)
    reader.start()
    try:
        while True:
            line = lines.get(timeout=15)
            if line == marker:
                return process
            if process.poll() is not None:
                stderr = process.stderr.read() if process.stderr else ""
                raise AssertionError(f"owner subprocess exited before {marker}: {line}\n{stderr}")
    except Exception:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        raise


def _owner_script(crash_point: str) -> str:
    common = [
        "import sys, time, threading",
        "from contextlib import contextmanager",
        "from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository",
        "from treatmind_security_engine.agent.models import TargetReference",
        "repo = SQLiteAssessmentRepository(sys.argv[1], lease_seconds=1.0, heartbeat_interval_seconds=0.15, local_filesystem_confirmed=True)",
        "lifecycle = AssessmentLifecycleManager(EventBus(repo))",
        "record = lifecycle.create(TargetReference('198.51.100.17', 'network'), 'crash-assessment')",
        "for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY, AssessmentState.RUNNING): lifecycle.transition(record.assessment_id, state)",
        # Stop the first heartbeat only to install the deterministic fault hook. The
        # repository connection stays open and the test heartbeat thread is restarted.
        "repo._lease_stop.set(); repo._lease_thread.join()",
        "repo._lease_stop = threading.Event()",
    ]
    if crash_point == "during_transaction":
        common.extend([
            "def hold_in_update():",
            "    print('CRASH_DURING_UPDATE', flush=True)",
            "    time.sleep(60)",
            "repo._connection.create_function('hold_in_update', 0, hold_in_update)",
            "repo._connection.execute(\"CREATE TEMP TRIGGER hold_lease_update AFTER UPDATE OF lease_expires_at ON runtime_leases WHEN NEW.owner_id='\" + repo.runtime_id + \"' BEGIN SELECT hold_in_update(); END\")",
        ])
    elif crash_point == "before_commit":
        common.extend([
            "seen = {'value': False}",
            "def trace(sql):",
            "    if sql.strip().upper() == 'COMMIT' and not seen['value']:",
            "        seen['value'] = True",
            "        print('CRASH_BEFORE_COMMIT', flush=True)",
            "        time.sleep(60)",
            "repo._connection.set_trace_callback(trace)",
        ])
    elif crash_point == "after_commit":
        common.extend([
            "original_transaction = repo._transaction",
            "seen = {'value': False}",
            "@contextmanager",
            "def pause_after_commit():",
            "    with original_transaction():",
            "        yield",
            "    if threading.current_thread() is repo._lease_thread and not seen['value']:",
            "        seen['value'] = True",
            "        print('CRASH_AFTER_COMMIT', flush=True)",
            "        time.sleep(60)",
            "repo._transaction = pause_after_commit",
        ])
    else:
        raise ValueError(crash_point)
    common.extend([
        "repo._lease_thread = threading.Thread(target=repo._heartbeat, name='fault-heartbeat', daemon=True)",
        "repo._lease_thread.start()",
        "time.sleep(60)",
    ])
    return "\n".join(common)


def _reopen_and_verify_script() -> str:
    return "\n".join((
        "import json, sqlite3, sys",
        "from treatmind_security_engine.agent.runtime import EventBus, SQLiteAssessmentRepository",
        "db = sys.argv[1]",
        "raw = sqlite3.connect(db)",
        "integrity_before = raw.execute('PRAGMA integrity_check').fetchone()[0]",
        "raw.close()",
        "repo = SQLiteAssessmentRepository(db, local_filesystem_confirmed=True)",
        "bus = EventBus(repo)",
        "baseline = repo.get_assessment('baseline-assessment')",
        "crashed = repo.get_assessment('crash-assessment')",
        "events = repo.events('crash-assessment')",
        "seqs = [event.sequence for event in events]",
        "with repo._lock:",
        "    ownership = repo._connection.execute(\"SELECT a.owner_id,o.owner_id,l.owner_id FROM assessments a LEFT JOIN assessment_owners o ON o.assessment_id=a.assessment_id LEFT JOIN runtime_leases l ON l.owner_id=o.owner_id WHERE a.assessment_id=?\", ('crash-assessment',)).fetchone()",
        "raw = sqlite3.connect(db)",
        "integrity_after = raw.execute('PRAGMA integrity_check').fetchone()[0]",
        "raw.close()",
        "print(json.dumps({'integrity_before': integrity_before, 'integrity_after': integrity_after, 'baseline_state': baseline.state.value, 'crashed_state': crashed.state.value, 'sequences': seqs, 'ownership_consistent': ownership[0] == ownership[1] == ownership[2], 'interrupted_events': sum(event.event_type.value == 'assessment.interrupted' for event in events)}), flush=True)",
        "repo.close()",
    ))


@pytest.mark.parametrize("crash_point,marker", [
    ("during_transaction", "CRASH_DURING_UPDATE"),
    ("before_commit", "CRASH_BEFORE_COMMIT"),
    ("after_commit", "CRASH_AFTER_COMMIT"),
])
def test_heartbeat_crash_points_reopen_with_integrity_and_safe_recovery(tmp_path, crash_point, marker):
    database = tmp_path / f"{crash_point}.db"
    repo = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    bus = EventBus(repo)
    lifecycle = AssessmentLifecycleManager(bus)
    baseline = lifecycle.create(TargetReference("198.51.100.10", "network"), "baseline-assessment")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING, AssessmentState.COMPLETED):
        lifecycle.transition(baseline.assessment_id, state)
    repo.close()

    owner = _run_child_until_marker(database, _owner_script(crash_point), marker)
    try:
        # Terminate while the heartbeat is paused inside the selected crash point.
        owner.terminate()
        owner.wait(timeout=10)
    finally:
        if owner.poll() is None:
            owner.kill()
            owner.wait(timeout=10)

    # Inspect raw SQLite recovery before repository initialization reasserts WAL.
    try:
        with sqlite3.connect(database) as raw:
            raw_integrity = raw.execute("PRAGMA integrity_check").fetchone()[0]
            raw_mode = raw.execute("PRAGMA journal_mode").fetchone()[0]
    except sqlite3.Error as exc:
        artifacts = tuple((path.name, path.stat().st_size) for path in database.parent.iterdir()
                          if path.name.startswith(database.name))
        pytest.fail(f"raw SQLite reopen failed: {exc}; code={getattr(exc, 'sqlite_errorcode', None)}; "
                    f"name={getattr(exc, 'sqlite_errorname', None)}; files={artifacts}")
    assert raw_integrity == "ok", f"raw integrity_check={raw_integrity}, journal_mode={raw_mode}"

    # The child lease is one second. Recovery before expiry must preserve its active row.
    early = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    EventBus(early)
    assert early.get_assessment("crash-assessment").state is AssessmentState.RUNNING
    early.close()
    import time
    time.sleep(1.1)

    checker = subprocess.run(
        [sys.executable, "-u", "-c", _reopen_and_verify_script(), str(database)],
        cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True, timeout=20,
    )
    assert checker.returncode == 0, checker.stderr
    result = json.loads(checker.stdout.strip().splitlines()[0])
    assert result["integrity_before"] == "ok"
    assert result["integrity_after"] == "ok"
    assert result["baseline_state"] == AssessmentState.COMPLETED.value
    assert result["crashed_state"] == AssessmentState.INTERRUPTED.value
    assert result["ownership_consistent"] is True
    assert result["sequences"] == list(range(len(result["sequences"])))
    assert result["interrupted_events"] == 1
