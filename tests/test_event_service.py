"""The central event log: ordering, filtering, correlation, retention, recovery and refusal of secrets."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from threading import Thread
from time import monotonic

import pytest

from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository
from treatmind_security_engine.events import EventService


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "events.db"
    SQLiteAssessmentRepository(path, local_filesystem_confirmed=True).close()
    return path


@pytest.fixture
def events(database):
    service = EventService(database)
    yield service
    service.close()


def test_events_keep_one_global_order_and_survive_a_restart(database):
    service = EventService(database)
    positions = [service.publish("tool.checked", "test.component", payload={"number": number}) for number in range(5)]
    service.close()
    assert positions == sorted(set(positions))
    again = EventService(database)
    items = again.query(newest_first=False)
    assert [item["payload"]["number"] for item in items] == list(range(5))
    assert [item["log_id"] for item in items] == positions
    assert again.get(items[0]["event_id"]) == items[0]
    with pytest.raises(KeyError):
        again.get("missing")
    again.close()


def test_assessment_events_enter_the_log_in_the_same_transaction(database, events):
    repository = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    lifecycle = AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False))
    record = lifecycle.create(TargetReference("t", "network"), "one-assessment")
    lifecycle.transition(record.assessment_id, AssessmentState.VALIDATING)
    history = repository.events(record.assessment_id)
    logged = events.query(newest_first=False, assessment_id="one-assessment")
    assert [item["event_id"] for item in logged] == [item.event_id for item in history]
    assert [item["sequence"] for item in logged] == [item.sequence for item in history]
    assert {item["correlation_id"] for item in logged} == {"one-assessment"}
    assert logged[-1]["status"] == "VALIDATING"
    repository.close()


def test_history_from_an_older_database_is_imported_once(tmp_path):
    path = tmp_path / "old.db"
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False)).create(TargetReference("t", "network"), "old-assessment")
    repository.close()
    with sqlite3.connect(path) as connection:  # what a database from before the event log looks like
        connection.execute("DROP TABLE event_log")
        connection.execute("DROP TABLE event_log_meta")
    connection.close()
    for _ in range(2):
        service = EventService(path)
        assert [item["event_type"] for item in service.query()] == ["assessment.created"]
        service.close()


def test_a_log_from_a_newer_version_is_refused(database):
    with sqlite3.connect(database) as connection:
        connection.execute("UPDATE event_log_meta SET value='99' WHERE name='version'")
    connection.close()
    with pytest.raises(sqlite3.DatabaseError, match="newer"):
        EventService(database)


def test_filters_combine(events):
    events.publish("tool.started", "a.one", tool_id="nmap", status="RUNNING", correlation_id="run-1")
    events.publish("tool.failed", "a.one", tool_id="nmap", status="FAILED", severity="ERROR", correlation_id="run-1")
    events.publish("toolbox.opened", "a.two", tool_id="yara")
    names = lambda **filters: [item["event_type"] for item in events.query(newest_first=False, **filters)]
    assert names(event_type="tool.*") == ["tool.started", "tool.failed"]  # not toolbox.opened
    assert names(correlation_id="run-1", severity="error") == ["tool.failed"]
    assert names(tool_id=("nmap", "yara"), component="a.two") == ["toolbox.opened"]
    assert names(status="RUNNING") == ["tool.started"]
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    assert names(since=future) == [] and len(names(until=future)) == 3
    for bad in ({"severity": "LOUD"}, {"since": "2024-01-01"}, {"tool_id": ()}, {"limit": 0}, {"limit": 201}, {"after": -1}):
        with pytest.raises(ValueError):
            events.query(**bad)


def test_paging_by_position_neither_skips_nor_repeats(events):
    for _ in range(25):
        events.publish("tool.checked", "test.component")
    seen, before = [], None
    while page := events.query(limit=10, before=before):
        seen += [item["log_id"] for item in page]
        before = page[-1]["log_id"]
    assert len(seen) == len(set(seen)) == 25 and seen == sorted(seen, reverse=True)


@pytest.mark.parametrize("fields", [
    {"payload": {"password": "hunter2"}}, {"payload": {"nested": {"api_key": "x"}}},
    {"payload": {"text": "Authorization: Bearer abcdefghijklmnop"}}, {"payload": {"text": "x" * 20_000}},
    {"status": "GREAT"}, {"tool_id": "bad id\n"}])
def test_secrets_and_malformed_events_are_refused(events, fields):
    with pytest.raises((TypeError, ValueError)):
        events.publish("tool.checked", "test.component", **fields)
    assert events.position()["count"] == 0


def test_an_event_type_must_be_a_dotted_name(events):
    for name in ("tool", "Tool.Started", "tool.started; DROP TABLE event_log", ""):
        with pytest.raises(ValueError):
            events.publish(name, "test.component")


def test_retention_by_count_and_age_leaves_the_audit_history(database):
    repository = SQLiteAssessmentRepository(database, local_filesystem_confirmed=True)
    AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False)).create(TargetReference("t", "network"), "kept")
    service = EventService(database, maximum_events=100, retention_days=7)
    for _ in range(149):
        service.publish("tool.checked", "test.component")
    assert service.prune() == 50
    assert service.position()["pruned_through"] == 50
    assert service.query(limit=1)[0]["event_type"] == "events.pruned"
    assert len(repository.events("kept")) == 1  # the permanent history is not touched
    assert service.prune(now=datetime.now(timezone.utc) + timedelta(days=8)) == 101
    assert service.prune() == 0
    service.close()
    repository.close()


def test_limits_are_validated(database):
    for options in ({"maximum_events": 5}, {"maximum_events": True}, {"retention_days": 0}):
        with pytest.raises(ValueError):
            EventService(database, **options)


def test_waiting_wakes_for_this_process_and_for_another_one(database, events):
    assert events.wait(0, 0.05) is False
    writer = Thread(target=lambda: events.publish("tool.checked", "test.component"))
    started = monotonic()
    writer.start()
    assert events.wait(0, 5) is True and monotonic() - started < 2
    writer.join()
    other = EventService(database)  # its publish does not notify ``events``
    last = events.position()["last"]
    writer = Thread(target=lambda: other.publish("tool.checked", "test.component"))
    writer.start()
    assert events.wait(last, 5) is True
    writer.join()
    other.close()


def test_shutdown_releases_waiters_at_once(events):
    result = []
    waiter = Thread(target=lambda: result.append(events.wait(0, 30)))
    waiter.start()
    events.release_waiters()
    waiter.join(timeout=3)
    assert result == [False]


def test_concurrent_writers_lose_nothing(database):
    services = [EventService(database) for _ in range(3)]
    errors = []

    def write(service, name):
        try:
            for number in range(20):
                service.publish("tool.checked", "test.component", tool_id=name, payload={"number": number})
        except Exception as exc:
            errors.append(exc)
    threads = [Thread(target=write, args=(services[index % 3], f"tool-{index}")) for index in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert not errors
    for index in range(6):
        items = services[0].query(tool_id=f"tool-{index}", newest_first=False)
        assert [item["payload"]["number"] for item in items] == list(range(20))
    for service in services:
        service.close()


def test_statistics_count_by_hour(events):
    events.publish("tool.checked", "test.component")
    events.publish("tool.checked", "test.component", severity="ERROR")
    stats = events.stats(hours=3)
    assert len(stats["buckets"]) == 3 and stats["totals"]["family"] == {"tool": 2}
    assert sum(sum(bucket["counts"].values()) for bucket in stats["buckets"]) == 2
    json.dumps(stats)
