"""Central, persistent event log for the whole platform.

Assessment events keep their own per-assessment history in the ``events`` table,
which stays the audit record and is never pruned. Each of them is also written to
``event_log`` in the same transaction, next to events that belong to no assessment
(tool verification, health changes, sign-ins). ``event_log`` gives every event one
global position, which is what live streams, filters and statistics use, and it is
the only table that retention removes rows from.

The log has its own version marker. It is additive: older TreatMind versions
ignore the extra tables, so the core database schema version does not change.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Condition, RLock
from time import monotonic
from typing import Any, Mapping
from uuid import uuid4

from ..agent.schemas import freeze_json_object, thaw_json, validate_identifier
from .models import AgentEvent, EventSeverity

EVENT_LOG_VERSION = 1
MAX_LOG_PAYLOAD_BYTES = 16 * 1024
MAX_PAGE = 200
STATUSES = frozenset({"NOT_INSTALLED", "INSTALLED", "REGISTERED", "READY", "RUNNING", "COMPLETED", "FAILED", "UNAVAILABLE",
                      "REQUIRES_CONFIGURATION", "NOT_SUPPORTED", "DISABLED", "NOT_VERIFIED", "NEVER_TESTED",
                      "OPERATIONAL", "SKIPPED", "ALLOWED", "BLOCKED", "CREATED", "VALIDATING", "PLANNING",
                      "CANCELLING", "CANCELLED", "HEALTHY", "DEGRADED", "STARTED", "STOPPED", "REJECTED", "ACCEPTED"})
_EVENT_TYPE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$")
_COLUMNS = ("log_id,event_id,event_type,timestamp,component,severity,assessment_id,tool_id,status,correlation_id,"
            "sequence,payload_json")
_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS event_log(
         log_id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, event_type TEXT NOT NULL,
         timestamp TEXT NOT NULL, component TEXT NOT NULL, severity TEXT NOT NULL, assessment_id TEXT, tool_id TEXT,
         status TEXT, correlation_id TEXT, sequence INTEGER, payload_json TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS event_log_assessment ON event_log(assessment_id,log_id)",
    "CREATE INDEX IF NOT EXISTS event_log_tool ON event_log(tool_id,log_id)",
    "CREATE INDEX IF NOT EXISTS event_log_time ON event_log(timestamp)",
    "CREATE TABLE IF NOT EXISTS event_log_meta(name TEXT PRIMARY KEY, value TEXT NOT NULL)",
)
_STATUS_BY_TYPE = {"tool.started": "RUNNING", "tool.completed": "COMPLETED", "tool.failed": "FAILED",
                   "tool.skipped": "SKIPPED", "tool.interrupted": "FAILED", "policy.allowed": "ALLOWED",
                   "policy.blocked": "BLOCKED", "report.generated": "COMPLETED"}
_ERROR_TYPES = frozenset({"assessment.failed", "assessment.interrupted", "tool.failed", "tool.interrupted"})


def _event_status(event_type: str, payload: Mapping[str, Any]) -> str | None:
    for candidate in (payload.get("status"), payload.get("state")):
        if isinstance(candidate, str) and candidate in STATUSES:
            return candidate
    if event_type in _STATUS_BY_TYPE:
        return _STATUS_BY_TYPE[event_type]
    if event_type.startswith("assessment."):
        value = event_type.partition(".")[2].upper()
        return {"STARTED": "RUNNING", "INTERRUPTED": "FAILED", "CANCEL_REQUESTED": "CANCELLING"}.get(value, value)
    return None


def _insert(connection, event_id, event_type, timestamp, component, severity, assessment_id, tool_id, status,
            correlation_id, sequence, payload_json) -> int:
    return connection.execute(
        "INSERT INTO event_log(event_id,event_type,timestamp,component,severity,assessment_id,tool_id,status,"
        "correlation_id,sequence,payload_json) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (event_id, event_type, timestamp, component, severity, assessment_id, tool_id, status, correlation_id, sequence,
         payload_json)).lastrowid


def append_agent_event(connection, event: AgentEvent) -> int:
    """Copy one assessment event into the log. Runs inside the caller's transaction."""
    event_type = event.event_type.value
    severity = (event.severity.value if event.severity else
                "ERROR" if event_type in _ERROR_TYPES else "INFO")
    return _insert(connection, event.event_id, event_type, event.timestamp.isoformat(), event.source_component, severity,
                   event.assessment_id, event.tool_id, _event_status(event_type, event.payload), event.assessment_id,
                   event.sequence, json.dumps(thaw_json(event.payload), ensure_ascii=False, separators=(",", ":")))


def append_system_event(connection, event_type: str, component: str, *, severity: EventSeverity = EventSeverity.INFO,
                        assessment_id: str | None = None, tool_id: str | None = None, status: str | None = None,
                        correlation_id: str | None = None, payload: Mapping[str, Any] | None = None) -> int:
    """Validate and store one event that is not part of an assessment's own history."""
    if not isinstance(event_type, str) or len(event_type) > 64 or not _EVENT_TYPE.fullmatch(event_type):
        raise ValueError("event_type must be a dotted lowercase name")
    validate_identifier(component, "component")
    severity = EventSeverity(severity)
    for name, value in (("assessment_id", assessment_id), ("tool_id", tool_id), ("correlation_id", correlation_id)):
        if value is not None:
            validate_identifier(value, name)
    if status is not None and status not in STATUSES:
        raise ValueError("status is not a supported event status")
    # The same filter as assessment events: secret-like names and values are refused, not stored.
    frozen = freeze_json_object(payload or {}, "payload", MAX_LOG_PAYLOAD_BYTES)
    return _insert(connection, str(uuid4()), event_type, datetime.now(timezone.utc).isoformat(), component, severity.value,
                   assessment_id, tool_id, status, correlation_id or assessment_id, None,
                   json.dumps(thaw_json(frozen), ensure_ascii=False, separators=(",", ":")))


def ensure_event_log(connection) -> None:
    """Create the log and import existing assessment events once. Runs inside the caller's transaction."""
    for statement in _SCHEMA:
        connection.execute(statement)
    row = connection.execute("SELECT value FROM event_log_meta WHERE name='version'").fetchone()
    if row is not None:
        if int(row[0]) > EVENT_LOG_VERSION:
            raise sqlite3.DatabaseError("the event log was written by a newer TreatMind version")
        return
    for item in connection.execute("SELECT event_json FROM events ORDER BY timestamp,assessment_id,sequence").fetchall():
        try:
            append_agent_event(connection, AgentEvent.from_dict(json.loads(item[0])))
        except (KeyError, TypeError, ValueError):
            continue  # an unreadable legacy event stays in its own table; it is only missing from the live log
    connection.execute("INSERT INTO event_log_meta(name,value) VALUES('version',?)", (str(EVENT_LOG_VERSION),))


def _to_dict(row) -> dict[str, Any]:
    return {"log_id": row[0], "event_id": row[1], "event_type": row[2], "timestamp": row[3], "component": row[4],
            "severity": row[5], "assessment_id": row[6], "tool_id": row[7], "status": row[8], "correlation_id": row[9],
            "sequence": row[10], "payload": json.loads(row[11])}


class EventService:
    """Publish, query, follow and prune the central event log.

    Every stream reads from the database by position, so a slow client never holds
    a queue in memory. ``wait`` is woken by events published in this process and
    re-checks the database once per second for events written by another process,
    such as ``treatmind-verify --database``.
    """
    CROSS_PROCESS_CHECK_SECONDS = 1.0

    def __init__(self, database: str | Path, *, maximum_events: int = 100_000, retention_days: int = 30,
                 timeout_seconds: float = 5.0):
        if isinstance(maximum_events, bool) or not isinstance(maximum_events, int) or not 100 <= maximum_events <= 10_000_000:
            raise ValueError("maximum_events must be between 100 and 10000000")
        if isinstance(retention_days, bool) or not isinstance(retention_days, int) or not 1 <= retention_days <= 3650:
            raise ValueError("retention_days must be between 1 and 3650")
        self.database = Path(database).resolve(strict=True)
        self.maximum_events, self.retention_days = maximum_events, retention_days
        self._lock = RLock()
        self._changed = Condition()
        self._generation = 0
        self._closed = self._released = False
        self._signals: dict[str, int] = {}      # latest number for each name; kept in memory only
        self._signal_version = 0
        self._connection = sqlite3.connect(self.database, timeout=timeout_seconds, check_same_thread=False,
                                           isolation_level=None)
        try:
            self._connection.execute("PRAGMA busy_timeout=15000")  # several writers on a slow disk, as measured on Windows
            self._write(ensure_event_log)
        except Exception:
            self._connection.close()
            raise

    def _write(self, action):
        with self._lock:
            if self._closed:
                raise RuntimeError("event service is closed")
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                result = action(self._connection)
                self._connection.execute("COMMIT")
                return result
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise

    def _rows(self, statement: str, values=()) -> list:
        with self._lock:
            if self._closed:
                raise RuntimeError("event service is closed")
            return self._connection.execute(statement, values).fetchall()

    # ---- publishing
    def publish(self, event_type: str, component: str, **fields) -> int:
        """Store one platform event and wake every waiting stream. Returns its log position."""
        log_id = self._write(lambda connection: append_system_event(connection, event_type, component, **fields))
        self.notify()
        return log_id

    def notify(self, _event: Any = None) -> None:
        """Wake waiting streams. Subscribed to the runtime event bus."""
        with self._changed:
            self._generation += 1
            self._changed.notify_all()

    def signal(self, name: str, value: int) -> None:
        """Wake every stream because something outside the event log has grown, such as the console of an assessment. Nothing is stored."""
        with self._changed:
            self._signals.pop(name, None)
            self._signals[name] = value
            while len(self._signals) > 256:
                self._signals.pop(next(iter(self._signals)))
            self._signal_version += 1
            self._generation += 1
            self._changed.notify_all()

    def signals(self) -> tuple[int, dict[str, int]]:
        with self._changed:
            return self._signal_version, dict(self._signals)

    # ---- reading
    @staticmethod
    def _filters(filters: Mapping[str, Any]) -> tuple[list[str], list[Any]]:
        clauses, values = [], []
        for name, column in (("severity", "severity"), ("component", "component"), ("assessment_id", "assessment_id"),
                             ("tool_id", "tool_id"), ("status", "status"), ("correlation_id", "correlation_id"),
                             ("event_type", "event_type")):
            value = filters.get(name)
            if value is None:
                continue
            items = (value,) if isinstance(value, str) else tuple(value)
            if not 1 <= len(items) <= 100 or any(not isinstance(item, str) or not 1 <= len(item) <= 128 for item in items):
                raise ValueError(f"{name} filter is invalid")
            if name == "severity":
                items = tuple(EventSeverity(item.upper()).value for item in items)
            # "tool.*" selects a whole family of event types.
            exact = [item for item in items if not item.endswith(".*")]
            groups = [item[:-1] for item in items if item.endswith(".*")]
            parts = ([f"{column} IN ({','.join('?' * len(exact))})"] if exact else [])
            values.extend(exact)
            for group in groups:
                parts.append(f"substr({column},1,?)=?")
                values.extend((len(group), group))
            clauses.append("(" + " OR ".join(parts) + ")")
        for name, operator in (("since", ">="), ("until", "<")):
            if filters.get(name) is not None:
                moment = datetime.fromisoformat(str(filters[name]).replace("Z", "+00:00"))
                if moment.tzinfo is None:
                    raise ValueError(f"{name} must include a time zone")
                clauses.append(f"timestamp{operator}?")
                values.append(moment.astimezone(timezone.utc).isoformat())
        return clauses, values

    def query(self, *, after: int | None = None, before: int | None = None, limit: int = 50, newest_first: bool = True,
              **filters) -> list[dict[str, Any]]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_PAGE:
            raise ValueError(f"limit must be an integer between 1 and {MAX_PAGE}")
        clauses, values = self._filters(filters)
        for value, clause in ((after, "log_id>?"), (before, "log_id<?")):
            if value is not None:
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ValueError("event positions must be nonnegative integers")
                clauses.append(clause)
                values.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        order = "DESC" if newest_first else "ASC"
        return [_to_dict(row) for row in self._rows(
            f"SELECT {_COLUMNS} FROM event_log{where} ORDER BY log_id {order} LIMIT ?", (*values, limit))]

    def get(self, event_id: str) -> dict[str, Any]:
        rows = self._rows(f"SELECT {_COLUMNS} FROM event_log WHERE event_id=?", (validate_identifier(event_id, "event_id"),))
        if not rows:
            raise KeyError(event_id)
        return _to_dict(rows[0])

    def position(self) -> dict[str, int]:
        """Newest log position, number of stored events, and the last position removed by retention."""
        count, last = self._rows("SELECT COUNT(*),COALESCE(MAX(log_id),0) FROM event_log")[0]
        pruned = self._rows("SELECT value FROM event_log_meta WHERE name='pruned_through'")
        return {"count": count, "last": last, "pruned_through": int(pruned[0][0]) if pruned else 0}

    def wait(self, after: int, timeout: float, signal_version: int | None = None) -> bool:
        """Block until an event beyond ``after`` exists, or a signal newer than ``signal_version``. False on timeout or shutdown."""
        deadline = monotonic() + timeout
        while True:
            with self._changed:
                seen = self._generation
                if self._closed or self._released:
                    return False
                if signal_version is not None and self._signal_version != signal_version:
                    return True
            if self._rows("SELECT EXISTS(SELECT 1 FROM event_log WHERE log_id>?)", (after,))[0][0]:
                return True
            remaining = deadline - monotonic()
            if remaining <= 0:
                return False
            with self._changed:
                if self._generation == seen and not (self._closed or self._released):
                    self._changed.wait(min(remaining, self.CROSS_PROCESS_CHECK_SECONDS))

    def stats(self, *, hours: int = 24, now: datetime | None = None) -> dict[str, Any]:
        """Counts for charts: per hour and severity, plus totals by severity, component and event family."""
        if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 24 * 31:
            raise ValueError("hours must be an integer between 1 and 744")
        now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        first = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=hours - 1)
        since = first.isoformat()
        buckets = {(first + timedelta(hours=index)).isoformat()[:13]: {} for index in range(hours)}
        for hour, severity, count in self._rows(
                "SELECT substr(timestamp,1,13),severity,COUNT(*) FROM event_log WHERE timestamp>=? GROUP BY 1,2", (since,)):
            if hour in buckets:
                buckets[hour][severity] = count
        totals = {}
        for name, expression in (("severity", "severity"), ("component", "component"),
                                 ("family", "substr(event_type,1,instr(event_type,'.')-1)")):
            totals[name] = dict(self._rows(
                f"SELECT {expression},COUNT(*) FROM event_log WHERE timestamp>=? GROUP BY 1 ORDER BY 2 DESC LIMIT 20", (since,)))
        return {"hours": hours, "since": since,
                "buckets": [{"hour": hour + ":00:00+00:00", "counts": counts} for hour, counts in buckets.items()],
                "totals": totals}

    # ---- retention
    def prune(self, now: datetime | None = None) -> int:
        """Remove log entries beyond the age or count limit. Assessment histories are not touched."""
        cutoff = ((now or datetime.now(timezone.utc)) - timedelta(days=self.retention_days)).isoformat()

        def remove(connection):
            last = connection.execute("SELECT COALESCE(MAX(log_id),0) FROM event_log").fetchone()[0]
            old = connection.execute("SELECT COALESCE(MAX(log_id),0) FROM event_log WHERE timestamp<?", (cutoff,)).fetchone()[0]
            excess = connection.execute("SELECT log_id FROM event_log ORDER BY log_id DESC LIMIT 1 OFFSET ?",
                                        (self.maximum_events,)).fetchone()
            through = min(last, max(old, excess[0] if excess else 0))
            removed = connection.execute("DELETE FROM event_log WHERE log_id<=?", (through,)).rowcount if through else 0
            if removed:
                connection.execute("INSERT OR REPLACE INTO event_log_meta(name,value) VALUES('pruned_through',?)", (str(through),))
                append_system_event(connection, "events.pruned", "events.service",
                                    payload={"removed": removed, "through": through, "retention_days": self.retention_days,
                                             "maximum_events": self.maximum_events})
            return removed
        removed = self._write(remove)
        if removed:
            self.notify()
        return removed

    def release_waiters(self) -> None:
        """End every current and future ``wait`` at once, so that streams can finish during shutdown."""
        with self._changed:
            self._released = True
            self._changed.notify_all()

    def close(self) -> None:
        with self._changed:
            self._closed = True
            self._changed.notify_all()
        with self._lock:
            self._connection.close()
