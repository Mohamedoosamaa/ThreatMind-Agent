"""Lifecycle, durable event delivery, and cooperative assessment execution."""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import hashlib
import math
import os
from pathlib import Path
import sqlite3
import sys
from threading import Condition, Event, RLock, Thread, get_ident
from typing import Any, Callable, Protocol
from uuid import uuid4

from ..core.coverage import outcome_of
from ..core.private_files import open_private, private_database
from ..core.result import AssessmentResult
from ..events.models import AgentEvent, EventSeverity, EventType
from ..events.service import append_agent_event, ensure_event_log
from ..policy.engine import AssessmentContext
from ..targets.base_target import BaseTarget
from .coverage import CoverageReport, ExecutionOutcome
from .engine_adapter import EngineAdapter, OperationLeftOut, ToolSelection
from .fallback import FallbackOutcome
from .evidence import EvidenceRecord, EvidenceReference, MAX_EVIDENCE_BYTES, execution_evidence, raw_evidence_parts, redact_secrets
from .models import AgentPlan, TargetReference
from .planner import DeterministicPlanner, PlanningResult
from .providers import PlannerUnavailableError
from .schemas import MAX_EVENT_PAYLOAD_BYTES, freeze_json_object, thaw_json, validate_identifier


class AssessmentState(str, Enum):
    CREATED = "CREATED"
    VALIDATING = "VALIDATING"
    PLANNING = "PLANNING"
    READY = "READY"
    RUNNING = "RUNNING"
    CANCELLING = "CANCELLING"
    CANCELLED = "CANCELLED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    # Terminal. Set only by crash recovery: the owning process stopped while the
    # assessment was active (AgentLifecycleState.INTERRUPTED). Never resumed or retried.
    INTERRUPTED = "INTERRUPTED"


TERMINAL_STATES = frozenset({AssessmentState.CANCELLED, AssessmentState.COMPLETED, AssessmentState.FAILED,
                             AssessmentState.INTERRUPTED})
ACTIVE_STATES = frozenset(set(AssessmentState) - TERMINAL_STATES)
TRANSITIONS = {
    AssessmentState.CREATED: frozenset({AssessmentState.VALIDATING, AssessmentState.CANCELLING, AssessmentState.FAILED}),
    AssessmentState.VALIDATING: frozenset({AssessmentState.PLANNING, AssessmentState.CANCELLING, AssessmentState.FAILED}),
    AssessmentState.PLANNING: frozenset({AssessmentState.READY, AssessmentState.CANCELLING, AssessmentState.FAILED}),
    AssessmentState.READY: frozenset({AssessmentState.RUNNING, AssessmentState.CANCELLING, AssessmentState.FAILED}),
    AssessmentState.RUNNING: frozenset({AssessmentState.CANCELLING, AssessmentState.COMPLETED, AssessmentState.FAILED}),
    AssessmentState.CANCELLING: frozenset({AssessmentState.CANCELLED, AssessmentState.FAILED}),
    AssessmentState.CANCELLED: frozenset(),
    AssessmentState.COMPLETED: frozenset(),
    AssessmentState.FAILED: frozenset(),
    AssessmentState.INTERRUPTED: frozenset(),
}
STATE_EVENTS = {
    AssessmentState.VALIDATING: EventType.ASSESSMENT_VALIDATING,
    AssessmentState.PLANNING: EventType.ASSESSMENT_PLANNING,
    AssessmentState.READY: EventType.ASSESSMENT_READY,
    AssessmentState.RUNNING: EventType.ASSESSMENT_STARTED,
    AssessmentState.CANCELLING: EventType.ASSESSMENT_CANCELLING,
    AssessmentState.CANCELLED: EventType.ASSESSMENT_CANCELLED,
    AssessmentState.COMPLETED: EventType.ASSESSMENT_COMPLETED,
    AssessmentState.FAILED: EventType.ASSESSMENT_FAILED,
    AssessmentState.INTERRUPTED: EventType.ASSESSMENT_INTERRUPTED,
}


class LifecycleError(RuntimeError):
    pass


class InvalidTransitionError(LifecycleError):
    pass


class AssessmentProblem(RuntimeError):
    """An assessment ended without the result it was meant to have. ``code`` is stable; the message is written for people and holds no data."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class PersistenceError(RuntimeError):
    """Storage operation failed; no corresponding event was published."""


class _OwnerLock:
    """Cross-process advisory lock proving that a runtime owner is still alive."""

    def __init__(self, path: Path, *, acquire: bool):
        self.path = path
        self._file = open_private(path, "a+b")
        self._locked = False
        try:
            if os.name == "nt":
                import msvcrt
                self._file.seek(0, os.SEEK_END)
                if self._file.tell() == 0:
                    self._file.write(b"\0")
                    self._file.flush()
                self._file.seek(0)
                try:
                    msvcrt.locking(self._file.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError:
                    if acquire:
                        raise
                    self._file.close()
                    self._file = None
                    return
            else:
                import fcntl
                try:
                    fcntl.flock(self._file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    if acquire:
                        raise
                    self._file.close()
                    self._file = None
                    return
            self._locked = True
        except Exception:
            if self._file is not None:
                self._file.close()
            raise

    @property
    def acquired(self) -> bool:
        return self._locked

    def release(self) -> None:
        if not self._locked:
            return
        try:
            if os.name == "nt":
                import msvcrt
                self._file.seek(0)
                msvcrt.locking(self._file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._file.fileno(), fcntl.LOCK_UN)
        finally:
            self._locked = False
            self._file.close()
            self._file = None


@dataclass(frozen=True)
class AssessmentRecord:
    assessment_id: str
    state: AssessmentState
    target_id: str
    target_type: str
    plan_id: str | None
    current_step: str | None
    created_at: datetime
    updated_at: datetime
    started_at: datetime | None
    ended_at: datetime | None
    failure_code: str | None
    failure_message: str | None
    interrupted: bool


@dataclass(frozen=True)
class AssessmentHistoryCursor:
    created_at: datetime
    assessment_id: str

    def __post_init__(self):
        from .schemas import validate_utc_datetime
        validate_identifier(self.assessment_id, "assessment_id")
        object.__setattr__(self, "created_at", validate_utc_datetime(self.created_at, "created_at"))


@dataclass(frozen=True)
class AssessmentPage:
    records: tuple[AssessmentRecord, ...]
    next_cursor: AssessmentHistoryCursor | None

    def __post_init__(self):
        if not isinstance(self.records, tuple) or any(not isinstance(item, AssessmentRecord) for item in self.records):
            raise TypeError("records must be a tuple of AssessmentRecord values")
        if self.next_cursor is not None and not isinstance(self.next_cursor, AssessmentHistoryCursor):
            raise TypeError("next_cursor must be an AssessmentHistoryCursor or None")


class AssessmentRepository(Protocol):
    def active_operation(self): ...
    def close(self) -> None: ...
    def create_assessment(self, target: TargetReference, assessment_id: str | None = None) -> tuple[AssessmentRecord, AgentEvent]: ...
    def transition(self, assessment_id: str, state: AssessmentState, payload: dict[str, Any] | None = None,
                   *, failure_code: str | None = None, failure_message: str | None = None) -> tuple[AssessmentRecord, AgentEvent]: ...
    def append_event(self, assessment_id: str, event_type: EventType, payload: dict[str, Any] | None = None,
                     *, tool_id: str | None = None, severity: EventSeverity | None = None,
                     current_step: str | None = None) -> AgentEvent: ...
    def save_plan(self, plan: AgentPlan) -> AgentEvent: ...
    def start_execution(self, assessment_id: str, supplied_plan: AgentPlan) -> tuple[AssessmentRecord, AgentEvent, AgentPlan]: ...
    def get_assessment(self, assessment_id: str) -> AssessmentRecord: ...
    def list_assessments(self) -> tuple[AssessmentRecord, ...]: ...
    def list_assessments_page(self, *, limit: int = 100, before: AssessmentHistoryCursor | None = None,
                              state: AssessmentState | None = None) -> AssessmentPage: ...
    def get_plan(self, assessment_id: str) -> AgentPlan | None: ...
    def events(self, assessment_id: str, from_sequence: int = 0) -> tuple[AgentEvent, ...]: ...
    def collect_evidence(self, assessment_id: str, tool_id: str, payload: dict[str, Any]) -> tuple[EvidenceRecord, AgentEvent]: ...
    def get_evidence(self, evidence_id: str) -> EvidenceRecord: ...
    def recover_interrupted(self) -> tuple[tuple[AssessmentRecord, AgentEvent], ...]: ...


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value is not None else None


def _record(row: sqlite3.Row) -> AssessmentRecord:
    return AssessmentRecord(row["assessment_id"], AssessmentState(row["state"]), row["target_id"],
                            row["target_type"], row["plan_id"], row["current_step"],
                            _dt(row["created_at"]), _dt(row["updated_at"]), _dt(row["started_at"]),
                            _dt(row["ended_at"]), row["failure_code"], row["failure_message"], bool(row["interrupted"]))


def _mutable_graph_ids(value: Any, seen: set[int] | None = None) -> set[int]:
    """Collect mutable nodes so a custom deepcopy implementation cannot retain aliases."""
    if seen is None:
        seen = set()
    if value is None or isinstance(value, (str, bytes, int, float, bool, Enum)):
        return set()
    identity = id(value)
    if identity in seen:
        return set()
    seen.add(identity)
    result: set[int] = set()
    if isinstance(value, dict):
        result.add(identity)
        for key, item in value.items():
            result.update(_mutable_graph_ids(key, seen))
            result.update(_mutable_graph_ids(item, seen))
    elif isinstance(value, (list, set, bytearray)):
        result.add(identity)
        for item in value:
            result.update(_mutable_graph_ids(item, seen))
    elif isinstance(value, tuple):
        for item in value:
            result.update(_mutable_graph_ids(item, seen))
    elif hasattr(value, "__dict__"):
        result.add(identity)
        result.update(_mutable_graph_ids(vars(value), seen))
    elif hasattr(type(value), "__slots__"):
        result.add(identity)
        slots = type(value).__slots__
        if isinstance(slots, str):
            slots = (slots,)
        for slot in slots:
            if slot not in {"__dict__", "__weakref__"} and hasattr(value, slot):
                result.update(_mutable_graph_ids(getattr(value, slot), seen))
    return result


def _filesystem_kind(path: Path) -> str | None:
    """Return local/remote when the host can identify the database filesystem."""
    if os.name == "nt":
        try:
            import ctypes
            drive = path.drive
            if not drive:
                return None
            get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
            get_drive_type.argtypes = [ctypes.c_wchar_p]
            get_drive_type.restype = ctypes.c_uint
            kind = get_drive_type(f"{drive}\\")
        except (AttributeError, OSError):
            return None
        if kind == 4:  # DRIVE_REMOTE
            return "remote"
        if kind in {2, 3, 5, 6}:  # removable, fixed, optical, RAM disk
            return "local"
        return None
    if sys.platform.startswith("linux"):
        try:
            resolved = str(path.resolve())
            best_mount = ""
            best_type = None
            with open("/proc/self/mountinfo", "r", encoding="utf-8") as mounts:
                for line in mounts:
                    fields = line.split()
                    separator = fields.index("-")
                    mount_point = (fields[4].replace("\\040", " ").replace("\\011", "\t")
                                   .replace("\\134", "\\"))
                    if (resolved == mount_point or resolved.startswith(mount_point.rstrip("/") + "/")) and len(mount_point) > len(best_mount):
                        best_mount, best_type = mount_point, fields[separator + 1]
            if best_type is None:
                return None
            if best_type.lower() in {"nfs", "nfs4", "cifs", "smb3", "9p", "ceph", "afs", "davfs", "sshfs", "glusterfs"}:
                return "remote"
            if best_type.lower() in {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "tmpfs", "vfat", "exfat"}:
                return "local"
        except (OSError, ValueError, IndexError):
            return None
    return None


# --------------------------------------------------------------------------- schema
# Version history:
#   0  unversioned databases written before Phase 26 (same tables; owner_id may be
#      missing on the oldest ones)
#   1  base schema, normalized: every table and index, owner_id column, and the
#      schema_migrations log
#   2  Phase 26: index on assessments(state) for recovery and dashboards. The
#      INTERRUPTED state needs no column change; earlier rows keep their states.
SCHEMA_VERSION = 2

_BASE_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS assessments (
        assessment_id TEXT PRIMARY KEY,
        state TEXT NOT NULL,
        target_id TEXT NOT NULL,
        target_type TEXT NOT NULL,
        owner_id TEXT,
        plan_id TEXT,
        current_step TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        started_at TEXT,
        ended_at TEXT,
        failure_code TEXT,
        failure_message TEXT,
        interrupted INTEGER NOT NULL DEFAULT 0 CHECK (interrupted IN (0,1))
    )""",
    """CREATE TABLE IF NOT EXISTS plans (
        assessment_id TEXT PRIMARY KEY REFERENCES assessments(assessment_id),
        plan_id TEXT NOT NULL UNIQUE,
        fingerprint TEXT NOT NULL,
        plan_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS events (
        event_id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL REFERENCES assessments(assessment_id),
        sequence INTEGER NOT NULL CHECK (sequence >= 0),
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        source_component TEXT NOT NULL,
        tool_id TEXT,
        severity TEXT,
        event_json TEXT NOT NULL,
        UNIQUE (assessment_id, sequence)
    )""",
    "CREATE INDEX IF NOT EXISTS events_assessment_sequence ON events(assessment_id, sequence)",
    """CREATE TABLE IF NOT EXISTS runtime_leases (
        owner_id TEXT PRIMARY KEY,
        lease_expires_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS assessment_owners (
        assessment_id TEXT PRIMARY KEY REFERENCES assessments(assessment_id),
        owner_id TEXT NOT NULL REFERENCES runtime_leases(owner_id)
    )""",
    """CREATE TABLE IF NOT EXISTS evidence (
        evidence_id TEXT PRIMARY KEY,
        assessment_id TEXT NOT NULL REFERENCES assessments(assessment_id),
        tool_id TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        byte_size INTEGER NOT NULL CHECK (byte_size >= 0),
        created_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS evidence_assessment ON evidence(assessment_id, created_at)",
    """CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TEXT NOT NULL
    )""",
)


def _migration_1_base_schema(connection) -> None:
    # Individual statements, never executescript(): executescript commits the
    # open transaction, which would break the all-or-nothing guarantee.
    for statement in _BASE_SCHEMA:
        connection.execute(statement)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(assessments)").fetchall()}
    if "owner_id" not in columns:
        connection.execute("ALTER TABLE assessments ADD COLUMN owner_id TEXT")


def _migration_2_state_index(connection) -> None:
    connection.execute("CREATE INDEX IF NOT EXISTS assessments_state ON assessments(state, created_at)")


MIGRATIONS = (
    (1, "base_schema", _migration_1_base_schema),
    (2, "assessment_state_index", _migration_2_state_index),
)


class SQLiteAssessmentRepository:
    """SQLite runtime state for a single host on a verified local filesystem.

    Network/shared filesystems are unsupported: SQLite WAL and OS advisory locks
    are relied on together. Set ``local_filesystem_confirmed=True`` only when the
    host cannot identify a known-local filesystem and the operator has verified it.
    """

    def __init__(self, database: str | Path, *, timeout_seconds: float = 5.0,
                 lease_seconds: float = 30.0, heartbeat_interval_seconds: float | None = None,
                 local_filesystem_confirmed: bool = False):
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if (isinstance(lease_seconds, bool) or not isinstance(lease_seconds, (int, float)) or
                not math.isfinite(lease_seconds) or lease_seconds <= 0):
            raise ValueError("lease_seconds must be positive")
        heartbeat = lease_seconds / 3 if heartbeat_interval_seconds is None else heartbeat_interval_seconds
        if (isinstance(heartbeat, bool) or not isinstance(heartbeat, (int, float)) or
                not math.isfinite(heartbeat) or not 0 < heartbeat < lease_seconds):
            raise ValueError("heartbeat_interval_seconds must be positive and shorter than the lease")
        if not isinstance(local_filesystem_confirmed, bool):
            raise TypeError("local_filesystem_confirmed must be a boolean")
        self.database = str(database)
        self._lock = RLock()
        self._operation_condition = Condition(self._lock)
        self._active_operations = 0
        self._operation_threads: dict[int, int] = {}
        self._closing = False
        self._closed = False
        self._close_in_progress = False
        self.runtime_id = str(uuid4())
        self._lease_seconds = float(lease_seconds)
        self._heartbeat_interval = float(heartbeat)
        self._lease_stop = Event()
        self._lease_thread: Thread | None = None
        self._lease_lock: _OwnerLock | None = None
        self._unresolved_recoveries: tuple[str, ...] = ()
        database_path = Path(self.database).resolve()
        self._owner_lock_base = str(database_path)
        storage_kind = _filesystem_kind(database_path)
        if storage_kind == "remote" or (storage_kind is None and not local_filesystem_confirmed):
            raise PersistenceError("SQLite runtime ownership requires a verified local filesystem")
        try:
            private_database(self.database)
        except OSError as exc:
            raise PersistenceError("could not initialize SQLite assessment repository") from exc
        try:
            self._connection = sqlite3.connect(self.database, timeout=float(timeout_seconds),
                                               check_same_thread=False, isolation_level=None)
            self._connection.row_factory = sqlite3.Row
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.execute("PRAGMA busy_timeout=5000")
            journal_mode = self._connection.execute("PRAGMA journal_mode=WAL").fetchone()
            if not journal_mode or str(journal_mode[0]).casefold() != "wal":
                raise PersistenceError("SQLite WAL journal mode could not be established")
            self._initialize()
            self._lease_lock = _OwnerLock(self._owner_lock_path(self.runtime_id), acquire=True)
            self._renew_lease()
            self._lease_thread = Thread(target=self._heartbeat, name="treatmind-sqlite-lease", daemon=True)
            self._lease_thread.start()
        except sqlite3.Error as exc:
            try:
                if self._lease_lock is not None:
                    self._lease_lock.release()
                if hasattr(self, "_connection"):
                    self._connection.close()
            except Exception:
                pass
            raise PersistenceError("could not initialize SQLite assessment repository") from exc
        except Exception:
            if self._lease_lock is not None:
                self._lease_lock.release()
            if hasattr(self, "_connection"):
                self._connection.close()
            raise

    def _initialize(self) -> None:
        """Bring the database to ``SCHEMA_VERSION`` with ordered, idempotent migrations.

        ``PRAGMA user_version`` records the applied version. Each migration and its
        version bump run in one ``BEGIN IMMEDIATE`` transaction: an interrupted
        migration rolls back completely and is simply applied again on the next
        start. Existing rows are never rewritten. A database written by newer
        software is refused rather than modified.
        """
        with self._lock:
            version = int(self._connection.execute("PRAGMA user_version").fetchone()[0])
            if version > SCHEMA_VERSION:
                raise PersistenceError(f"database schema version {version} is newer than the supported "
                                       f"version {SCHEMA_VERSION}; upgrade TreatMind before opening it")
            for number, name, apply in MIGRATIONS:
                if number <= version:
                    continue
                with self._transaction():
                    # Re-read under the write lock: another process may have migrated.
                    current = int(self._connection.execute("PRAGMA user_version").fetchone()[0])
                    if current >= number:
                        version = current
                        continue
                    apply(self._connection)
                    self._connection.execute(
                        "INSERT OR REPLACE INTO schema_migrations(version,name,applied_at) VALUES(?,?,?)",
                        (number, name, _utc_now().isoformat()))
                    self._connection.execute(f"PRAGMA user_version={int(number)}")
                version = number
            with self._transaction():
                ensure_event_log(self._connection)

    def schema_version(self) -> int:
        with self._lock:
            return int(self._connection.execute("PRAGMA user_version").fetchone()[0])

    def _owner_lock_path(self, owner_id: str) -> Path:
        return Path(f"{self._owner_lock_base}.owner-{owner_id}.lock")

    def _renew_lease(self) -> None:
        if self._lease_lock is not None and not self._lease_lock.acquired:
            raise PersistenceError("runtime ownership lock is unavailable")
        expires = (_utc_now().timestamp() + self._lease_seconds)
        expires_at = datetime.fromtimestamp(expires, timezone.utc).isoformat()
        with self._lock, self._transaction():
            self._connection.execute(
                "INSERT INTO runtime_leases(owner_id,lease_expires_at) VALUES(?,?) "
                "ON CONFLICT(owner_id) DO UPDATE SET lease_expires_at=excluded.lease_expires_at",
                (self.runtime_id, expires_at))

    def _heartbeat(self) -> None:
        while not self._lease_stop.wait(self._heartbeat_interval):
            try:
                self._renew_lease()
            except Exception:
                # The OS owner lock remains held, so other processes cannot recover
                # this runtime's assessments while a transient SQLite error is unresolved.
                self._lease_stop.set()
                return

    def renew_lease(self) -> None:
        """Renew this process's database lease or fail closed."""
        self._renew_lease()

    @property
    def unresolved_recoveries(self) -> tuple[str, ...]:
        with self._lock:
            return self._unresolved_recoveries

    @contextmanager
    def active_operation(self):
        """Pin runtime ownership until preparation or execution has safely returned."""
        thread_id = get_ident()
        with self._operation_condition:
            if self._closing or self._closed:
                raise LifecycleError("runtime is shutting down")
            self._active_operations += 1
            self._operation_threads[thread_id] = self._operation_threads.get(thread_id, 0) + 1
        try:
            yield
        finally:
            with self._operation_condition:
                self._active_operations -= 1
                remaining = self._operation_threads[thread_id] - 1
                if remaining:
                    self._operation_threads[thread_id] = remaining
                else:
                    del self._operation_threads[thread_id]
                self._operation_condition.notify_all()

    @contextmanager
    def _transaction(self):
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            yield
            self._connection.execute("COMMIT")
        except Exception as exc:
            if self._connection.in_transaction:
                self._connection.execute("ROLLBACK")
            if isinstance(exc, sqlite3.Error):
                raise PersistenceError("SQLite transaction failed") from exc
            raise

    def _read_record(self, assessment_id: str) -> AssessmentRecord:
        row = self._connection.execute("SELECT * FROM assessments WHERE assessment_id=?", (assessment_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown assessment_id: {assessment_id}")
        return _record(row)

    def _assert_assessment_owner(self, assessment_id: str) -> None:
        row = self._connection.execute(
            "SELECT a.owner_id AS record_owner,o.owner_id AS mapping_owner "
            "FROM assessments a LEFT JOIN assessment_owners o ON o.assessment_id=a.assessment_id "
            "WHERE a.assessment_id=?", (assessment_id,)).fetchone()
        if (row is None or row["record_owner"] != self.runtime_id or
                row["mapping_owner"] != self.runtime_id or row["record_owner"] != row["mapping_owner"]):
            raise LifecycleError("assessment is owned by another runtime")

    def _insert_event(self, assessment_id, event_type, payload, *, tool_id=None, severity=None):
        row = self._connection.execute(
            "SELECT COALESCE(MAX(sequence), -1) + 1 AS next_sequence FROM events WHERE assessment_id=?",
            (assessment_id,)).fetchone()
        event = AgentEvent(assessment_id, int(row["next_sequence"]), event_type, "agent.runtime", payload,
                           tool_id=tool_id, severity=severity)
        self._connection.execute(
            "INSERT INTO events(event_id,assessment_id,sequence,timestamp,event_type,source_component,tool_id,severity,event_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (event.event_id, event.assessment_id, event.sequence, event.timestamp.isoformat(), event.event_type.value,
             event.source_component, event.tool_id, event.severity.value if event.severity else None,
             json.dumps(event.to_dict(), ensure_ascii=False, separators=(",", ":"))))
        append_agent_event(self._connection, event)
        return event

    def create_assessment(self, target: TargetReference, assessment_id: str | None = None):
        if not isinstance(target, TargetReference):
            raise TypeError("target must be a TargetReference")
        self._renew_lease()
        assessment_id = assessment_id or str(uuid4())
        validate_identifier(assessment_id, "assessment_id")
        now = _utc_now().isoformat()
        with self._lock, self._transaction():
            self._connection.execute(
                "INSERT INTO assessments(assessment_id,state,target_id,target_type,owner_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                (assessment_id, AssessmentState.CREATED.value, target.target_id, target.target_type,
                 self.runtime_id, now, now))
            self._connection.execute("INSERT INTO assessment_owners(assessment_id,owner_id) VALUES(?,?)",
                                     (assessment_id, self.runtime_id))
            event = self._insert_event(assessment_id, EventType.ASSESSMENT_CREATED,
                                       {"state": AssessmentState.CREATED.value, "target_type": target.target_type})
            record = self._read_record(assessment_id)
        return record, event

    def transition(self, assessment_id, state, payload=None, *, failure_code=None, failure_message=None):
        self._renew_lease()
        validate_identifier(assessment_id, "assessment_id")
        if not isinstance(state, AssessmentState) or state not in STATE_EVENTS:
            raise TypeError("state must be a supported AssessmentState")
        with self._lock, self._transaction():
            current = self._read_record(assessment_id)
            self._assert_assessment_owner(assessment_id)
            if state not in TRANSITIONS[current.state]:
                raise InvalidTransitionError(f"invalid assessment transition {current.state.value} -> {state.value}")
            now = _utc_now().isoformat()
            started = now if state is AssessmentState.RUNNING and current.started_at is None else (current.started_at.isoformat() if current.started_at else None)
            ended = now if state in TERMINAL_STATES else (current.ended_at.isoformat() if current.ended_at else None)
            failed = state is AssessmentState.FAILED
            self._connection.execute(
                "UPDATE assessments SET state=?,updated_at=?,started_at=?,ended_at=?,failure_code=?,failure_message=? WHERE assessment_id=?",
                (state.value, now, started, ended, failure_code if failed else current.failure_code,
                 failure_message if failed else current.failure_message, assessment_id))
            body = dict(payload or {})
            body["state"] = state.value
            event = self._insert_event(assessment_id, STATE_EVENTS[state], body,
                                       severity=EventSeverity.ERROR if failed else None)
            return self._read_record(assessment_id), event

    def append_event(self, assessment_id, event_type, payload=None, *, tool_id=None, severity=None, current_step=None):
        self._renew_lease()
        validate_identifier(assessment_id, "assessment_id")
        with self._lock, self._transaction():
            record = self._read_record(assessment_id)
            # An assessment belongs to the process that runs it. A report of an ended one changes nothing about it, so a later process may add that.
            if not (event_type is EventType.REPORT_GENERATED and record.state in TERMINAL_STATES and current_step is None):
                self._assert_assessment_owner(assessment_id)
            if current_step is not None:
                validate_identifier(current_step, "current_step")
                self._connection.execute("UPDATE assessments SET current_step=?,updated_at=? WHERE assessment_id=?",
                                         (current_step, _utc_now().isoformat(), assessment_id))
            event = self._insert_event(assessment_id, event_type, payload or {}, tool_id=tool_id, severity=severity)
        return event

    def collect_evidence(self, assessment_id: str, tool_id: str,
                         payload: dict[str, Any]) -> tuple[EvidenceRecord, AgentEvent]:
        """Persist bounded evidence and its reference event in one transaction."""
        validate_identifier(assessment_id, "assessment_id")
        validate_identifier(tool_id, "tool_id")
        frozen_payload = freeze_json_object(payload, "evidence payload", MAX_EVIDENCE_BYTES)
        canonical = json.dumps(thaw_json(frozen_payload), ensure_ascii=False, sort_keys=True,
                               separators=(",", ":"), allow_nan=False)
        encoded = canonical.encode("utf-8")
        if len(encoded) > MAX_EVIDENCE_BYTES:
            raise ValueError(f"evidence payload exceeds maximum size of {MAX_EVIDENCE_BYTES} bytes")
        evidence_id = str(uuid4())
        created_at = _utc_now()
        reference = EvidenceReference(evidence_id, assessment_id, tool_id,
                                      "sha256:" + hashlib.sha256(encoded).hexdigest(),
                                      len(encoded), created_at)
        record = EvidenceRecord(reference, frozen_payload)
        self._renew_lease()
        with self._lock, self._transaction():
            assessment = self._read_record(assessment_id)
            self._assert_assessment_owner(assessment_id)
            if assessment.state is not AssessmentState.RUNNING:
                raise InvalidTransitionError("evidence can only be collected for a running assessment")
            plan_row = self._connection.execute(
                "SELECT plan_json FROM plans WHERE assessment_id=? AND plan_id=?",
                (assessment_id, assessment.plan_id)).fetchone()
            if plan_row is None:
                raise LifecycleError("evidence requires an authoritative persisted plan")
            plan = AgentPlan.from_dict(json.loads(plan_row["plan_json"]))
            if not any(step.tool_id == tool_id for step in plan.steps):
                raise LifecycleError("evidence tool is not present in the persisted plan")
            self._connection.execute(
                "INSERT INTO evidence(evidence_id,assessment_id,tool_id,sha256,byte_size,created_at,payload_json) "
                "VALUES(?,?,?,?,?,?,?)",
                (evidence_id, assessment_id, tool_id, reference.sha256, reference.byte_size,
                 created_at.isoformat(), canonical))
            event = self._insert_event(assessment_id, EventType.EVIDENCE_COLLECTED,
                                       {"evidence_id": evidence_id, "sha256": reference.sha256,
                                        "byte_size": reference.byte_size}, tool_id=tool_id)
        return record, event

    def get_evidence(self, evidence_id: str) -> EvidenceRecord:
        validate_identifier(evidence_id, "evidence_id")
        with self._lock:
            try:
                row = self._connection.execute("SELECT * FROM evidence WHERE evidence_id=?",
                                               (evidence_id,)).fetchone()
                if row is None:
                    raise KeyError(f"unknown evidence_id: {evidence_id}")
                payload = json.loads(row["payload_json"])
                encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":"), allow_nan=False).encode("utf-8")
                digest = "sha256:" + hashlib.sha256(encoded).hexdigest()
                if len(encoded) != row["byte_size"] or digest != row["sha256"]:
                    raise PersistenceError("persisted evidence integrity validation failed")
                reference = EvidenceReference(row["evidence_id"], row["assessment_id"], row["tool_id"],
                                              digest, len(encoded), datetime.fromisoformat(row["created_at"]))
                return EvidenceRecord(reference, payload)
            except sqlite3.Error as exc:
                raise PersistenceError("could not read evidence") from exc

    def save_plan(self, plan: AgentPlan):
        if not isinstance(plan, AgentPlan):
            raise TypeError("plan must be an AgentPlan")
        self._renew_lease()
        data = thaw_json(freeze_json_object(plan.to_dict(), "plan", MAX_EVENT_PAYLOAD_BYTES))
        serialized = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with self._lock, self._transaction():
            record = self._read_record(plan.assessment_id)
            self._assert_assessment_owner(plan.assessment_id)
            if record.target_id != plan.target_ref.target_id or record.target_type != plan.target_ref.target_type:
                raise ValueError("plan target does not match assessment target")
            if record.state is not AssessmentState.PLANNING:
                raise InvalidTransitionError("plans can only be persisted while assessment is PLANNING")
            self._connection.execute(
                "INSERT INTO plans(assessment_id,plan_id,fingerprint,plan_json,created_at) VALUES(?,?,?,?,?)",
                (plan.assessment_id, plan.plan_id, plan.fingerprint, serialized, plan.created_at.isoformat()))
            self._connection.execute("UPDATE assessments SET plan_id=?,updated_at=? WHERE assessment_id=?",
                                     (plan.plan_id, _utc_now().isoformat(), plan.assessment_id))
            event = self._insert_event(plan.assessment_id, EventType.PLAN_CREATED,
                                       {"plan_id": plan.plan_id, "fingerprint": plan.fingerprint,
                                        "step_count": len(plan.steps)})
        return event

    def get_assessment(self, assessment_id: str) -> AssessmentRecord:
        validate_identifier(assessment_id, "assessment_id")
        with self._lock:
            try:
                return self._read_record(assessment_id)
            except sqlite3.Error as exc:
                raise PersistenceError("could not read assessment") from exc

    def list_assessments(self) -> tuple[AssessmentRecord, ...]:
        with self._lock:
            try:
                rows = self._connection.execute("SELECT * FROM assessments ORDER BY created_at,assessment_id").fetchall()
                return tuple(_record(row) for row in rows)
            except sqlite3.Error as exc:
                raise PersistenceError("could not list assessments") from exc

    def list_assessments_page(self, *, limit: int = 100,
                              before: AssessmentHistoryCursor | None = None,
                              state: AssessmentState | None = None) -> AssessmentPage:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("limit must be an integer between 1 and 500")
        if before is not None and not isinstance(before, AssessmentHistoryCursor):
            raise TypeError("before must be an AssessmentHistoryCursor")
        if state is not None and not isinstance(state, AssessmentState):
            raise TypeError("state must be an AssessmentState or None")
        clauses = []
        values: list[Any] = []
        if before is not None:
            clauses.append("(created_at < ? OR (created_at = ? AND assessment_id < ?))")
            timestamp = before.created_at.isoformat()
            values.extend((timestamp, timestamp, before.assessment_id))
        if state is not None:
            clauses.append("state=?")
            values.append(state.value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._lock:
            try:
                rows = self._connection.execute(
                    "SELECT * FROM assessments" + where +
                    " ORDER BY created_at DESC,assessment_id DESC LIMIT ?",
                    (*values, limit + 1)).fetchall()
                has_more = len(rows) > limit
                records = tuple(_record(row) for row in rows[:limit])
                cursor = (AssessmentHistoryCursor(records[-1].created_at, records[-1].assessment_id)
                          if has_more and records else None)
                return AssessmentPage(records, cursor)
            except sqlite3.Error as exc:
                raise PersistenceError("could not page assessment history") from exc

    def get_plan(self, assessment_id: str) -> AgentPlan | None:
        validate_identifier(assessment_id, "assessment_id")
        with self._lock:
            try:
                row = self._connection.execute("SELECT plan_json,fingerprint FROM plans WHERE assessment_id=?", (assessment_id,)).fetchone()
                if row is None:
                    return None
                plan = AgentPlan.from_dict(json.loads(row["plan_json"]))
                if plan.fingerprint != row["fingerprint"]:
                    raise ValueError("persisted plan fingerprint does not match canonical plan content")
                return plan
            except sqlite3.Error as exc:
                raise PersistenceError("could not read assessment plan") from exc

    @staticmethod
    def _canonical_plan(plan: AgentPlan) -> str:
        return json.dumps(plan.to_dict(), ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False)

    def start_execution(self, assessment_id: str, supplied_plan: AgentPlan) -> tuple[AssessmentRecord, AgentEvent, AgentPlan]:
        """Atomically verify a supplied plan against persisted content and start it."""
        self._renew_lease()
        validate_identifier(assessment_id, "assessment_id")
        if not isinstance(supplied_plan, AgentPlan) or supplied_plan.assessment_id != assessment_id:
            raise ValueError("plan must be the persisted plan for this assessment")
        with self._lock, self._transaction():
            record = self._read_record(assessment_id)
            self._assert_assessment_owner(assessment_id)
            row = self._connection.execute(
                "SELECT plan_id,fingerprint,plan_json FROM plans WHERE assessment_id=?",
                (assessment_id,)).fetchone()
            if row is None or record.plan_id is None:
                raise ValueError("assessment has no persisted plan")
            persisted = AgentPlan.from_dict(json.loads(row["plan_json"]))
            if (persisted.plan_id != row["plan_id"] or persisted.fingerprint != row["fingerprint"] or
                    self._canonical_plan(supplied_plan) != self._canonical_plan(persisted)):
                raise ValueError("supplied plan does not exactly match the persisted plan")
            if record.plan_id != persisted.plan_id:
                raise ValueError("persisted plan identity does not match the assessment")
            if record.state is not AssessmentState.READY:
                raise InvalidTransitionError("assessment must be READY before execution")
            now = _utc_now().isoformat()
            self._connection.execute(
                "UPDATE assessments SET state=?,updated_at=?,started_at=? WHERE assessment_id=?",
                (AssessmentState.RUNNING.value, now, now, assessment_id))
            event = self._insert_event(assessment_id, STATE_EVENTS[AssessmentState.RUNNING],
                                       {"state": AssessmentState.RUNNING.value})
            return self._read_record(assessment_id), event, persisted

    def events(self, assessment_id: str, from_sequence: int = 0) -> tuple[AgentEvent, ...]:
        validate_identifier(assessment_id, "assessment_id")
        if isinstance(from_sequence, bool) or not isinstance(from_sequence, int) or from_sequence < 0:
            raise ValueError("from_sequence must be a nonnegative integer")
        with self._lock:
            try:
                rows = self._connection.execute(
                    "SELECT event_json FROM events WHERE assessment_id=? AND sequence>=? ORDER BY sequence",
                    (assessment_id, from_sequence)).fetchall()
                return tuple(AgentEvent.from_dict(json.loads(row["event_json"])) for row in rows)
            except sqlite3.Error as exc:
                raise PersistenceError("could not replay assessment events") from exc

    def recover_interrupted(self) -> tuple[tuple[AssessmentRecord, AgentEvent], ...]:
        recovered = []
        unresolved = []
        active_values = tuple(state.value for state in (AssessmentState.CREATED, AssessmentState.VALIDATING,
                                                         AssessmentState.PLANNING, AssessmentState.READY,
                                                         AssessmentState.RUNNING, AssessmentState.CANCELLING))
        with self._lock:
            rows = self._connection.execute(
                "SELECT a.assessment_id,a.owner_id AS record_owner,o.owner_id AS mapping_owner,l.lease_expires_at FROM assessments a "
                "LEFT JOIN assessment_owners o ON o.assessment_id=a.assessment_id "
                "LEFT JOIN runtime_leases l ON l.owner_id=o.owner_id "
                "WHERE a.state IN (?,?,?,?,?,?) ORDER BY a.created_at", active_values).fetchall()
        now = _utc_now().isoformat()
        for row in rows:
            assessment_id = row["assessment_id"]
            owner_id, mapping_owner, expires_at = row["record_owner"], row["mapping_owner"], row["lease_expires_at"]
            if owner_id is None or mapping_owner is None or owner_id != mapping_owner or expires_at is None:
                unresolved.append(assessment_id)
                continue
            if expires_at > now:
                continue
            try:
                stale_owner_lock = _OwnerLock(self._owner_lock_path(owner_id), acquire=False)
            except OSError:
                unresolved.append(assessment_id)
                continue
            if not stale_owner_lock.acquired:
                unresolved.append(assessment_id)
                continue
            try:
                with self._lock, self._transaction():
                    current_owner = self._connection.execute(
                        "SELECT a.owner_id AS record_owner,o.owner_id AS mapping_owner,l.lease_expires_at "
                        "FROM assessments a LEFT JOIN assessment_owners o ON o.assessment_id=a.assessment_id "
                        "LEFT JOIN runtime_leases l ON l.owner_id=o.owner_id WHERE a.assessment_id=?",
                        (assessment_id,)).fetchone()
                    current = self._read_record(assessment_id)
                    if (current.state not in ACTIVE_STATES or current_owner is None or
                            current_owner["record_owner"] != owner_id or current_owner["mapping_owner"] != owner_id or
                            current_owner["lease_expires_at"] is None or
                            current_owner["lease_expires_at"] > _utc_now().isoformat()):
                        continue
                    now = _utc_now().isoformat()
                    previous_state = current.state.value
                    # Every step that started but has no recorded outcome may have
                    # partially run. It is marked uncertain and is never retried.
                    open_steps = self._open_steps(assessment_id)
                    for step in open_steps:
                        self._insert_event(assessment_id, EventType.TOOL_INTERRUPTED,
                                           {"step_id": step["step_id"], "operation_id": step["operation_id"],
                                            "outcome_certainty": "uncertain", "automatic_retry": False,
                                            "recovery": "operator_review_required"},
                                           tool_id=step["tool_id"], severity=EventSeverity.ERROR)
                    self._connection.execute(
                        "UPDATE assessments SET state=?,updated_at=?,ended_at=?,failure_code=?,failure_message=?,interrupted=1 WHERE assessment_id=?",
                        (AssessmentState.INTERRUPTED.value, now, now, "process_interrupted",
                         "Assessment was interrupted by process shutdown; scanners were not restarted.", assessment_id))
                    event = self._insert_event(assessment_id, EventType.ASSESSMENT_INTERRUPTED,
                                               {"state": AssessmentState.INTERRUPTED.value,
                                                "previous_state": previous_state,
                                                "failure_code": "process_interrupted", "interrupted": True,
                                                "uncertain_steps": [step["step_id"] for step in open_steps],
                                                "automatic_retry": False},
                                               severity=EventSeverity.ERROR)
                    recovered.append((self._read_record(assessment_id), event))
            finally:
                stale_owner_lock.release()
        with self._lock:
            self._unresolved_recoveries = tuple(sorted(set(unresolved)))
        return tuple(recovered)

    def _open_steps(self, assessment_id: str) -> list[dict]:
        """Steps with a tool.started event and no later completed/failed/interrupted event."""
        open_steps: dict[str, dict] = {}
        rows = self._connection.execute(
            "SELECT event_type,tool_id,event_json FROM events WHERE assessment_id=? AND event_type IN (?,?,?,?,?) "
            "ORDER BY sequence", (assessment_id, EventType.TOOL_STARTED.value, EventType.TOOL_COMPLETED.value,
                                  EventType.TOOL_FAILED.value, EventType.TOOL_SKIPPED.value, EventType.TOOL_INTERRUPTED.value)).fetchall()
        for row in rows:
            payload = json.loads(row["event_json"]).get("payload", {})
            step_id = payload.get("step_id")
            if not isinstance(step_id, str):
                continue
            if row["event_type"] == EventType.TOOL_STARTED.value:
                open_steps[step_id] = {"step_id": step_id, "tool_id": row["tool_id"],
                                       "operation_id": payload.get("operation_id")}
            else:
                open_steps.pop(step_id, None)
        return list(open_steps.values())

    def close(self) -> None:
        thread_id = get_ident()
        with self._operation_condition:
            if self._operation_threads.get(thread_id, 0):
                raise LifecycleError("cannot close the runtime from inside an active operation")
            if self._closed:
                return
            if self._close_in_progress:
                while not self._closed:
                    self._operation_condition.wait()
                return
            self._closing = True
            self._close_in_progress = True
            while self._active_operations:
                self._operation_condition.wait()

        self._lease_stop.set()
        if self._lease_thread is not None:
            self._lease_thread.join(timeout=max(1.0, self._heartbeat_interval * 2))
        failure: Exception | None = None
        try:
            with self._lock:
                try:
                    with self._transaction():
                        self._connection.execute("UPDATE runtime_leases SET lease_expires_at=? WHERE owner_id=?",
                                                 (_utc_now().isoformat(), self.runtime_id))
                except Exception as exc:
                    failure = exc
                try:
                    self._connection.close()
                except Exception as exc:
                    failure = failure or exc
        finally:
            try:
                if self._lease_lock is not None:
                    self._lease_lock.release()
            finally:
                with self._operation_condition:
                    self._closed = True
                    self._close_in_progress = False
                    self._operation_condition.notify_all()
        if failure is not None:
            raise PersistenceError("runtime closed, but lease cleanup could not be confirmed") from failure

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()


class EventBus:
    """Synchronous, ordered delivery after successful repository commit."""

    def __init__(self, repository: AssessmentRepository, *, recover_on_startup: bool = True):
        self.repository = repository
        self._lock = RLock()
        self._subscribers: dict[str, Callable[[AgentEvent], Any]] = {}
        self._pending: list[AgentEvent] = []
        self._dispatching = False
        self.subscriber_errors: list[tuple[str, str]] = []
        if recover_on_startup:
            for _, event in repository.recover_interrupted():
                self._dispatch_persisted(event)

    def subscribe(self, callback: Callable[[AgentEvent], Any]) -> str:
        if not callable(callback):
            raise TypeError("subscriber must be callable")
        token = str(uuid4())
        with self._lock:
            self._subscribers[token] = callback
        return token

    def unsubscribe(self, token: str) -> bool:
        with self._lock:
            return self._subscribers.pop(token, None) is not None

    def emit(self, assessment_id: str, event_type: EventType, payload: dict[str, Any] | None = None,
             *, tool_id: str | None = None, severity: EventSeverity | None = None,
             current_step: str | None = None) -> AgentEvent:
        with self._lock:
            event = self.repository.append_event(assessment_id, event_type, payload,
                                                 tool_id=tool_id, severity=severity, current_step=current_step)
            self._dispatch_persisted(event)
            return event

    def transition(self, assessment_id: str, state: AssessmentState, payload: dict[str, Any] | None = None,
                   *, failure_code: str | None = None, failure_message: str | None = None):
        with self._lock:
            record, event = self.repository.transition(assessment_id, state, payload,
                                                       failure_code=failure_code, failure_message=failure_message)
            self._dispatch_persisted(event)
            return record, event

    def create_assessment(self, target: TargetReference, assessment_id: str | None = None):
        with self._lock:
            record, event = self.repository.create_assessment(target, assessment_id)
            self._dispatch_persisted(event)
            return record

    def save_plan(self, plan: AgentPlan) -> AgentEvent:
        with self._lock:
            event = self.repository.save_plan(plan)
            self._dispatch_persisted(event)
            return event

    def start_execution(self, assessment_id: str, supplied_plan: AgentPlan) -> tuple[AssessmentRecord, AgentPlan]:
        with self._lock:
            record, event, persisted = self.repository.start_execution(assessment_id, supplied_plan)
            self._dispatch_persisted(event)
            return record, persisted

    def replay(self, assessment_id: str, from_sequence: int = 0) -> tuple[AgentEvent, ...]:
        return self.repository.events(assessment_id, from_sequence)

    def collect_evidence(self, assessment_id: str, tool_id: str,
                         payload: dict[str, Any]) -> EvidenceRecord:
        with self._lock:
            record, event = self.repository.collect_evidence(assessment_id, tool_id, payload)
            self._dispatch_persisted(event)
            return record

    def _dispatch_persisted(self, event: AgentEvent) -> None:
        # Hold the reentrant lock across delivery to serialize concurrent emits.
        # Nested publishes append to the queue and are delivered after the current event.
        with self._lock:
            self._pending.append(event)
            if self._dispatching:
                return
            self._dispatching = True
            try:
                while self._pending:
                    current = self._pending.pop(0)
                    for token, callback in tuple(self._subscribers.items()):
                        try:
                            callback(current)
                        except Exception as exc:
                            self.subscriber_errors.append((token, type(exc).__name__))
            finally:
                self._dispatching = False


class AssessmentLifecycleManager:
    def __init__(self, event_bus: EventBus):
        self.event_bus = event_bus
        self.repository = event_bus.repository
        self._guard = RLock()
        self._assessment_locks: dict[str, RLock] = {}
        self._cancel: dict[str, Event] = {}
        self._active_steps: set[str] = set()

    def _lock_for(self, assessment_id: str) -> RLock:
        with self._guard:
            return self._assessment_locks.setdefault(assessment_id, RLock())

    def create(self, target: TargetReference, assessment_id: str | None = None) -> AssessmentRecord:
        record = self.event_bus.create_assessment(target, assessment_id)
        with self._guard:
            self._assessment_locks[record.assessment_id] = RLock()
            self._cancel[record.assessment_id] = Event()
        return record

    def transition(self, assessment_id: str, state: AssessmentState, payload: dict[str, Any] | None = None) -> AssessmentRecord:
        with self._lock_for(assessment_id):
            return self.event_bus.transition(assessment_id, state, payload)[0]

    def start_execution(self, assessment_id: str, supplied_plan: AgentPlan) -> tuple[AssessmentRecord, AgentPlan]:
        with self._lock_for(assessment_id):
            return self.event_bus.start_execution(assessment_id, supplied_plan)

    def fail(self, assessment_id: str, error: BaseException | str) -> AssessmentRecord:
        code = error if isinstance(error, str) else error.code if isinstance(error, AssessmentProblem) else type(error).__name__
        message = str(error) if isinstance(error, AssessmentProblem) else f"An internal error stopped the assessment ({code[:80]}). Its details were not stored, because they could contain private data."
        try:
            validate_identifier(code, "failure_code")
        except ValueError:
            code = "assessment_error"
        with self._lock_for(assessment_id):
            return self.event_bus.transition(
                assessment_id, AssessmentState.FAILED, {"failure_code": code, "failure_message": message},
                failure_code=code,
                failure_message=message)[0]

    def request_cancellation(self, assessment_id: str) -> bool:
        lock = self._lock_for(assessment_id)
        with lock:
            record = self.repository.get_assessment(assessment_id)
            if record.state in TERMINAL_STATES:
                return False
            token = self._cancel.setdefault(assessment_id, Event())
            token.set()
            try:
                if record.state is not AssessmentState.CANCELLING:
                    self.event_bus.transition(assessment_id, AssessmentState.CANCELLING,
                                              {"cooperative": True})
                operation_active = assessment_id in self._active_steps
                if not operation_active:
                    self.event_bus.transition(assessment_id, AssessmentState.CANCELLED,
                                              {"cooperative": True})
            except Exception:
                latest = self.repository.get_assessment(assessment_id)
                if latest.state is record.state:
                    token.clear()
                raise
            return True

    def cancellation_requested(self, assessment_id: str) -> bool:
        with self._guard:
            token = self._cancel.get(assessment_id)
        return token.is_set() if token else False

    def begin_step(self, assessment_id: str, step_id: str, tool_id: str, operation_id: str) -> bool:
        with self._lock_for(assessment_id):
            if self.cancellation_requested(assessment_id):
                return False
            if self.repository.get_assessment(assessment_id).state is not AssessmentState.RUNNING:
                return False
            self.event_bus.emit(assessment_id, EventType.TOOL_SELECTED,
                                {"operation_id": operation_id, "step_id": step_id}, tool_id=tool_id)
            if self.cancellation_requested(assessment_id):
                return False
            self._active_steps.add(assessment_id)
            try:
                self.event_bus.emit(assessment_id, EventType.TOOL_STARTED,
                                    {"operation_id": operation_id, "step_id": step_id},
                                    tool_id=tool_id, current_step=step_id)
            except Exception:
                self._active_steps.discard(assessment_id)
                raise
            return True

    def end_step(self, assessment_id: str) -> None:
        with self._lock_for(assessment_id):
            self._active_steps.discard(assessment_id)

    def finish_cancellation(self, assessment_id: str) -> AssessmentRecord:
        with self._lock_for(assessment_id):
            record = self.repository.get_assessment(assessment_id)
            if record.state is AssessmentState.CANCELLED:
                return record
            if record.state is not AssessmentState.CANCELLING:
                raise InvalidTransitionError("assessment is not cancelling")
            if assessment_id in self._active_steps:
                raise InvalidTransitionError("cannot finish cancellation while a synchronous step is still running")
            return self.event_bus.transition(assessment_id, AssessmentState.CANCELLED,
                                             {"cooperative": True})[0]


@dataclass(frozen=True)
class PreparedAssessment:
    record: AssessmentRecord
    plan: AgentPlan
    decisions: tuple[Any, ...]


@dataclass(frozen=True)
class AssessmentExecution:
    record: AssessmentRecord
    engine_results: tuple[Any, ...]


class _StepMonitor:
    """Connects one running tool with the console, and lets a cancellation stop it."""

    def __init__(self, runtime: "AgentRuntime", assessment_id: str, step):
        self._runtime, self._assessment_id, self._step = runtime, assessment_id, step

    def cancelled(self) -> bool:
        return self._runtime.lifecycle.cancellation_requested(self._assessment_id)

    def receive(self, message) -> None:
        observer = self._runtime.console_observer
        if observer is not None:
            try:
                observer(self._assessment_id, self._step.step_id, self._step.tool_id, message)
            except Exception:
                self._runtime.observer_errors += 1


class AgentRuntime:
    """Coordinates validation, deterministic planning, adapter execution, and lifecycle events."""

    def __init__(self, lifecycle: AssessmentLifecycleManager, planner: DeterministicPlanner,
                 adapter: EngineAdapter):
        if not isinstance(lifecycle, AssessmentLifecycleManager):
            raise TypeError("lifecycle must be an AssessmentLifecycleManager")
        if not isinstance(planner, DeterministicPlanner):
            raise TypeError("planner must be a DeterministicPlanner")
        if not isinstance(adapter, EngineAdapter):
            raise TypeError("adapter must be an EngineAdapter")
        self.lifecycle = lifecycle
        self.event_bus = lifecycle.event_bus
        self.repository = lifecycle.repository
        self.planner = planner
        self.adapter = adapter
        # Opt-in platform behavior; library callers keep the original behavior.
        self.capture_evidence = False
        self.execution_observer: Callable[[str, str, Any], Any] | None = None
        # Receives (assessment, step, tool, ConsoleMessage) while a tool runs.
        self.console_observer: Callable[[str, str, str, Any], Any] | None = None
        self.observer_errors = 0

    def _observe(self, assessment_id: str, tool_id: str, execution: Any) -> None:
        """Hand a finished execution to the platform store before its events are published."""
        if self.execution_observer is None:
            return
        try:
            self.execution_observer(assessment_id, tool_id, execution)
        except Exception:
            self.observer_errors += 1  # reported by system health; it never changes an assessment's outcome

    @property
    def operation_rules(self):
        """The rules in force, or None when the parts were built by hand with their own list."""
        return self.adapter.policy_engine.operation_rules

    def prepare(self, target: BaseTarget, objective: str, assessment_id: str | None = None, *,
                authorization=None) -> PreparedAssessment:
        """Plan an assessment. ``authorization`` (``policy.Authorization``) holds what a person allowed for this one only."""
        if authorization is not None:
            if self.operation_rules is None:
                raise ValueError("this runtime has no operation rules; build it with create_runtime()")
            assessment_id = assessment_id or "assessment-" + str(uuid4())
            self.operation_rules.register(assessment_id, authorization)
        with self.repository.active_operation():
            return self._prepare(target, objective, assessment_id)

    def _prepare(self, target: BaseTarget, objective: str, assessment_id: str | None = None) -> PreparedAssessment:
        if not isinstance(target, BaseTarget):
            raise TypeError("target must be a TreatMind BaseTarget")
        target_ref = TargetReference(target.target_id, target.target_type)
        record = self.lifecycle.create(target_ref, assessment_id)
        try:
            self.lifecycle.transition(record.assessment_id, AssessmentState.VALIDATING)
            target.validate()
            scope = tuple(target.authorized_scope)
            self.event_bus.emit(record.assessment_id, EventType.TARGET_VALIDATED,
                                {"target_id": target.target_id, "target_type": target.target_type,
                                 "scope_count": len(scope)})
            self.lifecycle.transition(record.assessment_id, AssessmentState.PLANNING)
            planning = self.planner.plan(AssessmentContext(record.assessment_id, target, scope), objective)
            if planning.fallback_reason_code is not None:
                self.event_bus.emit(
                    record.assessment_id, EventType.AI_PLANNER_UNAVAILABLE,
                    {"reason_code": planning.fallback_reason_code, "fallback_used": True},
                )
            self.event_bus.save_plan(planning.plan)
            for decision in planning.decisions:
                self.event_bus.emit(record.assessment_id, EventType.AGENT_DECISION,
                                    {"tool_id": decision.tool_id, "operation_id": decision.operation_id,
                                     "selected": decision.selected, "reason_code": decision.reason_code},
                                    tool_id=decision.tool_id)
            self._record_capability_planning(record.assessment_id, target, planning)
            ready = self.lifecycle.transition(record.assessment_id, AssessmentState.READY,
                                              {"plan_id": planning.plan.plan_id})
            return PreparedAssessment(ready, planning.plan, planning.decisions)
        except Exception as exc:
            if isinstance(exc, PlannerUnavailableError):
                self.event_bus.emit(
                    record.assessment_id, EventType.AI_PLANNER_UNAVAILABLE,
                    {"reason_code": exc.reason_code, "fallback_used": False},
                    severity=EventSeverity.WARNING,
                )
            self._fail_safely(record.assessment_id, exc)
            raise

    def _record_capability_planning(self, assessment_id: str, target: BaseTarget, planning: PlanningResult) -> None:
        """Persist planning source, capability state, fallback decisions, and coverage.

        Every event is committed before the assessment can become READY, so the
        dashboard never shows a plan whose capability context was not recorded.
        """
        provider_configured = getattr(self.planner, "provider_configured", None)
        self.event_bus.emit(assessment_id, EventType.PLANNING_SOURCE, {
            "plan_id": planning.plan.plan_id,
            "planning_source": planning.planning_source.value,
            "provider_assisted": planning.planning_source.value == "llm",
            "provider_configured": provider_configured,
            "provider_fallback_used": planning.fallback_reason_code is not None,
            "fallback_reason_code": planning.fallback_reason_code,
            "provider_fallback_enabled": getattr(self.planner, "fallback_enabled", None),
            "tool_fallback_enabled": self.planner.fallback_selector.enabled,
        })
        if planning.capabilities:
            counts = {status: 0 for status in ("available", "unverified", "misconfigured", "unavailable", "unknown")}
            for capability in planning.capabilities:
                counts[capability.status.value.lower()] += 1
            self.event_bus.emit(assessment_id, EventType.CAPABILITY_INSPECTED, {
                "target_type": target.target_type, "counts": counts,
                "tools": [{"tool_id": item.tool_id, "status": item.status.value, "reason_code": item.reason_code}
                          for item in planning.capabilities]})
            for capability in planning.capabilities:
                if capability.status.value in ("UNAVAILABLE", "MISCONFIGURED"):
                    event_type = (EventType.CAPABILITY_UNAVAILABLE if capability.status.value == "UNAVAILABLE"
                                  else EventType.CAPABILITY_MISCONFIGURED)
                    payload = capability.to_dict()
                    payload.pop("inspected_at", None)
                    self.event_bus.emit(assessment_id, event_type, payload, tool_id=capability.tool_id,
                                        severity=EventSeverity.WARNING)
        for fallback in planning.tool_fallbacks:
            selected = fallback.outcome is FallbackOutcome.SELECTED
            self.event_bus.emit(assessment_id,
                                EventType.TOOL_FALLBACK_SELECTED if selected else EventType.TOOL_FALLBACK_REJECTED,
                                fallback.to_payload(), tool_id=fallback.original_tool_id,
                                severity=EventSeverity.INFO if selected else EventSeverity.WARNING)
        if planning.coverage is not None:
            self._record_coverage(assessment_id, planning.coverage)

    def _record_coverage(self, assessment_id: str, coverage: CoverageReport) -> None:
        payload = coverage.to_payload()
        self.event_bus.emit(assessment_id, EventType.COVERAGE_REPORTED, payload)
        if coverage.reduced:
            self.event_bus.emit(assessment_id, EventType.COVERAGE_REDUCED,
                                {"phase": coverage.phase, "reduced_reasons": payload["reduced_reasons"],
                                 "not_covered_count": payload["not_covered_count"],
                                 "partially_covered_count": payload["partially_covered_count"]},
                                severity=EventSeverity.WARNING)

    def _record_execution_coverage(self, assessment_id: str) -> None:
        """Re-emit planned coverage with actual per-tool outcomes; best effort on old plans."""
        events = self.repository.events(assessment_id)
        planned = next((event for event in reversed(events) if event.event_type is EventType.COVERAGE_REPORTED
                        and event.payload.get("phase") == "planned"), None)
        if planned is None:
            return
        outcomes: dict[str, ExecutionOutcome] = {}
        explanations: dict[str, str] = {}
        started = set()
        for event in events:
            if event.tool_id is None:
                continue
            if event.event_type is EventType.TOOL_STARTED:
                started.add(event.tool_id)
            elif event.event_type in (EventType.TOOL_COMPLETED, EventType.TOOL_FAILED, EventType.TOOL_SKIPPED):
                outcome = ExecutionOutcome(event.payload["outcome"]) if "outcome" in event.payload else (
                    ExecutionOutcome.COMPLETED if event.event_type is EventType.TOOL_COMPLETED else
                    ExecutionOutcome.FAILED if event.event_type is EventType.TOOL_FAILED else ExecutionOutcome.SKIPPED)
                if outcomes.get(event.tool_id) in (None, ExecutionOutcome.COMPLETED):  # one failed part counts more than a completed one
                    outcomes[event.tool_id] = outcome
                    if outcome is not ExecutionOutcome.COMPLETED and event.payload.get("message"):
                        explanations[event.tool_id] = event.payload["message"]
        otherwise = ExecutionOutcome.CANCELLED if self.lifecycle.cancellation_requested(assessment_id) else ExecutionOutcome.NOT_EXECUTED
        report = CoverageReport.from_payload(thaw_json(planned.payload)).with_execution(outcomes, explanations, started, otherwise)
        self._record_coverage(assessment_id, report)

    def execute(self, assessment_id: str, target: BaseTarget, plan: AgentPlan | None = None) -> AssessmentExecution:
        try:
            with self.repository.active_operation():
                return self._execute(assessment_id, target, plan)
        finally:
            if self.operation_rules is not None:
                self.operation_rules.forget(assessment_id)

    def _execute(self, assessment_id: str, target: BaseTarget, plan: AgentPlan | None = None) -> AssessmentExecution:
        record = self.repository.get_assessment(assessment_id)
        if record.state is AssessmentState.CANCELLED:
            return AssessmentExecution(record, ())
        if record.state is AssessmentState.CANCELLING:
            return AssessmentExecution(self.lifecycle.finish_cancellation(assessment_id), ())
        if record.state is not AssessmentState.READY:
            raise InvalidTransitionError("assessment must be READY before execution")
        persisted_plan = self.repository.get_plan(assessment_id)
        supplied_plan = plan if plan is not None else persisted_plan
        if not isinstance(persisted_plan, AgentPlan) or not isinstance(supplied_plan, AgentPlan) or supplied_plan.assessment_id != assessment_id:
            raise ValueError("plan must be the persisted plan for this assessment")
        execution_target = self._snapshot_target(target, record, persisted_plan)
        _, plan = self.lifecycle.start_execution(assessment_id, supplied_plan)
        results = []
        completed_runs = declined_runs = 0
        failed_tools: list[str] = []

        def cancelled() -> AssessmentExecution:
            try:
                self._record_execution_coverage(assessment_id)
            except Exception:
                pass  # what was covered is advisory; the cancellation itself must be recorded
            return AssessmentExecution(self.lifecycle.finish_cancellation(assessment_id), tuple(results))
        try:
            for step in plan.steps:
                if self.lifecycle.cancellation_requested(assessment_id):
                    return cancelled()
                if not self.lifecycle.begin_step(assessment_id, step.step_id, step.tool_id, step.operation_id):
                    record = self.repository.get_assessment(assessment_id)
                    if record.state is AssessmentState.CANCELLING:
                        return cancelled()
                    return AssessmentExecution(record, tuple(results))
                try:
                    try:
                        result = self.adapter.run_assessment(
                            execution_target, [ToolSelection(step.tool_id, step.operation_id, assessment_id, step.step_id)],
                            assessment_id=assessment_id, monitor=_StepMonitor(self, assessment_id, step))
                        results.append(result)
                    except OperationLeftOut as exc:
                        # An approval expired, or a setting changed after planning. Nothing was started.
                        declined_runs += 1
                        self.event_bus.emit(assessment_id, EventType.TOOL_SKIPPED,
                                            {"step_id": step.step_id, "status": "SKIPPED", "reason_code": exc.reason_code, "outcome": ExecutionOutcome.NOT_APPROVED.value,
                                             "message": str(redact_secrets(str(exc)))[:500],
                                             "outcome_certainty": "not_started", "automatic_retry": False, "recovery": "approval_required"},
                                            tool_id=step.tool_id, severity=EventSeverity.WARNING)
                        continue
                    except Exception as exc:
                        # The engine may have partially executed; never retry or fall back automatically.
                        self.event_bus.emit(assessment_id, EventType.TOOL_FAILED,
                                            {"step_id": step.step_id, "error_type": type(exc).__name__, "outcome": ExecutionOutcome.FAILED.value,
                                             "outcome_certainty": "uncertain", "automatic_retry": False,
                                             "recovery": "operator_review_required"},
                                            tool_id=step.tool_id, severity=EventSeverity.ERROR)
                        # The other tools do not depend on this one, so they still run.
                        failed_tools.append(step.tool_id)
                        continue
                    if isinstance(result, AssessmentResult) and not result.executions:
                        # The engine found no scanner for this target, so nothing was started.
                        declined_runs += 1
                        self.event_bus.emit(assessment_id, EventType.TOOL_SKIPPED,
                                            {"step_id": step.step_id, "status": "SKIPPED", "outcome": ExecutionOutcome.SKIPPED.value, "message": "The tool does not suit this target.",
                                             "outcome_certainty": "not_started", "automatic_retry": False, "recovery": "not_required"},
                                            tool_id=step.tool_id, severity=EventSeverity.WARNING)
                    elif not hasattr(result, "executions"):
                        completed_runs += 1  # an engine of a program's own that returned without an error and without details
                    for execution in getattr(result, "executions", ()):
                        status = getattr(execution.status, "value", str(execution.status))
                        # The scanner looked at this input and declined it before starting, for example a
                        # PE parser given an ELF file. Other tools in the plan can still assess the target.
                        declined = status in ("NOT_SUPPORTED", "SKIPPED")
                        event_type = (EventType.TOOL_COMPLETED if status == "COMPLETED" else
                                      EventType.TOOL_SKIPPED if declined else EventType.TOOL_FAILED)
                        details = getattr(execution, "details", None) or {}
                        stopped_by_person = details.get("cancelled") is True
                        if not (status == "COMPLETED" or declined or stopped_by_person) and step.tool_id not in failed_tools:
                            failed_tools.append(step.tool_id)
                        completed_runs += status == "COMPLETED"
                        declined_runs += declined
                        self._observe(assessment_id, step.tool_id, execution)
                        payload = {"step_id": step.step_id, "status": "CANCELLED" if stopped_by_person else status, "outcome": outcome_of(status, details).value,
                                   "duration_seconds": max(0.0, float(execution.duration_seconds)),
                                   "finding_count": len(execution.findings)}
                        if status != "COMPLETED":
                            # FAILED means the scanner started and may have partially run.
                            # Other statuses are pre-execution refusals by the scanner itself.
                            payload.update({"outcome_certainty": "uncertain" if status == "FAILED" else "not_started",
                                            "automatic_retry": False, "recovery": "operator_review_required"})
                        if declined:
                            payload["recovery"] = "not_required"
                        if status != "COMPLETED" or details.get("incomplete"):
                            payload["message"] = str(redact_secrets(str(execution.message)))[:500]
                        if isinstance(details.get("limit_reached"), dict):
                            payload["limit_reached"] = {"limit": str(details["limit_reached"].get("limit"))[:32], "seconds": details["limit_reached"].get("seconds")}
                        elif details.get("timed_out") is True:
                            payload["limit_reached"] = {"limit": "deadline", "seconds": details.get("timeout_seconds")}
                        if isinstance(details.get("incomplete"), list):
                            payload["incomplete"] = [{"part": str(item.get("part"))[:120], "reason": str(item.get("reason") or "")[:300], "limit": item.get("limit"), "seconds": item.get("seconds")} for item in details["incomplete"][:20]]
                        if details.get("left_out"):
                            payload.update(reason_code=str(details["left_out"])[:64], recovery="approval_required")
                        if isinstance(details.get("control"), dict):
                            payload["control"] = {"limit": str(details["control"].get("limit"))[:32], "audit": str(details["control"].get("audit"))[:40]}
                        if details.get("stopped_attempts"):
                            payload["stopped_attempts"] = [str(item)[:200] for item in details["stopped_attempts"][:10]]
                        if details.get("timeout_enforced") is True:
                            payload["timeout_enforced"] = True
                            payload["timed_out"] = details.get("timed_out") is True
                            if payload["timed_out"]:
                                payload["termination"] = str(details.get("termination", "unknown"))[:32]
                        self.event_bus.emit(assessment_id, event_type, payload, tool_id=step.tool_id,
                                            severity=(EventSeverity.WARNING if declined or stopped_by_person or (status == "COMPLETED" and details.get("incomplete")) else
                                                      None if status == "COMPLETED" else EventSeverity.ERROR))
                        if self.capture_evidence and status == "COMPLETED":
                            self.event_bus.collect_evidence(assessment_id, step.tool_id, execution_evidence(execution))
                        if self.capture_evidence:
                            for item in getattr(execution, "raw_evidence", ()):
                                for part in raw_evidence_parts(item):
                                    self.event_bus.collect_evidence(assessment_id, step.tool_id, part)
                        for finding in execution.findings:
                            self.event_bus.emit(assessment_id, EventType.FINDING_CREATED,
                                                {"finding_id": finding.finding_id, "title": str(redact_secrets(finding.title))[:300], "kind": getattr(finding, "kind", None), "cve": getattr(finding, "cve", None),
                                                 "severity": getattr(finding.severity, "value", str(finding.severity))},
                                                tool_id=step.tool_id)
                    consolidated = getattr(result, "consolidated", None)
                    if consolidated is not None:
                        self.event_bus.emit(assessment_id, EventType.RISK_UPDATED,
                                            {"risk_score": float(consolidated.overall_risk_score),
                                             "risk_level": str(consolidated.overall_risk_level)})
                finally:
                    self.lifecycle.end_step(assessment_id)
                if self.lifecycle.cancellation_requested(assessment_id):
                    return cancelled()
            if failed_tools:
                raise AssessmentProblem("tool_failed", f"{', '.join(failed_tools)} failed." + (
                    f" {completed_runs} other tool{'s' if completed_runs != 1 else ''} completed; the results are kept." if completed_runs else " No tool completed."))
            if not completed_runs:
                # Reporting success would hide that nothing was assessed.
                raise AssessmentProblem("nothing_assessed", "Every planned tool declined this target, so nothing was assessed." if declined_runs else
                                        "No tool ran: none is ready and allowed for this target. The coverage names the reason for each one. Nothing was assessed.")
            self._record_execution_coverage(assessment_id)
            completed = self.lifecycle.transition(assessment_id, AssessmentState.COMPLETED)
            return AssessmentExecution(completed, tuple(results))
        except Exception as exc:
            current = self.repository.get_assessment(assessment_id)
            if current.state is AssessmentState.CANCELLING and self.lifecycle.cancellation_requested(assessment_id):
                return cancelled()
            if current.state is AssessmentState.RUNNING:
                try:
                    self._record_execution_coverage(assessment_id)
                except Exception:
                    pass  # coverage is advisory; the failure itself must still be persisted below
            self._fail_safely(assessment_id, exc)
            return AssessmentExecution(self.repository.get_assessment(assessment_id), tuple(results))

    @staticmethod
    def _snapshot_target(target: BaseTarget, record: AssessmentRecord, plan: AgentPlan) -> BaseTarget:
        if not isinstance(target, BaseTarget):
            raise TypeError("target must be a TreatMind BaseTarget")
        try:
            snapshot = deepcopy(target)
            if snapshot is target or type(snapshot) is not type(target):
                raise TypeError("target snapshot did not preserve an isolated target instance")
            if _mutable_graph_ids(target) & _mutable_graph_ids(snapshot):
                raise TypeError("target snapshot shares mutable nested data with the caller")
            snapshot.validate()
            expected_ref = TargetReference(record.target_id, record.target_type)
            if plan.target_ref != expected_ref or TargetReference(snapshot.target_id, snapshot.target_type) != expected_ref:
                raise ValueError("target identity does not match the persisted assessment plan")
            expected_scope = tuple(plan.authorized_scope_ref)
            if tuple(snapshot.authorized_scope or ()) != expected_scope:
                raise ValueError("target scope does not match the persisted assessment plan")
            snapshot.authorized_scope = expected_scope
            snapshot.validate()
            if tuple(snapshot.authorized_scope or ()) != expected_scope:
                raise ValueError("target scope changed while creating the execution snapshot")
            return snapshot
        except Exception as exc:
            raise ValueError(f"could not create a plan-bound target snapshot: {type(exc).__name__}") from exc

    def close(self) -> None:
        """Stop new work, drain active synchronous operations, then release runtime ownership."""
        self.repository.close()

    def _fail_safely(self, assessment_id: str, exc: BaseException) -> None:
        try:
            record = self.repository.get_assessment(assessment_id)
            if record.state not in TERMINAL_STATES:
                self.lifecycle.fail(assessment_id, exc)
        except Exception:
            # Persistence failure must remain visible to the caller; never claim the
            # assessment was successfully recorded as failed.
            raise


def create_runtime(database, *, audit=None, authorization=None, execution_policy=None, planner_provider=None, registry=None,
                   local_filesystem_confirmed: bool = False, entry_point: str = "library") -> AgentRuntime:
    """The agent for programs, with all registered tools under the operation rules. A supported entry point.

    ``audit``            ``policy.AuditLog`` for the mandatory records. Without it, operations that need one are left out.
    ``authorization``    ``policy.Authorization`` with standing entries, own services or a question function, for every
                         assessment. Answers for one assessment go to ``runtime.prepare(..., authorization=...)``.
    ``execution_policy`` a list of operations that the program's author allows in advance. It replaces no consent and
                         hides no other tool.
    ``planner_provider`` an AI provider that may choose among permitted steps. Each request needs consent and a record.
    """
    from ..engine import SecurityEngine
    from ..policy.approvals import Authorization
    from ..policy.engine import ExecutionPolicyConfig
    from ..policy.operation_risk import OperationRules
    from ..registry.availability import ToolAvailabilityInspector
    from ..registry.platform_catalog import build_platform_tool_registry, platform_probes
    from .provider_planner import LLMPlanner
    base = authorization or Authorization()
    if not isinstance(base, Authorization):
        raise TypeError("authorization must be an Authorization")
    if base.has_single_answers:
        raise ValueError("approvals, consents and acknowledged requests are valid for one assessment; pass them to runtime.prepare()")
    listed: tuple = ()
    if execution_policy is not None:
        if not isinstance(execution_policy, ExecutionPolicyConfig):
            raise TypeError("execution_policy must be an ExecutionPolicyConfig")
        listed = execution_policy.enabled_operations
        base = Authorization(actor=base.actor, standing=(*base.standing, *(".".join(item) for item in listed)), ask=base.ask,
                             standing_consents=base.standing_consents, own_services=base.own_services)
    policy = ExecutionPolicyConfig(listed, operation_rules=OperationRules(audit, base, entry_point=entry_point))
    registry = registry or build_platform_tool_registry(ToolAvailabilityInspector(platform_probes(), cache_ttl_seconds=30.0))
    planner = (DeterministicPlanner(registry, execution_policy=policy) if planner_provider is None else
               LLMPlanner(registry, planner_provider, execution_policy=policy))
    adapter = EngineAdapter(registry, SecurityEngine(), execution_policy=policy)
    repository = SQLiteAssessmentRepository(database, local_filesystem_confirmed=local_filesystem_confirmed)
    return AgentRuntime(AssessmentLifecycleManager(EventBus(repository)), planner, adapter)
