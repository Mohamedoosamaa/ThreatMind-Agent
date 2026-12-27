"""Mandatory audit records: no record, no run.

Every record is written to disk and read back before the caller continues. Each one contains the hash of
the one before. This makes the log tamper-evident, not tamper-proof: a person with full access to the file
can replace the whole database and calculate a new chain. A checkpoint or backup that is kept somewhere
else shows such a replacement. Nothing here sends anything over a network.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Mapping
from uuid import uuid4

from ..core import credentials
from ..core.private_files import open_private, private_database, private_directory

DATABASE_ENV = "TREATMIND_AUDIT_DATABASE"
CHECKPOINT_ENV = "TREATMIND_AUDIT_CHECKPOINT_FILE"
DEFAULT_DATABASE = "data/treatmind-audit.db"
CHECKPOINT_FORMAT = "treatmind-audit-checkpoint-1"
MAXIMUM_RECORD_CHARACTERS = 64 * 1024
_FIRST = "sha256:" + "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log(seq INTEGER PRIMARY KEY, record_json TEXT NOT NULL, previous_hash TEXT NOT NULL, record_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit_meta(name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT,'audit records cannot be changed'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT,'audit records cannot be deleted'); END;
CREATE TRIGGER IF NOT EXISTS audit_meta_no_update BEFORE UPDATE ON audit_meta BEGIN SELECT RAISE(ABORT,'audit records cannot be changed'); END;
CREATE TRIGGER IF NOT EXISTS audit_meta_no_delete BEFORE DELETE ON audit_meta BEGIN SELECT RAISE(ABORT,'audit records cannot be deleted'); END;
"""

MATCHES, CHANGED, MISSING = "matches", "records changed", "records missing"
ANOTHER_DATABASE, CHAIN_BROKEN, WRONG_CODE = "another database", "chain broken", "wrong check code"


class AuditError(RuntimeError):
    """The audit record could not be written, so the operation must not run."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash(previous: str, record_json: str) -> str:
    return "sha256:" + hashlib.sha256(f"{previous}\n{record_json}".encode("utf-8")).hexdigest()


def _process_started(pid: int) -> str | None:
    """Tells a running process from a later one with the same number. None when it does not run or cannot be seen."""
    if sys.platform == "linux":
        try:
            return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[19]
        except (OSError, IndexError):
            return None
    if sys.platform == "win32":
        return _process_started_on_windows(pid)
    try:
        import psutil
        return str(psutil.Process(pid).create_time())
    except Exception:
        return None


def _process_started_on_windows(pid: int) -> str | None:
    """Asks Windows itself, because psutil belongs to the optional packages."""
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype, kernel.OpenProcess.argtypes = wintypes.HANDLE, (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel.GetProcessTimes.argtypes = (wintypes.HANDLE, *[ctypes.POINTER(wintypes.FILETIME)] * 4)
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return None
    try:
        code, times = wintypes.DWORD(), [wintypes.FILETIME() for _ in range(4)]
        if not kernel.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != 259:  # STILL_ACTIVE
            return None
        if not kernel.GetProcessTimes(handle, *map(ctypes.byref, times)):
            return None
        return str(times[0].dwHighDateTime << 32 | times[0].dwLowDateTime)
    finally:
        kernel.CloseHandle(handle)


class AuditLog:
    """Append-only records in an SQLite database. Use one object for each process."""

    def __init__(self, database: str | os.PathLike, *, checkpoint_file: str | os.PathLike | None = None):
        self.database = Path(database).expanduser()
        self.checkpoint_file = Path(checkpoint_file).expanduser() if checkpoint_file else None
        self.checkpoint_error: str | None = None
        self._lock = RLock()
        self._pending_ends: list[dict[str, Any]] = []
        self._own = {"process": os.getpid(), "process_started": _process_started(os.getpid())}
        try:
            private_directory(self.database.parent)
            private_database(self.database)
            self._connection = sqlite3.connect(self.database, timeout=10, isolation_level=None, check_same_thread=False)
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.executescript(_SCHEMA)
            self._connection.execute("INSERT OR IGNORE INTO audit_meta(name,value) VALUES('database_id',?)", (str(uuid4()),))
            self.database_id = self._connection.execute("SELECT value FROM audit_meta WHERE name='database_id'").fetchone()[0]
            if os.name == "posix":
                os.chmod(self.database, self.database.stat().st_mode & 0o700)
            self._close_abandoned()
        except (OSError, sqlite3.Error) as exc:
            raise AuditError(f"The audit database cannot be used ({type(exc).__name__}: {str(exc)[:120]}).") from None

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    # ---- writing
    def _append(self, kind: str, content: Mapping[str, Any]) -> int:
        record = {"kind": kind, "time": _now(), **self._own, **content}
        try:
            text = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
            credentials.require_absent(text, "an audit record")
            if len(text) > MAXIMUM_RECORD_CHARACTERS:
                raise AuditError("The audit record is too large.")
            with self._lock:
                execute = self._connection.execute
                execute("BEGIN IMMEDIATE")
                try:
                    last = execute("SELECT seq,record_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone() or (0, _FIRST)
                    number, value = last[0] + 1, _hash(last[1], text)
                    execute("INSERT INTO audit_log(seq,record_json,previous_hash,record_hash) VALUES(?,?,?,?)", (number, text, last[1], value))
                    execute("COMMIT")
                except BaseException:
                    if self._connection.in_transaction:
                        execute("ROLLBACK")
                    raise
                if execute("SELECT record_json,record_hash FROM audit_log WHERE seq=?", (number,)).fetchone() != (text, value):
                    raise AuditError("The audit record could not be read back.")
            return number
        except (AuditError, credentials.CredentialMisplaced) as exc:
            raise AuditError(str(exc)) from None
        except (sqlite3.Error, OSError, TypeError, ValueError) as exc:
            raise AuditError(f"The audit record could not be written ({type(exc).__name__}).") from None

    def _write_pending(self) -> None:
        with self._lock:
            while self._pending_ends:
                self._append("end", self._pending_ends[0])
                self._pending_ends.pop(0)

    def decision(self, content: Mapping[str, Any]) -> int:
        """Step 1: what was decided. An earlier end that could not be written must be written first."""
        self._write_pending()
        return self._append("decision", content)

    def start(self, decision: int, content: Mapping[str, Any]) -> int:
        """Step 2: written directly before the tool starts."""
        self._write_pending()
        return self._append("start", {"decision": decision, **content})

    def end(self, start: int, content: Mapping[str, Any]) -> bool:
        """Step 3. False when it could not be written; nothing else of this kind starts until it is."""
        entry = {"start": start, "ended": _now(), **content}
        with self._lock:
            try:
                self._write_pending()
                self._append("end", entry)
                return True
            except AuditError:
                self._pending_ends.append(entry)
                return False

    @property
    def incomplete(self) -> bool:
        return bool(self._pending_ends)

    def _close_abandoned(self) -> None:
        """A start without an end from a process that no longer runs. Its outcome is unknown."""
        open_starts: dict[int, dict[str, Any]] = {}
        for number, text in self._connection.execute("SELECT seq,record_json FROM audit_log ORDER BY seq"):
            record = json.loads(text)
            if record.get("kind") == "start":
                open_starts[number] = record
            elif record.get("kind") == "end":
                open_starts.pop(record.get("start"), None)
        for number, record in open_starts.items():
            started = record.get("process_started")
            if started is not None and _process_started(int(record.get("process") or 0)) == started:
                continue
            self._append("end", {"start": number, "ended": None, "outcome": "outcome unknown", "operation": record.get("operation")})

    # ---- reading and checking
    def records(self, *, after: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._connection.execute("SELECT seq,record_json,record_hash FROM audit_log WHERE seq>? ORDER BY seq LIMIT ?", (after, limit)).fetchall()
        return [{"seq": number, **json.loads(text), "hash": value} for number, text, value in rows]

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            last = self._connection.execute("SELECT COALESCE(MAX(seq),0) FROM audit_log").fetchone()[0]
        return self.records(after=max(0, last - limit), limit=limit)[::-1]

    def position(self) -> tuple[int, str]:
        with self._lock:
            return tuple(self._connection.execute("SELECT seq,record_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone() or (0, _FIRST))

    def check_chain(self) -> str:
        """``matches`` or ``chain broken``. Records cut off at the end, or a complete replacement, are not noticed here."""
        with self._lock:
            return check_chain(self._connection)

    def checkpoint(self, key: bytes | None = None) -> dict[str, Any]:
        from importlib.metadata import PackageNotFoundError, version
        try:
            program = version("treatmind-security-engine")
        except PackageNotFoundError:
            program = "source"
        if self.check_chain() != MATCHES:
            raise AuditError("The chain is broken. A checkpoint would hide that.")
        count, last = self.position()
        content = {"format": CHECKPOINT_FORMAT, "database_id": self.database_id, "records": count, "last_hash": last, "time": _now(),
                   "treatmind": program}
        if key:
            content["code"] = _code(content, key)
        return content

    def write_automatic_checkpoint(self) -> None:
        """Append a line to the owner's checkpoint file. A failure is shown by system health and stops nothing."""
        if self.checkpoint_file is None:
            return
        try:
            with open_private(self.checkpoint_file, "a", encoding="utf-8") as stream:
                stream.write(json.dumps(self.checkpoint(), sort_keys=True) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            self.checkpoint_error = None
        except (AuditError, OSError) as exc:
            self.checkpoint_error = f"The audit checkpoint could not be written ({type(exc).__name__})."

    def backup(self, output: str | os.PathLike) -> int:
        """A complete, checked copy of the audit records only. Never overwrites a file."""
        path = Path(output).expanduser()
        if path.exists():
            raise AuditError("The backup file exists already. Choose another name.")
        private_directory(path.parent)
        private_database(path)
        copy = sqlite3.connect(path, isolation_level=None)
        try:
            copy.executescript(_SCHEMA)
            with self._lock:
                rows = self._connection.execute("SELECT seq,record_json,previous_hash,record_hash FROM audit_log ORDER BY seq").fetchall()
            copy.execute("BEGIN")
            copy.execute("INSERT INTO audit_meta(name,value) VALUES('database_id',?)", (self.database_id,))
            copy.executemany("INSERT INTO audit_log(seq,record_json,previous_hash,record_hash) VALUES(?,?,?,?)", rows)
            copy.execute("COMMIT")
            if check_chain(copy) != MATCHES:
                raise AuditError("The chain is broken, so the backup is not reliable.")
            return len(rows)
        finally:
            copy.close()

    def verify_checkpoint(self, checkpoint: Mapping[str, Any], key: bytes | None = None) -> str:
        if checkpoint.get("format") != CHECKPOINT_FORMAT:
            raise ValueError("this is not a TreatMind audit checkpoint")
        if key is not None and not hmac.compare_digest(
                str(checkpoint.get("code", "")).encode("utf-8", "surrogatepass"), _code(checkpoint, key).encode("ascii")):
            return WRONG_CODE
        if checkpoint.get("database_id") != self.database_id:
            return ANOTHER_DATABASE
        if self.check_chain() != MATCHES:
            return CHAIN_BROKEN
        number = int(checkpoint["records"])
        if number == 0:
            return MATCHES
        with self._lock:
            row = self._connection.execute("SELECT record_hash FROM audit_log WHERE seq=?", (number,)).fetchone()
        return MISSING if row is None else MATCHES if row[0] == checkpoint["last_hash"] else CHANGED

    def verify_backup(self, backup: str | os.PathLike) -> str:
        other = sqlite3.connect(f"{Path(backup).expanduser().resolve(strict=True).as_uri()}?mode=ro", uri=True)
        try:
            identity = other.execute("SELECT value FROM audit_meta WHERE name='database_id'").fetchone()
            rows = other.execute("SELECT seq,record_hash FROM audit_log ORDER BY seq").fetchall()
            if check_chain(other) != MATCHES:
                raise ValueError("the chain of the backup itself is broken")
        finally:
            other.close()
        if identity is None or identity[0] != self.database_id:
            return ANOTHER_DATABASE
        if self.check_chain() != MATCHES:
            return CHAIN_BROKEN
        with self._lock:
            own = dict(self._connection.execute("SELECT seq,record_hash FROM audit_log"))
        if any(number not in own for number, _ in rows):
            return MISSING
        return MATCHES if all(own[number] == value for number, value in rows) else CHANGED


def _code(checkpoint: Mapping[str, Any], key: bytes) -> str:
    text = json.dumps({name: value for name, value in checkpoint.items() if name != "code"}, sort_keys=True)
    return "hmac-sha256:" + hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()


def check_chain(connection: sqlite3.Connection) -> str:
    expected, previous = 1, _FIRST
    for number, text, before, value in connection.execute("SELECT seq,record_json,previous_hash,record_hash FROM audit_log ORDER BY seq"):
        if number != expected or before != previous or value != _hash(before, text):
            return CHAIN_BROKEN
        expected, previous = number + 1, value
    return MATCHES
