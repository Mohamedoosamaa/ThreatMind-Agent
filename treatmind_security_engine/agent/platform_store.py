"""Platform records that the assessment lifecycle does not need.

The runtime database keeps assessments, plans, events and evidence. This store adds
tables for what people look up afterwards: what was assessed, the full text of each
finding, and the results of controlled tool verification. Everything is redacted
before it is written, and the tables are additive, so older versions ignore them.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Iterable

from ..core.assessment import ConfidenceAssessor, origin_of
from ..events.service import append_system_event, ensure_event_log
from ..events.models import EventSeverity
from .console import limit_text
from .evidence import redact_secrets
from .schemas import validate_identifier

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
_RANK = "CASE f.severity " + " ".join(f"WHEN '{name}' THEN {index}" for index, name in enumerate(SEVERITIES)) + " ELSE 9 END"
_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS assessment_targets(
         assessment_id TEXT PRIMARY KEY, target_label TEXT NOT NULL, scope_json TEXT NOT NULL, objective TEXT NOT NULL,
         created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS findings(
         assessment_id TEXT NOT NULL, finding_id TEXT NOT NULL, tool_id TEXT NOT NULL, title TEXT NOT NULL,
         description TEXT NOT NULL, severity TEXT NOT NULL, confidence REAL NOT NULL, classification TEXT NOT NULL,
         recommendation TEXT NOT NULL, cwe TEXT, cve TEXT, details_json TEXT NOT NULL, created_at TEXT NOT NULL,
         PRIMARY KEY(assessment_id,finding_id))""",
    "CREATE INDEX IF NOT EXISTS findings_created ON findings(created_at)",
    "CREATE INDEX IF NOT EXISTS findings_tool ON findings(tool_id)",
    """CREATE TABLE IF NOT EXISTS tool_verifications(
         verification_id INTEGER PRIMARY KEY AUTOINCREMENT, tool_id TEXT NOT NULL, outcome TEXT NOT NULL,
         environment TEXT NOT NULL, finished_at TEXT NOT NULL, result_json TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS tool_verifications_tool ON tool_verifications(tool_id,verification_id)",
    # kind: info, success, warning, error, command or output. The number gives the order.
    """CREATE TABLE IF NOT EXISTS console_lines(
         line_id INTEGER PRIMARY KEY AUTOINCREMENT, assessment_id TEXT NOT NULL, step_id TEXT, tool_id TEXT, timestamp TEXT NOT NULL,
         kind TEXT NOT NULL, stream TEXT, text TEXT NOT NULL, data_json TEXT)""",
    "CREATE INDEX IF NOT EXISTS console_lines_assessment ON console_lines(assessment_id,line_id)",
    # What newer findings contain beyond the columns above: kind, CVSS, product, method, references, confidence.
    "CREATE TABLE IF NOT EXISTS finding_details(assessment_id TEXT NOT NULL, finding_id TEXT NOT NULL, data_json TEXT NOT NULL, PRIMARY KEY(assessment_id,finding_id))",
    # The cleaned content of the report, so that a report can be made after a restart too.
    """CREATE TABLE IF NOT EXISTS assessment_groups(
         group_id TEXT PRIMARY KEY, name TEXT NOT NULL, objective TEXT NOT NULL, state TEXT NOT NULL, concurrency INTEGER NOT NULL, created_at TEXT NOT NULL, ended_at TEXT)""",
    """CREATE TABLE IF NOT EXISTS assessment_group_targets(
         group_id TEXT NOT NULL REFERENCES assessment_groups(group_id), position INTEGER NOT NULL, target_type TEXT NOT NULL, identifier TEXT NOT NULL, scope_json TEXT NOT NULL,
         objective TEXT NOT NULL, options_json TEXT NOT NULL, state TEXT NOT NULL, assessment_id TEXT, reason TEXT, PRIMARY KEY(group_id,position))""",
    "CREATE INDEX IF NOT EXISTS assessment_group_targets_assessment ON assessment_group_targets(assessment_id)",
    "CREATE TABLE IF NOT EXISTS assessment_group_reports(group_id TEXT NOT NULL, format TEXT NOT NULL, file_name TEXT NOT NULL, sha256 TEXT NOT NULL, byte_size INTEGER NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY(group_id,format))",
    "CREATE TABLE IF NOT EXISTS assessment_results(assessment_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, sha256 TEXT NOT NULL, risk_score REAL, data_json TEXT NOT NULL)",
)
MAXIMUM_CONSOLE_LINES = 50_000      # for each assessment
MAXIMUM_RESULT_BYTES = 32 * 1024 * 1024
_VERIFICATION_STATUS = {"VERIFIED": "OPERATIONAL", "FAILED": "FAILED", "SKIPPED": "NOT_VERIFIED"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class PlatformStore:
    """Thread-safe access through one connection. Values come from callers only as bound parameters."""

    def __init__(self, database: str | Path, *, timeout_seconds: float = 5.0):
        self.database = Path(database).resolve(strict=True)
        self._lock = RLock()
        self._closed = False
        self._connection = sqlite3.connect(self.database, timeout=timeout_seconds, check_same_thread=False, isolation_level=None)
        self._connection.row_factory = sqlite3.Row
        try:
            self._connection.execute("PRAGMA busy_timeout=5000")
            tables = {row[0] for row in self._connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"assessments", "events", "evidence"} <= tables:
                raise ValueError("database does not contain TreatMind assessment tables; start the dashboard once to create it")

            def create(connection):
                ensure_event_log(connection)
                for statement in _SCHEMA:
                    connection.execute(statement)
            self._write(create)
        except Exception:
            self._connection.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._connection.close()

    def _write(self, action):
        with self._lock:
            if self._closed:
                raise RuntimeError("platform store is closed")
            self._connection.execute("BEGIN IMMEDIATE")
            try:
                result = action(self._connection)
                self._connection.execute("COMMIT")
                return result
            except BaseException:
                self._connection.execute("ROLLBACK")
                raise

    def _rows(self, statement: str, values: Iterable[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            if self._closed:
                raise RuntimeError("platform store is closed")
            return self._connection.execute(statement, tuple(values)).fetchall()

    # ---- recording
    def record_target(self, assessment_id: str, label: str, scope: Iterable[str], objective: str) -> None:
        values = (validate_identifier(assessment_id, "assessment_id"), str(redact_secrets(label))[:2048],
                  json.dumps(redact_secrets(list(scope)), ensure_ascii=False), str(redact_secrets(objective))[:2000], _now())
        self._write(lambda connection: connection.execute(
            "INSERT OR REPLACE INTO assessment_targets VALUES(?,?,?,?,?)", values))

    def record_execution(self, assessment_id: str, tool_id: str, execution: Any) -> None:
        """Runtime observer: keep the readable content of each finding."""
        rows = [(assessment_id, item.finding_id, tool_id, str(redact_secrets(item.title))[:500],
                 str(redact_secrets(item.description))[:4000], getattr(item.severity, "value", str(item.severity)),
                 float(item.confidence), str(item.classification)[:100], str(redact_secrets(item.recommendation))[:4000],
                 item.cwe, item.cve, json.dumps(redact_secrets(item.evidence, items=50, text=1000), ensure_ascii=False)[:65536],
                 item.timestamp) for item in execution.findings]
        details = execution.details if isinstance(getattr(execution, "details", None), dict) else {}
        more = [(assessment_id, item.finding_id, json.dumps(redact_secrets({
            "kind": item.kind, "cvss_score": item.cvss_score, "cvss_version": item.cvss_version, "cvss_vector": item.cvss_vector, "affected_product": item.affected_product,
            "affected_version": item.affected_version, "detection_method": item.detection_method, "verification_status": item.verification_status, "references": item.references[:20],
            "confidence_explained": ConfidenceAssessor().explain(item.confidence, item.evidence, getattr(execution.status, "value", str(execution.status)),
                                                                 origin_of(tool_id, details.get("evidence_mode"), item.evidence.get("evidence_mode")), item.classification)}), ensure_ascii=False))
                for item in execution.findings]
        if rows:
            def store(connection):
                connection.executemany("INSERT OR IGNORE INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
                connection.executemany("INSERT OR IGNORE INTO finding_details VALUES(?,?,?)", more)
            self._write(store)

    def add_console_lines(self, lines: list[tuple]) -> dict[str, int]:
        """(assessment, step, tool, time, kind, stream, text, data) for each line. Returns the newest number for each assessment."""
        def store(connection):
            latest: dict[str, int] = {}
            for assessment_id, step_id, tool_id, moment, kind, stream, text, data in lines:
                latest[assessment_id] = connection.execute(
                    "INSERT INTO console_lines(assessment_id,step_id,tool_id,timestamp,kind,stream,text,data_json) VALUES(?,?,?,?,?,?,?,?)",
                    (assessment_id, step_id, tool_id, moment, kind, stream, str(text)[:4096], json.dumps(redact_secrets(data)) if data else None)).lastrowid
            for assessment_id in latest:
                extra = connection.execute("SELECT line_id FROM console_lines WHERE assessment_id=? ORDER BY line_id DESC LIMIT 1 OFFSET ?", (assessment_id, MAXIMUM_CONSOLE_LINES)).fetchone()
                if extra is not None:
                    connection.execute("DELETE FROM console_lines WHERE assessment_id=? AND line_id<=? AND kind='output'", (assessment_id, extra[0]))
            return latest
        return self._write(store)

    def console(self, assessment_id: str, *, after: int = 0, limit: int = 1000) -> dict[str, Any]:
        """Lines after a number, in order. ``more`` says whether to ask again."""
        if not self._rows("SELECT 1 FROM assessments WHERE assessment_id=?", (assessment_id,)):
            raise KeyError(assessment_id)
        return {"assessment_id": assessment_id, **self._console_lines([assessment_id], after, limit)}

    def _console_lines(self, ids: list[str], after: int, limit: int) -> dict[str, Any]:
        rows = self._rows(f"SELECT line_id,assessment_id,step_id,tool_id,timestamp,kind,stream,text,data_json FROM console_lines WHERE assessment_id IN ({','.join('?' * len(ids))}) AND line_id>? "
                          "ORDER BY line_id LIMIT ?", (*ids, after, limit + 1))
        items = [{**{key: row[key] for key in row.keys() if key != "data_json"}, "data": json.loads(row["data_json"]) if row["data_json"] else None} for row in rows[:limit]]
        return {"items": items, "next_after": items[-1]["line_id"] if items else after, "more": len(rows) > limit}

    # ---- groups of targets
    def create_group(self, group_id: str, name: str, objective: str, concurrency: int, targets: list[tuple]) -> None:
        def store(connection):
            connection.execute("INSERT INTO assessment_groups VALUES(?,?,?,'RUNNING',?,?,NULL)", (group_id, str(redact_secrets(name)), str(redact_secrets(objective))[:2000], concurrency, _now()))
            connection.executemany("INSERT INTO assessment_group_targets VALUES(?,?,?,?,?,?,?,'WAITING',NULL,NULL)", [
                (group_id, position, target_type, str(redact_secrets(identifier))[:2048], json.dumps(redact_secrets(list(scope)), ensure_ascii=False), str(redact_secrets(goal))[:2000], json.dumps(redact_secrets(options), ensure_ascii=False))
                for position, target_type, identifier, scope, goal, options in targets])
        self._write(store)

    def update_group_target(self, group_id: str, position: int, *, state: str, assessment_id: str | None = None, reason: str | None = None) -> None:
        self._write(lambda connection: connection.execute(
            "UPDATE assessment_group_targets SET state=?,assessment_id=COALESCE(?,assessment_id),reason=? WHERE group_id=? AND position=?", (state, assessment_id, reason, group_id, position)))

    def finish_group(self, group_id: str, state_of) -> str:
        def store(connection):
            state = state_of([row[0] for row in connection.execute("SELECT state FROM assessment_group_targets WHERE group_id=?", (group_id,))])
            connection.execute("UPDATE assessment_groups SET state=?,ended_at=? WHERE group_id=?", (state, _now(), group_id))
            return state
        return self._write(store)

    def recover_groups(self) -> int:
        """After a restart: targets that were waiting never started; running ones have the state that the runtime recorded for them."""
        def store(connection):
            groups = [row[0] for row in connection.execute("SELECT group_id FROM assessment_groups WHERE state='RUNNING'")]
            for group_id in groups:
                active = connection.execute("SELECT COUNT(*) FROM assessment_group_targets g JOIN assessments a ON a.assessment_id=g.assessment_id WHERE g.group_id=? AND a.state IN "
                                            "('CREATED','VALIDATING','PLANNING','READY','RUNNING','CANCELLING')", (group_id,)).fetchone()[0]
                if active:
                    continue  # another running TreatMind owns it
                connection.execute("UPDATE assessment_group_targets SET state='SKIPPED',reason='TreatMind stopped before this target started.' WHERE group_id=? AND state='WAITING'", (group_id,))
                connection.execute("UPDATE assessment_group_targets SET state=COALESCE((SELECT a.state FROM assessments a WHERE a.assessment_id=assessment_group_targets.assessment_id),'INTERRUPTED'),"
                                   "reason='TreatMind stopped while this target was assessed.' WHERE group_id=? AND state='RUNNING'", (group_id,))
                connection.execute("UPDATE assessment_groups SET state='INTERRUPTED',ended_at=? WHERE group_id=?", (_now(), group_id))
            return len(groups)
        return self._write(store)

    def _group_target(self, row) -> dict[str, Any]:
        value = dict(row)
        value["scope"], value["options"] = json.loads(value.pop("scope_json")), json.loads(value.pop("options_json"))
        return value

    def groups(self, *, limit: int = 25, offset: int = 0, search: str | None = None) -> dict[str, Any]:
        where, values = "", []
        if search:
            where = (" WHERE instr(lower(g.name),?) OR instr(lower(g.group_id),?) OR EXISTS(SELECT 1 FROM assessment_group_targets t WHERE t.group_id=g.group_id AND instr(lower(t.identifier),?))")
            values = [search.casefold()] * 3
        total = self._rows("SELECT COUNT(*) FROM assessment_groups g" + where, values)[0][0]
        rows = self._rows("SELECT * FROM assessment_groups g" + where + " ORDER BY created_at DESC,group_id LIMIT ? OFFSET ?", (*values, limit, offset))
        return {"items": [self.group(row["group_id"]) for row in rows], "total": total, "limit": limit, "offset": offset}

    def group(self, group_id: str) -> dict[str, Any]:
        """The group with the present state and numbers of every target."""
        rows = self._rows("SELECT * FROM assessment_groups WHERE group_id=?", (group_id,))
        if not rows:
            raise KeyError(group_id)
        value = {**dict(rows[0]), "targets": []}
        totals = {"tools_executed": 0, "findings": 0, "evidence": 0}
        severities, coverage = {name: 0 for name in SEVERITIES}, {}
        scores = []
        for row in self._rows("SELECT position,target_type,identifier,scope_json,objective,options_json,state,assessment_id,reason FROM assessment_group_targets WHERE group_id=? ORDER BY position", (group_id,)):
            item = {**self._group_target(row), "assessment_state": None, "steps_total": None, "steps_finished": 0, "findings": 0, "evidence": 0, "risk_score": None, "severity_counts": None, "coverage": None, "running_tool": None, "running_since": None, "running_step": None,
                    "started_at": None, "ended_at": None}
            if item["assessment_id"]:
                try:
                    found = self.assessment(item["assessment_id"])
                except KeyError:
                    found = None
                if found:
                    summary = (found["coverage"] or {}).get("summary")
                    item.update(assessment_state=found["state"], steps_total=found["steps_total"], steps_finished=found["steps_finished"], findings=found["finding_count"], evidence=found["evidence_count"],
                                risk_score=found["risk_score"], severity_counts=found["severity_counts"], coverage=summary, started_at=found["started_at"], ended_at=found["ended_at"])
                    running = next((step for step in found["steps"] if step["status"] == "RUNNING"), None) if found["state"] in ("RUNNING", "CANCELLING") else None
                    if running:
                        item.update(running_tool=running["tool_id"], running_since=running["started_at"], running_step=running["step_id"])
                    totals["tools_executed"] += sum(step["status"] in ("COMPLETED", "FAILED", "CANCELLED") for step in found["steps"])
                    totals["findings"] += found["finding_count"]
                    totals["evidence"] += found["evidence_count"]
                    severities = {name: severities[name] + found["severity_counts"][name] for name in SEVERITIES}
                    if found["risk_score"] is not None:
                        scores.append(found["risk_score"])
                    for name, number in (summary or {}).items():
                        if isinstance(number, int) and not isinstance(number, bool):
                            coverage[name] = coverage.get(name, 0) + number
            value["targets"].append(item)
        states = [item["state"] for item in value["targets"]]
        value.update(totals=totals, severity_counts=severities, target_states={name: states.count(name) for name in dict.fromkeys(states)},
                     highest_risk=max(scores, default=None), coverage={**coverage, "complete": bool(value["targets"]) and all((item["coverage"] or {}).get("complete") for item in value["targets"])} if coverage else None)
        return value

    def group_of(self, assessment_id: str) -> dict[str, Any] | None:
        rows = self._rows("SELECT g.group_id,g.name,t.position FROM assessment_group_targets t JOIN assessment_groups g ON g.group_id=t.group_id WHERE t.assessment_id=?", (assessment_id,))
        return dict(rows[0]) if rows else None

    def group_console(self, group_id: str, *, after: int = 0, limit: int = 1000) -> dict[str, Any]:
        """The lines of the group and of all its targets in the order in which they were written."""
        ids = [group_id, *(row[0] for row in self._rows("SELECT assessment_id FROM assessment_group_targets WHERE group_id=? AND assessment_id IS NOT NULL", (group_id,)))]
        if not self._rows("SELECT 1 FROM assessment_groups WHERE group_id=?", (group_id,)):
            raise KeyError(group_id)
        return {"group_id": group_id, **self._console_lines(ids, after, limit)}

    def save_group_report(self, group_id: str, kind: str, file_name: str, content: bytes) -> None:
        self._write(lambda connection: connection.execute("INSERT OR REPLACE INTO assessment_group_reports VALUES(?,?,?,?,?,?)",
                                                          (group_id, kind, file_name, "sha256:" + hashlib.sha256(content).hexdigest(), len(content), _now())))

    def group_report(self, group_id: str, kind: str) -> dict[str, Any]:
        rows = self._rows("SELECT * FROM assessment_group_reports WHERE group_id=? AND format=?", (group_id, kind))
        if not rows:
            raise KeyError("report has not been generated")
        return dict(rows[0])

    def save_result(self, assessment_id: str, data: dict[str, Any]) -> None:
        """``data`` is the content of the JSON report, which is already cleaned."""
        content = json.dumps(data, ensure_ascii=False, sort_keys=True, default=str)
        if len(content) > MAXIMUM_RESULT_BYTES:
            raise ValueError("the result is too large to be kept")
        digest = "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
        self._write(lambda connection: connection.execute("INSERT OR REPLACE INTO assessment_results VALUES(?,?,?,?,?)", (assessment_id, _now(), digest, data.get("overall_risk_score") if data.get("total_findings") else None, content)))

    def has_result(self, assessment_id: str) -> bool:
        return bool(self._rows("SELECT 1 FROM assessment_results WHERE assessment_id=?", (assessment_id,)))

    def load_result(self, assessment_id: str) -> dict[str, Any]:
        rows = self._rows("SELECT sha256,data_json FROM assessment_results WHERE assessment_id=?", (assessment_id,))
        if not rows:
            raise KeyError(assessment_id)
        if rows[0]["sha256"] != "sha256:" + hashlib.sha256(rows[0]["data_json"].encode("utf-8")).hexdigest():
            raise RuntimeError("the stored result was changed, so no report is made from it")
        return json.loads(rows[0]["data_json"])

    def record_verification(self, result: Any, correlation_id: str | None = None) -> None:
        """Store one controlled verification result and announce it in the event log."""
        data = result.to_dict()
        clean = redact_secrets(data)
        status = _VERIFICATION_STATUS[result.outcome]

        def store(connection):
            connection.execute("INSERT INTO tool_verifications(tool_id,outcome,environment,finished_at,result_json) VALUES(?,?,?,?,?)",
                               (result.tool_id, result.outcome, result.environment, result.finished_at or _now(),
                                json.dumps(clean, ensure_ascii=False)))
            append_system_event(
                connection, "tool.verification_finished", "verification.runner", tool_id=result.tool_id, status=status,
                correlation_id=correlation_id,
                severity=EventSeverity.ERROR if result.outcome == "FAILED" else EventSeverity.INFO,
                payload={"outcome": result.outcome, "reason": str(clean["reason"])[:500],
                         "duration_seconds": result.duration_seconds, "version": result.version})
        self._write(store)

    # ---- verification and executions
    def latest_verifications(self) -> dict[str, dict[str, Any]]:
        """The newest conclusive result per tool. A skipped attempt does not replace earlier evidence."""
        latest: dict[str, dict[str, Any]] = {}
        for row in self._rows(
                "SELECT tool_id,outcome,environment,finished_at,result_json FROM tool_verifications WHERE verification_id IN ("
                "SELECT MAX(verification_id) FROM tool_verifications GROUP BY tool_id,outcome='SKIPPED') ORDER BY outcome='SKIPPED'"):
            latest.setdefault(row["tool_id"], json.loads(row["result_json"]))
        return latest

    def verification_history(self, tool_id: str, limit: int = 20) -> list[dict[str, Any]]:
        return [json.loads(row[0]) for row in self._rows(
            "SELECT result_json FROM tool_verifications WHERE tool_id=? ORDER BY verification_id DESC LIMIT ?", (tool_id, limit))]

    def tool_activity(self) -> dict[str, dict[str, Any]]:
        """Last start, success and failure per tool, from the permanent assessment histories."""
        result: dict[str, dict[str, Any]] = {}
        names = {"tool.started": "last_execution", "tool.completed": "last_success", "tool.failed": "last_failure",
                 "tool.skipped": "last_skipped"}
        for row in self._rows(
                "SELECT tool_id,event_type,COUNT(*) AS total,MAX(timestamp) AS latest FROM events WHERE tool_id IS NOT NULL "
                "AND event_type IN ('tool.started','tool.completed','tool.failed','tool.skipped') GROUP BY tool_id,event_type"):
            entry = result.setdefault(row["tool_id"], {})
            entry[names[row["event_type"]]] = row["latest"]
            entry[row["event_type"].partition(".")[2] + "_count"] = row["total"]
        # A tool is running when its assessment is, and its start has no recorded end yet.
        for row in self._rows(
                "SELECT e.tool_id,e.assessment_id FROM events e JOIN assessments a ON a.assessment_id=e.assessment_id "
                "WHERE a.state IN ('RUNNING','CANCELLING') AND e.event_type='tool.started' AND NOT EXISTS("
                "SELECT 1 FROM events d WHERE d.assessment_id=e.assessment_id AND d.tool_id=e.tool_id AND d.sequence>e.sequence "
                "AND d.event_type IN ('tool.completed','tool.failed','tool.skipped','tool.interrupted'))"):
            result.setdefault(row["tool_id"], {})["running_in"] = row["assessment_id"]
        return result

    def tool_runs(self, tool_id: str, limit: int = 20) -> list[dict[str, Any]]:
        rows = self._rows(
            "SELECT assessment_id,event_type,timestamp,json_extract(event_json,'$.payload') AS payload FROM events WHERE tool_id=? "
            "AND event_type IN ('tool.completed','tool.failed','tool.skipped','tool.interrupted') ORDER BY timestamp DESC LIMIT ?",
            (tool_id, limit))
        return [{"assessment_id": row["assessment_id"], "event_type": row["event_type"], "timestamp": row["timestamp"],
                 **{key: value for key, value in json.loads(row["payload"]).items()
                    if key in ("status", "duration_seconds", "finding_count", "timed_out")}} for row in rows]

    # ---- assessments
    _ASSESSMENT = (
        "SELECT a.assessment_id,a.state,a.target_id,a.target_type,a.plan_id,a.created_at,a.updated_at,a.started_at,a.ended_at,"
        "a.failure_code,a.failure_message,a.interrupted,t.target_label,t.scope_json,t.objective,"
        "(SELECT COUNT(*) FROM findings f WHERE f.assessment_id=a.assessment_id) AS stored_findings,"
        "(SELECT COUNT(*) FROM events e WHERE e.assessment_id=a.assessment_id AND e.event_type='finding.created') AS finding_count,"
        "(SELECT COUNT(*) FROM evidence v WHERE v.assessment_id=a.assessment_id) AS evidence_count,"
        "(SELECT json_array_length(p.plan_json,'$.steps') FROM plans p WHERE p.assessment_id=a.assessment_id AND p.plan_id=a.plan_id) AS steps_total,"
        "(SELECT COUNT(*) FROM events e WHERE e.assessment_id=a.assessment_id AND e.event_type IN "
        "('tool.completed','tool.failed','tool.skipped','tool.interrupted')) AS steps_finished,"
        # The result counts all tools together, as the report does. Before it exists, the highest value so far is shown.
        "COALESCE((SELECT r.risk_score FROM assessment_results r WHERE r.assessment_id=a.assessment_id),"
        "(SELECT MAX(json_extract(e.event_json,'$.payload.risk_score')) FROM events e WHERE e.assessment_id=a.assessment_id "
        "AND e.event_type='risk.updated')) AS risk_score "
        "FROM assessments a LEFT JOIN assessment_targets t ON t.assessment_id=a.assessment_id")

    def _assessment(self, row) -> dict[str, Any]:
        value = dict(row)
        value["interrupted"] = bool(value["interrupted"])
        value["scope"] = json.loads(value.pop("scope_json") or "null")
        value["severity_counts"] = None
        return value

    def assessments(self, *, limit: int = 25, offset: int = 0, state: str | None = None, target_type: str | None = None,
                    search: str | None = None) -> dict[str, Any]:
        clauses, values = [], []
        for column, value in (("a.state", state), ("a.target_type", target_type)):
            if value:
                clauses.append(column + "=?")
                values.append(value)
        if search:
            clauses.append("(instr(lower(a.assessment_id),?) OR instr(lower(COALESCE(t.target_label,'')),?))")
            values.extend((search.casefold(),) * 2)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = self._rows("SELECT COUNT(*) FROM assessments a LEFT JOIN assessment_targets t ON t.assessment_id=a.assessment_id" + where, values)[0][0]
        items = [self._assessment(row) for row in self._rows(
            self._ASSESSMENT + where + " ORDER BY a.created_at DESC,a.assessment_id DESC LIMIT ? OFFSET ?", (*values, limit, offset))]
        for item in items:
            item["severity_counts"] = self.severity_counts(item["assessment_id"])
            item["group"] = self.group_of(item["assessment_id"])
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def assessment(self, assessment_id: str) -> dict[str, Any]:
        rows = self._rows(self._ASSESSMENT + " WHERE a.assessment_id=?", (assessment_id,))
        if not rows:
            raise KeyError(assessment_id)
        value = self._assessment(rows[0])
        value["severity_counts"] = self.severity_counts(assessment_id)
        plan = self._rows("SELECT plan_json FROM plans WHERE assessment_id=? AND plan_id=?", (assessment_id, value["plan_id"]))
        value["steps"] = self._steps(assessment_id, json.loads(plan[0][0]).get("steps", []) if plan else [])
        decisions = self._rows("SELECT json_extract(event_json,'$.payload') FROM events WHERE assessment_id=? AND "
                               "event_type='agent.decision' ORDER BY sequence", (assessment_id,))
        value["decisions"] = [json.loads(row[0]) for row in decisions]
        source = self._rows("SELECT json_extract(event_json,'$.payload') FROM events WHERE assessment_id=? AND "
                            "event_type='plan.source' ORDER BY sequence DESC LIMIT 1", (assessment_id,))
        value["planning"] = json.loads(source[0][0]) if source else None
        value["group"] = self.group_of(assessment_id)
        coverage = self._rows("SELECT json_extract(event_json,'$.payload') FROM events WHERE assessment_id=? AND "
                              "event_type='coverage.reported' ORDER BY sequence DESC LIMIT 1", (assessment_id,))
        value["coverage"] = json.loads(coverage[0][0]) if coverage else None
        return value

    def _steps(self, assessment_id: str, steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        outcome: dict[str, dict[str, Any]] = {}
        for row in self._rows(
                "SELECT event_type,timestamp,json_extract(event_json,'$.payload') AS payload FROM events WHERE assessment_id=? AND "
                "event_type IN ('tool.started','tool.completed','tool.failed','tool.skipped','tool.interrupted') ORDER BY sequence", (assessment_id,)):
            payload = json.loads(row["payload"])
            entry = outcome.setdefault(payload.get("step_id"), {})
            if row["event_type"] == "tool.started":
                entry.update(status="RUNNING", started_at=row["timestamp"])
            else:
                entry.update(status=payload.get("status") or {"tool.interrupted": "FAILED"}.get(row["event_type"], "FAILED"),
                             finished_at=row["timestamp"], duration_seconds=payload.get("duration_seconds"),
                             finding_count=payload.get("finding_count"), timed_out=payload.get("timed_out", False), incomplete=payload.get("incomplete"),
                             message=payload.get("message") if payload.get("incomplete") or row["event_type"] != "tool.completed" else None,
                             limit_text=limit_text(payload["limit_reached"]) if payload.get("limit_reached") else None)
        return [{"step_id": step["step_id"], "tool_id": step["tool_id"], "operation_id": step["operation_id"],
                 "status": None, "started_at": None, "finished_at": None, "duration_seconds": None, "finding_count": None,
                 "timed_out": False, "incomplete": None, "message": None, "limit_text": None, **outcome.get(step["step_id"], {})} for step in steps]

    def assessment_states(self) -> dict[str, int]:
        return {row[0]: row[1] for row in self._rows("SELECT state,COUNT(*) FROM assessments GROUP BY state")}

    # ---- findings, evidence, reports
    def severity_counts(self, assessment_id: str | None = None) -> dict[str, int]:
        where, values = (" AND assessment_id=?", (assessment_id,)) if assessment_id else ("", ())
        rows = self._rows("SELECT json_extract(event_json,'$.payload.severity'),COUNT(*) FROM events WHERE event_type='finding.created'"
                          + where + " GROUP BY 1", values)
        counts = {row[0]: row[1] for row in rows}
        return {name: counts.get(name, 0) for name in SEVERITIES}

    def findings(self, *, limit: int = 50, offset: int = 0, severity: str | None = None, tool_id: str | None = None,
                 tool_ids: Iterable[str] | None = None, assessment_id: str | None = None, search: str | None = None, recent: bool = False) -> dict[str, Any]:
        """Stored findings: the most severe first, or the newest first with ``recent``."""
        clauses, values = [], []
        for column, value in (("f.severity", severity), ("f.tool_id", tool_id), ("f.assessment_id", assessment_id)):
            if value:
                clauses.append(column + "=?")
                values.append(value)
        if tool_ids is not None:
            names = tuple(tool_ids)
            clauses.append(f"f.tool_id IN ({','.join('?' * len(names))})")
            values.extend(names)
        if search:
            clauses.append("(instr(lower(f.title),?) OR instr(lower(f.description),?))")
            values.extend((search.casefold(),) * 2)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = self._rows("SELECT COUNT(*) FROM findings f" + where, values)[0][0]
        rows = self._rows("SELECT f.*,t.target_label,d.data_json AS more_json FROM findings f LEFT JOIN assessment_targets t ON t.assessment_id=f.assessment_id "
                          "LEFT JOIN finding_details d ON d.assessment_id=f.assessment_id AND d.finding_id=f.finding_id"
                          + where + f" ORDER BY {'' if recent else _RANK + ','}f.created_at DESC,f.finding_id LIMIT ? OFFSET ?", (*values, limit, offset))
        return {"items": [self._finding(row) for row in rows], "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def _finding(row) -> dict[str, Any]:
        value = dict(row)
        details, more = value.pop("details_json"), value.pop("more_json", None)
        value.update(json.loads(more) if more else {"kind": None})
        try:
            value["details"] = json.loads(details)
        except ValueError:
            value["details"] = {"note": "Details were too large to store."}
        return value

    def finding(self, assessment_id: str, finding_id: str) -> dict[str, Any]:
        rows = self._rows("SELECT f.*,t.target_label,d.data_json AS more_json FROM findings f LEFT JOIN assessment_targets t ON t.assessment_id=f.assessment_id "
                          "LEFT JOIN finding_details d ON d.assessment_id=f.assessment_id AND d.finding_id=f.finding_id "
                          "WHERE f.assessment_id=? AND f.finding_id=?", (assessment_id, finding_id))
        if not rows:
            raise KeyError(finding_id)
        return self._finding(rows[0])

    def risk_by_assessment(self, limit: int = 12) -> list[dict[str, Any]]:
        return [dict(row) for row in self._rows(
            "SELECT e.assessment_id,t.target_label,a.target_type,MAX(json_extract(e.event_json,'$.payload.risk_score')) AS risk_score,"
            "a.created_at FROM events e JOIN assessments a ON a.assessment_id=e.assessment_id "
            "LEFT JOIN assessment_targets t ON t.assessment_id=e.assessment_id WHERE e.event_type='risk.updated' "
            "GROUP BY e.assessment_id ORDER BY a.created_at DESC LIMIT ?", (limit,))]

    def risk_distribution(self) -> dict[str, int]:
        """Assessments by the level of their highest risk score. UNKNOWN means that nothing was found to score."""
        levels = {name: 0 for name in (*SEVERITIES, "UNKNOWN")}
        for _, level in self._rows(
                # SQLite takes the bare risk_level column from the row that holds the maximum.
                "SELECT MAX(json_extract(event_json,'$.payload.risk_score')),json_extract(event_json,'$.payload.risk_level') FROM events "
                "WHERE event_type='risk.updated' GROUP BY assessment_id"):
            levels[level if level in levels else "UNKNOWN"] += 1
        return levels

    def findings_by_tool(self) -> dict[str, int]:
        return {row[0]: row[1] for row in self._rows(
            "SELECT tool_id,COUNT(*) FROM events WHERE event_type='finding.created' AND tool_id IS NOT NULL GROUP BY tool_id")}

    def evidence(self, *, limit: int = 50, offset: int = 0, assessment_id: str | None = None, tool_id: str | None = None) -> dict[str, Any]:
        clauses, values = [], []
        for column, value in (("v.assessment_id", assessment_id), ("v.tool_id", tool_id)):
            if value:
                clauses.append(column + "=?")
                values.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        total = self._rows("SELECT COUNT(*) FROM evidence v" + where, values)[0][0]
        rows = self._rows("SELECT v.evidence_id,v.assessment_id,v.tool_id,v.sha256,v.byte_size,v.created_at,t.target_label FROM evidence v "
                          "LEFT JOIN assessment_targets t ON t.assessment_id=v.assessment_id" + where +
                          " ORDER BY v.created_at DESC,v.evidence_id LIMIT ? OFFSET ?", (*values, limit, offset))
        return {"items": [dict(row) for row in rows], "total": total, "limit": limit, "offset": offset}

    def evidence_item(self, evidence_id: str) -> dict[str, Any]:
        """One evidence record. Its hash is recomputed, so a changed record is reported and not shown as genuine."""
        rows = self._rows("SELECT v.*,t.target_label FROM evidence v LEFT JOIN assessment_targets t ON t.assessment_id=v.assessment_id "
                          "WHERE v.evidence_id=?", (evidence_id,))
        if not rows:
            raise KeyError(evidence_id)
        value = dict(rows[0])
        content = value.pop("payload_json")
        value["integrity_verified"] = value["sha256"] == "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()
        value["content"] = json.loads(content) if value["integrity_verified"] else None
        return value

    def planning_activity(self, limit: int = 20) -> list[dict[str, Any]]:
        """How recent plans were made: source, fallback use and steps."""
        rows = self._rows(
            "SELECT e.assessment_id,e.timestamp,json_extract(e.event_json,'$.payload') AS payload,t.target_label,t.objective,a.state,"
            "a.target_type,(SELECT json_array_length(p.plan_json,'$.steps') FROM plans p WHERE p.assessment_id=a.assessment_id AND "
            "p.plan_id=a.plan_id) AS steps FROM events e JOIN assessments a ON a.assessment_id=e.assessment_id "
            "LEFT JOIN assessment_targets t ON t.assessment_id=e.assessment_id WHERE e.event_type='plan.source' "
            "ORDER BY e.timestamp DESC LIMIT ?", (limit,))
        return [{**json.loads(row["payload"]), **{key: row[key] for key in row.keys() if key != "payload"}} for row in rows]

    def reports(self, *, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """Generated reports, newest per assessment and format."""
        base = ("FROM events e LEFT JOIN assessment_targets t ON t.assessment_id=e.assessment_id WHERE e.event_type='report.generated' "
                "AND NOT EXISTS(SELECT 1 FROM events n WHERE n.assessment_id=e.assessment_id AND n.event_type='report.generated' AND "
                "n.sequence>e.sequence AND json_extract(n.event_json,'$.payload.format')=json_extract(e.event_json,'$.payload.format'))")
        total = self._rows("SELECT COUNT(*) " + base)[0][0]
        rows = self._rows("SELECT e.assessment_id,e.timestamp,t.target_label,json_extract(e.event_json,'$.payload') AS payload " + base +
                          " ORDER BY e.timestamp DESC LIMIT ? OFFSET ?", (limit, offset))
        return {"items": [{"assessment_id": row["assessment_id"], "created_at": row["timestamp"], "target_label": row["target_label"],
                           **json.loads(row["payload"])} for row in rows], "total": total, "limit": limit, "offset": offset}
