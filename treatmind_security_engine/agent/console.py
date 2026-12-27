"""The execution log of an assessment: what TreatMind did and what the tools printed, in one order.

Every line comes from a stored event or from a program that really runs; nothing is made up for the display. The lines are
written to the database in small groups, so that the log is still there after a restart, and the live stream then tells the
dashboard that there is something new. A line gets its number when it is written, so the order never changes.
"""
from __future__ import annotations

from datetime import datetime, timezone
from threading import Condition, RLock, Thread
from typing import Any

from ..core.execution_monitor import ConsoleMessage, clean_line
from ..events.models import AgentEvent, EventType

KINDS = ("info", "success", "warning", "error", "command", "output")
FLUSH_SECONDS = 0.25
FLUSH_LINES = 200


def _plural(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


_LIMITS = {"process": "Nmap's limit for the whole run", "host": "Nmap's limit for one host", "deadline": "TreatMind's limit for this tool"}


def limit_text(limit: dict[str, Any]) -> str:
    seconds = limit.get("seconds")
    return f"{_LIMITS.get(limit.get('limit'), 'A time limit')}{f' of {seconds:g} s' if isinstance(seconds, (int, float)) else ''} was reached."


def _coverage(payload) -> tuple[str, str] | None:
    summary = payload.get("summary")
    if payload.get("phase") != "executed" or not summary:
        return None
    parts = [f"{summary[name]} {word}" for name, word in (("successful", "successful"), ("partial", "partial"), ("failed", "failed"), ("cancelled", "cancelled"), ("skipped", "skipped"),
                                                          ("not_approved", "not approved"), ("unavailable", "not available"), ("refused", "refused")) if summary.get(name)]
    text = f"Coverage {'complete' if summary['complete'] else 'NOT complete'}: of {summary['requested']} suitable tools, {', '.join(parts) or 'none ran'}."
    return ("success" if summary["complete"] else "warning"), text


def lines_for(event: AgentEvent) -> list[tuple[str, str]]:
    """(kind, text) for one stored event. Events without a meaning for people give nothing."""
    payload, tool = event.payload, event.tool_id
    kind = event.event_type
    if kind is EventType.ASSESSMENT_CREATED:
        return [("info", "Assessment created.")]
    if kind is EventType.ASSESSMENT_VALIDATING:
        return [("info", "Checking the target and its authorized scope...")]
    if kind is EventType.TARGET_VALIDATED:
        return [("success", f"Target accepted ({payload.get('target_type')}). It lies within the authorized scope ({_plural(payload.get('scope_count', 0), 'entry').replace('entrys', 'entries')}).")]
    if kind is EventType.ASSESSMENT_PLANNING:
        return [("info", "Building the plan...")]
    if kind is EventType.AI_PLANNER_UNAVAILABLE:
        return [("warning", f"The AI planner was not used ({payload.get('reason_code')})." + (" The built-in rules made the plan." if payload.get("fallback_used") else ""))]
    if kind is EventType.COVERAGE_REPORTED:
        if payload.get("phase") == "planned":
            lines = []
            for item in payload.get("items", ()):
                if item["status"] == "PLANNED":
                    lines.append(("info", f"Selected: {item['tool_id']}.{item['operation_id']}"))
                elif item["status"] == "NOT_COVERED":
                    lines.append(("warning", f"Left out: {item['tool_id']}.{item['operation_id']} - {item.get('explanation') or item['reason_code'].replace('_', ' ')}"))
            return lines
        found = _coverage(payload)
        return [found] if found else []
    if kind is EventType.ASSESSMENT_READY:
        return [("success", "Plan ready.")]
    if kind is EventType.ASSESSMENT_STARTED:
        return [("info", "Execution started.")]
    if kind is EventType.TOOL_STARTED:
        return [("info", f"Starting {tool} ({payload.get('operation_id')})...")]
    if kind in (EventType.TOOL_COMPLETED, EventType.TOOL_FAILED, EventType.TOOL_SKIPPED):
        seconds = payload.get("duration_seconds")
        took = f" after {seconds:.1f} s" if isinstance(seconds, (int, float)) and seconds else ""
        status, text = payload.get("status"), payload.get("message") or ""
        lines = []
        if kind is EventType.TOOL_COMPLETED:
            partial = bool(payload.get("incomplete"))
            lines.append(("warning" if partial else "success", f"{tool} completed{' in part' if partial else ''}{took}. {_plural(payload.get('finding_count', 0), 'finding')}." + (f" {text}" if partial and text else "")))
        elif status == "CANCELLED":
            lines.append(("warning", f"{tool} was stopped{took}. {text}".rstrip()))
        elif kind is EventType.TOOL_SKIPPED:
            lines.append(("warning", f"{tool} did not run. {text or str(payload.get('reason_code') or '').replace('_', ' ')}".rstrip()))
        else:
            lines.append(("error", f"{tool} failed{took}. {text or payload.get('error_type') or ''}".rstrip()))
        if payload.get("limit_reached"):
            lines.append(("error", limit_text(dict(payload["limit_reached"]))))
        return lines
    if kind is EventType.EVIDENCE_COLLECTED:
        return [("success", f"Evidence stored ({payload.get('byte_size')} bytes, {str(payload.get('sha256'))[:23]}...).")]
    if kind is EventType.FINDING_CREATED:
        title = payload.get("title")
        return [("success", f"Finding: {str(payload.get('severity')).capitalize()}" + (f" - {title}" if title else ""))]
    if kind is EventType.TOOL_FALLBACK_SELECTED:
        return [("info", f"{payload.get('selected_tool_id')} takes the place of {tool}.")]
    if kind is EventType.ASSESSMENT_CANCELLING:
        return [("warning", "Cancellation requested. The running tool is being stopped...")]
    if kind is EventType.ASSESSMENT_CANCELLED:
        return [("warning", "Assessment cancelled.")]
    if kind is EventType.ASSESSMENT_COMPLETED:
        return [("success", "Assessment completed.")]
    if kind is EventType.ASSESSMENT_FAILED:
        return [("error", f"Assessment failed. {payload.get('failure_message') or ''}".rstrip())]
    if kind is EventType.ASSESSMENT_INTERRUPTED:
        return [("error", "TreatMind stopped while this assessment was running. It is not continued.")]
    if kind is EventType.REPORT_GENERATED:
        return [("success", f"Report created: {payload.get('file_name')}")]
    return []


class ConsoleRecorder:
    """Writes the log of every assessment of this process."""

    def __init__(self, store, events):
        self._store, self._events = store, events
        self._lock = RLock()
        self._changed = Condition(self._lock)
        self._waiting: list[tuple] = []
        self._closed = False
        self.write_errors = 0
        self._writer = Thread(target=self._run, name="treatmind-console", daemon=True)
        self._writer.start()

    # ---- sources
    def event(self, event: AgentEvent) -> None:
        """Subscribed to the events of the runtime. Output that came before the event is written before it."""
        lines = lines_for(event)
        if lines:
            self._add([(event.assessment_id, None, event.tool_id, event.timestamp.isoformat(), kind, None, clean_line(text), None) for kind, text in lines])
        if event.event_type.value.startswith("assessment.") or event.event_type in (EventType.TOOL_COMPLETED, EventType.TOOL_FAILED):
            self.flush()

    def message(self, assessment_id: str, step_id: str, tool_id: str, message: ConsoleMessage) -> None:
        """What a running tool reported."""
        kind = {"command": "command", "output": "output", "exit": "info", "note": "info"}.get(message.kind, "info")
        if message.kind == "exit":
            kind = "error" if message.data.get("timed_out") else "success" if message.data.get("exit_code") == 0 else "warning"
        self._add([(assessment_id, step_id, tool_id, datetime.now(timezone.utc).isoformat(), kind, message.stream, clean_line(message.text), dict(message.data) or None)])

    def write(self, assessment_id: str, kind: str, text: str) -> None:
        self._add([(assessment_id, None, None, datetime.now(timezone.utc).isoformat(), kind, None, clean_line(text), None)])

    # ---- writing
    def _add(self, lines: list[tuple]) -> None:
        with self._changed:
            self._waiting += lines
            if len(self._waiting) >= FLUSH_LINES:
                self._write_now()
            self._changed.notify()

    def _run(self) -> None:
        while True:
            with self._changed:
                while not self._waiting and not self._closed:
                    self._changed.wait()
                if self._closed:
                    return
                self._changed.wait(FLUSH_SECONDS)  # collect what follows at once
                self._write_now()

    def _write_now(self) -> None:
        lines, self._waiting = self._waiting, []
        if not lines:
            return
        try:
            latest = self._store.add_console_lines(lines)
        except Exception:
            self.write_errors += len(lines)
            return
        for assessment_id, line_id in latest.items():
            self._events.signal(assessment_id, line_id)

    def flush(self) -> None:
        with self._changed:
            self._write_now()

    def close(self) -> None:
        with self._changed:
            self._write_now()
            self._closed = True
            self._changed.notify_all()
        self._writer.join(5)
