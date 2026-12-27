"""An assessment of several targets, of the same or of different types.

Every target is an ordinary assessment of its own: with its own scope, plan, answers, evidence, findings, coverage and history. The
group only decides when each one starts, keeps them apart when one fails, and sums up. So there is still exactly one way to run a tool.

State of a target: WAITING, RUNNING, then COMPLETED, PARTIALLY_COMPLETED, FAILED, CANCELLED, INTERRUPTED or SKIPPED (never started).
State of the group: RUNNING, then the common state of its targets, or PARTIALLY_COMPLETED if they differ and there are usable results.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from threading import Event, RLock, Thread
from typing import Any, Mapping
from uuid import uuid4

from ..core import credentials
from ..events.models import EventSeverity
from ..reporting.content import combine
from .assessment_results import outcome_of_assessment

MAXIMUM_TARGETS = 32
MAXIMUM_CONCURRENCY = 4
DEFAULT_CONCURRENCY = 1          # one target after the other, unless a person chooses more
MAXIMUM_GROUPS = 4
ENDED = ("COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED", "INTERRUPTED", "SKIPPED")
_GROUP_FIELDS = {"name", "objective", "concurrency", "targets"}
_TARGET_FIELDS = {"target_type", "identifier", "authorized_scope", "objective", "options"}
_ANSWER_FIELDS = {"preview_id", "approvals", "consents", "acknowledged"}


class TargetError(ValueError):
    """One or more targets of a request are not acceptable. Nothing was started."""

    def __init__(self, problems: Mapping[int, str]):
        super().__init__("; ".join(f"Target {number}: {text}" for number, text in problems.items())[:1500])
        self.problems = dict(problems)


@dataclass
class GroupTarget:
    position: int
    request: dict[str, Any]
    authorization: Any = None
    assessment_id: str | None = None


@dataclass
class _Group:
    group_id: str
    concurrency: int
    targets: list[GroupTarget]
    cancelled: Event = field(default_factory=Event)
    finished: Event = field(default_factory=Event)


def group_state(states: list[str]) -> str:
    """From the states of all targets, once every one has ended."""
    if not states or any(item not in ENDED for item in states):
        return "RUNNING"
    kinds = set(states)
    if len(kinds) == 1 and states[0] != "SKIPPED":
        return states[0]
    if kinds & {"COMPLETED", "PARTIALLY_COMPLETED"}:
        return "PARTIALLY_COMPLETED"
    return "CANCELLED" if "CANCELLED" in kinds else "INTERRUPTED" if "INTERRUPTED" in kinds else "FAILED"


class TargetGroups:
    """Accepts, runs, cancels and reports assessments of several targets."""

    def __init__(self, controller, store, *, console=None, publish=None):
        self._controller, self._store, self._console = controller, store, console
        self._publish = publish or (lambda *_, **__: None)
        self._lock = RLock()
        self._running: dict[str, _Group] = {}
        self._closed = False

    # ---- requests
    @staticmethod
    def _head(request: Mapping[str, Any]) -> tuple[str, str, int, list]:
        """(name, objective, concurrency, targets) of a request. Raises ValueError for anything unexpected."""
        if not isinstance(request, Mapping) or not {"targets"} <= set(request) <= _GROUP_FIELDS:
            raise ValueError("the request may contain name, objective, concurrency and targets")
        targets, objective, concurrency = request["targets"], request.get("objective", ""), request.get("concurrency", DEFAULT_CONCURRENCY)
        if not isinstance(targets, list) or not 1 <= len(targets) <= MAXIMUM_TARGETS:
            raise ValueError(f"targets must be a list of 1 to {MAXIMUM_TARGETS} targets")
        name = request.get("name") or f"Assessment of {len(targets)} target{'s' if len(targets) != 1 else ''}"
        if not isinstance(name, str) or not name.strip() or len(name) > 120:
            raise ValueError("name must contain 1-120 characters")
        if isinstance(concurrency, bool) or not isinstance(concurrency, int) or not 1 <= concurrency <= MAXIMUM_CONCURRENCY:
            raise ValueError(f"concurrency must be a whole number from 1 to {MAXIMUM_CONCURRENCY}")
        if not isinstance(objective, str) or len(objective) > 2000:
            raise ValueError("objective must contain at most 2000 characters")
        try:
            credentials.require_no_secret(name, "name")
        except credentials.CredentialMisplaced as exc:
            raise ValueError(str(exc)) from None
        return name.strip(), objective.strip() or name.strip(), concurrency, targets

    def _entries(self, targets: list, objective: str) -> tuple[list[dict[str, Any] | None], dict[int, str]]:
        """Each target checked by itself: (complete request or None, problem by number)."""
        entries, problems, seen = [], {}, {}
        for number, item in enumerate(targets, 1):
            entries.append(None)
            if not isinstance(item, Mapping) or not {"target_type", "identifier", "authorized_scope"} <= set(item) <= _TARGET_FIELDS | _ANSWER_FIELDS:
                problems[number] = "it needs target_type, identifier and authorized_scope, and may have objective, options and the answers to a preview"
                continue
            entry = {**item, "objective": item.get("objective") or objective}
            identity = (str(item["target_type"]), str(item["identifier"]).strip().casefold())
            first = seen.setdefault(identity, number)
            try:
                if first != number:
                    raise ValueError(f"it is the same as target {first}")
                self._controller.check_request(entry)
                entries[-1] = entry
            except (TypeError, ValueError, OSError) as exc:
                problems[number] = str(exc)
        return entries, problems

    def preview(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """What would run against each target. A target that is not acceptable is named and does not hide the others."""
        name, objective, concurrency, targets = self._head(request)
        entries, problems = self._entries(targets, objective)
        shown = []
        for number, (item, entry) in enumerate(zip(targets, entries), 1):
            named = item if isinstance(item, Mapping) else {}
            shown.append({"position": number, "target_type": str(named.get("target_type"))[:64], "identifier": str(named.get("identifier"))[:2048], "valid": entry is not None, "error": problems.get(number),
                          "preview": self._controller.preview({key: value for key, value in entry.items() if key in _TARGET_FIELDS}) if entry is not None else None})
        return {"name": name, "concurrency": concurrency, "maximum_concurrency": MAXIMUM_CONCURRENCY, "targets": shown}

    def start(self, request: Mapping[str, Any]) -> str:
        """Nothing starts unless every target and every answer is acceptable."""
        name, objective, concurrency, given = self._head(request)
        entries, problems = self._entries(given, objective)
        for number, entry in enumerate(entries, 1):
            if entry is not None:
                try:
                    self._controller.read_answers(entry, consume=False)
                except ValueError as exc:
                    problems[number] = str(exc)
        if problems:
            raise TargetError(problems)
        with self._lock:
            if self._closed:
                raise RuntimeError("the dashboard is shutting down")
            if len(self._running) >= MAXIMUM_GROUPS:
                raise RuntimeError(f"{MAXIMUM_GROUPS} assessments are running already; wait for one to end")
            targets = [GroupTarget(number, {key: value for key, value in entry.items() if key in _TARGET_FIELDS}, self._controller.read_answers(entry)) for number, entry in enumerate(entries, 1)]
            group = _Group("group-" + str(uuid4()), concurrency, targets)
            self._store.create_group(group.group_id, name, objective, concurrency,
                                     [(item.position, item.request["target_type"], item.request["identifier"], item.request["authorized_scope"], item.request["objective"], item.request.get("options") or {}) for item in targets])
            self._running[group.group_id] = group
        self._say(group, "info", f"{name}: {len(targets)} target{'s' if len(targets) != 1 else ''}, at most {concurrency} at the same time.")
        self._publish("group.started", "target.groups", status="RUNNING", correlation_id=group.group_id, payload={"group_id": group.group_id, "targets": len(targets), "concurrency": concurrency})
        Thread(target=self._run, args=(group,), name="treatmind-group", daemon=True).start()
        return group.group_id

    # ---- running
    def _say(self, group: _Group, kind: str, text: str) -> None:
        if self._console is not None:
            self._console.write(group.group_id, kind, text)

    def _run(self, group: _Group) -> None:
        try:
            with ThreadPoolExecutor(group.concurrency, thread_name_prefix="treatmind-target") as workers:
                list(workers.map(lambda item: self._run_target(group, item), group.targets))
        finally:
            state = self._store.finish_group(group.group_id, group_state)
            self._say(group, {"COMPLETED": "success", "FAILED": "error"}.get(state, "warning"), f"All targets have ended: {state.replace('_', ' ').lower()}.")
            self._publish("group.finished", "target.groups", status=state if state in ("COMPLETED", "FAILED", "CANCELLED") else "DEGRADED", correlation_id=group.group_id,
                          severity=EventSeverity.INFO if state == "COMPLETED" else EventSeverity.WARNING, payload={"group_id": group.group_id, "result": state})
            with self._lock:
                self._running.pop(group.group_id, None)
            group.finished.set()

    def _end_target(self, group: _Group, item: GroupTarget, state: str, reason: str | None = None) -> None:
        self._store.update_group_target(group.group_id, item.position, state=state, assessment_id=item.assessment_id, reason=reason)
        words = {"COMPLETED": ("success", "completed"), "PARTIALLY_COMPLETED": ("warning", "partly completed"), "FAILED": ("error", "failed"), "CANCELLED": ("warning", "cancelled"),
                 "INTERRUPTED": ("error", "interrupted"), "SKIPPED": ("warning", "not started")}
        kind, word = words[state]
        self._say(group, kind, f"Target {item.position} ({item.request['identifier']}): {word}." + (f" {reason}" if reason else ""))

    def _run_target(self, group: _Group, item: GroupTarget) -> None:
        """Whatever happens to one target stays with it."""
        try:
            if group.cancelled.is_set():
                self._end_target(group, item, "SKIPPED", "The assessment was cancelled before this target started.")
                return
            if item.authorization is not None and item.authorization.approvals_expired():
                self._end_target(group, item, "SKIPPED", "The approvals were older than 15 minutes when its turn came. Start this target again.")
                return
            self._say(group, "info", f"Target {item.position} ({item.request['target_type']}: {item.request['identifier']}) starts.")

            def started(assessment_id: str) -> None:
                item.assessment_id = assessment_id
                self._store.update_group_target(group.group_id, item.position, state="RUNNING", assessment_id=assessment_id)
            assessment_id = self._controller.start_target(item.request, item.authorization, started=started, cancelled=group.cancelled)
            if assessment_id is None:
                self._end_target(group, item, "SKIPPED", "The assessment was cancelled before this target started.")
                return
            if group.cancelled.is_set():  # it was cancelled while the plan was made
                self._controller.cancel(assessment_id)
            record = self._controller.wait(assessment_id).record
            coverage = (self._store.assessment(assessment_id).get("coverage") or {}).get("summary")
            self._end_target(group, item, outcome_of_assessment(record.state.value, coverage), record.failure_message)
        except Exception as exc:
            reason = str(exc) if isinstance(exc, ValueError) else f"It could not be assessed ({type(exc).__name__})."
            self._end_target(group, item, "FAILED", credentials.scrub(reason)[:500])

    def cancel(self, group_id: str) -> bool:
        """Stop the running tools and start nothing more. Results so far are kept."""
        with self._lock:
            group = self._running.get(group_id)
        if group is None:
            self._store.group(group_id)  # KeyError for an unknown one
            return False
        group.cancelled.set()
        self._say(group, "warning", "Cancellation requested. Running tools are being stopped, waiting targets do not start.")
        for item in group.targets:
            if item.assessment_id is not None:
                try:
                    self._controller.cancel(item.assessment_id)
                except KeyError:
                    pass  # its record is being made; ``_run_target`` looks at the cancellation afterwards
        return True

    def wait(self, group_id: str, timeout: float | None = None) -> bool:
        with self._lock:
            group = self._running.get(group_id)
        return group is None or group.finished.wait(timeout)

    def stop(self) -> list[_Group]:
        """Cancel everything without waiting. Called before the assessments themselves are ended, so that waiting targets count as not started."""
        with self._lock:
            self._closed = True
            groups = list(self._running.values())
        for group in groups:
            if not group.cancelled.is_set():
                self.cancel(group.group_id)
        return groups

    def close(self) -> None:
        for group in self.stop():
            group.finished.wait(30)

    # ---- reports
    def report_content(self, group_id: str) -> dict[str, Any]:
        group = self._store.group(group_id)
        if group["state"] == "RUNNING":
            raise RuntimeError("reports are made when every target has ended")
        targets = []
        for item in group["targets"]:
            result = self._store.load_result(item["assessment_id"]) if item["assessment_id"] and self._store.has_result(item["assessment_id"]) else None
            targets.append({"position": item["position"], "target_type": item["target_type"], "identifier": item["identifier"], "scope": item["scope"], "objective": item["objective"],
                            "assessment_id": item["assessment_id"], "outcome": item["state"], "reason": item["reason"], "report": result})
        return combine({"assessment_id": group_id, "name": group["name"], "objective": group["objective"], "state": group["state"], "started_at": group["created_at"], "completed_at": group["ended_at"],
                        "concurrency": group["concurrency"]}, targets)
