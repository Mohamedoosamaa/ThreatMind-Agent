"""Connects the runtime, event log, tool catalog, verification and health checks for the dashboard."""
from __future__ import annotations

import hashlib
import os
import platform as host
import shutil
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, RLock, Thread
from time import monotonic
from typing import Any, Iterable
from uuid import uuid4

from ..core.isolation import isolation_available
from ..core.private_files import private_directory
from ..events.models import EventSeverity
from ..events.service import EventService
from ..policy.audit import MATCHES
from ..policy.engine import ExecutionPolicyConfig
from ..policy.models import PolicyDecisionType
from ..registry.service import ToolRegistry
from ..reporting import ReportGenerator
from ..reporting.generator import PreparedReport
from ..verification.runner import CASES, VerificationCancelled, VerificationResult, verify_in_subprocess
from .connection_check import ConnectionCheck
from .console import ConsoleRecorder
from .platform_store import PlatformStore
from .runtime import SCHEMA_VERSION
from .target_groups import TargetGroups
from .tool_catalog import ToolCatalog

MAXIMUM_REPORT_BYTES = 32 * 1024 * 1024
LOW_DISK_BYTES = 200 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class PlatformService:
    HEALTH_INTERVAL_SECONDS = 15.0
    READINESS_INTERVAL_SECONDS = 60.0
    RETENTION_INTERVAL_SECONDS = 3600.0
    MAXIMUM_QUEUED_VERIFICATIONS = 128
    API_FAILURE_WINDOW_SECONDS = 300.0
    AUDIT_CHECK_SECONDS = 600.0
    REPEATED_EVENT_LIMIT = 20        # per type and minute, so failed requests cannot flood the log

    def __init__(self, database: str | Path, registry: ToolRegistry, policy: ExecutionPolicyConfig, *, controller=None,
                 maximum_events: int = 100_000, retention_days: int = 30, allow_external_verification: bool = False,
                 verification_workers: int = 2):
        self.database = Path(database).resolve(strict=True)
        self.registry, self.policy, self.controller = registry, policy, controller
        self.rules = policy.operation_rules  # None for a dashboard that was built by hand with its own list
        self.allow_external_verification = allow_external_verification
        self.started_at, self._started = _now(), monotonic()
        self.events = EventService(self.database, maximum_events=maximum_events, retention_days=retention_days)
        try:
            self.store = PlatformStore(self.database)
        except Exception:
            self.events.close()
            raise
        self.catalog = ToolCatalog(registry, policy, self.store)
        self.console = ConsoleRecorder(self.store, self.events)
        self.groups = TargetGroups(controller, self.store, console=self.console, publish=self.publish) if controller is not None else None
        self._lock, self._checking = RLock(), RLock()
        self._verifying: dict[str, str] = {}
        self._workers = ThreadPoolExecutor(verification_workers, thread_name_prefix="treatmind-verification")
        self._stop = Event()
        self._health: dict[str, Any] | None = None
        self._readiness: dict[str, str] | None = None
        self._repeats: dict[str, list[float]] = {}
        self._audit_chain: tuple[float, str] | None = None
        self._monitor: Thread | None = None
        self._bus_token = None
        self.publish_errors = 0
        self.server = None
        self.request_failures: deque[float] = deque(maxlen=100)
        self._connections = ConnectionCheck()

    # ---- lifecycle
    def start(self) -> None:
        """Attach to the runtime and begin monitoring."""
        runtime = self.runtime
        if runtime is not None:
            runtime.event_bus.subscribe(self.console.event)  # first, so that the lines are there when the streams wake up
            self._bus_token = runtime.event_bus.subscribe(self.events.notify)
            runtime.console_observer = self.console.message
            self.controller.result_store = self.store
            self.controller.answers_recorder = self._answers_given
            self.store.recover_groups()
            runtime.capture_evidence = True
            runtime.execution_observer = self.store.record_execution
            runtime.adapter.decision_observer = self._policy_decided
        self.publish("system.started", "platform.service", status="STARTED",
                     payload={"registered_tools": len(self.registry.definitions()), "assessments_enabled": runtime is not None})
        self.publish("database.opened", "platform.store", status="READY",
                     payload={"size_bytes": self._database_bytes(), "schema_version": SCHEMA_VERSION, "stored_events": self.events.position()["count"]})
        if runtime is not None:
            planner = self.planner_status()
            self.publish("engine.started", "security.engine", status="READY",
                         payload={"scanners": len(runtime.adapter.engine.plugin_manager.names()), "time_limits_enforced": runtime.adapter.timeouts_enforced})
            self.publish("agent.started", "agent.runtime", status="READY",
                         payload={"planner": "ai_provider" if planner["provider"] != "none" else "rules", "provider": planner["provider"]})
        self._monitor = Thread(target=self._run, name="treatmind-health", daemon=True)
        self._monitor.start()

    def _answers_given(self, assessment_id: str, target_type: str, identifier: str, scope, answers: list[str]) -> None:
        """The first lines of the log: what was asked for and what a person allowed."""
        self.console.write(assessment_id, "info", f"Target: {identifier} ({target_type}). Authorized scope: {', '.join(scope)}")
        for text in answers:
            self.console.write(assessment_id, "success", text)

    def attach_server(self, server) -> None:
        """Include the HTTP server and its live connections in the health checks."""
        self.server = server
        with self._lock:
            self._health = None

    def _database_bytes(self) -> int:
        return sum(item.stat().st_size for item in self.database.parent.glob(self.database.name + "*") if item.is_file())

    @staticmethod
    def environment() -> dict[str, str]:
        """Where controlled tests run. A tool proven elsewhere does not count here."""
        return {"python": host.python_version(), "system": host.system()}

    @property
    def runtime(self):
        return self.controller.runtime if self.controller is not None else None

    def stop_streams(self) -> None:
        """Wake every open stream so its connection can end before the server closes."""
        self._stop.set()
        self.events.release_waiters()

    @property
    def stopping(self) -> bool:
        return self._stop.is_set()

    def close(self) -> None:
        self.stop_streams()
        if self.groups is not None:
            self.groups.close()
        self._workers.shutdown(wait=True, cancel_futures=True)
        if self._monitor is not None:
            self._monitor.join(timeout=10)
        self.console.close()
        self.publish("system.stopped", "platform.service", status="STOPPED")
        self.events.close()
        self.store.close()

    # ---- events
    def publish(self, event_type: str, component: str, **fields) -> None:
        """Publish without ever failing the operation being reported."""
        try:
            self.events.publish(event_type, component, **fields)
        except Exception:
            self.publish_errors += 1

    def publish_limited(self, event_type: str, component: str, **fields) -> None:
        now = monotonic()
        with self._lock:
            recent = [moment for moment in self._repeats.get(event_type, []) if now - moment < 60]
            allowed = len(recent) < self.REPEATED_EVENT_LIMIT
            if allowed:
                recent.append(now)
            self._repeats[event_type] = recent
        if allowed:
            self.publish(event_type, component, **fields)

    def _policy_decided(self, assessment_id: str, step_id: str, decision) -> None:
        allowed = decision.decision is PolicyDecisionType.ALLOW
        self.publish("policy.allowed" if allowed else "policy.blocked", "policy.engine", assessment_id=assessment_id,
                     tool_id=decision.tool_id, status="ALLOWED" if allowed else "BLOCKED",
                     severity=EventSeverity.INFO if allowed else EventSeverity.WARNING,
                     payload={"step_id": step_id, "operation_id": decision.operation_id, "reason_code": decision.reason_code,
                              "explanation": decision.explanation[:500], "policy_version": decision.policy_version})

    def group_report(self, group_id: str, kind: str) -> dict[str, Any]:
        """Make one report for all targets of a group. Its checksum is kept and compared at every download."""
        root = self.controller.report_output_dir
        if root is None:
            raise RuntimeError("report output directory is not configured")
        content = PreparedReport(self.groups.report_content(group_id))
        private_directory(root)
        folder = root / group_id
        private_directory(folder)
        path = ReportGenerator().generate(content, kind, folder)
        data = path.read_bytes()
        if len(data) > MAXIMUM_REPORT_BYTES:
            raise RuntimeError("the report exceeds the size limit for downloads")
        self.store.save_group_report(group_id, kind, path.name, data)
        self.console.write(group_id, "success", f"Report created: {path.name}")
        self.publish("group.report_generated", "target.groups", status="COMPLETED", correlation_id=group_id, payload={"group_id": group_id, "format": kind, "byte_size": len(data)})
        return {"group_id": group_id, "format": kind, "file_name": path.name}

    def group_report_bytes(self, group_id: str, kind: str) -> tuple[str, bytes]:
        """(file name, content). Raises RuntimeError if the file was changed since it was made."""
        known = self.store.group_report(group_id, kind)
        root = (self.controller.report_output_dir / group_id).resolve(strict=True)
        path = (root / known["file_name"]).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise KeyError("the report file is no longer there")
        data = path.read_bytes()
        if len(data) != known["byte_size"] or "sha256:" + hashlib.sha256(data).hexdigest() != known["sha256"]:
            raise RuntimeError("the report was changed since it was made")
        return known["file_name"], data

    def registry_refresh(self) -> None:
        """Forget cached package, program and configuration checks and look again."""
        inspector = self.registry.availability_inspector
        if inspector is not None:
            inspector.invalidate()
        self.catalog.invalidate()
        self._check_readiness()

    def rules_status(self) -> dict[str, Any] | None:
        """What the owner allowed in advance, and where audit records go."""
        if self.rules is None:
            return None
        audit, base = self.rules.audit, self.rules.base
        return {"standing_approvals": sorted(base.standing), "standing_consents": sorted(base.standing_consents), "own_services": sorted(base.own_services),
                "audit_records": audit.position()[0] if audit is not None else None,
                "checkpoint_file": str(audit.checkpoint_file) if audit is not None and audit.checkpoint_file else None}

    # ---- verification
    def verifying(self) -> dict[str, str]:
        with self._lock:
            return dict(self._verifying)

    def verify(self, tool_ids: Iterable[str], *, approve: bool = False, consents: Iterable[str] = ()) -> dict[str, list]:
        """Queue controlled runs. A tool that cannot run now is refused with the reason.

        ``approve`` and ``consents`` are a person's answers for these runs only. A run without a needed answer is skipped.
        """
        consents = tuple(consents)
        accepted, refused = [], []
        for tool_id in dict.fromkeys(tool_ids):
            tool = self.catalog.tool(tool_id)  # unknown tools raise KeyError
            reason = None
            if tool_id not in CASES:
                reason = "No controlled test exists for this tool."
            elif tool["readiness_status"] not in ("READY", "DISABLED"):
                reason = tool["readiness_reason"]
            elif CASES[tool_id].external and not self.allow_external_verification:
                reason = ("This test contacts an external service. Start the dashboard with --allow-external-verification "
                          "to permit it.")
            with self._lock:
                if reason is None and tool_id in self._verifying:
                    reason = "A test of this tool is already queued."
                if reason is None and len(self._verifying) >= self.MAXIMUM_QUEUED_VERIFICATIONS:
                    reason = "The test queue is full."
                if reason is None and self.stopping:
                    reason = "The dashboard is shutting down."
                if reason is None:
                    self._verifying[tool_id] = "QUEUED"
            if reason is not None:
                refused.append({"tool_id": tool_id, "reason": reason})
                continue
            correlation_id = f"verification-{uuid4()}"
            self.publish("tool.verification_requested", "verification.runner", tool_id=tool_id, correlation_id=correlation_id)
            self._workers.submit(self._verify, tool_id, correlation_id, approve, consents)
            accepted.append(tool_id)
        return {"accepted": accepted, "refused": refused}

    def _verification_answers(self, tool_id: str, approve: bool, consents: tuple[str, ...]) -> dict[str, Any]:
        if self.rules is None or self.rules.audit is None:
            return {}
        base = self.rules.base
        operations = [f"{tool_id}.{item}" for item in self.registry.get(tool_id).supported_operation_ids]
        return {"approvals": [item for item in operations if approve or item in base.standing], "consents": sorted({*consents, *base.standing_consents}),
                "own_services": sorted(base.own_services), "audit_database": self.rules.audit.database}

    def _verify(self, tool_id: str, correlation_id: str, approve: bool = False, consents: tuple[str, ...] = ()) -> None:
        try:
            with self._lock:
                self._verifying[tool_id] = "RUNNING"
            self.publish("tool.verification_started", "verification.runner", tool_id=tool_id, status="RUNNING",
                         correlation_id=correlation_id)
            try:
                result = verify_in_subprocess(tool_id, allow_external=self.allow_external_verification,
                                              cancelled=lambda: self.stopping, **self._verification_answers(tool_id, approve, consents))
            except VerificationCancelled:
                return
            except Exception as exc:
                result = VerificationResult(tool_id, "", "FAILED", f"The test could not run ({type(exc).__name__}).", finished_at=_now())
            self.store.record_verification(result, correlation_id)
            self.catalog.invalidate()
        except Exception:
            self.publish_errors += 1
        finally:
            with self._lock:
                self._verifying.pop(tool_id, None)
            self.events.notify()

    # ---- health
    def _run(self) -> None:
        next_readiness = next_retention = 0.0
        while not self._stop.is_set():
            now = monotonic()
            self.health(refresh=True)
            if now >= next_readiness:
                next_readiness = now + self.READINESS_INTERVAL_SECONDS
                self._check_readiness()
            if now >= next_retention:
                next_retention = now + self.RETENTION_INTERVAL_SECONDS
                try:
                    self.events.prune()
                except Exception:
                    self.publish_errors += 1
            self._stop.wait(self.HEALTH_INTERVAL_SECONDS)

    def _check_readiness(self) -> None:
        try:
            current = {item["tool_id"]: item["readiness_status"] for item in self.catalog.tools()}
        except Exception:
            self.publish_errors += 1
            return
        previous, self._readiness = self._readiness, current
        if previous is None:
            # After a restart, compare with what the last run saw, so that a change made in between is reported too.
            stored = self.events.query(limit=1, event_type="tool.discovery_finished")
            previous = stored[0]["payload"].get("readiness") if stored else None
            self.publish("tool.discovery_finished", "registry.availability", status="COMPLETED",
                         payload={"tools": len(current), "ready": sum(item == "READY" for item in current.values()), "readiness": current})
        for tool_id, status in current.items():
            if previous is not None and previous.get(tool_id) != status:
                self.publish("tool.readiness_changed", "registry.availability", tool_id=tool_id, status=status,
                             severity=EventSeverity.INFO if status == "READY" else EventSeverity.WARNING,
                             payload={"previous": previous.get(tool_id), "current": status})

    def _checks(self) -> list[dict[str, Any]]:
        """Check every part. ``required`` parts decide whether the platform works; optional ones only add to it."""
        checks = []
        assesses = self.runtime is not None  # a read-only dashboard needs no engine, agent or runtime

        def add(component, name, action, required=True):
            started = monotonic()
            try:
                status, message = action()
            except Exception as exc:
                status, message = "FAILED", f"The check failed ({type(exc).__name__})."
            checks.append({"component": component, "name": name, "required": required, "status": status, "message": message,
                           "duration_ms": round((monotonic() - started) * 1000, 1)})

        def database():
            with self.store._lock:
                answer = self.store._connection.execute("PRAGMA quick_check(1)").fetchone()[0]
            return ("HEALTHY", f"Readable and consistent, {self._database_bytes() / 1048576:.1f} MB.") if answer == "ok" else (
                "FAILED", "SQLite reported a consistency problem.")

        def event_log():
            position = self.events.position()
            message = f"{position['count']} events stored; retention {self.events.retention_days} days."
            return ("DEGRADED", message + f" {self.publish_errors} event(s) could not be written.") if self.publish_errors else (
                "HEALTHY", message)

        def api():
            reachable, connection = self._connections.run(self.server)
            if reachable != "HEALTHY":
                return reachable, connection
            now = monotonic()
            failures = sum(now - moment < self.API_FAILURE_WINDOW_SECONDS for moment in tuple(self.request_failures))
            if failures:
                return "DEGRADED", f"{failures} request(s) failed with an internal error in the last 5 minutes."
            if self.server.guard is not None and self.server.guard.under_attack:
                return "DEGRADED", "Somebody tried many wrong dashboard tokens in the last 5 minutes. Further attempts are refused for now."
            return "HEALTHY", connection + " No internal errors in the last 5 minutes."

        def stream():
            used, limit = self.server.live_streams, self.server.maximum_event_streams
            message = f"{used} of {limit} live connections in use."
            return ("DEGRADED", message + " New dashboard tabs get no live updates.") if used >= limit else ("HEALTHY", message)

        def engine():
            loaded = set(self.runtime.adapter.engine.plugin_manager.names())
            missing = sorted(item.tool_id for item in self.registry.definitions() if self.registry.scanner_id(item.tool_id) not in loaded)
            if missing:
                return "FAILED", "Registered tools without a scanner: " + ", ".join(missing[:10]) + "."
            return "HEALTHY", f"{len(loaded)} scanners loaded, one for every registered tool."

        def agent():
            settings = self.planner_status()
            if not settings["available"]:
                return "FAILED", "No planner is attached, so assessments cannot be planned."
            return "HEALTHY", ("Plans with the built-in rules." if settings["provider"] == "none" else
                               "Plans with the AI provider" + (", and with the built-in rules if it fails." if settings["provider_fallback"] else "."))

        def runtime():
            if self.console.write_errors:
                return "DEGRADED", f"{self.console.write_errors} line(s) of execution logs could not be stored."
            if self.runtime.observer_errors:
                return "DEGRADED", f"{self.runtime.observer_errors} finding record(s) could not be stored."
            errors = len(self.runtime.event_bus.subscriber_errors)
            if errors:
                return "DEGRADED", f"{errors} event subscriber error(s) since start."
            return "HEALTHY", "Accepting assessments."

        def isolation():
            if not self.runtime.adapter.timeouts_enforced or not isolation_available():
                return "DEGRADED", "Tool time limits are not enforced on this system."
            return "HEALTHY", "Tools run in separate processes with enforced time limits."

        def provider():
            settings = self.planner_status()
            if settings["error"]:
                return "DEGRADED", "An AI provider was requested but is misconfigured: " + settings["error"]
            if settings["provider"] == "none":
                return "NOT_CONFIGURED", "Optional and not set up. The agent plans with the built-in rules."
            # Having a key proves nothing, so only a plan made since this start counts.
            used = next((item for item in self.store.planning_activity(5)
                         if item["provider_configured"] and item["timestamp"] >= self.started_at), None)
            if used is None:
                return "NOT_VERIFIED", f"'{settings['provider']}' is configured but has not answered a request since the start."
            if used["provider_assisted"]:
                return "HEALTHY", f"'{settings['provider']}' made the most recent plan."
            if used["fallback_reason_code"] == "provider_consent_required":
                return "NOT_VERIFIED", f"'{settings['provider']}' was not contacted for the most recent plan, because nobody consented."
            return "DEGRADED", f"'{settings['provider']}' failed for the most recent plan ({used['fallback_reason_code']}). The built-in rules were used."

        def audit():
            log = self.rules.audit
            if log is None:
                return "FAILED", "No audit records can be written. Operations that need approval, consent or an acknowledgement are not offered."
            if self._audit_chain is None or monotonic() - self._audit_chain[0] > self.AUDIT_CHECK_SECONDS:
                self._audit_chain = (monotonic(), log.check_chain())
            if self._audit_chain[1] != MATCHES:
                return "FAILED", f"The audit records do not form an unbroken chain: {self._audit_chain[1]}."
            if log.incomplete:
                return "FAILED", "An audit record could not be completed. Operations that need one do not start until writing works again."
            message = f"{log.position()[0]} records, chain unbroken. The log is tamper-evident, not tamper-proof."
            if log.checkpoint_error:
                return "DEGRADED", message + f" {log.checkpoint_error}"
            return "HEALTHY", message

        def tools():
            items = self.catalog.tools()
            ready = [item for item in items if item["readiness_status"] == "READY"]
            broken = [item["name"] for item in ready if item["operational_status"] == "FAILED"]
            if not ready:
                return "FAILED", f"None of the {len(items)} tools is ready, so no assessment can run."
            message = f"{len(ready)} of {len(items)} tools are ready."
            return ("DEGRADED", message + f" Failed their last controlled test: {', '.join(broken[:5])}" + ("." if len(broken) <= 5 else ", and more.")
                    ) if broken else ("HEALTHY", message)

        def disk():
            free = shutil.disk_usage(self.database.parent).free
            return ("HEALTHY" if free >= LOW_DISK_BYTES else "DEGRADED"), f"{free / 1073741824:.1f} GB free."

        if self.server is not None:
            add("api", "Backend API", api)
        add("database", "Database", database)
        add("event_log", "Event service", event_log)
        if self.server is not None:
            add("stream", "Live event stream", stream)
        if assesses and self.rules is not None:
            add("audit", "Audit records", audit)
        if assesses:
            add("engine", "Assessment engine", engine)
            add("agent", "Agent planner", agent)
            add("runtime", "Assessment runtime", runtime)
            add("isolation", "Tool isolation", isolation)
            add("tools", "Tools", tools)
        else:
            add("runtime", "Assessments", lambda: ("NOT_CONFIGURED", "This dashboard is read-only by choice. Assessments cannot be started."), False)
        add("storage", "Disk space", disk)
        if assesses:
            add("ai_provider", "AI provider", provider, False)
        return checks

    @staticmethod
    def overall_health(checks: list[dict[str, Any]]) -> tuple[str, str]:
        """Combine the checks into one status and a sentence that explains it.

        FAILED: a required part failed. DEGRADED: a required part is impaired, or an optional part that was set
        up does not work. An optional part that is not set up or not yet used changes nothing, but is named.
        """
        failed = [item["name"] for item in checks if item["required"] and item["status"] == "FAILED"]
        impaired = [item["name"] for item in checks if item["status"] in ("FAILED", "DEGRADED") and item["name"] not in failed]
        required = [item for item in checks if item["required"]]
        unused = [f"{item['name']} {item['status'].replace('_', ' ').lower()}" for item in checks
                  if not item["required"] and item["status"] in ("NOT_CONFIGURED", "NOT_VERIFIED")]
        if failed:
            status, text = "FAILED", "Not working: " + ", ".join(failed) + "."
            text += " Impaired: " + ", ".join(impaired) + "." if impaired else ""
        elif impaired:
            status, text = "DEGRADED", "Needs attention: " + ", ".join(impaired) + "."
        else:
            status, text = "HEALTHY", f"All {len(required)} required parts work."
        return status, text + (" Optional: " + ", ".join(unused) + "." if unused else "")

    def health(self, *, refresh: bool = False) -> dict[str, Any]:
        with self._lock:
            if self._health is not None and not refresh:
                return self._health
        # One check at a time, so that a slow older check cannot overwrite a newer result.
        with self._checking:
            return self._check_health()

    def _check_health(self) -> dict[str, Any]:
        server = self.server
        checks = self._checks()
        if self.server is not server:  # the HTTP server was attached meanwhile, so its checks are missing
            checks = self._checks()
        overall, summary = self.overall_health(checks)
        value = {"status": overall, "summary": summary, "checked_at": _now(), "started_at": self.started_at,
                 "uptime_seconds": round(monotonic() - self._started), "interval_seconds": self.HEALTH_INTERVAL_SECONDS,
                 "components": checks}
        with self._lock:
            previous, self._health = self._health, value
        before = {item["component"]: item["status"] for item in previous["components"]} if previous else {}
        for item in checks:
            old = before.get(item["component"])
            if (old is not None and old != item["status"]) or (old is None and item["status"] in ("FAILED", "DEGRADED")):
                self.publish("system.health_changed", "platform.health", status="REQUIRES_CONFIGURATION" if item["status"] == "NOT_CONFIGURED" else item["status"],
                             severity={"FAILED": EventSeverity.ERROR, "DEGRADED": EventSeverity.WARNING}.get(item["status"], EventSeverity.INFO),
                             payload={"check": item["component"], "previous": old, "current": item["status"], "message": item["message"]})
        return value

    def planner_status(self) -> dict[str, Any]:
        """Planner facts that are safe to show. Never includes a key."""
        planner = self.runtime.planner if self.runtime is not None else None
        value = {"available": planner is not None, "provider": "none", "model": None, "error": None, "provider_fallback": None,
                 "tool_fallback": planner.fallback_selector.enabled if planner is not None else None,
                 "maximum_steps": getattr(planner, "maximum_steps", None)}
        status = getattr(planner, "provider_status", None)
        if callable(status):
            details = status()
            value.update(provider=details["provider"], model=details["provider_model"], error=details["provider_configuration_error"],
                         provider_fallback=getattr(planner, "fallback_enabled", None))
        return value
