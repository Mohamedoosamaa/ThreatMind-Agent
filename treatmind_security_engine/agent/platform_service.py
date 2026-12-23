"""Connects the runtime, event log, tool catalog, verification and health checks for the dashboard."""
from __future__ import annotations

import os
import shutil
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Event, RLock, Thread
from time import monotonic
from typing import Any, Iterable
from uuid import uuid4

from ..core.isolation import isolation_available
from ..events.models import EventSeverity
from ..events.service import EventService
from ..policy.engine import ExecutionPolicyConfig
from ..policy.models import PolicyDecisionType
from ..registry.service import ToolRegistry
from ..verification.runner import CASES, VerificationCancelled, VerificationResult, verify_in_subprocess
from .platform_store import PlatformStore
from .tool_catalog import ToolCatalog

LOW_DISK_BYTES = 200 * 1024 * 1024


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class PlatformService:
    HEALTH_INTERVAL_SECONDS = 15.0
    READINESS_INTERVAL_SECONDS = 60.0
    RETENTION_INTERVAL_SECONDS = 3600.0
    MAXIMUM_QUEUED_VERIFICATIONS = 128
    REPEATED_EVENT_LIMIT = 20        # per type and minute, so failed requests cannot flood the log

    def __init__(self, database: str | Path, registry: ToolRegistry, policy: ExecutionPolicyConfig, *, controller=None,
                 maximum_events: int = 100_000, retention_days: int = 30, allow_external_verification: bool = False,
                 verification_workers: int = 2):
        self.database = Path(database).resolve(strict=True)
        self.registry, self.policy, self.controller = registry, policy, controller
        self.allow_external_verification = allow_external_verification
        self.started_at, self._started = _now(), monotonic()
        self.events = EventService(self.database, maximum_events=maximum_events, retention_days=retention_days)
        try:
            self.store = PlatformStore(self.database)
        except Exception:
            self.events.close()
            raise
        self.catalog = ToolCatalog(registry, policy, self.store)
        self._lock = RLock()
        self._verifying: dict[str, str] = {}
        self._workers = ThreadPoolExecutor(verification_workers, thread_name_prefix="treatmind-verification")
        self._stop = Event()
        self._health: dict[str, Any] | None = None
        self._readiness: dict[str, str] | None = None
        self._repeats: dict[str, list[float]] = {}
        self._monitor: Thread | None = None
        self._bus_token = None
        self.publish_errors = 0
        self.extra_checks: list[Any] = []

    # ---- lifecycle
    def start(self) -> None:
        """Attach to the runtime and begin monitoring."""
        runtime = self.runtime
        if runtime is not None:
            self._bus_token = runtime.event_bus.subscribe(self.events.notify)
            runtime.capture_evidence = True
            runtime.execution_observer = self.store.record_execution
            runtime.adapter.decision_observer = self._policy_decided
        self.publish("system.started", "platform.service", status="STARTED",
                     payload={"registered_tools": len(self.registry.definitions()), "assessments_enabled": runtime is not None})
        self._monitor = Thread(target=self._run, name="treatmind-health", daemon=True)
        self._monitor.start()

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
        self._workers.shutdown(wait=True, cancel_futures=True)
        if self._monitor is not None:
            self._monitor.join(timeout=10)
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

    def registry_refresh(self) -> None:
        """Forget cached package, program and configuration checks and look again."""
        inspector = self.registry.availability_inspector
        if inspector is not None:
            inspector.invalidate()
        self.catalog.invalidate()
        self._check_readiness()

    # ---- verification
    def verifying(self) -> dict[str, str]:
        with self._lock:
            return dict(self._verifying)

    def verify(self, tool_ids: Iterable[str]) -> dict[str, list]:
        """Queue controlled runs. A tool that cannot run now is refused with the reason."""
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
            self._workers.submit(self._verify, tool_id, correlation_id)
            accepted.append(tool_id)
        return {"accepted": accepted, "refused": refused}

    def _verify(self, tool_id: str, correlation_id: str) -> None:
        try:
            with self._lock:
                self._verifying[tool_id] = "RUNNING"
            self.publish("tool.verification_started", "verification.runner", tool_id=tool_id, status="RUNNING",
                         correlation_id=correlation_id)
            try:
                result = verify_in_subprocess(tool_id, allow_external=self.allow_external_verification,
                                              cancelled=lambda: self.stopping)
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
        for tool_id, status in current.items():
            if previous is not None and previous.get(tool_id) != status:
                self.publish("tool.readiness_changed", "registry.availability", tool_id=tool_id, status=status,
                             severity=EventSeverity.INFO if status == "READY" else EventSeverity.WARNING,
                             payload={"previous": previous.get(tool_id), "current": status})

    def _checks(self) -> list[dict[str, Any]]:
        checks = []

        def add(component, name, action):
            started = monotonic()
            try:
                status, message = action()
            except Exception as exc:
                status, message = "FAILED", f"The check failed ({type(exc).__name__})."
            checks.append({"component": component, "name": name, "status": status, "message": message,
                           "duration_ms": round((monotonic() - started) * 1000, 1)})

        def database():
            with self.store._lock:
                answer = self.store._connection.execute("PRAGMA quick_check(1)").fetchone()[0]
            size = sum(item.stat().st_size for item in self.database.parent.glob(self.database.name + "*") if item.is_file())
            return ("HEALTHY", f"Readable and consistent, {size / 1048576:.1f} MB.") if answer == "ok" else (
                "FAILED", "SQLite reported a consistency problem.")

        def event_log():
            position = self.events.position()
            message = f"{position['count']} events stored; retention {self.events.retention_days} days."
            return ("DEGRADED", message + f" {self.publish_errors} event(s) could not be written.") if self.publish_errors else (
                "HEALTHY", message)

        def runtime():
            if self.runtime is None:
                return "NOT_CONFIGURED", "This dashboard is read-only; assessments cannot be started."
            if self.runtime.observer_errors:
                return "DEGRADED", f"{self.runtime.observer_errors} finding record(s) could not be stored."
            errors = len(self.runtime.event_bus.subscriber_errors)
            if errors:
                return "DEGRADED", f"{errors} event subscriber error(s) since start."
            return "HEALTHY", "Accepting assessments."

        def isolation():
            if self.runtime is not None and not self.runtime.adapter.timeouts_enforced:
                return "DEGRADED", "Tool time limits are not enforced on this system."
            return ("HEALTHY", "Tools run in separate processes with enforced time limits.") if isolation_available() else (
                "DEGRADED", "Process isolation is not available.")

        def planner():
            settings = self.planner_status()
            if settings["error"]:
                return "DEGRADED", "The AI provider is misconfigured: " + settings["error"]
            if settings["provider"] == "none":
                return "NOT_CONFIGURED", "No AI provider is configured. The rule-based planner is used."
            return "HEALTHY", f"AI provider '{settings['provider']}' is configured. No test request was sent."

        def disk():
            free = shutil.disk_usage(self.database.parent).free
            return ("HEALTHY" if free >= LOW_DISK_BYTES else "DEGRADED"), f"{free / 1073741824:.1f} GB free."

        def tools():
            summary = self.catalog.summary(self.catalog.tools())
            message = (f"{summary['ready']} of {summary['total']} tools are ready; {summary['operational']} proven by a "
                       "controlled run.")
            return ("HEALTHY" if summary["ready"] else "DEGRADED"), message

        add("database", "Database", database)
        add("event_log", "Event log", event_log)
        add("runtime", "Assessment runtime", runtime)
        add("isolation", "Tool isolation", isolation)
        add("planner", "AI planner", planner)
        add("tools", "Tool readiness", tools)
        add("storage", "Disk space", disk)
        for component, name, action in self.extra_checks:
            add(component, name, action)
        return checks

    def health(self, *, refresh: bool = False) -> dict[str, Any]:
        with self._lock:
            if self._health is not None and not refresh:
                return self._health
        checks = self._checks()
        statuses = {item["status"] for item in checks}
        overall = "FAILED" if "FAILED" in statuses else "DEGRADED" if "DEGRADED" in statuses else "HEALTHY"
        value = {"status": overall, "checked_at": _now(), "started_at": self.started_at,
                 "uptime_seconds": round(monotonic() - self._started), "interval_seconds": self.HEALTH_INTERVAL_SECONDS,
                 "components": checks}
        with self._lock:
            previous, self._health = self._health, value
        before = {item["component"]: item["status"] for item in previous["components"]} if previous else {}
        for item in checks:
            old = before.get(item["component"])
            if (old is not None and old != item["status"]) or (old is None and item["status"] in ("FAILED", "DEGRADED")):
                self.publish("system.health_changed", "platform.health", status=item["status"] if item["status"] != "NOT_CONFIGURED"
                             else "REQUIRES_CONFIGURATION",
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
