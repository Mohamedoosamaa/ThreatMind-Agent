"""Opt-in authenticated dashboard controls that delegate only to AgentRuntime."""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeout
from copy import deepcopy
import hashlib
from pathlib import Path
from threading import BoundedSemaphore, Event, RLock
from typing import Any, Mapping
from uuid import uuid4

from .runtime import AgentRuntime, AssessmentState
from ..targets import (ArtifactTarget, AuthenticationTarget, BinaryTarget, CaptureTarget, CertificateTarget, ConfigTarget,
                       DirectoryTarget, DockerTarget, DomainTarget, HostTarget, InterfaceTarget, IPAddressTarget, LogTarget,
                       ManifestTarget, MemoryTarget, NetworkTarget, WebTarget)

# Targets that name something on this machine, not a file.
LOCAL_TARGETS = {"host": HostTarget, "docker": DockerTarget, "interface": InterfaceTarget, "auth": AuthenticationTarget}
# Targets that name a file or directory. They are accepted only below the evidence directory.
EVIDENCE_TARGETS = {"artifact": ArtifactTarget, "log": LogTarget, "config": ConfigTarget, "manifest": ManifestTarget,
                    "certificate": CertificateTarget, "memory": MemoryTarget, "directory": DirectoryTarget, "pcap": CaptureTarget,
                    "binary": BinaryTarget}


class RuntimeDashboardController:
    """Schedule bounded assessments through the existing validated runtime."""

    _TARGETS = {
        "network": NetworkTarget,
        "web": WebTarget,
        "domain": DomainTarget,
        "ip": IPAddressTarget,
    }

    def __init__(self, runtime: AgentRuntime, *, maximum_active_assessments: int = 2,
                 report_output_dir: str | Path | None = None):
        if not isinstance(runtime, AgentRuntime):
            raise TypeError("runtime must be an AgentRuntime")
        if isinstance(maximum_active_assessments, bool) or not isinstance(maximum_active_assessments, int) or not 1 <= maximum_active_assessments <= 8:
            raise ValueError("maximum_active_assessments must be between 1 and 8")
        self.runtime = runtime
        self.report_output_dir = Path(report_output_dir).expanduser().resolve() if report_output_dir is not None else None
        self._executor = ThreadPoolExecutor(max_workers=maximum_active_assessments,
                                            thread_name_prefix="treatmind-dashboard-assessment")
        self._slots = BoundedSemaphore(maximum_active_assessments)
        self._lock = RLock()
        self._futures: dict[str, Future] = {}
        self._targets = {}
        self._reports: dict[tuple[str, str], Path] = {}
        self._closed = False
        self._close_complete = Event()
        self._target_classes = dict(self._TARGETS)
        self.evidence_root: Path | None = None
        self.target_recorder = None

    def enable_platform_targets(self, evidence_root: str | Path | None = None) -> None:
        """Also accept local targets and, when a directory is given, evidence files below it."""
        self._target_classes.update(LOCAL_TARGETS)
        if evidence_root is not None:
            root = Path(evidence_root).expanduser().resolve(strict=True)
            if not root.is_dir():
                raise ValueError("evidence directory must be an existing directory")
            self.evidence_root = root
            self._target_classes.update(EVIDENCE_TARGETS)

    @property
    def target_types(self) -> tuple[str, ...]:
        return tuple(self._target_classes)

    def _evidence_path(self, value: str) -> str:
        """Resolve a path given relative to the evidence directory. Links that lead outside are refused."""
        path = (self.evidence_root / value).resolve()
        if not path.is_relative_to(self.evidence_root):
            raise ValueError("the path is outside the configured evidence directory")
        return str(path)

    def can_report(self, assessment_id: str) -> bool:
        """Whether this process still holds the results a report is built from."""
        with self._lock:
            future = self._futures.get(assessment_id)
        return (self.report_output_dir is not None and future is not None and future.done() and not future.cancelled()
                and future.exception() is None and future.result().record.state is AssessmentState.COMPLETED)

    def start(self, request: Mapping[str, Any]) -> str:
        expected = {"target_type", "identifier", "authorized_scope", "objective"}
        if not isinstance(request, Mapping) or set(request) != expected:
            raise ValueError("assessment request fields do not match the supported schema")
        target_type = request["target_type"]
        identifier = request["identifier"]
        scope = request["authorized_scope"]
        objective = request["objective"]
        if not isinstance(target_type, str) or target_type not in self._target_classes:
            raise ValueError("target_type is unsupported")
        if not isinstance(identifier, str) or not identifier or len(identifier) > 2048:
            raise ValueError("identifier must be a nonempty bounded string")
        if not isinstance(scope, list) or not 1 <= len(scope) <= 64 or any(
                not isinstance(item, str) or not item or len(item) > 512 for item in scope):
            raise ValueError("authorized_scope must be a bounded list of nonempty strings")
        if not isinstance(objective, str) or not objective.strip() or len(objective) > 2000:
            raise ValueError("objective must contain 1-2000 characters")
        with self._lock:
            if self._closed:
                raise RuntimeError("dashboard controller is shutting down")
        if not self._slots.acquire(blocking=False):
            raise RuntimeError("dashboard assessment capacity is full")
        assessment_id = "assessment-" + str(uuid4())
        try:
            if target_type in EVIDENCE_TARGETS:
                identifier = self._evidence_path(identifier)
                scope = [self._evidence_path(item) for item in scope]
            if self.target_recorder is not None:
                self.target_recorder(assessment_id, identifier, scope, objective)
            target_class = self._target_classes[target_type]
            target = target_class(identifier, target_type, list(scope))
            prepared = self.runtime.prepare(target, objective, assessment_id)
            with self._lock:
                if self._closed:
                    self.runtime.lifecycle.request_cancellation(assessment_id)
                    raise RuntimeError("dashboard controller is shutting down")
                future = self._executor.submit(self.runtime.execute, assessment_id, target, prepared.plan)
                self._futures[assessment_id] = future
                self._targets[assessment_id] = deepcopy(target)
                future.add_done_callback(lambda _future: self._slots.release())
            return assessment_id
        except Exception:
            if assessment_id not in self._futures:
                self._slots.release()
            raise

    def cancel(self, assessment_id: str) -> bool:
        return self.runtime.lifecycle.request_cancellation(assessment_id)

    def wait(self, assessment_id: str, timeout_seconds: float | None = None):
        with self._lock:
            future = self._futures.get(assessment_id)
        if future is None:
            raise KeyError(assessment_id)
        try:
            return future.result(timeout=timeout_seconds)
        except FutureTimeout:
            raise TimeoutError("assessment is still running") from None

    def generate_report(self, assessment_id: str, format: str = "json") -> Path:
        if format not in {"json", "html", "csv", "pdf"}:
            raise ValueError("unsupported report format")
        if self.report_output_dir is None:
            raise RuntimeError("report output directory is not configured")
        with self._lock:
            future = self._futures.get(assessment_id)
            target = deepcopy(self._targets.get(assessment_id))
        if future is None or target is None:
            raise KeyError(assessment_id)
        if not future.done():
            raise RuntimeError("assessment execution is still running")
        execution = future.result()
        if execution.record.state is not AssessmentState.COMPLETED:
            raise RuntimeError("reports require a completed assessment")

        from ..core.assessment import FindingCorrelator, FindingDeduplicator, FindingNormalizer, RiskAssessmentEngine
        from ..core.result import AssessmentResult
        from ..reporting import ReportGenerator
        from ..events.models import EventType
        from .evidence import EvidenceReference

        engine_results = tuple(item for item in execution.engine_results
                               if isinstance(item, AssessmentResult))
        merged = AssessmentResult(target.target_id, list(target.authorized_scope),
                                  started_at=(execution.record.started_at.isoformat()
                                              if execution.record.started_at else execution.record.created_at.isoformat()),
                                  completed_at=(execution.record.ended_at.isoformat()
                                                if execution.record.ended_at else execution.record.updated_at.isoformat()),
                                  assessment_id=assessment_id)
        merged.executions = [tool_execution for item in engine_results for tool_execution in item.executions]
        normalized = FindingNormalizer().normalize(merged.executions, target)
        deduplicated = FindingDeduplicator().deduplicate(normalized)
        correlated = FindingCorrelator().correlate(deduplicated)
        merged.consolidated = RiskAssessmentEngine().assess(
            deduplicated, assessment_id, target, list(target.authorized_scope), merged.started_at,
            merged.completed_at, merged.executions, correlated)
        references = []
        for event in self.runtime.repository.events(assessment_id):
            if event.event_type is EventType.EVIDENCE_COLLECTED:
                references.append(EvidenceReference(
                    event.payload["evidence_id"], assessment_id, event.tool_id,
                    event.payload["sha256"], event.payload["byte_size"], event.timestamp))
        self.report_output_dir.mkdir(parents=True, exist_ok=True)
        report_root = self.report_output_dir.resolve(strict=True)
        assessment_dir = report_root / assessment_id
        assessment_dir.mkdir(parents=True, exist_ok=True)
        assessment_dir = assessment_dir.resolve(strict=True)
        if not assessment_dir.is_relative_to(report_root):
            raise RuntimeError("report assessment directory escaped configured output root")
        path = ReportGenerator().generate(
            merged, format, assessment_dir,
            evidence_references=tuple(references))
        report_bytes = path.read_bytes()
        if len(report_bytes) > 10 * 1024 * 1024:
            raise RuntimeError("generated report exceeds dashboard download limit")
        self.runtime.event_bus.emit(assessment_id, EventType.REPORT_GENERATED,
                                    {"format": format, "file_name": path.name,
                                     "sha256": "sha256:" + hashlib.sha256(report_bytes).hexdigest(),
                                     "byte_size": len(report_bytes)})
        with self._lock:
            self._reports[(assessment_id, format)] = path
        return path

    def report_bytes(self, assessment_id: str, format: str = "json") -> tuple[str, bytes]:
        with self._lock:
            path = self._reports.get((assessment_id, format))
        from ..events.models import EventType
        report_event = next((event for event in reversed(self.runtime.repository.events(assessment_id))
                             if event.event_type is EventType.REPORT_GENERATED and
                             event.payload.get("format") == format), None)
        if report_event is not None and path is None and self.report_output_dir is not None:
            file_name = report_event.payload.get("file_name")
            if not isinstance(file_name, str) or Path(file_name).name != file_name or "\\" in file_name or "/" in file_name:
                raise RuntimeError("persisted report filename failed path validation")
            try:
                root = (self.report_output_dir / assessment_id).resolve(strict=True)
                candidate = (root / file_name).resolve(strict=True)
            except OSError as exc:
                raise KeyError("generated report file is unavailable") from exc
            if not candidate.is_relative_to(root) or not candidate.is_file():
                raise RuntimeError("persisted report path failed containment validation")
            path = candidate
        if path is None or not path.is_file():
            raise KeyError("report has not been generated")
        report_data = path.read_bytes()
        if len(report_data) > 10 * 1024 * 1024:
            raise RuntimeError("report exceeds dashboard download limit")
        if (report_event is None or report_event.payload.get("byte_size") != len(report_data) or
                report_event.payload.get("sha256") != "sha256:" + hashlib.sha256(report_data).hexdigest()):
            raise RuntimeError("persisted report integrity validation failed")
        content_type = {"json": "application/json", "html": "text/html",
                        "csv": "text/csv", "pdf": "application/pdf"}[format]
        return content_type, report_data

    def close(self) -> None:
        with self._lock:
            if self._closed:
                wait_for_close = True
            else:
                self._closed = True
                wait_for_close = False
        if wait_for_close:
            self._close_complete.wait()
            return
        try:
            self._executor.shutdown(wait=True, cancel_futures=False)
        finally:
            self._close_complete.set()
