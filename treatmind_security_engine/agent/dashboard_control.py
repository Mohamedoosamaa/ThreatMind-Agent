"""Opt-in authenticated dashboard controls that delegate only to AgentRuntime."""
from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeout
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from threading import BoundedSemaphore, Event, RLock
from time import monotonic
from typing import Any, Mapping
from uuid import uuid4

from .runtime import AgentRuntime, AssessmentState
from ..core import credentials
from ..core.private_files import private_directory
from ..policy.approvals import APPROVAL_SECONDS, REQUEST_RISK, TEXT_VERSION, Approval
from ..policy.engine import AssessmentContext
from ..targets import (ArtifactTarget, AuthenticationTarget, BinaryTarget, CaptureTarget, CertificateTarget, ConfigTarget,
                       DirectoryTarget, DockerTarget, DomainTarget, HostTarget, InterfaceTarget, IPAddressTarget, LogTarget,
                       ManifestTarget, MemoryTarget, NetworkTarget, WebTarget)

# Targets that name something on this machine, not a file.
LOCAL_TARGETS = {"host": HostTarget, "docker": DockerTarget, "interface": InterfaceTarget, "auth": AuthenticationTarget}
# Targets that name a file or directory. They are accepted only below the evidence directory.
EVIDENCE_TARGETS = {"artifact": ArtifactTarget, "log": LogTarget, "config": ConfigTarget, "manifest": ManifestTarget,
                    "certificate": CertificateTarget, "memory": MemoryTarget, "directory": DirectoryTarget, "pcap": CaptureTarget,
                    "binary": BinaryTarget}


_FIELDS = {"target_type", "identifier", "authorized_scope", "objective"}
_OPTIONS = {"web": {"follow_redirects": (True, False), "page_code": ("off", "read", "change"), "isolated_test_environment": (True, False)},
            "nmap": {"profile": ("discovery", "safe", "connect", "full_safe")}}
_ANSWERS = {"preview_id", "approvals", "consents", "acknowledged"}
_ASKING_CODES = {"approval_required", "consent_required", "acknowledgement_required"}
MAXIMUM_OPEN_PREVIEWS = 64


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
        self._previews: dict[str, dict[str, Any]] = {}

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

    def _read_request(self, request: Mapping[str, Any], optional: set[str]):
        """(target, identifier, scope, objective) from a request of the API. Raises ValueError for anything unexpected."""
        if not isinstance(request, Mapping) or not _FIELDS <= set(request) <= _FIELDS | optional:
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
        try:
            credentials.require_no_secret(objective, "objective")
            for item in (*scope, identifier.partition("?")[0]):
                credentials.require_no_secret(item, "target or scope")
        except credentials.CredentialMisplaced as exc:
            raise ValueError(str(exc)) from None
        options = self._read_options(request.get("options"))
        if target_type in EVIDENCE_TARGETS:
            identifier = self._evidence_path(identifier)
            scope = [self._evidence_path(item) for item in scope]
        target = self._target_classes[target_type](identifier, target_type, list(scope))
        if options:
            target.scanner_options = options
        return target, identifier, scope, objective

    @staticmethod
    def _read_options(value) -> dict[str, dict[str, Any]]:
        if value is None:
            return {}
        if not isinstance(value, Mapping):
            raise ValueError("options must be an object")
        for group, settings in value.items():
            if group not in _OPTIONS or not isinstance(settings, Mapping):
                raise ValueError("options contain an unsupported field")
            for name, setting in settings.items():
                if name not in _OPTIONS[group] or not any(setting is item or (isinstance(item, str) and setting == item) for item in _OPTIONS[group][name]):
                    raise ValueError(f"option {group}.{name} has an unsupported value"[:120])
        return {group: dict(settings) for group, settings in value.items() if settings}

    def preview(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """What this assessment would run, what needs an answer, and who would receive what. Nothing is contacted."""
        rules = self.runtime.operation_rules
        if rules is None:
            raise RuntimeError("this dashboard was built without operation rules")
        target, _, scope, objective = self._read_request(request, {"options"})
        target.validate()
        preview_id = "preview-" + str(uuid4())
        context = AssessmentContext(preview_id, target, tuple(target.authorized_scope))
        operations, provider = [], None
        try:
            definitions = sorted(self.runtime.adapter.registry.definitions(), key=lambda item: item.tool_id)
            for definition in definitions:
                if target.target_type not in definition.supported_target_types:
                    continue
                for operation_id in sorted(definition.supported_operation_ids):
                    decision = self.runtime.planner.policy_engine.evaluate(context, definition.tool_id, operation_id, "preview", parameters={})
                    item = {"operation": f"{definition.tool_id}.{operation_id}", "tool_id": definition.tool_id, "name": definition.display_name,
                            "status": "run" if decision.decision.value == "ALLOW" else "ask" if decision.reason_code in _ASKING_CODES else "not_possible",
                            "reason_code": decision.reason_code, "reason": credentials.scrub(decision.explanation), "preview": None}
                    if item["status"] != "not_possible":
                        found = rules.evaluate(preview_id, definition.tool_id, operation_id, target)[2]
                        item["preview"] = found.to_dict() if found is not None else None
                    operations.append(item)
            asked = getattr(self.runtime.planner, "provider", None)
            if asked is not None:
                from ..policy.operation_risk import describe_provider
                provider = describe_provider(asked, target, authorization=rules.authorization(preview_id)).to_dict()
        finally:
            rules.forget(preview_id)
        with self._lock:
            now = monotonic()
            self._previews = {key: item for key, item in self._previews.items() if now - item["created"] <= APPROVAL_SECONDS}
            while len(self._previews) >= MAXIMUM_OPEN_PREVIEWS:
                self._previews.pop(next(iter(self._previews)))
            self._previews[preview_id] = {
                "created": now, "request": self._fingerprint(request),
                "digests": {item["operation"]: item["preview"]["digest"] for item in operations if item["preview"]},
                "recipients": {recipient["name"] for item in (*(entry["preview"] for entry in operations), provider) if item for recipient in item["recipients"]},
                "addresses": {item["preview"]["acknowledge"] for item in operations if item["preview"] and item["preview"]["acknowledge"]}}
        return {"preview_id": preview_id, "expires_in_seconds": APPROVAL_SECONDS, "operations": operations, "ai_provider": provider,
                "risk_text": REQUEST_RISK, "text_version": TEXT_VERSION, "audit_available": rules.audit is not None}

    @staticmethod
    def _fingerprint(request: Mapping[str, Any]) -> str:
        return json.dumps({key: request.get(key) for key in (*sorted(_FIELDS), "options")}, sort_keys=True)

    def _answers(self, request: Mapping[str, Any]):
        """The authorization from a person's answers. They must belong to a preview of exactly this request, which works once."""
        if not _ANSWERS & set(request):
            return None
        rules = self.runtime.operation_rules
        if rules is None:
            raise ValueError("this dashboard was built without operation rules")
        values = {}
        for name in ("approvals", "consents", "acknowledged"):
            value = request.get(name, [])
            if not isinstance(value, list) or len(value) > 128 or any(not isinstance(item, str) or len(item) > 2048 for item in value):
                raise ValueError(f"{name} must be a list of strings")
            values[name] = value
        with self._lock:
            preview = self._previews.get(request.get("preview_id")) if isinstance(request.get("preview_id"), str) else None
            if preview is None or monotonic() - preview["created"] > APPROVAL_SECONDS:
                raise ValueError("this preview has expired or was already used; look at the preview again")
            if preview["request"] != self._fingerprint(request):
                raise ValueError("the request differs from the preview that was shown; look at the preview again")
            for name, shown in (("approvals", preview["digests"]), ("consents", preview["recipients"]), ("acknowledged", preview["addresses"])):
                if any(item not in shown for item in values[name]):
                    raise ValueError(f"{name} contain something that the preview did not show")
            del self._previews[request["preview_id"]]
        return rules.base.with_answers(approvals=[Approval(item, preview["digests"][item]) for item in values["approvals"]],
                                       consents=values["consents"], acknowledged=values["acknowledged"])

    def start(self, request: Mapping[str, Any]) -> str:
        with self._lock:
            if self._closed:
                raise RuntimeError("dashboard controller is shutting down")
        target, identifier, scope, objective = self._read_request(request, {"options"} | _ANSWERS)
        if not self._slots.acquire(blocking=False):
            raise RuntimeError("dashboard assessment capacity is full")
        assessment_id = "assessment-" + str(uuid4())
        try:
            authorization = self._answers(request)
            if self.target_recorder is not None:
                self.target_recorder(assessment_id, identifier, scope, objective)
            prepared = self.runtime.prepare(target, objective, assessment_id, **({"authorization": authorization} if authorization else {}))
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
        private_directory(self.report_output_dir)
        report_root = self.report_output_dir.resolve(strict=True)
        assessment_dir = report_root / assessment_id
        private_directory(assessment_dir)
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
