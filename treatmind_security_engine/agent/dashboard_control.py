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

from .assessment_results import build_result
from .runtime import AgentRuntime, AssessmentState
from ..core import credentials
from ..core.private_files import private_directory
from ..events.models import EventType
from ..policy.approvals import APPROVAL_SECONDS, REQUEST_RISK, TEXT_VERSION, Approval
from ..policy.engine import AssessmentContext
from ..registry.defaults import trusted_execution_binding
from ..registry.readiness import explain
from ..reporting import ReportGenerator
from ..reporting.generator import PreparedReport
from ..scanners.network import MAXIMUM_PROCESS_SECONDS, NmapScanner
from ..targets import (ArtifactTarget, AuthenticationTarget, BinaryTarget, CaptureTarget, CertificateTarget, ConfigTarget,
                       DirectoryTarget, DockerTarget, DomainTarget, HostTarget, InterfaceTarget, IPAddressTarget, LogTarget,
                       ManifestTarget, MemoryTarget, NetworkTarget, WebTarget)

# Targets that name something on this machine, not a file.
LOCAL_TARGETS = {"host": HostTarget, "docker": DockerTarget, "interface": InterfaceTarget, "auth": AuthenticationTarget}
# Targets that name a file or directory. They are accepted only below the evidence directory.
EVIDENCE_TARGETS = {"artifact": ArtifactTarget, "log": LogTarget, "config": ConfigTarget, "manifest": ManifestTarget,
                    "certificate": CertificateTarget, "memory": MemoryTarget, "directory": DirectoryTarget, "pcap": CaptureTarget,
                    "binary": BinaryTarget}


def _ports(value) -> bool:
    return isinstance(value, str) and len(value) <= 500 and bool(NmapScanner.normalize_ports(value))


def _seconds(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAXIMUM_PROCESS_SECONDS


_FIELDS = {"target_type", "identifier", "authorized_scope", "objective"}
_OPTIONS = {"web": {"follow_redirects": (True, False), "page_code": ("off", "read", "change"), "isolated_test_environment": (True, False)},
            "nmap": {"profile": ("discovery", "safe", "connect", "full_safe", "custom", "vulnerability"), "ports": _ports, "timeout": _seconds, "host_timeout": _seconds},
            # What the target offers. Tools that log on to or negotiate with a service need to be told about it.
            "services": {"smb": (True, False)}}
_ANSWERS = {"preview_id", "approvals", "consents", "acknowledged"}
_ASKING_CODES = {"approval_required", "consent_required", "acknowledgement_required"}
MAXIMUM_OPEN_PREVIEWS = 256
REMEMBERED_RESULTS = 64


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
        self.answers_recorder = None            # told what a person allowed, before the assessment starts
        self.result_store = None                # keeps results beyond this process
        self._results: dict[str, dict[str, Any]] = {}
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
        """Whether there is a result to make a report of. It exists for every assessment that ran, also after a restart."""
        if self.report_output_dir is None:
            return False
        with self._lock:
            if assessment_id in self._results:
                return True
        return self.result_store is not None and self.result_store.has_result(assessment_id)

    def result(self, assessment_id: str) -> dict[str, Any]:
        """The content of the report. KeyError for an unknown assessment, RuntimeError while it runs."""
        with self._lock:
            found, future = self._results.get(assessment_id), self._futures.get(assessment_id)
        if found is not None:
            return found
        if self.result_store is not None and self.result_store.has_result(assessment_id):
            return self.result_store.load_result(assessment_id)
        if future is None:
            raise KeyError(assessment_id)
        raise RuntimeError("assessment execution is still running" if not future.done() else "this assessment has no result to report")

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
        services = options.pop("services", {})
        target.available_services = [name for name, offered in services.items() if offered]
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
                allowed = _OPTIONS[group].get(name, ())
                if not (allowed(setting) if callable(allowed) else any(setting is item or (isinstance(item, str) and setting == item) for item in allowed)):
                    raise ValueError(f"option {group}.{name} has an unsupported value"[:120])
        return {group: dict(settings) for group, settings in value.items() if settings}

    def check_request(self, request: Mapping[str, Any]) -> None:
        """Whether the target, its scope and its options are acceptable. Raises ValueError; contacts nothing."""
        self._read_request(request, {"options"} | _ANSWERS)[0].validate()

    def _describe(self, definition, target) -> dict[str, Any]:
        """What a person needs to know about a tool beside the decision: readiness, next steps and the time limit."""
        registry = self.runtime.adapter.registry
        found = {"readiness": None, "time_limit_seconds": None}
        try:
            found["readiness"] = explain(definition.tool_id, registry.availability(definition.tool_id)).to_dict()
            found["time_limit_seconds"] = self.runtime.adapter.time_limit(trusted_execution_binding(definition.tool_id), target)
        except Exception:
            pass  # a registry of a program's own may know less; the decision itself is complete
        return found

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
                            "reason_code": decision.reason_code, "reason": credentials.scrub(decision.explanation), "preview": None, **self._describe(definition, target)}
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
        return {"preview_id": preview_id, "target": {"target_type": target.target_type, "identifier": request["identifier"], "authorized_scope": list(request["authorized_scope"])}, "expires_in_seconds": APPROVAL_SECONDS, "operations": operations, "ai_provider": provider,
                "risk_text": REQUEST_RISK, "text_version": TEXT_VERSION, "audit_available": rules.audit is not None}

    @staticmethod
    def _fingerprint(request: Mapping[str, Any]) -> str:
        return json.dumps({key: request.get(key) for key in (*sorted(_FIELDS), "options")}, sort_keys=True)

    def read_answers(self, request: Mapping[str, Any], *, consume: bool = True):
        """The authorization from a person's answers, or None without answers. They must belong to a preview of exactly this request, which works once.

        With ``consume=False``, only whether they are acceptable is checked."""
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
            if not consume:
                return None
            del self._previews[request["preview_id"]]
        return rules.base.with_answers(approvals=[Approval(item, preview["digests"][item]) for item in values["approvals"]],
                                       consents=values["consents"], acknowledged=values["acknowledged"])

    def start(self, request: Mapping[str, Any]) -> str:
        """Start one assessment. Refused when all places are taken."""
        with self._lock:
            if self._closed:
                raise RuntimeError("dashboard controller is shutting down")
        parts = self._read_request(request, {"options"} | _ANSWERS)
        if not self._slots.acquire(blocking=False):
            raise RuntimeError("dashboard assessment capacity is full")
        assessment_id = "assessment-" + str(uuid4())
        try:
            authorization = self.read_answers(request)
        except Exception:
            self._slots.release()
            raise
        return self._begin(assessment_id, parts, authorization)

    def start_target(self, request: Mapping[str, Any], authorization, *, started=None, cancelled: Event | None = None) -> str | None:
        """Start one target of a group as soon as a place is free. ``started`` is told the ID before anything runs. None if it was cancelled while it waited."""
        parts = self._read_request(request, {"options"})
        while not self._slots.acquire(timeout=0.25):
            if cancelled is not None and cancelled.is_set():
                return None
            if self._closed:
                raise RuntimeError("dashboard controller is shutting down")
        return self._begin("assessment-" + str(uuid4()), parts, authorization, started)

    def _begin(self, assessment_id: str, parts, authorization, started=None) -> str:
        """Plan and queue. The place that the caller took is given back when the assessment has ended or could not be planned."""
        target, identifier, scope, objective = parts
        try:
            if self.target_recorder is not None:
                self.target_recorder(assessment_id, identifier, scope, objective)
            if self.answers_recorder is not None:
                self.answers_recorder(assessment_id, target.target_type, self._shown(target, identifier), [self._shown(target, item) for item in scope], authorization.described() if authorization is not None else [])
            if started is not None:
                started(assessment_id)
            prepared = self.runtime.prepare(target, objective, assessment_id, **({"authorization": authorization} if authorization else {}))
            with self._lock:
                if self._closed:
                    self.runtime.lifecycle.request_cancellation(assessment_id)
                    raise RuntimeError("dashboard controller is shutting down")
                future = self._executor.submit(self._execute, assessment_id, target, prepared.plan)
                self._futures[assessment_id] = future
                self._targets[assessment_id] = deepcopy(target)
                future.add_done_callback(lambda _future: self._slots.release())
            return assessment_id
        except Exception:
            if assessment_id not in self._futures:
                self._slots.release()
            raise

    def _shown(self, target, value: str) -> str:
        """Evidence files by their name in the evidence folder, without the folders of this computer."""
        root = self.evidence_root
        if target.target_type in EVIDENCE_TARGETS and root is not None and Path(value).is_relative_to(root):
            return Path(value).relative_to(root).as_posix()
        return value

    def _execute(self, assessment_id: str, target, plan):
        """Run it, then keep the content of its report, however it ended."""
        execution = self.runtime.execute(assessment_id, target, plan)
        try:
            result = build_result(self.runtime.repository, assessment_id, target, execution)
            if self.result_store is not None:
                self.result_store.save_result(assessment_id, result)
            with self._lock:
                self._results[assessment_id] = result
                while len(self._results) > REMEMBERED_RESULTS:
                    self._results.pop(next(iter(self._results)))
        except Exception:
            self.runtime.observer_errors += 1  # shown in system health; the assessment itself is complete
        return execution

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
        content = PreparedReport(self.result(assessment_id))
        private_directory(self.report_output_dir)
        report_root = self.report_output_dir.resolve(strict=True)
        assessment_dir = report_root / assessment_id
        private_directory(assessment_dir)
        assessment_dir = assessment_dir.resolve(strict=True)
        if not assessment_dir.is_relative_to(report_root):
            raise RuntimeError("report assessment directory escaped configured output root")
        path = ReportGenerator().generate(content, format, assessment_dir)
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
