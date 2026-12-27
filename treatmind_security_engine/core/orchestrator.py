import copy
from datetime import datetime, timezone
from .assessment import FindingCorrelator, FindingDeduplicator, FindingNormalizer, RiskAssessmentEngine
from .isolation import ScannerDeadline, isolation_available, run_scan_here, run_scan_isolated
from .result import AssessmentResult, ExecutionStatus, ToolExecution
from .scope_manager import ScopeManager


class SecurityOrchestrator:
    """Runs the matching scanners after the operation rules allowed them.

    A supported entry point. ``authorization`` (``policy.Authorization``) holds approvals, consents and acknowledged
    requests for the next assessment; later ones keep only its standing entries. ``audit`` (``policy.AuditLog``) is
    needed for everything that requires one of these. Operations that are not allowed are left out and named in the
    result with status SKIPPED.
    """

    def __init__(self, plugins, scope_manager=None, *, deadlines=None, authorization=None, audit=None, entry_point="library", monitor=None):
        """``deadlines`` maps scanner names to ``ScannerDeadline`` values.

        A scanner with a deadline runs in an isolated child process that is
        terminated when the deadline passes. Scanners without one run in-process
        exactly as before.
        """
        self.plugins = plugins
        self.scope_manager = scope_manager or ScopeManager()
        deadlines = dict(deadlines or {})
        if any(not isinstance(key, str) or not isinstance(value, ScannerDeadline) for key, value in deadlines.items()):
            raise TypeError("deadlines must map scanner names to ScannerDeadline values")
        self.deadlines = deadlines
        self.authorization = authorization
        self.audit = audit
        self.entry_point = entry_point
        self.monitor = monitor

    def _gate(self, assessment_id):
        from ..policy.approvals import CHECKED_BY_INTERNAL_POLICY
        from ..policy.operation_risk import OperationGate
        if self.authorization is CHECKED_BY_INTERNAL_POLICY:
            return None
        gate = OperationGate(self.authorization, self.audit, entry_point=self.entry_point, assessment_id=assessment_id)
        self.authorization = gate.authorization.for_new_assessment()
        return gate

    def assess(self, target, *, assessment_id=None) -> AssessmentResult:
        self.scope_manager.validate(target)
        result = AssessmentResult(target_id=target.target_id, scope=list(target.authorized_scope),
                                  **({"assessment_id": assessment_id} if assessment_id else {}))
        gate = self._gate(result.assessment_id)
        if hasattr(self.plugins, "compatible_entries"):
            entries = self.plugins.compatible_entries(target)
        else:
            try:
                entries = [(scanner.name, scanner, None) for scanner in self.plugins.compatible(target)]
            except Exception as exc:
                entries = [("plugin-manager", None, exc)]
        for scanner_name, scanner, construction_error in entries:
            if construction_error is not None:
                result.executions.append(ToolExecution(scanner_name, ExecutionStatus.FAILED, f"Scanner construction failed: {type(construction_error).__name__}"))
                continue
            initialized = False
            try:
                scanner.initialize(target)
                initialized = True
                scanner.validate_target(target)
                admission = None
                if gate is not None and _check_acts(scanner):
                    admission, left_out = _admit(gate, scanner, target)
                    if left_out is not None:
                        result.executions.append(left_out)
                        continue
                available, message = scanner.check_dependencies()
                if not available:
                    if message.startswith("CONFIG:"):
                        status = ExecutionStatus.REQUIRES_CONFIGURATION
                    elif message.startswith("UNSUPPORTED:"):
                        status = ExecutionStatus.NOT_SUPPORTED
                    elif message.startswith("SKIP:"):
                        status = ExecutionStatus.SKIPPED
                    else:
                        status = ExecutionStatus.NOT_INSTALLED
                    result.executions.append(ToolExecution(scanner.name, status, message.split(": ", 1)[-1]))
                    continue
                deadline = self.deadlines.get(scanner.name)
                if gate is None:
                    execution = run_scan_isolated(scanner, deadline, monitor=self.monitor) if deadline else run_scan_here(scanner, self.monitor)
                else:
                    execution = _run_admitted(gate, admission, scanner, target, deadline, self.monitor)
                execution.tool = scanner.name
                result.executions.append(execution)
            except Exception as exc:
                result.executions.append(ToolExecution(scanner.name, ExecutionStatus.FAILED, str(exc)))
            finally:
                if initialized:
                    try:
                        scanner.cleanup()
                    except Exception as exc:
                        result.executions.append(ToolExecution(f"{scanner.name}:cleanup", ExecutionStatus.FAILED, f"Scanner cleanup failed: {type(exc).__name__}"))
        if gate is not None and gate.audit is not None:
            gate.audit.write_automatic_checkpoint()
        result.completed_at = datetime.now(timezone.utc).isoformat()
        normalized = FindingNormalizer().normalize(result.executions, target)
        deduplicated = FindingDeduplicator().deduplicate(normalized)
        correlated = FindingCorrelator().correlate(deduplicated)
        result.consolidated = RiskAssessmentEngine().assess(
            deduplicated, result.assessment_id, target, result.scope,
            result.started_at, result.completed_at, result.executions, correlated,
        )
        return result


# --------------------------------------------------------------------------- running under the operation rules
DEFAULT_DEADLINE_SECONDS = 60.0


def _reviewed(scanner):
    """(operation, behavior, deadline) for a reviewed scanner, or for one whose class declares its behavior."""
    from ..policy.operation_risk import DeclaredBehavior
    from ..registry.defaults import trusted_execution_binding
    from ..registry.platform_catalog import OperationBehavior, operation_behavior
    binding = trusted_execution_binding(scanner.name)
    if binding is not None and type(scanner).__module__.startswith(__package__.rpartition(".")[0] + ".scanners."):
        return binding.operation_ids[0], operation_behavior(scanner.name), float(binding.default_timeout_seconds)
    declared = getattr(type(scanner), "declared_behavior", None)
    if not isinstance(declared, DeclaredBehavior):
        return "run", None, DEFAULT_DEADLINE_SECONDS
    return declared.operation_id, OperationBehavior("program" if declared.network else "kernel"), DEFAULT_DEADLINE_SECONDS


def _generous_deadline(scanner) -> ScannerDeadline:
    """For a tool without a limit from the operator: a last resort that never cuts off the tool's own time limit."""
    from ..registry.defaults import trusted_execution_binding
    binding = trusted_execution_binding(scanner.name)
    longest = float(binding.maximum_timeout_seconds) if binding is not None else _reviewed(scanner)[2]
    return ScannerDeadline(min(3600.0, max(longest, (scanner.own_time_limit() or 0.0) + 30.0)))


def _check_acts(scanner) -> bool:
    behavior = _reviewed(scanner)[1]
    return behavior is not None and behavior.check_acts


def _admit(gate, scanner, target):
    """(admission, None), or (None, result) when the operation is left out."""
    from ..policy.operation_risk import NotAdmitted
    operation, behavior, _ = _reviewed(scanner)
    try:
        return gate.admit(scanner.name, operation, target, behavior), None
    except NotAdmitted as exc:
        details = {"left_out": exc.code, "questions": exc.questions}
        if exc.preview is not None:
            details["preview"] = exc.preview.to_dict()
        return None, ToolExecution(scanner.name, ExecutionStatus.SKIPPED, str(exc)[:1000], details=details)


def _run_admitted(gate, admission, scanner, target, deadline, monitor=None) -> ToolExecution:
    from ..policy.audit import AuditError
    from .run_guard import Limit
    if admission is None:
        admission, left_out = _admit(gate, scanner, target)
        if left_out is not None:
            return left_out
    limit = admission.preview.limit
    try:
        limits = admission.begin()
    except AuditError as exc:
        return ToolExecution(scanner.name, ExecutionStatus.SKIPPED, f"Not run: the audit record could not be written. {exc}",
                             details={"left_out": "audit_failed"})
    except (OSError, ValueError) as exc:
        execution = ToolExecution(scanner.name, ExecutionStatus.FAILED, str(exc)[:300], details={"outcome_certainty": "not_started"})
        return _finished(admission, execution)
    try:
        if limit in (Limit.KERNEL, Limit.LIBRARY, Limit.BROWSER):
            execution = run_scan_isolated(scanner, deadline or ScannerDeadline(_reviewed(scanner)[2]), limits=limits, monitor=monitor)
        else:
            scanner.apply_limits(limits)
            if deadline is None and isolation_available():
                # Only its own process can start programs without the keys of all other tools.
                deadline = _generous_deadline(scanner)
            execution = run_scan_isolated(scanner, deadline, monitor=monitor) if deadline else run_scan_here(scanner, monitor)
    except Exception as exc:
        execution = ToolExecution(scanner.name, ExecutionStatus.FAILED, str(exc))
    execution = _finished(admission, execution)
    if limits.options.get("step") == "specification" and execution.status is ExecutionStatus.COMPLETED:
        # Second step of an API test: the paths are known now, so exactly these can be approved.
        second = copy.copy(target)
        second.scanner_options = {**(target.scanner_options or {}), scanner.name: {
            **(target.scanner_options or {}).get(scanner.name, {}), "_document": execution.details["specification_text"]}}
        scanner.initialize(second)
        return _run_admitted(gate, None, scanner, second, deadline, monitor)
    return execution


def _finished(admission, execution: ToolExecution) -> ToolExecution:
    """Write the end record and say in the result which limit applied and whether the record is complete."""
    from ..core import credentials
    execution.message = credentials.scrub(execution.message)
    execution.details = credentials.scrub_value(execution.details or {})
    for finding in execution.findings:
        finding.evidence = credentials.scrub_value(finding.evidence)
    state = admission.finish(execution.status.value, blocked=execution.details.get("stopped_attempts", ()), seconds=execution.duration_seconds)
    execution.details = {**execution.details, "control": {"limit": admission.preview.limit.value, "audit": state}}
    return execution
