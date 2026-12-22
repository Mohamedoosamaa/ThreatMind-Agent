from datetime import datetime, timezone
from .assessment import FindingCorrelator, FindingDeduplicator, FindingNormalizer, RiskAssessmentEngine
from .base_scanner import attach_collected_details
from .isolation import ScannerDeadline, run_scan_isolated
from .result import AssessmentResult, ExecutionStatus, ToolExecution
from .scope_manager import ScopeManager


class SecurityOrchestrator:
    def __init__(self, plugins, scope_manager=None, *, deadlines=None):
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

    def assess(self, target) -> AssessmentResult:
        self.scope_manager.validate(target)
        result = AssessmentResult(target_id=target.target_id, scope=list(target.authorized_scope))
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
                execution = run_scan_isolated(scanner, deadline) if deadline else attach_collected_details(scanner, scanner.run_scan())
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
        result.completed_at = datetime.now(timezone.utc).isoformat()
        normalized = FindingNormalizer().normalize(result.executions, target)
        deduplicated = FindingDeduplicator().deduplicate(normalized)
        correlated = FindingCorrelator().correlate(deduplicated)
        result.consolidated = RiskAssessmentEngine().assess(
            deduplicated, result.assessment_id, target, result.scope,
            result.started_at, result.completed_at, result.executions, correlated,
        )
        return result
