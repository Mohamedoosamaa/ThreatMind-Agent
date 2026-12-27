import json
from abc import ABC, abstractmethod
from .result import ToolExecution

# Bulky or duplicated raw fields that never belong in a stored result.
_OMITTED_RAW_FIELDS = frozenset({"findings"})
_MAX_DETAIL_CHARACTERS = 512 * 1024


def attach_collected_details(scanner, execution: ToolExecution) -> ToolExecution:
    """Return what a scanner collected, not only its findings.

    Several adapters keep their parsed metadata on ``raw_results`` and return only
    findings, which left the caller with an empty result when nothing was wrong.
    """
    raw = getattr(scanner, "raw_results", None)
    if not isinstance(execution, ToolExecution) or execution.details or not isinstance(raw, dict) or not raw:
        return execution
    details = {str(key): value for key, value in raw.items()
               if str(key).casefold() not in _OMITTED_RAW_FIELDS and not (key in ("html", "body") and isinstance(value, str))}
    try:
        encoded = json.dumps(details, default=str)
    except (TypeError, ValueError, RecursionError):
        return execution
    execution.details = (json.loads(encoded) if len(encoded) <= _MAX_DETAIL_CHARACTERS
                         else {"details_omitted": "The collected metadata exceeded the result size limit."})
    return execution


class BaseScanner(ABC):
    """Common scanner lifecycle; implementations return honest execution states."""
    name = "base"
    supported_target_types: set[str] = set()
    # Start method for the deadline-bounded child process; None uses the platform default.
    isolation_start_method: str | None = None
    # Secrets that a scanner of your own needs, by the names of their environment variables. Everything else that
    # looks like a secret is removed from its process.
    needed_environment: tuple[str, ...] = ()

    def initialize(self, target): self.target = target
    def is_compatible(self, target):
        """Return whether this scanner can run for the supplied target."""
        return target.target_type in self.supported_target_types
    def validate_target(self, target):
        target.validate()
        if target.target_type not in self.supported_target_types:
            raise ValueError(f"{self.name} does not support {target.target_type}")
    def check_dependencies(self): return True, ""
    def apply_limits(self, limits) -> None:
        """Told which behavior was allowed for this run (``core.run_guard.RunLimits``), before ``run_scan``."""
    def own_time_limit(self) -> float | None:
        """Seconds this scan may take by its own settings, so that an outer limit never cuts it off. None: not known."""
        return None
    @abstractmethod
    def run_scan(self) -> ToolExecution: ...
    def parse_results(self, raw): return raw
    def generate_findings(self, parsed): return parsed
    def cleanup(self): pass
