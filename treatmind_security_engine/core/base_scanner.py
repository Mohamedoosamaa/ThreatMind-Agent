from abc import ABC, abstractmethod
from .result import ToolExecution


class BaseScanner(ABC):
    """Common scanner lifecycle; implementations return honest execution states."""
    name = "base"
    supported_target_types: set[str] = set()

    def initialize(self, target): self.target = target
    def is_compatible(self, target):
        """Return whether this scanner can run for the supplied target."""
        return target.target_type in self.supported_target_types
    def validate_target(self, target):
        target.validate()
        if target.target_type not in self.supported_target_types:
            raise ValueError(f"{self.name} does not support {target.target_type}")
    def check_dependencies(self): return True, ""
    @abstractmethod
    def run_scan(self) -> ToolExecution: ...
    def parse_results(self, raw): return raw
    def generate_findings(self, parsed): return parsed
    def cleanup(self): pass
