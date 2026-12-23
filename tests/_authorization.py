"""What a test allows explicitly, now that every supported entry point applies the operation rules.

The operations under test need an approval, a consent or an acknowledged request, as they do for a person.
"""
from __future__ import annotations

from treatmind_security_engine.policy import AuditLog, Authorization


def allowed(directory, **grants):
    """Arguments for ``SecurityOrchestrator`` or ``SecurityEngine.run_assessment``: the grants and an audit log in ``directory``."""
    return {"authorization": Authorization(actor="test", **grants), "audit": AuditLog(directory / "audit.db")}


class SharedCalls:
    """A list of calls that also sees those made in the tool's own process. Compares like a list."""

    def __init__(self, path):
        self._path = path

    def append(self, value: str) -> None:
        with open(self._path, "a", encoding="utf-8") as stream:
            stream.write(value + "\n")

    def __eq__(self, other) -> bool:
        return (self._path.read_text(encoding="utf-8").splitlines() if self._path.exists() else []) == other

    __hash__ = None
