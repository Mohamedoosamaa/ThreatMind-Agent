"""What a test allows explicitly, now that every supported entry point applies the operation rules.

The operations under test need an approval, a consent or an acknowledged request, as they do for a person.
"""
from __future__ import annotations

import multiprocessing
import sys

import pytest

from treatmind_security_engine.policy import AuditLog, Authorization


# The limit that keeps a tool at its target exists only in the kernel of Linux. Elsewhere TreatMind asks before an operation that it would run without a question on Linux.
LIMITED = sys.platform == "linux"


# A tool runs in a process of its own. Only a copy of the test process (Linux) contains the stand-ins of a test; on Windows, the tool would meet the real library.
needs_copied_process = pytest.mark.skipif("fork" not in multiprocessing.get_all_start_methods(), reason="the stand-in exists only in this process, and Windows starts a tool in a new one")


def asks(*operations: str) -> list[str]:
    """The approvals that these operations need on this system in addition: none on Linux."""
    return [] if LIMITED else list(operations)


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
