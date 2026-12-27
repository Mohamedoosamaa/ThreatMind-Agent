"""Does the dashboard accept connections? Two independent observations, so that one missed attempt is not taken for a failure.

* the server's own loop, which marks the time about twice a second, says whether it still accepts connections
* a connection from outside, like that of a browser, says whether one gets through

The kind of a failed attempt is kept, because each has another cause: ``refused`` (nobody listens), ``timed_out`` (no answer; the
queue is full, the computer was asleep, or a firewall or virus scanner held the connection back), ``reset`` or ``other``. Windows
tries a refused connection to this computer again for about two seconds, so with a shorter limit it looks like ``timed_out``.
"""
from __future__ import annotations

import errno
import socket
import time
from collections import deque
from dataclasses import dataclass

ATTEMPT_SECONDS = 3.0            # longer than Windows needs to report a refused connection
LOOP_SILENCE_SECONDS = 5.0
REMEMBERED = 20


@dataclass(frozen=True)
class Attempt:
    outcome: str                 # accepted | refused | timed_out | reset | other
    seconds: float
    detail: str = ""


def _kind(error: OSError) -> str:
    if isinstance(error, ConnectionRefusedError):
        return "refused"
    if isinstance(error, TimeoutError):
        return "timed_out"
    if isinstance(error, (ConnectionResetError, ConnectionAbortedError)):
        return "reset"
    return "other"


def attempt(address: tuple[str, int], timeout: float = ATTEMPT_SECONDS) -> Attempt:
    started = time.monotonic()
    try:
        socket.create_connection(address, timeout=timeout).close()
        return Attempt("accepted", time.monotonic() - started)
    except OSError as exc:
        name = errno.errorcode.get(exc.errno, str(exc.errno)) if exc.errno is not None else type(exc).__name__
        return Attempt(_kind(exc), time.monotonic() - started, name)


_WORDS = {"refused": "was refused", "timed_out": "got no answer", "reset": "was reset", "other": "failed"}


class ConnectionCheck:
    """Keeps the latest attempts of one server."""

    def __init__(self):
        self.recent: deque[Attempt] = deque(maxlen=REMEMBERED)
        self._accepted_before = 0

    def run(self, server) -> tuple[str, str]:
        """(status, message). FAILED only if a second attempt fails too and the server's loop is silent, or nobody listens."""
        first = attempt(server.server_address[:2])
        self.recent.append(first)
        accepted, before = server.accepted_connections, self._accepted_before
        self._accepted_before = accepted
        silent = time.monotonic() - server.last_loop
        alive = silent < LOOP_SILENCE_SECONDS
        if first.outcome == "accepted":
            missed = sum(item.outcome != "accepted" for item in self.recent)
            note = f" {missed} of the last {len(self.recent)} test connections failed." if missed else ""
            return "HEALTHY", f"Accepting connections; the last test took {first.seconds * 1000:.0f} ms.{note}"
        second = attempt(server.server_address[:2])
        self.recent.append(second)
        said = f"A test connection {_WORDS[first.outcome]} after {first.seconds:.1f} s ({first.outcome}, {first.detail})"
        if second.outcome == "accepted":
            return "DEGRADED", f"{said}; a second one was accepted after {second.seconds * 1000:.0f} ms. The server was reachable all the time: its loop ran {silent:.1f} s ago."
        since = f" It accepted {accepted - before} connection(s) since the last check." if accepted > before else ""
        if alive:
            return "DEGRADED", f"{said}, and so did a second one ({second.outcome}), although the server's loop ran {silent:.1f} s ago.{since} Something between the browser and the server holds connections back."
        return "FAILED", f"{said}, and so did a second one ({second.outcome}). The server's loop has been silent for {silent:.0f} s.{since}"
