"""What a tool does while it runs: its commands and its output, line by line, and a way to stop it.

A scanner calls ``report_command`` and ``run_program``. It does not know who listens. In a process of its own, the
messages travel through the pipe that also returns the result (``core.isolation``); otherwise they go directly to the
monitor. Without a monitor nothing is collected.

Commands are lists of arguments, never text for a shell. Values that look like a secret are removed before a message
leaves the tool's process, and again when it is stored.
"""
from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Mapping, Protocol, Sequence

MAXIMUM_LINE = 2000              # characters
MAXIMUM_LINES = 5000             # for each program; the result of the tool is never shortened by this
_SECRET_OPTION = re.compile(r"(?i)--?[a-z0-9-]*(password|passwd|secret|token|api-?key|authorization|credential|cookie)s?")
_CONTROL = {code: None for code in (*range(0, 9), *range(11, 32), 127)}


@dataclass(frozen=True)
class ConsoleMessage:
    """kind: ``command`` (a program was started), ``output`` (one line), ``exit`` (a program ended) or ``note``."""
    kind: str
    text: str = ""
    stream: str | None = None     # stdout | stderr
    data: Mapping[str, Any] = field(default_factory=dict)


class ExecutionMonitor(Protocol):
    def receive(self, message: ConsoleMessage) -> None: ...
    def cancelled(self) -> bool: ...


_current = threading.local()
_shared: Callable[[ConsoleMessage], None] | None = None   # for the process of one tool, whatever thread speaks


def _sink() -> Callable[[ConsoleMessage], None] | None:
    return getattr(_current, "sink", None) or _shared


@contextmanager
def listening(sink: Callable[[ConsoleMessage], None] | None) -> Iterator[None]:
    """Messages of this thread go to ``sink``."""
    before = getattr(_current, "sink", None)
    _current.sink = sink
    try:
        yield
    finally:
        _current.sink = before


def listen_in_process(sink: Callable[[ConsoleMessage], None] | None) -> None:
    """Messages of every thread of this process go to ``sink``. Used in the process of one tool only."""
    global _shared
    _shared = sink


def _tell(message: ConsoleMessage) -> None:
    sink = _sink()
    if sink is not None:
        try:
            sink(message)
        except Exception:
            pass  # a listener that fails must not change the result of a tool


def clean_line(text: str) -> str:
    """One printable line without control characters and secrets."""
    from .credentials import redact_text
    line = redact_text(text.expandtabs(4).translate(_CONTROL).rstrip())
    return line if len(line) <= MAXIMUM_LINE else line[:MAXIMUM_LINE] + " [shortened]"


def shown_command(arguments: Sequence[str]) -> str:
    """The command as text for people. Only a view: the program is started with the list."""
    parts, secret_next = [], False
    for item in arguments:
        name, equals, _ = str(item).partition("=")
        if secret_next:
            text, secret_next = "[removed]", False
        elif _SECRET_OPTION.fullmatch(name):
            text, secret_next = (name + "=[removed]", False) if equals else (name, True)
        else:
            text = clean_line(str(item).replace("\n", " "))
        parts.append('"' + text.replace('"', '\\"') + '"' if not text or any(character in text for character in ' \t"\'|&;<>()$`') else text)
    return " ".join(parts)


def note(text: str, **data: Any) -> None:
    _tell(ConsoleMessage("note", clean_line(text), data=data))


def report_command(arguments: Sequence[str], **data: Any) -> None:
    """Say which program starts now. Call it with exactly the list that is started."""
    _tell(ConsoleMessage("command", shown_command(arguments), data=data))


def report_output(text: str, stream: str = "stdout") -> None:
    for line in text.splitlines():
        _tell(ConsoleMessage("output", clean_line(line), stream))


def report_exit(code: int | None, seconds: float, *, timed_out: bool = False) -> None:
    text = f"Stopped after {seconds:.1f} s, because its time limit was reached." if timed_out else f"Ended with exit code {code} after {seconds:.1f} s."
    _tell(ConsoleMessage("exit", text, data={"exit_code": code, "seconds": round(seconds, 3), "timed_out": timed_out}))


def _stop(process: subprocess.Popen) -> None:
    try:
        process.kill()
    except OSError:
        pass


def run_program(arguments: Sequence[str], *, timeout: float, env: Mapping[str, str], cwd: str | os.PathLike | None = None, input: str | None = None,
                shown: Callable[[str], bool] | None = None) -> subprocess.CompletedProcess:
    """Like ``subprocess.run(..., capture_output=True, text=True)``, but its output is also reported line by line.

    ``shown`` decides which lines of the standard output are reported, for example none for a program that prints one
    long JSON document. Raises ``subprocess.TimeoutExpired`` with the output so far after stopping the program.
    """
    arguments = [str(item) for item in arguments]
    started = time.monotonic()
    process = subprocess.Popen(arguments, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                               env=dict(env), cwd=cwd, text=True, encoding="utf-8", errors="replace", bufsize=1)
    report_command(arguments, pid=process.pid)
    captured: dict[str, list[str]] = {"stdout": [], "stderr": []}
    sink = _sink()

    def read(name: str, stream) -> None:
        with listening(sink):
            reported = 0
            for line in stream:
                captured[name].append(line)
                if not line.strip() or (name == "stdout" and shown is not None and not shown(line)):
                    continue
                reported += 1
                if reported <= MAXIMUM_LINES:
                    report_output(line, name)
            if reported > MAXIMUM_LINES:
                note(f"{reported - MAXIMUM_LINES} more lines are not shown here. The result contains all of them.")
        stream.close()

    readers = [threading.Thread(target=read, args=(name, getattr(process, name)), daemon=True) for name in captured]
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        if input is not None:
            try:
                process.stdin.write(input)
                process.stdin.close()
            except OSError:
                pass  # the program ended without reading everything
        process.wait(timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _stop(process)
        process.wait(10)
    except BaseException:
        _stop(process)
        raise
    finally:
        for reader in readers:
            reader.join(5)  # a helper that keeps the pipe open must not block the tool
    seconds = time.monotonic() - started
    report_exit(process.returncode, seconds, timed_out=timed_out)
    output, errors = "".join(captured["stdout"]), "".join(captured["stderr"])
    if timed_out:
        raise subprocess.TimeoutExpired(arguments, timeout, output, errors)
    return subprocess.CompletedProcess(arguments, process.returncode, output, errors)
