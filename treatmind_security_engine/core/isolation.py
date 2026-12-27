"""Process-isolated scanner execution with an enforced wall-clock deadline (Phase 26).

Why a process, not a thread or a cooperative check
--------------------------------------------------
* Python threads cannot be stopped from outside. A scanner blocked in a C
  extension, a socket read or a subprocess wait would keep running after a
  thread-based "timeout".
* Cooperative deadlines (the scanner checks a clock) bound only the code that
  is written to check, so a third-party library call would still be unbounded.
* A child process can always be terminated. ``run_scan_isolated`` runs
  ``scanner.run_scan()`` in a child process placed in its own process group. At
  the deadline the whole group (the scanner and any helper programs it started,
  such as nmap) receives SIGTERM, then SIGKILL after a grace period. Only then is
  the timeout reported as enforced.

The scanner interface is unchanged. The result travels back over a pipe, so a
``ToolExecution`` must be picklable (it is a plain dataclass). With the ``fork``
start method (POSIX default where available) the child inherits the scanner as
it is; with ``spawn`` or ``forkserver`` the initialized scanner must be
picklable, otherwise it is reported as not started (``NOT_SUPPORTED``) and
nothing runs. On Windows the spawned child waits on a parent-controlled startup
gate until it has been assigned to a Job Object configured with
``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``. The job does not enable breakaway.
Windows 8 and later support nested jobs; if a host job or older Windows version
rejects assignment, startup fails closed before the gate is released. Descendant
containment assumes children are created normally through Windows process
creation APIs, as with ``subprocess.Popen``; external process brokers are not
automatically members of a Job Object.

A timed-out or crashed scanner may have partially run. Its result is FAILED with
``outcome_certainty=uncertain``. It is never retried automatically.
"""
from __future__ import annotations

import math
import multiprocessing
import os
import pickle
import signal
import threading
import time
from dataclasses import dataclass

from .base_scanner import attach_collected_details
from .execution_monitor import ConsoleMessage, listen_in_process, listening
from .result import ExecutionStatus, ToolExecution

START_METHOD_ENV = "TREATMIND_SCANNER_START_METHOD"


def default_start_method() -> str | None:
    """Start method used for isolated scans, or None when isolation is unavailable."""
    requested = os.environ.get(START_METHOD_ENV, "").strip().casefold()
    methods = multiprocessing.get_all_start_methods()
    if requested:
        return requested if requested in methods else None
    if "fork" in methods:
        return "fork"
    return "spawn" if "spawn" in methods else None


def isolation_available() -> bool:
    return default_start_method() is not None


@dataclass(frozen=True)
class ScannerDeadline:
    """Enforced wall-clock limit for one scanner execution."""

    timeout_seconds: float
    grace_seconds: float = 2.0

    def __post_init__(self):
        for name in ("timeout_seconds", "grace_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) \
                    or not 0 < value <= 3600:
                raise ValueError(f"{name} must be between 0 and 3600 seconds")


def _speak_through(connection):
    """A sink for the messages of a running tool. The result uses the same pipe and comes last."""
    lock = threading.Lock()

    def send(message: ConsoleMessage) -> None:
        with lock:
            connection.send(("console", message))
    return send, lock


# How often a waiting parent looks whether the tool was cancelled.
CANCEL_CHECK_SECONDS = 0.25


def _wait_for_result(receiver, process, deadline_seconds: float, monitor) -> tuple[str, tuple | None]:
    """Pass messages on until the result arrives. Returns ("result", message), ("timeout", None) or ("cancelled", None)."""
    end = time.monotonic() + deadline_seconds
    while True:
        if monitor is not None and monitor.cancelled():
            return "cancelled", None
        remaining = end - time.monotonic()
        if remaining <= 0:
            return "timeout", None
        if not receiver.poll(min(remaining, CANCEL_CHECK_SECONDS) if monitor is not None else remaining):
            continue
        try:
            message = receiver.recv()
        except (EOFError, OSError):
            return "result", None
        if message[0] != "console":
            return "result", message
        if monitor is not None:
            try:
                monitor.receive(message[1])
            except Exception:
                pass  # what a listener does with a line never changes the result


def _cancelled(name: str, started: float, base: dict, termination: str, confirmed: bool) -> ToolExecution:
    return ToolExecution(name, ExecutionStatus.FAILED, "The assessment was cancelled, so the tool was stopped" + (" together with its programs." if confirmed else ", but its end could not be confirmed."),
                         duration_seconds=round(time.monotonic() - started, 4),
                         details={**base, "timed_out": False, "cancelled": True, "termination": termination, "outcome_certainty": "uncertain", "automatic_retry": False})


def _child_main(scanner, connection, start_gate=None, limits=None, live=False) -> None:
    # A new process group lets the parent terminate helper programs too.
    if hasattr(os, "setsid"):
        try:
            os.setsid()
        except OSError:
            pass
    # Windows spawn starts the Python child before the parent can assign its
    # process handle to a Job Object. The event is deliberately the first
    # scanner-facing action: run_scan and cleanup cannot execute until the
    # parent confirms Job Object membership and opens this gate.
    if start_gate is not None:
        start_gate.wait()
    # Some analyzers (angr, unicorn) start a bounded worker of their own, which a
    # daemonic process may not do. The worker stays in this process group or Job
    # Object, so the parent's deadline still stops it.
    multiprocessing.current_process().daemon = False
    message = None
    send_lock = threading.Lock()
    if live:
        sink, send_lock = _speak_through(connection)
        listen_in_process(sink)
    try:
        from . import tool_environment
        from .run_guard import Limit
        tool_environment.enter(scanner, network=limits is None or limits.kind is not Limit.KERNEL)
        if limits is not None:
            # From here on this process and what it starts are limited for good. A failure means that nothing runs.
            from . import run_guard
            run_guard.apply(limits)
            scanner.apply_limits(limits)
        execution = attach_collected_details(scanner, scanner.run_scan())
        stopped = run_guard.blocked() if limits is not None else ()
        if stopped and isinstance(execution, ToolExecution):
            execution.details = {**(execution.details or {}), "stopped_attempts": list(stopped)}
            execution.status = ExecutionStatus.FAILED
            execution.message = ("The tool left its authorized behavior and was stopped: " + "; ".join(stopped))[:600]
        if limits is not None and run_guard.refused_helpers() and isinstance(execution, ToolExecution):
            execution.details = {**(execution.details or {}), "refused_helpers": list(run_guard.refused_helpers())}
        message = ("ok", execution)
    except BaseException as exc:  # reported, never re-raised across the boundary
        message = ("error", type(exc).__name__, str(exc)[:500])
    finally:
        try:
            scanner.cleanup()
        except Exception:
            pass
    listen_in_process(None)  # nothing may follow the result
    with send_lock:
        try:
            connection.send(message)
        except Exception as exc:  # unpicklable result
            try:
                connection.send(("error", "UnserializableResult", type(exc).__name__))
            except Exception:
                pass
        finally:
            connection.close()


def _signal_group(process, sig) -> None:
    pid = process.pid
    if pid is None:
        return
    if hasattr(os, "killpg"):
        try:
            os.killpg(pid, sig)
            return
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        if sig == getattr(signal, "SIGKILL", None):
            process.kill()
        else:
            process.terminate()
    except Exception:
        pass


def _terminate(process, grace_seconds: float) -> str:
    """Stop the child and its process group; return how it was stopped."""
    if process.is_alive():
        _signal_group(process, signal.SIGTERM)
        process.join(grace_seconds)
        if process.is_alive():
            _signal_group(process, getattr(signal, "SIGKILL", signal.SIGTERM))
            process.join(grace_seconds)
            return "killed" if not process.is_alive() else "unresponsive"
        return "terminated"
    # The child exited; still reap any helper processes left in its group.
    _signal_group(process, getattr(signal, "SIGKILL", signal.SIGTERM))
    return "exited"


class _WindowsJobObject:
    """Private ctypes wrapper for a kill-on-close Windows Job Object.

    The handle is non-inheritable (CreateJobObjectW receives no inheritable
    SECURITY_ATTRIBUTES), and this job intentionally has no breakaway limits.
    Descendants created normally by the scanner child therefore join this job.
    A surrounding host Job Object may reject nesting; callers then leave the
    startup gate closed and return NOT_SUPPORTED.
    """

    _KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _WAIT_OBJECT_0 = 0
    _WAIT_TIMEOUT = 0x00000102
    _WAIT_FAILED = 0xFFFFFFFF

    def __init__(self):
        if os.name != "nt":
            raise OSError("Windows Job Objects are available only on Windows")
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._wintypes = wintypes
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class BasicLimitInformation(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )]

        class ExtendedLimitInformation(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", BasicLimitInformation),
                ("IoInfo", IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        self._configure_api()
        self._handle = self._kernel32.CreateJobObjectW(None, None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = ExtendedLimitInformation()
        limits.BasicLimitInformation.LimitFlags = self._KILL_ON_JOB_CLOSE
        if not self._kernel32.SetInformationJobObject(
                self._handle, self._JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def _configure_api(self):
        k32, wt = self._kernel32, self._wintypes
        ctypes = self._ctypes
        k32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wt.LPCWSTR)
        k32.CreateJobObjectW.restype = wt.HANDLE
        k32.SetInformationJobObject.argtypes = (wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD)
        k32.SetInformationJobObject.restype = wt.BOOL
        k32.AssignProcessToJobObject.argtypes = (wt.HANDLE, wt.HANDLE)
        k32.AssignProcessToJobObject.restype = wt.BOOL
        k32.IsProcessInJob.argtypes = (wt.HANDLE, wt.HANDLE, ctypes.POINTER(wt.BOOL))
        k32.IsProcessInJob.restype = wt.BOOL
        k32.TerminateJobObject.argtypes = (wt.HANDLE, wt.UINT)
        k32.TerminateJobObject.restype = wt.BOOL
        k32.WaitForSingleObject.argtypes = (wt.HANDLE, wt.DWORD)
        k32.WaitForSingleObject.restype = wt.DWORD
        k32.CloseHandle.argtypes = (wt.HANDLE,)
        k32.CloseHandle.restype = wt.BOOL

    def assign(self, process_handle: int) -> None:
        handle = self._wintypes.HANDLE(process_handle)
        if not self._kernel32.AssignProcessToJobObject(self._handle, handle):
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        member = self._wintypes.BOOL()
        if not self._kernel32.IsProcessInJob(handle, self._handle, self._ctypes.byref(member)):
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        if not member.value:
            raise OSError("scanner child was not confirmed as a Job Object member")

    def terminate(self) -> None:
        if not self._kernel32.TerminateJobObject(self._handle, 1):
            raise self._ctypes.WinError(self._ctypes.get_last_error())

    def wait_empty(self, timeout_seconds: float) -> bool:
        milliseconds = max(0, min(0xFFFFFFFE, int(timeout_seconds * 1000)))
        result = self._kernel32.WaitForSingleObject(self._handle, milliseconds)
        if result == self._WAIT_FAILED:
            raise self._ctypes.WinError(self._ctypes.get_last_error())
        if result not in (self._WAIT_OBJECT_0, self._WAIT_TIMEOUT):
            raise OSError("unexpected Windows Job Object wait result")
        return result == self._WAIT_OBJECT_0

    def close(self) -> None:
        handle = self._handle
        if handle:
            if not self._kernel32.CloseHandle(handle):
                raise self._ctypes.WinError(self._ctypes.get_last_error())
            self._handle = None


def _stop_unreleased_windows_process(process, grace_seconds: float) -> bool:
    """Stop a startup-gated child after Job assignment failed; scanner never ran."""
    if process is None or process.pid is None:
        return True
    try:
        if process.is_alive():
            process.terminate()
            process.join(grace_seconds)
        if process.is_alive():
            process.kill()
            process.join(grace_seconds)
        return not process.is_alive() and process.exitcode is not None
    except Exception:
        return False


def _terminate_windows_job(job: _WindowsJobObject, process, grace_seconds: float) -> bool:
    """Terminate the complete job and confirm both job emptiness and root reaping."""
    try:
        job.terminate()
        empty = job.wait_empty(grace_seconds)
        process.join(grace_seconds)
        reaped = not process.is_alive() and process.exitcode is not None
        return empty and reaped
    except Exception:
        return False


def _windows_not_started(name: str, error: BaseException, *, child_stopped: bool = True) -> ToolExecution:
    return ToolExecution(
        name, ExecutionStatus.NOT_SUPPORTED,
        "Windows scanner process-tree containment could not be established; the scanner was not started.",
        details={"isolation": "spawn", "isolation_error": type(error).__name__,
                 "outcome_certainty": "not_started", "timeout_enforced": False,
                 "startup_child_stopped": child_stopped},
    )


def _run_windows_isolated(scanner, deadline: ScannerDeadline, context, name: str, monitor=None) -> ToolExecution:
    """Run a spawned scanner behind a startup gate and inside a kill-on-close job."""
    try:
        receiver, sender = context.Pipe(duplex=False)
    except Exception as exc:
        return _windows_not_started(name, exc)
    try:
        job = _WindowsJobObject()
    except Exception as exc:
        receiver.close()
        sender.close()
        return _windows_not_started(name, exc)

    process = None
    assigned = False
    scanner_released = False
    result = None
    started = time.monotonic()
    gate = None
    try:
        gate = context.Event()
        process = context.Process(target=_child_main, args=(scanner, sender, gate, None, monitor is not None),
                                  name=f"treatmind-scan-{name}", daemon=True)
        process.start()
        sender.close()
        try:
            job.assign(process.sentinel)
            assigned = True
        except Exception as exc:
            child_stopped = _stop_unreleased_windows_process(process, deadline.grace_seconds)
            result = _windows_not_started(name, exc, child_stopped=child_stopped)
        else:
            scanner_released = True
            gate.set()
            remaining = max(0.0, deadline.timeout_seconds - (time.monotonic() - started))
            ended, message = _wait_for_result(receiver, process, remaining, monitor)
            timed_out = ended == "timeout"

            base = {"isolation": "spawn", "timeout_seconds": float(deadline.timeout_seconds),
                    "timeout_enforced": False}
            if ended == "cancelled":
                confirmed = _terminate_windows_job(job, process, deadline.grace_seconds)
                result = _cancelled(name, started, {**base, "timeout_enforced": confirmed}, "job_terminated" if confirmed else "unconfirmed", confirmed)
            elif timed_out:
                confirmed = _terminate_windows_job(job, process, deadline.grace_seconds)
                result = ToolExecution(
                    name, ExecutionStatus.FAILED,
                    "Scanner exceeded its deadline; Windows Job Object termination "
                    + ("was confirmed." if confirmed else "could not be confirmed."),
                    duration_seconds=round(time.monotonic() - started, 4),
                    details={**base, "timed_out": True, "timeout_enforced": confirmed,
                             "termination": "job_terminated" if confirmed else "unconfirmed",
                             "outcome_certainty": "uncertain", "automatic_retry": False},
                )
            else:
                process.join(deadline.grace_seconds)
                tree_clean = not process.is_alive() and job.wait_empty(0)
                post_result_termination = None
                if not tree_clean:
                    tree_clean = _terminate_windows_job(job, process, deadline.grace_seconds)
                    post_result_termination = "job_terminated" if tree_clean else "unconfirmed"
                if not tree_clean:
                    result = ToolExecution(
                        name, ExecutionStatus.FAILED,
                        "Scanner process-tree cleanup could not be confirmed after the child returned.",
                        duration_seconds=round(time.monotonic() - started, 4),
                        details={**base, "timed_out": False, "timeout_enforced": False,
                                 "termination": "unconfirmed", "outcome_certainty": "uncertain",
                                 "automatic_retry": False},
                    )
                elif message is None:
                    result = ToolExecution(
                        name, ExecutionStatus.FAILED,
                        f"Scanner process exited without a result (exit code {process.exitcode}).",
                        duration_seconds=round(time.monotonic() - started, 4),
                        details={**base, "timeout_enforced": True, "timed_out": False,
                                 "exit_code": process.exitcode, "outcome_certainty": "uncertain",
                                 "automatic_retry": False},
                    )
                elif message[0] == "error":
                    result = ToolExecution(
                        name, ExecutionStatus.FAILED, f"{message[1]}: {message[2]}"[:600],
                        duration_seconds=round(time.monotonic() - started, 4),
                        details={**base, "timeout_enforced": True, "timed_out": False,
                                 "outcome_certainty": "uncertain", "automatic_retry": False},
                    )
                elif not isinstance(message[1], ToolExecution):
                    result = ToolExecution(
                        name, ExecutionStatus.FAILED, "Scanner returned an invalid result.",
                        duration_seconds=round(time.monotonic() - started, 4),
                        details={**base, "timeout_enforced": True, "outcome_certainty": "uncertain",
                                 "automatic_retry": False},
                    )
                else:
                    result = message[1]
                    details = dict(result.details or {})
                    details.update({"isolation": "spawn", "timeout_seconds": float(deadline.timeout_seconds),
                                    "timeout_enforced": True, "timed_out": False})
                    if post_result_termination:
                        details["post_result_termination"] = post_result_termination
                    result.details = details
    except Exception as exc:
        if scanner_released and assigned:
            confirmed = _terminate_windows_job(job, process, deadline.grace_seconds)
            result = ToolExecution(
                name, ExecutionStatus.FAILED, "Windows isolated scanner execution failed safely.",
                duration_seconds=round(time.monotonic() - started, 4),
                details={"isolation": "spawn", "isolation_error": type(exc).__name__,
                         "timeout_enforced": confirmed, "outcome_certainty": "uncertain",
                         "automatic_retry": False},
            )
        else:
            stopped = _stop_unreleased_windows_process(process, deadline.grace_seconds)
            result = _windows_not_started(name, exc, child_stopped=stopped)
    finally:
        try:
            sender.close()
        except Exception:
            pass
        try:
            receiver.close()
        except Exception:
            pass
        if process is not None and process.pid is not None and not process.is_alive():
            try:
                process.close()
            except Exception:
                pass
        close_error = None
        try:
            job.close()
        except Exception as exc:
            close_error = exc
    if close_error is not None:
        details = dict(result.details or {}) if result is not None else {}
        details.update({"timeout_enforced": False, "job_handle_close_error": type(close_error).__name__,
                        "outcome_certainty": details.get("outcome_certainty", "uncertain")})
        status = (ExecutionStatus.NOT_SUPPORTED if result is not None
                  and result.status is ExecutionStatus.NOT_SUPPORTED else ExecutionStatus.FAILED)
        message = ("Windows scanner process-tree containment could not be established; the scanner was not started."
                   if status is ExecutionStatus.NOT_SUPPORTED
                   else "Windows Job Object handle cleanup could not be confirmed.")
        return ToolExecution(name, status, message,
                             duration_seconds=round(time.monotonic() - started, 4), details=details)
    return result


def run_scan_isolated(scanner, deadline: ScannerDeadline, *, start_method: str | None = None, limits=None, monitor=None) -> ToolExecution:
    """Run ``scanner.run_scan()`` in a child process bounded by ``deadline``, and by ``limits`` (``run_guard.RunLimits``) if given.

    ``monitor`` (``execution_monitor.ExecutionMonitor``) receives the commands and output while the tool runs, and can cancel it.
    A cancelled tool is stopped like one that exceeded its deadline: with every program it started.
    """
    if not isinstance(deadline, ScannerDeadline):
        raise TypeError("deadline must be a ScannerDeadline")
    method = start_method or default_start_method()
    preferred = getattr(scanner, "isolation_start_method", None)
    if start_method is None and method is not None and preferred in multiprocessing.get_all_start_methods():
        method = preferred
    name = getattr(scanner, "name", "scanner")
    if method is None:
        return ToolExecution(name, ExecutionStatus.NOT_SUPPORTED,
                             "Process isolation is unavailable; the scanner was not started.",
                             details={"isolation": "unavailable", "outcome_certainty": "not_started"})
    context = multiprocessing.get_context(method)
    if method != "fork":
        try:
            pickle.dumps(scanner)
        except Exception as exc:
            return ToolExecution(name, ExecutionStatus.NOT_SUPPORTED,
                                 f"Scanner cannot be sent to an isolated {method} process; it was not started.",
                                 details={"isolation": method, "isolation_error": type(exc).__name__,
                                          "outcome_certainty": "not_started"})
    if os.name == "nt":
        if limits is not None:
            return ToolExecution(name, ExecutionStatus.NOT_SUPPORTED, "The limit for this operation does not exist on Windows; it was not started.",
                                 details={"isolation": method, "outcome_certainty": "not_started"})
        return _run_windows_isolated(scanner, deadline, context, name, monitor)
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=_child_main, args=(scanner, sender, None, limits, monitor is not None),
                              name=f"treatmind-scan-{name}", daemon=True)
    started = time.monotonic()
    try:
        process.start()
    except Exception as exc:
        receiver.close()
        sender.close()
        return ToolExecution(name, ExecutionStatus.NOT_SUPPORTED,
                             "The isolated scanner process could not be started.",
                             details={"isolation": method, "isolation_error": type(exc).__name__,
                                      "outcome_certainty": "not_started"})
    sender.close()
    message = None
    ended = "cancelled"  # also if waiting itself is interrupted
    try:
        ended, message = _wait_for_result(receiver, process, deadline.timeout_seconds, monitor)
    finally:
        timed_out = ended == "timeout"
        stop = _terminate(process, deadline.grace_seconds) if ended != "result" else None
        if ended == "result":
            process.join(deadline.grace_seconds)
            exit_stop = _terminate(process, deadline.grace_seconds)
        receiver.close()
    elapsed = round(time.monotonic() - started, 4)
    base = {"isolation": method, "timeout_seconds": float(deadline.timeout_seconds), "timeout_enforced": True}
    if ended == "cancelled":
        return _cancelled(name, started, base, stop, stop in ("terminated", "killed", "exited"))
    if timed_out:
        return ToolExecution(
            name, ExecutionStatus.FAILED,
            f"Scanner exceeded its enforced deadline of {deadline.timeout_seconds:g}s and was stopped ({stop}).",
            duration_seconds=elapsed,
            details={**base, "timed_out": True, "termination": stop, "outcome_certainty": "uncertain",
                     "automatic_retry": False})
    if message is None:
        return ToolExecution(name, ExecutionStatus.FAILED,
                             f"Scanner process exited without a result (exit code {process.exitcode}).",
                             duration_seconds=elapsed,
                             details={**base, "timed_out": False, "exit_code": process.exitcode,
                                      "outcome_certainty": "uncertain", "automatic_retry": False})
    if message[0] == "error":
        return ToolExecution(name, ExecutionStatus.FAILED, f"{message[1]}: {message[2]}"[:600],
                             duration_seconds=elapsed,
                             details={**base, "timed_out": False, "outcome_certainty": "uncertain",
                                      "automatic_retry": False})
    execution = message[1]
    if not isinstance(execution, ToolExecution):
        return ToolExecution(name, ExecutionStatus.FAILED, "Scanner returned an invalid result.",
                             duration_seconds=elapsed,
                             details={**base, "outcome_certainty": "uncertain", "automatic_retry": False})
    details = dict(execution.details or {})
    details.update({"isolation": method, "timeout_seconds": float(deadline.timeout_seconds),
                    "timeout_enforced": True, "timed_out": False})
    if exit_stop not in ("exited", None):
        details["post_result_termination"] = exit_stop
    execution.details = details
    return execution


def run_scan_here(scanner, monitor=None) -> ToolExecution:
    """Run ``scanner.run_scan()`` in this process. Its output is reported; it cannot be cancelled."""
    with listening(monitor.receive if monitor is not None else None):
        return attach_collected_details(scanner, scanner.run_scan())
