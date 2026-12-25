"""Linux kernel limit: no network for one process and everything it starts.

A seccomp filter refuses new sockets. The process cannot remove it, and programs that it starts
inherit it. It needs no special rights. Only netlink sockets stay possible, because reading this
machine's own interface list needs them.

Covered: sockets of every other family (IPv4, IPv6, local services, raw packets), the io_uring
interface, taking sockets out of other processes, and sockets that were already open.
Not covered: files. A limited tool can still read and write what the current user can reach.

The limit counts as available only after ``status()`` tested it on the running kernel.
"""
from __future__ import annotations

import errno
import os
import platform
import struct
import subprocess
import sys
from functools import lru_cache

_AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
# socket, ptrace. The other numbers are the same on both processors.
_SOCKET = {"x86_64": 41, "aarch64": 198}
_PTRACE = {"x86_64": 101, "aarch64": 117}
_IO_URING = (425, 426, 427)
_PIDFD_GETFD = 438
_X32_BIT = 0x40000000
_AF_NETLINK = 16
_ALLOW, _DENY = 0x7FFF0000, 0x00050000 | errno.EPERM
_PR_SET_NO_NEW_PRIVS, _PR_SET_SECCOMP, _MODE_FILTER = 38, 22, 2


class KernelLimitError(RuntimeError):
    """The limit could not be set. The tool must not run."""


def _program(machine: str) -> bytes:
    """The filter: one instruction is code, jump-if-true, jump-if-false, value."""
    load, equal, at_least, end = 0x20, 0x15, 0x35, 0x06
    denied = [_PTRACE[machine], *_IO_URING, _PIDFD_GETFD]
    code = [(load, 0, 0, 4), (equal, 1, 0, _AUDIT_ARCH[machine]), (end, 0, 0, _DENY),  # another processor mode
            (load, 0, 0, 0), (at_least, 0, 1, _X32_BIT), (end, 0, 0, _DENY)]
    for number in denied:
        code += [(equal, 0, 1, number), (end, 0, 0, _DENY)]
    code += [(equal, 0, 3, _SOCKET[machine]), (load, 0, 0, 16), (equal, 1, 0, _AF_NETLINK), (end, 0, 0, _DENY), (end, 0, 0, _ALLOW)]
    return b"".join(struct.pack("HBBI", *item) for item in code)


def _close_open_sockets() -> None:
    """A connection that was open before the limit would still work, so close every inherited socket."""
    import stat
    for name in os.listdir("/proc/self/fd"):
        try:
            if stat.S_ISSOCK(os.fstat(int(name)).st_mode):
                os.close(int(name))
        except OSError:
            continue


def apply() -> None:
    """Limit this process for good. Call it only in a process that runs one tool."""
    machine = platform.machine()
    if sys.platform != "linux" or machine not in _AUDIT_ARCH:
        raise KernelLimitError("the kernel limit is not available on this system")
    import ctypes
    _close_open_sockets()
    code = ctypes.create_string_buffer(_program(machine))
    header = ctypes.create_string_buffer(struct.pack("HxxxxxxQ", len(_program(machine)) // 8, ctypes.addressof(code)))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) or libc.prctl(_PR_SET_SECCOMP, _MODE_FILTER, header, 0, 0):
        raise KernelLimitError(f"the kernel refused the limit (error {ctypes.get_errno()})")


# Runs in its own interpreter. It tries every way out that the limit claims to close.
_SELF_TEST = r"""
import ctypes, os, socket, subprocess, sys
sys.path.insert(0, sys.argv[1])
import importlib.util
spec = importlib.util.spec_from_file_location("kernel_limit", sys.argv[2])
module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
listener = socket.socket(); listener.bind(("127.0.0.1", 0)); listener.listen()
early = socket.create_connection(listener.getsockname()); early_fd = early.fileno()
module.apply()
libc, problems = ctypes.CDLL(None, use_errno=True), []
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, 17):
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_RAW):
        if libc.socket(int(family), int(kind), 0) >= 0:
            problems.append(f"socket family {int(family)}")
if libc.syscall(425, 1, ctypes.create_string_buffer(256)) != -1 or ctypes.get_errno() != 1:
    problems.append("io_uring")
try:
    os.write(early_fd, b"x"); problems.append("open connection")
except OSError:
    pass
child = "import socket\ntry:\n socket.socket(); print('open')\nexcept PermissionError: print('closed')"
if subprocess.run([sys.executable, "-I", "-c", child], capture_output=True, text=True).stdout.strip() != "closed":
    problems.append("child program")
print("PASSED" if not problems else "FAILED: " + ", ".join(problems))
"""


@lru_cache(maxsize=1)
def status() -> tuple[bool, str]:
    """Whether the limit held in a test on this running kernel, and why not. Tested once per process."""
    if sys.platform != "linux":
        return False, "The kernel limit exists only for Linux."
    if platform.machine() not in _AUDIT_ARCH:
        return False, f"The kernel limit does not know the processor type {platform.machine()}."
    from .tool_environment import for_installer  # here, because this file is also loaded alone
    try:
        done = subprocess.run([sys.executable, "-c", _SELF_TEST, os.path.dirname(__file__), __file__], capture_output=True, text=True,
                              timeout=30, stdin=subprocess.DEVNULL, env=for_installer())
        answer = (done.stdout.strip().splitlines() or ["no answer"])[-1]
    except (OSError, subprocess.SubprocessError) as exc:
        answer = type(exc).__name__
    if answer == "PASSED":
        return True, "Tested on this kernel: " + platform.release()
    return False, f"The test of the kernel limit did not pass on this system ({answer[:160]})."
