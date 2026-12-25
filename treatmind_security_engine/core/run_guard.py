"""Limits on one tool while it runs. They are not equally strong, and callers must say which one applies.

``KERNEL``     The Linux kernel refuses network access to the tool and every program it starts.
``LIBRARY``    Requests and connections are checked inside the Python libraries. Native code and
               programs that bypass Python's functions are not covered.
``BROWSER``    A page gets its content only through the library gate; the browser itself has no
               reachable host.
``ARGUMENTS``  Only the arguments are chosen. Nothing watches the program.

``apply`` changes the current process for good, so it is called only in a child process that runs one
tool. A limit counts as available only after ``available`` tested it in this process's environment.
"""
from __future__ import annotations

import os
import re
import socket
import subprocess
import sys
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from pathlib import Path

from . import credentials, kernel_limit, tool_environment
from .name_resolution import is_address


class Limit(str, Enum):
    KERNEL = "kernel"
    LIBRARY = "library"
    BROWSER = "browser"
    ARGUMENTS = "arguments"
    PROGRAM = "program"     # declared by the program that brings its own scanner


LIMIT_TEXT = {
    Limit.KERNEL: "The Linux kernel refuses network access to this tool and every program it starts. It can still read and write files.",
    Limit.LIBRARY: "TreatMind checks every request inside the Python library. Native code is not covered.",
    Limit.BROWSER: "The browser cannot reach any host. TreatMind fetches the allowed content for it.",
    Limit.ARGUMENTS: "Limited only by its arguments. TreatMind cannot block other traffic from this program.",
    Limit.PROGRAM: "Declared by the program that provides this scanner. TreatMind does not limit it.",
}


class LeftAuthorizedBehavior(PermissionError):
    """The tool tried something that its description does not contain."""


@dataclass(frozen=True)
class RunLimits:
    """The complete network behavior that one run may show."""
    kind: Limit
    requests: tuple[tuple[str, str], ...] = ()          # exact (method, address)
    patterns: tuple[tuple[str, str], ...] = ()          # (method, regular expression for the whole address)
    maximum_requests: int = 0
    addresses: tuple[tuple[str, int], ...] = ()         # (IP address, port)
    ports: tuple[int, ...] = ()                         # any address, only these ports
    names: tuple[tuple[str, tuple[str, ...]], ...] = ()  # fixed answers for names
    open_names: bool = False                            # other names may be looked up
    sign_in: bool = False                               # the service's own sign-in field may be used
    token_variable: str | None = None
    token_host: str | None = None
    redirects: int = 0
    page_code: str = "off"                              # off | read | change
    libraries: tuple[str, ...] = ("requests",)
    options: dict = field(default_factory=dict)         # for the scanner's own ``apply_limits``


_blocked: list[str] = []


def blocked() -> tuple[str, ...]:
    """What the gate stopped in this process, without parameters or credentials."""
    return tuple(_blocked)


def _stop(what: str) -> None:
    text = credentials.scrub(what)[:200]
    if len(_blocked) < 50:
        _blocked.append(text)
    raise LeftAuthorizedBehavior(f"left its authorized behavior: {text}")


def _short(url: str) -> str:
    return re.split(r"[?#]", str(url), maxsplit=1)[0]


class RequestGate:
    """Decides about finished HTTP requests. Used by the library gate and by the browser gate."""

    def __init__(self, limits: RunLimits):
        self.limits = limits
        self.left = limits.maximum_requests

    def check(self, method: str, url: str, headers=(), body=b"") -> None:
        method, url, limits = method.upper(), str(url), self.limits
        allowed = ((method, url) in limits.requests
                   or any(method == item and re.fullmatch(pattern, url) for item, pattern in limits.patterns))
        if not allowed:
            _stop(f"{method} {_short(url)}")
        if self.left <= 0:
            _stop(f"{method} {_short(url)} (more requests than allowed)")
        names = {str(name).casefold() for name, _ in headers}
        if not limits.sign_in and limits.token_variable is None and names & {"authorization", "cookie", "proxy-authorization"}:
            _stop(f"{method} {_short(url)} (with a sign-in)")
        try:
            credentials.check_request(method, url, headers, body, token_variable=limits.token_variable, token_host=limits.token_host)
        except credentials.CredentialMisplaced as exc:
            _stop(str(exc))
        self.left -= 1


def _limit_libraries(gate: RequestGate, libraries: tuple[str, ...]) -> None:
    if "requests" in libraries:
        try:
            from requests.adapters import HTTPAdapter
        except ImportError:
            pass
        else:
            send = HTTPAdapter.send

            def checked_send(self, request, *args, **options):
                gate.check(request.method, request.url, request.headers.items(), request.body or b"")
                return send(self, request, *args, **options)
            HTTPAdapter.send = checked_send
    if "httpx" in libraries:
        try:
            import httpx
        except ImportError:
            pass
        else:
            handle = httpx.HTTPTransport.handle_request

            def checked_handle(self, request):
                gate.check(request.method, str(request.url), request.headers.raw and
                           [(name.decode("latin-1"), value) for name, value in request.headers.raw], b"")
                return handle(self, request)
            httpx.HTTPTransport.handle_request = checked_handle
    if "aiohttp" in libraries:
        try:
            import aiohttp
            import aiohttp.connector
            import aiohttp.resolver
        except ImportError:
            pass
        else:
            request_once = aiohttp.ClientSession._request
            # The other resolver uses native code and would ask the DNS server past the gate.
            aiohttp.connector.DefaultResolver = aiohttp.resolver.ThreadedResolver

            async def checked_request(self, method, url, **options):
                if options.get("allow_redirects", True):
                    _stop(f"{method} {_short(url)} (redirects inside the library)")
                # The library adds a cookie later, where this check would not see it.
                if options.get("cookies") or self.cookie_jar.filter_cookies(self._build_url(url)):
                    _stop(f"{method} {_short(url)} (with a cookie)")
                gate.check(method, str(url), [*self.headers.items(), *dict(options.get("headers") or {}).items()], options.get("data") or b"")
                return await request_once(self, method, url, **options)
            aiohttp.ClientSession._request = checked_request


# Python libraries start these to look up the system or a repository. They are refused as well, but the tool can go on.
_HELPERS = frozenset({"uname", "ldconfig", "git", "gcc", "cc", "ld", "objdump"})
_refused_helpers: set[str] = set()


def refused_helpers() -> tuple[str, ...]:
    return tuple(sorted(_refused_helpers))


def _program_name(arguments) -> str:
    first = arguments[0] if arguments else ""
    if not first and len(arguments) > 1 and isinstance(arguments[1], (list, tuple)):
        first = arguments[1][0] if arguments[1] else ""
    return os.path.basename(os.fsdecode(first)) if isinstance(first, (str, bytes, os.PathLike)) else ""


_PROGRAM_EVENTS = frozenset({"subprocess.Popen", "os.exec", "os.posix_spawn", "os.system", "os.startfile", "pty.spawn"})


def _limit_connections(limits: RunLimits, *, programs: bool) -> None:
    names = {name.casefold().rstrip("."): addresses for name, addresses in limits.names}
    system_lookup = socket.getaddrinfo

    def lookup(host, port, *args, **options):
        plain = (host.decode("idna") if isinstance(host, bytes) else str(host or "")).casefold().rstrip(".")
        if plain in names:
            return [entry for address in names[plain] for entry in system_lookup(address, port, *args, **options)]
        if not plain or is_address(plain) or plain == "localhost" or limits.open_names:
            return system_lookup(host, port, *args, **options)
        _stop(f"name lookup of {plain}")
    socket.getaddrinfo = lookup
    state = {"active": False}

    def watch(event, arguments):
        if state["active"]:
            return
        if event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
            address = arguments[1]
            if address is None:
                return
            if isinstance(address, tuple) and len(address) >= 2:
                ip, port = str(address[0]).split("%")[0], address[1]
                if ip.startswith("::ffff:") and "." in ip:
                    ip = ip[7:]
                if (ip, port) in limits.addresses or port in limits.ports:
                    return
                what = f"connection to {ip}:{port}"
            else:
                what = "connection to a local service"
        elif event in _PROGRAM_EVENTS and not programs:
            name = _program_name(arguments)
            if name in _HELPERS:
                _refused_helpers.add(name)
                raise LeftAuthorizedBehavior(f"{name} is not started here")
            what = f"start of the program {name or 'unknown'}"
        else:
            return
        state["active"] = True  # formatting the refusal must not trigger the hook again
        try:
            _stop(what)
        finally:
            state["active"] = False
    sys.addaudithook(watch)


def apply(limits: RunLimits) -> RequestGate | None:
    """Limit this process for good."""
    credentials.protect_logs()
    if limits.kind is Limit.KERNEL:
        kernel_limit.apply()
        return None
    if limits.kind in (Limit.LIBRARY, Limit.BROWSER):
        os.environ["NETRC"] = os.devnull  # no sign-in from the user's own files
        gate = RequestGate(limits)
        _limit_libraries(gate, limits.libraries)
        _limit_connections(limits, programs=limits.kind is Limit.BROWSER)
        return gate
    return None


# --------------------------------------------------------------------------- self-test of the library gate
_SELF_TEST = r"""
import socket, subprocess, sys
sys.path.insert(0, sys.argv[1])
from treatmind_security_engine.core import run_guard as g
allowed, other = socket.socket(), socket.socket()
for item in (allowed, other):
    item.bind(("127.0.0.1", 0)); item.listen()
g.apply(g.RunLimits(g.Limit.LIBRARY, addresses=(allowed.getsockname(),), libraries=()))
problems = []
def refused(name, action):
    try:
        action()
    except PermissionError:
        return
    except Exception:
        pass
    problems.append(name)
socket.create_connection(allowed.getsockname()).close()
refused("other port", lambda: socket.create_connection(other.getsockname()))
refused("datagram", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", other.getsockname()))
refused("name lookup", lambda: socket.getaddrinfo("self-test.invalid", 80))
refused("program", lambda: subprocess.run([sys.executable, "-c", ""]))
refused("helper program", lambda: subprocess.run(["uname"], stdout=subprocess.DEVNULL))
if len(g.blocked()) != 4 or g.refused_helpers() != ("uname",):
    problems.append("record of refusals")
gate = g.RequestGate(g.RunLimits(g.Limit.LIBRARY, requests=(("GET", "http://127.0.0.1/a"),), maximum_requests=1))
gate.check("GET", "http://127.0.0.1/a")
refused("second request", lambda: gate.check("GET", "http://127.0.0.1/a"))
refused("other path", lambda: gate.check("GET", "http://127.0.0.1/b"))
print("PASSED" if not problems else "FAILED: " + ", ".join(problems))
"""


@lru_cache(maxsize=1)
def _library_status() -> tuple[bool, str]:
    if sys.platform != "linux":
        return False, "The library gate has been tested only on Linux."
    root = str(Path(__file__).resolve().parents[2])
    try:
        done = subprocess.run([sys.executable, "-c", _SELF_TEST, root], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                              env=tool_environment.for_installer())
        answer = (done.stdout.strip().splitlines() or ["no answer"])[-1]
    except (OSError, subprocess.SubprocessError) as exc:
        answer = type(exc).__name__
    if answer == "PASSED":
        return True, "Tested in this environment."
    return False, f"The test of the library gate did not pass on this system ({answer[:160]})."


def available(kind: Limit) -> tuple[bool, str]:
    """Whether a limit was tested successfully on this system, and the reason if not."""
    from .isolation import isolation_available
    if kind not in (Limit.KERNEL, Limit.LIBRARY, Limit.BROWSER):
        return False, LIMIT_TEXT[kind]
    if not isolation_available():
        return False, "Tools cannot run in a separate process on this system."
    # The browser gate rests on the library gate. The browser part tests itself before it loads a page.
    return kernel_limit.status() if kind is Limit.KERNEL else _library_status()
