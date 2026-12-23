"""Built-in test network guard: only loopback and local (AF_UNIX) traffic is allowed.

The guard is installed by ``tests/conftest.py`` before any test module is
imported, so it needs no external pytest plugin. It patches the Python socket
layer (``socket.socket`` methods and the name-resolution helpers). Forked child
processes inherit it. Programs that open their own sockets are outside its reach, so
starting Nmap with a target other than loopback is refused as well.

Every refused attempt is recorded as well as raised. Scanners often catch broad
exceptions and turn them into a FAILED execution, which would hide the refusal.
The autouse fixture in ``conftest.py`` therefore fails any test that made a
refused attempt, even when the code under test swallowed the exception.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shlex
import socket
import subprocess
import threading

_ALLOWED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"})
_lock = threading.Lock()
_attempts: list[str] = []
_installed = False
_originals: dict[str, object] = {}


class ExternalNetworkBlocked(OSError):
    """Raised when test code tries to reach a non-loopback network destination."""


def attempts() -> tuple[str, ...]:
    with _lock:
        return tuple(_attempts)


def clear_attempts() -> None:
    with _lock:
        _attempts.clear()


def _host_is_local(host) -> bool:
    if host is None or host == "":
        return True  # passive bind / wildcard; never an outbound destination
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    text = str(host).strip().rstrip(".").casefold()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    text = text.split("%", 1)[0]  # IPv6 zone id
    if text in _ALLOWED_HOSTNAMES or text.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_loopback or address.is_unspecified


def _is_ip_literal(host) -> bool:
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    try:
        ipaddress.ip_address(str(host).strip("[]").split("%", 1)[0])
        return True
    except ValueError:
        return False


def _refuse(kind: str, destination) -> None:
    message = f"external network access blocked in tests: {kind} {destination!r}"
    with _lock:
        _attempts.append(message)
    raise ExternalNetworkBlocked(message)


def _check_address(kind: str, family, address) -> None:
    if family == getattr(socket, "AF_UNIX", object()):
        return
    if isinstance(address, tuple) and address:
        if not _host_is_local(address[0]):
            _refuse(kind, address[:2])
        return
    if isinstance(address, (str, bytes)):
        return  # AF_UNIX-style path addresses
    _refuse(kind, address)


_HOSTNAME = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")


def _check_command(arguments) -> None:
    """Refuse an Nmap command line that names a target outside loopback."""
    if isinstance(arguments, (str, bytes, os.PathLike)):
        arguments = shlex.split(os.fsdecode(arguments))
    words = [os.fsdecode(item) for item in arguments]
    if not words or os.path.basename(words[0]).casefold() not in {"nmap", "nmap.exe"}:
        return
    for word in words[1:]:
        try:
            local = ipaddress.ip_network(word, strict=False).is_loopback
        except ValueError:
            local = not _HOSTNAME.fullmatch(word) or _host_is_local(word)
        if not local:
            _refuse("nmap", word)


def install() -> None:
    """Install the guard once per interpreter. Idempotent."""
    global _installed
    if _installed:
        return
    sock_cls = socket.socket
    _originals.update({
        "connect": sock_cls.connect, "connect_ex": sock_cls.connect_ex,
        "sendto": sock_cls.sendto, "sendmsg": getattr(sock_cls, "sendmsg", None),
        "getaddrinfo": socket.getaddrinfo, "gethostbyname": socket.gethostbyname,
        "gethostbyname_ex": socket.gethostbyname_ex, "gethostbyaddr": socket.gethostbyaddr,
    })
    original_connect = _originals["connect"]
    original_connect_ex = _originals["connect_ex"]
    original_sendto = _originals["sendto"]
    original_sendmsg = _originals["sendmsg"]
    original_getaddrinfo = _originals["getaddrinfo"]
    original_gethostbyname = _originals["gethostbyname"]
    original_gethostbyname_ex = _originals["gethostbyname_ex"]
    original_gethostbyaddr = _originals["gethostbyaddr"]

    def connect(self, address):
        _check_address("connect", self.family, address)
        return original_connect(self, address)

    def connect_ex(self, address):
        _check_address("connect_ex", self.family, address)
        return original_connect_ex(self, address)

    def sendto(self, data, *args):
        address = args[-1] if args else None
        _check_address("sendto", self.family, address)
        return original_sendto(self, data, *args)

    def sendmsg(self, buffers, ancdata=(), flags=0, address=None):
        if address is not None:
            _check_address("sendmsg", self.family, address)
        return original_sendmsg(self, buffers, ancdata, flags, *((address,) if address is not None else ()))

    def getaddrinfo(host, *args, **kwargs):
        # Resolving an IP literal performs no DNS traffic; connecting to it is
        # checked separately. Any other non-loopback name would query DNS.
        if not _host_is_local(host) and not _is_ip_literal(host):
            _refuse("getaddrinfo", host)
        return original_getaddrinfo(host, *args, **kwargs)

    def gethostbyname(host):
        if not _host_is_local(host) and not _is_ip_literal(host):
            _refuse("gethostbyname", host)
        return original_gethostbyname(host)

    def gethostbyname_ex(host):
        if not _host_is_local(host) and not _is_ip_literal(host):
            _refuse("gethostbyname_ex", host)
        return original_gethostbyname_ex(host)

    def gethostbyaddr(host):
        if not _host_is_local(host):
            _refuse("gethostbyaddr", host)
        return original_gethostbyaddr(host)

    sock_cls.connect = connect
    sock_cls.connect_ex = connect_ex
    sock_cls.sendto = sendto
    if original_sendmsg is not None:
        sock_cls.sendmsg = sendmsg
    socket.getaddrinfo = getaddrinfo
    socket.gethostbyname = gethostbyname
    socket.gethostbyname_ex = gethostbyname_ex
    socket.gethostbyaddr = gethostbyaddr

    original_popen = _originals["popen"] = subprocess.Popen.__init__

    def popen(self, args, *positional, **options):
        try:
            _check_command(args)
        except ExternalNetworkBlocked:
            self.returncode = 1  # keeps Popen.__del__ quiet about a process that never started
            raise
        original_popen(self, args, *positional, **options)

    subprocess.Popen.__init__ = popen
    _installed = True


def installed() -> bool:
    return _installed
