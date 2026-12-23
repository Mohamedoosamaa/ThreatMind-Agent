"""Which DNS servers would learn a name, and one fixed lookup for each name.

A DNS query discloses the name to every configured server that receives it. Those servers are the
recipients, not the target. Where they pass a query on cannot be seen from here.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

RESOLV_CONF = Path("/etc/resolv.conf")
# The servers behind the local stub of systemd-resolved.
RESOLVED_UPSTREAM = Path("/run/systemd/resolve/resolv.conf")
UNKNOWN_SERVER = "unknown DNS server"


@dataclass(frozen=True)
class DnsSettings:
    """The configured servers. ``servers`` is empty when the settings could not be read."""
    servers: tuple[str, ...]
    note: str = ""

    @property
    def recipients(self) -> tuple[str, ...]:
        return self.servers or (UNKNOWN_SERVER,)


def _servers(path: Path) -> tuple[str, ...]:
    found = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        words = line.split("#")[0].split(";")[0].split()
        if len(words) > 1 and words[0] == "nameserver":
            try:
                found.append(str(ipaddress.ip_address(words[1].split("%")[0])))
            except ValueError:
                continue
    return tuple(dict.fromkeys(found))


_sample: tuple[tuple[str, ...], int] | None = None


@contextmanager
def sample_servers(address: str, port: int):
    """Use TreatMind's own sample DNS server on this machine. Only the controlled test does this; no setting leads here."""
    global _sample
    if not ipaddress.ip_address(address).is_loopback:
        raise ValueError("a sample server must be on this machine")
    _sample = ((address,), port)
    try:
        yield
    finally:
        _sample = None


def sample_in_use():
    return _sample


def query_addresses() -> tuple[tuple[str, int], ...]:
    """Where a DNS lookup of this process sends its queries."""
    if _sample is not None:
        return tuple((address, _sample[1]) for address in _sample[0])
    try:
        return tuple((address, 53) for address in _servers(RESOLV_CONF))
    except OSError:
        return ()


def dns_settings() -> DnsSettings:
    if _sample is not None:
        return DnsSettings(_sample[0], "TreatMind's own sample server.")
    if sys.platform == "win32":
        return DnsSettings((), "The DNS servers of this system could not be read.")
    try:
        servers = _servers(RESOLV_CONF)
    except OSError:
        return DnsSettings((), "The DNS settings of this machine could not be read.")
    if servers and all(ipaddress.ip_address(item).is_loopback for item in servers):
        try:
            upstream = tuple(item for item in _servers(RESOLVED_UPSTREAM) if not ipaddress.ip_address(item).is_loopback)
        except OSError:
            upstream = ()
        if not upstream:
            return DnsSettings((), "A DNS service on this machine passes queries on to servers that could not be read.")
        return DnsSettings(upstream, "Passed on by the DNS service of this machine.")
    return DnsSettings(servers, "" if servers else "No DNS server is configured.")


def is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name.strip("[]").split("%")[0])
        return True
    except ValueError:
        return False


def _in_hosts_file(name: str) -> bool:
    path = Path(os.environ.get("SystemRoot", r"C:\Windows"), "System32/drivers/etc/hosts") if sys.platform == "win32" else Path("/etc/hosts")
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    wanted = name.casefold().rstrip(".")
    return any(wanted in (word.casefold() for word in line.split("#")[0].split()[1:]) for line in lines)


def needs_dns(name: str) -> bool:
    """Whether looking up ``name`` would ask a DNS server."""
    plain = name.casefold().rstrip(".")
    return bool(plain) and not is_address(plain) and plain != "localhost" and not plain.endswith(".localhost") and not _in_hosts_file(plain)


def resolve(name: str) -> tuple[str, ...]:
    """The addresses of ``name``, as the system finds them. The caller keeps the answer for the whole assessment."""
    if is_address(name):
        return (name.strip("[]"),)
    try:
        found = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ConnectionError(f"The name could not be found ({type(exc).__name__}).") from None
    return tuple(dict.fromkeys(item[4][0].split("%")[0] for item in found))
