"""Which DNS servers would learn a name, and one fixed lookup for each name.

A DNS query discloses the name to every configured server that receives it. Those servers are the
recipients, not the target. Where they pass a query on cannot be seen from here.
"""
from __future__ import annotations

import ipaddress
import os
import re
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


def is_network(text: str) -> bool:
    """A range such as 192.0.2.0/24. It is no name, so nobody has to be asked about it."""
    try:
        return "/" in text and bool(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return False


def is_address(name: str) -> bool:
    try:
        ipaddress.ip_address(name.strip("[]").split("%")[0])
        return True
    except ValueError:
        return False


# Inside a cloud computer, these answer every local program, often with access keys for the whole cloud account.
_CLOUD_INTERNAL = tuple(map(ipaddress.ip_network, (
    "169.254.0.0/16", "fe80::/10",       # link-local; 169.254.169.254 at most providers
    "fd00:ec2::/32", "fd20:ce::254/128",  # Amazon and Google over IPv6
    "100.100.100.200/32", "168.63.129.16/32", "192.0.0.192/32")))  # Alibaba, Azure, Oracle
_CLOUD_INTERNAL_NAMES = frozenset(("metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal"))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _address(text: str):
    """An address in any spelling that programs accept, for example ``2852039166`` or ``0xa9.254.169.254``. None for a name."""
    text = text.strip("[]").split("%")[0]
    try:
        found = ipaddress.ip_address(text)
    except ValueError:
        if not re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}", text, re.I):
            return None
        try:
            found = ipaddress.IPv4Address(socket.inet_aton(text))
        except OSError:
            return None
    if found.version == 6:
        return found.ipv4_mapped or found.sixtofour or (ipaddress.IPv4Address(int(found) & 0xFFFFFFFF) if found in _NAT64 else found)
    return found


def cloud_internal(host: str) -> bool:
    """Whether ``host``, a name, an address or a network, belongs to the internal service of a cloud computer. Nothing is looked up."""
    plain = host.strip().casefold().rstrip(".")
    if plain in _CLOUD_INTERNAL_NAMES:
        return True
    if "/" in plain:
        try:
            network = ipaddress.ip_network(plain, strict=False)
        except ValueError:
            return False
        return any(network.version == item.version and network.overlaps(item) for item in _CLOUD_INTERNAL)
    found = _address(plain)
    return found is not None and any(found.version == item.version and found in item for item in _CLOUD_INTERNAL)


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
