"""Read-only capability inspection; never runs a scanner or contacts a target.

Inspection answers *what is installed and configured*. It never reports that a
tool is operational because a package is importable: ``operational_readiness``
stays ``UNKNOWN`` unless an explicitly requested, offline self-test that
exercises the operation's own library path has passed.
"""
from __future__ import annotations

import hashlib
import importlib
import importlib.util
import io
import json
import os
import shutil
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from threading import RLock
from typing import Callable, Mapping

from .dependency_manifest import PACKAGES, PROGRAMS, tool_needs
from .models import (OperationalReadiness, PermissionStatus, ToolAvailability, ToolAvailabilityState,
                     ToolDefinition, VerificationStatus)


# --------------------------------------------------------------------------- self-tests
# Each self-test is offline and uses synthetic, documentation-range data only.
# It returns True on success and raises or returns False on failure.

def _selftest_netaddr() -> bool:
    from netaddr import IPNetwork
    network = IPNetwork("192.0.2.0/24")
    return network.size == 256 and str(network.network) == "192.0.2.0" and network.version == 4


def _selftest_passlib() -> bool:
    from passlib.context import CryptContext
    context = CryptContext(schemes=["pbkdf2_sha256"], default="pbkdf2_sha256", pbkdf2_sha256__rounds=1000)
    synthetic = context.hash("treatmind-synthetic-self-test")
    return context.identify(synthetic) == "pbkdf2_sha256" and context.verify("treatmind-synthetic-self-test", synthetic)


def _selftest_dpkt() -> bool:
    import dpkt
    udp = dpkt.udp.UDP(sport=40000, dport=9, data=b"self-test")
    udp.ulen = len(udp)
    ip = dpkt.ip.IP(src=bytes([192, 0, 2, 1]), dst=bytes([192, 0, 2, 2]), p=dpkt.ip.IP_PROTO_UDP, data=udp)
    ip.len = len(ip)
    frame = dpkt.ethernet.Ethernet(src=b"\x02" * 6, dst=b"\x02" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    stream = io.BytesIO()
    writer = dpkt.pcap.Writer(stream)
    writer.writepkt(bytes(frame), ts=0)
    stream.seek(0)
    packets = list(dpkt.pcap.Reader(stream))
    decoded = dpkt.ethernet.Ethernet(packets[0][1])
    return len(packets) == 1 and isinstance(decoded.data, dpkt.ip.IP) and isinstance(decoded.data.data, dpkt.udp.UDP)


def _selftest_import(module_name: str, attribute: str) -> Callable[[], bool]:
    def check() -> bool:
        module = importlib.import_module(module_name)
        return callable(getattr(module, attribute, None))
    check.__name__ = f"_selftest_import_{module_name.replace('.', '_')}"
    return check


class SelfTestPrerequisiteMissing(RuntimeError):
    """The offline self-test cannot run here (for example no loopback socket).

    Reported as ``SKIPPED_PREREQUISITES``: readiness stays UNKNOWN (unverified),
    never VERIFIED and never VERIFICATION_FAILED.
    """


# Loopback fixtures used by operation-level self-tests. They bind only to
# 127.0.0.1, serve synthetic data, and never resolve or contact external hosts.
_SELFTEST_HEADER = "X-TreatMind-Self-Test"
_SELFTEST_HTML = b"<html><head><title>treatmind-self-test</title></head><body><form method=post></form></body></html>"


class _LoopbackHTTP:
    """Tiny HTTP server: ``/`` redirects (302) to ``/final``, which returns 200 + HTML."""

    def __enter__(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading

        class Handler(BaseHTTPRequestHandler):
            def _respond(self, with_body: bool):
                if self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "/final")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200 if self.path == "/final" else 404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header(_SELFTEST_HEADER, "ok")
                self.send_header("Content-Length", str(len(_SELFTEST_HTML)))
                self.end_headers()
                if with_body:
                    self.wfile.write(_SELFTEST_HTML)

            def do_HEAD(self):
                self._respond(False)

            def do_GET(self):
                self._respond(True)

            def log_message(self, *args):
                return

        try:
            self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        except OSError as exc:
            raise SelfTestPrerequisiteMissing("loopback HTTP server unavailable") from exc
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05},
                                       name="treatmind-selftest-http", daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)
        return False


def _selftest_requests_http() -> bool:
    """HEAD + redirect inspection + GET through ``requests.Session`` (scanner path)."""
    import requests
    with _LoopbackHTTP() as fixture, requests.Session() as session:
        session.trust_env = False  # never route the loopback self-test through a proxy
        head = session.request("HEAD", fixture.base + "/", timeout=3, allow_redirects=False)
        if head.status_code != 302 or head.headers.get("location") != "/final":
            return False
        final = session.request("GET", fixture.base + "/final", timeout=3, allow_redirects=False)
        return final.status_code == 200 and final.headers.get(_SELFTEST_HEADER) == "ok" \
            and b"treatmind-self-test" in final.content


def _selftest_httpx_http() -> bool:
    """HEAD + redirect inspection + GET through ``httpx.Client`` (scanner path)."""
    import httpx
    with _LoopbackHTTP() as fixture, httpx.Client(timeout=httpx.Timeout(3.0), follow_redirects=False,
                                                  trust_env=False) as client:
        head = client.head(fixture.base + "/")
        if head.status_code != 302 or head.headers.get("location") != "/final":
            return False
        final = client.get(fixture.base + "/final")
        return final.status_code == 200 and final.headers.get(_SELFTEST_HEADER) == "ok" \
            and b"treatmind-self-test" in final.content


def _selftest_bs4_html() -> bool:
    """Fetch one loopback page with requests and parse it with BeautifulSoup."""
    import requests
    from bs4 import BeautifulSoup
    with _LoopbackHTTP() as fixture, requests.Session() as session:
        session.trust_env = False
        page = session.get(fixture.base + "/final", timeout=3, allow_redirects=False)
        soup = BeautifulSoup(page.text, "html.parser")
        return page.status_code == 200 and soup.title.string == "treatmind-self-test" \
            and len(soup.find_all("form")) == 1


_DNS_SELFTEST_NAME = "self-test.treatmind.invalid."
_DNS_SELFTEST_ADDRESS = "192.0.2.53"


def _selftest_dns() -> bool:
    """Resolve a synthetic name through ``dns.resolver.Resolver`` against a loopback resolver.

    A one-shot UDP responder on 127.0.0.1 answers with a documentation-range A
    record. The resolver is built with ``configure=False``, so the system
    resolver configuration is never read and no external server is queried.
    """
    import socket
    import threading
    import dns.message
    import dns.rdatatype
    import dns.resolver
    import dns.rrset

    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
    except OSError as exc:
        raise SelfTestPrerequisiteMissing("loopback UDP socket unavailable") from exc
    server.settimeout(3)
    port = server.getsockname()[1]

    def answer():
        try:
            data, peer = server.recvfrom(4096)
            query = dns.message.from_wire(data)
            response = dns.message.make_response(query)
            response.answer.append(dns.rrset.from_text(_DNS_SELFTEST_NAME, 60, "IN", "A", _DNS_SELFTEST_ADDRESS))
            server.sendto(response.to_wire(), peer)
        except Exception:
            pass

    responder = threading.Thread(target=answer, name="treatmind-selftest-dns", daemon=True)
    responder.start()
    try:
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ["127.0.0.1"]
        resolver.port = port
        resolver.timeout = resolver.lifetime = 3
        result = resolver.resolve(_DNS_SELFTEST_NAME, "A", raise_on_no_answer=False)
        addresses = [item.address for item in result]
        return addresses == [_DNS_SELFTEST_ADDRESS]
    finally:
        server.close()
        responder.join(1)


@dataclass(frozen=True)
class AvailabilityProbe:
    """Reviewed, non-secret description of what a tool needs.

    ``privileges`` is ``None`` when no privilege review exists (reported as
    ``PermissionStatus.UNKNOWN``) and ``()`` when the tool was reviewed and
    needs no elevated privilege. ``self_test`` must be offline; set
    ``self_test_covers_operation`` only when it exercises the operation's
    complete library path, not merely an import.
    """
    packages: tuple[str, ...] = ()
    executables: tuple[str, ...] = ()
    configuration: tuple[str, ...] = ()
    credentials: tuple[str, ...] = ()
    privileges: tuple[str, ...] | None = None
    self_test: Callable[[], bool] | None = None
    self_test_covers_operation: bool = False


def _reviewed(tool_id: str, **details) -> AvailabilityProbe:
    """A tool that needs no privilege. What it needs comes from the dependency manifest."""
    needs = tool_needs(tool_id)
    return AvailabilityProbe(needs.modules, needs.programs, needs.configuration, needs.credentials, (), **details)


DEFAULT_PROBES: Mapping[str, AvailabilityProbe] = {
    # Phase 26: DNS and HTTP self-tests exercise the scanners' library paths
    # against loopback fixtures, so these tools can reach VERIFIED offline.
    "dns": _reviewed("dns", self_test=_selftest_dns, self_test_covers_operation=True),
    # tldextract may download the public-suffix list on first use, so no self-test is run.
    "domain": _reviewed("domain"),
    "netaddr": _reviewed("netaddr", self_test=_selftest_netaddr,
                                 self_test_covers_operation=True),
    # Nmap requires both python-nmap (import name ``nmap``) and the external
    # ``nmap`` executable. Presence is prerequisite inspection only; a live
    # target scan is never used as an availability self-test.
    "nmap": _reviewed("nmap"),
    "dpkt": _reviewed("dpkt", self_test=_selftest_dpkt,
                              self_test_covers_operation=True),
    "netifaces": _reviewed("netifaces",
                                   self_test=_selftest_import("netifaces", "interfaces")),
    "requests": _reviewed("requests", self_test=_selftest_requests_http,
                                  self_test_covers_operation=True),
    "httpx": _reviewed("httpx", self_test=_selftest_httpx_http,
                               self_test_covers_operation=True),
    "beautifulsoup4": _reviewed("beautifulsoup4", self_test=_selftest_bs4_html,
                                        self_test_covers_operation=True),
    "passlib": _reviewed("passlib", self_test=_selftest_passlib,
                                 self_test_covers_operation=True),
    "pefile": _reviewed("pefile", self_test=_selftest_import("pefile", "PE")),
}

SUPPORTED_PRIVILEGES = frozenset({"root", "cap_net_raw"})


def locate_program(name: str) -> str | None:
    """Look on PATH, beside the interpreter, and in the program's own environment (``<environment>-checkov``)."""
    found = shutil.which(name)
    if found:
        return found
    folder, suffix = ("Scripts", ".exe") if os.name == "nt" else ("bin", "")
    places = [os.path.join(os.path.dirname(sys.executable), name + suffix)]
    program = PROGRAMS.get(name)
    if program is not None and program.package and PACKAGES[program.package].environment != "main":
        own = os.path.join(f"{sys.prefix}-{PACKAGES[program.package].environment}", folder, name)
        places += [own + suffix, own + ".cmd"] if suffix else [own]
    return next((path for path in places if os.path.isfile(path)), None)


class ToolAvailabilityInspector:
    """Inspect packages, executables, configuration, credentials, and privileges.

    ``cache_ttl_seconds`` defaults to 0 (no caching). When enabled, entries are
    keyed by the definition content, PATH, and *presence* of each relevant
    environment variable, so configuration changes invalidate them. Only
    booleans and names are cached; values are never read into the cache.
    """

    def __init__(self, probes: Mapping[str, AvailabilityProbe] | None = None, *,
                 cache_ttl_seconds: float = 0.0, verification_ttl_seconds: float = 300.0,
                 clock: Callable[[], float] = time.monotonic,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        for name, value in (("cache_ttl_seconds", cache_ttl_seconds),
                            ("verification_ttl_seconds", verification_ttl_seconds)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 86400:
                raise ValueError(f"{name} must be between 0 and 86400 seconds")
        self._probes = dict(probes or DEFAULT_PROBES)
        for probe in self._probes.values():
            for privilege in probe.privileges or ():
                if privilege not in SUPPORTED_PRIVILEGES:
                    raise ValueError(f"unsupported privilege requirement: {privilege!r}")
        self._ttl = float(cache_ttl_seconds)
        self._verification_ttl = float(verification_ttl_seconds)
        self._clock = clock
        self._now = now
        self._lock = RLock()
        self._cache: dict[str, tuple[tuple, float, ToolAvailability]] = {}
        self._verifications: dict[str, tuple[tuple, float, VerificationStatus]] = {}

    @property
    def cache_ttl_seconds(self) -> float:
        return self._ttl

    def probe_for(self, tool_id: str) -> AvailabilityProbe:
        return self._probes.get(tool_id, AvailabilityProbe())

    def invalidate(self, tool_id: str | None = None) -> None:
        """Drop cached inspection and verification results (all tools when None)."""
        with self._lock:
            if tool_id is None:
                self._cache.clear()
                self._verifications.clear()
            else:
                self._cache.pop(tool_id, None)
                self._verifications.pop(tool_id, None)

    def inspect(self, definition: ToolDefinition, *, verify: bool = False) -> ToolAvailability:
        if not isinstance(verify, bool):
            raise TypeError("verify must be a boolean")
        probe = self.probe_for(definition.tool_id)
        key = self._cache_key(definition, probe)
        now = self._clock()
        with self._lock:
            if verify:
                self._cache.pop(definition.tool_id, None)
            elif self._ttl > 0:
                cached = self._cache.get(definition.tool_id)
                if cached is not None and cached[0] == key and now - cached[1] < self._ttl:
                    return cached[2]
        result = self._inspect(definition, probe, key, verify)
        if self._ttl > 0:
            with self._lock:
                self._cache[definition.tool_id] = (key, self._clock(), result)
        return result

    def _inspect(self, definition: ToolDefinition, probe: AvailabilityProbe, key: tuple, verify: bool) -> ToolAvailability:
        package_names = probe.packages or definition.required_dependencies
        packages = tuple((name, self._package_available(name)) for name in package_names)
        executables = tuple((name, self._executable_available(name)) for name in probe.executables)
        # Only report whether configured. Values and secret material are never returned.
        config_names = tuple(dict.fromkeys((*definition.required_configuration, *probe.configuration)))
        configuration = tuple((name, bool(os.environ.get(name))) for name in config_names)
        credentials = tuple((name, bool(os.environ.get(name))) for name in probe.credentials)
        privileges = tuple((name, self._privilege_held(name)) for name in (probe.privileges or ()))
        if probe.privileges is None:
            permissions = PermissionStatus.UNKNOWN
        elif not probe.privileges:
            permissions = PermissionStatus.NOT_REQUIRED
        elif all(held for _, held in privileges):
            permissions = PermissionStatus.AVAILABLE
        else:
            permissions = PermissionStatus.REQUIRES_PERMISSION

        state = ToolAvailabilityState.AVAILABLE
        reason = "Dependencies and declared configuration are present; operational readiness remains unverified."
        if any(not present for _, present in packages):
            state = ToolAvailabilityState.NOT_INSTALLED
            reason = "One or more required Python packages are not installed."
        elif any(not present for _, present in executables):
            state = ToolAvailabilityState.REQUIRES_EXTERNAL_EXECUTABLE
            reason = "One or more required external executables are unavailable."
        elif any(not present for _, present in configuration):
            state = ToolAvailabilityState.REQUIRES_CONFIGURATION
            reason = "One or more required configuration values are missing."
        elif any(not present for _, present in credentials):
            state = ToolAvailabilityState.REQUIRES_CREDENTIALS
            reason = "One or more required credentials are missing."
        elif permissions is PermissionStatus.REQUIRES_PERMISSION:
            state = ToolAvailabilityState.REQUIRES_PERMISSION
            reason = "The current process does not hold a required privilege."

        verification = self._verification(definition.tool_id, probe, key, state, verify)
        readiness = OperationalReadiness.UNKNOWN
        if verification is VerificationStatus.OPERATION_SELF_TEST_PASSED:
            readiness = OperationalReadiness.VERIFIED
            reason = "Prerequisites are present and an offline self-test of the operation path passed."
        elif verification is VerificationStatus.SELF_TEST_FAILED:
            readiness = OperationalReadiness.VERIFICATION_FAILED
            reason = "Prerequisites are present but the offline self-test failed."
        elif verification is VerificationStatus.LIBRARY_SELF_TEST_PASSED:
            reason = ("Prerequisites are present and the library self-test passed; the operation itself "
                      "requires a live authorized target and remains unverified.")
        return ToolAvailability(definition.tool_id, state, packages, executables, configuration, credentials,
                                permissions, readiness, reason, privileges, verification, self._now())

    def _verification(self, tool_id, probe, key, state, verify) -> VerificationStatus:
        now = self._clock()
        if not verify:
            with self._lock:
                remembered = self._verifications.get(tool_id)
            if (remembered is not None and remembered[0] == key and now - remembered[1] < self._verification_ttl
                    and state is ToolAvailabilityState.AVAILABLE):
                return remembered[2]
            return VerificationStatus.NOT_PERFORMED
        if probe.self_test is None:
            status = VerificationStatus.NOT_AVAILABLE
        elif state is not ToolAvailabilityState.AVAILABLE:
            status = VerificationStatus.SKIPPED_PREREQUISITES
        else:
            try:
                passed = probe.self_test() is True
                missing_prerequisite = False
            except SelfTestPrerequisiteMissing:
                passed, missing_prerequisite = False, True
            except Exception:
                passed, missing_prerequisite = False, False
            if missing_prerequisite:
                status = VerificationStatus.SKIPPED_PREREQUISITES
            elif not passed:
                status = VerificationStatus.SELF_TEST_FAILED
            elif probe.self_test_covers_operation:
                status = VerificationStatus.OPERATION_SELF_TEST_PASSED
            else:
                status = VerificationStatus.LIBRARY_SELF_TEST_PASSED
        with self._lock:
            self._verifications[tool_id] = (key, now, status)
        return status

    def _cache_key(self, definition: ToolDefinition, probe: AvailabilityProbe) -> tuple:
        names = tuple(dict.fromkeys((*definition.required_configuration, *probe.configuration, *probe.credentials)))
        content = json.dumps(definition.to_dict(), sort_keys=True, separators=(",", ":"))
        path_digest = hashlib.sha256(os.environ.get("PATH", "").encode("utf-8", "replace")).hexdigest()
        # sys.path decides which packages import; a change (new venv, PYTHONPATH)
        # invalidates cached package availability.
        import_digest = hashlib.sha256("\0".join(sys.path).encode("utf-8", "replace")).hexdigest()
        return (hashlib.sha256(content.encode("utf-8")).hexdigest(), path_digest, import_digest,
                tuple((name, bool(os.environ.get(name))) for name in names))

    @staticmethod
    def _package_available(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is not None
        except (ImportError, ValueError):
            return False

    @staticmethod
    def _executable_available(name: str) -> bool:
        return locate_program(name) is not None

    @staticmethod
    def _privilege_held(name: str) -> bool:
        """Non-invasive privilege check; never attempts a privileged operation."""
        geteuid = getattr(os, "geteuid", None)
        if geteuid is not None and geteuid() == 0:
            return True
        if name == "cap_net_raw" and sys.platform.startswith("linux"):
            try:
                with open("/proc/self/status", "r", encoding="ascii") as status:
                    for line in status:
                        if line.startswith("CapEff:"):
                            return bool(int(line.split()[1], 16) & (1 << 13))
            except (OSError, ValueError, IndexError):
                return False
        return False
