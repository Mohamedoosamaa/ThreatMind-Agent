"""Controlled operational verification of the registered tools.

A tool is VERIFIED only after its real scanner ran through ``EngineAdapter`` --
the same policy, scope, and deadline path an assessment uses -- and returned the
result expected for a known input. Importing a package or passing a unit test
never counts. Cases that contact an external service run only with
``allow_external``.
"""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from ..core import name_resolution
from ..core.result import ExecutionStatus, ToolExecution
from ..core.tool_environment import for_installer, for_tool
from ..registry.dependency_manifest import PROGRAMS
from ..registry.platform_catalog import build_platform_tool_registry, tool_profile
from ..targets import (APITarget, ArtifactTarget, AuthenticationTarget, BinaryTarget, CaptureTarget, CertificateTarget,
                       ConfigTarget, DirectoryTarget, DockerTarget, DomainTarget, HostTarget, InterfaceTarget,
                       IPAddressTarget, LogTarget, ManifestTarget, MemoryTarget, NetworkTarget, WebTarget)
from . import fixtures

VERIFIED, FAILED, SKIPPED = "VERIFIED", "FAILED", "SKIPPED"


class CaseUnavailable(RuntimeError):
    """This host cannot provide the input the case needs. It is reported as skipped, not failed."""


@dataclass(frozen=True)
class VerificationResult:
    tool_id: str
    operation_id: str
    outcome: str                 # VERIFIED | FAILED | SKIPPED
    reason: str
    expected: str = ""
    environment: str = ""
    version: str | None = None
    execution_status: str | None = None
    message: str = ""
    finding_titles: tuple[str, ...] = ()
    evidence_sha256: str | None = None
    duration_seconds: float = 0.0
    started_at: str = ""
    finished_at: str = ""
    build: str = ""              # exact kernel or system build; a new one within the same series does not end the proof
    runtime: str = ""            # readable form of where it ran; ``environment`` is the exact fingerprint
    needs: Mapping[str, Any] = field(default_factory=dict)  # the open question when the run was left out

    def to_dict(self) -> dict[str, Any]:
        return {**self.__dict__, "finding_titles": list(self.finding_titles)}


@dataclass(frozen=True)
class VerificationCase:
    expected: str
    prepare: Callable[["CaseContext"], Any]
    check: Callable[[ToolExecution], bool]
    external: bool = False
    # Environment values come from fixtures unless the operator must supply a live service.
    environment: Mapping[str, str] = field(default_factory=dict)


class CaseContext:
    def __init__(self, directory: Path, stack: ExitStack):
        self.directory = directory
        self.stack = stack
        self.environment: dict[str, str] = {}
        self.own_services: tuple[str, ...] = ()  # sample services that the case started itself
        self.own_page = False  # whether the target is TreatMind's own sample server

    def write(self, name: str, text: str) -> str:
        path = self.directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return str(path)

    def http(self) -> str:
        self.own_page = True
        return self.stack.enter_context(fixtures.http_service())

    def process(self, arguments: list[str], port: int | None = None) -> subprocess.Popen:
        child = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env=for_installer())

        def stop():
            child.terminate()
            try:
                child.wait(5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(5)
        self.stack.callback(stop)
        if port is not None:
            fixtures.wait_for_port(port)
        return child


# --------------------------------------------------------------------------- helpers
def _titles(execution: ToolExecution) -> str:
    return " | ".join(finding.title for finding in execution.findings)


def _finds(text: str):
    return lambda execution: text.casefold() in _titles(execution).casefold()


def _detail(key: str, predicate: Callable[[Any], bool]):
    return lambda execution: key in execution.details and bool(predicate(execution.details[key]))


def _completed(_: ToolExecution) -> bool:
    return True


def _capture(context):
    path = str(fixtures.write_capture(context.directory / "capture.pcap"))
    return CaptureTarget(path, "pcap", [path])


def _elf(context):
    path = str(fixtures.write_elf(context.directory / "sample.elf"))
    return BinaryTarget(path, "binary", [path])


def _pe(context):
    path = str(fixtures.write_pe(context.directory / "sample.exe"))
    return BinaryTarget(path, "binary", [path])


def _file(kind, name, text):
    def prepare(context):
        path = context.write(name, text)
        return kind(path, kind.target_type, [path])
    return prepare


def _web(context):
    return WebTarget(context.http() + "/", "web", ["127.0.0.1"])


def _auth(_):
    return AuthenticationTarget("verification", "auth", ["verification"])


def _public_ip(_):
    return IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"])


def _sample_domain(context):
    from ..core.isolation import default_start_method
    if default_start_method() != "fork":
        # A newly started process would not know the sample server and would ask the real DNS server of this machine.
        raise CaseUnavailable("The sample DNS server can be used only on Linux and similar systems.")
    port = context.stack.enter_context(fixtures.dns_service())
    context.stack.enter_context(name_resolution.sample_servers("127.0.0.1", port))
    context.own_services = ("127.0.0.1",)
    return DomainTarget("sample.example", "domain", ["sample.example"])


def _public_domain(_):
    return DomainTarget("example.com", "domain", ["example.com"])


# --------------------------------------------------------------------------- cases needing more setup
def _nmap(context):
    port = urlsplit(context.http()).port
    target = NetworkTarget("127.0.0.1", "network", ["127.0.0.1"])
    target.scanner_options["nmap"] = {"profile": "custom", "ports": str(port), "timeout": 60, "host_timeout": 30}
    return target


def _api(context):
    base = context.http()
    return APITarget(base + "/openapi.json", "api", ["127.0.0.1"], base_url=base)


def _mitmproxy(context):
    program = _program("mitmdump")
    base, port = context.http(), fixtures.free_port()
    context.process([program, "--listen-host", "127.0.0.1", "-p", str(port), "--set", f"confdir={context.directory}", "-q"], port)
    context.environment["TREATMIND_MITMPROXY_URL"] = f"http://127.0.0.1:{port}"
    return WebTarget(base + "/", "web", ["127.0.0.1"])


def _program(name: str) -> str:
    from ..scanners.blue_team.base import find_program
    found = find_program(name)
    if found is None:
        raise CaseUnavailable(f"The '{name}' program is needed to run this case.")
    return found


_SMB_SERVER = """
import sys
from impacket.smbserver import SimpleSMBServer
server = SimpleSMBServer(listenAddress='127.0.0.1', listenPort=int(sys.argv[1]))
server.setSMB2Support(True)
server.start()
"""


def _smb(context):
    port = fixtures.free_port()
    context.process([sys.executable, "-c", _SMB_SERVER, str(port)], port)
    context.environment["TREATMIND_SMB_PORT"] = str(port)
    return NetworkTarget("127.0.0.1", "network", ["127.0.0.1"], available_services=["smb"])


def _ldap(context):
    url = os.getenv("TREATMIND_LDAP_URL")
    if not url:
        raise CaseUnavailable("Set TREATMIND_LDAP_URL to a test directory server to verify this tool.")
    host = urlsplit(url).hostname or ""
    return NetworkTarget(host, "network", [host])


def _docker(context):
    name = os.getenv("TREATMIND_VERIFY_CONTAINER")
    if not name:
        raise CaseUnavailable("Set TREATMIND_VERIFY_CONTAINER to the name of a local test container to verify this tool.")
    return DockerTarget(name, "docker", [name])


def _frida(context):
    if os.name != "posix":
        raise CaseUnavailable("This case starts a POSIX 'sleep' process.")
    context.process([_program("sleep"), "120"])
    time.sleep(0.3)
    context.environment.update(TREATMIND_FRIDA_ISOLATED="1", TREATMIND_FRIDA_PROCESS="sleep")
    return _elf(context)


def _jwt(prefix):
    def prepare(context):
        import jwt
        key = "verification-" + os.urandom(24).hex()
        context.environment[f"TREATMIND_{prefix}_KEY"] = key
        context.environment[f"TREATMIND_{prefix}_TOKEN"] = jwt.encode({"exp": int(time.time()) + 600, "sub": "verification"}, key, algorithm="HS256")
        return _auth(context)
    return prepare


def _disguised(context):
    path = str(fixtures.write_elf(context.directory / "invoice.pdf"))
    return ArtifactTarget(path, "artifact", [path])


def _indicators(context):
    context.environment["TREATMIND_IOC_FEED"] = context.write("feed.json", fixtures.STIX_FEED)
    return _file(LogTarget, "auth.log", fixtures.AUTH_LOG)(context)


def _integrity(context):
    from ..scanners.blue_team.forensics import build_manifest
    root = context.directory / "watched"
    context.write("watched/settings.conf", "mode=approved\n")
    baseline, _ = build_manifest(root)
    context.environment["TREATMIND_INTEGRITY_BASELINE"] = context.write("baseline.json", json.dumps({"files": baseline}))
    context.write("watched/settings.conf", "mode=changed\n")
    return DirectoryTarget(str(root), "directory", [str(root)])


def _infrastructure_code(context):
    context.write("iac/Dockerfile", fixtures.DOCKERFILE)
    root = str(context.directory / "iac")
    return DirectoryTarget(root, "directory", [root])


def _certificate(context):
    path = str(fixtures.write_certificate(context.directory / "certificate.pem"))
    return CertificateTarget(path, "certificate", [path])


def _memory(context):
    path = str(fixtures.write_memory_image(context.directory / "memory.raw"))
    return MemoryTarget(path, "memory", [path])


def _interface(context):
    import netifaces
    names = netifaces.interfaces()
    if not names:
        raise CaseUnavailable("No network interface is present.")
    return InterfaceTarget(names[0], "interface", [names[0]], network_interface=names[0])


def _host(_):
    return HostTarget("localhost", "host", ["localhost"])


_LIVE = "The configured service answers a read-only lookup."
_HTTP = "The loopback page is retrieved and its missing security headers are reported."

CASES: Mapping[str, VerificationCase] = {
    "dns": VerificationCase("example.com resolves through the host's configured resolver.", _public_domain, _finds("DNS records discovered"), external=True),
    "whois": VerificationCase("Registration data for example.com is returned.", _public_domain, _detail("registrar", bool), external=True),
    "ipwhois": VerificationCase("RDAP data for 8.8.8.8 is returned.", _public_ip, _detail("asn", bool), external=True),
    "domain": VerificationCase("www.example.com is split into its registered domain and subdomain.",
                               lambda _: DomainTarget("www.example.com", "domain", ["www.example.com"]),
                               _detail("registered_domain", lambda v: v == "example.com")),
    "shodan": VerificationCase(_LIVE, _public_ip, _completed, external=True),
    "censys": VerificationCase(_LIVE, _public_ip, _completed, external=True),
    "nmap": VerificationCase("The loopback web server's port is reported open.", _nmap, _finds("open")),
    "scapy": VerificationCase("The SYN scan in the capture is flagged.", _capture, _finds("SYN")),
    "pyshark": VerificationCase("All 36 packets are dissected and HTTP is recognized.", _capture,
                                lambda e: e.details.get("packet_count") == 36 and "HTTP" in e.details.get("protocol_counts", {})),
    "dpkt": VerificationCase("All 36 packets are parsed as TCP.", _capture,
                             _detail("protocol_counts", lambda v: v.get("TCP") == 36)),
    "netaddr": VerificationCase("192.0.2.0/24 is analyzed.", lambda _: NetworkTarget("192.0.2.0/24", "network", ["192.0.2.0/24"]),
                                _detail("size", lambda v: v == 256)),
    "netifaces": VerificationCase("A local interface is described.", _interface, lambda e: bool(e.details)),
    "requests": VerificationCase(_HTTP, _web, _finds("header")),
    "httpx": VerificationCase(_HTTP, _web, _finds("header")),
    "aiohttp": VerificationCase(_HTTP, _web, _finds("header")),
    "beautifulsoup4": VerificationCase("The loopback page's title and form are parsed.", _web,
                                       _detail("html", lambda v: v.get("title") == "TreatMind verification page" and len(v.get("forms", [])) == 1)),
    "selenium": VerificationCase("Headless Chrome loads the loopback page.", _web, _detail("title", lambda v: v == "TreatMind verification page")),
    "playwright": VerificationCase("Headless Chromium loads the loopback page.", _web, _detail("title", lambda v: v == "TreatMind verification page")),
    "wafw00f": VerificationCase("The loopback site is probed and no firewall is reported.", _web,
                                _detail("evidence", lambda v: v.get("detected") is False)),
    "mitmproxy": VerificationCase("The loopback page is retrieved through a local mitmdump.", _mitmproxy, _finds("header")),
    "schemathesis": VerificationCase("A schema-derived request to the loopback API succeeds.", _api,
                                     _detail("tests", lambda v: any(item.get("status_code") == 200 for item in v))),
    "impacket": VerificationCase("A loopback SMB server completes a negotiation.", _smb, lambda e: "negotiation completed" in e.message),
    "ldap3": VerificationCase("The configured directory server accepts a connection.", _ldap, _completed),
    "docker": VerificationCase("The named test container is inspected.", _docker, _detail("container", lambda v: bool(v.get("id")))),
    "passlib": VerificationCase("A synthetic hash is identified and verified.", _auth, _detail("verification_succeeded", bool)),
    "bcrypt": VerificationCase("A synthetic hash is generated and verified.", _auth, _detail("verification_succeeded", bool)),
    "argon2-cffi": VerificationCase("A synthetic Argon2id hash is analyzed.", _auth, _detail("variant", lambda v: v == "ID")),
    "pyjwt": VerificationCase("A freshly signed token validates without findings.", _jwt("JWT"), lambda e: not e.findings),
    "python-jose": VerificationCase("A freshly signed token validates without findings.", _jwt("JOSE"), lambda e: not e.findings),
    "pefile": VerificationCase("The sample PE is identified as x86_64.", _pe, _detail("architecture", lambda v: v == "x86_64")),
    "lief": VerificationCase("The sample ELF's .text section is found.", _elf,
                             _detail("sections", lambda v: any(item["name"] == ".text" for item in v))),
    "capstone": VerificationCase("The sample's first instruction decodes as push.", _elf,
                                 _detail("instructions", lambda v: v and v[0]["mnemonic"] == "push")),
    "keystone": VerificationCase("'nop' encodes to 90.", _elf, _detail("encoding_hex", lambda v: v == "90"),
                                 environment={"TREATMIND_ASSEMBLY": "nop"}),
    "ropper": VerificationCase("Gadgets are found in the sample ELF.", _elf, _detail("gadget_count", lambda v: v > 0)),
    "pwntools": VerificationCase("The sample ELF's symbol is read.", _elf,
                                 _detail("symbols", lambda v: any(item["name"] == "verification_entry" for item in v))),
    "angr": VerificationCase("A control-flow graph is recovered from the sample ELF.", _elf, _detail("cfg_node_count", lambda v: v > 0)),
    "frida": VerificationCase("A test process started for this case is found.", _frida, _detail("authorized_processes", bool)),
    "unicorn": VerificationCase("Emulating 'mov eax, 7' leaves 7 in the register.", _elf,
                                _detail("registers", lambda v: v.get("ax") == 7), environment={"TREATMIND_UNICORN_CODE_HEX": "b80700000090"}),
    "construct": VerificationCase("The sample ELF's header is parsed.", _elf,
                                  _detail("header", lambda v: v.get("magic_hex") == "7f454c46")),
    "yara": VerificationCase("The harmless EICAR test string is matched.", _file(ArtifactTarget, "sample.txt", fixtures.EICAR), _finds("EICAR")),
    "yara-x": VerificationCase("The harmless EICAR test string is matched.", _file(ArtifactTarget, "sample.txt", fixtures.EICAR), _finds("EICAR")),
    "file-triage": VerificationCase("An executable named like a document is flagged.", _disguised, _finds("disguised")),
    "oletools": VerificationCase("An automatic macro is found in the sample source.", _file(ArtifactTarget, "macro.bas", fixtures.MACRO_SOURCE), _finds("VBA macros")),
    "ioc-match": VerificationCase("The feed's address is found in the sample log.", _indicators, _finds("Known indicator")),
    "virustotal": VerificationCase(_LIVE, _file(ArtifactTarget, "sample.txt", fixtures.EICAR), _detail("known", bool), external=True),
    "abuseipdb": VerificationCase(_LIVE, _public_ip, _completed, external=True),
    "misp": VerificationCase(_LIVE, _public_ip, _completed, external=True),
    "elasticsearch": VerificationCase(_LIVE, _public_ip, _completed, external=True),
    "splunk": VerificationCase(_LIVE, _public_ip, _completed, external=True),
    "sigma": VerificationCase("The encoded PowerShell and log-cleared events match.", _file(LogTarget, "events.jsonl", fixtures.WINDOWS_EVENTS),
                              _detail("matches", lambda v: len(v) == 2)),
    "log-analysis": VerificationCase("The brute-force login is detected.", _file(LogTarget, "auth.log", fixtures.AUTH_LOG), _finds("after repeated failures")),
    "suricata": VerificationCase("The path-traversal request raises an alert.", _capture, _finds("path traversal")),
    "capture-anomaly": VerificationCase("The port scan and the beacon are detected.", _capture,
                                        lambda e: "port scan" in _titles(e) and "Beacon" in _titles(e)),
    "volatility3": VerificationCase("The kernel banner is located in the synthetic image.", _memory,
                                    _detail("plugins", lambda v: v.get("banners.Banners", {}).get("row_count", 0) > 0)),
    "file-integrity": VerificationCase("The changed file is reported.", _integrity, _finds("modified")),
    "host-monitor": VerificationCase("This host's processes are listed.", _host, _detail("process_count", lambda v: v > 0)),
    "cloudtrail": VerificationCase("The StopLogging call is detected.", _file(LogTarget, "trail.json", fixtures.CLOUDTRAIL), _finds("logging stopped")),
    "checkov": VerificationCase("The unpinned base image is reported.", _infrastructure_code, _finds("CKV_DOCKER_7")),
    "config-audit": VerificationCase("Root SSH login is reported.", _file(ConfigTarget, "sshd_config", fixtures.SSHD_CONFIG), _finds("root password login")),
    "lynis": VerificationCase("A hardening index is calculated for this host.", _host, _detail("hardening_index", lambda v: isinstance(v, int))),
    "pip-audit": VerificationCase("Advisories for jinja2 2.4.1 are found.", _file(ManifestTarget, "requirements.txt", "jinja2==2.4.1\n"),
                                  _finds("jinja2"), external=True),
    "x509-audit": VerificationCase("The expired certificate is reported.", _certificate, _finds("expired")),
}


# --------------------------------------------------------------------------- environment identity
def tool_version(tool_id: str) -> str | None:
    """The installed version, read from package metadata or the program itself."""
    profile = tool_profile(tool_id)
    if profile is None:
        return None
    if profile.integration == "built_in":
        try:
            return importlib.metadata.version("treatmind-security-engine")
        except importlib.metadata.PackageNotFoundError:
            return None
    if profile.integration == "executable":
        # The program does the work, so its version is the one that matters.
        return next(iter(program_versions(tool_id).values()), None)
    if profile.distribution:
        try:
            return importlib.metadata.version(profile.distribution)
        except importlib.metadata.PackageNotFoundError:
            return None
    return None


_VERSION_ARGUMENTS = {"nmap": ("--version",), "tshark": ("--version",), "suricata": ("-V",), "lynis": ("show", "version"),
                      "docker": ("--version",)}
_START_LIMITED = ("import importlib.util as u,os,sys;s=u.spec_from_file_location('kernel_limit',sys.argv[1]);m=u.module_from_spec(s);"
                  "s.loader.exec_module(m);m.apply();os.execv(sys.argv[2],sys.argv[2:])")
_VERSION_NUMBER = re.compile(r"\d+(?:\.\d+)+")


@lru_cache(maxsize=64)
def _program_version(path: str, name: str, modified: int) -> str | None:
    """Ask a reviewed program for its version, without network where the kernel can refuse it. Cached until the file changes."""
    from ..core import kernel_limit
    command = [path, *_VERSION_ARGUMENTS[name]]
    if kernel_limit.status()[0]:
        command = [sys.executable, "-I", "-c", _START_LIMITED, kernel_limit.__file__, *command]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
                                   env=for_tool(name, network=False))
    except (OSError, subprocess.SubprocessError):
        return None
    found = _VERSION_NUMBER.search(completed.stdout + completed.stderr)
    return found.group() if found else None


def _program_environment(path: str) -> Path | None:
    """The virtual environment of a Python program, read from its first line."""
    try:
        with open(path, "rb") as stream:
            first = stream.readline(400)
        interpreter = Path(first[2:].decode("utf-8").strip().split(" ")[0]) if first.startswith(b"#!") else Path(path)
    except (OSError, UnicodeDecodeError):
        return None
    folder = interpreter.parent.parent
    return folder if (folder / "pyvenv.cfg").is_file() else None


def _packaged_version(path: str, package: str) -> str | None:
    """The version of a program that comes from a Python package, read from files. ``checkov --version`` would contact pypi.org."""
    folder = _program_environment(path)
    places = [str(item) for item in (*folder.glob("lib/python*/site-packages"), folder / "Lib" / "site-packages")] if folder else sys.path
    found = next(iter(importlib.metadata.distributions(name=package, path=places)), None)
    return found.version if found else None


def program_versions(tool_id: str) -> dict[str, str]:
    """Versions of the external programs a tool runs."""
    from ..scanners.blue_team.base import find_program
    profile = tool_profile(tool_id)
    versions = {}
    for name in (profile.executables if profile else ()):
        found, package = find_program(name), PROGRAMS[name].package if name in PROGRAMS else ""
        if not found:
            continue
        version = _packaged_version(found, package) if package else (
            _program_version(found, name, os.stat(found).st_mtime_ns) if name in _VERSION_ARGUMENTS else None)
        if version:
            versions[name] = version
    return versions


def _package_version(profile) -> str | None:
    try:
        return importlib.metadata.version(profile.distribution) if profile and profile.distribution else None
    except importlib.metadata.PackageNotFoundError:
        return None


@lru_cache(maxsize=1)
def _scanner_digests() -> dict[str, str]:
    """Digest of each scanner's source file. Loaded code cannot change while this process runs."""
    from ..engine import build_default_plugin_manager
    digests = {}
    for name, scanner in build_default_plugin_manager()._plugins.items():
        source = getattr(sys.modules.get(scanner.__module__), "__file__", None)
        digests[name] = hashlib.sha256(Path(source).read_bytes()).hexdigest() if source else ""
    return digests


# Chosen with ``sample_dns``: the same tool against a DNS server that the test starts on this machine.
SAMPLE_DNS_CASE = VerificationCase("sample.example resolves to 192.0.2.10 through a sample DNS server on this machine.", _sample_domain,
                                   lambda item: _finds("DNS records discovered")(item) and "192.0.2.10" in str(item.findings[0].evidence))


def system_identity() -> dict[str, str]:
    """What has to stay the same on the system for a proof to stay valid: its release and the kernel series, not every build."""
    release = platform.release()
    if sys.platform == "win32":
        edition, series = f"{platform.win32_edition()} {release}", platform.version()  # 10.0.26100: the feature release
    else:
        try:
            found = platform.freedesktop_os_release()
            edition = f"{found.get('ID', '')} {found.get('VERSION_ID', '')}".strip()
        except (OSError, AttributeError):
            edition = platform.mac_ver()[0]
        series = ".".join(re.findall(r"\d+", release)[:2])
    return {"system": platform.system(), "machine": platform.machine(), "c_library": " ".join(platform.libc_ver()), "release": edition, "series": series}


def system_build() -> str:
    return f"{platform.release()} {platform.version()}".strip()


def program_python(tool_id: str) -> str | None:
    """The Python version of an outside program that brings its own environment, such as Checkov."""
    from ..scanners.blue_team.base import find_program
    profile = tool_profile(tool_id)
    for name in (profile.executables if profile else ()):
        found = find_program(name)
        if not found:
            continue
        folder = _program_environment(found)
        if folder is None:
            continue
        text = (folder / "pyvenv.cfg").read_text(encoding="utf-8")
        version = re.search(r"(?m)^version(?:_info)?\s*=\s*(\d+\.\d+(?:\.\d+)?)", text)
        if version:
            return version.group(1)
    return None


def environment_fingerprint(tool_id: str) -> str:
    """Identify what a verification result depends on, so that a changed setup is not reported as verified."""
    from ..scanners.blue_team.base import find_program
    profile = tool_profile(tool_id)
    programs = {}
    for name in (profile.executables if profile else ()):
        found = find_program(name)
        if found:
            info = os.stat(found)
            programs[name] = [os.path.realpath(found), info.st_size, info.st_mtime_ns]
    identity = {"python": sys.version, "system": system_identity(), "executable": sys.prefix, "version": _package_version(profile),
                "programs": programs, "scanner": _scanner_digests().get(tool_id)}
    return "sha256:" + hashlib.sha256(json.dumps(identity, sort_keys=True).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- execution
@contextmanager
def _environment(values: Mapping[str, str]):
    saved = {name: os.environ.get(name) for name in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def verify_tool(tool_id: str, *, allow_external: bool = False, authorization=None, audit=None, sample_dns: bool = False) -> VerificationResult:
    """Run one controlled case. Call this from a dedicated process: it sets environment variables.

    The same operation rules apply as for an assessment. ``authorization`` and ``audit`` are the ones of ``policy``.
    An approval that names the operation also acknowledges the request risk for TreatMind's own sample page.
    """
    from ..core.isolation import ScannerDeadline, isolation_available
    from ..engine import SecurityEngine
    from ..policy.approvals import Authorization
    registry = build_platform_tool_registry()
    definition = registry.get(tool_id)
    operation = definition.supported_operation_ids[0]
    case = SAMPLE_DNS_CASE if sample_dns and tool_id == "dns" else CASES.get(tool_id)
    base = {"tool_id": tool_id, "operation_id": operation, "environment": environment_fingerprint(tool_id),
            "version": tool_version(tool_id), "started_at": _now(),
            "build": system_build(), "runtime": f"Python {program_python(tool_id) or platform.python_version()} on {platform.system()}", "expected": case.expected if case else ""}

    def result(outcome, reason, **values):
        return VerificationResult(outcome=outcome, reason=reason, finished_at=_now(), **{**base, **values})

    if case is None:
        return result(SKIPPED, "No controlled verification case exists for this tool.")
    if case.external and not allow_external:
        return result(SKIPPED, "This case contacts an external service. Run it with external checks allowed.")
    missing = registry.availability(tool_id).missing_requirements
    absent = [*missing["python_packages"], *missing["external_executables"]]
    if absent:
        return result(SKIPPED, "Not installed: " + ", ".join(absent) + ".")
    began = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="treatmind-verify-") as directory, ExitStack() as stack:
        context = CaseContext(Path(directory).resolve(), stack)
        try:
            target = case.prepare(context)
        except CaseUnavailable as exc:
            return result(SKIPPED, str(exc))
        except Exception as exc:
            return result(FAILED, f"The verification input could not be prepared ({type(exc).__name__}).")
        with _environment({**case.environment, **context.environment}):
            unset = registry.availability(tool_id).missing_requirements
            if unset["configuration"] or unset["credentials"]:
                return result(SKIPPED, "Requires configuration: " + ", ".join((*unset["configuration"], *unset["credentials"])) + ".")
            authorization = authorization or Authorization(actor="verification")
            if authorization.approval_source(f"{tool_id}.{operation}", "") and context.own_page:
                authorization.acknowledged |= {target.identifier}
            authorization.own_services |= set(context.own_services)
            deadlines = {tool_id: ScannerDeadline(float(definition.default_timeout_seconds))} if isolation_available() else None
            try:
                assessment = SecurityEngine().run_assessment(target, scanners=(tool_id,), deadlines=deadlines, authorization=authorization,
                                                             audit=audit, entry_point="verification")
            except Exception as exc:
                return result(FAILED, f"The execution path rejected the case ({type(exc).__name__}: {str(exc)[:200]}).",
                              duration_seconds=round(time.perf_counter() - began, 3))
    execution = next((item for item in assessment.executions if item.tool == tool_id), None)
    if execution is None:
        return result(FAILED, "The engine returned no result for the tool.")
    canonical = json.dumps({"status": execution.status.value, "message": execution.message, "details": execution.details,
                            "findings": [[item.title, item.severity.value] for item in execution.findings]}, sort_keys=True, default=str)
    values = {"execution_status": execution.status.value, "message": execution.message[:500],
              "finding_titles": tuple(dict.fromkeys(item.title for item in execution.findings))[:10],
              "evidence_sha256": "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
              "duration_seconds": round(time.perf_counter() - began, 3)}
    if execution.status is ExecutionStatus.SKIPPED and execution.details.get("left_out"):
        preview = execution.details.get("preview") or {}
        options = [f"--approve {tool_id}.{operation}", *(f"--consent {name}" for name in preview.get("missing_consents") or ())]
        hint = f" Allow this test with: {' '.join(options)}" if execution.details["left_out"].endswith("_required") else ""
        return result(SKIPPED, execution.message[:500] + hint, execution_status="SKIPPED",
                      needs={"code": execution.details["left_out"], "operation": f"{tool_id}.{operation}",
                             "consents": list(preview.get("missing_consents") or ()), "questions": execution.details.get("questions", {})})
    if execution.status is not ExecutionStatus.COMPLETED:
        outcome = SKIPPED if execution.status in (ExecutionStatus.NOT_INSTALLED, ExecutionStatus.NOT_SUPPORTED,
                                                  ExecutionStatus.REQUIRES_CONFIGURATION) else FAILED
        return result(outcome, f"The tool returned {execution.status.value}: {execution.message[:300]}", **values)
    try:
        matched = case.check(execution)
    except Exception:
        matched = False
    if not matched:
        return result(FAILED, "The tool ran, but its result did not match the expected one.", **values)
    return result(VERIFIED, "The tool ran and returned the expected result.", **values)


class VerificationCancelled(RuntimeError):
    """The caller stopped before the run finished. There is no result to record."""


def _run_child(arguments, environment, timeout: float, cancelled) -> str:
    """Run the child in its own process group, so that a timeout also ends what the tool started."""
    group = {"start_new_session": True} if os.name == "posix" else {}
    process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                               errors="replace", env=environment, **group)
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                return process.communicate(timeout=0.5)[0]
            except subprocess.TimeoutExpired:
                if cancelled is not None and cancelled():
                    raise VerificationCancelled("verification was cancelled") from None
                if time.monotonic() >= deadline:
                    raise
    finally:
        if process.poll() is None:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
            process.communicate()


def verify_in_subprocess(tool_id: str, *, allow_external: bool = False, timeout: float = 400.0,
                         cancelled: Callable[[], bool] | None = None, approvals=(), consents=(), own_services=(),
                         audit_database: str | os.PathLike | None = None, sample_dns: bool = False) -> VerificationResult:
    """Run one case in its own interpreter, so a crash or a changed environment cannot affect the caller.

    ``approvals`` and ``consents`` name what a person allowed for this run. They need ``audit_database``.
    """
    arguments = [sys.executable, "-m", "treatmind_security_engine.verification", "--tool", tool_id, "--json", "--in-process"]
    if allow_external:
        arguments.append("--allow-external")
    for option, values in (("--approve", approvals), ("--consent", consents), ("--own-service", own_services)):
        for value in values:
            arguments += [option, str(value)]
    if audit_database is not None:
        arguments += ["--audit-database", os.fspath(audit_database)]
    else:
        arguments.append("--no-audit")
    if sample_dns:
        arguments.append("--sample-dns")
    environment = dict(os.environ)
    root = str(Path(__file__).resolve().parents[2])
    environment["PYTHONPATH"] = os.pathsep.join(filter(None, (root, environment.get("PYTHONPATH"))))
    started = _now()
    try:
        output = _run_child(arguments, environment, timeout, cancelled)
        data = json.loads(output.strip().splitlines()[-1])["results"][0]
        data["finding_titles"] = tuple(data["finding_titles"])
        return VerificationResult(**data)
    except subprocess.TimeoutExpired:
        reason = f"The verification exceeded its {timeout:g}-second limit."
    except (ValueError, IndexError, KeyError, TypeError):
        reason = "The verification process ended without a result."
    operation = build_platform_tool_registry().get(tool_id).supported_operation_ids[0]
    return VerificationResult(tool_id, operation, FAILED, reason, environment=environment_fingerprint(tool_id),
                              version=tool_version(tool_id), started_at=started, finished_at=_now())
