"""Decides what one operation may do this time: run, ask, get consent, or be refused.

The decision looks at the target, the scope, the settings in use, the contacts and what really limits the
operation. A tool's name is never a reason. An operation runs by itself only if its complete behavior can be
written down beforehand and a limit that was tested on this system keeps it there.

``OperationGate`` is used by every supported entry point. It writes the audit record before anything runs.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from threading import RLock
from typing import Any, Callable, Mapping
from urllib.parse import parse_qsl, urlsplit
from uuid import uuid4

from ..core import credentials, name_resolution
from ..core.run_guard import LIMIT_TEXT, Limit, RunLimits, available
from ..registry.platform_catalog import OperationBehavior, operation_behavior, tool_profile
from .approvals import MAXIMUM_REQUESTS_PER_ADDRESS, REQUEST_RISK, TEXT_VERSION, Authorization
from .audit import AuditError, AuditLog

MAXIMUM_ADDRESSES = 16
MAXIMUM_PORT_CHECKS = 1600
MAXIMUM_REDIRECTS = 5
MAXIMUM_PAGE_REQUESTS = 100
_ACTION_WORDS = re.compile(r"(?i)(log[-_]?out|sign[-_]?out|delete|remove|disable|reset|confirm|approve|cancel|unsubscribe|purge|drop|destroy)")
_STATE_CHANGING = ("POST", "PUT", "PATCH", "DELETE")


class OperationRefused(Exception):
    """The operation cannot run with this target and these settings, whatever a person allows."""


@dataclass(frozen=True)
class Recipient:
    """Somebody who would receive data."""
    name: str                       # used for consent, without spaces
    data: tuple[str, ...]
    kind: str = "service"           # service | dns | proxy
    description: str = ""


@dataclass(frozen=True)
class PlannedRequest:
    method: str
    address: str
    count: int = 1


@dataclass(frozen=True)
class OperationPreview:
    """Everything a person needs for the decision. It contains no credential."""
    tool_id: str
    operation_id: str
    limit: Limit
    limit_text: str
    approval_reasons: tuple[str, ...] = ()
    recipients: tuple[Recipient, ...] = ()
    missing_consents: tuple[str, ...] = ()
    acknowledge: str | None = None
    requests: tuple[PlannedRequest, ...] = ()
    settings: Mapping[str, Any] = field(default_factory=dict)
    program: Mapping[str, Any] | None = None
    digest: str = ""
    build_limits: Callable[[Callable[[str], tuple[str, ...]]], RunLimits] | None = field(default=None, compare=False, repr=False)

    @property
    def operation(self) -> str:
        return f"{self.tool_id}.{self.operation_id}"

    @property
    def answer(self) -> str:
        """``ask``, ``consent``, ``acknowledge`` or ``run``: the first thing that is needed."""
        return ("ask" if self.approval_reasons else "consent" if self.missing_consents else "acknowledge" if self.acknowledge else "run")

    def to_dict(self) -> dict[str, Any]:
        return {"operation": self.operation, "tool_id": self.tool_id, "answer": self.answer, "limit": self.limit.value,
                "limit_text": self.limit_text, "approval_reasons": list(self.approval_reasons),
                "recipients": [{"name": item.name, "kind": item.kind, "data": list(item.data), "description": item.description,
                                "consent_needed": item.name in self.missing_consents} for item in self.recipients],
                "missing_consents": list(self.missing_consents), "acknowledge": self.acknowledge,
                "requests": [{"method": item.method, "address": item.address, "count": item.count} for item in self.requests],
                "settings": dict(self.settings), "program": dict(self.program) if self.program else None, "digest": self.digest,
                "risk_text": REQUEST_RISK if self.requests else None, "text_version": TEXT_VERSION}


@dataclass(frozen=True)
class DeclaredBehavior:
    """What a program says about a scanner that it brings along (class attribute ``declared_behavior``).

    ``network=False``: the kernel limit keeps it without network, so it can run by itself.
    ``network=True``: nothing limits it, so every run needs approval.
    """
    operation_id: str = "run"
    network: bool = True


# --------------------------------------------------------------------------- facts about the machine
@lru_cache(maxsize=64)
def _file_hash(path: str, size: int, modified: int) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return "sha256:" + digest.hexdigest()


def program_identity(tool_id: str) -> dict[str, Any] | None:
    profile = tool_profile(tool_id)
    if profile is None or not profile.executables:
        return None
    from ..scanners.blue_team.base import find_program
    from ..verification.runner import program_versions
    name = profile.executables[0]
    found = find_program(name)
    if not found:
        return None
    path = os.path.realpath(found)
    info = os.stat(path)
    return {"name": name, "path": path, "version": program_versions(tool_id).get(name), "sha256": _file_hash(path, info.st_size, info.st_mtime_ns)}


def proxy_for(url: str) -> str | None:
    """The system proxy that Python's HTTP libraries would use for ``url``."""
    from urllib.request import getproxies, proxy_bypass
    parts = urlsplit(url)
    proxies = getproxies()
    proxy = proxies.get(parts.scheme) or proxies.get("all")
    if not proxy or not parts.hostname or proxy_bypass(f"{parts.hostname}:{parts.port}" if parts.port else parts.hostname):
        return None
    address = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    return f"{address.hostname}:{address.port or 80}"


def _settings(tool_id: str, target, environment: Mapping[str, str]) -> dict[str, Any]:
    profile = tool_profile(tool_id)
    values: dict[str, Any] = {}
    if profile is not None:
        for name in (*profile.configuration, *profile.optional_configuration):
            if environment.get(name):
                values[name] = credentials.scrub(environment[name], environment)[:500]
        for name in profile.credentials:
            values[name] = "set" if environment.get(name) else "not set"
    options = (getattr(target, "scanner_options", None) or {})
    for name in (tool_id, "web"):
        if isinstance(options.get(name), Mapping) and (name == tool_id or tool_id in _WEB_TOOLS):
            values[f"options.{name}"] = credentials.scrub_value(
                {key: value for key, value in options[name].items() if not str(key).startswith("_")}, environment)
    return values


# --------------------------------------------------------------------------- one description for each kind of operation
@dataclass
class _Draft:
    """Collected while an operation is described."""
    reasons: list[str] = field(default_factory=list)
    recipients: list[Recipient] = field(default_factory=list)
    requests: list[PlannedRequest] = field(default_factory=list)
    acknowledge: str | None = None
    limit: Limit | None = None
    settings: dict[str, Any] = field(default_factory=dict)
    build: Callable | None = None
    check: Callable | None = None                        # runs before anything is sent, with the looked-up addresses

    def dns(self, *names: str) -> None:
        names = tuple(dict.fromkeys(name for name in names if name_resolution.needs_dns(name)))
        if names:
            settings = name_resolution.dns_settings()
            for server in settings.recipients:
                self.recipients.append(Recipient(server.replace(" ", "-"), names, "dns",
                                                 ("DNS server of this machine's settings. " + settings.note).strip()))

    def reach(self, url: str, *, proxied: bool, contents: str) -> str | None:
        """Add who learns about a request to ``url``: a proxy, or the DNS servers. Returns the proxy."""
        proxy = proxy_for(url) if proxied else None
        host = urlsplit(url).hostname or ""
        if proxy:
            self.recipients.append(Recipient(proxy, (host, contents), "proxy",
                                             "Proxy from this machine's settings. It sees host names, and contents that are not encrypted. A proxy "
                                             "that opens encrypted connections sees everything, sign-ins included."))
            self.dns(proxy.rpartition(":")[0])
        else:
            self.dns(host)
        return proxy


_WEB_TOOLS = {"requests": (("HEAD", 1), ("GET", 1)), "httpx": (("HEAD", 1), ("GET", 1)), "aiohttp": (("HEAD", 1), ("GET", 1)),
              "beautifulsoup4": (("GET", 1),), "playwright": (("GET", 1),)}


def _port(parts) -> int:
    return parts.port or (443 if parts.scheme == "https" else 80)


def _connection(url: str, proxy: str | None, resolve) -> tuple[tuple, tuple]:
    """Fixed names and allowed addresses for one HTTP host, or for the proxy in front of it."""
    parts = urlsplit(url)
    host, port = (proxy.rpartition(":")[0], int(proxy.rpartition(":")[2])) if proxy else (parts.hostname or "", _port(parts))
    found = resolve(host)
    names = () if name_resolution.is_address(host) else ((host.casefold(), found),)
    return names, tuple((address, port) for address in found)


CLOUD_INTERNAL_RISK = ("This address belongs to the internal service of a cloud computer. It can hand out access keys for the cloud account "
                       "of the machine that TreatMind runs on.")


def _watch_cloud_internal(draft: _Draft, tool_id: str, target) -> None:
    """Such an address always needs an approval. A name that leads to one is stopped before the first request."""
    hosts = {urlsplit(item.address).hostname or "" for item in draft.requests}
    if tool_id in ("nmap", "impacket", "ldap3"):
        hosts |= {target.identifier, str(draft.settings.get("connection", "")).rpartition(":")[0]}
    if any(map(name_resolution.cloud_internal, hosts)):
        draft.reasons.append(CLOUD_INTERNAL_RISK)
        draft.acknowledge = None
        return
    names = {host for host in hosts if host and not name_resolution.is_address(host) and not name_resolution.is_network(host)}
    if not names or any(item.kind == "proxy" for item in draft.recipients):
        return  # behind a proxy, only the proxy looks the name up

    def check(resolve) -> None:
        for name in names:
            if any(map(name_resolution.cloud_internal, resolve(name))):
                raise PermissionError(f"{name} leads to an internal address of a cloud computer, so nothing was sent. "
                                      "To test it on purpose, enter that address itself; it then needs an approval.")
    draft.check = check


def _describe_web(draft: _Draft, tool_id: str, target, environment) -> None:
    address = target.identifier
    parts = urlsplit(address)
    options = dict((getattr(target, "scanner_options", None) or {}).get("web") or {})
    unknown = set(options) - {"follow_redirects", "page_code", "isolated_test_environment"}
    if unknown:
        raise OperationRefused(f"Unknown web option: {', '.join(sorted(map(str, unknown)))}.")
    follow, page_code = options.get("follow_redirects") is True, options.get("page_code", "off") if tool_id == "playwright" else "off"
    if page_code not in ("off", "read", "change"):
        raise OperationRefused("page_code must be off, read or change.")
    planned = _WEB_TOOLS[tool_id]
    draft.requests = [PlannedRequest(method, address, count) for method, count in planned]
    parameters = [name for name, _ in parse_qsl(parts.query, keep_blank_values=True)]
    if parts.query:
        draft.reasons.append(f"The address contains parameters: {', '.join(parameters) or parts.query[:80]}.")
    if parts.fragment:
        address = address.partition("#")[0]
    word = _ACTION_WORDS.search(parts.path)
    if word:
        draft.reasons.append(f"The path contains the word '{word.group()}', which often stands for an action.")
    origin = re.escape(f"{parts.scheme}://{parts.netloc}")
    patterns: tuple = ()
    maximum = sum(count for _, count in planned)
    if follow and page_code == "off":
        draft.reasons.append(f"Redirects are followed: up to {MAXIMUM_REDIRECTS}, only to {parts.scheme}://{parts.netloc}. The server chooses these addresses.")
        patterns = tuple((method, origin + r"(?:/.*)?") for method, _ in planned)
        maximum *= 1 + MAXIMUM_REDIRECTS
    if page_code != "off":
        draft.reasons.append("The page's code will run and choose its own requests. Only GET and HEAD to the same address are let through, and the "
                             "server may change data on those too.")
        methods = ["GET", "HEAD"]
        if page_code == "change":
            if options.get("isolated_test_environment") is not True:
                raise OperationRefused("Page code with changing requests needs isolated_test_environment in the web options.")
            draft.reasons.append(f"The page's code may also send {', '.join(_STATE_CHANGING)} to the same address.")
            methods += _STATE_CHANGING
        patterns = tuple((method, origin + r"(?:/.*)?") for method in methods)
        maximum = MAXIMUM_PAGE_REQUESTS
    if not draft.reasons:
        draft.acknowledge = address
    # aiohttp and the browser gate ignore a system proxy and connect directly.
    proxy = draft.reach(address, proxied=tool_id in ("requests", "httpx", "beautifulsoup4"), contents="the requests")
    exact = tuple((method, address) for method, _ in planned)

    def build(resolve) -> RunLimits:
        names, addresses = _connection(address, proxy, resolve)
        library = {"beautifulsoup4": "requests", "playwright": "requests"}.get(tool_id, tool_id)
        return RunLimits(draft.limit, requests=exact, patterns=patterns, maximum_requests=maximum, names=names, addresses=addresses,
                         redirects=MAXIMUM_REDIRECTS if follow else 0, page_code=page_code, libraries=(library,))
    draft.build = build


def _describe_unlimited_web(draft: _Draft, tool_id: str, target, environment) -> None:
    address = target.identifier
    draft.requests = [PlannedRequest("GET", address, {"wafw00f": 7}.get(tool_id, 1))]
    if tool_id == "mitmproxy":
        draft.settings["proxy"] = environment.get("TREATMIND_MITMPROXY_URL", "")
        draft.dns(urlsplit(address).hostname or "")
    else:
        draft.reach(address, proxied=tool_id == "wafw00f", contents="the requests")


def _describe_nmap(draft: _Draft, tool_id: str, target, environment) -> None:
    from ..scanners.network import NmapScanner
    scanner = NmapScanner()
    scanner.initialize(target)
    try:
        configuration = scanner.scan_configuration()
    except ValueError as exc:
        raise OperationRefused(str(exc)) from None
    arguments = f"-n {configuration['arguments']} {target.identifier}"
    draft.settings["arguments"] = arguments
    draft.settings["commands"] = [f"nmap {stage} {target.identifier}" for _, stage in scanner.planned_stages()]
    draft.settings["time_limits"] = {"whole_run_seconds": configuration["process_timeout_seconds"], "one_host_seconds": configuration["host_timeout_seconds"]}
    draft.reasons.append(f"Nmap is limited only by its arguments: {arguments}. TreatMind cannot block other traffic from this program.")
    if configuration["profile"] == "vulnerability":
        if not configuration["scripts"]:
            raise OperationRefused("The installed Nmap offers none of the reviewed vulnerability checks. " + next(iter(configuration["unavailable_scripts"].values()), ""))
        draft.reasons.append(f"It runs {len(configuration['scripts'])} reviewed checks of Nmap against the open ports: {', '.join(configuration['scripts'])}. They send requests that show a weakness, "
                             "but do not exploit it, guess passwords or ask an outside service.")
    addresses = configuration["target_host_count"]
    ports = {"discovery": 0, "safe": 100, "connect": 100, "full_safe": 65535, "vulnerability": 100 if scanner.ports in (None, "") else None}.get(configuration["profile"])
    if ports is None:
        ports = scanner._port_count()
    if "-sV" in configuration["arguments"] or configuration["profile"] == "vulnerability":
        draft.reasons.append("Version detection sends requests to open ports, web requests such as POST included.")
    if addresses > MAXIMUM_ADDRESSES:
        draft.reasons.append(f"It covers {addresses} addresses.")
    if addresses * ports > MAXIMUM_PORT_CHECKS:
        draft.reasons.append(f"It makes up to {addresses * ports:,} port checks.")


def _describe_host_protocol(draft: _Draft, tool_id: str, target, environment) -> None:
    try:
        network = ipaddress.ip_network(target.identifier, strict=False)
    except ValueError:
        raise OperationRefused("The target must be one IP address.") from None
    if network.num_addresses != 1:
        raise OperationRefused("The target must be one IP address.")
    host, port = str(network.network_address), 0
    if tool_id == "impacket":
        if "smb" not in {str(item).casefold() for item in getattr(target, "available_services", ())}:
            raise OperationRefused("The target does not name SMB as one of its services. Say so in the options of the target (dashboard), with --enable-smb (command line), "
                                   "or in available_services (Python), if you are authorized to check SMB there.")
        try:
            port = int(environment.get("TREATMIND_SMB_PORT") or 445)
        except ValueError:
            raise OperationRefused("TREATMIND_SMB_PORT must be a number.") from None
    else:
        parts = urlsplit(environment.get("TREATMIND_LDAP_URL", ""))
        host, port = parts.hostname or host, parts.port or (636 if parts.scheme == "ldaps" else 389)
        user = environment.get("TREATMIND_LDAP_USERNAME") and environment.get("TREATMIND_LDAP_PASSWORD")
        if user:
            draft.reasons.append("It signs in to the directory with the configured user name.")
            if parts.scheme != "ldaps" and not (name_resolution.is_address(host) and ipaddress.ip_address(host).is_loopback):
                raise OperationRefused("An LDAP sign-in needs ldaps://, because the password would travel unencrypted.")
        elif environment.get("TREATMIND_LDAP_ALLOW_ANONYMOUS") == "1":
            draft.reasons.append("It tries an anonymous sign-in.")
        draft.settings["sign_in"] = "user" if user else "anonymous" if environment.get("TREATMIND_LDAP_ALLOW_ANONYMOUS") == "1" else "none"
        draft.dns(host)
    draft.settings["connection"] = f"{host}:{port}"

    def build(resolve) -> RunLimits:
        found = resolve(host)
        names = () if name_resolution.is_address(host) else ((host.casefold(), found),)
        return RunLimits(draft.limit, addresses=tuple((address, port) for address in found), names=names, libraries=())
    draft.build = build


# tool: (address or variable, method, expression for the rest of the address, requests, data)
_LOOKUPS = {
    "shodan": ("https://api.shodan.io", "GET", r"/shodan/host/{value}\?key=[^&]+", 1, "IP address"),
    "censys": ("https://search.censys.io", "GET", r"/api/v2/.*", 6, "IP address"),
    "virustotal": ("https://www.virustotal.com", "GET", r"/api/v3/files/[0-9a-f]{{64}}", 1, "SHA-256 of the file. The file is not uploaded"),
    "abuseipdb": ("https://api.abuseipdb.com", "GET", r"/api/v2/check\?ipAddress={encoded}&maxAgeInDays=\d+", 1, "IP address"),
    "misp": ("TREATMIND_MISP_URL", "POST", r"/attributes/restSearch", 1, "IP address or domain"),
    "elasticsearch": ("TREATMIND_ELASTIC_URL", "POST", r"/[^/?#]+/_search", 1, "IP address or domain, time range"),
    "splunk": ("TREATMIND_SPLUNK_URL", "POST", r"/services/search/jobs/export", 1, "IP address or domain, time range"),
}


def _describe_lookup(draft: _Draft, tool_id: str, target, environment) -> None:
    from urllib.parse import quote
    base, method, rest, count, data = _LOOKUPS[tool_id]
    if not base.startswith("https://"):
        base = environment.get(base, "").strip().rstrip("/")
        if not urlsplit(base).hostname:
            raise OperationRefused("The address of the service is not configured.")
    if tool_id == "shodan" and environment.get("SHODAN_API_URL") not in (None, "", base):
        raise OperationRefused("SHODAN_API_URL points to another address. The key goes only to https://api.shodan.io.")
    host = urlsplit(base).hostname
    draft.recipients.append(Recipient(host.casefold(), (data,), description="Outside service, unless you mark it as your own."))
    proxy = draft.reach(base, proxied=True, contents="the request" + (", with the key in the address if the proxy opens encrypted connections"
                                                                     if tool_id == "shodan" else ""))
    value = re.escape(target.identifier)
    pattern = re.escape(base) + rest.format(value=value, encoded=re.escape(quote(target.identifier, safe="")))

    def build(resolve) -> RunLimits:
        names, addresses = _connection(base, proxy, resolve)
        return RunLimits(draft.limit, patterns=((method, pattern),), maximum_requests=count, names=names, addresses=addresses, sign_in=True)
    draft.build = build


def _describe_registry(draft: _Draft, tool_id: str, target, environment) -> None:
    proxy = None
    if tool_id == "whois":
        draft.recipients.append(Recipient("whois-servers", ("domain name",),
                                          description="First whois.iana.org, then the server for the domain ending, unencrypted."))
        draft.dns("whois.iana.org")
        ports: tuple[int, ...] = (43,)
    else:
        draft.recipients.append(Recipient("address-registries", ("IP address",),
                                          description="Team Cymru (through DNS and whois.cymru.com), whois.arin.net, then the regional registry."))
        draft.dns(f"{target.identifier}.origin.asn.cymru.com", "whois.cymru.com", "whois.arin.net")
        ports = (43, 53, 443)
        # The RDAP part is an ordinary web request, which Python sends through a system proxy.
        proxy = draft.reach("https://rdap.arin.net", proxied=True, contents="the registry requests")

    def build(resolve) -> RunLimits:
        names, addresses = _connection("https://rdap.arin.net", proxy, resolve) if proxy else ((), ())
        return RunLimits(draft.limit, ports=ports, addresses=addresses, names=names, open_names=True, libraries=())
    draft.build = build


def _describe_dns(draft: _Draft, tool_id: str, target, environment) -> None:
    settings = name_resolution.dns_settings()
    for server in settings.recipients:
        draft.recipients.append(Recipient(server.replace(" ", "-"), (f"{target.identifier} (6 queries)",), "dns",
                                          ("DNS server of this machine's settings. The target itself is not contacted. " + settings.note).strip()))

    draft.build = lambda resolve: RunLimits(draft.limit, addresses=name_resolution.query_addresses(), libraries=())


def _describe_pip_audit(draft: _Draft, tool_id: str, target, environment) -> None:
    draft.recipients.append(Recipient("pypi.org", ("name and version of each listed package",), description="Python package index."))
    draft.reach("https://pypi.org", proxied=True, contents="the requests")


def _describe_api(draft: _Draft, tool_id: str, target, environment) -> None:
    from ..scanners.api import planned_operations
    options = dict((getattr(target, "scanner_options", None) or {}).get("schemathesis") or {})
    source = target.identifier
    remote = urlsplit(source).scheme in ("http", "https")
    document = options.get("_document")
    if remote and document is None:
        # Step 1: only the specification. It is one document under the same rules as a page.
        draft.requests = [PlannedRequest("GET", source)]
        parts = urlsplit(source)
        if parts.query:
            draft.reasons.append("The address of the specification contains parameters.")
        else:
            draft.acknowledge = source
        proxy = draft.reach(source, proxied=True, contents="the request")
        draft.settings["step"] = "read the specification"

        def build_first(resolve) -> RunLimits:
            names, addresses = _connection(source, proxy, resolve)
            return RunLimits(draft.limit, requests=(("GET", source),), maximum_requests=1, names=names, addresses=addresses,
                             options={"step": "specification"})
        draft.build = build_first
        return
    try:
        base, operations = planned_operations(target, document)
    except (ValueError, OSError) as exc:
        raise OperationRefused(f"The API specification cannot be used: {str(exc)[:200]}") from None
    if not operations:
        raise OperationRefused("The specification contains no operation that this test may call.")
    token = getattr(target, "auth_env", None)
    parts = urlsplit(base)
    listed = [f"{method} {path}" for method, path in operations]
    draft.reasons.append(f"It calls up to {target.max_cases} generated requests on the paths of the specification: {', '.join(listed[:60])}"
                         + (f" and {len(listed) - 60} more" if len(listed) > 60 else "") + ".")
    if any(method in _STATE_CHANGING for method, _ in operations):
        draft.reasons.append("Some of these methods are meant to change data.")
    if target.concurrency > 1:
        draft.reasons.append(f"It sends up to {target.concurrency} requests at the same time.")
    if token:
        draft.reasons.append(f"It signs in with the token from {token}.")
        if parts.scheme != "https" and not (parts.hostname in ("localhost",) or (name_resolution.is_address(parts.hostname or "")
                                                                                and ipaddress.ip_address(parts.hostname).is_loopback)):
            raise OperationRefused("A token for an API test needs https://, unless the server is on this machine.")
    if document is not None:
        draft.settings["specification"] = "sha256:" + hashlib.sha256(document.encode("utf-8")).hexdigest()
    draft.settings.update({"base_url": base, "operations": listed, "maximum_requests": target.max_cases, "concurrency": target.concurrency,
                           "token": token or "none"})
    draft.requests = [PlannedRequest(method, base.rstrip("/") + path) for method, path in operations[:60]]
    proxy = draft.reach(base, proxied=True, contents="the requests")
    prefix = re.escape(base.rstrip("/"))
    patterns = tuple((method, prefix + "".join(r"[^/?#]*" if index % 2 else re.escape(piece)
                                               for index, piece in enumerate(re.split(r"\{([^}]*)\}", path))) + r"(?:\?[^#]*)?")
                     for method, path in operations)

    def build(resolve) -> RunLimits:
        names, addresses = _connection(base, proxy, resolve)
        return RunLimits(draft.limit, patterns=patterns, maximum_requests=target.max_cases, names=names, addresses=addresses,
                         token_variable=token, token_host=(parts.hostname or "").casefold() if token else None,
                         options={"operations": operations, "document": document})
    draft.build = build


_DESCRIBE = {
    **{tool: _describe_web for tool in _WEB_TOOLS}, **{tool: _describe_unlimited_web for tool in ("selenium", "wafw00f", "mitmproxy")},
    "nmap": _describe_nmap, "impacket": _describe_host_protocol, "ldap3": _describe_host_protocol,
    **{tool: _describe_lookup for tool in _LOOKUPS}, "whois": _describe_registry, "ipwhois": _describe_registry, "dns": _describe_dns,
    "pip-audit": _describe_pip_audit, "schemathesis": _describe_api,
}


# Look the tool up in the reviewed catalog. ``None`` instead means that nobody reviewed the code that would run.
REVIEWED = object()


def describe_operation(tool_id: str, operation_id: str, target, *, behavior: OperationBehavior | None = REVIEWED,
                       environment: Mapping[str, str] | None = None, authorization: Authorization | None = None) -> OperationPreview:
    """What this operation would do with this target and the present settings."""
    environment = os.environ if environment is None else environment
    if behavior is REVIEWED:
        behavior = operation_behavior(tool_id)
    if behavior is None:
        raise OperationRefused("Nobody reviewed what this operation does.")
    authorization = authorization or Authorization()
    draft = _Draft(limit=Limit(behavior.limit), settings=_settings(tool_id, target, environment))
    draft.reasons.extend(behavior.always_ask)
    if tool_id == "scapy" and target.target_type == "interface":
        draft.limit = Limit.ARGUMENTS
        draft.reasons.append("It listens to the network traffic of this interface, which can include other people's data.")
    if tool_id in _DESCRIBE:
        _DESCRIBE[tool_id](draft, tool_id, target, environment)
        _watch_cloud_internal(draft, tool_id, target)
    if draft.limit in (Limit.KERNEL, Limit.LIBRARY, Limit.BROWSER):
        usable, why = available(draft.limit)
        if not usable:
            draft.reasons.append(f"The limit for this operation cannot be used here. {why} Without it, only the arguments limit the tool.")
            draft.limit, draft.acknowledge = Limit.ARGUMENTS, None
    elif not draft.reasons and tool_id != "pip-audit":
        draft.reasons.append(LIMIT_TEXT[draft.limit])
    if draft.acknowledge:
        count = sum(item.count for item in draft.requests)
        if not authorization.reserve_requests(draft.acknowledge, f"{tool_id}.{operation_id}", count):
            draft.reasons.append(f"More than {MAXIMUM_REQUESTS_PER_ADDRESS} requests would go to this address in one assessment.")
            draft.acknowledge = None
    recipients = tuple(draft.recipients)
    missing = tuple(dict.fromkeys(item.name for item in recipients
                                  if not authorization.is_own(item.name) and not authorization.has_consent(item.name)))
    program = program_identity(tool_id) if draft.limit is Limit.ARGUMENTS else None
    settings = credentials.scrub_value(draft.settings, environment)
    content = {"operation": f"{tool_id}.{operation_id}", "target": [target.target_type, target.identifier], "scope": list(target.authorized_scope),
               "settings": settings, "requests": [[item.method, item.address, item.count] for item in draft.requests],
               "recipients": sorted({(item.name, *item.data) for item in recipients}), "limit": draft.limit.value,
               "reasons": draft.reasons, "program": program, "text": TEXT_VERSION}
    digest = "sha256:" + hashlib.sha256(json.dumps(content, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    limit, check, build = draft.limit, draft.check, draft.build

    def build_limits(resolve) -> RunLimits:
        if check is not None:
            check(resolve)
        return build(resolve) if limit is not Limit.ARGUMENTS and build else RunLimits(limit)
    return OperationPreview(
        tool_id, operation_id, limit, LIMIT_TEXT[limit], tuple(draft.reasons), recipients, missing, draft.acknowledge, tuple(draft.requests),
        settings, program, digest, build_limits)


PROVIDER_TOOL_ID, PROVIDER_OPERATION_ID = "ai-planner", "propose_plan"
PROVIDER_LIMIT_TEXT = ("TreatMind checks each finished request of the provider's library: only this address, no redirect, and no credential "
                       "outside its own sign-in field. What the provider does with the data cannot be seen.")


def describe_provider(provider, target, *, authorization: Authorization | None = None) -> OperationPreview:
    """What one planning request to an AI provider sends, and to whom."""
    authorization = authorization or Authorization()
    name = str(getattr(provider, "provider_name", type(provider).__name__))[:80]
    address = getattr(provider, "recipient_url", None)
    host = urlsplit(address).hostname if isinstance(address, str) else None
    draft = _Draft(settings={key: value for key, value in (provider.describe() if callable(getattr(provider, "describe", None)) else {}).items()})
    draft.settings["address"] = address or "not declared by this provider"
    draft.recipients.append(Recipient((host or f"ai-provider-{name}").casefold().replace(" ", "-"), (
        "objective", "authorized scope", "target type and internal ID", "assessment ID", "names of the candidate tools", "fixed instructions",
        "operating system, processor type, Python and library version"),
        description=f"AI provider {name}" + (f" at {address}." if address else ". It does not say which address it contacts.")))
    if host:
        draft.reach(address, proxied=True, contents="the request")
    recipients = tuple(draft.recipients)
    missing = tuple(dict.fromkeys(item.name for item in recipients if not authorization.is_own(item.name) and not authorization.has_consent(item.name)))
    settings = credentials.scrub_value(draft.settings)
    content = {"operation": f"{PROVIDER_TOOL_ID}.{PROVIDER_OPERATION_ID}", "target": [target.target_type, target.identifier],
               "scope": list(target.authorized_scope), "settings": settings, "recipients": sorted({(item.name, *item.data) for item in recipients}),
               "text": TEXT_VERSION}
    digest = "sha256:" + hashlib.sha256(json.dumps(content, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    return OperationPreview(PROVIDER_TOOL_ID, PROVIDER_OPERATION_ID, Limit.ARGUMENTS, PROVIDER_LIMIT_TEXT, (), recipients, missing, None, (),
                            settings, None, digest, lambda resolve: RunLimits(Limit.ARGUMENTS))


def usual_answer(tool_id: str) -> dict[str, Any]:
    """What this tool usually needs, before a target is known. The preview of an assessment is exact."""
    behavior = operation_behavior(tool_id)
    if behavior is None:
        return {"answer": "refused", "text": "Nobody reviewed what this tool does.", "limit": None, "limit_text": ""}
    limit, reasons = Limit(behavior.limit), list(behavior.always_ask)
    if limit in (Limit.KERNEL, Limit.LIBRARY, Limit.BROWSER):
        usable, why = available(limit)
        if not usable:
            limit = Limit.ARGUMENTS
            reasons.append(f"The limit for this tool cannot be used here. {why}")
    elif not reasons and behavior.contact != "service":
        reasons.append(LIMIT_TEXT[limit])
    if tool_id == "schemathesis":
        reasons.append("It calls the paths of an API specification.")
    if reasons:
        answer, text = "ask", " ".join(reasons)
    elif behavior.contact == "service":
        answer, text = "consent", "It sends data to a service or DNS server, which needs your consent."
    elif tool_id in _WEB_TOOLS:
        answer, text = "acknowledge", "It requests one page. You accept for this address that the server may change data on any request."
    else:
        answer, text = "run", "It runs without a question."
    return {"answer": answer, "text": text, "limit": limit.value, "limit_text": LIMIT_TEXT[limit]}


def open_questions(preview: OperationPreview, authorization: Authorization) -> dict[str, Any]:
    """What a person still has to answer before this operation may run."""
    questions: dict[str, Any] = {}
    if preview.approval_reasons and authorization.approval_source(preview.operation, preview.digest) is None:
        questions["approval"] = list(preview.approval_reasons)
    missing = [name for name in preview.missing_consents if not authorization.has_consent(name)]
    if missing:
        questions["consent"] = missing
    if preview.acknowledge and preview.acknowledge not in authorization.acknowledged:
        questions["acknowledge"] = preview.acknowledge
    return questions


# --------------------------------------------------------------------------- the gate in front of every run
@dataclass
class Admission:
    """One permitted run. ``begin`` writes the start record; ``finish`` writes the end."""
    gate: "OperationGate"
    preview: OperationPreview
    decision: int | None
    mandatory: bool
    started: int | None = None
    limits: RunLimits | None = None

    def begin(self) -> RunLimits:
        """Write the start record, then look up names. Raises before any contact if the record cannot be written."""
        if self.gate.audit is not None and self.decision is not None:
            try:
                self.started = self.gate.audit.start(self.decision, {"operation": self.preview.operation, "entry_point": self.gate.entry_point})
            except AuditError:
                if self.mandatory:
                    raise
        self.limits = self.preview.build_limits(lambda name: self.gate.authorization.fixed_name(name, name_resolution.resolve))
        return self.limits

    def finish(self, outcome: str, *, blocked=(), seconds: float = 0.0) -> str:
        """Returns what the result says about its audit record."""
        if self.started is None:
            return "no audit record"
        written = self.gate.audit.end(self.started, {"operation": self.preview.operation, "outcome": outcome, "blocked": list(blocked)[:50],
                                                     "seconds": round(float(seconds), 3)})
        return f"record {self.started}" if written else "audit incomplete"


class NotAdmitted(Exception):
    """The operation was left out. ``code`` is stable; the message is for people."""

    def __init__(self, code: str, message: str, questions: Mapping[str, Any] | None = None, preview: OperationPreview | None = None):
        super().__init__(message)
        self.code, self.questions, self.preview = code, dict(questions or {}), preview


class OperationGate:
    """Applies the rules, asks, and writes the audit record. One object for each assessment."""

    def __init__(self, authorization: Authorization | None = None, audit: AuditLog | None = None, *, entry_point: str = "library",
                 assessment_id: str | None = None):
        if authorization is not None and not isinstance(authorization, Authorization):
            raise TypeError("authorization must be an Authorization")
        if audit is not None and not isinstance(audit, AuditLog):
            raise TypeError("audit must be an AuditLog")
        self.authorization = authorization or Authorization()
        self.audit = audit
        self.entry_point = entry_point
        self.assessment_id = assessment_id or "assessment-" + str(uuid4())
        self.authorization.bind(self.assessment_id)

    def admit(self, tool_id: str, operation_id: str, target, behavior: OperationBehavior | None = REVIEWED) -> Admission:
        try:
            preview = describe_operation(tool_id, operation_id, target, behavior=behavior, authorization=self.authorization)
        except OperationRefused as exc:
            self._note("refused", tool_id, operation_id, target, reason=str(exc))
            raise NotAdmitted("operation_refused", f"Refused: {exc}") from None
        return self._admit(preview, target)

    def admit_provider(self, provider, target) -> Admission:
        """The same for one request to an AI provider. It always needs consent and an audit record."""
        return self._admit(describe_provider(provider, target, authorization=self.authorization), target)

    def _admit(self, preview: OperationPreview, target) -> Admission:
        questions = open_questions(preview, self.authorization)
        if questions and self.authorization.ask is not None and self.authorization.ask(preview) is True:
            self.authorization.add_answer(preview)
            questions = open_questions(preview, self.authorization)
        if questions:
            self._note("left out", preview.tool_id, preview.operation_id, target, questions=questions)
            raise NotAdmitted(*_left_out(questions), questions, preview)
        source = self.authorization.approval_source(preview.operation, preview.digest) if preview.approval_reasons else None
        outside = [item.name for item in preview.recipients if not self.authorization.is_own(item.name)]
        mandatory = bool(source or outside or preview.acknowledge)
        if mandatory and self.audit is None:
            raise NotAdmitted("audit_missing", "Not run: this operation needs an audit record, and no audit destination was given.", preview=preview)
        decision = None
        if self.audit is not None:
            try:
                decision = self.audit.decision({
                    "decision": "run", "allowed_by": source or ("consent or acknowledgement" if mandatory else "rules"), "actor": self.authorization.actor,
                    "entry_point": self.entry_point, "assessment_id": self.assessment_id, "operation": preview.operation, **_target(target),
                    "settings": preview.settings, "digest": preview.digest, "limit": preview.limit.value, "text_version": TEXT_VERSION,
                    "reasons": list(preview.approval_reasons), "acknowledged": preview.acknowledge, "program": preview.program,
                    "recipients": [{"name": item.name, "data": list(item.data), "own": self.authorization.is_own(item.name)} for item in preview.recipients],
                    "requests": [[item.method, credentials.scrub(item.address), item.count] for item in preview.requests[:60]]})
            except AuditError as exc:
                if mandatory:
                    raise NotAdmitted("audit_failed", f"Not run: the audit record could not be written. {exc}", preview=preview) from None
        if preview.approval_reasons and self.authorization.use_approval(preview.operation, preview.digest) is None:
            raise NotAdmitted("approval_required", "Not run: the approval was used or has expired.", preview=preview)
        return Admission(self, preview, decision, mandatory)

    def _note(self, decision: str, tool_id: str, operation_id: str, target, **content) -> None:
        """Refusals and open questions are recorded when possible. Nothing runs in these cases."""
        if self.audit is not None:
            try:
                self.audit.decision({"decision": decision, "actor": self.authorization.actor, "entry_point": self.entry_point,
                                     "assessment_id": self.assessment_id, "operation": f"{tool_id}.{operation_id}", **_target(target), **content})
            except AuditError:
                pass


def _target(target) -> dict[str, Any]:
    return {"target_type": target.target_type, "target": credentials.scrub(str(target.identifier))[:500],
            "scope": [credentials.scrub(str(item))[:500] for item in target.authorized_scope][:64]}


def _left_out(questions: Mapping[str, Any]) -> tuple[str, str]:
    if "approval" in questions:
        return "approval_required", "Left out: needs approval. " + " ".join(questions["approval"])
    if "consent" in questions:
        return "consent_required", "Left out: needs consent to send data to " + ", ".join(questions["consent"]) + "."
    return "acknowledgement_required", f"Left out: the request risk was not acknowledged for {questions['acknowledge']}. {REQUEST_RISK}"


# --------------------------------------------------------------------------- used by the agent and the dashboard
class OperationRules:
    """The rules together with what was allowed for each assessment. The policy engine asks it for every step."""

    def __init__(self, audit: AuditLog | None = None, base: Authorization | None = None, *, entry_point: str = "library"):
        self.audit = audit
        self.base = base or Authorization()
        self.entry_point = entry_point
        self._assessments: dict[str, Authorization] = {}
        self._lock = RLock()

    def register(self, assessment_id: str, authorization: Authorization) -> None:
        """Hand over what a person allowed for one assessment. Only an entry point for people calls this."""
        authorization.bind(assessment_id)
        with self._lock:
            if assessment_id in self._assessments:
                raise ValueError("this assessment already has an authorization")
            self._assessments[assessment_id] = authorization

    def authorization(self, assessment_id: str) -> Authorization:
        with self._lock:
            found = self._assessments.get(assessment_id)
            if found is None:
                found = self._assessments[assessment_id] = self.base.for_new_assessment()
                found.bind(assessment_id)
            return found

    def gate(self, assessment_id: str) -> OperationGate:
        return OperationGate(self.authorization(assessment_id), self.audit, entry_point=self.entry_point, assessment_id=assessment_id)

    def forget(self, assessment_id: str) -> None:
        with self._lock:
            self._assessments.pop(assessment_id, None)

    def evaluate(self, assessment_id: str, tool_id: str, operation_id: str, target) -> tuple[str | None, str, OperationPreview | None]:
        """(None, ...) when the operation may run now; otherwise a stable code and a sentence."""
        authorization = self.authorization(assessment_id)
        try:
            preview = describe_operation(tool_id, operation_id, target, authorization=authorization)
        except OperationRefused as exc:
            return "operation_refused", f"Refused: {exc}", None
        questions = open_questions(preview, authorization)
        if questions:
            return (*_left_out(questions), preview)
        outside = any(not authorization.is_own(item.name) for item in preview.recipients)
        if self.audit is None and (preview.approval_reasons or preview.acknowledge or outside):
            return "audit_missing", "This operation needs an audit record, and no audit destination is available.", preview
        return None, "The rules for this operation allow it.", preview
