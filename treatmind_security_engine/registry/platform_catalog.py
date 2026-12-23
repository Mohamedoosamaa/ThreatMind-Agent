"""Reviewed catalog of every scanner the platform integrates.

``defaults.py`` holds the eleven tools the agent has always registered. This
module adds the remaining engine scanners and the Blue Team adapters, together
with descriptive metadata for all of them. Execution trust still comes from the
immutable map in ``defaults.py``; nothing here can be changed at run time.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from .dependency_manifest import tool_needs
from .models import SafetyClassification, ToolCategory, ToolDefinition

SAFE = SafetyClassification.SAFE_READ_ONLY
RESTRICTED = SafetyClassification.RESTRICTED


class Team(str, Enum):
    RED = "red"
    BLUE = "blue"
    SHARED = "shared"


@dataclass(frozen=True)
class ToolProfile:
    """Descriptive metadata that does not affect execution trust."""
    tool_id: str
    team: Team
    function: str                       # functional category shown to people
    integration: str                    # python_library | executable | external_service | built_in
    distribution: str | None = None     # Python distribution that supplies the version
    executables: tuple[str, ...] = ()
    configuration: tuple[str, ...] = ()
    credentials: tuple[str, ...] = ()
    optional_configuration: tuple[str, ...] = ()
    network: str = "none"               # none | target | external_service
    platforms: tuple[str, ...] = ("linux", "darwin", "win32")
    notes: str = ""


def _profile(tool_id, team, function, integration, **details) -> ToolProfile:
    """Packages, programs and settings come from the dependency manifest."""
    needs = tool_needs(tool_id)
    return ToolProfile(tool_id, team, function, integration, needs.distribution, needs.programs, needs.configuration, needs.credentials,
                       needs.optional, **details)


def _row(tool_id, display, description, targets, operation, team, function, integration, *,
         category=None, safety=SAFE, timeout=60, **details):
    category = category or {Team.RED: ToolCategory.RED_TEAM, Team.BLUE: ToolCategory.BLUE_TEAM,
                            Team.SHARED: ToolCategory.ANALYSIS}[team]
    # Configuration and credentials are checked by the availability probe built from the profile.
    definition = ToolDefinition(tool_id, display, description, category, tuple(targets), (operation,), safety,
                                tool_needs(tool_id).modules, (), timeout, min(timeout * 2, 3600))
    return definition, tool_id, _profile(tool_id, team, function, integration, **details)


RED, BLUE, SHARED = Team.RED, Team.BLUE, Team.SHARED
_POSIX = ("linux", "darwin")

_ROWS = (
    # ---- reconnaissance
    _row("whois", "WHOIS lookup", "Read public registration data for a scoped domain.", ("domain",), "lookup_registration",
         RED, "Reconnaissance", "python_library", safety=RESTRICTED, timeout=30,
         network="external_service"),
    _row("ipwhois", "IP registration lookup", "Read RDAP registration data for a scoped public address.", ("ip",),
         "lookup_address", RED, "Reconnaissance", "python_library", safety=RESTRICTED, timeout=30, network="external_service"),
    _row("shodan", "Shodan host lookup", "Read Shodan's stored data for a scoped address. The target is not contacted.",
         ("ip",), "lookup_host", RED, "Reconnaissance", "external_service", safety=RESTRICTED, timeout=30, network="external_service"),
    _row("censys", "Censys host lookup", "Read Censys's stored data for a scoped address. The target is not contacted.",
         ("ip",), "lookup_host", RED, "Reconnaissance", "external_service", safety=RESTRICTED, timeout=30, network="external_service"),
    # ---- network and captures
    _row("scapy", "Scapy packet inspection", "Read an authorized capture or a local interface's metadata without sending packets.",
         ("pcap", "interface"), "inspect_packets", SHARED, "Network analysis", "python_library"),
    _row("pyshark", "TShark protocol analysis", "Dissect an authorized capture offline with TShark.", ("pcap",),
         "dissect_capture", SHARED, "Network analysis", "executable"),
    # ---- web and API
    _row("aiohttp", "HTTP metadata inspection (aiohttp)", "Perform scoped HTTP requests with aiohttp.", ("web",), "inspect_http",
         RED, "Web assessment", "python_library", safety=RESTRICTED, timeout=20, network="target"),
    _row("selenium", "Browser check (Selenium)", "Load one scoped page in a headless browser through Selenium.", ("web",),
         "inspect_browser", RED, "Web assessment", "python_library", safety=RESTRICTED, timeout=90, network="target", notes="Needs Chrome or Chromium and a matching driver."),
    _row("playwright", "Browser check (Playwright)", "Load one scoped page in headless Chromium through Playwright.", ("web",),
         "inspect_browser", RED, "Web assessment", "python_library", safety=RESTRICTED, timeout=90, network="target", notes="Needs the browser that 'playwright install chromium' downloads."),
    _row("wafw00f", "WAF fingerprinting", "Identify a web application firewall in front of a scoped site.", ("web",),
         "fingerprint_waf", RED, "Web assessment", "python_library", safety=RESTRICTED, timeout=60, network="target"),
    _row("mitmproxy", "Local proxy inspection", "Request a scoped page through an operator-run local mitmproxy.", ("web",),
         "inspect_proxied", RED, "Web assessment", "python_library", safety=RESTRICTED, timeout=30, network="target", platforms=_POSIX),
    _row("schemathesis", "API schema testing", "Send bounded, schema-derived requests to a scoped API.", ("api",), "test_schema",
         RED, "API assessment", "python_library", safety=RESTRICTED, timeout=300, network="target"),
    # ---- infrastructure
    _row("impacket", "SMB negotiation check", "Negotiate SMB with one scoped host without logging in.", ("network", "windows"),
         "negotiate_smb", RED, "Infrastructure", "python_library", safety=RESTRICTED, timeout=30, network="target",
         notes="The target must also list the smb service explicitly."),
    _row("ldap3", "LDAP inspection", "Read permitted LDAP server metadata from one scoped host.", ("network", "windows"),
         "inspect_directory", RED, "Infrastructure", "python_library", safety=RESTRICTED, timeout=45, network="target"),
    _row("docker", "Container inspection", "Read the configuration of one named container through the Docker CLI.", ("docker",),
         "inspect_container", SHARED, "Infrastructure", "executable", safety=RESTRICTED, timeout=60),
    # ---- authentication
    _row("bcrypt", "bcrypt parameter analysis", "Check bcrypt cost and format on a supplied or synthetic hash.", ("auth",),
         "analyze_hash", SHARED, "Authentication", "python_library"),
    _row("argon2-cffi", "Argon2 parameter analysis", "Check Argon2 parameters on a supplied or synthetic hash.", ("auth",),
         "analyze_hash", SHARED, "Authentication", "python_library"),
    _row("pyjwt", "JWT validation (PyJWT)", "Validate a locally supplied test JWT against a configured key.", ("auth",),
         "validate_jwt", SHARED, "Authentication", "python_library"),
    _row("python-jose", "JOSE validation", "Validate a locally supplied test JOSE token against a configured key.", ("auth",),
         "validate_jwt", SHARED, "Authentication", "python_library"),
    # ---- binaries
    _row("lief", "Executable format analysis", "Inspect PE, ELF, and Mach-O structure without executing the file.", ("binary",),
         "analyze_format", SHARED, "Binary analysis", "python_library"),
    _row("capstone", "Disassembly", "Disassemble a bounded code window without executing it.", ("binary",), "disassemble",
         SHARED, "Binary analysis", "python_library"),
    _row("keystone", "Instruction encoding", "Encode one approved benign instruction.", ("binary",), "assemble", RED,
         "Binary analysis", "python_library"),
    _row("ropper", "Gadget inventory", "List a bounded set of code gadgets statically.", ("binary",), "list_gadgets", RED,
         "Binary analysis", "python_library", timeout=120),
    _row("pwntools", "ELF hardening review", "Read ELF symbols and hardening flags without executing the file.", ("binary",),
         "review_hardening", RED, "Binary analysis", "python_library", platforms=_POSIX),
    _row("angr", "Control-flow analysis", "Recover a bounded control-flow graph in a separate worker.", ("binary",),
         "analyze_control_flow", SHARED, "Binary analysis", "python_library", safety=RESTRICTED, timeout=120, notes="Restricted because of its processor and memory use."),
    _row("frida", "Test process lookup", "Look up an explicitly authorized test process. No code is injected.", ("binary",),
         "inspect_process", RED, "Binary analysis", "python_library", safety=RESTRICTED),
    _row("unicorn", "Snippet emulation", "Emulate a short synthetic code sample in a disposable worker.", ("binary",),
         "emulate_snippet", SHARED, "Binary analysis", "python_library", safety=RESTRICTED),
    _row("construct", "Binary header parsing", "Parse a fixed binary header schema.", ("binary",), "parse_header", SHARED,
         "Binary analysis", "python_library"),
    # ==== Blue Team ====
    _row("yara", "YARA scan", "Match a file against YARA rules with libyara.", ("artifact", "binary"), "scan_rules", BLUE,
         "Malware analysis", "python_library", timeout=90),
    _row("yara-x", "YARA-X scan", "Match a file against YARA rules with the YARA-X engine.", ("artifact", "binary"), "scan_rules",
         BLUE, "Malware analysis", "python_library", timeout=90),
    _row("file-triage", "File triage", "Compute digests and entropy, and flag type mismatches and suspicious text.",
         ("artifact",), "triage_file", BLUE, "Malware analysis", "built_in"),
    _row("oletools", "Office macro analysis", "Extract and review VBA macros without opening the document.", ("artifact",),
         "analyze_macros", BLUE, "Malware analysis", "python_library", timeout=90),
    _row("ioc-match", "Indicator matching", "Compare a file or log with a local STIX, CSV, or text indicator feed.",
         ("artifact", "log"), "match_indicators", BLUE, "Threat intelligence", "built_in", timeout=120),
    _row("virustotal", "VirusTotal hash lookup", "Look up a file's SHA-256. The file is never uploaded.", ("artifact",),
         "lookup_hash", BLUE, "Threat intelligence", "external_service", safety=RESTRICTED, timeout=30, network="external_service"),
    _row("abuseipdb", "AbuseIPDB lookup", "Look up the abuse history of a public address.", ("ip",), "lookup_reputation", BLUE,
         "Threat intelligence", "external_service", safety=RESTRICTED, timeout=30, network="external_service"),
    _row("misp", "MISP search", "Search an operator-configured MISP instance for a value.", ("ip", "domain"),
         "search_attributes", BLUE, "Threat intelligence", "external_service", safety=RESTRICTED, timeout=30, network="external_service"),
    _row("sigma", "Sigma detection", "Evaluate Sigma rules against exported log events.", ("log",), "evaluate_rules", BLUE,
         "Detection engineering", "python_library", timeout=180),
    _row("log-analysis", "Log analysis", "Detect brute force, new accounts, and log clearing in system logs.", ("log",),
         "analyze_log", BLUE, "Log analysis", "built_in", timeout=120),
    _row("suricata", "Suricata replay", "Replay a capture offline through Suricata signatures.", ("pcap",), "replay_capture",
         BLUE, "Network detection", "executable", timeout=180, platforms=_POSIX),
    _row("capture-anomaly", "Capture anomaly detection", "Detect port scans and beacon-like traffic in a capture.", ("pcap",),
         "detect_anomalies", BLUE, "Network detection", "python_library", timeout=120),
    _row("elasticsearch", "Elasticsearch alert search", "Find SIEM alerts that mention a value (read-only).", ("ip", "domain"),
         "search_alerts", BLUE, "SIEM", "external_service", safety=RESTRICTED, timeout=60, network="external_service"),
    _row("splunk", "Splunk alert search", "Summarize Splunk notable events that mention a value (read-only).", ("ip", "domain"),
         "search_alerts", BLUE, "SIEM", "external_service", safety=RESTRICTED, timeout=60, network="external_service"),
    _row("volatility3", "Memory forensics", "Run reviewed Volatility 3 plugins on a memory image, offline.", ("memory",),
         "analyze_memory", BLUE, "Digital forensics", "python_library", timeout=300),
    _row("file-integrity", "File integrity check", "Check permissions and compare a directory with an approved baseline.",
         ("directory",), "check_integrity", BLUE, "Digital forensics", "built_in", timeout=300),
    _row("host-monitor", "Host snapshot", "List exposed services and unusual processes on this machine.", ("host",),
         "snapshot_host", BLUE, "Monitoring", "python_library"),
    _row("cloudtrail", "CloudTrail review", "Detect high-risk activity in exported AWS CloudTrail logs.", ("log",),
         "review_cloud_activity", BLUE, "Cloud security", "built_in", timeout=120),
    _row("checkov", "Infrastructure-as-code scan", "Check Terraform, Kubernetes, and other definitions with Checkov.",
         ("directory",), "scan_configuration", BLUE, "Cloud security", "executable", timeout=240,
         notes="Install in its own environment; its pinned dependencies conflict with other tools."),
    _row("config-audit", "Configuration audit", "Check sshd, Dockerfile, and nginx settings for weak values.", ("config",),
         "audit_configuration", BLUE, "Hardening", "built_in"),
    _row("lynis", "Host hardening audit", "Audit this host with Lynis.", ("host",), "audit_host", BLUE,
         "Hardening", "executable", safety=RESTRICTED, timeout=300, platforms=_POSIX,
         notes="Restricted because it inspects the whole host and takes about a minute."),
    _row("pip-audit", "Dependency audit", "Check pinned Python dependencies against published advisories.", ("manifest",),
         "audit_dependencies", BLUE, "Vulnerability management", "python_library", safety=RESTRICTED, timeout=120, network="external_service",
         notes="Sends package names and versions to pypi.org."),
    _row("x509-audit", "Certificate audit", "Check a certificate for expiry and weak cryptography.", ("certificate",),
         "audit_certificate", BLUE, "Hardening", "python_library"),
)


@dataclass(frozen=True)
class OperationBehavior:
    """Reviewed facts about what an operation does. They decide about approval and consent, never the tool's name.

    ``limit``      what really limits it while it runs: kernel, library, browser or arguments
    ``contact``    none, this_machine, target or service
    ``always_ask`` reasons that hold for every run
    ``check_acts`` its dependency check already starts or contacts something, so the decision comes first
    """
    limit: str
    contact: str = "none"
    always_ask: tuple[str, ...] = ()
    check_acts: bool = False


_FILE = OperationBehavior("kernel")
_MACHINE = OperationBehavior("kernel", "this_machine")
_WEB = OperationBehavior("library", "target")
_SERVICE = OperationBehavior("library", "service")
OPERATION_BEHAVIOR = MappingProxyType({
    **{tool: _FILE for tool in (
        "netaddr", "domain", "passlib", "bcrypt", "argon2-cffi", "pyjwt", "python-jose", "pefile", "lief", "capstone", "keystone", "ropper",
        "pwntools", "angr", "unicorn", "construct", "dpkt", "scapy", "pyshark", "capture-anomaly", "suricata", "yara", "yara-x",
        "file-triage", "oletools", "ioc-match", "sigma", "log-analysis", "file-integrity", "cloudtrail", "checkov", "config-audit",
        "x509-audit", "volatility3")},
    "host-monitor": _MACHINE, "netifaces": _MACHINE,
    **{tool: _WEB for tool in ("requests", "httpx", "aiohttp", "beautifulsoup4", "impacket", "ldap3", "schemathesis")},
    "playwright": OperationBehavior("browser", "target"),
    **{tool: _SERVICE for tool in ("whois", "ipwhois", "shodan", "censys", "virustotal", "abuseipdb", "misp", "elasticsearch", "splunk", "dns")},
    # Consent for its one recipient is enough, although only its arguments limit it.
    "pip-audit": OperationBehavior("arguments", "service"),
    "nmap": OperationBehavior("arguments", "target"),
    "wafw00f": OperationBehavior("arguments", "target", (
        "It sends attack strings: script injection, SQL injection and path traversal.",)),
    "selenium": OperationBehavior("arguments", "target", (
        "It runs the page's code, which chooses its own requests. TreatMind cannot block requests that this code sends to the authorized host.",)),
    "mitmproxy": OperationBehavior("arguments", "target", (
        "The request is sent by your proxy program. TreatMind limits only what it sends to the proxy.",)),
    "docker": OperationBehavior("arguments", "this_machine", (
        "It reads container settings through the Docker service, which has wide rights on this machine.",), check_acts=True),
    "frida": OperationBehavior("arguments", "this_machine", (
        "It reads the list of all processes, leaves an identity file in the home folder, unpacks a helper and tries the message bus and the "
        "USB service.",), check_acts=True),
    "lynis": OperationBehavior("arguments", "this_machine", (
        "It inspects the whole machine and starts thousands of small programs with the rights of the current user. It can look up names at the "
        "configured DNS servers. As administrator it writes to system folders.",)),
})


PLATFORM_TOOL_BINDINGS = tuple((definition, scanner_id) for definition, scanner_id, _ in _ROWS)
BLUE_TEAM_SCANNER_IDS = frozenset(scanner_id for definition, scanner_id, _ in _ROWS
                                  if definition.category is ToolCategory.BLUE_TEAM)
PLATFORM_SCANNER_IDS = frozenset(scanner_id for _, scanner_id in PLATFORM_TOOL_BINDINGS)

_CORE_PROFILES = (
    _profile("dns", Team.RED, "Reconnaissance", "python_library", network="external_service",
                notes="Queries the DNS resolver this host is configured to use."),
    _profile("domain", Team.SHARED, "Reconnaissance", "python_library"),
    _profile("netaddr", Team.SHARED, "Network analysis", "python_library"),
    _profile("nmap", Team.RED, "Network assessment", "executable", network="target"),
    _profile("dpkt", Team.SHARED, "Network analysis", "python_library"),
    _profile("netifaces", Team.SHARED, "Network analysis", "python_library",
                notes="The upstream project is archived and has no wheels for recent Python versions."),
    _profile("requests", Team.RED, "Web assessment", "python_library", network="target"),
    _profile("httpx", Team.RED, "Web assessment", "python_library", network="target"),
    _profile("beautifulsoup4", Team.SHARED, "Web assessment", "python_library", network="target"),
    _profile("passlib", Team.SHARED, "Authentication", "python_library"),
    _profile("pefile", Team.SHARED, "Binary analysis", "python_library"),
)

TOOL_PROFILES = MappingProxyType({item.tool_id: item for item in (*_CORE_PROFILES, *(row[2] for row in _ROWS))})


def tool_profile(tool_id: str) -> ToolProfile | None:
    return TOOL_PROFILES.get(tool_id)


def operation_behavior(tool_id: str) -> OperationBehavior | None:
    return OPERATION_BEHAVIOR.get(tool_id)


def platform_probes():
    """Prerequisite probes for every platform tool, derived from the reviewed profiles."""
    from .availability import DEFAULT_PROBES, AvailabilityProbe
    probes = dict(DEFAULT_PROBES)
    for definition, _, profile in _ROWS:
        probes[definition.tool_id] = AvailabilityProbe(
            definition.required_dependencies, profile.executables, profile.configuration, profile.credentials, privileges=())
    return probes


def build_platform_tool_registry(availability_inspector=None):
    """Register every reviewed tool: the eleven defaults, the other scanners, and Blue Team."""
    from .availability import ToolAvailabilityInspector
    from .service import build_default_tool_registry
    registry = build_default_tool_registry(availability_inspector or ToolAvailabilityInspector(platform_probes()))
    for definition, scanner_id in PLATFORM_TOOL_BINDINGS:
        registry.register(definition, scanner_id)
    return registry
