"""Explicit metadata for scanner adapters reviewed for the Phase 3 seam."""
from types import MappingProxyType

from ..registry.models import SafetyClassification, ToolCategory, ToolDefinition
from ..registry.platform_catalog import PLATFORM_TOOL_BINDINGS


def _tool(tool_id, display, description, targets, operation, category, dependencies, timeout=60, configuration=(), safety=SafetyClassification.SAFE_READ_ONLY, maximum_timeout=None):
    return ToolDefinition(tool_id, display, description, category, tuple(targets), (operation,),
                          safety, tuple(dependencies), tuple(configuration),
                          timeout, maximum_timeout or min(timeout * 2, 3600))


DEFAULT_TOOL_BINDINGS = (
    (_tool("dns", "DNS lookup", "Read DNS record metadata for a scoped hostname.", {"domain", "hostname"}, "lookup_records", ToolCategory.RED_TEAM, ("dns",)), "dns"),
    (_tool("domain", "Domain normalization", "Normalize domain and URL host components locally.", {"domain", "hostname", "web", "api"}, "normalize_domain", ToolCategory.ANALYSIS, ("tldextract",)), "domain"),
    (_tool("netaddr", "Network range analysis", "Analyze a scoped IP or CIDR without active probing.", {"network", "ip"}, "analyze_range", ToolCategory.ANALYSIS, ("netaddr",)), "netaddr"),
    (_tool("nmap", "Nmap network scan", "Perform an explicitly enabled, scope-bound Nmap TCP scan.", {"network", "ip"}, "scan_network", ToolCategory.RED_TEAM, ("nmap",), 180, safety=SafetyClassification.RESTRICTED, maximum_timeout=360), "nmap"),
    (_tool("dpkt", "PCAP analysis", "Parse an authorized local packet capture offline.", {"pcap"}, "analyze_capture", ToolCategory.ANALYSIS, ("dpkt",)), "dpkt"),
    (_tool("netifaces", "Interface inventory", "Read local interface and gateway metadata.", {"interface"}, "inventory_interfaces", ToolCategory.SHARED, ("netifaces",)), "netifaces"),
    (_tool("requests", "HTTP metadata inspection", "Perform scoped HTTP HEAD and GET requests; GET may have target-side effects.", {"web"}, "inspect_http", ToolCategory.RED_TEAM, ("requests",), 8, safety=SafetyClassification.RESTRICTED, maximum_timeout=30), "requests"),
    # Reviewed alternative for inspect_http: HTTPXScanner performs the same scoped HEAD plus GET with
    # TLS verification, the same in-scope redirect handling, and the shared inspect_response analysis.
    # RESTRICTED like requests, so it never runs unless the user policy enables it explicitly.
    (_tool("httpx", "HTTP metadata inspection (HTTPX)", "Perform scoped HTTP HEAD and GET requests with HTTPX; GET may have target-side effects.", {"web"}, "inspect_http", ToolCategory.RED_TEAM, ("httpx",), 8, safety=SafetyClassification.RESTRICTED, maximum_timeout=30), "httpx"),
    (_tool("beautifulsoup4", "HTML structure inspection", "Fetch one scoped page with GET, then parse its structure and references without fetching linked resources.", {"web"}, "inspect_html", ToolCategory.ANALYSIS, ("bs4", "requests"), 8, safety=SafetyClassification.RESTRICTED, maximum_timeout=30), "beautifulsoup4"),
    (_tool("passlib", "Password hash analysis", "Analyze locally supplied password-hash properties without remote authentication.", {"auth"}, "analyze_hash", ToolCategory.ANALYSIS, ("passlib",)), "passlib"),
    (_tool("pefile", "PE static analysis", "Inspect local PE metadata without executing the file.", {"binary"}, "analyze_pe", ToolCategory.ANALYSIS, ("pefile",), 120), "pefile"),
)

class _TrustedExecutionBinding:
    """Immutable scalar snapshot of the reviewed capability metadata."""
    __slots__ = ("tool_id", "scanner_id", "target_types", "operation_ids", "safety_classification",
                 "required_dependencies", "required_configuration", "default_timeout_seconds",
                 "maximum_timeout_seconds", "_sealed")

    def __init__(self, definition, scanner_id):
        object.__setattr__(self, "tool_id", definition.tool_id)
        object.__setattr__(self, "scanner_id", scanner_id)
        object.__setattr__(self, "target_types", tuple(definition.supported_target_types))
        object.__setattr__(self, "operation_ids", tuple(definition.supported_operation_ids))
        object.__setattr__(self, "safety_classification", definition.safety_classification)
        object.__setattr__(self, "required_dependencies", tuple(definition.required_dependencies))
        object.__setattr__(self, "required_configuration", tuple(definition.required_configuration))
        object.__setattr__(self, "default_timeout_seconds", definition.default_timeout_seconds)
        object.__setattr__(self, "maximum_timeout_seconds", definition.maximum_timeout_seconds)
        object.__setattr__(self, "_sealed", True)

    def __setattr__(self, name, value):
        if getattr(self, "_sealed", False):
            raise AttributeError("trusted execution bindings are immutable")
        object.__setattr__(self, name, value)


# The mapping and its scalar values remain private. Registry metadata is never
# used as the source of execution trust.
_TRUSTED_EXECUTION_BINDINGS = MappingProxyType({
    definition.tool_id: _TrustedExecutionBinding(definition, scanner_id)
    for definition, scanner_id in (*DEFAULT_TOOL_BINDINGS, *PLATFORM_TOOL_BINDINGS)
})


def trusted_execution_binding(tool_id):
    """Return reviewed immutable capability metadata or None for an unknown ID."""
    return _TRUSTED_EXECUTION_BINDINGS.get(tool_id)


EQUIVALENT = "EQUIVALENT"
REDUCED = "REDUCED"


class _ReviewedFallback:
    """Immutable, human-reviewed substitution of one registered operation for another."""
    __slots__ = ("tool_id", "operation_id", "coverage", "covers", "does_not_cover", "_sealed")

    def __init__(self, tool_id, operation_id, coverage, covers, does_not_cover):
        if coverage not in (EQUIVALENT, REDUCED):
            raise ValueError("coverage must be EQUIVALENT or REDUCED")
        for name, value in (("tool_id", tool_id), ("operation_id", operation_id), ("coverage", coverage),
                            ("covers", tuple(covers)), ("does_not_cover", tuple(does_not_cover))):
            object.__setattr__(self, name, value)
        object.__setattr__(self, "_sealed", True)

    def __setattr__(self, name, value):
        if getattr(self, "_sealed", False):
            raise AttributeError("reviewed fallbacks are immutable")
        object.__setattr__(self, name, value)


# Explicit substitutions only. Similar names never imply equivalence; an entry
# exists only after the two scanner implementations were compared side by side.
_REVIEWED_FALLBACKS = MappingProxyType({
    ("requests", "inspect_http"): (
        _ReviewedFallback(
            "httpx", "inspect_http", EQUIVALENT,
            ("HEAD and GET status", "security response headers", "cookie attributes",
             "in-scope redirect chain", "HTTPS-to-HTTP downgrade detection"),
            (),
        ),
    ),
    ("httpx", "inspect_http"): (
        _ReviewedFallback(
            "requests", "inspect_http", REDUCED,
            ("HEAD and GET status", "security response headers", "cookie attributes",
             "in-scope redirect chain", "HTTPS-to-HTTP downgrade detection"),
            ("negotiated HTTP version is not reported",),
        ),
    ),
})


def reviewed_fallbacks(tool_id, operation_id):
    """Return reviewed alternatives for an operation, in preference order (may be empty)."""
    for value in _REVIEWED_FALLBACKS.get((tool_id, operation_id), ()):
        binding = _TRUSTED_EXECUTION_BINDINGS.get(value.tool_id)
        # A substitution is only meaningful between operations in the trusted catalog.
        if binding is not None and value.operation_id in binding.operation_ids:
            yield value


def _safe_operations(tool_ids):
    return tuple(sorted((item.tool_id, operation_id)
                        for item in _TRUSTED_EXECUTION_BINDINGS.values()
                        if item.tool_id in tool_ids and item.safety_classification is SafetyClassification.SAFE_READ_ONLY
                        for operation_id in item.operation_ids))


def default_safe_execution_operations():
    """Return the conservative automatic operation set as immutable ID pairs.

    It covers the default registry only, so an existing integration never starts
    running additional tools because the platform catalog grew.
    """
    return _safe_operations({definition.tool_id for definition, _ in DEFAULT_TOOL_BINDINGS})


def platform_safe_execution_operations():
    """Return every reviewed SAFE_READ_ONLY operation in the platform catalog."""
    return _safe_operations(set(_TRUSTED_EXECUTION_BINDINGS))
