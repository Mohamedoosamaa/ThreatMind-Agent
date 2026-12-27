"""The one place for everything a tool depends on: packages, versions, programs, settings, credentials and input.

The tool catalog, the availability checks, the installer and the optional groups in ``pyproject.toml`` read this
manifest. Nothing here is copied elsewhere by hand; tests compare ``pyproject.toml`` with ``render_groups()``.

    python -m treatmind_security_engine.registry.dependency_manifest --write   # update pyproject.toml
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType

BASELINE_PYTHON = (3, 13)
SUPPORTED_PYTHON = ((3, 10), (3, 13))      # tested; newer versions are offered but NOT_VERIFIED


@dataclass(frozen=True)
class Package:
    """A Python distribution. ``build`` says what a source build needs, for packages without a ready-made file."""
    name: str
    minimum: str
    modules: tuple[str, ...]
    extras: tuple[str, ...] = ()
    marker: str = ""                       # condition as in pyproject.toml
    build: str = ""                        # "" ready-made | "python" plain Python | "compiler" C compiler and headers
    build_from: tuple[int, int] = (3, 0)   # first Python version for which ``build`` holds
    reason: str = ""                       # why the marker or the limit exists
    excluded_by_publisher: bool = False    # the marker follows the publisher, not a missing test of ours
    environment: str = "main"              # main | the name of an environment of its own
    below: str = ""                        # first version that no longer works with TreatMind

    @property
    def versions(self) -> str:
        return f">={self.minimum}" + (f",<{self.below}" if self.below else "")

    @property
    def requirement(self) -> str:
        extras = f"[{','.join(self.extras)}]" if self.extras else ""
        return f"{self.name}{extras}{self.versions}" + (f"; {self.marker}" if self.marker else "")


@dataclass(frozen=True)
class Program:
    """A program from outside Python. TreatMind never installs one by itself; the platform scripts ask first."""
    name: str
    apt: tuple[str, ...] = ()              # package names on Debian, Ubuntu and Kali
    windows: str = ""                      # what to look for on Windows
    package: str = ""                      # Python package that brings the program along
    alternatives: tuple[str, ...] = ()     # other names of the same program


@dataclass(frozen=True)
class Setting:
    """``kind``: option | input (a value or file from the person) | service (address of a service) | credential."""
    name: str
    kind: str
    description: str


@dataclass(frozen=True)
class ToolNeeds:
    """What one registered tool needs. ``distribution`` is the package whose version counts as the tool's version."""
    tool_id: str
    modules: tuple[str, ...] = ()
    distribution: str | None = None
    programs: tuple[str, ...] = ()
    configuration: tuple[str, ...] = ()
    credentials: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()
    environment: tuple[str, ...] = ()      # further variables for its process; a name, or a beginning with "*". Not shown as settings
    service: str = ""                      # a running part that no package provides: browser | chrome | docker


_PYTHON, _COMPILER = "python", "compiler"
PACKAGES = MappingProxyType({item.name.lower(): item for item in (
    Package("dnspython", "2.6", ("dns",)), Package("python-whois", "0.9", ("whois",)), Package("ipwhois", "1.3", ("ipwhois",)),
    Package("tldextract", "5.1", ("tldextract",)), Package("shodan", "1.31", ("shodan",), build=_PYTHON), Package("censys", "2.2", ("censys",)),
    Package("python-nmap", "0.7.1", ("nmap",), build=_PYTHON, below="0.8", reason="Version 0.8 renamed its module, so TreatMind cannot import it."),
    Package("scapy", "2.5", ("scapy",)), Package("pyshark", "0.6", ("pyshark",)),
    Package("dpkt", "1.9.8", ("dpkt",)), Package("netaddr", "1.2", ("netaddr",)),
    Package("netifaces", "0.11", ("netifaces",), build=_COMPILER),
    Package("requests", "2.31", ("requests",)), Package("httpx", "0.27", ("httpx",)), Package("aiohttp", "3.9", ("aiohttp",)),
    Package("beautifulsoup4", "4.12", ("bs4",)), Package("selenium", "4.18", ("selenium",)), Package("playwright", "1.42", ("playwright",)),
    Package("wafw00f", "2.2", ("wafw00f",)),
    Package("mitmproxy", "10.2", ("mitmproxy",), marker="python_version >= '3.12'",
            reason="Version 11.1 and later requires Python 3.12, and older versions conflict with pysigma and anthropic.",
            excluded_by_publisher=True),
    Package("PyYAML", "6.0", ("yaml",)), Package("schemathesis", "4.0", ("schemathesis",)),
    Package("impacket", "0.12", ("impacket",)), Package("ldap3", "2.9", ("ldap3",)),
    Package("passlib", "1.7.4", ("passlib",)), Package("bcrypt", "4.1", ("bcrypt",)), Package("argon2-cffi", "23.1", ("argon2",)),
    Package("PyJWT", "2.8", ("jwt",)), Package("python-jose", "3.3", ("jose",), extras=("cryptography",)),
    Package("pefile", "2023.2.7", ("pefile",)), Package("lief", "0.14", ("lief",)), Package("capstone", "5.0", ("capstone",)),
    Package("keystone-engine", "0.9.2", ("keystone",)),
    Package("ropper", "1.13.13", ("ropper",), marker="python_version < '3.14'", reason="No release supports Python 3.14 or later."),
    Package("pwntools", "4.11", ("pwn",)), Package("angr", "9.2", ("angr",)),
    Package("bitstring", "4.0", ("bitstring",), below="5.0", reason="Version 5 removed a class that angr uses."),
    Package("frida", "16.0", ("frida",)),
    Package("unicorn", "2.0", ("unicorn",)), Package("construct", "2.10.68", ("construct",)), Package("psutil", "5.9", ("psutil",)),
    Package("yara-python", "4.5", ("yara",), build=_COMPILER, build_from=(3, 14)), Package("yara-x", "1.0", ("yara_x",)), Package("pysigma", "1.0", ("sigma",)),
    Package("oletools", "0.60.2", ("oletools",)), Package("volatility3", "2.8", ("volatility3",)), Package("pip-audit", "2.7", ("pip_audit",)),
    Package("cryptography", "42.0", ("cryptography",)), Package("reportlab", "4.4.9", ("reportlab",)),
    Package("anthropic", "2.23", ("anthropic",)), Package("openai", "1.0", ("openai",)),
    Package("pytest", "7", ("pytest",)), Package("hypothesis", "6", ("hypothesis",)), Package("build", "1.0", ("build",)),
    # Its pinned versions conflict with pysigma, so it never shares an environment with the other packages.
    Package("checkov", "3.0", ("checkov",), environment="checkov", reason="It requires packaging below 24; pysigma requires a newer one."),
)})
# Builds TreatMind itself and the source-only packages below. Installed first, from the lock file.
BUILD_PACKAGE = Package("setuptools", "70.1", ("setuptools",))
# Helpers that other packages need and that are offered as source only. A source build runs their own setup code.
_SOURCE_HELPERS = {"mulpyplexer": _PYTHON, "arpy": _PYTHON, "filebytes": _PYTHON, "win-unicode-console": _PYTHON}


def source_builds(python: tuple[int, int]) -> dict[str, str]:
    """The only packages that may be built from source on this Python version, and what the build needs."""
    return {**{name: item.build for name, item in PACKAGES.items() if item.build and python >= item.build_from}, **_SOURCE_HELPERS}



PROGRAMS = MappingProxyType({item.name: item for item in (
    Program("nmap", ("nmap",), "Nmap"), Program("tshark", ("tshark",), "Wireshark, with TShark selected"), Program("suricata", ("suricata",)),
    Program("lynis", ("lynis",)), Program("docker", ("docker.io", "docker-cli"), "Docker Desktop"),
    Program("chrome", ("chromium", "chromium-driver"), "Google Chrome", alternatives=("google-chrome", "chromium", "chromium-browser")),
    Program("vol", package="volatility3"), Program("pip-audit", package="pip-audit"), Program("checkov", package="checkov"),
)})

SETTINGS = MappingProxyType({item.name: item for item in (
    Setting("TREATMIND_MITMPROXY_URL", "service", "address of your running local mitmproxy"),
    Setting("TREATMIND_LDAP_URL", "service", "address of the directory server"),
    Setting("TREATMIND_MISP_URL", "service", "address of your MISP server"), Setting("TREATMIND_ELASTIC_URL", "service", "address of your Elasticsearch server"),
    Setting("TREATMIND_SPLUNK_URL", "service", "address of your Splunk server"),
    Setting("TREATMIND_IOC_FEED", "input", "file with indicators: STIX, CSV or text"), Setting("TREATMIND_ASSEMBLY", "input", "one instruction to encode"),
    Setting("TREATMIND_UNICORN_CODE_HEX", "input", "sample code in hexadecimal form"), Setting("TREATMIND_FRIDA_PROCESS", "input", "name of the test process"),
    Setting("TREATMIND_FRIDA_ISOLATED", "option", "1 confirms an isolated test machine"),
    Setting("SHODAN_API_KEY", "credential", "key from shodan.io"), Setting("CENSYS_API_ID", "credential", "ID from censys.io"),
    Setting("CENSYS_API_SECRET", "credential", "secret from censys.io"), Setting("TREATMIND_VIRUSTOTAL_API_KEY", "credential", "key from virustotal.com"),
    Setting("TREATMIND_ABUSEIPDB_API_KEY", "credential", "key from abuseipdb.com"), Setting("TREATMIND_MISP_API_KEY", "credential", "key of your MISP user"),
    Setting("TREATMIND_ELASTIC_API_KEY", "credential", "key of your Elasticsearch user"), Setting("TREATMIND_SPLUNK_API_KEY", "credential", "token of your Splunk user"),
    Setting("TREATMIND_JWT_TOKEN", "credential", "test token to validate"), Setting("TREATMIND_JWT_KEY", "credential", "key for the test token"),
    Setting("TREATMIND_JOSE_TOKEN", "credential", "test token to validate"), Setting("TREATMIND_JOSE_KEY", "credential", "key for the test token"),
)})

TOOLS = MappingProxyType({item.tool_id: item for item in (
    ToolNeeds("dns", ("dns",), distribution="dnspython"),
    ToolNeeds("domain", ("tldextract",), distribution="tldextract"),
    ToolNeeds("netaddr", ("netaddr",), distribution="netaddr"),
    ToolNeeds("nmap", ("nmap",), distribution="python-nmap", programs=("nmap",), optional=("TREATMIND_NMAP_PROFILE", "TREATMIND_NMAP_PORTS"), environment=("NMAPDIR",)),
    ToolNeeds("dpkt", ("dpkt",), distribution="dpkt"),
    ToolNeeds("netifaces", ("netifaces",), distribution="netifaces"),
    ToolNeeds("requests", ("requests",), distribution="requests"),
    ToolNeeds("httpx", ("httpx",), distribution="httpx"),
    ToolNeeds("beautifulsoup4", ("bs4", "requests"), distribution="beautifulsoup4"),
    ToolNeeds("passlib", ("passlib",), distribution="passlib", optional=("TREATMIND_PASSWORD_HASH",), environment=("TREATMIND_TEST_PASSWORD",)),
    ToolNeeds("pefile", ("pefile",), distribution="pefile"),
    ToolNeeds("whois", ("whois",), distribution="python-whois"),
    ToolNeeds("ipwhois", ("ipwhois",), distribution="ipwhois"),
    ToolNeeds("shodan", ("shodan",), distribution="shodan", credentials=("SHODAN_API_KEY",)),
    ToolNeeds("censys", ("censys",), distribution="censys", credentials=("CENSYS_API_ID", "CENSYS_API_SECRET")),
    ToolNeeds("scapy", ("scapy",), distribution="scapy"),
    ToolNeeds("pyshark", ("pyshark",), distribution="pyshark", programs=("tshark",)),
    ToolNeeds("aiohttp", ("aiohttp",), distribution="aiohttp"),
    ToolNeeds("selenium", ("selenium",), distribution="selenium", environment=("SE_*",), service="chrome"),
    ToolNeeds("playwright", ("playwright",), distribution="playwright", environment=("PLAYWRIGHT_*",), service="browser"),
    ToolNeeds("wafw00f", ("wafw00f",), distribution="wafw00f"),
    ToolNeeds("mitmproxy", ("mitmproxy",), distribution="mitmproxy", configuration=("TREATMIND_MITMPROXY_URL",)),
    ToolNeeds("schemathesis", ("schemathesis",), distribution="schemathesis"),
    ToolNeeds("impacket", ("impacket",), distribution="impacket", optional=("TREATMIND_SMB_PORT",)),
    ToolNeeds("ldap3", ("ldap3",), distribution="ldap3", configuration=("TREATMIND_LDAP_URL",), optional=("TREATMIND_LDAP_ALLOW_ANONYMOUS",),
              environment=("TREATMIND_LDAP_USERNAME", "TREATMIND_LDAP_PASSWORD")),
    ToolNeeds("docker", (), programs=("docker",), environment=("DOCKER_*", "SSH_AUTH_SOCK"), service="docker"),
    ToolNeeds("bcrypt", ("bcrypt",), distribution="bcrypt", optional=("TREATMIND_PASSWORD_HASH",), environment=("TREATMIND_TEST_PASSWORD",)),
    ToolNeeds("argon2-cffi", ("argon2",), distribution="argon2-cffi", optional=("TREATMIND_PASSWORD_HASH",), environment=("TREATMIND_TEST_PASSWORD",)),
    ToolNeeds("pyjwt", ("jwt",), distribution="PyJWT", credentials=("TREATMIND_JWT_TOKEN", "TREATMIND_JWT_KEY")),
    ToolNeeds("python-jose", ("jose",), distribution="python-jose", credentials=("TREATMIND_JOSE_TOKEN", "TREATMIND_JOSE_KEY")),
    ToolNeeds("lief", ("lief",), distribution="lief"),
    ToolNeeds("capstone", ("capstone",), distribution="capstone"),
    ToolNeeds("keystone", ("keystone",), distribution="keystone-engine", configuration=("TREATMIND_ASSEMBLY",)),
    ToolNeeds("ropper", ("ropper",), distribution="ropper"),
    ToolNeeds("pwntools", ("pwn",), distribution="pwntools"),
    ToolNeeds("angr", ("angr",), distribution="angr"),
    ToolNeeds("frida", ("frida",), distribution="frida", configuration=("TREATMIND_FRIDA_ISOLATED", "TREATMIND_FRIDA_PROCESS")),
    ToolNeeds("unicorn", ("unicorn",), distribution="unicorn", configuration=("TREATMIND_UNICORN_CODE_HEX",)),
    ToolNeeds("construct", ("construct",), distribution="construct"),
    ToolNeeds("yara", ("yara",), distribution="yara-python", optional=("TREATMIND_YARA_RULES",)),
    ToolNeeds("yara-x", ("yara_x",), distribution="yara-x", optional=("TREATMIND_YARA_RULES",)),
    ToolNeeds("file-triage", ()),
    ToolNeeds("oletools", ("oletools",), distribution="oletools"),
    ToolNeeds("ioc-match", (), configuration=("TREATMIND_IOC_FEED",)),
    ToolNeeds("virustotal", ("requests",), credentials=("TREATMIND_VIRUSTOTAL_API_KEY",)),
    ToolNeeds("abuseipdb", ("requests",), credentials=("TREATMIND_ABUSEIPDB_API_KEY",)),
    ToolNeeds("misp", ("requests",), configuration=("TREATMIND_MISP_URL",), credentials=("TREATMIND_MISP_API_KEY",)),
    ToolNeeds("sigma", ("sigma", "yaml"), distribution="pysigma", optional=("TREATMIND_SIGMA_RULES",)),
    ToolNeeds("log-analysis", (), optional=("TREATMIND_BRUTE_FORCE_THRESHOLD",)),
    ToolNeeds("suricata", (), programs=("suricata",), optional=("TREATMIND_SURICATA_RULES",)),
    ToolNeeds("capture-anomaly", ("dpkt",), distribution="dpkt"),
    ToolNeeds("elasticsearch", ("requests",), configuration=("TREATMIND_ELASTIC_URL",), credentials=("TREATMIND_ELASTIC_API_KEY",), optional=("TREATMIND_ELASTIC_INDEX", "TREATMIND_SIEM_WINDOW_HOURS")),
    ToolNeeds("splunk", ("requests",), configuration=("TREATMIND_SPLUNK_URL",), credentials=("TREATMIND_SPLUNK_API_KEY",), optional=("TREATMIND_SPLUNK_INDEX", "TREATMIND_SIEM_WINDOW_HOURS")),
    ToolNeeds("volatility3", ("volatility3",), distribution="volatility3", programs=("vol",), optional=("TREATMIND_VOLATILITY_PLUGINS",)),
    ToolNeeds("file-integrity", (), optional=("TREATMIND_INTEGRITY_BASELINE",)),
    ToolNeeds("host-monitor", ("psutil",), distribution="psutil"),
    ToolNeeds("cloudtrail", ()),
    ToolNeeds("checkov", (), programs=("checkov",)),
    ToolNeeds("config-audit", ()),
    ToolNeeds("lynis", (), programs=("lynis",)),
    ToolNeeds("pip-audit", ("pip_audit",), distribution="pip-audit", programs=("pip-audit",)),
    ToolNeeds("x509-audit", ("cryptography",), distribution="cryptography"),
)})


def tool_needs(tool_id: str) -> ToolNeeds:
    return TOOLS[tool_id]


def package_of(module: str) -> Package:
    """The package that provides an import name."""
    return _BY_MODULE[module]


_BY_MODULE = MappingProxyType({module: item for item in PACKAGES.values() for module in item.modules})


# --------------------------------------------------------------------------- groups
@dataclass(frozen=True)
class Group:
    name: str
    description: str
    packages: tuple[str, ...] = ()
    includes: tuple[str, ...] = ()         # other groups
    programs: tuple[str, ...] = ()
    built_in: tuple[str, ...] = ()         # tools of this group that need no package


GROUPS = MappingProxyType({item.name: item for item in (
    Group("core", "Engine, rules, agent, dashboards and command line. No package is needed."),
    Group("recon", "Names, registrations and stored host data", ("dnspython", "python-whois", "ipwhois", "tldextract", "shodan", "censys")),
    Group("network", "Network and packet analysis", ("python-nmap", "scapy", "pyshark", "dpkt", "netaddr"), programs=("nmap", "tshark")),
    Group("interface-inventory", "Local network interfaces. Needs a C compiler, so it is not part of all.", ("netifaces",)),
    Group("web", "Web assessment", ("requests", "httpx", "aiohttp", "beautifulsoup4", "selenium", "playwright", "wafw00f", "mitmproxy"), programs=("chrome",)),
    Group("api", "API assessment", ("requests", "PyYAML", "schemathesis")),
    Group("infrastructure", "SMB, LDAP and containers", ("impacket", "ldap3"), programs=("docker",)),
    Group("auth", "Password hashes and tokens", ("passlib", "bcrypt", "argon2-cffi", "PyJWT", "python-jose")),
    Group("binary", "Executable files", ("pefile", "lief", "capstone", "keystone-engine", "ropper", "pwntools", "angr", "bitstring", "frida", "unicorn", "construct", "psutil")),
    Group("red-team", "All Red Team tools and the tools that both teams use", includes=("recon", "network", "web", "api", "infrastructure", "auth", "binary")),
    Group("blue-team-malware", "Suspicious files", ("yara-python", "yara-x", "oletools"), built_in=("file-triage",)),
    Group("blue-team-threat-intelligence", "Reputation and indicators", ("requests",), built_in=("ioc-match",)),
    Group("blue-team-network", "Captures", ("dpkt",), programs=("suricata",)),
    Group("blue-team-siem", "Alerts, detection rules and logs", ("requests", "pysigma", "PyYAML"), built_in=("log-analysis",)),
    Group("blue-team-forensics", "Memory, files and processes", ("volatility3", "psutil"), built_in=("file-integrity",)),
    Group("blue-team-cloud", "Cloud logs and definitions. Checkov gets an environment of its own.", programs=("checkov",), built_in=("cloudtrail",)),
    Group("blue-team-assessment", "Hardening and dependency checks", ("pip-audit",), programs=("lynis",), built_in=("config-audit",)),
    Group("blue-team-cryptography", "Certificates", ("cryptography",)),
    Group("blue-team", "All Blue Team tools", includes=(
        "blue-team-malware", "blue-team-threat-intelligence", "blue-team-network", "blue-team-siem", "blue-team-forensics", "blue-team-cloud",
        "blue-team-assessment", "blue-team-cryptography")),
    Group("blue", "Earlier name of blue-team", includes=("blue-team",)),
    Group("reporting", "PDF reports", ("reportlab",)),
    Group("dashboard", "PDF reports in the dashboard; the dashboard itself needs no package", includes=("reporting",)),
    Group("ai", "Anthropic planning provider. Installing it never contacts it.", ("anthropic",)),
    Group("sovereigneg", "SovereignEG planning provider. Installing it never contacts it.", ("openai",)),
    Group("all", "Everything except interface-inventory", includes=("red-team", "blue-team", "reporting", "ai", "sovereigneg")),
    Group("testing", "Test suite", ("pytest", "hypothesis")), Group("development", "Build tools", ("build",)),
    Group("dev", "Test suite, under its earlier name", includes=("testing",)),
)})


def group_name(value: str) -> str:
    """``blue_team_malware`` and ``blue-team-malware`` are the same group."""
    name = re.sub(r"[-_.]+", "-", value.strip().lower())
    if name not in GROUPS:
        raise ValueError(f"unknown group {value!r}; known groups: {', '.join(GROUPS)}")
    return name


def group_closure(names) -> tuple[Group, ...]:
    """The groups with everything they include, in the order of the manifest."""
    wanted, open_names = set(), [group_name(name) for name in names]
    while open_names:
        name = open_names.pop()
        if name not in wanted:
            wanted.add(name)
            open_names.extend(GROUPS[name].includes)
    return tuple(item for name, item in GROUPS.items() if name in wanted)


def group_packages(names) -> tuple[Package, ...]:
    return tuple(dict.fromkeys(PACKAGES[package.lower()] for group in group_closure(names) for package in group.packages))


def tools_using(package: str) -> tuple[str, ...]:
    """Registered tools that import this package or run a program that it brings along."""
    package = package.lower()
    return tuple(name for name, item in TOOLS.items()
                 if any(_BY_MODULE[module].name.lower() == package for module in item.modules)
                 or any(PROGRAMS[program].package.lower() == package for program in item.programs))


# --------------------------------------------------------------------------- pyproject.toml
BEGIN, END = "# BEGIN groups from registry/dependency_manifest.py", "# END groups"


def render_groups() -> str:
    """The section of ``pyproject.toml`` between the two marks."""
    lines = [BEGIN, "# Written by: python -m treatmind_security_engine.registry.dependency_manifest --write"]
    for group in GROUPS.values():
        entries = [f"treatmind-security-engine[{','.join(group.includes)}]"] if group.includes else []
        lines.append(f"# {group.description}")
        for package in (PACKAGES[name.lower()] for name in group.packages):
            if package.reason and (package.marker or package.below):
                lines.append(f"# {package.name}: {package.reason}")
            entries.append(package.requirement)
        lines += [f"{group.name} = ["] + [f'    "{item}",' for item in entries] + ["]"] if entries else [f"{group.name} = []"]
    return "\n".join([*lines, END])


def update_pyproject(text: str) -> str:
    start, end = text.index(BEGIN), text.index(END) + len(END)
    return text[:start] + render_groups() + text[end:]


def main(argv=None) -> int:
    import argparse
    from pathlib import Path
    parser = argparse.ArgumentParser(description="Write the optional groups of pyproject.toml from the manifest")
    parser.add_argument("--write", action="store_true")
    arguments = parser.parse_args(argv)
    path = Path(__file__).resolve().parents[2] / "pyproject.toml"
    if not path.is_file():
        parser.error("run this in a source checkout")
    old = path.read_text(encoding="utf-8")
    new = update_pyproject(old)
    if arguments.write and new != old:
        path.write_text(new, encoding="utf-8")
    print("pyproject.toml " + ("matches the manifest." if new == old else "was updated." if arguments.write else "differs from the manifest."))
    return 0 if new == old or arguments.write else 1


if __name__ == "__main__":
    raise SystemExit(main())
