"""Target models with validation and safe scope matching."""
from dataclasses import dataclass, field
from pathlib import Path
import hashlib
from urllib.parse import parse_qsl, urlparse
from uuid import uuid4
import ipaddress
import re


def _is_ip(value: str) -> bool:
    try: ipaddress.ip_address(value); return True
    except ValueError: return False


@dataclass
class BaseTarget:
    identifier: str
    target_type: str
    # A default keeps subclass target_type defaults valid under dataclass field ordering.
    # Validation still rejects an omitted scope before any assessment can run.
    authorized_scope: list[str] = field(default_factory=list)
    target_id: str = field(default_factory=lambda: str(uuid4()))
    operating_system: str | None = None
    network_interface: str | None = None
    available_services: list[str] = field(default_factory=list)
    applicable_modules: list[str] = field(default_factory=list)
    # Per-assessment adapter settings; scanners validate every supplied option.
    scanner_options: dict[str, dict[str, object]] = field(default_factory=dict)

    def validate(self) -> None:
        if not self.identifier.strip():
            raise ValueError("target identifier cannot be empty")
        if not self.authorized_scope:
            raise ValueError("at least one explicit authorized scope entry is required")
        if not any(self.scope_matches(rule) for rule in self.authorized_scope):
            raise ValueError("target is not covered by its authorized scope")

    def scope_matches(self, rule: str) -> bool:
        return self.identifier.casefold() == rule.strip().casefold()


@dataclass
class NetworkTarget(BaseTarget):
    target_type: str = "network"
    def validate(self):
        try:
            ipaddress.ip_network(self.identifier, strict=False)
        except ValueError:
            try: ipaddress.ip_address(self.identifier)
            except ValueError as exc: raise ValueError("network target must be an IP address or CIDR") from exc
        super().validate()

    def scope_matches(self, rule: str) -> bool:
        try:
            if "/" in self.identifier:
                requested = ipaddress.ip_network(self.identifier, strict=False)
                allowed = ipaddress.ip_network(rule, strict=False)
                return requested.version == allowed.version and requested.subnet_of(allowed)
            address = ipaddress.ip_address(self.identifier)
            return address in ipaddress.ip_network(rule, strict=False)
        except ValueError:
            return self.identifier == rule.strip()


def web_scope_covers(scope, url: str, own_address: str) -> bool:
    """Whether host and port of ``url`` are covered.

    An entry with a port covers that port. An entry without one covers only the port of ``own_address``,
    the address that a person entered, because another port is often another application.
    """
    def host_and_port(text):
        parts = urlparse(text if "://" in text else "//" + text)
        return (parts.hostname or "").casefold().rstrip("."), parts.port, parts.scheme
    try:
        host, port, scheme = host_and_port(url)
        port = port or {"http": 80, "https": 443}.get(scheme)
        _, own_port, own_scheme = host_and_port(own_address)
        own_port = own_port or {"http": 80, "https": 443}.get(own_scheme)
        return bool(host) and any(host == entry_host and port == (entry_port or own_port)
                                  for entry_host, entry_port, _ in map(host_and_port, scope))
    except ValueError:
        return False


@dataclass
class WebTarget(BaseTarget):
    target_type: str = "web"
    def validate(self):
        parsed = urlparse(self.identifier)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("web target must be an absolute HTTP(S) URL")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("web target URL must not embed credentials; configure authentication through a protected integration")
        sensitive_query_names = {"password", "passwd", "secret", "token", "access_token", "refresh_token", "api_key", "apikey", "authorization", "auth", "credential", "session", "jwt"}
        if any(key.casefold() in sensitive_query_names for key, _ in parse_qsl(parsed.query, keep_blank_values=True)):
            raise ValueError("web target URL must not embed credential or token query parameters")
        super().validate()

    def scope_matches(self, rule: str) -> bool:
        return web_scope_covers([rule], self.identifier, self.identifier)


@dataclass
class APITarget(WebTarget):
    target_type: str = "api"
    base_url: str | None = None
    timeout: float = 8.0
    max_cases: int = 5
    concurrency: int = 1
    auth_env: str | None = None
    allow_state_changing: bool = False
    isolated_test_environment: bool = False

    def validate(self):
        # identifier is either the spec URL or a local spec file; base_url names the API under test.
        parsed = urlparse(self.identifier)
        is_url = parsed.scheme in ("http", "https") and bool(parsed.hostname)
        if not is_url and not Path(self.identifier).is_file():
            raise ValueError("API specification must be a local JSON/YAML file or an HTTP(S) URL")
        candidate = self.base_url or (self.identifier if is_url else None)
        if not candidate:
            raise ValueError("base_url is required when the OpenAPI specification is a local file")
        endpoint = urlparse(candidate)
        if endpoint.scheme not in ("http", "https") or not endpoint.hostname:
            raise ValueError("API base_url must be an absolute HTTP(S) URL")
        if endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:
            raise ValueError("API base_url must not embed credentials, query tokens, or fragments")
        if is_url and (parsed.username or parsed.password or parsed.query):
            raise ValueError("OpenAPI URL must not embed credentials or query tokens; configure credentials through the environment")
        if not self.authorized_scope:
            raise ValueError("at least one explicit authorized scope entry is required")
        host = endpoint.hostname.casefold()
        allowed = { (urlparse(s if "://" in s else "https://" + s).hostname or "").casefold() for s in self.authorized_scope }
        if host not in allowed:
            raise ValueError("API base_url host is outside authorized scope")
        if is_url and parsed.hostname.casefold() not in allowed:
            raise ValueError("OpenAPI specification URL host is outside authorized scope")
        if not (1 <= self.max_cases <= 50): raise ValueError("max_cases must be between 1 and 50")
        if not (1 <= self.concurrency <= 4): raise ValueError("concurrency must be between 1 and 4")
        if not (1 <= self.timeout <= 60): raise ValueError("timeout must be between 1 and 60 seconds")
        if self.allow_state_changing:
            if not self.isolated_test_environment: raise ValueError("state-changing tests require isolated_test_environment=True")
            import ipaddress
            address = ipaddress.ip_address(endpoint.hostname) if _is_ip(endpoint.hostname) else None
            if endpoint.hostname not in {"localhost", "127.0.0.1", "::1"} and not (address and address.is_private):
                raise ValueError("state-changing tests require a loopback or private isolated API host")
        super(WebTarget, self).validate()

    def scope_matches(self, rule: str) -> bool:
        endpoint = self.base_url or (self.identifier if "://" in self.identifier else "")
        return web_scope_covers([rule], endpoint, endpoint)


@dataclass
class DomainTarget(BaseTarget):
    target_type: str = "domain"
    def validate(self):
        host = self.identifier.rstrip(".").encode("idna").decode("ascii")
        if len(host) > 253 or not re.fullmatch(r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*", host):
            raise ValueError("target must be a valid domain or hostname")
        self.identifier = host.lower()
        super().validate()

    def scope_matches(self, rule: str) -> bool:
        return self.identifier.casefold() == rule.strip().rstrip(".").casefold()


@dataclass
class IPAddressTarget(BaseTarget):
    target_type: str = "ip"
    def validate(self):
        try: ipaddress.ip_address(self.identifier)
        except ValueError as exc: raise ValueError("target must be a valid IP address") from exc
        super().validate()

    def scope_matches(self, rule: str) -> bool:
        try: return ipaddress.ip_address(self.identifier) in ipaddress.ip_network(rule, strict=False)
        except ValueError: return False


@dataclass
class CaptureTarget(BaseTarget):
    target_type: str = "pcap"
    def validate(self):
        if not Path(self.identifier).is_file(): raise ValueError("capture target must be an existing file")
        if Path(self.identifier).suffix.casefold() not in {".pcap", ".pcapng", ".cap"}:
            raise ValueError("capture target must use .pcap, .pcapng, or .cap extension")
        super().validate()


@dataclass
class InterfaceTarget(BaseTarget):
    target_type: str = "interface"
    def validate(self):
        if not self.identifier.strip(): raise ValueError("interface name is required")
        super().validate()


@dataclass
class BinaryTarget(BaseTarget):
    target_type: str = "binary"
    architecture: str | None = None
    max_file_size_bytes: int | None = None
    file_name: str = field(init=False, default="")
    file_size: int = field(init=False, default=0)
    file_extension: str = field(init=False, default="")
    file_format: str = field(init=False, default="unknown")
    sha256: str = field(init=False, default="")
    file_metadata: dict = field(init=False, default_factory=dict)

    def validate(self):
        path = Path(self.identifier).expanduser()
        if not path.is_file():
            raise ValueError("binary target must be an existing regular file")
        try:
            stat = path.stat()
            limit = self.max_file_size_bytes or int(__import__("os").getenv("TREATMIND_MAX_BINARY_BYTES", str(100 * 1024 * 1024)))
            if limit <= 0 or stat.st_size > limit:
                raise ValueError(f"binary exceeds configured maximum size ({limit} bytes)")
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                prefix = stream.read(4096)
                digest.update(prefix)
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
        except OSError as exc:
            raise ValueError("binary target must be readable") from exc
        if prefix.startswith(b"MZ"):
            detected = "PE"
            if len(prefix) < 0x40:
                raise ValueError("malformed PE file: DOS header is truncated")
            pe_offset = int.from_bytes(prefix[0x3C:0x40], "little")
            if pe_offset < 0x40 or pe_offset + 6 > stat.st_size:
                raise ValueError("malformed PE file: NT header offset is invalid")
            with path.open("rb") as stream:
                stream.seek(pe_offset)
                nt_header = stream.read(6)
            if len(nt_header) != 6 or nt_header[:4] != b"PE\0\0":
                raise ValueError("malformed PE file: PE signature is invalid")
            machine = int.from_bytes(nt_header[4:6], "little")
            architecture = {0x14C: "x86", 0x8664: "x86_64", 0x1C0: "arm", 0xAA64: "aarch64"}.get(machine, f"unknown:0x{machine:x}")
        elif prefix.startswith(b"\x7fELF"):
            detected = "ELF"
            if len(prefix) < 20 or prefix[4] not in (1, 2) or prefix[5] not in (1, 2):
                raise ValueError("malformed ELF file: identification header is invalid")
            expected_header_size = 52 if prefix[4] == 1 else 64
            if stat.st_size < expected_header_size or len(prefix) < expected_header_size:
                raise ValueError("malformed ELF file: header is truncated")
            size_offset = 40 if prefix[4] == 1 else 52
            byteorder = "little" if prefix[5] == 1 else "big"
            if int.from_bytes(prefix[size_offset:size_offset + 2], byteorder) != expected_header_size:
                raise ValueError("malformed ELF file: header size is invalid")
            endian = "little" if prefix[5] == 1 else "big"
            machine = int.from_bytes(prefix[18:20], endian)
            architecture = {3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64", 8: "mips", 20: "ppc", 21: "ppc64"}.get(machine, f"unknown:{machine}")
        elif prefix[:4] in {b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}:
            detected = "Mach-O"
            if len(prefix) < 8:
                raise ValueError("malformed Mach-O file: header is truncated")
            endian = "little" if prefix[:4] in {b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"} else "big"
            cpu = int.from_bytes(prefix[4:8], endian)
            architecture = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "aarch64"}.get(cpu, f"unknown:0x{cpu:x}")
        else:
            detected = "raw"
        self.file_name = path.name
        self.file_size = stat.st_size
        self.file_extension = path.suffix.casefold()
        self.file_format = detected
        if self.architecture is None:
            self.architecture = locals().get("architecture")
        self.sha256 = digest.hexdigest()
        self.file_metadata = {"size_bytes": stat.st_size, "extension": self.file_extension, "modified_utc_epoch": stat.st_mtime, "readable": True}
        super().validate()


@dataclass
class LinuxTarget(NetworkTarget):
    target_type: str = "linux"
    operating_system: str | None = "Linux"


@dataclass
class WindowsTarget(NetworkTarget):
    target_type: str = "windows"
    operating_system: str | None = "Windows"


@dataclass
class DockerTarget(BaseTarget):
    target_type: str = "docker"
    def validate(self):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", self.identifier):
            raise ValueError("invalid container identifier")
        super().validate()


@dataclass
class AuthenticationTarget(BaseTarget):
    """Local-only assessment handle; secrets and tokens are read separately from env."""
    target_type: str = "auth"
    def validate(self):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", self.identifier):
            raise ValueError("invalid authentication assessment identifier")
        super().validate()
