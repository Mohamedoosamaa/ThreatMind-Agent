"""Shared behavior of the defensive adapters."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from ...core.base_scanner import BaseScanner
from ...core.execution_monitor import run_program
from ...core.result import ExecutionStatus, Finding, Severity, ToolExecution
from ...core.tool_environment import for_program_of

CONTENT_DIRECTORY = Path(__file__).with_name("content")
MAX_FINDINGS = 200
MAX_LOG_LINES = 500_000
MAX_LINE_CHARACTERS = 65_536

SEVERITY_BY_NAME = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "moderate": Severity.MEDIUM,
    "low": Severity.LOW, "informational": Severity.INFORMATIONAL, "info": Severity.INFORMATIONAL,
}


def severity_from(value: Any, default: Severity = Severity.MEDIUM) -> Severity:
    return SEVERITY_BY_NAME.get(str(value or "").strip().casefold(), default)


def module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def find_program(name: str) -> str | None:
    """Locate a console program on PATH, beside the running interpreter or in its own environment."""
    from ...registry.availability import locate_program
    return locate_program(name)


def start_command(program: str) -> list[str]:
    """How to start a program. A ``.cmd`` file made by pip uses any Python on PATH, not the one of its own environment."""
    if program.lower().endswith(".cmd"):
        script, python = Path(program).with_suffix(""), Path(program).with_name("python.exe")
        if script.is_file() and python.is_file():
            return [str(python), str(script)]
    return [program]


class AdapterError(RuntimeError):
    """A safe, already-redacted reason why a defensive tool could not finish."""


class InputDeclined(AdapterError):
    """The tool looked at the input and does not handle this kind of file. That is not a failure."""


class DefensiveScanner(BaseScanner):
    """Lifecycle shared by Blue Team adapters.

    Subclasses declare prerequisites and implement :meth:`analyze`, returning
    ``(details, findings, message)``. Unexpected failures become FAILED with the
    exception type only, because third-party messages can quote evidence.
    """

    modules: tuple[str, ...] = ()
    programs: tuple[str, ...] = ()
    configuration: tuple[str, ...] = ()

    def check_dependencies(self):
        for module in self.modules:
            if not module_available(module):
                return False, f"Install the optional Python dependency '{module}' to enable {self.name}."
        for program in self.programs:
            if find_program(program) is None:
                return False, f"The '{program}' executable was not found on PATH."
        missing = [name for name in self.configuration if not os.getenv(name)]
        if missing:
            return False, "CONFIG: Set " + ", ".join(missing) + "."
        return True, ""

    def analyze(self) -> tuple[dict[str, Any], list[Finding], str]:
        raise NotImplementedError

    def run_scan(self) -> ToolExecution:
        started = time.perf_counter()
        try:
            details, findings, message = self.analyze()
        except InputDeclined as exc:
            return ToolExecution(self.name, ExecutionStatus.SKIPPED, str(exc),
                                 duration_seconds=round(time.perf_counter() - started, 4))
        except AdapterError as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, str(exc),
                                 duration_seconds=round(time.perf_counter() - started, 4))
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED,
                                 f"{self.name} could not complete the analysis ({type(exc).__name__}).",
                                 duration_seconds=round(time.perf_counter() - started, 4))
        details = {**details, "finding_total": len(findings), "findings_truncated": len(findings) > MAX_FINDINGS}
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, message, findings[:MAX_FINDINGS],
                             round(time.perf_counter() - started, 4), details)

    # ------------------------------------------------------------------ helpers
    @property
    def path(self) -> Path:
        return Path(self.target.identifier).expanduser().resolve()

    def finding(self, title: str, description: str, severity: Severity, evidence: dict[str, Any], *,
                recommendation: str = "", confidence: float = 0.8, classification: str = "detection",
                cve: str | None = None) -> Finding:
        return Finding(title[:300], description[:2000], self.target.target_id, self.name, severity,
                       evidence=evidence, recommendation=recommendation[:1000], confidence=confidence,
                       classification=classification, cve=cve)

    def configured_path(self, variable: str, default: Path | None = None) -> Path:
        raw = os.getenv(variable)
        if not raw:
            if default is None:
                raise AdapterError(f"{variable} is not configured.")
            return default
        path = Path(raw).expanduser()
        if not path.exists():
            raise AdapterError(f"{variable} does not name an existing file or directory.")
        return path.resolve()

    def rule_files(self, variable: str, default: Path, suffixes: Iterable[str]) -> list[Path]:
        root = self.configured_path(variable, default)
        allowed = {item.casefold() for item in suffixes}
        files = [root] if root.is_file() else sorted(
            item for item in root.rglob("*") if item.is_file() and item.suffix.casefold() in allowed)
        if not files:
            raise AdapterError(f"No rule files were found for {self.name}.")
        return files[:5000]

    def run_program(self, arguments: list[str], *, timeout: float, accepted: tuple[int, ...] = (0,),
                    cwd: str | None = None) -> subprocess.CompletedProcess:
        """Run a fixed argument vector without a shell and with a bounded lifetime."""
        program = find_program(arguments[0])
        if program is None:
            raise AdapterError(f"The '{arguments[0]}' executable was not found on PATH.")
        try:
            # A program that prints one JSON document is shown by its messages only; the document is the result.
            result = run_program([*start_command(program), *arguments[1:]], timeout=timeout, cwd=cwd, env=for_program_of(self),
                                 shown=lambda line: not line.lstrip().startswith(("{", "[", "}", "]", '"')))
        except subprocess.TimeoutExpired:
            raise AdapterError(f"{arguments[0]} exceeded its {timeout:g}-second limit.") from None
        if result.returncode not in accepted:
            raise AdapterError(f"{arguments[0]} exited with status {result.returncode}.")
        return result

    def text_lines(self) -> Iterable[str]:
        with self.path.open("r", encoding="utf-8", errors="replace") as stream:
            for number, line in enumerate(stream):
                if number >= MAX_LOG_LINES:
                    self.input_truncated = True
                    return
                yield line.rstrip("\r\n")[:MAX_LINE_CHARACTERS]

    input_truncated = False


def load_json_events(lines: Iterable[str]) -> tuple[list[dict[str, Any]], int]:
    """Read JSON lines, a JSON array, or an object with ``Records``/``events``.

    Returns the event objects and how many non-empty lines were not JSON objects.
    """
    text_lines = [line for line in lines if line.strip()]
    if not text_lines:
        return [], 0
    try:
        document = json.loads("\n".join(text_lines))
    except ValueError:
        document = None
    if isinstance(document, list):
        return [item for item in document if isinstance(item, dict)], sum(not isinstance(i, dict) for i in document)
    if isinstance(document, dict):
        for key in ("Records", "records", "events"):
            if isinstance(document.get(key), list):
                return [item for item in document[key] if isinstance(item, dict)], 0
        return [document], 0
    events, rejected = [], 0
    for line in text_lines:
        try:
            value = json.loads(line)
        except ValueError:
            value = None
        if isinstance(value, dict):
            events.append(value)
        else:
            rejected += 1
    return events, rejected


def service_base_url(variable: str) -> str:
    """Validate an operator-configured service URL. HTTP is accepted for loopback only."""
    value = os.getenv(variable, "").strip().rstrip("/")
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise AdapterError(f"{variable} must be an absolute HTTP(S) URL.")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise AdapterError(f"{variable} must not embed credentials, a query, or a fragment.")
    if parts.scheme == "http" and parts.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise AdapterError(f"{variable} must use HTTPS unless the service is on loopback.")
    return value


class ServiceClient:
    """Minimal bounded HTTP client for operator-configured services.

    Redirects are refused so that credentials are never forwarded to another host,
    and response text is never included in an error.
    """

    MAX_RESPONSE_BYTES = 8 * 1024 * 1024

    def __init__(self, service: str, headers: dict[str, str], *, timeout: float = 15.0, auth=None):
        import requests
        self.service = service
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Accept": "application/json", "User-Agent": "TreatMind-Agent", **headers})
        if auth is not None:
            self.session.auth = auth

    def request(self, method: str, url: str, *, missing_ok: bool = False, **options) -> Any:
        import requests
        if urlsplit(url).hostname in {"localhost", "127.0.0.1", "::1"}:
            self.session.trust_env = False
        try:
            response = self.session.request(method, url, timeout=self.timeout, allow_redirects=False,
                                            stream=True, **options)
        except requests.RequestException as exc:
            raise AdapterError(f"{self.service} request failed ({type(exc).__name__}).") from None
        with response:
            if missing_ok and response.status_code == 404:
                return None
            if response.status_code in (401, 403):
                raise AdapterError(f"{self.service} rejected the configured access key.")
            if response.status_code == 429:
                raise AdapterError(f"{self.service} rate limit reached.")
            if response.status_code != 200:
                raise AdapterError(f"{self.service} returned HTTP {response.status_code}.")
            body = response.raw.read(self.MAX_RESPONSE_BYTES + 1, decode_content=True)
        if len(body) > self.MAX_RESPONSE_BYTES:
            raise AdapterError(f"{self.service} response exceeded the size limit.")
        self.last_body = body
        return body

    def json(self, method: str, url: str, **options) -> Any:
        body = self.request(method, url, **options)
        if body is None:
            return None
        try:
            return json.loads(body)
        except ValueError:
            raise AdapterError(f"{self.service} returned a response that is not JSON.") from None
