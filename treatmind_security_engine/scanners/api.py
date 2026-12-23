"""Conservative OpenAPI testing with Schemathesis-generated, scope-bound cases."""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urljoin, urlparse

from ..core.base_scanner import BaseScanner
from ..core.result import ExecutionStatus, Finding, Severity, ToolExecution
from ..targets import APITarget
from ..targets.base_target import web_scope_covers

MAX_SPEC_BYTES = 2_000_000
READING_METHODS = {"GET", "HEAD", "OPTIONS"}
STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}


def _schema_summary(document):
    paths = document.get("paths", {})
    endpoints = []
    for path, item in paths.items():
        if not isinstance(item, dict): continue
        inherited = item.get("parameters", [])
        for method, operation in item.items():
            if method.lower() not in {"get", "head", "options", "post", "put", "patch", "delete", "trace"} or not isinstance(operation, dict): continue
            params = list(inherited) + list(operation.get("parameters", []))
            endpoints.append({"path": path, "method": method.upper(), "operation_id": operation.get("operationId"), "parameters": [{"name": p.get("name"), "in": p.get("in"), "required": p.get("required", False), "schema": p.get("schema")} for p in params], "request_body": operation.get("requestBody"), "responses": operation.get("responses", {}), "security_required": "security" in operation or "security" in document})
    return endpoints


def _external_refs(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "$ref" and isinstance(child, str) and not child.startswith("#"):
                yield child
            yield from _external_refs(child)
    elif isinstance(value, list):
        for child in value: yield from _external_refs(child)


def parse_specification(text):
    """Parse an OpenAPI document and refuse everything that would load something else."""
    try:
        document = json.loads(text)
    except ValueError:
        import yaml
        try: document = yaml.safe_load(text)
        except Exception as exc: raise ValueError(f"Invalid JSON/YAML OpenAPI specification: {type(exc).__name__}") from exc
    if not isinstance(document, dict): raise ValueError("OpenAPI document root must be an object")
    version = document.get("openapi")
    swagger = document.get("swagger")
    if not ((isinstance(version, str) and version.startswith("3.")) or swagger == "2.0"):
        raise ValueError("Only OpenAPI 3.x and Swagger 2.0 specifications are supported")
    if not isinstance(document.get("paths"), dict): raise ValueError("OpenAPI specification must contain a paths object")
    if list(_external_refs(document)): raise ValueError("External $ref resolution is disabled; bundle references into the authorized specification")
    return document


def _base_url(target, document):
    if target.base_url:
        return target.base_url
    source_url = target.identifier
    declared = document.get("servers", [])
    if declared and isinstance(declared[0], dict) and declared[0].get("url"):
        return urljoin(source_url, declared[0]["url"])
    if document.get("host"):
        schemes = document.get("schemes") or [urlparse(source_url).scheme]
        return f"{schemes[0]}://{document['host']}{document.get('basePath', '')}"
    parsed_source = urlparse(source_url)
    return f"{parsed_source.scheme}://{parsed_source.netloc}"


def _allowed_methods(target):
    return READING_METHODS | (STATE_CHANGING if target.allow_state_changing and target.isolated_test_environment else set())


def planned_operations(target, text=None):
    """The base address and every (method, path) that a test of this target may call. Reads a local file, never the network."""
    if text is None:
        path = Path(target.identifier)
        if path.stat().st_size > MAX_SPEC_BYTES: raise ValueError("OpenAPI specification exceeds 2 MB size limit")
        text = path.read_text(encoding="utf-8-sig")
    try:
        document = parse_specification(text)
    except ImportError:
        raise ValueError("PyYAML is needed to read this specification") from None
    base = _base_url(target, document)
    own = target.base_url or target.identifier
    if not web_scope_covers(target.authorized_scope, base, own if "://" in own else base): raise ValueError("API base URL is outside authorized scope")
    allowed = _allowed_methods(target)
    return base, tuple((item["method"], item["path"]) for item in _schema_summary(document) if item["method"] in allowed)


class SchemathesisScanner(BaseScanner):
    name = "schemathesis"
    supported_target_types = {"api"}
    _step = _supplied = _approved = None

    def initialize(self, target):
        super().initialize(target)
        self.raw_results = {}

    def validate_target(self, target):
        super().validate_target(target)
        if not isinstance(target, APITarget): raise ValueError("SchemathesisScanner requires an APITarget")
        target.validate()

    def check_dependencies(self):
        try: available = importlib.util.find_spec("schemathesis") is not None
        except (ImportError, ValueError): available = False
        return available, "Install the 'schemathesis' dependency." if not available else ""

    def apply_limits(self, limits):
        self._step = limits.options.get("step")
        self._supplied = limits.options.get("document")
        self._approved = limits.options.get("operations")

    def _load_document(self):
        if self._supplied is not None:
            return parse_specification(self._supplied), self._supplied, "file"
        import requests
        source = self.target.identifier
        if urlparse(source).scheme in {"http", "https"}:
            url = source
            for _ in range(1 if self._step else 6):
                if not self._url_authorized(url): raise ValueError("OpenAPI specification URL is outside authorized scope")
                response = requests.get(url, timeout=self.target.timeout, allow_redirects=False, verify=True,
                                        stream=True, headers={"Accept": "application/json, application/yaml, text/yaml"})
                if response.status_code in {301, 302, 303, 307, 308} and response.headers.get("Location"):
                    url = urljoin(url, response.headers["Location"])
                    response.close()
                    continue
                try:
                    response.raise_for_status()
                    content_length = response.headers.get("Content-Length")
                    if content_length is not None:
                        try:
                            declared_length = int(content_length)
                        except (TypeError, ValueError):
                            declared_length = None
                        if declared_length is not None and declared_length > MAX_SPEC_BYTES:
                            raise ValueError("OpenAPI specification exceeds 2 MB size limit")
                    content = bytearray()
                    for chunk in response.iter_content(chunk_size=64 * 1024):
                        if not chunk:
                            continue
                        if len(content) + len(chunk) > MAX_SPEC_BYTES:
                            raise ValueError("OpenAPI specification exceeds 2 MB size limit")
                        content.extend(chunk)
                    encoding = response.encoding or "utf-8-sig"
                    text = bytes(content).decode(encoding)
                finally:
                    response.close()
                break
            else: raise ValueError("OpenAPI specification redirect limit exceeded")
            loader = "file"
        else:
            path = Path(source)
            if path.stat().st_size > MAX_SPEC_BYTES:
                raise ValueError("OpenAPI specification exceeds 2 MB size limit")
            with path.open("rb") as stream:
                content = stream.read(MAX_SPEC_BYTES + 1)
            if len(content) > MAX_SPEC_BYTES:
                raise ValueError("OpenAPI specification exceeds 2 MB size limit")
            text = content.decode("utf-8-sig")
            loader = "path"
        return parse_specification(text), text, loader

    def _url_authorized(self, url):
        own = self.target.base_url or self.target.identifier
        return web_scope_covers(self.target.authorized_scope, url, own if "://" in own else url)

    def _finding(self, title, description, severity, evidence, classification):
        return Finding(title, description, self.target.target_id, self.name, severity, evidence=evidence, recommendation="Review the API contract and reproduce safely in the authorized test environment.", confidence=0.8, classification=classification)

    def parse_results(self, raw):
        findings = []
        for test in raw.get("tests", []):
            if test.get("validation_errors"):
                findings.append(self._finding("API response contract violation", "Schemathesis detected a response that did not conform to the declared API contract. This is not by itself proof of an exploitable vulnerability.", Severity.LOW, {k: test.get(k) for k in ("method", "path", "status_code", "validation_errors")}, "contract_violation"))
            if isinstance(test.get("status_code"), int) and test["status_code"] >= 500:
                findings.append(self._finding("API server error on generated case", "A generated schema-based request produced a 5xx response. Review for reproducibility and information disclosure.", Severity.MEDIUM, {k: test.get(k) for k in ("method", "path", "status_code", "content_type", "error_type")}, "potential_risk"))
            if test.get("error_type"):
                findings.append(self._finding("API case execution error", "A schema-generated request could not be completed or validated.", Severity.INFORMATIONAL, {k: test.get(k) for k in ("method", "path", "error_type")}, "observation"))
        raw["findings"] = findings
        return raw

    def generate_findings(self, parsed): return parsed.get("findings", [])

    def _operation_case(self, operation, mode):
        from hypothesis import find, settings
        return find(operation.as_strategy(mode), lambda case: True, settings=settings(max_examples=1, derandomize=True, database=None, deadline=None))

    def _execute_case(self, item, base_url, headers):
        operation, case = item
        output = {"method": operation.method.upper(), "path": operation.path, "operation_id": operation.schema.get_operation_id(operation), "status_code": None, "content_type": None, "validation_errors": [], "error_type": None}
        response = None
        try:
            response = case.call(base_url=base_url, headers=headers, timeout=self.target.timeout)
            output["status_code"] = getattr(response, "status_code", None)
            output["content_type"] = (getattr(response, "headers", {}) or {}).get("content-type")
            try:
                operation.validate_response(response, case=case)
            except Exception as exc:
                output["error_type"] = type(exc).__name__
                code = getattr(exc, "code", None)
                if code: output["validation_errors"].append(str(code))
                for failure in getattr(exc, "exceptions", ()):
                    failure_code = getattr(failure, "code", None)
                    if failure_code: output["validation_errors"].append(str(failure_code))
        except Exception as exc:
            output["error_type"] = type(exc).__name__
            # Schemathesis failures include status/schema assertion codes. Do not include reprs
            # because they can contain URL parameters or authentication material.
            code = getattr(exc, "code", None)
            if code: output["validation_errors"].append(str(code))
            for failure in getattr(exc, "exceptions", ()):
                failure_code = getattr(failure, "code", None)
                if failure_code: output["validation_errors"].append(str(failure_code))
        return output

    def run_scan(self):
        start = time.perf_counter()
        try:
            self.validate_target(self.target)
            document, text, source_kind = self._load_document()
            if self._step == "specification":
                # First of two steps: the listed paths must be approved before any of them is called.
                return ToolExecution(self.name, ExecutionStatus.COMPLETED, "The specification was read.",
                                     details={"specification_text": text}, duration_seconds=round(time.perf_counter() - start, 4))
            import schemathesis
            from schemathesis.generation.modes import GenerationMode
            base_url = _base_url(self.target, document)
            if not self._url_authorized(base_url): raise ValueError("API base URL is outside authorized scope")
            schema = schemathesis.openapi.from_path(self.target.identifier) if source_kind == "path" else schemathesis.openapi.from_file(text)
            endpoints = _schema_summary(document)
            headers = {}
            if self.target.auth_env:
                token = os.getenv(self.target.auth_env)
                if not token: raise ValueError(f"Configured auth environment variable '{self.target.auth_env}' is missing")
                headers["Authorization"] = f"Bearer {token}"
            allowed = _allowed_methods(self.target)
            selected = []
            skips = []
            for result in schema.get_all_operations():
                if result.__class__.__name__ != "Ok":
                    skips.append({"reason": "invalid_operation"}); continue
                operation = result.ok()
                method = operation.method.upper()
                if method not in allowed:
                    skips.append({"method": method, "path": operation.path, "reason": "state_changing_method_requires_isolated_opt_in"}); continue
                if self._approved is not None and (method, operation.path) not in self._approved:
                    skips.append({"method": method, "path": operation.path, "reason": "not_approved"}); continue
                if len(selected) >= self.target.max_cases: break
                # Positive then negative boundary case for GET, HEAD and OPTIONS. State changes are
                # opt-in and get only a single positive example to limit side effects.
                modes = [GenerationMode.POSITIVE] if method in STATE_CHANGING else [GenerationMode.POSITIVE, GenerationMode.NEGATIVE]
                for mode in modes:
                    if len(selected) >= self.target.max_cases: break
                    try: selected.append((operation, self._operation_case(operation, mode)))
                    except Exception as exc: skips.append({"method": method, "path": operation.path, "reason": f"case_generation_{type(exc).__name__}"})
            if self.target.concurrency == 1:
                tests = [self._execute_case(item, base_url, headers) for item in selected]
            else:
                with ThreadPoolExecutor(max_workers=self.target.concurrency) as pool:
                    futures = [pool.submit(self._execute_case, item, base_url, headers) for item in selected]
                    tests = [future.result() for future in as_completed(futures)]
            raw = {"specification": self.target.identifier, "base_url": base_url, "openapi_version": document.get("openapi", document.get("swagger")), "endpoints": endpoints, "tests": tests, "skipped_operations": skips, "profile": {"max_cases": self.target.max_cases, "concurrency": self.target.concurrency, "allowed_methods": sorted(allowed), "timeout": self.target.timeout}, "execution_duration_seconds": round(time.perf_counter() - start, 4)}
            parsed = self.parse_results(raw)
            self.raw_results = parsed
            return ToolExecution(self.name, ExecutionStatus.COMPLETED, "Schemathesis-generated cases executed; findings classify contract and behavior observations.", parsed["findings"], raw["execution_duration_seconds"])
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"API assessment failed: {type(exc).__name__}: {str(exc)[:180]}", duration_seconds=round(time.perf_counter() - start, 4))


def register_api_plugins(plugin_manager):
    plugin_manager.register(SchemathesisScanner)
    return plugin_manager
