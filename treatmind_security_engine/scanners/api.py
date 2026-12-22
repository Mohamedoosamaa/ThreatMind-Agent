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

MAX_SPEC_BYTES = 2_000_000
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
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


class SchemathesisScanner(BaseScanner):
    name = "schemathesis"
    supported_target_types = {"api"}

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

    def _load_document(self):
        import yaml
        import requests
        source = self.target.identifier
        if urlparse(source).scheme in {"http", "https"}:
            url = source
            for _ in range(6):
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
        try: document = yaml.safe_load(text)
        except Exception as exc: raise ValueError(f"Invalid JSON/YAML OpenAPI specification: {type(exc).__name__}") from exc
        if not isinstance(document, dict): raise ValueError("OpenAPI document root must be an object")
        version = document.get("openapi")
        swagger = document.get("swagger")
        if not ((isinstance(version, str) and version.startswith("3.")) or swagger == "2.0"):
            raise ValueError("Only OpenAPI 3.x and Swagger 2.0 specifications are supported")
        if not isinstance(document.get("paths"), dict): raise ValueError("OpenAPI specification must contain a paths object")
        refs = list(_external_refs(document))
        if refs: raise ValueError("External $ref resolution is disabled; bundle references into the authorized specification")
        return document, text, loader

    def _url_authorized(self, url):
        host = (urlparse(url).hostname or "").casefold()
        return any(host == (urlparse(entry if "://" in entry else "https://" + entry).hostname or "").casefold() for entry in self.target.authorized_scope)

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
            import schemathesis
            from schemathesis.generation.modes import GenerationMode
            document, text, source_kind = self._load_document()
            base_url = self.target.base_url
            if not base_url:
                source_url = self.target.identifier
                declared = document.get("servers", [])
                if declared and isinstance(declared[0], dict) and declared[0].get("url"):
                    base_url = urljoin(source_url, declared[0]["url"])
                elif document.get("host"):
                    schemes = document.get("schemes") or [urlparse(source_url).scheme]
                    base_url = f"{schemes[0]}://{document['host']}{document.get('basePath', '')}"
                else:
                    parsed_source = urlparse(source_url)
                    base_url = f"{parsed_source.scheme}://{parsed_source.netloc}"
            if not self._url_authorized(base_url): raise ValueError("API base URL is outside authorized scope")
            schema = schemathesis.openapi.from_path(self.target.identifier) if source_kind == "path" else schemathesis.openapi.from_file(text)
            endpoints = _schema_summary(document)
            headers = {}
            if self.target.auth_env:
                token = os.getenv(self.target.auth_env)
                if not token: raise ValueError(f"Configured auth environment variable '{self.target.auth_env}' is missing")
                headers["Authorization"] = f"Bearer {token}"
            allowed = SAFE_METHODS | (STATE_CHANGING if self.target.allow_state_changing and self.target.isolated_test_environment else set())
            selected = []
            skips = []
            for result in schema.get_all_operations():
                if result.__class__.__name__ != "Ok":
                    skips.append({"reason": "invalid_operation"}); continue
                operation = result.ok()
                method = operation.method.upper()
                if method not in allowed:
                    skips.append({"method": method, "path": operation.path, "reason": "state_changing_method_requires_isolated_opt_in"}); continue
                if len(selected) >= self.target.max_cases: break
                # Positive then negative boundary case for safe methods. State changes are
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
