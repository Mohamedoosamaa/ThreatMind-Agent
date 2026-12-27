import csv
import io
import json
from pathlib import Path
from pathlib import PurePosixPath

import importlib.util

import pytest

from treatmind_security_engine import (
    AssessmentResult, EngineConfig, ExecutionStatus, Finding, PluginManager,
    ReportGenerationError, ReportGenerator, SecurityEngine, Severity, ToolExecution,
)
from treatmind_security_engine.core import BaseScanner
from treatmind_security_engine.targets import NetworkTarget

_HAS_REPORTLAB = importlib.util.find_spec("reportlab") is not None


def assessment(title="Weak policy", description="Review café policy", evidence=None):
    finding = Finding(title, description, "target-1", "phase10-test", Severity.HIGH,
                      evidence=evidence or {"host": "192.0.2.8", "port": 443},
                      recommendation="Update the policy.", classification="configuration_warning")
    result = AssessmentResult("target-1", ["192.0.2.0/24"])
    result.executions = [ToolExecution("phase10-test", ExecutionStatus.COMPLETED, findings=[finding], details={"evidence_mode": "static"})]
    result.started_at = "2026-01-01T00:00:00+00:00"
    result.completed_at = "2026-01-01T00:01:00+00:00"
    from treatmind_security_engine.core.assessment import FindingCorrelator, FindingDeduplicator, FindingNormalizer, RiskAssessmentEngine
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    normalized = FindingNormalizer().normalize(result.executions, target)
    deduped = FindingDeduplicator().deduplicate(normalized)
    result.consolidated = RiskAssessmentEngine().assess(deduped, result.assessment_id, target, result.scope,
                                                        result.started_at, result.completed_at, result.executions,
                                                        FindingCorrelator().correlate(deduped))
    return result


@pytest.mark.parametrize("format", ["json", "html", "csv", "pdf"])
def test_generates_all_report_formats(tmp_path, format):
    if format == "pdf":
        pytest.importorskip("reportlab")
    path = ReportGenerator().generate(assessment(), format, tmp_path)
    assert path.parent == tmp_path.resolve()
    assert path.is_file() and path.stat().st_size > 100
    if format == "json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload["schema_version"] == "1.0"
        assert payload["findings"][0]["title"] == "Weak policy"
    elif format == "html":
        assert "Weak policy" in path.read_text(encoding="utf-8")
    elif format == "csv":
        rows = list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8-sig"))))
        assert len(rows) == 1 and rows[0]["Title"] == "Weak policy"
    else:
        assert path.read_bytes().startswith(b"%PDF-")


def test_redacts_nested_secrets_raw_bodies_and_filesystem_paths(tmp_path):
    result = assessment(evidence={
        "host": "192.0.2.8", "authorization": "Bearer top-secret-token", "api_key": "api-secret",
        "response_body": "password=super-secret", "path": r"C:\Users\alice\private\sample.bin",
        "note": "Authorization: Bearer eyJabcdefghijk.abcdefghijk.abcdefghijk",
        "endpoint_url": "https://user:pass@example.test/api?access_token=url-secret",
        "detail": r"request came from C:\Users\alice\Downloads\input.bin",
    })
    path = ReportGenerator().generate(result, "json", tmp_path)
    rendered = path.read_text(encoding="utf-8")
    for secret in ("top-secret-token", "api-secret", "super-secret", "alice", "eyJabcdefghijk", "url-secret", "user:pass"):
        assert secret not in rendered
    assert "sample.bin" in rendered


def test_windows_and_unix_absolute_paths_are_sanitized_cross_platform(monkeypatch):
    from treatmind_security_engine.reporting import generator

    # Simulate POSIX path semantics while sanitizing Windows evidence, as on Kali.
    monkeypatch.setattr(generator, "Path", PurePosixPath)
    sanitized = generator._sanitize({
        "outer": [{
            "windows_path": r"C:\Users\alice\private\sample.bin",
            "unix_path": "/home/alice/private/sample.bin",
            "detail": r"Loaded from C:\Users\alice\Downloads\input.bin",
        }]
    })
    rendered = json.dumps(sanitized)
    assert "alice" not in rendered
    assert "sample.bin" in rendered
    assert "input.bin" not in rendered


def test_unix_absolute_paths_keep_only_basename_in_report_data():
    from treatmind_security_engine.reporting.generator import _sanitize

    sanitized = _sanitize({"nested": {"path": "/home/alice/private/sample.bin"}})
    assert sanitized == {"nested": {"path": "sample.bin"}}


@pytest.mark.parametrize("text", [
    "See http://192.0.2.8:8080/admin/login and https://example.test/a/b?x=1.", "ftp://files.example.test/pub", "ws://127.0.0.1:9/x"])
def test_addresses_in_prose_stay_complete(text):
    from treatmind_security_engine.reporting.generator import _sanitize
    assert _sanitize({"note": text}) == {"note": text}


@pytest.mark.parametrize("path", [
    r"C:\Users\alice\key.txt", "C:/Users/alice/key.txt", "C://Users/alice/key.txt", r"\\server\alice\key.txt", r"d:\alice"])
@pytest.mark.parametrize("before", ["Opened ", "path=", "file:///", "in", '"', "http://example.test/ and "])
def test_private_windows_paths_in_prose_are_still_removed(before, path):
    from treatmind_security_engine.reporting.generator import _sanitize
    if before == "in" and "://" in path:
        pytest.skip("inC:// is written like the beginning of an address")
    assert "alice" not in _sanitize({"note": "x " + before + path})["note"]


@pytest.mark.parametrize("folder", ["/home/alice/evidence/", "C:\\Users\\alice\\evidence\\"])
def test_paths_as_names_of_entries_are_shortened_too(folder):
    from treatmind_security_engine.reporting.generator import _sanitize
    value = {"asset_risks": {folder + "auth.log": {"risk_score": 1}, folder + "old/" + "auth.log": {"risk_score": 2}, "192.0.2.8": {"risk_score": 3}}, "password": "x"}
    shown = _sanitize(value)
    assert shown["asset_risks"] == {"auth.log": {"risk_score": 1}, "auth.log (2)": {"risk_score": 2}, "192.0.2.8": {"risk_score": 3}} and shown["password"] == "[REDACTED]"


def test_product_identifiers_are_no_windows_paths():
    from treatmind_security_engine.reporting.generator import _sanitize
    value = {"cpe": ["cpe:/a:vsftpd:vsftpd:2.3.4", "cpe:/o:linux:linux_kernel"], "note": "It is cpe:/a:apache:http_server:2.2.8."}
    assert _sanitize(value) == value
    assert "alice" not in _sanitize({"note": "x cpe:/Users/alice/a.txt and cpC:/Users/alice"})["note"]


def test_the_commands_and_settings_of_a_tool_are_readable(tmp_path):
    result = assessment()
    result.consolidated.scanner_execution_summary["executions"][0]["details"] = {
        "commands": [{"stage": "Find open ports", "arguments": "-n -sT", "seconds": 1.5, "outcome": "completed"}], "profile": "connect", "results": ["x" * 50] * 100, "timed_out": False}
    page = ReportGenerator().generate(result, "html", tmp_path).read_text(encoding="utf-8")
    assert "phase10-test -n -sT  [Find open ports: completed after 1.5 s]" in page and "It is in the JSON report." in page and "x" * 50 not in page


def test_html_escapes_untrusted_content(tmp_path):
    result = assessment("<script>alert(1)</script>", "<img src=x onerror=alert(1)>")
    path = ReportGenerator().generate(result, "html", tmp_path)
    source = path.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in source
    assert "&lt;script&gt;" in source and "&lt;img" in source


def test_csv_neutralizes_spreadsheet_formula_cells(tmp_path):
    result = assessment("=1+1", "+cmd|' /C calc'!A0", evidence={"host": "192.0.2.8", "note": "@SUM(1,1)"})
    path = ReportGenerator().generate(result, "csv", tmp_path)
    rows = list(csv.DictReader(io.StringIO(path.read_text(encoding="utf-8-sig"))))
    assert rows[0]["Title"] == "'=1+1"
    assert rows[0]["Description"].startswith("'+cmd")


def test_all_reports_carry_nmap_configuration_and_incomplete_coverage(tmp_path):
    result = assessment()
    summary = result.consolidated.scanner_execution_summary
    summary["coverage_complete"] = False
    summary["executions"][0]["tool"] = "nmap"
    summary["executions"][0]["status"] = "REQUIRES_CONFIGURATION"
    summary["executions"][0]["details"] = {
        "profile": "custom", "port_selection": "22,80,443", "process_timeout_seconds": 90,
        "host_timeout_seconds": 60, "started_at": "2026-01-01T00:00:00+00:00",
        "completed_at": "2026-01-01T00:01:00+00:00", "evidence_mode": "tool_output",
    }
    summary["executions"][0]["message"] = "Scanner requires configuration."
    result.consolidated.assessment_warnings.append("Incomplete Nmap coverage.")

    kinds = ("json", "html", "csv") + (("pdf",) if _HAS_REPORTLAB else ())
    generated = {kind: ReportGenerator().generate(result, kind, tmp_path) for kind in kinds}
    payload = json.loads(generated["json"].read_text(encoding="utf-8"))
    details = payload["scanner_execution_summary"]["executions"][0]["details"]
    assert details["profile"] == "custom" and details["port_selection"] == "22,80,443"
    assert details["process_timeout_seconds"] == 90 and details["host_timeout_seconds"] == 60
    assert "Incomplete Nmap coverage" in json.dumps(payload)
    html_source = generated["html"].read_text(encoding="utf-8")
    assert "REQUIRES_CONFIGURATION" in html_source and "process_timeout_seconds" in html_source
    csv_rows = list(csv.DictReader(io.StringIO(generated["csv"].read_text(encoding="utf-8-sig"))))
    assert "port_selection" in csv_rows[0]["Assessment Context"]
    if _HAS_REPORTLAB:
        assert generated["pdf"].read_bytes().startswith(b"%PDF-")


def test_empty_and_large_unicode_long_findings_are_supported(tmp_path):
    empty = AssessmentResult("empty", ["192.0.2.0/24"])
    empty_path = ReportGenerator().generate(empty, "csv", tmp_path)
    empty_rows = list(csv.DictReader(io.StringIO(empty_path.read_text(encoding="utf-8-sig"))))
    assert len(empty_rows) == 1 and empty_rows[0]["Title"] == "Assessment summary"
    assert "coverage_warnings" in empty_rows[0]["Assessment Context"]
    long_result = assessment("λ finding", "Résumé " + ("long description Ω " * 400))
    # Expand via additional canonical findings to exercise large collection layout.
    base = long_result.consolidated.deduplicated_findings[0]
    clones = []
    for index in range(35):
        from copy import deepcopy
        clone = deepcopy(base)
        clone.canonical_finding_id = f"finding-{index}"
        clone.title = f"λ finding {index}"
        clones.append(clone)
    long_result.consolidated.deduplicated_findings = clones
    long_result.consolidated.prioritized_findings = clones
    long_result.consolidated.total_findings = len(clones)
    json_path = ReportGenerator().generate(long_result, "json", tmp_path)
    assert "Résumé" in json_path.read_text(encoding="utf-8")
    if _HAS_REPORTLAB:
        pdf_path = ReportGenerator().generate(long_result, "pdf", tmp_path)
        assert pdf_path.read_bytes().startswith(b"%PDF-")
    else:
        with pytest.raises(ReportGenerationError, match="ReportLab"):
            ReportGenerator().generate(long_result, "pdf", tmp_path)


def test_safe_generated_filename_invalid_dir_and_format(tmp_path):
    result = assessment()
    result.target_id = "../../outside"
    destination = tmp_path / "reports"
    path = ReportGenerator().generate(result, "json", destination)
    assert path.parent == destination.resolve()
    assert ".." not in path.name and "/" not in path.name
    file_root = tmp_path / "a-file"
    file_root.write_text("file")
    with pytest.raises(ReportGenerationError):
        ReportGenerator().generate(result, "json", file_root)
    with pytest.raises(ValueError):
        ReportGenerator().generate(result, "xml", tmp_path)


def test_public_api_reuses_orchestrator_scope_and_report(tmp_path):
    class StubScanner(BaseScanner):
        name = "phase10-stub"
        supported_target_types = {"network"}

        def run_scan(self):
            return ToolExecution(self.name, ExecutionStatus.COMPLETED)

    manager = PluginManager()
    manager.register(StubScanner)
    engine = SecurityEngine(EngineConfig(plugin_manager=manager))
    target = NetworkTarget("192.0.2.9", "network")
    result = engine.run_assessment(target, scope=["192.0.2.0/24"], scanners=["phase10-stub"])
    assert result.consolidated is not None
    assert target.authorized_scope == []  # scope was supplied on a copy, not mutated on the caller's target
    assert engine.generate_report(result, "json", str(tmp_path)).is_file()
    with pytest.raises(ValueError, match="authorized_scope"):
        engine.run_assessment(NetworkTarget("192.0.2.9", "network", ["192.0.2.0/24"]), scope=["192.0.2.10"])
    with pytest.raises(ValueError, match="unknown scanner"):
        engine.run_assessment(NetworkTarget("192.0.2.9", "network", ["192.0.2.0/24"]), scanners=["absent"])


def test_cli_report_mode_and_legacy_json_compatibility(tmp_path, capsys, monkeypatch):
    from treatmind_security_engine.cli import main
    import treatmind_security_engine.cli as cli

    class OfflineOrchestrator:
        def __init__(self, plugins):
            pass

        def assess(self, target):
            return assessment()

    monkeypatch.setattr(cli, "SecurityOrchestrator", OfflineOrchestrator)

    # The orchestrator is stubbed so this compatibility check contacts no target.
    code = main(["--target", "example.com", "--type", "domain", "--scope", "example.com",
                 "--report-format", "json", "--output-dir", str(tmp_path), "--summary"])
    output = capsys.readouterr().out
    assert code == 0
    assert "Report written:" in output
    reports = list(tmp_path.glob("*.json"))
    assert len(reports) == 1 and json.loads(reports[0].read_text(encoding="utf-8"))["schema_version"] == "1.0"

    code = main(["--target", "example.com", "--type", "domain", "--scope", "example.com"])
    legacy = capsys.readouterr().out
    assert code == 0
    assert "consolidated" in json.loads(legacy)


def test_cli_returns_incomplete_status_when_scanner_requires_configuration(monkeypatch):
    from treatmind_security_engine.cli import main
    import treatmind_security_engine.cli as cli

    class IncompleteOrchestrator:
        def __init__(self, plugins):
            pass

        def assess(self, target):
            result = assessment()
            result.executions[0].status = ExecutionStatus.REQUIRES_CONFIGURATION
            from treatmind_security_engine.core.assessment import FindingCorrelator, FindingDeduplicator, FindingNormalizer, RiskAssessmentEngine
            from treatmind_security_engine.targets import NetworkTarget
            target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
            normalized = FindingNormalizer().normalize(result.executions, target)
            deduped = FindingDeduplicator().deduplicate(normalized)
            result.consolidated = RiskAssessmentEngine().assess(
                deduped, result.assessment_id, target, result.scope, result.started_at,
                result.completed_at, result.executions, FindingCorrelator().correlate(deduped)
            )
            return result

    monkeypatch.setattr(cli, "SecurityOrchestrator", IncompleteOrchestrator)
    assert main(["--target", "192.0.2.8", "--type", "network", "--scope", "192.0.2.0/24"]) == 2
    # Phase 26 (P3-01): the opt-in distinct scheme separates incomplete coverage from usage errors.
    assert main(["--target", "192.0.2.8", "--type", "network", "--scope", "192.0.2.0/24",
                 "--exit-codes", "distinct"]) == cli.EXIT_INCOMPLETE_COVERAGE == 3
    with pytest.raises(SystemExit) as usage:
        main(["--target", "192.0.2.8", "--type", "network", "--scope", "192.0.2.0/24",
              "--exit-codes", "distinct", "--ports", "22"])
    assert usage.value.code == 2
