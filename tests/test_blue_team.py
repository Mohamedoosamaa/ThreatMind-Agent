"""Defensive adapters against synthetic evidence. Loopback services stand in for remote APIs here;
that proves our request and parsing code, and is never recorded as operational verification."""
import json
import os
import socket
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from _authorization import LIMITED, allowed, asks
from treatmind_security_engine.core.result import ExecutionStatus
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.registry import build_platform_tool_registry
from treatmind_security_engine.scanners.blue_team import BLUE_TEAM_SCANNERS
from treatmind_security_engine.scanners.blue_team.base import AdapterError, ServiceClient, load_json_events, service_base_url
from treatmind_security_engine.scanners.blue_team.intelligence import load_indicator_feed
from treatmind_security_engine.targets import (ArtifactTarget, CaptureTarget, ConfigTarget, DirectoryTarget, DomainTarget,
                                               HostTarget, IPAddressTarget, LogTarget)
from treatmind_security_engine.verification import fixtures


REGISTRY = build_platform_tool_registry()


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in tuple(os.environ):
        if name.startswith("TREATMIND_"):
            monkeypatch.delenv(name)


def run(tool, target):
    # The stand-in services run on this machine; sending them a value still needs consent, as for a real service.
    operations = [f"{tool}.{name}" for name in REGISTRY.get(tool).supported_operation_ids]
    with tempfile.TemporaryDirectory() as directory:
        grants = allowed(Path(directory), consents=["127.0.0.1"], approvals=asks(*operations))
        with grants["audit"]:
            result = SecurityEngine().run_assessment(target, scanners=[tool], **grants)
    assert [item.tool for item in result.executions] == [tool]
    return result.executions[0]


def file_target(kind, path, text):
    path.write_text(text, encoding="utf-8")
    return kind(str(path), kind.target_type, [str(path.parent)])


def titles(execution):
    return [finding.title for finding in execution.findings]


# ---------------------------------------------------------------- targets
def test_path_scope_cannot_be_escaped_through_a_symlink(tmp_path):
    allowed, outside = tmp_path / "allowed", tmp_path / "outside.txt"
    allowed.mkdir()
    outside.write_text("x")
    (allowed / "link.txt").symlink_to(outside)
    ArtifactTarget(str(outside), "artifact", [str(tmp_path)]).validate()
    with pytest.raises(ValueError, match="scope"):
        ArtifactTarget(str(allowed / "link.txt"), "artifact", [str(allowed)]).validate()
    with pytest.raises(ValueError, match="scope"):
        ArtifactTarget(str(allowed / ".." / "outside.txt"), "artifact", [str(allowed)]).validate()


def test_file_targets_reject_missing_oversized_and_directory_inputs(tmp_path, monkeypatch):
    path = tmp_path / "a.log"
    path.write_text("12345")
    with pytest.raises(ValueError, match="existing regular file"):
        LogTarget(str(tmp_path), "log", [str(tmp_path)]).validate()
    with pytest.raises(ValueError, match="existing directory"):
        DirectoryTarget(str(path), "directory", [str(tmp_path)]).validate()
    monkeypatch.setenv("TREATMIND_MAX_EVIDENCE_BYTES", "4")
    with pytest.raises(ValueError, match="maximum size"):
        LogTarget(str(path), "log", [str(tmp_path)]).validate()


def test_host_target_is_local_only():
    HostTarget("localhost", "host", ["localhost"]).validate()
    with pytest.raises(ValueError, match="localhost"):
        HostTarget("192.0.2.1", "host", ["192.0.2.1"]).validate()


# ---------------------------------------------------------------- built-in detections
def test_log_analysis_separates_a_successful_guess_from_failed_attempts(tmp_path):
    execution = run("log-analysis", file_target(LogTarget, tmp_path / "auth.log", fixtures.AUTH_LOG))
    assert execution.status is ExecutionStatus.COMPLETED
    assert titles(execution) == ["Successful login after repeated failures", "Local account created"]
    assert execution.findings[0].evidence["failures_before"] == 6
    failed_only = "\n".join(fixtures.AUTH_LOG.splitlines()[:6])
    assert titles(run("log-analysis", file_target(LogTarget, tmp_path / "b.log", failed_only))) == ["SSH brute-force attempts"]
    # A login that precedes the failures is not a guessed password.
    reordered = "\n".join([fixtures.AUTH_LOG.splitlines()[6], *fixtures.AUTH_LOG.splitlines()[:6]])
    assert titles(run("log-analysis", file_target(LogTarget, tmp_path / "c.log", reordered))) == ["SSH brute-force attempts"]


def test_log_analysis_is_quiet_on_a_normal_log(tmp_path):
    text = "Jan 1 00:00:00 h sshd[1]: Accepted publickey for alex from 192.0.2.4 port 1 ssh2\n"
    execution = run("log-analysis", file_target(LogTarget, tmp_path / "auth.log", text))
    assert execution.status is ExecutionStatus.COMPLETED and execution.findings == []


def test_file_triage_flags_a_disguised_executable_only(tmp_path):
    fixtures.write_elf(tmp_path / "invoice.pdf")
    assert titles(run("file-triage", ArtifactTarget(str(tmp_path / "invoice.pdf"), "artifact", [str(tmp_path)]))) == [
        "Executable disguised as a document"]
    assert run("file-triage", file_target(ArtifactTarget, tmp_path / "notes.txt", "hello")).findings == []


def test_ioc_match_reads_stix_csv_and_text_feeds(tmp_path, monkeypatch):
    log = file_target(LogTarget, tmp_path / "auth.log", fixtures.AUTH_LOG)
    assert run("ioc-match", log).status is ExecutionStatus.REQUIRES_CONFIGURATION
    for name, text in (("feed.json", fixtures.STIX_FEED), ("feed.csv", "type,value,label\nip,203.0.113.50,test\n"),
                       ("feed.txt", "# comment\n203.0.113.50\n")):
        (tmp_path / name).write_text(text)
        monkeypatch.setenv("TREATMIND_IOC_FEED", str(tmp_path / name))
        execution = run("ioc-match", log)
        assert titles(execution) == ["Known indicator observed: ipv4"], name
        assert execution.findings[0].evidence["count"] == 7


def test_revoked_stix_indicators_are_ignored(tmp_path):
    bundle = json.loads(fixtures.STIX_FEED)
    bundle["objects"][0]["revoked"] = True
    path = tmp_path / "feed.json"
    path.write_text(json.dumps(bundle))
    assert sum(map(len, load_indicator_feed(path).values())) == 0


def test_cloudtrail_detects_changes_but_not_denied_attempts(tmp_path):
    execution = run("cloudtrail", file_target(LogTarget, tmp_path / "trail.json", fixtures.CLOUDTRAIL))
    assert titles(execution) == ["CloudTrail logging stopped"]
    document = json.loads(fixtures.CLOUDTRAIL)
    document["Records"][0]["errorCode"] = "AccessDenied"
    execution = run("cloudtrail", file_target(LogTarget, tmp_path / "denied.json", json.dumps(document)))
    assert execution.findings == [] and execution.details["denied_calls"] == 1
    assert run("cloudtrail", file_target(LogTarget, tmp_path / "x.log", "plain text")).details["applicable"] is False


@pytest.mark.parametrize("name,text,expected", [
    ("sshd_config", "PermitRootLogin yes\nPermitRootLogin no\nPasswordAuthentication no\n", ["SSH allows root password login"]),
    ("sshd_config", "PasswordAuthentication no\nMatch User x\n PermitRootLogin yes\n", []),
    ("Dockerfile", "FROM python:3.13 AS build\nFROM build\nUSER app\n", []),
    ("Dockerfile", "FROM python\nENV API_KEY=abc\nRUN curl http://x | sh\nUSER app\n",
     ["Base image is not pinned to a version", "Possible credential stored in the image", "Downloaded script is run without verification"]),
    ("nginx.conf", "server {\n ssl_protocols TLSv1 TLSv1.2;\n autoindex on;\n}\n",
     ["Obsolete TLS version is enabled", "Directory listing is enabled"]),
    ("nginx.conf", "server {\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n", []),
])
def test_configuration_audit(tmp_path, name, text, expected):
    assert titles(run("config-audit", file_target(ConfigTarget, tmp_path / name, text))) == expected


def test_configuration_audit_does_not_repeat_a_credential(tmp_path):
    execution = run("config-audit", file_target(ConfigTarget, tmp_path / "Dockerfile", "FROM a:1\nENV API_KEY=hunter2value\nUSER app\n"))
    assert "hunter2value" not in json.dumps(execution.details) + str(execution.findings)


def test_configuration_audit_refuses_unknown_formats(tmp_path):
    execution = run("config-audit", file_target(ConfigTarget, tmp_path / "other.ini", "[a]\nb=1\n"))
    assert execution.status is ExecutionStatus.FAILED and "not a supported" in execution.message


def test_file_integrity_reports_each_kind_of_change(tmp_path, monkeypatch):
    from treatmind_security_engine.scanners.blue_team.forensics import build_manifest
    root = tmp_path / "root"
    root.mkdir()
    (root / "a").write_text("1")
    (root / "b").write_text("1")
    target = DirectoryTarget(str(root), "directory", [str(root)])
    assert "were not evaluated" in run("file-integrity", target).message
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"files": build_manifest(root)[0]}))
    (root / "a").write_text("2")
    (root / "b").unlink()
    (root / "c").write_text("1")
    monkeypatch.setenv("TREATMIND_INTEGRITY_BASELINE", str(baseline))
    execution = run("file-integrity", target)
    assert execution.details["change_counts"] == {"modified": 1, "removed": 1, "added": 1}


# ---------------------------------------------------------------- third-party libraries
def test_capture_anomaly_finds_the_scan_and_the_beacon(tmp_path):
    pytest.importorskip("dpkt")
    path = str(fixtures.write_capture(tmp_path / "c.pcap"))
    assert titles(run("capture-anomaly", CaptureTarget(path, "pcap", [path]))) == ["TCP port scan", "Beacon-like connection pattern"]


@pytest.mark.parametrize("tool,module", [("yara", "yara"), ("yara-x", "yara_x")])
def test_yara_engines_match_and_reject_broken_rules(tmp_path, monkeypatch, tool, module):
    pytest.importorskip(module)
    target = file_target(ArtifactTarget, tmp_path / "s.txt", fixtures.EICAR)
    assert len(run(tool, target).findings) == 1
    assert run(tool, file_target(ArtifactTarget, tmp_path / "clean.txt", "hello")).findings == []
    broken = tmp_path / "broken.yar"
    broken.write_text("rule x { condition: nope }")
    monkeypatch.setenv("TREATMIND_YARA_RULES", str(broken))
    execution = run(tool, target)
    assert execution.status is ExecutionStatus.FAILED and "did not compile" in execution.message


SIGMA_RULE = """
title: Test
id: 6a1f7f5e-6f0e-4f3f-9a39-6a5a0b1c1dff
status: experimental
logsource: {{category: test}}
detection:
{detection}
level: high
"""


@pytest.mark.parametrize("detection,event,expected", [
    ("  s: {Image|endswith: '\\cmd.exe'}\n  condition: s", {"Image": "C:\\Windows\\CMD.EXE"}, True),
    ("  s: {Image|endswith: '\\cmd.exe'}\n  condition: s", {"Image": "C:\\cmd.exe.bak"}, False),
    ("  s: {A: 1}\n  f: {B: x}\n  condition: s and not f", {"A": "1", "B": "x"}, False),
    ("  s: {A: 1}\n  f: {B: x}\n  condition: s and not f", {"A": 1}, True),
    ("  s: {A|re: '^ab+$'}\n  condition: s", {"A": "abbb"}, True),
    ("  s: {A|cidr: 192.0.2.0/24}\n  condition: s", {"A": "192.0.2.77"}, True),
    ("  s: {A|cidr: 192.0.2.0/24}\n  condition: s", {"A": "198.51.100.1"}, False),
    ("  s: {A|gte: 5}\n  condition: s", {"A": "5"}, True),
    ("  s: {A|lt: 5}\n  condition: s", {"A": 5}, False),
    ("  s: {A: null}\n  condition: s", {"B": 1}, True),
    ("  s: {A.B: x}\n  condition: s", {"A": {"B": "X"}}, True),
    ("  k: ['needle']\n  condition: k", {"message": "hay Needle hay"}, True),
    ("  a1: {A: 1}\n  a2: {B: 2}\n  condition: 1 of a*", {"B": 2}, True),
    ("  a1: {A: 1}\n  a2: {B: 2}\n  condition: all of a*", {"B": 2}, False),
])
def test_sigma_evaluation(tmp_path, monkeypatch, detection, event, expected):
    pytest.importorskip("sigma")
    rules = tmp_path / "rule.yml"
    rules.write_text(SIGMA_RULE.format(detection=detection))
    monkeypatch.setenv("TREATMIND_SIGMA_RULES", str(rules))
    execution = run("sigma", file_target(LogTarget, tmp_path / "e.jsonl", json.dumps(event)))
    assert execution.status is ExecutionStatus.COMPLETED, execution.message
    assert bool(execution.findings) is expected


def test_sigma_reports_rules_it_cannot_use(tmp_path, monkeypatch):
    pytest.importorskip("sigma")
    folder = tmp_path / "rules"
    folder.mkdir()
    (folder / "good.yml").write_text(SIGMA_RULE.format(detection="  s: {A: 1}\n  condition: s"))
    (folder / "bad.yml").write_text("title: x\nlogsource: {}\n")
    monkeypatch.setenv("TREATMIND_SIGMA_RULES", str(folder))
    details = run("sigma", file_target(LogTarget, tmp_path / "e.jsonl", '{"A": 1}')).details
    assert details["rules_evaluated"] == 1 and [item["file"] for item in details["rules_unusable"]] == ["bad.yml"]


# ---------------------------------------------------------------- services
@pytest.fixture
def service():
    pytest.importorskip("requests")

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.server.seen.append((self.path, dict(self.headers), self.rfile.read(length).decode()))
            status, body = self.server.answer
            self.send_response(status)
            if status == 302:
                self.send_header("Location", "http://127.0.0.1:1/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = _answer

        def log_message(self, *_):
            return
    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.seen, server.answer = [], (200, b"{}")
    server.base = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def test_services_without_configuration_are_reported_not_called():
    for tool in ("abuseipdb", "misp", "elasticsearch", "splunk"):
        execution = run(tool, IPAddressTarget("192.0.2.1", "ip", ["192.0.2.1"]))
        assert execution.status in (ExecutionStatus.REQUIRES_CONFIGURATION, ExecutionStatus.NOT_INSTALLED), tool


def test_misp_and_siem_parsing(service, monkeypatch):
    for name in ("MISP", "ELASTIC", "SPLUNK"):
        monkeypatch.setenv(f"TREATMIND_{name}_URL", service.base)
        monkeypatch.setenv(f"TREATMIND_{name}_API_KEY", "synthetic-value")
    target = DomainTarget("bad.example", "domain", ["bad.example"])
    service.answer = (200, json.dumps({"response": {"Attribute": [{"event_id": 7, "to_ids": True, "type": "domain"}]}}).encode())
    assert titles(run("misp", target)) == ["Indicator present in MISP"]
    service.answer = (200, json.dumps({"hits": {"total": {"value": 1}, "hits": [
        {"_source": {"kibana.alert.rule.name": "Beacon", "kibana.alert.severity": "high", "@timestamp": "2026-01-01T00:00:00Z"}}]}}).encode())
    execution = run("elasticsearch", target)
    assert titles(execution) == ["SIEM alert: Beacon"] and execution.findings[0].severity.value == "HIGH"
    service.answer = (200, b'{"preview":false,"result":{"search_name":"Rule","urgency":"critical","count":"2"}}\n')
    execution = run("splunk", target)
    assert titles(execution) == ["SIEM alert: Rule"]
    assert "bad.example" in service.seen[-1][2]
    assert "synthetic-value" not in json.dumps(execution.details) + str(execution.findings)


@pytest.mark.parametrize("answer,reason", [((401, b""), "rejected"), ((429, b""), "rate limit"), ((500, b"trace"), "HTTP 500"),
                                          ((302, b""), "HTTP 302"), ((200, b"<html>"), "not JSON"), ((200, b"{}"), "unexpected response")])
def test_service_failures_are_failed_never_clean(service, monkeypatch, answer, reason):
    monkeypatch.setenv("TREATMIND_MISP_URL", service.base)
    monkeypatch.setenv("TREATMIND_MISP_API_KEY", "synthetic-value")
    service.answer = answer
    execution = run("misp", IPAddressTarget("192.0.2.1", "ip", ["192.0.2.1"]))
    assert execution.status is ExecutionStatus.FAILED and reason in execution.message
    assert len(service.seen) == 1 and "trace" not in execution.message


def test_service_url_rules(monkeypatch):
    for value in ("", "ftp://x", "http://siem.example", "https://u:p@siem.example", "https://siem.example/?a=1"):
        monkeypatch.setenv("TREATMIND_X_URL", value)
        with pytest.raises(AdapterError):
            service_base_url("TREATMIND_X_URL")
    monkeypatch.setenv("TREATMIND_X_URL", "https://siem.example/base/")
    assert service_base_url("TREATMIND_X_URL") == "https://siem.example/base"


def test_oversized_service_response_is_rejected(service, monkeypatch):
    monkeypatch.setattr(ServiceClient, "MAX_RESPONSE_BYTES", 10)
    service.answer = (200, b"x" * 100)
    with pytest.raises(AdapterError, match="size limit"):
        ServiceClient("Test", {}).request("GET", service.base)


def test_unsafe_index_names_are_rejected(service, monkeypatch):
    monkeypatch.setenv("TREATMIND_ELASTIC_URL", service.base)
    monkeypatch.setenv("TREATMIND_ELASTIC_API_KEY", "synthetic-value")
    for value in ("*", "a/../_cluster", "a b"):
        monkeypatch.setenv("TREATMIND_ELASTIC_INDEX", value)
        assert run("elasticsearch", IPAddressTarget("192.0.2.1", "ip", ["192.0.2.1"])).status is ExecutionStatus.FAILED
    assert service.seen == []


# ---------------------------------------------------------------- shared behavior
def test_event_loading_formats():
    assert load_json_events(['{"a":1}', "junk", '{"b":2}']) == ([{"a": 1}, {"b": 2}], 1)
    assert load_json_events(['[{"a":1}, 3]']) == ([{"a": 1}], 1)
    assert load_json_events(['{"Records":[{"a":1}]}']) == ([{"a": 1}], 0)
    assert load_json_events(["", " "]) == ([], 0)


def test_unexpected_errors_never_quote_evidence(tmp_path, monkeypatch):
    from treatmind_security_engine.scanners.blue_team.detection import LogAnalysisScanner

    def explode(self):
        raise RuntimeError("line with sensitive evidence")
    monkeypatch.setattr(LogAnalysisScanner, "analyze", explode)
    target = file_target(LogTarget, tmp_path / "a.log", "x")
    if LIMITED:
        execution = run("log-analysis", target)
    else:  # the changed method exists only in this process, and Windows starts a tool in a new one
        scanner = LogAnalysisScanner()
        scanner.initialize(target)
        execution = scanner.run_scan()
    assert execution.status is ExecutionStatus.FAILED and "sensitive" not in execution.message


def test_existing_callers_do_not_run_blue_team_tools_implicitly(tmp_path):
    engine = SecurityEngine()
    defensive = {scanner.name for scanner in BLUE_TEAM_SCANNERS}
    ip = IPAddressTarget("192.0.2.1", "ip", ["192.0.2.1"])
    assert not defensive & set(engine._implicit_plugins(ip).names())
    log = file_target(LogTarget, tmp_path / "a.log", "x")
    assert defensive <= set(engine._implicit_plugins(log).names())


# ---------------------------------------------------------------- files that are no Office documents
@pytest.mark.parametrize("name, content", [
    ("program.elf", b"\x7fELF\x02\x01\x01" + bytes(200)), ("invoice.pdf", b"MZ" + bytes(58) + b"\x40\0\0\0PE\0\0" + bytes(200)),
    ("real.pdf", b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + bytes(200)), ("image.png", b"\x89PNG\r\n\x1a\n" + bytes(200)), ("data.gz", b"\x1f\x8b\x08" + bytes(200))])
def test_oletools_declines_files_that_are_no_office_documents(tmp_path, name, content):
    pytest.importorskip("oletools")
    (tmp_path / name).write_bytes(content)
    execution = run("oletools", ArtifactTarget(str(tmp_path / name), "artifact", [str(tmp_path)]))
    assert execution.status is ExecutionStatus.SKIPPED and "not an Office document" in execution.message and not execution.findings


@pytest.mark.parametrize("content", [b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600), b"PK\x03\x04" + b"\x14\0" * 60])
def test_a_damaged_office_document_stays_a_failure(tmp_path, content):
    pytest.importorskip("oletools")
    (tmp_path / "damaged.docx").write_bytes(content)
    assert run("oletools", ArtifactTarget(str(tmp_path / "damaged.docx"), "artifact", [str(tmp_path)])).status is ExecutionStatus.FAILED
