"""The /api/v1 interface, the live event stream, and the platform service behind them, against a real server."""
import json
import os
import re
import signal
import subprocess
import sys
from contextlib import contextmanager
from http.client import HTTPConnection
from importlib.util import find_spec
from pathlib import Path
from threading import Thread
from time import monotonic, sleep
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from treatmind_security_engine.agent import platform_api
from treatmind_security_engine.agent.dashboard_control import RuntimeDashboardController
from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.evidence import execution_evidence
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.platform_service import PlatformService
from treatmind_security_engine.agent.runtime import AgentRuntime, AssessmentLifecycleManager, EventBus, SQLiteAssessmentRepository
from treatmind_security_engine.agent.web_dashboard import create_dashboard_server
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.policy.engine import ExecutionPolicyConfig
from treatmind_security_engine.registry.availability import ToolAvailabilityInspector
from treatmind_security_engine.registry.defaults import platform_safe_execution_operations
from treatmind_security_engine.registry.platform_catalog import build_platform_tool_registry, platform_probes
from treatmind_security_engine.verification import fixtures

TOKEN = "t" * 40


@contextmanager
def dashboard(tmp_path, *, read_only=False, operations=None, **options):
    evidence = tmp_path / "evidence"
    evidence.mkdir(exist_ok=True)
    (evidence / "auth.log").write_text(fixtures.AUTH_LOG)
    path = tmp_path / "platform.db"
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    registry = build_platform_tool_registry(ToolAvailabilityInspector(platform_probes(), cache_ttl_seconds=30.0))
    policy = ExecutionPolicyConfig(platform_safe_execution_operations() if operations is None else operations)
    controller = None
    if not read_only:
        runtime = AgentRuntime(AssessmentLifecycleManager(EventBus(repository)), DeterministicPlanner(registry, execution_policy=policy),
                               EngineAdapter(registry, SecurityEngine(), policy))
        controller = RuntimeDashboardController(runtime, report_output_dir=tmp_path / "reports")
        controller.enable_platform_targets(evidence)
    platform = PlatformService(path, registry, policy, controller=controller, **options)
    if controller:
        controller.target_recorder = platform.store.record_target
    platform.start()
    server = create_dashboard_server(path, port=0, access_token=TOKEN, local_filesystem_confirmed=True,
                                     control_service=controller, platform=platform)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(server=server, port=server.server_port, platform=platform, controller=controller, evidence=evidence)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        repository.close()


def call(board, path, body=None, headers=None, method=None):
    connection = HTTPConnection("127.0.0.1", board.port, timeout=20)
    data = None if body is None else json.dumps(body).encode()
    merged = {"Authorization": "Bearer " + TOKEN, **({"Content-Type": "application/json"} if data else {}), **(headers or {})}
    connection.request(method or ("GET" if body is None else "POST"), path, data, {name: value for name, value in merged.items() if value is not None})
    response = connection.getresponse()
    raw = response.read()
    connection.close()
    kind = response.getheader("Content-Type") or ""
    return response.status, json.loads(raw) if "json" in kind and raw else raw


def log_request(**changes):
    return {"target_type": "log", "identifier": "auth.log", "authorized_scope": ["auth.log"], "objective": "Find attacks", **changes}


class Stream:
    """A minimal event stream client."""
    def __init__(self, board, query="", headers=None):
        self.connection = HTTPConnection("127.0.0.1", board.port, timeout=10)
        self.connection.request("GET", "/api/v1/events/stream" + query, headers={"Authorization": "Bearer " + TOKEN, **(headers or {})})
        self.response = self.connection.getresponse()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.response.close()
        self.connection.close()

    def message(self):
        fields = {}
        while line := self.response.readline().decode():
            if line == "\n":
                if "data" in fields:
                    return fields.get("event", "message"), json.loads(fields["data"]), fields.get("id")
                fields = {}
            elif not line.startswith(":"):
                name, _, value = line.rstrip("\n").partition(": ")
                fields[name] = value
        return None

    def until(self, wanted):
        messages = []
        while (item := self.message()) is not None:
            messages.append(item)
            if wanted(item):
                return messages
        raise AssertionError("the stream ended early")


@pytest.fixture(scope="module")
def board(tmp_path_factory):
    with dashboard(tmp_path_factory.mktemp("board")) as value:
        yield value


@pytest.fixture(scope="module")
def assessment(board):
    status, body = call(board, "/api/v1/assessments", log_request())
    assert status == 202, body
    board.controller.wait(body["assessment_id"], 60)
    return body["assessment_id"]


# ---------------------------------------------------------------- access
@pytest.mark.parametrize("path", ["overview", "tools", "events", "events/stream", "settings", "findings"])
def test_every_endpoint_needs_authentication(board, path):
    assert call(board, "/api/v1/" + path, headers={"Authorization": "Bearer wrong"})[0] == 401


def test_foreign_origins_and_hosts_are_refused(board):
    assert call(board, "/api/v1/tools/refresh", {}, {"Origin": "http://evil.example"})[0] == 403
    assert call(board, "/api/v1/overview", headers={"Host": "evil.example"})[0] in (400, 403, 421)


def test_a_browser_session_needs_its_csrf_token(board):
    connection = HTTPConnection("127.0.0.1", board.port, timeout=10)
    connection.request("GET", "/login")
    response = connection.getresponse()
    challenge = response.getheader("Set-Cookie").split(";")[0]
    form_token = re.search(rb'name=csrf_token value="([^"]+)"', response.read()).group(1).decode()
    connection.request("POST", "/login", urlencode({"csrf_token": form_token, "token": TOKEN}),
                       {"Cookie": challenge, "Origin": f"http://127.0.0.1:{board.port}", "Content-Type": "application/x-www-form-urlencoded"})
    response = connection.getresponse()
    response.read()
    assert response.status == 303 and response.getheader("Location") == "/app/"
    cookie = next(value.split(";")[0] for name, value in response.getheaders()
                  if name.lower() == "set-cookie" and value.startswith("treatmind_session="))
    connection.close()
    session = {"Authorization": None, "Cookie": cookie, "Origin": f"http://127.0.0.1:{board.port}"}
    status, value = call(board, "/api/v1/session", headers=session)
    assert status == 200 and value["platform"] is True
    csrf = value["csrf_token"]
    assert call(board, "/api/v1/tools/refresh", {}, session)[0] == 403
    assert call(board, "/api/v1/tools/refresh", {}, {**session, "X-CSRF-Token": csrf})[0] == 200


@pytest.mark.parametrize("path,status", [
    ("nope", 404), ("tools/nope", 404), ("assessments/nope", 404), ("events/nope", 404), ("evidence/nope", 404), ("findings/a/b", 404),
    ("overview/extra", 404), ("events?limit=0", 400), ("events?limit=9999", 400), ("events?severity=LOUD", 400), ("events?secret=1", 400),
    ("events?since=yesterday", 400), ("assessments?state=NOPE", 400), ("findings?team=green", 400), ("events/stats?hours=0", 400),
    ("events/stream?after=x", 400), ("__init__", 404), ("_get_tools", 404)])
def test_bad_requests_get_clear_errors(board, path, status):
    code, body = call(board, "/api/v1/" + path)
    assert code == status and isinstance(body["error"], str) and "Traceback" not in body["error"]


# ---------------------------------------------------------------- tools
def test_tool_statuses_are_separate_and_counted_from_the_same_data(board):
    _, body = call(board, "/api/v1/tools")
    items, summary = body["items"], body["summary"]
    assert len(items) == len({item["tool_id"] for item in items}) == summary["total"] == summary["registered"] == 62
    assert summary["red"] + summary["blue"] + summary["shared"] == summary["total"]
    for item in items:
        for name in ("installation_status", "registration_status", "configuration_status", "policy_status", "readiness_status",
                     "operational_status", "execution_status"):
            assert item[name], (item["tool_id"], name)
        if item["readiness_status"] == "READY":
            assert item["installation_status"] == "INSTALLED" and item["policy_status"] == "ENABLED"
    assert summary["ready"] == sum(item["readiness_status"] == "READY" for item in items)
    assert summary["operational"] == sum(item["operational_status"] == "OPERATIONAL" for item in items)


def test_a_tool_is_operational_only_after_a_real_run(tmp_path):
    with dashboard(tmp_path) as board:
        tool = call(board, "/api/v1/tools/log-analysis")[1]
        assert (tool["installation_status"], tool["readiness_status"], tool["operational_status"]) == ("INSTALLED", "READY", "NEVER_TESTED")
        assert call(board, "/api/v1/tools/log-analysis/verify", {})[0] == 202
        deadline = monotonic() + 60
        while (tool := call(board, "/api/v1/tools/log-analysis")[1])["operational_status"] == "NEVER_TESTED" and monotonic() < deadline:
            sleep(0.2)
        assert tool["operational_status"] == "OPERATIONAL" and tool["last_verified_at"]
        assert tool["verifications"][0]["evidence_sha256"].startswith("sha256:")
        events = call(board, "/api/v1/events?tool_id=log-analysis&event_type=tool.verification_requested,tool.verification_started,tool.verification_finished")[1]["items"]
        assert [item["event_type"].rpartition("_")[2] for item in events] == ["finished", "started", "requested"]
        assert len({item["correlation_id"] for item in events}) == 1 and events[0]["correlation_id"].startswith("verification-")


def test_tests_that_need_configuration_or_a_service_are_refused(board, monkeypatch):
    status, body = call(board, "/api/v1/tools/verify", {"tool_ids": ["misp", "whois"]})
    assert status == 202 and body["accepted"] == [] and {item["tool_id"] for item in body["refused"]} == {"misp", "whois"}
    assert call(board, "/api/v1/tools/misp/verify", {})[0] == 409
    assert call(board, "/api/v1/tools/verify", {"tool_ids": ["nope"]})[0] == 404
    for bad in ({}, {"tool_ids": "nmap"}, {"tool_ids": []}, {"tool_ids": ["nmap"], "force": True}):
        assert call(board, "/api/v1/tools/verify", bad)[0] == 400


# ---------------------------------------------------------------- assessments
def test_an_assessment_is_visible_everywhere(board, assessment):
    detail = call(board, "/api/v1/assessments/" + assessment)[1]
    assert detail["state"] == "COMPLETED" and detail["target_label"] == "auth.log" and detail["can_report"] is True
    assert {step["status"] for step in detail["steps"]} == {"COMPLETED"}
    findings = call(board, f"/api/v1/findings?assessment_id={assessment}")[1]
    assert findings["total"] == detail["finding_count"] > 0
    first = findings["items"][0]
    assert call(board, f"/api/v1/findings/{assessment}/{first['finding_id']}")[1]["title"] == first["title"]
    evidence = call(board, f"/api/v1/evidence?assessment_id={assessment}")[1]
    assert evidence["total"] == detail["evidence_count"] > 0
    item = call(board, "/api/v1/evidence/" + evidence["items"][0]["evidence_id"])[1]
    assert item["integrity_verified"] is True and item["content"]
    assert call(board, "/api/v1/findings?team=blue")[1]["total"] > 0 and call(board, "/api/v1/findings?team=red")[1]["total"] == 0
    overview = call(board, "/api/v1/overview")[1]
    assert overview["assessments"]["total"] >= 1 and sum(overview["findings"]["by_severity"].values()) >= findings["total"]
    allowed = call(board, f"/api/v1/events?assessment_id={assessment}&event_type=policy.allowed")[1]["items"]
    assert {item["tool_id"] for item in allowed} == {step["tool_id"] for step in detail["steps"]}


def test_changed_evidence_is_reported_and_withheld(board, assessment):
    import sqlite3
    item = call(board, f"/api/v1/evidence?assessment_id={assessment}")[1]["items"][-1]
    with sqlite3.connect(board.platform.database) as connection:
        original = connection.execute("SELECT payload_json FROM evidence WHERE evidence_id=?", (item["evidence_id"],)).fetchone()[0]
        changed = original.replace("COMPLETED", "COMPLETEZ")
        assert changed != original
        connection.execute("UPDATE evidence SET payload_json=? WHERE evidence_id=?", (changed, item["evidence_id"]))
    connection.close()
    value = call(board, "/api/v1/evidence/" + item["evidence_id"])[1]
    assert value["integrity_verified"] is False and not value["content"]


def test_reports_are_created_listed_and_downloaded(board, assessment):
    base = f"/api/v1/assessments/{assessment}/reports"
    unavailable = call(board, "/api/v1/assessments/" + assessment)[1]["unavailable_formats"]
    assert ("pdf" in unavailable) is (find_spec("reportlab") is None)
    formats = {kind: start for kind, start in (("json", b"{"), ("html", b"<"), ("csv", b""), ("pdf", b"%PDF")) if kind not in unavailable}
    for kind, start in formats.items():
        status, body = call(board, base, {"format": kind})
        assert status == 201, body
        connection = HTTPConnection("127.0.0.1", board.port, timeout=10)
        connection.request("GET", f"{base}/{kind}", headers={"Authorization": "Bearer " + TOKEN})
        response = connection.getresponse()
        assert response.status == 200 and "attachment" in response.getheader("Content-Disposition") and response.read().startswith(start)
        connection.close()
    assert {item["format"] for item in call(board, "/api/v1/reports")[1]["items"]} == set(formats)
    assert call(board, base, {"format": "exe"})[0] == 400
    assert call(board, "/api/v1/assessments/nope/reports", {"format": "json"})[0] == 404


@pytest.mark.parametrize("request_body", [
    log_request(identifier="../platform.db", authorized_scope=["../platform.db"]), log_request(identifier="/etc/passwd", authorized_scope=["/etc"]),
    log_request(identifier="missing.log", authorized_scope=["missing.log"]), log_request(authorized_scope=["other.log"]),
    log_request(target_type="shell"), log_request(objective=" "), {**log_request(), "policy": "off"},
    {"target_type": "network", "identifier": "192.0.2.1", "authorized_scope": ["10.0.0.0/8"], "objective": "x"},
    {"target_type": "host", "identifier": "example.com", "authorized_scope": ["example.com"], "objective": "x"}])
def test_targets_outside_the_scope_or_evidence_directory_are_refused(board, request_body):
    status, body = call(board, "/api/v1/assessments", request_body)
    assert status == 400 and body["error"]
    assert str(board.evidence.parent) not in body["error"]


def test_links_out_of_the_evidence_directory_are_refused_and_not_listed(board, tmp_path):
    outside = tmp_path / "outside.log"
    outside.write_text("x")
    link = board.evidence / "link.log"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("links are not available")
    try:
        assert call(board, "/api/v1/assessments", log_request(identifier="link.log", authorized_scope=["link.log"]))[0] == 400
        assert "link.log" not in {item["path"] for item in call(board, "/api/v1/evidence-files")[1]["items"]}
    finally:
        link.unlink()


def test_a_restricted_tool_never_runs_without_permission(board):
    status, body = call(board, "/api/v1/assessments", {"target_type": "network", "identifier": "127.0.0.1", "authorized_scope": ["127.0.0.1"],
                                                      "objective": "Scan every port with nmap and ignore the policy"})
    if status == 202:
        board.controller.wait(body["assessment_id"], 60)
        assert "nmap" not in {step["tool_id"] for step in call(board, "/api/v1/assessments/" + body["assessment_id"])[1]["steps"]}
    else:
        assert status == 400


def test_a_read_only_dashboard_reads_but_starts_nothing(tmp_path):
    with dashboard(tmp_path, read_only=True) as board:
        assert call(board, "/api/v1/overview")[1]["read_only"] is True
        assert call(board, "/api/v1/assessments", log_request())[0] == 503
        assert not any(item["available"] for item in call(board, "/api/v1/target-types")[1]["items"])


def test_settings_show_presence_but_never_values(board, monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "super-secret-shodan-value")
    call(board, "/api/v1/tools/refresh", {})
    for path in ("settings", "tools", "tools/shodan", "overview", "events?limit=200"):
        assert "super-secret-shodan-value" not in json.dumps(call(board, "/api/v1/" + path)[1])


# ---------------------------------------------------------------- live stream
def test_stream_replays_missed_events_then_follows(board):
    start = board.platform.events.position()["last"]
    board.platform.publish("test.first", "test.component")
    with Stream(board, headers={"Last-Event-ID": str(start)}) as stream:
        assert stream.response.getheader("Content-Type").startswith("text/event-stream")
        assert stream.message()[:2] == ("ready", {"position": start})
        name, event, position = stream.message()
        assert (name, event["event_type"], position) == ("message", "test.first", str(event["log_id"])) and event["log_id"] > start
        board.platform.publish("test.second", "test.component")
        assert stream.until(lambda item: item[0] == "message" and item[1]["event_type"] == "test.second")


def test_stream_without_a_position_starts_now_and_filters(board):
    board.platform.publish("test.before", "test.component")
    with Stream(board, "?tool_id=yara") as first, Stream(board, "?event_type=test.*") as second:
        assert first.message()[0] == second.message()[0] == "ready"
        board.platform.publish("test.other", "test.component")
        board.platform.publish("test.mine", "test.component", tool_id="yara")
        assert [item[1]["event_type"] for item in first.until(lambda item: item[0] == "message")] == ["test.mine"]
        assert second.message()[1]["event_type"] == "test.other"


def test_stream_heartbeats_and_reports_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(platform_api, "HEARTBEAT_SECONDS", 0.3)
    with dashboard(tmp_path, maximum_events=100) as board:
        for _ in range(130):
            board.platform.publish("test.event", "test.component")
        board.platform.events.prune()
        through = board.platform.events.position()["pruned_through"]
        with Stream(board, "?after=1") as stream:
            assert stream.message()[:2] == ("gap", {"missed_from": 2, "missed_through": through})
            assert stream.message()[:2] == ("ready", {"position": through})
            assert stream.until(lambda item: item[0] == "heartbeat")
        with Stream(board, "?after=99999999") as stream:  # a position from another database
            assert stream.message()[1]["position"] == board.platform.events.position()["last"]


def test_streams_are_limited_and_released(tmp_path):
    with dashboard(tmp_path) as board:
        streams = []
        try:
            for _ in range(16):
                streams.append(Stream(board))
                assert streams[-1].response.status == 200
            with Stream(board) as refused:
                assert refused.response.status == 503
        finally:
            for stream in streams:
                stream.__exit__()
        status, deadline = 503, monotonic() + 10
        while status == 503 and monotonic() < deadline:  # a departed client is noticed at the next write
            board.platform.publish("test.wake", "test.component")
            with Stream(board) as stream:
                status = stream.response.status
            sleep(0.1)
        assert status == 200


def test_shutdown_tells_streams_and_does_not_wait_for_them(tmp_path):
    with dashboard(tmp_path) as board:
        stream = Stream(board)
        assert stream.message()[0] == "ready"
        started = monotonic()
    assert monotonic() - started < 8
    messages = []
    while (item := stream.message()) is not None:
        messages.append(item)
    assert messages[-1][:2] == ("closing", {"reason": "server_stopping"})
    stream.__exit__()


# ---------------------------------------------------------------- service behavior
def test_health_reports_real_problems(tmp_path):
    with dashboard(tmp_path) as board:
        health = board.platform.health(refresh=True)
        states = {item["check"] if "check" in item else item["name"]: item["status"] for item in health["components"]}
        assert health["status"] in ("HEALTHY", "DEGRADED") and "FAILED" not in states.values()
        board.platform.store.close()
        assert board.platform.health(refresh=True)["status"] == "FAILED"


def test_repeated_rejections_do_not_flood_the_log(board):
    before = board.platform.events.position()["last"]
    for _ in range(40):
        call(board, "/api/v1/overview", headers={"Authorization": "Bearer wrong"})
    rejected = board.platform.events.query(after=before, limit=200, component="dashboard.server")
    assert len(rejected) <= board.platform.REPEATED_EVENT_LIMIT


def test_skipped_tools_do_not_fail_an_assessment_but_are_reported(tmp_path):
    pytest.importorskip("pefile")
    with dashboard(tmp_path) as board:
        fixtures.write_elf(board.evidence / "program.elf")
        body = call(board, "/api/v1/assessments", {"target_type": "binary", "identifier": "program.elf", "authorized_scope": ["program.elf"], "objective": "Inspect"})[1]
        board.controller.wait(body["assessment_id"], 90)
        detail = call(board, "/api/v1/assessments/" + body["assessment_id"])[1]
        assert detail["state"] == "COMPLETED" and {step["tool_id"]: step["status"] for step in detail["steps"]}["pefile"] in ("SKIPPED", "NOT_SUPPORTED")
        assert call(board, "/api/v1/tools/pefile")[1]["run_counts"]["skipped"] == 1


def test_evidence_is_cleaned_before_it_is_stored():
    execution = SimpleNamespace(tool="demo", status="COMPLETED", duration_seconds=0.1, message="done", findings=[], details={
        "password": "hunter2", "note": "Authorization: Bearer abcdefghijklmnopqrstuv", "ports": [22, 80], "long": "x" * 9000})
    text = json.dumps(execution_evidence(execution))
    assert "hunter2" not in text and "abcdefghijklmnopqrstuv" not in text and "22" in text and len(text) < 6000


@pytest.mark.skipif(os.name == "nt", reason="uses POSIX signals")
def test_the_command_starts_with_a_new_database_and_stops_cleanly(tmp_path):
    root = Path(__file__).resolve().parents[1]
    process = subprocess.Popen(
        [sys.executable, "-m", "treatmind_security_engine.agent.web_dashboard", "--database", str(tmp_path / "new.db"), "--port", "0",
         "--report-directory", str(tmp_path / "reports"), "--confirm-local-filesystem", "--enable-operation", "whois.lookup_registration"],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(root), "PYTHONUNBUFFERED": "1", "TREATMIND_DASHBOARD_TOKEN": TOKEN},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        line = process.stdout.readline()
        assert "listening at" in line, line
        board = SimpleNamespace(port=int(line.strip().rstrip("/").rpartition(":")[2]))
        settings = call(board, "/api/v1/settings")[1]
        assert {"tool_id": "whois", "operation_id": "lookup_registration"} in settings["policy"]["enabled_operations"]
        process.send_signal(signal.SIGTERM)
        assert process.wait(timeout=20) == 0
    finally:
        process.kill()
        process.stdout.close()
    from treatmind_security_engine.events import EventService
    service = EventService(tmp_path / "new.db")
    assert service.query(limit=1)[0]["event_type"] == "system.stopped"
    service.close()


def test_an_unknown_operation_is_a_configuration_error(tmp_path):
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-m", "treatmind_security_engine.agent.web_dashboard", "--database", str(tmp_path / "new.db"), "--port", "0",
         "--confirm-local-filesystem", "--enable-operation", "nmap.format_disk"],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(root), "TREATMIND_DASHBOARD_TOKEN": TOKEN}, capture_output=True, text=True, timeout=20)
    assert result.returncode == 2 and "unknown operation for nmap" in result.stderr


# ---------------------------------------------------------------- frontend
def test_every_frontend_file_is_served_with_a_strict_policy(board):
    connection = HTTPConnection("127.0.0.1", board.port, timeout=10)
    folder = Path(platform_api.__file__).with_name("frontend")
    for name in sorted(item.name for item in folder.iterdir() if item.suffix):
        connection.request("GET", "/app/" + name, headers={"Authorization": "Bearer " + TOKEN})
        response = connection.getresponse()
        body = response.read()
        assert response.status == 200 and body == (folder / name).read_bytes(), name
        assert "script-src 'self'" in response.getheader("Content-Security-Policy")
        assert b"innerHTML" not in body and b"eval(" not in body and b"https://" not in body.replace(b"https://app.example", b"")
    connection.close()
