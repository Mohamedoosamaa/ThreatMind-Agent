import json
import re
from http.client import HTTPConnection
from threading import Thread
from types import SimpleNamespace
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError

import pytest

from _sample_tokens import sample_token

from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository
from treatmind_security_engine.agent.web_dashboard import SQLiteAssessmentReader, create_dashboard_server


def _local_request(server, path, *, method="GET", headers=None, body=b""):
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        connection.close()


def _browser_login(server, token):
    status, headers, body = _local_request(server, "/login")
    assert status == 200
    challenge_cookie = next(value for name, value in headers if name.casefold() == "set-cookie")
    challenge_id = re.search(r"treatmind_login=([^;]+)", challenge_cookie).group(1)
    csrf = re.search(rb'name=csrf_token value="([^"]+)"', body).group(1).decode("ascii")
    form = urlencode({"csrf_token": csrf, "token": token}).encode("ascii")
    status, headers, body = _local_request(
        server, "/login", method="POST",
        headers={"Cookie": f"treatmind_login={challenge_id}",
                 "Origin": f"http://127.0.0.1:{server.server_port}",
                 "Content-Type": "application/x-www-form-urlencoded",
                 "Content-Length": str(len(form))}, body=form)
    return status, headers, body


def _page_key(headers):
    """The second secret, which the console keeps in the storage of its page."""
    return re.search(r"#page-key=([A-Za-z0-9_-]{43})$", dict(headers)["Location"]).group(1)


def _session_cookie(headers):
    value = next(value for name, value in headers
                 if name.casefold() == "set-cookie" and value.startswith("treatmind_session="))
    cookie = value.split(";", 1)[0]
    return cookie, cookie.split("=", 1)[1], value


def _database(path):
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    lifecycle = AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False))
    record = lifecycle.create(TargetReference("web-target", "network"), "web-assessment")
    lifecycle.transition(record.assessment_id, AssessmentState.VALIDATING)
    return repository, record.assessment_id


def test_reader_opens_existing_database_read_only(tmp_path):
    repository, assessment_id = _database(tmp_path / "reader.db")
    repository.close()
    reader = SQLiteAssessmentReader(tmp_path / "reader.db", local_filesystem_confirmed=True)
    assert reader.get_assessment(assessment_id).state is AssessmentState.VALIDATING
    with pytest.raises(Exception):
        reader._connection.execute("UPDATE assessments SET state='COMPLETED'")
    reader.close()


def test_loopback_web_dashboard_serves_state_and_rejects_mutation(tmp_path):
    repository, assessment_id = _database(tmp_path / "web.db")
    repository.close()
    token = sample_token("T")
    server = create_dashboard_server(tmp_path / "web.db", port=0, access_token=token,
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        with pytest.raises(HTTPError) as unauthorized:
            urlopen(base + "/api/assessments")
        assert unauthorized.value.code == 401
        headers = {"Authorization": "Bearer " + token}
        with urlopen(Request(base + "/api/assessments", headers=headers)) as response:
            payload = response.read().decode("utf-8")
        assert '"assessment_id":"web-assessment"' in payload
        with urlopen(Request(base + "/assessment/web-assessment", headers=headers)) as response:
            page = response.read().decode("utf-8")
        assert "assessment.validating" in page
        with urlopen(Request(base + "/api/assessments/web-assessment/evidence", headers=headers)) as response:
            assert response.read() == b"[]"
        with pytest.raises(HTTPError) as rejected_origin:
            urlopen(Request(base + "/api/assessments", headers={**headers, "Origin": "http://example.test"}))
        assert rejected_origin.value.code == 403
        with pytest.raises(HTTPError) as read_only:
            urlopen(Request(base + "/api/assessments", data=b"{}", headers=headers))
        assert read_only.value.code == 503
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_refuses_non_loopback_binding(tmp_path):
    repository, _ = _database(tmp_path / "host.db")
    repository.close()
    with pytest.raises(ValueError, match="loopback"):
        create_dashboard_server(tmp_path / "host.db", host="0.0.0.0", port=0, access_token=sample_token("T"),
                                local_filesystem_confirmed=True)


def test_dashboard_requires_filesystem_confirmation_when_host_cannot_identify_it(tmp_path, monkeypatch):
    from treatmind_security_engine.agent import web_dashboard

    repository, _ = _database(tmp_path / "unknown-fs.db")
    repository.close()
    monkeypatch.setattr(web_dashboard, "_filesystem_kind", lambda _path: None)
    with pytest.raises(ValueError, match="verified local filesystem"):
        SQLiteAssessmentReader(tmp_path / "unknown-fs.db")
    reader = SQLiteAssessmentReader(tmp_path / "unknown-fs.db", local_filesystem_confirmed=True)
    reader.close()


def test_dashboard_requires_strong_configured_token(tmp_path):
    repository, _ = _database(tmp_path / "token.db")
    repository.close()
    with pytest.raises(ValueError, match="access_token"):
        create_dashboard_server(tmp_path / "token.db", port=0, local_filesystem_confirmed=True)
    with pytest.raises(ValueError, match="ASCII"):
        create_dashboard_server(tmp_path / "token.db", port=0, access_token="é" * 40,
                                local_filesystem_confirmed=True)


def test_event_stream_resumes_from_sequence_and_closes_at_terminal_state(tmp_path):
    repository, assessment_id = _database(tmp_path / "stream.db")
    lifecycle = AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False))
    for state in (AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING, AssessmentState.COMPLETED):
        lifecycle.transition(assessment_id, state)
    repository.close()
    token = sample_token("S")
    server = create_dashboard_server(tmp_path / "stream.db", port=0, access_token=token,
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        request = Request(
            f"http://127.0.0.1:{server.server_port}/api/assessments/{assessment_id}/stream",
            headers={"Authorization": "Bearer " + token, "Last-Event-ID": "1"},
        )
        with urlopen(request, timeout=5) as response:
            stream = response.read().decode("utf-8")
        assert "id: 2\nevent: assessment.planning" in stream
        assert "id: 1\n" not in stream
        assert "event: assessment.completed" in stream
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_login_session_cookie_and_logout(tmp_path):
    repository, assessment_id = _database(tmp_path / "browser-login.db")
    lifecycle = AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False))
    for state in (AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING, AssessmentState.COMPLETED):
        lifecycle.transition(assessment_id, state)
    repository.close()
    token = sample_token("B")
    server = create_dashboard_server(tmp_path / "browser-login.db", port=0, access_token=token,
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, headers, _ = _local_request(server, "/")
        assert status == 303
        assert dict(headers)["Location"] == "/login"

        status, headers, body = _browser_login(server, token)
        assert status == 303
        assert dict(headers)["Location"].startswith("/#page-key=")
        cookie, session_id, cookie_header = _session_cookie(headers)
        key = _page_key(headers)
        assert "HttpOnly" in cookie_header
        assert "SameSite=Strict" in cookie_header
        assert "Path=/" in cookie_header
        assert "Max-Age=28800" in cookie_header
        assert "Secure" not in cookie_header  # The server is plain loopback HTTP.
        assert token.encode("ascii") not in body

        # Other local programs can receive the cookie, so it opens nothing without the second secret.
        status, _, body = _local_request(server, "/", headers={"Cookie": cookie})
        assert status == 200 and b"csrf" not in body and assessment_id.encode() not in body
        assert _local_request(server, "/api/session", headers={"Cookie": cookie})[0] == 401

        status, _, body = _local_request(server, "/", headers={"Cookie": cookie, "X-TreatMind-Page": key})
        assert status == 200
        page = body.decode("utf-8")
        assert "TreatMind" in page and "action=\"/logout\"" in page
        assert "name=csrf-token" in page

        status, _, body = _local_request(server, "/api/session", headers={"Cookie": cookie, "X-TreatMind-Page": key})
        assert status == 200
        csrf = json.loads(body)["csrf_token"]
        assert isinstance(csrf, str) and len(csrf) >= 32
        status, _, _ = _local_request(
            server, "/api/session", headers={"Cookie": cookie, "X-TreatMind-Page": key,
                                             "Host": f"example.test:{server.server_port}"})
        assert status == 400

        origin = f"http://127.0.0.1:{server.server_port}"
        form = urlencode({"csrf_token": csrf}).encode("ascii")
        status, headers, _ = _local_request(
            server, "/logout", method="POST",
            headers={"Cookie": cookie, "Origin": origin,
                     "Content-Type": "application/x-www-form-urlencoded",
                     "Content-Length": str(len(form))}, body=form)
        assert status == 303
        cleared = [value for name, value in headers if name.casefold() == "set-cookie"]
        assert any("treatmind_session=" in value and "Max-Age=0" in value for value in cleared)
        status, _, _ = _local_request(server, "/api/session", headers={"Cookie": cookie, "X-TreatMind-Page": key})
        assert status == 401
        assert session_id not in server.sessions
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_login_rejects_invalid_token_and_login_csrf(tmp_path):
    repository, _ = _database(tmp_path / "login-rejections.db")
    repository.close()
    server = create_dashboard_server(tmp_path / "login-rejections.db", port=0, access_token=sample_token("V"),
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, headers, body = _local_request(server, "/login")
        challenge_cookie = next(value for name, value in headers if name.casefold() == "set-cookie")
        challenge_id = re.search(r"treatmind_login=([^;]+)", challenge_cookie).group(1)
        csrf = re.search(rb'name=csrf_token value="([^"]+)"', body).group(1).decode("ascii")
        wrong = "W" * 40
        form = urlencode({"csrf_token": csrf, "token": wrong}).encode("ascii")
        status, _, body = _local_request(
            server, "/login", method="POST",
            headers={"Cookie": f"treatmind_login={challenge_id}",
                     "Origin": f"http://127.0.0.1:{server.server_port}",
                     "Content-Type": "application/x-www-form-urlencoded",
                     "Content-Length": str(len(form))}, body=form)
        assert status == 401
        assert b"Login failed" in body and wrong.encode("ascii") not in body
        assert not server.sessions

        status, headers, body = _local_request(server, "/login")
        challenge_cookie = next(value for name, value in headers if name.casefold() == "set-cookie")
        challenge_id = re.search(r"treatmind_login=([^;]+)", challenge_cookie).group(1)
        csrf = re.search(rb'name=csrf_token value="([^"]+)"', body).group(1).decode("ascii")
        form = urlencode({"csrf_token": csrf, "token": sample_token("V")}).encode("ascii")
        status, _, _ = _local_request(
            server, "/login", method="POST",
            headers={"Cookie": f"treatmind_login={challenge_id}",
                     "Content-Type": "application/x-www-form-urlencoded",
                     "Content-Length": str(len(form))}, body=form)
        assert status == 403
        assert not server.sessions
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_cookie_auth_requires_csrf_and_origin_for_state_changes(tmp_path):
    repository, _ = _database(tmp_path / "cookie-csrf.db")
    repository.close()
    server = create_dashboard_server(tmp_path / "cookie-csrf.db", port=0, access_token=sample_token("X"),
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, headers, _ = _browser_login(server, sample_token("X"))
        assert status == 303
        cookie, _, _ = _session_cookie(headers)
        key = _page_key(headers)
        origin = f"http://127.0.0.1:{server.server_port}"
        status, _, body = _local_request(server, "/api/session", headers={"Cookie": cookie, "X-TreatMind-Page": key})
        assert status == 200
        csrf = json.loads(body)["csrf_token"]
        status, _, _ = _local_request(
            server, "/api/assessments", method="POST",
            headers={"Cookie": cookie, "X-TreatMind-Page": key, "Origin": origin,
                     "Content-Type": "application/json", "Content-Length": "2"}, body=b"{}")
        assert status == 403
        status, _, _ = _local_request(
            server, "/api/assessments", method="POST",
            headers={"Cookie": cookie, "X-TreatMind-Page": key, "Origin": "http://example.test",
                     "X-CSRF-Token": csrf, "Content-Type": "application/json",
                     "Content-Length": "2"}, body=b"{}")
        assert status == 403
        status, _, _ = _local_request(
            server, "/api/session", headers={"Cookie": cookie, "X-TreatMind-Page": key, "Origin": "http://example.test"})
        assert status == 403
        status, _, _ = _local_request(server, "/api/assessments")
        assert status == 401
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_session_expiration_and_server_restart_invalidate_login(tmp_path):
    database = tmp_path / "session-expiration.db"
    repository, _ = _database(database)
    repository.close()
    token = sample_token("E")
    server = create_dashboard_server(database, port=0, access_token=token,
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    status, headers, _ = _browser_login(server, token)
    assert status == 303
    cookie, session_id, _ = _session_cookie(headers)
    key = _page_key(headers)
    server.sessions[session_id]["expires_at"] = 0
    status, _, _ = _local_request(server, "/api/session", headers={"Cookie": cookie, "X-TreatMind-Page": key})
    assert status == 401
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)

    restarted = create_dashboard_server(database, port=0, access_token=token,
                                        local_filesystem_confirmed=True)
    restarted_thread = Thread(target=restarted.serve_forever, daemon=True)
    restarted_thread.start()
    try:
        status, headers, _ = _browser_login(restarted, token)
        assert status == 303
        new_cookie, _, _ = _session_cookie(headers)
        key = _page_key(headers)
        restarted.shutdown()
        restarted.server_close()
        restarted_thread.join(timeout=2)
        final_server = create_dashboard_server(database, port=0, access_token=token,
                                               local_filesystem_confirmed=True)
        final_thread = Thread(target=final_server.serve_forever, daemon=True)
        final_thread.start()
        try:
            status, _, _ = _local_request(final_server, "/api/session", headers={"Cookie": new_cookie, "X-TreatMind-Page": key})
            assert status == 401
        finally:
            final_server.shutdown()
            final_server.server_close()
            final_thread.join(timeout=2)
    finally:
        if restarted_thread.is_alive():
            restarted.shutdown()
            restarted.server_close()
            restarted_thread.join(timeout=2)


def test_login_uses_constant_time_comparison(tmp_path, monkeypatch):
    from treatmind_security_engine.agent import web_dashboard

    repository, _ = _database(tmp_path / "constant-time-login.db")
    repository.close()
    token = sample_token("Q")
    server = create_dashboard_server(tmp_path / "constant-time-login.db", port=0, access_token=token,
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    real_compare = web_dashboard.hmac.compare_digest
    comparisons = []

    def compare(left, right):
        comparisons.append((left, right))
        return real_compare(left, right)

    monkeypatch.setattr(web_dashboard.hmac, "compare_digest", compare)
    try:
        status, _, _ = _browser_login(server, token)
        assert status == 303
        assert (token.encode("ascii"), token.encode("ascii")) in comparisons
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_browser_session_can_read_events_and_report_downloads(tmp_path):
    database = tmp_path / "session-reads.db"
    repository, assessment_id = _database(database)
    lifecycle = AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False))
    for state in (AssessmentState.PLANNING, AssessmentState.READY,
                  AssessmentState.RUNNING, AssessmentState.COMPLETED):
        lifecycle.transition(assessment_id, state)
    repository.close()

    from treatmind_security_engine.agent.dashboard_control import RuntimeDashboardController

    controller = object.__new__(RuntimeDashboardController)
    controller.runtime = SimpleNamespace(repository=SimpleNamespace(database=str(database)))
    controller.report_bytes = lambda _assessment_id, _format: ("application/json", b'{"synthetic":true}')
    controller.close = lambda: None
    token = sample_token("D")
    server = create_dashboard_server(database, port=0, access_token=token,
                                     local_filesystem_confirmed=True, control_service=controller)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, headers, _ = _browser_login(server, token)
        assert status == 303
        cookie, _, _ = _session_cookie(headers)
        key = _page_key(headers)
        status, _, body = _local_request(
            server, f"/api/assessments/{assessment_id}/stream", headers={"Cookie": cookie, "X-TreatMind-Page": key})
        assert status == 200 and b"assessment.completed" in body
        status, _, body = _local_request(
            server, f"/api/assessments/{assessment_id}/report?format=json", headers={"Cookie": cookie, "X-TreatMind-Page": key})
        assert status == 200 and json.loads(body) == {"synthetic": True}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_separate_frontend_assets_are_authenticated_and_packaged(tmp_path):
    repository, _ = _database(tmp_path / "frontend-assets.db")
    repository.close()
    token = sample_token("F")
    server = create_dashboard_server(tmp_path / "frontend-assets.db", port=0, access_token=token,
                                     local_filesystem_confirmed=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, headers, _ = _local_request(server, "/app/")
        assert status == 303 and dict(headers)["Location"] == "/login"

        status, login_headers, _ = _browser_login(server, token)
        assert status == 303
        cookie, _, _ = _session_cookie(login_headers)
        browser = {"Cookie": cookie}
        status, headers, body = _local_request(server, "/app/", headers=browser)
        assert status == 200
        assert "script-src 'self'" in dict(headers)["Content-Security-Policy"]
        assert b"Security operations" in body and b"/app/app.js" in body

        status, headers, body = _local_request(server, "/app/app.js", headers=browser)
        assert status == 200 and "text/javascript" in dict(headers)["Content-Type"]
        assert b"/api/capabilities" in body and b"/api/assessments" in body
        assert b"Execution timeline" in body
        assert b"function renderEventTimeline" in body
        assert b"fallback.tool_selected" in body
        assert b"event-details" in body

        status, headers, body = _local_request(server, "/app/styles.css", headers=browser)
        assert status == 200 and "text/css" in dict(headers)["Content-Type"]
        assert b"--bg: #07111f" in body

        status, _, _ = _local_request(server, "/app/%2e%2e%2fweb_dashboard.py", headers=browser)
        assert status == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
