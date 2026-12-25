"""Malformed input gets a clear refusal, and every answer carries the protective headers."""
import json
import re
import socket
from urllib.parse import urlencode

import pytest

from test_platform_api import TOKEN, Stream, call, dashboard
from treatmind_security_engine.agent.web_dashboard import SECURITY_HEADERS
from treatmind_security_engine.policy import AuditLog
from treatmind_security_engine.registry.capabilities import CapabilityService

FORM = {"Content-Type": "application/x-www-form-urlencoded"}


@pytest.fixture(scope="module")
def board(tmp_path_factory):
    with dashboard(tmp_path_factory.mktemp("robust")) as value:
        value.server.capability_service = CapabilityService(value.platform.registry)
        yield value


def exchange(board, head, body=b""):
    """One raw request, because an HTTP library refuses to send malformed ones. Returns status, headers and body."""
    with socket.create_connection(("127.0.0.1", board.port), timeout=10) as connection:
        connection.sendall(head.replace("\n", "\r\n").encode("latin-1") + b"\r\n\r\n" + body)
        connection.shutdown(socket.SHUT_WR)
        answer = b""
        while part := connection.recv(65536):
            answer += part
    assert answer, "the connection was dropped without an answer"
    top, _, content = answer.partition(b"\r\n\r\n")
    lines = top.decode("latin-1").split("\r\n")
    return int(lines[0].split()[1]), [tuple(line.split(": ", 1)) for line in lines[1:]], content


def request(board, method, path, headers=None, body=b""):
    fields = {"Host": f"127.0.0.1:{board.port}", "Content-Length": str(len(body)), **(headers or {})}
    return exchange(board, f"{method} {path} HTTP/1.1\n" + "\n".join(f"{name}: {value}" for name, value in fields.items()), body)


def sign_in(board, **form):
    _, headers, page = request(board, "GET", "/login")
    cookie = next(value.split(";")[0] for name, value in headers if name == "Set-Cookie")
    csrf = re.search(rb'name=csrf_token value="([^"]+)"', page)[1].decode()
    return request(board, "POST", "/login", {**FORM, "Cookie": cookie, "Origin": f"http://127.0.0.1:{board.port}"},
                   urlencode({"csrf_token": csrf, "token": TOKEN, **form}).encode())


@pytest.fixture
def session(board):
    status, headers, _ = sign_in(board)
    assert status == 303
    cookie = next(value.split(";")[0] for name, value in headers if value.startswith("treatmind_session="))
    key = dict(headers)["Location"].partition("#page-key=")[2]
    return {"Cookie": cookie, "X-TreatMind-Page": key, "Origin": f"http://127.0.0.1:{board.port}"}


# ---------------------------------------------------------------- characters outside ASCII
def test_non_ascii_text_in_the_sign_in_form_is_refused(board, capfd):
    assert sign_in(board, csrf_token="é" * 20)[0] == 403
    assert sign_in(board, token="é" * 40)[0] == 401
    assert sign_in(board)[0] == 303
    assert "Traceback" not in capfd.readouterr().err


def test_non_ascii_csrf_values_of_a_session_are_refused(board, session, capfd):
    refused = {**session, "Content-Type": "application/json", "X-CSRF-Token": "\xe9" * 20}
    assert request(board, "POST", "/api/v1/tools/refresh", refused, b"{}")[0] == 403
    assert request(board, "POST", "/logout", {**session, **FORM}, urlencode({"csrf_token": "é"}).encode())[0] == 403
    assert request(board, "GET", "/api/v1/overview", session)[0] == 200
    assert "Traceback" not in capfd.readouterr().err


@pytest.mark.parametrize("length", ["\xb2", "-1", "+5", "1e3", "", "9" * 5000])
def test_a_content_length_that_is_not_a_plain_number_is_refused(board, session, length, capfd):
    csrf = json.loads(request(board, "GET", "/api/v1/session", session)[2])["csrf_token"]
    bearer = {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json", "Content-Length": length}
    for path, headers in (("/login", {**FORM, "Origin": session["Origin"], "Content-Length": length}),
                          ("/logout", {**session, **FORM, "X-CSRF-Token": csrf, "Content-Length": length}),
                          ("/api/v1/tools/refresh", bearer), ("/api/assessments", bearer), ("/api/capabilities/refresh", bearer)):
        assert request(board, "POST", path, headers)[0] in (400, 413), path
    assert "Traceback" not in capfd.readouterr().err


def test_a_checkpoint_with_a_non_ascii_check_code_does_not_match(tmp_path):
    with AuditLog(tmp_path / "a.db") as log:
        point = log.checkpoint(b"k" * 32)
        assert log.verify_checkpoint({**point, "code": "é\ud800"}, b"k" * 32) == "wrong check code"
        assert log.verify_checkpoint(point, b"k" * 32) == "matches"


# ---------------------------------------------------------------- JSON
@pytest.mark.parametrize("path, limit", [("/api/v1/assessments", 32768), ("/api/assessments", 8192), ("/api/capabilities/refresh", 1024)])
@pytest.mark.parametrize("opening", ["[", '{"a":'])
def test_deeply_nested_json_is_invalid_input_and_no_internal_error(board, path, limit, opening, capfd):
    before = len(board.platform.request_failures)
    for depth in (100, limit // len(opening)):
        body = (opening * depth).encode()
        assert request(board, "POST", path, {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"}, body)[0] == 400
        closed = (opening * (depth // 2) + "1" + ("]" if opening == "[" else "}") * (depth // 2)).encode()[:limit]
        assert request(board, "POST", path, {"Authorization": "Bearer " + TOKEN, "Content-Type": "application/json"}, closed)[0] == 400
    assert len(board.platform.request_failures) == before and "Traceback" not in capfd.readouterr().err


# ---------------------------------------------------------------- headers
def assert_protected(headers):
    names = [name.casefold() for name, _ in headers]
    for name, value in SECURITY_HEADERS:
        assert names.count(name.casefold()) == 1 and dict(headers)[name] == value, name
    assert "strict-transport-security" not in names  # would break plain HTTP on this machine
    assert "python" not in dict(headers).get("Server", "").casefold()


@pytest.mark.parametrize("method, path, expected", [
    ("GET", "/login", 200), ("GET", "/", 303), ("GET", "/api/v1/overview", 401), ("GET", "/favicon.ico", 204), ("POST", "/login", 403),
    ("PATCH", "/", 501), ("PUT", "/", 401), ("GET", "http://[", 400)])
def test_answers_without_sign_in_are_protected(board, method, path, expected):
    status, headers, _ = request(board, method, path)
    assert status == expected
    assert_protected(headers)


def test_a_request_line_that_is_no_http_is_answered_with_protection(board):
    status, headers, _ = exchange(board, "GET / HTTP/9.9")
    assert status >= 400
    assert_protected(headers)


@pytest.mark.parametrize("path", ["/", "/app/", "/app/app.js", "/capabilities", "/api/v1/overview", "/api/v1/missing", "/missing"])
def test_answers_after_sign_in_are_protected(board, session, path):
    status, headers, _ = request(board, "GET", path, session)
    assert status in (200, 404)
    assert_protected(headers)


def test_both_live_streams_are_protected(board):
    with Stream(board) as stream:
        assert stream.response.status == 200
        assert_protected(stream.response.getheaders())
    status, created = call(board, "/api/v1/assessments", {"target_type": "log", "identifier": "auth.log",
                                                         "authorized_scope": ["auth.log"], "objective": "Find attacks"})
    assert status == 202
    board.controller.wait(created["assessment_id"], 60)
    status, headers, _ = request(board, "GET", f"/api/assessments/{created['assessment_id']}/stream", {"Authorization": "Bearer " + TOKEN})
    assert status == 200 and dict(headers)["Content-Type"].startswith("text/event-stream")
    assert_protected(headers)


def test_an_unforeseen_error_is_answered_without_its_text(board, session, monkeypatch, capfd):
    def broken(*_):
        raise LookupError("private-detail")
    monkeypatch.setattr(board.server.api, "get", broken)
    monkeypatch.setattr("treatmind_security_engine.agent.web_dashboard._login_page", broken)
    before = len(board.platform.request_failures)
    status, headers, body = request(board, "GET", "/login")
    assert status == 500 and b"private-detail" not in body and len(board.platform.request_failures) == before + 1
    assert_protected(headers)
    assert "private-detail" not in capfd.readouterr().err


# ---------------------------------------------------------------- the older page about capabilities
def test_the_capabilities_page_gives_the_same_numbers_as_the_console(board, session):
    page = request(board, "GET", "/capabilities", session)[2].decode()
    tools = call(board, "/api/v1/tools")[1]["items"]
    for label, matches in (("Registered", lambda item: True), ("Ready", lambda item: item["readiness_status"] == "READY"),
                           ("Proven to work", lambda item: item["operational_status"] == "OPERATIONAL"),
                           ("Never tested", lambda item: item["operational_status"] == "NEVER_TESTED")):
        assert f"<b>{sum(map(matches, tools))}</b>{label}</div>" in page, label
    for item in tools:
        row = page.split(f"<code>{item['tool_id']}</code>")[1].split("</tr>")[0]
        assert f">{item['readiness_status']}</span>" in row and f">{item['operational_status']}</span>" in row
