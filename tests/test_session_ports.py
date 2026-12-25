"""Another local program can receive the session cookie, because browsers ignore the port. The cookie alone must open nothing."""
import json
import re
import socket
import threading
import time
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlencode

import pytest

from test_platform_api import TOKEN
from test_platform_api import dashboard as platform_dashboard
from treatmind_security_engine.agent import web_dashboard
from treatmind_security_engine.agent.web_dashboard import PAGE_KEY_HEADER

DATA = ["/api/v1/session", "/api/v1/overview", "/api/v1/tools", "/api/v1/assessments", "/api/v1/findings", "/api/v1/evidence", "/api/v1/reports", "/api/v1/events", "/api/v1/events/stream",
        "/api/v1/settings", "/api/v1/missing", "/api/session", "/api/assessments", "/api/capabilities", "/api/capabilities/nmap", "/api/assessments/x/events", "/api/assessments/x/report?format=json",
        "/api/assessments/x/stream", "/api/assessments/x/evidence", "/api/assessments/x/planning", "/missing", "/logout"]
PAGES = ["/", "/capabilities", "/assessment/x", "/?before_created_at=x"]


def request(port, method, path, headers=None, body=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return response.status, response.getheaders(), response.read().decode("utf-8", "replace")
    finally:
        connection.close()


def sign_in(port):
    """(session cookie, second secret, all headers of the answer)"""
    _, headers, page = request(port, "GET", "/login")
    challenge = next(value for name, value in headers if name == "Set-Cookie").split(";")[0]
    form = re.search(r'name=csrf_token value="([^"]+)"', page)[1]
    status, headers, _ = request(port, "POST", "/login", {"Cookie": challenge, "Origin": f"http://127.0.0.1:{port}", "Content-Type": "application/x-www-form-urlencoded"},
                                 urlencode({"csrf_token": form, "token": TOKEN}))
    assert status == 303
    cookie = next(value for name, value in headers if name == "Set-Cookie" and value.startswith("treatmind_session="))
    return cookie.split(";")[0], dict(headers)["Location"].partition("#page-key=")[2], headers


@pytest.fixture(scope="module")
def board(tmp_path_factory):
    with platform_dashboard(tmp_path_factory.mktemp("ports")) as value:
        yield value


# ---------------------------------------------------------------- over HTTP
def test_the_session_cookie_belongs_to_this_host_only_and_is_hidden_from_scripts(board):
    """These properties are useful, but none of them separates ports. That is what the second secret is for."""
    _, key, headers = sign_in(board.port)
    cookies = {value.partition("=")[0]: value.split("; ")[1:] for name, value in headers if name == "Set-Cookie"}
    assert set(cookies["treatmind_session"]) == {"HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=28800"}  # no Domain, and no Secure on plain local HTTP
    assert set(cookies["treatmind_browser"]) == {"HttpOnly", "SameSite=Strict", "Path=/login", "Max-Age=2592000"}
    assert re.fullmatch("[A-Za-z0-9_-]{43}", key) and not any(key in value for name, value in headers if name != "Location")


@pytest.mark.parametrize("path", DATA)
def test_the_cookie_alone_opens_no_data(board, path):
    cookie, key, _ = sign_in(board.port)
    for headers in ({"Cookie": cookie}, {"Cookie": cookie, PAGE_KEY_HEADER: ""}, {"Cookie": cookie, PAGE_KEY_HEADER: "x" * 43}, {"Cookie": cookie, PAGE_KEY_HEADER: "\xe9"},
                    {PAGE_KEY_HEADER: key}, {"Cookie": f"{cookie}; treatmind_page={key}"}, {"Cookie": cookie, "Origin": f"http://127.0.0.1:{board.port}"}):
        status, _, body = request(board.port, "GET", path, headers)
        assert status in (401, 303) and body == ""


@pytest.mark.parametrize("path", PAGES)
def test_the_cookie_alone_gives_a_page_without_data(board, path):
    cookie, key, _ = sign_in(board.port)
    status, headers, body = request(board.port, "GET", path, {"Cookie": cookie})
    assert status == 200 and len(body) < 600 and "/app/basic.js" in body and "csrf" not in body and "table" not in body
    assert "script-src 'self'" in dict(headers)["Content-Security-Policy"]
    assert request(board.port, "GET", path, {"Cookie": cookie, PAGE_KEY_HEADER: "x" * 43})[0] == 401  # no loop with an old secret
    status, _, body = request(board.port, "GET", path, {"Cookie": cookie, PAGE_KEY_HEADER: key})
    assert status in (200, 400, 404) and "/app/basic.js" not in body


def test_the_cookie_alone_changes_nothing(board):
    cookie, key, _ = sign_in(board.port)
    both = {"Cookie": cookie, PAGE_KEY_HEADER: key}
    csrf = json.loads(request(board.port, "GET", "/api/v1/session", both)[2])["csrf_token"]
    origin = {"Origin": f"http://127.0.0.1:{board.port}", "Content-Type": "application/json", "X-CSRF-Token": csrf}
    for path in ("/api/v1/tools/refresh", "/api/v1/assessments", "/api/v1/assessments/preview", "/api/capabilities/refresh", "/api/assessments", "/api/assessments/x/cancel"):
        assert request(board.port, "POST", path, {"Cookie": cookie, **origin}, "{}")[0] == 401  # even if the CSRF value were known
    assert request(board.port, "POST", "/api/v1/tools/refresh", {**both, **origin}, "{}")[0] == 200
    form = {"Origin": origin["Origin"], "Content-Type": "application/x-www-form-urlencoded"}
    assert request(board.port, "POST", "/logout", {"Cookie": cookie, **form}, "csrf_token=guess")[0] == 403
    assert request(board.port, "GET", "/api/v1/session", both)[0] == 200  # still signed in
    assert request(board.port, "POST", "/logout", {"Cookie": cookie, **form}, urlencode({"csrf_token": csrf}))[0] == 303  # the form of the console
    assert request(board.port, "GET", "/api/v1/session", both)[0] == 401


def test_a_refusal_arrives_although_the_content_of_the_request_comes_later(board):
    """Found on Windows: the dashboard closed the connection with unread content, and the client got an abort instead of the answer."""
    connection = socket.create_connection(("127.0.0.1", board.port), timeout=10)
    try:
        connection.sendall(f"POST /api/v1/assessments HTTP/1.1\r\nHost: 127.0.0.1:{board.port}\r\nContent-Type: application/json\r\nContent-Length: 2000\r\n\r\n".encode())
        time.sleep(0.3)
        connection.sendall(b"x" * 1000)
        time.sleep(0.1)
        connection.sendall(b"x" * 1000)
        time.sleep(0.1)
        answer = b""
        while part := connection.recv(4096):
            answer += part
    finally:
        connection.close()
    assert answer.startswith(b"HTTP/1.0 401 ") and answer.endswith(b"\r\n\r\n")


def test_the_secrets_of_two_sessions_do_not_fit_together(board):
    (one, first, _), (two, second, _) = sign_in(board.port), sign_in(board.port)
    assert first != second
    assert request(board.port, "GET", "/api/v1/session", {"Cookie": one, PAGE_KEY_HEADER: second})[0] == 401
    assert request(board.port, "GET", "/api/v1/session", {"Cookie": two, PAGE_KEY_HEADER: second})[0] == 200


def test_programs_with_the_token_need_no_second_secret(board):
    assert request(board.port, "GET", "/api/v1/session", {"Authorization": "Bearer " + TOKEN})[0] == 200
    assert "assessments" in request(board.port, "GET", "/", {"Authorization": "Bearer " + TOKEN})[2].lower()


def test_the_second_secret_appears_in_no_answer_and_no_stored_event(board):
    cookie, key, _ = sign_in(board.port)
    both = {"Cookie": cookie, PAGE_KEY_HEADER: key}
    for path in (*PAGES, "/app/", "/app/page-key.js", "/api/v1/session", "/api/v1/events", "/api/v1/settings", "/api/v1/overview", "/api/session"):
        status, headers, body = request(board.port, "GET", path, both)
        assert key not in body and not any(key in value for _, value in headers), path
    stored = b"".join(path.read_bytes() for path in board.platform.database.parent.glob("*.db*") if not path.name.endswith(("-shm", ".lock")))  # Windows locks these two; they hold no records
    assert key.encode() not in stored and cookie.partition("=")[2].encode() not in stored


# ---------------------------------------------------------------- in a real browser
class Neighbor(BaseHTTPRequestHandler):
    """Another program of this machine, on another port. It keeps every header that the browser sends to it."""
    seen: list = []

    def do_GET(self):
        self.seen.append((self.path, dict(self.headers.items())))
        body = b"<!doctype html><title>neighbor</title><p>hello"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@pytest.fixture
def neighbor():
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Handler", (Neighbor,), {"seen": []}))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(5)


@pytest.fixture(scope="module")
def chromium():
    playwright = pytest.importorskip("playwright.sync_api")
    from test_frontend_browser import _browser_path
    path = _browser_path()
    if path is None:
        pytest.skip("no Chromium-based browser is installed")
    with playwright.sync_playwright() as api:
        browser = api.chromium.launch(executable_path=path, args=["--no-proxy-server"])
        yield browser
        browser.close()


@pytest.fixture
def signed_in(board, chromium):
    context = chromium.new_context()
    page = context.new_page()
    page.goto(f"http://127.0.0.1:{board.port}/login")
    page.fill("input[type=password]", TOKEN)
    page.click("button[type=submit]")
    page.wait_for_selector("#live-status[data-state=live]")
    yield page
    context.close()


def stored_key(page):
    return page.evaluate("localStorage.getItem('treatmind-page-key')")


def test_another_port_receives_the_cookie_but_cannot_use_it(board, signed_in, neighbor):
    key = stored_key(signed_in)
    assert len(key) == 43 and "page-key" not in signed_in.url
    other = signed_in.context.new_page()
    other.goto(f"http://127.0.0.1:{neighbor.server_port}/")
    headers = neighbor.RequestHandlerClass.seen[0][1]
    cookie = re.search("treatmind_session=[^;]+", headers["Cookie"])[0]  # the browser does send it: HttpOnly, SameSite and Path do not separate ports
    assert key not in json.dumps(neighbor.RequestHandlerClass.seen)

    # What a program can do with it, outside the browser and with any header it likes.
    for path in DATA:
        assert request(board.port, "GET", path, {"Cookie": cookie, "Origin": f"http://127.0.0.1:{board.port}", "Sec-Fetch-Site": "same-origin"})[0] in (401, 303)
    assert request(board.port, "GET", "/api/v1/overview", {"Cookie": cookie, PAGE_KEY_HEADER: key})[0] == 200  # the same cookie is valid for the console

    # What its page can do inside the browser.
    assert other.evaluate("Object.keys(localStorage).length + Object.keys(sessionStorage).length") == 0 and other.evaluate("document.cookie") == ""
    base = f"http://127.0.0.1:{board.port}"
    assert other.evaluate("url => fetch(url, {credentials: 'include'}).then(() => 'read', () => 'refused')", base + "/api/v1/overview") == "refused"
    assert other.evaluate("url => fetch(url, {credentials: 'include', headers: {'X-TreatMind-Page': 'x'}}).then(() => 'read', () => 'refused')", base + "/api/v1/overview") == "refused"
    other.evaluate("url => new Promise((done) => { const frame = document.createElement('iframe'); frame.onload = done; frame.src = url; document.body.append(frame); })", base + "/app/")
    assert other.evaluate("(() => { try { return frames[0].localStorage.length; } catch { return 'refused'; } })()") == "refused"
    signed_in.reload()
    signed_in.wait_for_selector("#live-status[data-state=live]")  # the console goes on working


def test_another_tab_and_the_older_pages_work_after_one_sign_in(board, signed_in):
    base, problems = f"http://127.0.0.1:{board.port}", []
    tab = signed_in.context.new_page()
    tab.on("pageerror", lambda error: problems.append(str(error)))
    tab.goto(base + "/app/#/tools")
    tab.wait_for_selector("#live-status[data-state=live]")
    for path, text in (("/", "Assessments"), ("/capabilities", "Capabilities")):
        tab.goto(base + path)
        tab.wait_for_selector("form[action='/logout']")
        assert text in tab.inner_text("main") and "TreatMind" in tab.title() and tab.evaluate("getComputedStyle(document.body).margin") == "0px"
    tab.goto(base + "/assessment/unknown")
    tab.wait_for_function("document.body.innerText.includes('assessment not found')")
    assert problems == []


def test_signing_out_removes_the_second_secret(board, signed_in):
    signed_in.click("#logout-button")
    signed_in.wait_for_url("**/login")
    assert stored_key(signed_in) is None
    signed_in.goto(f"http://127.0.0.1:{board.port}/")
    assert signed_in.url.endswith("/login")


def test_signing_out_ends_the_session_from_the_console_and_from_the_older_pages(board, chromium):
    """With "Referrer-Policy: no-referrer", browsers send forms with the origin "null". Before, the dashboard refused that, and the session stayed open."""
    for path, button in (("/app/", "#logout-button"), ("/", "form[action='/logout'] button")):
        context = chromium.new_context()
        page = context.new_page()
        page.goto(f"http://127.0.0.1:{board.port}/login")
        page.fill("input[type=password]", TOKEN)
        page.click("button[type=submit]")
        page.wait_for_selector("#live-status[data-state=live]")
        both = {"Cookie": "treatmind_session=" + next(item["value"] for item in context.cookies() if item["name"] == "treatmind_session"), PAGE_KEY_HEADER: stored_key(page)}
        page.goto(f"http://127.0.0.1:{board.port}{path}")
        assert request(board.port, "GET", "/api/v1/session", both)[0] == 200
        page.click(button)
        page.wait_for_url("**/login")
        assert request(board.port, "GET", "/api/v1/session", both)[0] == 401
        context.close()


@pytest.mark.parametrize("changed", [{"Sec-Fetch-Site": "same-site"}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "none"}, {"Sec-Fetch-Mode": "cors"}, {"Sec-Fetch-Dest": "iframe"},
                                     {"Sec-Fetch-User": None}, {"Origin": "http://127.0.0.1:1"}, {"Origin": "http://evil.example"}, {"Origin": None, "Sec-Fetch-Site": None}])
def test_a_page_on_another_port_cannot_sign_out(board, changed):
    cookie, key, _ = sign_in(board.port)
    both = {"Cookie": cookie, PAGE_KEY_HEADER: key}
    csrf = json.loads(request(board.port, "GET", "/api/v1/session", both)[2])["csrf_token"]
    form = {"Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded", "Origin": "null", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1",
            "Sec-Fetch-Site": "same-origin"}
    headers = {name: value for name, value in {**form, **changed}.items() if value is not None}
    assert request(board.port, "POST", "/logout", headers, urlencode({"csrf_token": csrf}))[0] == 403
    assert request(board.port, "GET", "/api/v1/session", both)[0] == 200
    assert request(board.port, "POST", "/logout", form, urlencode({"csrf_token": csrf}))[0] == 303


def test_a_browser_without_the_second_secret_has_to_sign_in_again(board, signed_in):
    for start in ("/app/", "/"):
        signed_in.evaluate("localStorage.removeItem('treatmind-page-key')")
        signed_in.goto("about:blank")
        signed_in.goto(f"http://127.0.0.1:{board.port}{start}")
        signed_in.wait_for_url("**/login")


def test_the_second_secret_is_not_in_the_history_of_the_tab(board, signed_in):
    key = stored_key(signed_in)
    signed_in.goto(f"http://127.0.0.1:{board.port}/app/#/tools")
    for _ in range(4):
        assert key not in signed_in.url
        signed_in.go_back()


# ---------------------------------------------------------------- no page inside another page
def test_every_answer_forbids_to_show_it_inside_another_page(board):
    cookie, key, _ = sign_in(board.port)
    answers = [("GET", path, headers) for path in ("/login", "/", "/capabilities", "/assessment/x", "/app", "/app/", "/app/app.js", "/app/missing", "/api/v1/session", "/api/v1/events", "/missing", "//", "/api/v1/missing")
               for headers in ({}, {"Cookie": cookie}, {"Cookie": cookie, PAGE_KEY_HEADER: key}, {"Authorization": "Bearer " + TOKEN}, {"Host": "evil.example"}, {"Origin": "http://evil.example"})]
    for method, path, headers in [*answers, ("POST", "/login", {}), ("POST", "/logout", {}), ("PUT", "/", {}), ("POST", "/api/v1/assessments", {"Cookie": cookie})]:
        status, received, _ = request(board.port, method, path, headers)
        assert [value for name, value in received if name == "X-Frame-Options"] == ["DENY"], (method, path, status)
        assert ["frame-ancestors 'none'" in value for name, value in received if name == "Content-Security-Policy"] == [True], (method, path, status)


def without(monkeypatch, *removed):
    headers = tuple((name, value.replace("; frame-ancestors 'none'", "") if "frame-ancestors" in removed else value) for name, value in web_dashboard.SECURITY_HEADERS if name not in removed)
    monkeypatch.setattr(web_dashboard, "SECURITY_HEADERS", headers)


@pytest.mark.parametrize("removed, shown", [((), False), (("X-Frame-Options",), False), (("frame-ancestors",), False), (("X-Frame-Options", "frame-ancestors"), True)],
                         ids=["both", "only frame-ancestors", "only X-Frame-Options", "neither, which proves that this test notices it"])
def test_the_browser_shows_no_page_of_the_dashboard_inside_another_page(board, signed_in, neighbor, monkeypatch, removed, shown):
    without(monkeypatch, *removed)
    base = f"http://127.0.0.1:{board.port}"
    own_page = signed_in.context.new_page()  # a page with the origin of the dashboard is refused as well
    own_page.route("**/embedding", lambda route: route.fulfill(content_type="text/html", body="<!doctype html><p>hello"))
    own_page.goto(base + "/embedding")
    other = signed_in.context.new_page()
    other.goto(f"http://127.0.0.1:{neighbor.server_port}/")
    for page in (other, own_page):
        for path in ("/login", "/app/", "/"):
            page.evaluate("""url => new Promise((done) => { document.querySelector("iframe")?.remove(); const frame = document.createElement("iframe");
                             frame.onload = done; frame.src = url; document.body.append(frame); })""", base + path)
            frame = page.query_selector("iframe").content_frame()
            assert (("TreatMind" in frame.title()) and frame.url.startswith(base)) is shown, (page.url, path, frame.url)
