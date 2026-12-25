import http.server
import os
import sys
import threading
import types

import pytest

from _authorization import allowed, asks
from treatmind_security_engine.core import ExecutionStatus, PluginManager, SecurityOrchestrator
from treatmind_security_engine.scanners.web import (
    AiohttpScanner, HTMLScanner, HTTPXScanner, MitmproxyScanner, PlaywrightScanner,
    RequestsScanner, SeleniumScanner, WAFScanner, cookie_metadata, register_web_plugins,
)
from treatmind_security_engine.targets import WebTarget


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302); self.send_header("Location", f"http://localhost:{self.server.server_port}/outside"); self.end_headers(); return
        body=b'<html><head><title>Test</title><meta name="description" content="ok"></head><body><form action="/send"><input type="password" name="secret"></form><script src="https://cdn.other.test/app.js"></script><a href="/next">Next</a></body></html>'
        self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8"); self.send_header("Set-Cookie","sid=secret-value; HttpOnly"); self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *args): pass


class ThreadedServer(http.server.ThreadingHTTPServer):
    daemon_threads = True


@pytest.fixture
def local_server():
    server=ThreadedServer(("127.0.0.1",0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try: yield f"http://127.0.0.1:{server.server_port}"
    finally: server.shutdown(); thread.join(timeout=2); server.server_close()


def target(url): return WebTarget(url,"web",[f"127.0.0.1:{url.split(':')[-1].split('/')[0]}"])


def test_requests_checks_headers_cookie_and_blocks_external_redirect(local_server):
    pytest.importorskip("requests")
    scanner=RequestsScanner(); scanner.initialize(target(local_server+"/"))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert result.findings
    assert "secret-value" not in str(scanner.raw_results)
    redirect=RequestsScanner(); redirect.initialize(target(local_server+"/redirect"))
    result=redirect.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert redirect.raw_results["blocked_redirect"]
    assert "localhost" in redirect.raw_results["blocked_redirect"]


@pytest.mark.parametrize("cls",[HTTPXScanner,AiohttpScanner])
def test_async_http_adapters_make_scoped_request(local_server,cls):
    pytest.importorskip({HTTPXScanner: "httpx", AiohttpScanner: "aiohttp"}[cls])
    scanner=cls(); scanner.initialize(target(local_server+"/"))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["status_code"] == 200


def test_html_scanner_extracts_forms_and_records_external_without_fetch(local_server):
    pytest.importorskip("bs4")
    scanner=HTMLScanner(); scanner.initialize(target(local_server+"/"))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["html"]["password_fields"] == 1
    assert scanner.raw_results["html"]["external_resource_hosts"] == ["cdn.other.test"]
    assert "secret-value" not in str(scanner.raw_results)


def test_cookie_metadata_does_not_return_values():
    parsed=cookie_metadata("sessionid=topsecret; Secure; HttpOnly; SameSite=Lax")
    assert parsed == [{"name":"sessionid","secure":True,"httponly":True,"samesite":"Lax"}]
    assert "topsecret" not in str(parsed)


def test_target_validation_and_scope():
    with pytest.raises(ValueError): WebTarget("file:///tmp/a","web",["example.test"]).validate()
    with pytest.raises(ValueError): WebTarget("https://other.test","web",["example.test"]).validate()
    for cls in (RequestsScanner,HTTPXScanner,AiohttpScanner,HTMLScanner,SeleniumScanner,PlaywrightScanner,WAFScanner,MitmproxyScanner):
        scanner=cls(); scanner.initialize(WebTarget("https://example.test","web",["example.test"])); scanner.validate_target(scanner.target)


def test_web_target_rejects_embedded_credentials_but_allows_benign_query():
    with pytest.raises(ValueError,match="credentials"):
        WebTarget("https://alice:secret@example.test/", "web", ["example.test"]).validate()
    with pytest.raises(ValueError,match="token query"):
        WebTarget("https://example.test/?access_token=secret", "web", ["example.test"]).validate()
    WebTarget("https://example.test/search?page=2", "web", ["example.test"]).validate()


def test_waf_results_parsing():
    scanner=WAFScanner(); scanner.initialize(WebTarget("https://example.test","web",["example.test"]))
    result=scanner.parse_results([{"url":"https://example.test","firewall":"Example WAF"}])
    assert result["detected"] is True and result["vendor"]=="Example WAF"
    assert scanner.generate_findings(result)[0].severity.value=="INFORMATIONAL"
    assert scanner.parse_results([])["detected"] is None


def test_plugin_registration_and_orchestration(local_server, monkeypatch, tmp_path):
    pytest.importorskip("requests")
    # Never inherit a developer's proxy setting in an integration test.
    monkeypatch.delenv("TREATMIND_MITMPROXY_URL", raising=False)
    manager=register_web_plugins(PluginManager()); assert len(manager.names())==8
    outcome=SecurityOrchestrator(manager,**allowed(tmp_path,acknowledged=[local_server+"/"],approvals=asks("requests.inspect_http"))).assess(target(local_server+"/"))
    assert {e.tool for e in outcome.executions}=={"requests","httpx","aiohttp","beautifulsoup4","selenium","playwright","wafw00f","mitmproxy"}
    assert next(e for e in outcome.executions if e.tool=="requests").status is ExecutionStatus.COMPLETED
    mitm_status=next(e for e in outcome.executions if e.tool=="mitmproxy").status
    if sys.platform == "win32":
        assert mitm_status is ExecutionStatus.NOT_SUPPORTED
    elif MitmproxyScanner()._dependency("mitmproxy")[0]:
        assert mitm_status is ExecutionStatus.REQUIRES_CONFIGURATION
    else:
        assert mitm_status is ExecutionStatus.NOT_INSTALLED


def test_browser_tool_dependency_statuses_are_explicit(monkeypatch):
    monkeypatch.setattr("treatmind_security_engine.scanners.web.shutil.which",lambda name:None)
    monkeypatch.setattr("treatmind_security_engine.scanners.web.importlib.util.find_spec",lambda name:object())
    assert not SeleniumScanner().check_dependencies()[0]
    waf=WAFScanner(); monkeypatch.setattr(waf,"_command",lambda:None)
    assert not waf.check_dependencies()[0]
    monkeypatch.setattr("treatmind_security_engine.scanners.web.sys.platform","win32")
    assert MitmproxyScanner().check_dependencies()[1].startswith("UNSUPPORTED:")


def test_mitmproxy_windows_remains_unsupported_even_when_configured(monkeypatch):
    monkeypatch.setattr("treatmind_security_engine.scanners.web.sys.platform", "win32")
    monkeypatch.setenv("TREATMIND_MITMPROXY_URL", "http://127.0.0.1:8080")
    scanner = MitmproxyScanner()
    monkeypatch.setattr(scanner, "_dependency", lambda _name: (True, ""))
    available, message = scanner.check_dependencies()
    assert not available
    assert message.startswith("UNSUPPORTED:")


def test_mitmproxy_linux_without_local_proxy_is_configuration_required(monkeypatch):
    monkeypatch.setattr("treatmind_security_engine.scanners.web.sys.platform", "linux")
    monkeypatch.delenv("TREATMIND_MITMPROXY_URL", raising=False)
    monkeypatch.setattr(MitmproxyScanner, "_dependency", lambda self, _name: (True, ""))
    scanner = MitmproxyScanner()
    assert scanner.check_dependencies() == (
        False, "CONFIG: Set TREATMIND_MITMPROXY_URL to an explicitly configured local testing proxy.",
    )

    manager = PluginManager()
    manager.register(MitmproxyScanner)
    outcome = SecurityOrchestrator(manager).assess(WebTarget("http://127.0.0.1:8080/", "web", ["127.0.0.1"]))
    assert outcome.executions[0].status is ExecutionStatus.REQUIRES_CONFIGURATION


def test_mitmproxy_linux_configured_local_proxy_uses_mocked_session(monkeypatch):
    pytest.importorskip("requests")
    import requests

    monkeypatch.setattr("treatmind_security_engine.scanners.web.sys.platform", "linux")
    monkeypatch.setenv("TREATMIND_MITMPROXY_URL", "http://127.0.0.1:8080")
    scanner = MitmproxyScanner()
    item = WebTarget("http://127.0.0.1:8000/", "web", ["127.0.0.1"])
    scanner.initialize(item)
    monkeypatch.setattr(scanner, "_dependency", lambda _name: (True, ""))
    assert scanner.check_dependencies() == (True, "")

    class FakeRaw:
        def read(self, *_args, **_kwargs):
            return b"controlled mock body"

    class FakeResponse:
        url = item.identifier
        status_code = 200
        headers = {"Content-Type": "text/plain", "Content-Length": "21"}
        encoding = "utf-8"
        raw = FakeRaw()

    class FakeSession:
        def __init__(self):
            self.proxies = {}
            self.trust_env = True

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def get(self, url, **kwargs):
            assert url == item.identifier
            assert self.proxies == {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"}
            assert self.trust_env is False
            assert kwargs["allow_redirects"] is False
            return FakeResponse()

    fake_session = FakeSession()
    monkeypatch.setattr(requests, "Session", lambda: fake_session)
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert "Used explicitly configured local mitmproxy" in result.message
    assert scanner.raw_results["traffic_summary"]["body_recorded"] is False
    assert scanner.raw_results["body"] == ""


# ---------------------------------------------------------------- browser scope with a real browser
class _Recorder:
    """A loopback server that remembers what was requested. It also works as a plain HTTP proxy."""
    def __init__(self, respond):
        self.requests = requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                status, headers, body = respond(self.path)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_CONNECT(self):
                requests.append(self.path)
                self.send_error(502)

            def log_message(self, *args):
                pass
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def _run_browser(scanner_class, port):
    scanner = scanner_class()
    target = WebTarget(f"http://127.0.0.1:{port}/", "web", ["127.0.0.1"])
    scanner.initialize(target)
    available, reason = scanner.check_dependencies()
    if not available:
        pytest.skip(reason)
    return scanner.run_scan()


@pytest.mark.parametrize("scanner_class", [SeleniumScanner, PlaywrightScanner])
def test_browser_does_not_reach_other_hosts_through_a_system_proxy(monkeypatch, scanner_class):
    page = b'<title>In scope</title><script src="http://cdn.other.test/a.js"></script><img src="https://img.other.test/b.png">'
    site = _Recorder(lambda path: (200, {"Content-Type": "text/html"}, page))
    proxy = _Recorder(lambda path: (200, {"Content-Type": "text/javascript"}, b""))
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.port}")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    try:
        result = _run_browser(scanner_class, site.port)
    finally:
        site.close()
        proxy.close()
    assert result.status is ExecutionStatus.COMPLETED, result.message
    assert "/" in site.requests and proxy.requests == []


@pytest.mark.parametrize("scanner_class", [SeleniumScanner, PlaywrightScanner])
def test_browser_does_not_follow_a_redirect_out_of_scope(scanner_class):
    outside = _Recorder(lambda path: (200, {"Content-Type": "text/html"}, b"<title>Outside</title>"))
    site = _Recorder(lambda path: (302, {"Location": f"http://localhost:{outside.port}/leak"}, b""))
    try:
        result = _run_browser(scanner_class, site.port)
    finally:
        site.close()
        outside.close()
    assert result.status is ExecutionStatus.FAILED
    assert outside.requests == []


def test_selenium_finds_chrome_outside_the_path_on_windows(monkeypatch, tmp_path):
    from treatmind_security_engine.dependencies import environment
    chrome = tmp_path / "Google" / "Chrome" / "Application" / "chrome.exe"
    chrome.parent.mkdir(parents=True)
    chrome.write_text("")
    monkeypatch.setattr(environment.shutil, "which", lambda name: None)
    for name in ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData"):
        monkeypatch.delenv(name, raising=False)  # Chrome may really be installed
    assert environment.find_chrome() is None
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    monkeypatch.setattr(environment, "os", __import__("types").SimpleNamespace(name="nt", environ=environment.os.environ, path=environment.os.path))
    assert environment.find_chrome() == str(chrome)
