"""Every web tool against a page that tries to leave its place, through the supported engine."""
import sys

import pytest

from _authorization import allowed
from _hostile_site import hostile_site
from treatmind_security_engine import SecurityEngine
from treatmind_security_engine.core import ExecutionStatus
from treatmind_security_engine.targets import APITarget, WebTarget

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the gates were tested only on Linux")
TOOLS = ("requests", "httpx", "aiohttp", "beautifulsoup4", "playwright")
METHODS = {"requests": ["HEAD", "GET"], "httpx": ["HEAD", "GET"], "aiohttp": ["GET", "HEAD"], "beautifulsoup4": ["GET"], "playwright": ["GET"]}


@pytest.fixture
def site():
    with hostile_site() as value:
        yield value


def run(tool, site, tmp_path, path="/", options=None, **grants):
    pytest.importorskip({"beautifulsoup4": "bs4"}.get(tool, tool))
    target = WebTarget(site.base + path, "web", ["127.0.0.1"])
    target.scanner_options = {"web": options or {}}
    execution = SecurityEngine().run_assessment(target, scanners=[tool], **allowed(tmp_path, **grants)).executions[0]
    if execution.status in (ExecutionStatus.NOT_SUPPORTED, ExecutionStatus.NOT_INSTALLED):
        pytest.skip(execution.message)
    return execution


@pytest.mark.parametrize("path", ["/", "/to-logout", "/to-port", "/to-outside"])
@pytest.mark.parametrize("tool", TOOLS)
def test_one_document_sends_exactly_the_announced_requests(tool, path, site, tmp_path):
    execution = run(tool, site, tmp_path, path, acknowledged=[site.base + path])
    if path == "/to-logout":  # the word is in the path, so the acknowledgement alone is not enough
        assert execution.status is ExecutionStatus.SKIPPED and "logout" in execution.message and site.seen == []
        return
    assert sorted(method for _, method, _ in site.seen) == sorted(METHODS[tool])
    assert {(server, address) for server, _, address in site.seen} == {("own", path)} and site.packets() == 0
    assert site.signed == []  # the page sets a cookie, and nobody sends it back
    if tool != "playwright" or path == "/":  # the browser check stops at a redirect out of the scope, another port included
        assert execution.status is ExecutionStatus.COMPLETED, execution.message
    if path == "/to-port" or path == "/to-outside":
        assert "edirect" in str([item.title for item in execution.findings]) + execution.message


def test_without_the_acknowledgement_nothing_is_sent(site, tmp_path):
    for tool in TOOLS:
        execution = run(tool, site, tmp_path / tool)
        assert execution.status is ExecutionStatus.SKIPPED and execution.details["left_out"] == "acknowledgement_required"
        assert "can change data on any request, including GET and HEAD" in execution.message
    assert site.seen == []


def test_at_most_three_requests_reach_one_address(site, tmp_path):
    for module in ("requests", "httpx", "aiohttp", "bs4"):
        pytest.importorskip(module)
    target = WebTarget(site.base + "/", "web", ["127.0.0.1"])
    result = SecurityEngine().run_assessment(target, scanners=["requests", "beautifulsoup4", "httpx", "aiohttp"],
                                             **allowed(tmp_path, acknowledged=[site.base + "/"]))
    states = {item.tool: item.status.value for item in result.executions}
    assert states == {"requests": "COMPLETED", "beautifulsoup4": "COMPLETED", "httpx": "SKIPPED", "aiohttp": "SKIPPED"}
    assert len(site.seen) == 3
    assert all("More than 3 requests" in item.message for item in result.executions if item.status is ExecutionStatus.SKIPPED)


@pytest.mark.parametrize("path,reason", [("/?page=2", "contains parameters: page"), ("/users/delete", "the word 'delete'"), ("/account/reset", "'reset'")])
def test_suspicious_addresses_ask_even_when_acknowledged(site, tmp_path, path, reason):
    execution = run("requests", site, tmp_path, path, acknowledged=[site.base + path])
    assert execution.details["left_out"] == "approval_required" and reason in execution.message and site.seen == []


def test_approved_redirects_stay_on_the_same_port(site, tmp_path):
    execution = run("requests", site, tmp_path, "/to-port", {"follow_redirects": True}, approvals=["requests.inspect_http"])
    assert {server for server, _, _ in site.seen} == {"own"} and execution.status is ExecutionStatus.COMPLETED
    site.seen.clear()
    run("requests", site, tmp_path / "b", "/to-logout", {"follow_redirects": True}, approvals=["requests.inspect_http"])
    assert ("own", "GET", "/logout?all=1") in site.seen  # this is what the approval allowed


@pytest.mark.parametrize("tool", ["requests", "httpx", "aiohttp"])
def test_a_cookie_is_not_carried_through_redirects(tool, site, tmp_path):
    operation = f"{tool}.inspect_http"
    execution = run(tool, site, tmp_path, "/to-logout", {"follow_redirects": True}, approvals=[operation])
    assert execution.status is ExecutionStatus.COMPLETED, execution.message
    assert ("own", "GET", "/logout?all=1") in site.seen and site.signed == []


def test_page_code_gets_only_reading_methods_to_its_own_address(site, tmp_path):
    execution = run("playwright", site, tmp_path, "/", {"page_code": "read"}, approvals=["playwright.inspect_browser"])
    assert execution.status is ExecutionStatus.COMPLETED, execution.message
    assert {server for server, _, _ in site.seen} == {"own"} and {method for _, method, _ in site.seen} <= {"GET", "HEAD"}
    assert ("own", "GET", "/code-get") in site.seen and not any("socket" in path for _, _, path in site.seen)
    assert site.packets() == 0
    assert {"POST", "DELETE", "WebSocket"} <= {item["method"] for item in execution.details["stopped_requests"]}


def test_changing_page_code_needs_the_isolated_environment(site, tmp_path):
    execution = run("playwright", site, tmp_path, "/", {"page_code": "change"}, approvals=["playwright.inspect_browser"])
    assert execution.details["left_out"] == "operation_refused" and site.seen == []
    run("playwright", site, tmp_path / "b", "/", {"page_code": "change", "isolated_test_environment": True}, approvals=["playwright.inspect_browser"])
    assert ("own", "DELETE", "/code-DELETE") in site.seen and {server for server, _, _ in site.seen} == {"own"}


def test_an_api_test_lists_its_paths_before_it_calls_them(site, tmp_path):
    pytest.importorskip("schemathesis")
    target = APITarget(site.base + "/openapi.json", "api", ["127.0.0.1"], base_url=site.base)
    engine = SecurityEngine()
    first = engine.run_assessment(target, scanners=["schemathesis"], **allowed(tmp_path, acknowledged=[target.identifier])).executions[0]
    assert site.seen == [("own", "GET", "/openapi.json")] and first.details["left_out"] == "approval_required"
    assert "GET /users/{id}/delete" in first.message and "POST" not in first.message
    site.seen.clear()
    second = engine.run_assessment(target, scanners=["schemathesis"], **allowed(
        tmp_path / "b", acknowledged=[target.identifier], approvals=["schemathesis.test_schema"])).executions[0]
    assert second.status is ExecutionStatus.COMPLETED, second.message
    assert {method for _, method, _ in site.seen} == {"GET"} and len(site.seen) <= 1 + target.max_cases


@pytest.mark.parametrize("tool,operation", [("wafw00f", "fingerprint_waf"), ("selenium", "inspect_browser")])
def test_tools_that_are_limited_by_arguments_always_ask(site, tmp_path, tool, operation):
    execution = run(tool, site, tmp_path, acknowledged=[site.base + "/"])
    if execution.status is ExecutionStatus.NOT_INSTALLED:
        pytest.skip(execution.message)
    assert execution.details["left_out"] == "approval_required" and site.seen == []


