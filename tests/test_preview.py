"""Preview, answers and approval of tests in the dashboard, through its API and in a real browser."""
import sys
import time

import pytest

from _hostile_site import hostile_site
from _browser import browser_path
from test_platform_api import TOKEN, call, dashboard
from treatmind_security_engine.core import run_guard
from treatmind_security_engine.policy import AuditLog, Authorization, OperationRules

needs_gate = pytest.mark.skipif(sys.platform != "linux", reason="the gates were tested only on Linux")


@pytest.fixture
def board(tmp_path):
    with AuditLog(tmp_path / "audit.db") as audit:
        rules = OperationRules(audit, Authorization(actor="dashboard operator"), entry_point="dashboard")
        with dashboard(tmp_path, rules=rules) as value:
            value.audit = audit
            yield value


def wait(board, assessment_id):
    for _ in range(300):
        state = call(board, "/api/v1/assessments/" + assessment_id)
        value = state[1] if isinstance(state, tuple) else state
        if value["state"] in ("COMPLETED", "FAILED", "CANCELLED"):
            return value
        time.sleep(0.1)
    raise AssertionError("still running")


def finish_test(board, tool):
    for _ in range(300):
        value = call(board, "/api/v1/tools/" + tool)[1]
        if value["verifications"] and not value["verifying"]:
            return value["verifications"][0]
        time.sleep(0.1)
    raise AssertionError("the test did not finish")


def test_a_controlled_test_needs_the_same_answer(board):
    if not run_guard.available(run_guard.Limit.KERNEL)[0]:
        assert call(board, "/api/v1/tools/log-analysis/verify", {})[0] == 202
        assert finish_test(board, "log-analysis")["outcome"] == "SKIPPED"
        call(board, "/api/v1/tools/log-analysis/verify", {"approve": True})
        return
    assert call(board, "/api/v1/tools/log-analysis/verify", {})[0] == 202
    assert finish_test(board, "log-analysis")["outcome"] == "VERIFIED"
    assert [item["entry_point"] for item in board.audit.records() if item["kind"] == "decision"] == ["verification"]
    for body in ({"approve": "yes"}, {"consents": "x"}, {"consents": [""]}, {"other": 1}):
        assert call(board, "/api/v1/tools/log-analysis/verify", body)[0] == 400


def test_the_status_shows_rules_audit_and_permission(board):
    health = call(board, "/api/v1/health")[1]
    audit, = [item for item in health["components"] if item["component"] == "audit"]
    assert audit["status"] == "HEALTHY" and "not tamper-proof" in audit["message"]
    settings = call(board, "/api/v1/settings")[1]["policy"]
    assert settings["rules"]["standing_approvals"] == [] and settings["disabled_operations"] == []
    nmap = call(board, "/api/v1/tools/nmap")[1]
    assert nmap["permission"]["answer"] == "ask" and nmap["policy_status"] == "ENABLED" and nmap["readiness_status"] != "DISABLED"


def test_without_audit_records_health_fails_and_nothing_that_needs_one_is_offered(tmp_path):
    with dashboard(tmp_path, rules=OperationRules(None, Authorization(standing=["nmap.scan_network"]))) as board:
        health = call(board, "/api/v1/health")[1]
        assert health["status"] == "FAILED" and [item["status"] for item in health["components"] if item["component"] == "audit"] == ["FAILED"]
        preview = call(board, "/api/v1/assessments/preview", {"target_type": "network", "identifier": "192.0.2.10", "authorized_scope": ["192.0.2.10"], "objective": "x"})[1]
        nmap, = [item for item in preview["operations"] if item["tool_id"] == "nmap"]
        assert nmap["reason_code"] in ("audit_missing", "tool_unavailable") and preview["audit_available"] is False


@needs_gate
def test_the_page_shows_the_question_and_sends_only_what_was_ticked(board):
    sync_api = pytest.importorskip("playwright.sync_api")
    pytest.importorskip("bs4")
    if browser_path() is None:
        pytest.skip("no Chromium-based browser is installed")
    with hostile_site() as site, sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=browser_path(), args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1280, "height": 850})
        page.set_default_timeout(15_000)
        problems = []
        page.on("pageerror", lambda error: problems.append(str(error)))
        page.on("console", lambda message: problems.append(message.text) if message.type == "error" else None)
        page.goto(f"http://127.0.0.1:{board.port}/login")
        page.fill("input[name=token]", TOKEN)
        page.keyboard.press("Enter")
        page.wait_for_selector("#live-status[data-state=live]")

        def show():
            page.evaluate("location.hash = '#/overview'")
            page.wait_for_selector("text=System health")
            page.evaluate("location.hash = '#/assessments/new?type=web'")
            page.fill("#identifier", site.base + "/")
            page.fill("#scope", "127.0.0.1")
            page.fill("#objective", "Check the sample page")
            page.check("#confirm")
            page.click("text=Show what will run")
            page.wait_for_selector("section[aria-label=Preview]")
        show()
        assert site.seen == []  # the preview contacted nobody
        preview = page.locator("section[aria-label=Preview]")
        assert "can change data on any request, including GET and HEAD" in preview.inner_text()
        assert preview.locator("input:checked").count() == 0
        for width in (1280, 390):
            page.set_viewport_size({"width": width, "height": 850})
            assert page.evaluate("document.documentElement.scrollWidth - innerWidth") == 0
        page.fill("#objective", "Something else")
        assert page.locator("section[aria-label=Preview]").count() == 0  # the answers belonged to the earlier request
        show()
        box = preview.get_by_label("Send these requests to")
        assert "Left out without your answer" in preview.inner_text()
        box.check()
        page.click("text=Start assessment")
        page.wait_for_selector(".tile .badge.good:has-text('Completed')", timeout=60_000)
        assert {(server, path) for server, _, path in site.seen} == {("own", "/")} and 1 <= len(site.seen) <= 3
        assert "left out, because nobody approved or consented" in page.locator("#content").inner_text()
        assert problems == []
        browser.close()


@needs_gate
def test_a_tool_test_asks_in_the_page_and_names_the_recipients(board):
    sync_api = pytest.importorskip("playwright.sync_api")
    pytest.importorskip("wafw00f")
    if browser_path() is None:
        pytest.skip("no Chromium-based browser is installed")
    with sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=browser_path(), args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1280, "height": 850})
        page.set_default_timeout(15_000)
        page.goto(f"http://127.0.0.1:{board.port}/login")
        page.fill("input[name=token]", TOKEN)
        page.keyboard.press("Enter")
        page.wait_for_selector("#live-status[data-state=live]")
        page.evaluate("location.hash = '#/tools/wafw00f'")
        page.click("text=Run controlled test")
        drawer = page.locator("#drawer[open]")
        assert "attack strings" in drawer.inner_text() and "sample data on this machine" in drawer.inner_text()
        drawer.get_by_text("Run the test once").click()
        assert "Tick the box first" in drawer.inner_text() and not call(board, "/api/v1/tools/wafw00f")[1]["verifications"]
        drawer.locator("input[type=checkbox]").check()
        drawer.get_by_text("Run the test once").click()
        assert finish_test(board, "wafw00f")["outcome"] == "VERIFIED"
        page.wait_for_selector("text=Installed and verified")
        browser.close()


def test_a_skipped_test_names_what_it_needs(board):
    pytest.importorskip("wafw00f")
    call(board, "/api/v1/tools/wafw00f/verify", {})
    needs = finish_test(board, "wafw00f")["needs"]
    assert needs["code"] == "approval_required" and needs["operation"] == "wafw00f.fingerprint_waf" and needs["questions"]["approval"]
