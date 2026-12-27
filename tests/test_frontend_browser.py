"""The dashboard in a real browser. Skipped where Playwright or a Chromium-based browser is missing."""
import glob

import shutil

import pytest

from test_platform_api import TOKEN, dashboard
from treatmind_security_engine.dependencies.environment import find_chrome

sync_api = pytest.importorskip("playwright.sync_api")
PAGES = ("overview", "live", "events", "health", "assessments", "assessments/new", "red-team", "blue-team", "tools", "tools/log-analysis",
         "agent", "findings", "evidence", "reports", "settings")


def _browser_path():
    found = next((path for name in ("google-chrome", "chromium", "chromium-browser", "chrome") if (path := shutil.which(name))), None)
    return found or next(iter(glob.glob("/opt/pw-browsers/chromium-*/chrome-linux*/chrome")), None) or find_chrome()  # on Windows, Chrome is not on PATH


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    path = _browser_path()
    if path is None:
        pytest.skip("no Chromium-based browser is installed")
    with dashboard(tmp_path_factory.mktemp("browser")) as board, sync_api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=path, args=["--no-proxy-server"])
        page = browser.new_page(viewport={"width": 1280, "height": 850}, accept_downloads=True)
        page.set_default_timeout(15_000)
        page.problems = []
        page.on("pageerror", lambda error: page.problems.append(str(error)))
        page.on("console", lambda message: page.problems.append(message.text) if message.type == "error" else None)
        page.base = f"http://127.0.0.1:{board.port}"
        page.board = board
        page.goto(page.base + "/login")
        page.fill("input[name=token]", TOKEN)
        page.keyboard.press("Enter")
        page.wait_for_selector("#live-status[data-state=live]")
        yield page
        browser.close()


def _open(page, name):
    page.evaluate("name => { location.hash = '#/' + name; }", name)
    page.wait_for_function("() => !document.querySelector('#content .loading')")


@pytest.mark.parametrize("width", [1440, 1024, 768, 390])
def test_every_page_loads_and_fits(site, width):
    site.problems.clear()
    site.set_viewport_size({"width": width, "height": 850})
    for name in PAGES:
        _open(site, name)
        state = site.evaluate("""() => ({
            overflow: document.documentElement.scrollWidth - innerWidth,
            errors: document.querySelectorAll('#content .notice.bad').length,
            broken: /undefined|NaN|\\[object/.test(document.querySelector('#content').innerText),
            unnamed: [...document.querySelectorAll('button,a,input,select,textarea')].filter((item) => item.checkVisibility({ visibilityProperty: true })
              && !(item.innerText?.trim() || item.getAttribute('aria-label') || item.labels?.length)).length })""")
        assert state == {"overflow": 0, "errors": 0, "broken": False, "unnamed": 0}, (name, width)
    assert site.problems == []


def test_an_assessment_from_the_form_to_the_report(site):
    site.set_viewport_size({"width": 1280, "height": 850})
    _open(site, "assessments/new?type=log")
    site.select_option("#identifier", "auth.log")
    site.fill("#objective", "Find attacks")
    site.click("text=Start assessment")
    assert "/new" in site.url  # the authorization box is required
    site.check("#confirm")
    site.click("text=Start assessment")
    site.wait_for_selector(".tile .badge.good:has-text('Completed')", timeout=60_000)  # arrives through the live stream
    with site.expect_download() as download:
        site.click("button[aria-label='Create JSON report']")
    assert download.value.failure() is None
    site.locator(".link-button").first.click()
    assert site.locator("#drawer[open]").count() == 1
    site.keyboard.press("Escape")
    assert site.locator("#drawer[open]").count() == 0


def test_overview_names_the_optional_part_that_is_not_set_up(site):
    site.board.platform.health(refresh=True)
    _open(site, "overview")
    row = site.locator("li", has_text="AI provider").first
    assert "Optional" in row.inner_text() and "Not configured" in row.inner_text()
    assert "AI provider not configured" in site.locator(".tile", has_text="System health").inner_text()


def test_pausing_the_feed_holds_the_view_but_not_the_recording(site):
    _open(site, "live")
    site.wait_for_selector(".feed li")
    site.get_by_role("button", name="Pause").click()
    top = site.locator(".feed li").first.inner_text()
    before = site.board.platform.events.position()["last"]
    site.board.platform.publish("test.paused", "test.component", severity="WARNING")
    site.wait_for_function("() => /1 new event waiting/.test(document.body.innerText)")
    assert site.board.platform.events.position()["last"] > before and site.locator(".feed li").first.inner_text() == top
    site.get_by_role("button", name="Resume").click()
    assert "Test paused" in site.locator(".feed li").first.inner_text()


def test_the_menu_works_with_the_keyboard_on_a_phone(site):
    site.set_viewport_size({"width": 390, "height": 800})
    _open(site, "overview")
    site.focus("#menu-button")
    site.keyboard.press("Enter")
    assert site.evaluate("document.activeElement.dataset.page") == "overview"
    site.keyboard.press("Escape")
    assert site.evaluate("document.activeElement.id") == "menu-button"


# ---- the execution log
def test_the_log_shows_real_lines_can_be_paused_filtered_and_downloaded(site):
    site.set_viewport_size({"width": 1280, "height": 850})
    from test_platform_api import call, log_request
    identifier = call(site.board, "/api/v1/assessments", log_request())[1]["assessment_id"]
    _open(site, "assessments/" + identifier)
    site.wait_for_selector(".console-line.success:has-text('Assessment completed')")  # through the live stream, without a reload
    stored = call(site.board, f"/api/v1/assessments/{identifier}/console")[1]["items"]
    assert site.locator(".console-text").all_inner_texts() == [item["text"] for item in stored]
    site.select_option(".console select", "problems")
    shown = site.locator(".console-line:visible .console-kind").all_inner_texts()
    assert shown and set(shown) <= {"WARNING", "ERROR"}
    site.select_option(".console select", "all")
    site.get_by_role("button", name="Pause scrolling").click()
    site.board.platform.console.write(identifier, "info", "One more line <b>as text</b>")
    site.get_by_role("button", name="Resume (1 new line)").click()
    assert site.locator(".console-line b").count() == 0 and "<b>as text</b>" in site.locator(".console-text").last.inner_text()
    assert site.evaluate("(() => { const view = document.querySelector('.console-view'); return view.scrollHeight - view.scrollTop - view.clientHeight < 24; })()")
    with site.expect_download() as download:
        site.get_by_role("button", name="Download log").click()
    assert "Assessment completed" in open(download.value.path(), encoding="utf-8").read()
    assert site.locator(".console input, .console textarea").count() == 0  # it takes no commands


def test_a_command_can_be_copied_and_its_output_folded(site):
    from treatmind_security_engine.core.execution_monitor import ConsoleMessage
    from test_platform_api import call, log_request
    identifier = call(site.board, "/api/v1/assessments", log_request())[1]["assessment_id"]
    site.board.controller.wait(identifier, 60)
    for message in (ConsoleMessage("command", "tool --check target"), ConsoleMessage("output", "first", "stdout"), ConsoleMessage("output", "second", "stdout"), ConsoleMessage("exit", "Ended", data={"exit_code": 0})):
        site.board.platform.console.message(identifier, "step-x", "tool", message)
    _open(site, "assessments/" + identifier)
    site.context.grant_permissions(["clipboard-read", "clipboard-write"])
    site.get_by_role("button", name="Copy command").click()
    assert site.evaluate("navigator.clipboard.readText()") == "tool --check target"
    site.get_by_role("button", name="Hide output").click()
    assert site.locator(".console-line.output:visible").count() == 0
    site.get_by_role("button", name="Show 2 lines of output").click()
    assert site.locator(".console-line.output:visible").count() == 2


# ---- several targets
def test_an_assessment_of_several_targets_from_the_form_to_the_report(site):
    (site.board.evidence / "second.log").write_text("Jan 1 00:00:00 host sshd[1]: Accepted password for a from 192.0.2.1 port 1 ssh2\n")
    site.problems.clear()
    _open(site, "assessments")
    _open(site, "assessments/new?type=log")
    site.select_option("#identifier", "auth.log")
    site.click("text=Add another target")
    site.select_option("#identifier", "second.log")
    site.click("text=Add another target")
    assert site.locator(".target-card").count() == 3
    site.get_by_role("button", name="Remove target 3").click()
    site.get_by_role("button", name="Edit target 1").click()
    assert site.locator("#identifier").input_value() == "auth.log" and "second.log" in site.locator("section[aria-label='Target 2']").inner_text()
    site.fill("#name", "Two logs")
    site.fill("#objective", "Find attacks")
    site.check("#confirm")
    for width in (1280, 390):
        site.set_viewport_size({"width": width, "height": 850})
        assert site.evaluate("document.documentElement.scrollWidth - innerWidth") == 0
    site.set_viewport_size({"width": 1280, "height": 850})
    site.click("button[type=submit]")
    site.wait_for_selector(".tile .badge:has-text('Completed'), .tile .badge:has-text('Partly completed')", timeout=60_000)
    assert site.locator("#page-title").inner_text() == "Two logs" and "2 of 2" in site.locator(".tile", has_text="Targets ended").inner_text()
    site.wait_for_selector(".console-line:has-text('All targets have ended')")
    assert site.locator(".console-where:has-text('2. second.log')").count() > 0
    for width in (1280, 390):
        site.set_viewport_size({"width": width, "height": 850})
        assert site.evaluate("document.documentElement.scrollWidth - innerWidth") == 0
    site.set_viewport_size({"width": 1280, "height": 850})
    with site.expect_download() as download:
        site.click("button[aria-label='Create HTML report']")
    assert download.value.failure() is None and "Two logs" in open(download.value.path(), encoding="utf-8").read()
    site.click("a:has-text('1. auth.log')")
    site.wait_for_selector("text=Target 1 of")
    text = site.locator(".completeness").inner_text()
    assert "Assessment completed" in text and "All tools that ran finished" in text and "Coverage complete" in text
    _open(site, "assessments")
    assert site.locator("a:has-text('Two logs')").count() == 1
    assert site.problems == []


def test_an_ended_session_leads_to_the_login_page(site):
    with site.board.server.auth_lock:
        site.board.server.sessions.clear()
    _open(site, "findings")
    site.wait_for_url("**/login")
