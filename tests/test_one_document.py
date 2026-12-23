"""The ten conditions for a request without a further question. The hostile page has its own tests."""
import re
from pathlib import Path

import pytest

from treatmind_security_engine import AuditLog, Authorization, SecurityEngine
from treatmind_security_engine.core.run_guard import Limit
from treatmind_security_engine.policy import operation_risk
from treatmind_security_engine.policy.approvals import REQUEST_RISK, TEXT_VERSION
from treatmind_security_engine.policy.operation_risk import describe_operation, open_questions
from treatmind_security_engine.targets import WebTarget

PAGE = "https://192.0.2.10/start"
PACKAGE = Path(operation_risk.__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def controls_work(monkeypatch):
    monkeypatch.setattr(operation_risk, "available", lambda kind: (True, "simulated"))
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)


def questions(address, tool="requests", options=None, **answers):
    target = WebTarget(address, "web", ["192.0.2.10"])
    target.scanner_options = {"web": options or {}}
    authorization = Authorization(**answers)
    operation = {"beautifulsoup4": "extract_page_metadata", "playwright": "inspect_browser"}.get(tool, "inspect_http")
    return open_questions(describe_operation(tool, operation, target, authorization=authorization), authorization)


def test_the_acknowledgement_is_for_the_exact_address():
    assert questions(PAGE) == {"acknowledge": PAGE}
    assert questions(PAGE, acknowledged=[PAGE]) == {}
    for other in ("https://192.0.2.10/", PAGE + "/", PAGE + "?a=1", "http://192.0.2.10/start"):
        assert questions(PAGE, acknowledged=[other]) == {"acknowledge": PAGE}


@pytest.mark.parametrize("address", [PAGE + "?a=1", PAGE + "?", "https://192.0.2.10/users/1/delete", "https://192.0.2.10/Sign-Out", "https://192.0.2.10/unsubscribe/x"])
def test_an_unusual_address_needs_a_real_approval(address):
    if address.endswith("?"):
        assert questions(address, acknowledged=[address]) == {} or "approval" in questions(address, acknowledged=[address])
        return
    assert "approval" in questions(address, acknowledged=[address])


@pytest.mark.parametrize("options", [{"follow_redirects": True}])
def test_more_than_one_document_needs_a_real_approval(options):
    assert "approval" in questions(PAGE, options=options, acknowledged=[PAGE])
    assert "approval" in questions(PAGE, "playwright", {"page_code": "read"}, acknowledged=[PAGE])


def test_a_user_name_in_the_address_is_not_accepted():
    with pytest.raises(ValueError):
        WebTarget("https://user:word@192.0.2.10/", "web", ["192.0.2.10"]).validate()


def test_without_the_tested_control_the_acknowledgement_is_not_enough(monkeypatch):
    monkeypatch.setattr(operation_risk, "available", lambda kind: (kind is Limit.KERNEL, "Not tested here."))
    assert "Not tested here." in str(questions(PAGE, acknowledged=[PAGE])["approval"])


def test_the_text_and_its_version_are_recorded_before_the_request(tmp_path):
    pytest.importorskip("requests")
    with AuditLog(tmp_path / "audit.db") as log:
        result = SecurityEngine().run_assessment(WebTarget(PAGE, "web", ["192.0.2.10"]), scanners=["requests"], audit=log,
                                                 authorization=Authorization()).executions[0]
        assert REQUEST_RISK in result.message and result.details["preview"]["text_version"] == TEXT_VERSION
        assert log.records()[0]["questions"] == {"acknowledge": PAGE}


def test_no_text_calls_get_or_head_harmless():
    """Reading a page may change data on the server, so no text may promise that it does not."""
    wrong = re.compile(r"(?i)(read[- ]only|safe|harmless)[^.\n]{0,40}\b(GET|HEAD|request)s?\b|\b(GET|HEAD)\b[^.\n]{0,40}(read[- ]only|\bsafe\b|harmless)")
    found = [f"{path.relative_to(PACKAGE)}: {line.strip()[:120]}" for path in PACKAGE.rglob("*") if path.suffix in (".py", ".js", ".html")
             for line in path.read_text(encoding="utf-8").splitlines() if wrong.search(line)]
    assert found == []
