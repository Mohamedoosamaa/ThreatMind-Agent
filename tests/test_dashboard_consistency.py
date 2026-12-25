"""Phase 26 (P3-04, WS6): documented dashboard limits, pagination, API/HTML consistency, refresh endpoint."""
from __future__ import annotations

import json
import re
from html import unescape
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from _sample_tokens import sample_token

from treatmind_security_engine.agent.dashboard_control import RuntimeDashboardController
from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.provider_planner import LLMPlanner
from treatmind_security_engine.agent.runtime import (
    AgentRuntime, AssessmentLifecycleManager, EventBus, SQLiteAssessmentRepository,
)
from treatmind_security_engine.agent.web_dashboard import (
    DETAIL_EVENT_LIMIT, INDEX_PAGE_SIZE, _truncation_notice, create_dashboard_server,
)
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.registry.availability import ToolAvailabilityInspector
from treatmind_security_engine.registry.capabilities import CapabilityService
from treatmind_security_engine.registry.service import build_default_tool_registry

TOKEN = sample_token("C")
SECRET = "sk-ant-synthetic-secret-that-must-never-appear"


class DescribedProvider:
    """Mock provider: never called by these tests, only described."""

    def describe(self):
        return {"provider": "claude", "model": "claude-opus-5-5"}

    def propose(self, request):  # pragma: no cover - planning is not exercised here
        raise AssertionError("the dashboard must not call the provider")


class Served:
    def __init__(self, database, **kwargs):
        self.server = create_dashboard_server(database, port=0, access_token=TOKEN,
                                              local_filesystem_confirmed=True, **kwargs)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return f"http://127.0.0.1:{self.server.server_port}"

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _get(base, path, token=TOKEN):
    with urlopen(Request(base + path, headers={"Authorization": "Bearer " + token}), timeout=5) as response:
        return response.status, response.read().decode("utf-8")


def _post(base, path, data, token=TOKEN, content_type="application/json"):
    request = Request(base + path, data=data, method="POST",
                      headers={"Authorization": "Bearer " + token, "Content-Type": content_type})
    with urlopen(request, timeout=5) as response:
        return response.status, response.read().decode("utf-8")


def _status(call):
    with pytest.raises(HTTPError) as error:
        call()
    return error.value.code


def _seed(path, count):
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    lifecycle = AssessmentLifecycleManager(EventBus(repository))
    for index in range(count):
        lifecycle.create(TargetReference(f"target-{index:03d}", "network"), f"assessment-{index:03d}")
    repository.close()


def _index_ids(page):
    return re.findall(r'<a href="/assessment/([^"]+)">', page)


def test_index_paginates_newest_first_and_agrees_with_the_api(tmp_path):
    database = tmp_path / "many.db"
    total = INDEX_PAGE_SIZE + 5
    _seed(database, total)
    with Served(database) as base:
        first = _get(base, "/")[1]
        first_ids = _index_ids(first)
        assert len(first_ids) == INDEX_PAGE_SIZE and first_ids[0] == f"assessment-{total - 1:03d}"
        api = json.loads(_get(base, f"/api/assessments?limit={INDEX_PAGE_SIZE}")[1])
        assert [item["assessment_id"] for item in api["items"]] == first_ids
        older = re.search(r'<a href="(/\?[^"]+)">Older assessments</a>', first)
        assert older is not None
        second = _get(base, unescape(older.group(1)))[1]
        assert _index_ids(second) == [f"assessment-{index:03d}" for index in range(4, -1, -1)]
        assert "Older assessments" not in second
        assert set(first_ids) | set(_index_ids(second)) == {f"assessment-{index:03d}" for index in range(total)}
        assert _status(lambda: _get(base, "/?before_assessment_id=assessment-001")) == 400
        assert _status(lambda: _get(base, "/?page=2")) == 400
        # Unknown assessments are 404 everywhere, never a misleading empty list.
        for suffix in ("events", "evidence", "coverage", "planning", "fallbacks"):
            assert _status(lambda: _get(base, f"/api/assessments/assessment-missing/{suffix}")) == 404
        assert json.loads(_get(base, "/api/assessments/assessment-000/events")[1])[0]["sequence"] >= 0


def test_empty_states_are_truthful(tmp_path):
    database = tmp_path / "empty.db"
    _seed(database, 0)
    with Served(database) as base:
        assert "No assessments are stored yet." in _get(base, "/")[1]
        assert json.loads(_get(base, "/api/assessments")[1]) == {"items": [], "next_cursor": None}
        assert "not configured" in _get(base, "/capabilities")[1]


def test_detail_page_states_its_limits():
    assert _truncation_notice(3, DETAIL_EVENT_LIMIT, "events", "/x") == ""
    notice = _truncation_notice(DETAIL_EVENT_LIMIT, DETAIL_EVENT_LIMIT, "events", "/api/assessments/a/events?from=26")
    assert "first 25 events" in notice and "/api/assessments/a/events?from=26" in notice


def _controller(tmp_path, planner_factory):
    repository = SQLiteAssessmentRepository(tmp_path / "control.db", local_filesystem_confirmed=True)
    registry = build_default_tool_registry(ToolAvailabilityInspector())
    runtime = AgentRuntime(AssessmentLifecycleManager(EventBus(repository)), planner_factory(registry),
                           EngineAdapter(registry, SecurityEngine()))
    return repository, registry, RuntimeDashboardController(runtime)


def test_capabilities_api_and_html_agree_and_provider_status_is_accurate(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRET)
    repository, registry, controller = _controller(
        tmp_path, lambda registry: LLMPlanner(registry, DescribedProvider(), provider_timeout_seconds=12.0))
    service = CapabilityService(registry)
    with Served(tmp_path / "control.db", control_service=controller, capability_service=service) as base:
        api_body = _get(base, "/api/capabilities")[1]
        html = _get(base, "/capabilities")[1]
        payload = json.loads(api_body)
        settings = payload["fallback_settings"]
        assert settings["provider_configured"] is True
        assert settings["provider"] == "claude" and settings["provider_model"] == "claude-opus-5-5"
        assert settings["provider_configuration_error"] is None
        assert ">claude<" in html and "<code>claude-opus-5-5</code>" in html
        for item in payload["items"]:
            assert escape_html(item["display_name"]) in html and f"<code>{item['tool_id']}</code>" in html
        for key, label in (("total", "Registered"), ("available", "Available (verified)"),
                           ("unverified", "Unverified"), ("unavailable", "Unavailable")):
            assert f"<b>{payload['overview'][key]}</b>{label}" in html
        assert SECRET not in api_body and SECRET not in html
    repository.close()


def escape_html(text):
    from html import escape
    return escape(text)


def test_misconfigured_provider_is_reported_without_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRET)
    repository, registry, controller = _controller(
        tmp_path, lambda registry: LLMPlanner(registry, None,
                                              provider_configuration_error="provider_client_unavailable"))
    with Served(tmp_path / "control.db", control_service=controller,
                capability_service=CapabilityService(registry)) as base:
        api_body = _get(base, "/api/capabilities")[1]
        settings = json.loads(api_body)["fallback_settings"]
        assert settings["provider_configured"] is False and settings["provider"] == "none"
        assert settings["provider_configuration_error"] == "provider_client_unavailable"
        html = _get(base, "/capabilities")[1]
        assert "provider_client_unavailable" in html
        assert SECRET not in api_body and SECRET not in html
    repository.close()


def test_capability_refresh_endpoint_is_authenticated_and_strict(tmp_path):
    database = tmp_path / "refresh.db"
    _seed(database, 0)
    with Served(database, capability_service=CapabilityService(
            build_default_tool_registry(ToolAvailabilityInspector()))) as base:
        assert _status(lambda: _post(base, "/api/capabilities/refresh", b"{}", token="Z" * 40)) == 401
        assert _status(lambda: _post(base, "/api/capabilities/refresh?verify=1", b"{}")) == 400
        assert _status(lambda: _post(base, "/api/capabilities/refresh", b"{" + b" " * 2000 + b"}")) == 413
        assert _status(lambda: _post(base, "/api/capabilities/refresh", b"{}", content_type="text/plain")) in {400, 415}
        assert _status(lambda: _post(base, "/api/capabilities/refresh", b"not json")) == 400
        status, body = _post(base, "/api/capabilities/refresh", json.dumps({"verify": False}).encode())
        assert status == 200
        items = json.loads(body)["items"]
        assert items and all(item["verification"] == "NOT_PERFORMED" for item in items)
        assert json.loads(_get(base, "/api/capabilities")[1])["overview"]["total"] == len(items)
