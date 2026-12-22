"""Phase 26: the Claude planner adapter and the 10 provider scenarios from the audit.

Every test uses a mock SDK client. No real provider is contacted, and the
built-in network guard fails any test that tries.
"""
from __future__ import annotations

import json
import time
from threading import Event
from types import SimpleNamespace

import pytest

from treatmind_security_engine.agent.ai_providers import (
    DEFAULT_CLAUDE_MODEL, SERVER_SIDE_FALLBACK_BETA, ClaudePlannerConfig, ClaudePlannerProvider,
    classify_provider_exception, planner_provider_from_environment,
)
from treatmind_security_engine.agent.engine_adapter import EngineAdapter
from treatmind_security_engine.agent.enums import PlanningMode
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.provider_planner import LLMPlanner
from treatmind_security_engine.agent.providers import (
    PlannerUnavailableError, ProviderAuthenticationError, ProviderError,
)
from treatmind_security_engine.agent.runtime import (
    AgentRuntime, AssessmentLifecycleManager, EventBus, SQLiteAssessmentRepository,
)
from treatmind_security_engine.core.result import AssessmentResult, ExecutionStatus, ToolExecution
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.events.models import EventType
from treatmind_security_engine.policy.engine import AssessmentContext, ExecutionPolicyConfig
from treatmind_security_engine.policy.models import PolicyDecisionType
from treatmind_security_engine.registry.models import (
    OperationalReadiness, ToolAvailability, ToolAvailabilityState,
)
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import NetworkTarget

SECRET = "sk-ant-api03-SYNTHETIC-must-never-leak"
OBJECTIVE = "Analyze the authorized range"


class Inspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN, reason="synthetic")


def registry():
    return build_default_tool_registry(Inspector())


_TARGET = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])


def context():
    return AssessmentContext("assessment-ai", _TARGET, tuple(_TARGET.authorized_scope))


def text_response(payload, stop_reason="end_turn"):
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return SimpleNamespace(stop_reason=stop_reason, content=[SimpleNamespace(type="text", text=text)])


class FakeMessages:
    def __init__(self, owner):
        self.owner = owner

    def create(self, **kwargs):
        self.owner.calls.append(kwargs)
        return self.owner.behaviour(kwargs)


class FakeClient:
    """Stands in for ``anthropic.Anthropic``; never opens a connection."""

    def __init__(self, behaviour):
        self.behaviour = behaviour
        self.calls = []
        self.messages = FakeMessages(self)
        self.beta = SimpleNamespace(messages=FakeMessages(self))


def candidates_of(kwargs):
    return kwargs["output_config"]["format"]["schema"]["properties"]["selected_step_ids"]["items"]["enum"]


def select_first(kwargs):
    first = candidates_of(kwargs)[0]
    return text_response({"selected_step_ids": [first], "rationales": [{"step_id": first, "rationale": "fits"}]})


def planner_with(behaviour, **kwargs):
    client = FakeClient(behaviour)
    provider = ClaudePlannerProvider(ClaudePlannerConfig(), client=client)
    kwargs.setdefault("provider_timeout_seconds", 2.0)
    return LLMPlanner(registry(), provider, **kwargs), client


def baseline_fingerprint():
    return DeterministicPlanner(registry()).plan(context(), OBJECTIVE).plan.fingerprint


def anthropic_errors():
    anthropic = pytest.importorskip("anthropic")
    import httpx2
    request = httpx2.Request("POST", "https://api.anthropic.invalid/v1/messages")
    return anthropic, httpx2, request


# 1. valid response ---------------------------------------------------------------

def test_1_valid_response_selects_only_policy_approved_candidates():
    planner, client = planner_with(select_first)
    result = planner.plan(context(), OBJECTIVE)
    assert result.planning_source is PlanningMode.LLM and result.fallback_reason_code is None
    assert len(result.plan.steps) == 1
    call = client.calls[0]
    assert call["model"] == DEFAULT_CLAUDE_MODEL
    assert call["betas"] == [SERVER_SIDE_FALLBACK_BETA] and call["fallbacks"] == "default"
    baseline = DeterministicPlanner(registry()).plan(context(), OBJECTIVE)
    assert set(candidates_of(call)) == {step.step_id for step in baseline.plan.steps}
    sent = json.loads(call["messages"][0]["content"])
    assert set(sent) == {"assessment_id", "objective", "target_ref", "authorized_scope_ref", "candidates"}
    assert sent["authorized_scope_ref"] == ["192.0.2.0/24"]
    step = result.plan.steps[0]
    decision = planner.policy_engine.evaluate(context(), step.tool_id, step.operation_id, step.step_id)
    assert decision.decision is PolicyDecisionType.ALLOW


def test_server_side_fallback_can_be_disabled_and_uses_plain_messages_endpoint():
    client = FakeClient(select_first)
    provider = ClaudePlannerProvider(ClaudePlannerConfig(server_side_fallback=False), client=client)
    result = LLMPlanner(registry(), provider).plan(context(), OBJECTIVE)
    assert result.planning_source is PlanningMode.LLM
    assert "betas" not in client.calls[0] and "fallbacks" not in client.calls[0]


# 2. timeout ----------------------------------------------------------------------

def test_2_sdk_timeout_is_classified_and_falls_back():
    anthropic, _, request = anthropic_errors()

    def behaviour(kwargs):
        raise anthropic.APITimeoutError(request=request)

    planner, _ = planner_with(behaviour)
    result = planner.plan(context(), OBJECTIVE)
    assert result.fallback_reason_code == "provider_timeout"
    assert result.plan.fingerprint == baseline_fingerprint()


def test_2_planner_deadline_bounds_a_hung_provider():
    release = Event()

    def behaviour(kwargs):
        release.wait(5)
        return select_first(kwargs)

    planner, _ = planner_with(behaviour, provider_timeout_seconds=0.2)
    started = time.monotonic()
    try:
        result = planner.plan(context(), OBJECTIVE)
    finally:
        release.set()
    assert time.monotonic() - started < 2
    assert result.fallback_reason_code == "provider_timeout"


# 3. connection failure -----------------------------------------------------------

def test_3_connection_failure_is_classified():
    anthropic, _, request = anthropic_errors()

    def behaviour(kwargs):
        raise anthropic.APIConnectionError(request=request)

    planner, _ = planner_with(behaviour)
    assert planner.plan(context(), OBJECTIVE).fallback_reason_code == "provider_connection_failed"


def test_3_stdlib_connection_error_is_classified_without_the_sdk():
    assert classify_provider_exception(ConnectionRefusedError()).reason_code == "provider_connection_failed"
    assert classify_provider_exception(TimeoutError()).reason_code == "provider_timeout"
    assert classify_provider_exception(ValueError("x")).reason_code == "provider_error"


# 4. authentication failure -------------------------------------------------------

@pytest.mark.parametrize("status", [401, 403])
def test_4_authentication_failure_is_classified_and_secrets_never_leak(status, tmp_path):
    anthropic, httpx2, request = anthropic_errors()
    error_class = anthropic.AuthenticationError if status == 401 else anthropic.PermissionDeniedError

    def behaviour(kwargs):
        response = httpx2.Response(status, request=request, json={"error": {"message": SECRET}})
        raise error_class(f"invalid x-api-key {SECRET}", response=response, body={"error": SECRET})

    planner, _ = planner_with(behaviour)
    result = planner.plan(context(), OBJECTIVE)
    assert result.fallback_reason_code == "provider_auth_failed"
    assert SECRET not in repr(result)
    repository, bus, runtime = runtime_with(tmp_path / "auth.db", planner)
    runtime.prepare(context().target, OBJECTIVE, "assessment-auth")
    persisted = json.dumps([event.to_dict() for event in bus.replay("assessment-auth")], default=str)
    assert SECRET not in persisted and "provider_auth_failed" in persisted
    repository.close()


def test_4_rate_limit_and_refusal_are_distinct_reason_codes():
    anthropic, httpx2, request = anthropic_errors()

    def limited(kwargs):
        raise anthropic.RateLimitError("slow down", response=httpx2.Response(429, request=request), body=None)

    assert planner_with(limited)[0].plan(context(), OBJECTIVE).fallback_reason_code == "provider_rate_limited"
    refused = planner_with(lambda kwargs: text_response("", stop_reason="refusal"))[0]
    assert refused.plan(context(), OBJECTIVE).fallback_reason_code == "provider_refused"


# 5. malformed response -----------------------------------------------------------

@pytest.mark.parametrize("response", [
    text_response("not json at all"),
    text_response({"selected_step_ids": "step-001", "rationales": []}),
    text_response({"selected_step_ids": []}),
    text_response({"selected_step_ids": ["step-001"], "rationales": []}, stop_reason="max_tokens"),
    SimpleNamespace(stop_reason="end_turn", content=[]),
    SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="tool_use", input={})]),
])
def test_5_malformed_response_is_rejected(response):
    planner, _ = planner_with(lambda kwargs: response)
    result = planner.plan(context(), OBJECTIVE)
    assert result.fallback_reason_code == "invalid_provider_proposal"
    assert result.planning_source is PlanningMode.DETERMINISTIC
    assert result.plan.fingerprint == baseline_fingerprint()


# 6. unknown tool or step ID ------------------------------------------------------

@pytest.mark.parametrize("selection", [["step-999-invented"], ["nmap"], ["../../etc/passwd"]])
def test_6_unknown_step_or_tool_id_is_rejected(selection):
    planner, _ = planner_with(lambda kwargs: text_response({"selected_step_ids": selection, "rationales": []}))
    assert planner.plan(context(), OBJECTIVE).fallback_reason_code == "invalid_provider_proposal"


# 7. out-of-scope operation -------------------------------------------------------

@pytest.mark.parametrize("extra", [
    {"scope": ["0.0.0.0/0"]},
    {"parameters": {"ports": "1-65535"}},
    {"tool_id": "shell", "operation_id": "exec"},
])
def test_7_scope_parameter_or_tool_injection_is_rejected(extra):
    def behaviour(kwargs):
        first = candidates_of(kwargs)[0]
        return text_response({"selected_step_ids": [first], "rationales": [], **extra})

    planner, _ = planner_with(behaviour)
    result = planner.plan(context(), OBJECTIVE)
    assert result.fallback_reason_code == "invalid_provider_proposal"
    assert result.plan.authorized_scope_ref == ("192.0.2.0/24",)


def test_7_rationale_cannot_smuggle_a_different_step():
    def behaviour(kwargs):
        first = candidates_of(kwargs)[0]
        return text_response({"selected_step_ids": [first],
                              "rationales": [{"step_id": "step-777", "rationale": "x", }]})

    assert planner_with(behaviour)[0].plan(context(), OBJECTIVE).fallback_reason_code == "invalid_provider_proposal"


# 8 / 9. fallback enabled / disabled ----------------------------------------------

def test_8_unavailable_provider_with_fallback_enabled_uses_labelled_deterministic_plan():
    def behaviour(kwargs):
        raise ProviderAuthenticationError()

    planner, _ = planner_with(behaviour, fallback_enabled=True)
    result = planner.plan(context(), OBJECTIVE)
    assert result.planning_source is PlanningMode.DETERMINISTIC
    assert result.plan.planning_mode is PlanningMode.DETERMINISTIC
    assert result.fallback_reason_code == "provider_auth_failed"


@pytest.mark.parametrize("raise_exc,code", [(ProviderAuthenticationError(), "provider_auth_failed"),
                                            (ConnectionError(), "provider_connection_failed")])
def test_9_fallback_disabled_fails_closed_with_classified_code(raise_exc, code):
    def behaviour(kwargs):
        raise raise_exc

    planner, _ = planner_with(behaviour, fallback_enabled=False)
    with pytest.raises(PlannerUnavailableError) as raised:
        planner.plan(context(), OBJECTIVE)
    assert raised.value.reason_code == code


# 10. late response after timeout -------------------------------------------------

def runtime_with(path, planner):
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    bus = EventBus(repository)

    class NoEngine(SecurityEngine):
        def __init__(self):
            pass

        def run_assessment(self, target, scope=None, scanners=None):
            result = AssessmentResult(target.target_id, list(target.authorized_scope))
            result.executions = [ToolExecution(name, ExecutionStatus.COMPLETED, "synthetic") for name in scanners]
            return result

    runtime = AgentRuntime(AssessmentLifecycleManager(bus), planner, EngineAdapter(planner.registry, NoEngine()))
    return repository, bus, runtime


def test_10_late_response_cannot_change_plan_events_or_state(tmp_path):
    release, finished = Event(), Event()

    def behaviour(kwargs):
        release.wait(5)
        try:
            return select_first(kwargs)  # a valid proposal, but after the deadline
        finally:
            finished.set()

    planner, _ = planner_with(behaviour, provider_timeout_seconds=0.2)
    repository, bus, runtime = runtime_with(tmp_path / "late.db", planner)
    prepared = runtime.prepare(context().target, OBJECTIVE, "assessment-late")
    before_events = [event.event_id for event in bus.replay("assessment-late")]
    before_state = repository.get_assessment("assessment-late").state
    assert prepared.plan.planning_mode is PlanningMode.DETERMINISTIC
    release.set()
    assert finished.wait(5)
    deadline = time.monotonic() + 5
    while planner.late_responses_discarded == 0 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert planner.late_responses_discarded == 1
    assert [event.event_id for event in bus.replay("assessment-late")] == before_events
    assert repository.get_assessment("assessment-late").state is before_state
    assert repository.get_plan("assessment-late").fingerprint == prepared.plan.fingerprint
    kinds = [event.event_type for event in bus.replay("assessment-late")]
    assert EventType.AI_PLANNER_UNAVAILABLE in kinds
    repository.close()


def test_10_abandoned_calls_are_bounded_by_concurrency_slots():
    release = Event()

    def behaviour(kwargs):
        release.wait(5)
        return select_first(kwargs)

    planner, client = planner_with(behaviour, provider_timeout_seconds=0.1, max_concurrent_provider_calls=1)
    try:
        assert planner.plan(context(), OBJECTIVE).fallback_reason_code == "provider_timeout"
        # The abandoned call still holds the only slot: no second thread is started.
        assert planner.plan(context(), OBJECTIVE).fallback_reason_code == "provider_busy"
        assert len(client.calls) == 1
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while planner.late_responses_discarded == 0 and time.monotonic() < deadline:
        time.sleep(0.01)
    # Once the late call has returned, the slot is free again.
    release.set()
    result = planner.plan(context(), OBJECTIVE)
    assert result.planning_source is PlanningMode.LLM


# configuration -------------------------------------------------------------------

def test_paid_calls_are_opt_in_even_when_a_key_is_present():
    provider, settings = planner_provider_from_environment({"ANTHROPIC_API_KEY": SECRET})
    assert provider is None and settings.provider == "none"
    assert SECRET not in json.dumps(settings.to_dict())


def test_environment_configuration_builds_a_bounded_provider():
    client = FakeClient(select_first)
    provider, settings = planner_provider_from_environment(
        {"TREATMIND_PLANNER_PROVIDER": "anthropic", "TREATMIND_PLANNER_TIMEOUT_SECONDS": "10",
         "TREATMIND_PLANNER_MAX_RETRIES": "1", "TREATMIND_PLANNER_FALLBACK": "0",
         "TREATMIND_PLANNER_MAX_CONCURRENCY": "3"}, client=client)
    assert isinstance(provider, ClaudePlannerProvider)
    assert settings.timeout_seconds == 25.0 and settings.fallback_enabled is False
    assert settings.max_concurrency == 3 and settings.configuration_error is None
    assert provider.describe()["model"] == DEFAULT_CLAUDE_MODEL


@pytest.mark.parametrize("env,error", [
    ({"TREATMIND_PLANNER_PROVIDER": "unknown-llm"}, "unsupported_provider"),
    ({"TREATMIND_PLANNER_PROVIDER": "anthropic", "TREATMIND_PLANNER_TIMEOUT_SECONDS": "-1"},
     "invalid_provider_settings"),
    ({"TREATMIND_PLANNER_PROVIDER": "anthropic", "TREATMIND_PLANNER_EFFORT": "extreme"},
     "invalid_provider_settings"),
    ({"TREATMIND_PLANNER_FALLBACK": "maybe"}, "invalid_fallback_setting"),
])
def test_misconfiguration_never_enables_a_provider(env, error):
    provider, settings = planner_provider_from_environment(env, client=FakeClient(select_first))
    assert provider is None and settings.configuration_error == error


def test_missing_sdk_is_reported_as_configuration_error(monkeypatch):
    import treatmind_security_engine.agent.ai_providers as module
    monkeypatch.setattr(module, "_sdk", lambda: None)
    with pytest.raises(RuntimeError, match="optional 'ai' extra"):
        ClaudePlannerProvider()
    provider, settings = planner_provider_from_environment({"TREATMIND_PLANNER_PROVIDER": "anthropic"})
    assert provider is None and settings.configuration_error == "provider_client_unavailable"


def test_empty_candidate_set_makes_no_call():
    from treatmind_security_engine.agent.models import TargetReference
    from treatmind_security_engine.agent.providers import PlanningRequest
    client = FakeClient(select_first)
    provider = ClaudePlannerProvider(client=client)
    proposal = provider.propose(PlanningRequest("assessment-x", OBJECTIVE, TargetReference("t", "network"),
                                                ("192.0.2.0/24",), ()))
    assert proposal.selected_step_ids == () and client.calls == []


def test_provider_error_messages_are_fixed_and_secret_free():
    error = ProviderError("provider_auth_failed")
    assert str(error) == "planner provider failed: provider_auth_failed"
    with pytest.raises(ValueError):
        ProviderError("anything-else")


# entry-point selection -----------------------------------------------------------

def test_entry_point_planner_selection(monkeypatch):
    import treatmind_security_engine.agent.ai_providers as module
    from treatmind_security_engine.agent.web_dashboard import build_planner_from_environment

    reg = registry()
    assert type(build_planner_from_environment(reg, {})) is DeterministicPlanner
    fake_sdk = SimpleNamespace(Anthropic=lambda **kwargs: FakeClient(select_first))
    monkeypatch.setattr(module, "_sdk", lambda: fake_sdk)
    planner = build_planner_from_environment(reg, {"TREATMIND_PLANNER_PROVIDER": "anthropic"})
    assert isinstance(planner, LLMPlanner) and planner.provider_configured
    status = planner.provider_status()
    assert status["provider"] == "anthropic" and status["provider_model"] == DEFAULT_CLAUDE_MODEL
    assert status["provider_timeout_seconds"] == 65.0 and status["provider_fallback_enabled"] is True
    assert planner.plan(context(), OBJECTIVE).planning_source is PlanningMode.LLM

    monkeypatch.setattr(module, "_sdk", lambda: None)
    degraded = build_planner_from_environment(reg, {"TREATMIND_PLANNER_PROVIDER": "anthropic"})
    assert isinstance(degraded, LLMPlanner) and not degraded.provider_configured
    assert degraded.provider_status()["provider_configuration_error"] == "provider_client_unavailable"
    assert degraded.plan(context(), OBJECTIVE).fallback_reason_code == "provider_unavailable"
    with pytest.raises(ValueError, match="provider_client_unavailable"):
        build_planner_from_environment(reg, {"TREATMIND_PLANNER_PROVIDER": "anthropic",
                                             "TREATMIND_PLANNER_FALLBACK": "0"})
