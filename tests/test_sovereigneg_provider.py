"""Mock-only tests for the optional SovereignEG planning provider."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from treatmind_security_engine.agent.ai_providers import planner_provider_from_environment
from treatmind_security_engine.agent.enums import PlanningMode
from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.provider_planner import LLMPlanner
from treatmind_security_engine.agent.planner import DeterministicPlanner
from treatmind_security_engine.agent.providers import PlanningRequest, ProviderError
from treatmind_security_engine.agent.sovereigneg_provider import (
    DEFAULT_SOVEREIGNEG_MODEL,
    SOVEREIGNEG_BASE_URL,
    SovereignEGPlannerConfig,
    SovereignEGPlannerProvider,
)
from treatmind_security_engine.agent.web_dashboard import build_planner_from_environment
from treatmind_security_engine.policy.engine import AssessmentContext
from treatmind_security_engine.policy.engine import ExecutionPolicyConfig
from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability, ToolAvailabilityState
from treatmind_security_engine.registry.service import build_default_tool_registry
from treatmind_security_engine.targets import NetworkTarget

TEST_KEY = "mock-sovereigneg-key-that-is-never-logged"
ENV = {"TREATMIND_PLANNER_PROVIDER": "sovereigneg", "SOVEREIGNEG_API_KEY": TEST_KEY}


def response(text, *, finish_reason="stop", refusal=None):
    return SimpleNamespace(choices=[SimpleNamespace(
        finish_reason=finish_reason,
        message=SimpleNamespace(content=text, refusal=refusal),
    )])


class FakeClient:
    def __init__(self, value=None):
        self.value = value
        self.calls = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self.value, BaseException):
            raise self.value
        return self.value


class AvailableInspector:
    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE,
                                operational_readiness=OperationalReadiness.UNKNOWN)


def make_request(candidates=None):
    from treatmind_security_engine.agent.providers import PlanCandidate
    return PlanningRequest(
        "assessment-synthetic", "Analyze the authorized documentation range",
        TargetReference("synthetic-target", "network"), ("192.0.2.0/24",),
        tuple(candidates if candidates is not None else (
            PlanCandidate("step-1", "netaddr", "analyze_network_range"),
            PlanCandidate("step-2", "dpkt", "parse_capture"),
        )),
    )


def make_context(registry):
    target = NetworkTarget("192.0.2.8", "network", ["192.0.2.0/24"])
    return AssessmentContext("assessment-synthetic", target, tuple(target.authorized_scope))


def test_endpoint_model_request_contents_and_proposal_format_are_bounded():
    captured = {}
    client = FakeClient(response('{"selected_step_ids":["step-1"],"rationales":[]}'))

    class SDK:
        @staticmethod
        def OpenAI(**kwargs):
            captured.update(kwargs)
            return client

    from treatmind_security_engine.agent.sovereigneg_provider import provider_from_environment
    config = SovereignEGPlannerConfig()
    provider, error = provider_from_environment(ENV, config, sdk=SDK)
    assert error is None and isinstance(provider, SovereignEGPlannerProvider)
    proposal = provider.propose(make_request())
    call = client.calls[0]
    assert captured == {"api_key": TEST_KEY, "base_url": SOVEREIGNEG_BASE_URL,
                        "timeout": 30.0, "max_retries": 1}
    assert call["model"] == DEFAULT_SOVEREIGNEG_MODEL
    assert call["stream"] is False and call["max_tokens"] == 4096
    assert "tools" not in call and "functions" not in call and "response_format" not in call
    user_request = json.loads(call["messages"][1]["content"])
    assert set(user_request) == {"assessment_id", "objective", "target_ref", "authorized_scope_ref", "candidates"}
    assert user_request["authorized_scope_ref"] == ["192.0.2.0/24"]
    assert proposal.selected_step_ids == ("step-1",)


def test_valid_proposal_and_empty_selection_are_accepted():
    provider = SovereignEGPlannerProvider(client=FakeClient(
        response('{"selected_step_ids":["step-2"],"rationales":[{"step_id":"step-2","rationale":"Useful."}]}')))
    proposal = provider.propose(make_request())
    assert proposal.selected_step_ids == ("step-2",)
    assert proposal.rationales == (("step-2", "Useful."),)

    empty = SovereignEGPlannerProvider(client=FakeClient(
        response('{"selected_step_ids":[],"rationales":[]}'))).propose(make_request())
    assert empty.selected_step_ids == ()


@pytest.mark.parametrize("content", [
    "not json",
    '{"selected_step_ids":["step-1","step-1"],"rationales":[]}',
    '{"selected_step_ids":["step-1"],"rationales":[{"step_id":"step-1","rationale":"' + "x" * 513 + '"}]}',
    '{"selected_step_ids":["step-1"],"rationales":[],"authorized_scope_ref":["0.0.0.0/0"]}',
    '{"selected_step_ids":["step-1"],"rationales":[],"tool":"requests","operation_id":"inspect_http"}',
    '{"selected_step_ids":["step-1"],"selected_step_ids":["step-2"],"rationales":[]}',
])
def test_malformed_duplicate_oversized_and_injection_proposals_are_rejected(content):
    provider = SovereignEGPlannerProvider(client=FakeClient(response(content)))
    with pytest.raises(ProviderError) as raised:
        provider.propose(make_request())
    assert raised.value.reason_code == "invalid_provider_proposal"


def test_unknown_candidate_is_rejected_by_llm_planner_and_falls_back():
    registry = build_default_tool_registry(AvailableInspector())
    client = FakeClient(response('{"selected_step_ids":["invented-step"],"rationales":[]}'))
    planner = LLMPlanner(registry, SovereignEGPlannerProvider(client=client), fallback_enabled=True)
    result = planner.plan(make_context(registry), "Analyze")
    assert result.planning_source is PlanningMode.DETERMINISTIC
    assert result.fallback_reason_code == "invalid_provider_proposal"


def test_refusal_empty_body_and_oversized_body_are_rejected():
    cases = [response('{"selected_step_ids":[],"rationales":[]}', finish_reason="content_filter"),
             response("", finish_reason="stop"),
             response("x" * (64 * 1024 + 1), finish_reason="stop")]
    for value in cases:
        with pytest.raises(ProviderError) as raised:
            SovereignEGPlannerProvider(client=FakeClient(value)).propose(make_request())
        expected = "provider_refused" if value.choices[0].finish_reason == "content_filter" else "invalid_provider_proposal"
        assert raised.value.reason_code == expected


class FakeOpenAISDK:
    class AuthenticationError(Exception): pass
    class PermissionDeniedError(Exception): pass
    class RateLimitError(Exception): pass
    class APITimeoutError(Exception): pass
    class APIConnectionError(Exception): pass
    class APIStatusError(Exception): pass


@pytest.mark.parametrize("exception,reason", [
    (FakeOpenAISDK.AuthenticationError("private auth detail"), "provider_auth_failed"),
    (FakeOpenAISDK.PermissionDeniedError("private auth detail"), "provider_auth_failed"),
    (FakeOpenAISDK.RateLimitError("private rate detail"), "provider_rate_limited"),
    (FakeOpenAISDK.APITimeoutError("private timeout detail"), "provider_timeout"),
    (FakeOpenAISDK.APIConnectionError("private connection detail"), "provider_connection_failed"),
    (FakeOpenAISDK.APIStatusError("private server detail"), "provider_error"),
])
def test_sdk_errors_map_to_fixed_secret_free_reasons(monkeypatch, exception, reason):
    import treatmind_security_engine.agent.sovereigneg_provider as module
    monkeypatch.setattr(module, "_openai_sdk", lambda: FakeOpenAISDK)
    provider = SovereignEGPlannerProvider(client=FakeClient(exception))
    with pytest.raises(ProviderError) as raised:
        provider.propose(make_request())
    assert raised.value.reason_code == reason
    assert "private" not in str(raised.value)


def test_missing_key_does_not_construct_provider_or_expose_details():
    from treatmind_security_engine.agent.sovereigneg_provider import provider_from_environment
    provider, error = provider_from_environment({"TREATMIND_PLANNER_PROVIDER": "sovereigneg"},
                                                SovereignEGPlannerConfig())
    assert provider is None and error == "missing_api_key"


def test_missing_optional_sdk_is_reported_without_network_or_secret_details(monkeypatch):
    import treatmind_security_engine.agent.sovereigneg_provider as module
    monkeypatch.setattr(module, "_openai_sdk", lambda: None)
    provider, error = module.provider_from_environment(ENV, SovereignEGPlannerConfig())
    assert provider is None and error == "provider_client_unavailable"


def test_explicit_opt_in_and_key_presence_alone_does_not_enable_provider(monkeypatch):
    client = FakeClient(response('{"selected_step_ids":[],"rationales":[]}'))
    not_opted_in = build_planner_from_environment(build_default_tool_registry(AvailableInspector()),
                                                  {"SOVEREIGNEG_API_KEY": TEST_KEY})
    assert type(not_opted_in) is not LLMPlanner
    assert client.calls == []

    import treatmind_security_engine.agent.sovereigneg_provider as module
    class SDK:
        @staticmethod
        def OpenAI(**kwargs):
            return client
    monkeypatch.setattr(module, "_openai_sdk", lambda: SDK)
    selected = build_planner_from_environment(build_default_tool_registry(AvailableInspector()), ENV)
    assert isinstance(selected, LLMPlanner) and selected.provider_configured
    assert selected.provider_status()["provider"] == "sovereigneg"
    assert selected.provider_status()["provider_model"] == DEFAULT_SOVEREIGNEG_MODEL
    assert selected.plan(make_context(selected.registry), "Analyze").planning_source is PlanningMode.LLM


def test_environment_builder_forwards_execution_policy_to_deterministic_path():
    registry = build_default_tool_registry(AvailableInspector())
    policy = ExecutionPolicyConfig((("nmap", "scan_network"),))

    planner = build_planner_from_environment(registry, {}, execution_policy=policy)

    assert type(planner) is DeterministicPlanner
    assert planner.policy_engine.execution_policy is policy
    default_planner = build_planner_from_environment(registry, {})
    assert type(default_planner) is DeterministicPlanner
    assert default_planner.policy_engine.execution_policy.enabled_operations == ExecutionPolicyConfig().enabled_operations


@pytest.mark.parametrize("fallback_construction", [False, True])
def test_environment_builder_forwards_execution_policy_to_llm_and_fallback_paths(
    monkeypatch, fallback_construction
):
    import treatmind_security_engine.agent.ai_providers as ai_providers

    registry = build_default_tool_registry(AvailableInspector())
    policy = ExecutionPolicyConfig((("nmap", "scan_network"),))
    provider = None if fallback_construction else SimpleNamespace(propose=lambda request: None)
    settings = SimpleNamespace(
        provider="sovereigneg", configuration_error="missing_api_key" if fallback_construction else None,
        fallback_enabled=True, timeout_seconds=40.0, max_concurrency=2,
    )
    monkeypatch.setattr(ai_providers, "planner_provider_from_environment",
                        lambda environ: (provider, settings))

    planner = build_planner_from_environment(registry, {}, execution_policy=policy)

    assert isinstance(planner, LLMPlanner)
    assert planner.policy_engine.execution_policy is policy
    assert planner.provider is provider
    if fallback_construction:
        assert planner.provider_configuration_error == "missing_api_key"


def test_environment_builder_rejects_unvalidated_policy_argument():
    with pytest.raises(TypeError, match="ExecutionPolicyConfig"):
        build_planner_from_environment(build_default_tool_registry(AvailableInspector()), {},
                                       execution_policy={"nmap": "scan_network"})


def test_fallback_enabled_and_disabled_keep_existing_semantics():
    registry = build_default_tool_registry(AvailableInspector())
    failed_provider = SovereignEGPlannerProvider(client=FakeClient(TimeoutError("private timeout detail")))
    fallback = LLMPlanner(registry, failed_provider, fallback_enabled=True).plan(make_context(registry), "Analyze")
    assert fallback.planning_source is PlanningMode.DETERMINISTIC
    assert fallback.fallback_reason_code == "provider_timeout"

    fail_closed = LLMPlanner(registry, failed_provider, fallback_enabled=False)
    from treatmind_security_engine.agent.providers import PlannerUnavailableError
    with pytest.raises(PlannerUnavailableError) as raised:
        fail_closed.plan(make_context(registry), "Analyze")
    assert raised.value.reason_code == "provider_timeout"


def test_secrets_are_absent_from_status_and_errors():
    provider = SovereignEGPlannerProvider(client=FakeClient(ConnectionError(TEST_KEY)))
    status = json.dumps(provider.describe())
    assert TEST_KEY not in status
    with pytest.raises(ProviderError) as raised:
        provider.propose(make_request())
    assert TEST_KEY not in str(raised.value)


def test_provider_config_bounds_timeout_retries_and_model():
    with pytest.raises(ValueError):
        SovereignEGPlannerConfig(request_timeout_seconds=0)
    with pytest.raises(ValueError):
        SovereignEGPlannerConfig(max_retries=6)
    with pytest.raises(ValueError):
        SovereignEGPlannerConfig(model="")
