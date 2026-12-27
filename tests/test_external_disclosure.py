"""Consent for each recipient, and what really leaves the machine towards an AI provider."""
import json
import logging
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from _authorization import LIMITED, asks
from _sample_targets import sample_targets
from treatmind_security_engine import AuditLog, Authorization, create_runtime
from treatmind_security_engine.agent.ai_providers import planner_provider_from_environment
from treatmind_security_engine.agent.providers import PlanProposal
from treatmind_security_engine.core.run_guard import Limit
from treatmind_security_engine.policy.operation_risk import describe_operation, open_questions
from treatmind_security_engine.targets import NetworkTarget

KEY = "synthetic-Key-0123456789abcdef"
SERVICES = {"shodan": "api.shodan.io", "censys": "search.censys.io", "abuseipdb": "api.abuseipdb.com", "misp": "misp.example",
            "elasticsearch": "elastic.example", "splunk": "splunk.example"}


@pytest.fixture
def service_settings(monkeypatch):
    for name in ("MISP", "ELASTIC", "SPLUNK"):
        monkeypatch.setenv(f"TREATMIND_{name}_URL", f"https://{name.lower()}.example")
        monkeypatch.setenv(f"TREATMIND_{name}_API_KEY", KEY)
    monkeypatch.setenv("SHODAN_API_KEY", KEY)


@pytest.mark.parametrize("tool", SERVICES)
def test_a_saved_key_is_not_consent(tool, tmp_path, service_settings):
    target = sample_targets(tmp_path)["ip"]
    operation = {"shodan": "lookup_host"}.get(tool, "lookup")
    preview = describe_operation(tool, operation, target)
    names = {item.name for item in preview.recipients}
    assert SERVICES[tool] in names and set(preview.missing_consents) == names and KEY not in json.dumps(preview.to_dict())
    some = Authorization(consents=[SERVICES[tool]])
    assert SERVICES[tool] not in open_questions(preview, some).get("consent", [])
    everyone = Authorization(standing_consents=names)
    left = open_questions(describe_operation(tool, operation, target, authorization=everyone), everyone)
    assert set(left) == (set() if LIMITED else {"approval"})
    own = Authorization(own_services=[SERVICES[tool]])
    assert SERVICES[tool] not in describe_operation(tool, operation, target, authorization=own).missing_consents


def test_a_file_lookup_sends_only_the_hash(tmp_path, monkeypatch):
    monkeypatch.setenv("TREATMIND_VIRUSTOTAL_API_KEY", KEY)
    preview = describe_operation("virustotal", "lookup", sample_targets(tmp_path)["artifact"])
    assert "The file is not uploaded" in str([item.data for item in preview.recipients])


def test_a_proxy_is_a_recipient(tmp_path, monkeypatch, service_settings):
    for name in ("HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "http://proxy.example:3128")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    preview = describe_operation("shodan", "lookup_host", sample_targets(tmp_path)["ip"])
    proxy, = [item for item in preview.recipients if item.kind == "proxy"]
    assert proxy.name == "proxy.example:3128" and proxy.name in preview.missing_consents and "key in the address" in str(proxy.data)
    # The registry lookup uses the proxy as well. It is named, and only then is the connection to it permitted.
    preview = describe_operation("ipwhois", "lookup_address", sample_targets(tmp_path)["ip"])
    assert "proxy.example:3128" in preview.missing_consents
    limits = preview.build_limits(lambda name: ("192.0.2.77",))
    if LIMITED:
        assert limits.addresses == (("192.0.2.77", 3128),) and ("proxy.example", ("192.0.2.77",)) in limits.names
    else:
        assert preview.limit is Limit.ARGUMENTS and limits.addresses == ()


# ---------------------------------------------------------------- AI provider, with the vendors' real libraries
class Recorder(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, status=200, location=None):
        self.seen, self.status, self.location = [], status, location
        super().__init__(("127.0.0.1", 0), Answer)
        self.base = f"http://127.0.0.1:{self.server_port}"
        threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()


class Answer(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.path, dict(self.headers.items()), body))
        chosen = json.dumps({"selected_step_ids": [], "rationales": []})
        value = ({"id": "m", "type": "message", "role": "assistant", "model": "x", "stop_reason": "end_turn", "stop_sequence": None,
                  "content": [{"type": "text", "text": chosen}], "usage": {"input_tokens": 1, "output_tokens": 1}} if "messages" in self.path else
                 {"id": "m", "object": "chat.completion", "created": 1, "model": "x", "choices": [
                     {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": chosen}}]})
        if self.server.status != 200:  # a server that repeats the key in its error text
            value = {"error": {"type": "authentication_error", "message": "invalid key " + str(dict(self.headers.items()))}}
        data = json.dumps(value).encode()
        self.send_response(self.server.status)
        if self.server.location:
            self.send_header("Location", self.server.location + self.path)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


@pytest.fixture
def server():
    value = Recorder()
    yield value
    value.shutdown()
    value.server_close()


@pytest.fixture(autouse=True)
def no_sign_in_of_this_machine(monkeypatch, tmp_path):
    """The vendors' real libraries run here. They must never find a real key, token or saved sign-in."""
    for name in list(os.environ):
        if name.startswith(("ANTHROPIC_", "OPENAI_", "SOVEREIGNEG_")):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"):
        monkeypatch.setenv(name, str(home))


def provider(name, server, monkeypatch):
    pytest.importorskip({"sovereigneg": "openai"}.get(name, name))
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY if name == "anthropic" else "another-Key-9876543210")
    monkeypatch.setenv("SOVEREIGNEG_API_KEY", KEY if name == "sovereigneg" else "another-Key-9876543210")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", server.base)
    monkeypatch.setenv("OPENAI_ORG_ID", "org-other-company")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "proj-other-company")
    if name == "sovereigneg":
        import treatmind_security_engine.agent.sovereigneg_provider as module
        from treatmind_security_engine.core import credentials
        monkeypatch.setattr(module, "SOVEREIGNEG_BASE_URL", server.base + "/v1")
        monkeypatch.setattr(credentials, "CREDENTIAL_RULES", (*credentials.CREDENTIAL_RULES, credentials.CredentialRule(
            "SOVEREIGNEG_API_KEY", "127.0.0.1", header="authorization")))
    built, settings = planner_provider_from_environment({**os.environ, "TREATMIND_PLANNER_PROVIDER": name, "TREATMIND_PLANNER_MAX_RETRIES": "0"})
    assert settings.configuration_error is None
    return built


def plan(tmp_path, built, audit, objective="Check the sample host", scope=("192.0.2.10",), **answers):
    runtime = create_runtime(tmp_path / "r.db", audit=audit, planner_provider=built, local_filesystem_confirmed=True)
    try:
        # The first tools of the registry need no package, so there is always a step to choose from.
        prepared = runtime.prepare(NetworkTarget("192.0.2.10", "network", list(scope)), objective, "assessment-1", authorization=Authorization(approvals=asks("netaddr.analyze_range"), **answers))
        source, = [item for item in runtime.repository.events("assessment-1") if item.event_type.value == "plan.source"]
        text = json.dumps([item.to_dict() for item in runtime.repository.events("assessment-1")])
        return prepared, source.payload, text
    finally:
        runtime.close()


@pytest.fixture
def audit(tmp_path):
    with AuditLog(tmp_path / "audit.db") as log:
        yield log


@pytest.mark.parametrize("name", ["anthropic", "sovereigneg"])
def test_no_consent_no_request_and_consent_is_recorded_first(name, server, tmp_path, monkeypatch, audit, caplog):
    pytest.importorskip("netaddr")  # a tool that can be planned for this target
    built = provider(name, server, monkeypatch)
    assert built.recipient_url.startswith(server.base)
    _, source, _ = plan(tmp_path, built, audit)
    assert server.seen == [] and source["fallback_reason_code"] == "provider_consent_required" and source["planning_source"] == "deterministic"
    (tmp_path / "r.db").unlink()
    with caplog.at_level(logging.DEBUG):
        _, source, events = plan(tmp_path, built, audit, consents=["127.0.0.1"])
    assert source["provider_assisted"] is True and len(server.seen) == 1
    path, headers, body = server.seen[0]
    lowered = {key.casefold(): value for key, value in headers.items()}
    assert [key for key, value in lowered.items() if KEY in value] in (["authorization"], ["x-api-key"])
    assert KEY.encode() not in body and "other-company" not in json.dumps(headers) and b"192.0.2.10" in body
    assert KEY not in events and KEY not in json.dumps(audit.records()) and KEY not in caplog.text
    decision = [item for item in audit.records() if item.get("decision") == "run"][-1]
    assert decision["operation"] == "ai-planner.propose_plan" and decision["recipients"][0]["name"] == "127.0.0.1"
    assert audit.records()[-1]["outcome"] == "COMPLETED"


@pytest.mark.parametrize("name", ["anthropic", "sovereigneg"])
def test_a_repeated_key_in_an_error_reaches_nobody(name, tmp_path, monkeypatch, audit, caplog):
    pytest.importorskip("netaddr")
    server = Recorder(status=401)
    try:
        with caplog.at_level(logging.DEBUG):
            _, source, events = plan(tmp_path, provider(name, server, monkeypatch), audit, consents=["127.0.0.1"])
    finally:
        server.shutdown()
        server.server_close()
    assert source["fallback_reason_code"] == "provider_auth_failed" and server.seen
    assert KEY not in events + json.dumps(audit.records()) + caplog.text and audit.records()[-1]["outcome"] == "provider_auth_failed"


@pytest.mark.parametrize("name", ["anthropic", "sovereigneg"])
def test_a_redirect_is_not_followed(name, server, tmp_path, monkeypatch, audit):
    pytest.importorskip("netaddr")
    first = Recorder(status=307, location=server.base)
    try:
        _, source, _ = plan(tmp_path, provider(name, first, monkeypatch), audit, consents=["127.0.0.1"])
    finally:
        first.shutdown()
        first.server_close()
    assert len(first.seen) == 1 and server.seen == [] and source["planning_source"] == "deterministic"


def test_no_audit_no_request(server, tmp_path, monkeypatch):
    pytest.importorskip("netaddr")
    _, source, _ = plan(tmp_path, provider("anthropic", server, monkeypatch), None, consents=["127.0.0.1"])
    # Without the limit, the only tool needs an approval, which needs a record too. So nothing is left to ask the provider about.
    assert server.seen == [] and source["fallback_reason_code"] == ("provider_audit_failed" if LIMITED else None)


@pytest.mark.parametrize("change", [{"objective": "the value is " + KEY}, {"scope": ("192.0.2.10", "sk-ant-" + "a1b2" * 8)}])
def test_secrets_in_objective_or_scope_stop_the_request(change, server, tmp_path, monkeypatch, audit):
    pytest.importorskip("netaddr")
    built = provider("anthropic", server, monkeypatch)
    try:
        _, source, _ = plan(tmp_path, built, audit, consents=["127.0.0.1"], **change)
        assert source["fallback_reason_code"] == "provider_secret_blocked"
    except ValueError:
        pass  # refused even earlier
    assert server.seen == []


def test_the_vendors_library_cannot_send_the_key_elsewhere(server, tmp_path, monkeypatch):
    """The check sees the finished request, so a key in the body is stopped although it is a proper key."""
    built = provider("anthropic", server, monkeypatch)
    built._client.messages.create(model="x", max_tokens=300, messages=[{"role": "user", "content": "ordinary text"}])
    assert len(server.seen) == 1
    server.seen.clear()
    with pytest.raises(Exception):
        built._client.messages.create(model="x", max_tokens=300, messages=[{"role": "user", "content": KEY}])
    with pytest.raises(Exception):
        built._client.with_options(base_url="http://127.0.0.1:9").messages.create(model="x", max_tokens=300, messages=[{"role": "user", "content": "x"}])
    assert server.seen == []


def test_a_provider_without_an_address_still_needs_consent(tmp_path, audit):
    pytest.importorskip("netaddr")
    calls = []

    class Own:
        def propose(self, request):
            calls.append(request)
            return PlanProposal(())
    _, source, _ = plan(tmp_path, Own(), audit)
    assert calls == [] and source["fallback_reason_code"] == "provider_consent_required"
    (tmp_path / "r.db").unlink()
    plan(tmp_path, Own(), audit, consents=["ai-provider-own"])
    assert len(calls) == 1
