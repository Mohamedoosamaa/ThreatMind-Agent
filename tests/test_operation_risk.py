"""The rules look at target, settings, contacts and the real limit, never at a tool's name."""
import pytest

from _sample_targets import sample_targets
from treatmind_security_engine.core import name_resolution
from treatmind_security_engine.core.run_guard import Limit
from treatmind_security_engine.policy import Authorization, operation_risk
from treatmind_security_engine.policy.operation_risk import OperationRefused, describe_operation, open_questions, usual_answer
from treatmind_security_engine.registry.platform_catalog import OPERATION_BEHAVIOR, build_platform_tool_registry
from treatmind_security_engine.targets import APITarget, InterfaceTarget, NetworkTarget, WebTarget

REGISTRY = build_platform_tool_registry()
ALWAYS_ASK = {"nmap", "mitmproxy", "selenium", "wafw00f", "schemathesis", "frida", "lynis", "docker"}
CONSENT = {"dns", "whois", "ipwhois", "shodan", "censys", "virustotal", "abuseipdb", "misp", "elasticsearch", "splunk", "pip-audit"}


@pytest.fixture
def controls_work(monkeypatch):
    """As on a system where every control passed its tests. The controls have their own tests."""
    monkeypatch.setattr(operation_risk, "available", lambda kind: (kind in (Limit.KERNEL, Limit.LIBRARY, Limit.BROWSER), "simulated"))


def describe(tool, target, **options):
    return describe_operation(tool, REGISTRY.get(tool).supported_operation_ids[0], target, **options)


def test_the_62_tools_by_answer(controls_work):
    answers = {tool: usual_answer(tool)["answer"] for tool in OPERATION_BEHAVIOR}
    assert {tool for tool, answer in answers.items() if answer == "ask"} == ALWAYS_ASK
    assert {tool for tool, answer in answers.items() if answer == "consent"} == CONSENT
    assert len(answers) == 62 and sum(answer in ("run", "acknowledge") for answer in answers.values()) == 43


def test_without_a_tested_control_every_local_tool_asks(monkeypatch, tmp_path):
    monkeypatch.setattr(operation_risk, "available", lambda kind: (False, "Not tested on this system."))
    for tool in OPERATION_BEHAVIOR:
        assert usual_answer(tool)["answer"] == ("consent" if tool == "pip-audit" else "ask"), tool
    preview = describe("file-triage", sample_targets(tmp_path)["artifact"])
    assert "Not tested on this system." in preview.approval_reasons[0] and preview.limit is Limit.ARGUMENTS


def test_every_nmap_run_asks_and_size_is_named(monkeypatch):
    for name in ("TREATMIND_NMAP_PROFILE", "TREATMIND_NMAP_PORTS"):
        monkeypatch.delenv(name, raising=False)

    def reasons(identifier, **options):
        target = NetworkTarget(identifier, "network", [identifier])
        target.scanner_options["nmap"] = options
        return " ".join(describe("nmap", target).approval_reasons)
    small = reasons("192.0.2.10", profile="connect")
    assert "limited only by its arguments: -n " in small and "cannot block other traffic" in small and "Version detection" not in small and "covers" not in small
    assert "Version detection" in reasons("192.0.2.10", profile="safe")
    large = reasons("192.0.2.0/24", profile="connect")
    assert "It covers" in large and "port checks" in large


def test_an_interface_is_listening_not_a_file(controls_work, tmp_path):
    assert describe("scapy", sample_targets(tmp_path)["pcap"]).answer == "run"
    if "interface" in REGISTRY.get("scapy").supported_target_types:
        assert "listens to the network traffic" in describe("scapy", InterfaceTarget("lo", "interface", ["lo"])).approval_reasons[0]


def test_a_sign_in_to_the_directory_asks_and_needs_encryption(controls_work, tmp_path, monkeypatch):
    target = NetworkTarget("192.0.2.10", "network", ["192.0.2.10"])
    monkeypatch.setenv("TREATMIND_LDAP_URL", "ldap://192.0.2.10")
    for name in ("TREATMIND_LDAP_USERNAME", "TREATMIND_LDAP_PASSWORD", "TREATMIND_LDAP_ALLOW_ANONYMOUS"):
        monkeypatch.delenv(name, raising=False)
    assert describe("ldap3", target).answer == "run"
    monkeypatch.setenv("TREATMIND_LDAP_ALLOW_ANONYMOUS", "1")
    assert describe("ldap3", target).answer == "ask"
    monkeypatch.setenv("TREATMIND_LDAP_USERNAME", "sample")
    monkeypatch.setenv("TREATMIND_LDAP_PASSWORD", "synthetic-word")
    with pytest.raises(OperationRefused, match="ldaps://"):
        describe("ldap3", target)
    monkeypatch.setenv("TREATMIND_LDAP_URL", "ldaps://192.0.2.10")
    preview = describe("ldap3", target)
    assert preview.answer == "ask" and "synthetic-word" not in str(preview.to_dict())


def test_an_api_test_names_every_path_and_a_token_needs_encryption(controls_work, tmp_path):
    target = sample_targets(tmp_path)["api"]
    assert "GET /items" in describe("schemathesis", target).approval_reasons[0]
    with_token = APITarget(target.identifier, "api", ["192.0.2.10"], base_url="http://192.0.2.10", auth_env="MY_TOKEN")
    with pytest.raises(OperationRefused, match="https://"):
        describe("schemathesis", with_token)


def test_shodan_sends_its_key_only_to_shodan(tmp_path, monkeypatch):
    monkeypatch.setenv("SHODAN_API_URL", "https://other.example")
    with pytest.raises(OperationRefused, match="points to another address"):
        describe("shodan", sample_targets(tmp_path)["ip"])


def test_the_digest_covers_every_setting(controls_work, tmp_path, monkeypatch):
    monkeypatch.delenv("TREATMIND_NMAP_PORTS", raising=False)

    def digest(identifier="192.0.2.10", scope=("192.0.2.10",), **options):
        target = NetworkTarget(identifier, "network", list(scope))
        target.scanner_options["nmap"] = {"profile": "connect", **options}
        return describe("nmap", target).digest
    values = [digest(), digest(profile="safe"), digest(scope=("192.0.2.0/24",)), digest("192.0.2.11", ("192.0.2.11",)), digest(profile="custom", ports="80"),
              digest(profile="custom", ports="81")]
    assert len(set(values)) == len(values) and digest() == values[0]
    monkeypatch.setattr(operation_risk, "TEXT_VERSION", "another text")
    assert digest() != values[0]


def test_another_port_is_outside_the_scope():
    WebTarget("https://192.0.2.10/", "web", ["192.0.2.10"]).validate()
    from treatmind_security_engine.scanners.web import url_in_scope
    target = WebTarget("https://192.0.2.10/", "web", ["192.0.2.10"])
    assert url_in_scope(target, "https://192.0.2.10/other") and not url_in_scope(target, "https://192.0.2.10:8443/")
    assert url_in_scope(WebTarget("https://192.0.2.10/", "web", ["192.0.2.10", "192.0.2.10:8443"]), "https://192.0.2.10:8443/")


def test_consent_never_replaces_approval_or_the_other_way_round(controls_work, tmp_path):
    target = sample_targets(tmp_path)["ip"]
    answers = Authorization(approvals=["shodan.lookup_host"], standing=["shodan.lookup_host"])
    assert "consent" in open_questions(describe("shodan", target, authorization=answers), answers)
    network = sample_targets(tmp_path)["network"]
    answers = Authorization(consents=["192.0.2.10"], acknowledged=["192.0.2.10"])
    assert "approval" in open_questions(describe("nmap", network, authorization=answers), answers)


# ---------------------------------------------------------------- the internal service of a cloud computer
INTERNAL = ["169.254.169.254", "169.254.1.1", "2852039166", "0xa9fea9fe", "0xa9.0xfe.0xa9.0xfe", "0251.0376.0251.0376", "169.254.43518", "[fe80::1]",
            "[::ffff:169.254.169.254]", "[::ffff:a9fe:a9fe]", "[64:ff9b::a9fe:a9fe]", "[2002:a9fe:a9fe::1]", "[fd00:ec2::254]", "100.100.100.200",
            "168.63.129.16", "metadata.google.internal", "METADATA.google.internal.", "metadata", "instance-data"]


@pytest.mark.parametrize("host", INTERNAL)
def test_a_cloud_internal_address_is_recognized_in_every_spelling(host):
    assert name_resolution.cloud_internal(host)


@pytest.mark.parametrize("host", ["127.0.0.1", "192.0.2.1", "169.253.1.1", "100.100.100.201", "[::1]", "[2001:db8::1]", "example.com", "metadata.example.com",
                                  "169.254.169.254.example.com", "", "1.2.3.4.5", "0x", "10.0.0.0/8"])
def test_other_addresses_are_not_mistaken(host):
    assert not name_resolution.cloud_internal(host)


@pytest.mark.parametrize("tool", ["requests", "httpx", "aiohttp", "beautifulsoup4", "playwright", "selenium", "wafw00f"])
def test_a_cloud_internal_web_address_always_needs_an_approval(controls_work, tool):
    address = "http://169.254.169.254/latest/meta-data/"
    target = WebTarget(address, "web", ["169.254.169.254"])
    for authorization in (Authorization(), Authorization(acknowledged=[address])):
        preview = describe(tool, target, authorization=authorization)
        assert preview.answer == "ask" and any("access keys for the cloud account" in reason for reason in preview.approval_reasons)
    ordinary = describe("requests", WebTarget("http://192.0.2.1/", "web", ["192.0.2.1"]))
    assert ordinary.answer == "acknowledge"


@pytest.mark.parametrize("identifier", ["169.254.169.254", "169.254.0.0/24"])
def test_nmap_names_the_risk_of_a_cloud_internal_network(identifier):
    assert any("cloud computer" in reason for reason in describe("nmap", NetworkTarget(identifier, "network", [identifier])).approval_reasons)


@pytest.mark.parametrize("tool", ["requests", "playwright", "selenium", "wafw00f"])
@pytest.mark.parametrize("control", [True, False])
def test_a_name_that_leads_to_a_cloud_internal_address_is_stopped_before_anything_is_sent(monkeypatch, tool, control):
    monkeypatch.setattr(operation_risk, "available", lambda kind: (control, "simulated"))
    monkeypatch.setattr(operation_risk, "proxy_for", lambda url: None)
    preview = describe(tool, WebTarget("http://harmless.example/", "web", ["harmless.example"]))
    assert not any("cloud" in reason for reason in preview.approval_reasons)  # nothing was looked up for the preview
    with pytest.raises(PermissionError, match="internal address of a cloud computer, so nothing was sent"):
        preview.build_limits(lambda name: ("192.0.2.1", "169.254.169.254"))
    preview.build_limits(lambda name: ("192.0.2.1",))
