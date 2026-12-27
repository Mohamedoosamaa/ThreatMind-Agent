"""Who receives a name, and one lookup for each name."""
import socket
import sys

import pytest

from _authorization import allowed
from _sample_targets import sample_targets
from treatmind_security_engine import Authorization, SecurityEngine
from treatmind_security_engine.core import name_resolution
from treatmind_security_engine.policy.operation_risk import describe_operation
from treatmind_security_engine.targets import DomainTarget, WebTarget


@pytest.fixture
def servers(tmp_path, monkeypatch):
    path = tmp_path / "resolv.conf"
    monkeypatch.setattr(name_resolution, "RESOLV_CONF", path)

    def write(*addresses):
        path.write_text("".join(f"nameserver {item}\n" for item in addresses))
    write("192.0.2.53", "198.51.100.53")
    return write


@pytest.mark.skipif(sys.platform == "win32", reason="reads resolv.conf")
def test_every_configured_server_is_named_and_the_strictest_answer_counts(servers):
    target = DomainTarget("sample.example", "domain", ["sample.example"])
    preview = describe_operation("dns", "lookup_records", target)
    assert set(preview.missing_consents) == {item.name for item in preview.recipients} >= {"192.0.2.53", "198.51.100.53"}
    assert "sample.example (6 queries)" in str(preview.recipients[0].data) and "target itself is not contacted" in preview.recipients[0].description
    one = describe_operation("dns", "lookup_records", target, authorization=Authorization(own_services=["192.0.2.53"]))
    assert "198.51.100.53" in one.missing_consents and "192.0.2.53" not in one.missing_consents
    # A private address says nothing about who runs the server.
    servers("192.168.1.1")
    assert "192.168.1.1" in describe_operation("dns", "lookup_records", target).missing_consents


@pytest.mark.skipif(sys.platform == "win32", reason="reads resolv.conf")
def test_unknown_servers_are_not_taken_as_none(tmp_path, monkeypatch):
    monkeypatch.setattr(name_resolution, "RESOLV_CONF", tmp_path / "missing")
    assert describe_operation("dns", "lookup_records", DomainTarget("sample.example", "domain", ["sample.example"])).missing_consents


def test_addresses_and_localhost_need_no_lookup():
    for name in ("192.0.2.1", "::1", "localhost"):
        assert not name_resolution.needs_dns(name)
    assert name_resolution.needs_dns("sample.example")


def test_a_web_target_with_a_name_also_asks_for_the_dns_servers(servers, tmp_path):
    named = describe_operation("aiohttp", "inspect_http", WebTarget("https://sample.example/", "web", ["sample.example"]))
    server = "unknown-DNS-server" if sys.platform == "win32" else "192.0.2.53"  # Windows has no resolv.conf. An unknown server needs consent as well.
    assert server in named.missing_consents and "sample.example" in str([item.data for item in named.recipients])
    assert describe_operation("aiohttp", "inspect_http", sample_targets(tmp_path)["web"]).recipients == ()


def test_a_name_is_looked_up_once_and_the_address_stays(monkeypatch):
    calls = []

    def resolve(name):
        calls.append(name)
        return (f"192.0.2.{len(calls)}",)
    answers = Authorization()
    assert [answers.fixed_name("a.example", resolve) for _ in range(3)] == [("192.0.2.1",)] * 3
    assert answers.fixed_name("b.example", resolve) == ("192.0.2.2",) and calls == ["a.example", "b.example"]


def test_the_whole_step_uses_the_first_answer(tmp_path, monkeypatch):
    """A second lookup would lead elsewhere. The page is served by the first address only."""
    pytest.importorskip("requests")
    if sys.platform != "linux":
        pytest.skip("needs the library gate")
    from _hostile_site import hostile_site
    answers = iter([("127.0.0.1",), ("127.0.0.9",)])
    monkeypatch.setattr(name_resolution, "resolve", lambda name: next(answers))
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    with hostile_site() as site:
        address = f"http://sample.example:{site.port}/"
        target = WebTarget(address, "web", ["sample.example"])
        consents = describe_operation("requests", "inspect_http", target).missing_consents
        result = SecurityEngine().run_assessment(target, scanners=["requests"], **allowed(tmp_path, acknowledged=[address], consents=consents)).executions[0]
        assert result.status.value == "COMPLETED", result.message
        assert [item[:2] for item in site.seen] == [("own", "HEAD"), ("own", "GET")]
    assert socket.gethostbyname("127.0.0.1") == "127.0.0.1"  # the change stays in the tool's own process
