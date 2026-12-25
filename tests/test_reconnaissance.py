import os
import sys
import types
from importlib.machinery import ModuleSpec

import pytest

from _authorization import allowed, asks
from treatmind_security_engine.core import ExecutionStatus, PluginManager, SecurityOrchestrator
from treatmind_security_engine.core.name_resolution import dns_settings
from treatmind_security_engine.scanners.reconnaissance import (
    CensysScanner, DNSScanner, DomainScanner, IPWhoisScanner, ShodanScanner, WhoisScanner,
    register_reconnaissance_plugins,
)
from treatmind_security_engine.targets import DomainTarget, IPAddressTarget, WebTarget


@pytest.mark.parametrize("cls,target", [
    (DNSScanner, DomainTarget("example.test", "domain", ["example.test"])),
    (WhoisScanner, DomainTarget("example.test", "domain", ["example.test"])),
    (IPWhoisScanner, IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"])),
    (ShodanScanner, IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"])),
    (CensysScanner, IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"])),
    (DomainScanner, WebTarget("https://example.test", "web", ["example.test"])),
])
def test_scanner_initialization_and_target_validation(cls, target):
    scanner = cls(); scanner.initialize(target); scanner.validate_target(target)


def test_dns_real_adapter_call_and_orchestrator(monkeypatch, tmp_path):
    class Resolver:
        timeout = lifetime = None
        def resolve(self, name, record, raise_on_no_answer=False):
            class Answer:
                rrset = [1]
                def __iter__(self): return iter([types.SimpleNamespace(to_text=lambda: "192.0.2.4")])
            return Answer() if record == "A" else types.SimpleNamespace(rrset=None)
    dns = types.ModuleType("dns"); dns.__path__ = []; dns.__spec__ = ModuleSpec("dns", loader=None, is_package=True)
    resolver_mod = types.ModuleType("dns.resolver"); resolver_mod.__spec__ = ModuleSpec("dns.resolver", loader=None); resolver_mod.Resolver = Resolver
    resolver_mod.NXDOMAIN = type("NXDOMAIN", (Exception,), {})
    resolver_mod.NoNameservers = type("NoNameservers", (Exception,), {})
    resolver_mod.NoAnswer = type("NoAnswer", (Exception,), {})
    resolver_mod.Timeout = type("Timeout", (Exception,), {})
    exception_mod = types.ModuleType("dns.exception"); exception_mod.__spec__ = ModuleSpec("dns.exception", loader=None); exception_mod.DNSException = type("DNSException", (Exception,), {}); exception_mod.Timeout = resolver_mod.Timeout
    dns.resolver = resolver_mod; dns.exception = exception_mod
    monkeypatch.setitem(sys.modules, "dns", dns); monkeypatch.setitem(sys.modules, "dns.resolver", resolver_mod); monkeypatch.setitem(sys.modules, "dns.exception", exception_mod)
    manager = PluginManager(); manager.register(DNSScanner)
    target = DomainTarget("example.test", "domain", ["example.test"])
    servers = [name.replace(" ", "-") for name in dns_settings().recipients]
    result = SecurityOrchestrator(manager, **allowed(tmp_path, consents=servers, approvals=asks("dns.run", "dns.lookup_records"))).assess(target)
    assert result.executions[0].status is ExecutionStatus.COMPLETED
    assert result.executions[0].findings[0].evidence["A"] == ["192.0.2.4"]


def test_domain_scanner_parses_hostname_without_network(monkeypatch):
    class Extract:
        subdomain, domain, suffix, top_domain_under_public_suffix = "www", "example", "test", "example.test"
    tld = types.ModuleType("tldextract")
    tld.TLDExtract = lambda suffix_list_urls=(): lambda host: Extract()
    monkeypatch.setitem(sys.modules, "tldextract", tld)
    scanner = DomainScanner(); scanner.initialize(WebTarget("https://www.example.test/path", "web", ["www.example.test"]))
    execution = scanner.run_scan()
    assert execution.status is ExecutionStatus.COMPLETED
    assert execution.findings[0].evidence["registered_domain"] == "example.test"


def test_whois_mocked_registration_data(monkeypatch):
    module = types.ModuleType("whois")
    module.whois = lambda domain: types.SimpleNamespace(domain_name=domain, registrar="Example Registrar", creation_date=None, expiration_date=None, updated_date=None, name_servers=["ns.example.test"], status=["active"])
    monkeypatch.setitem(sys.modules, "whois", module)
    scanner = WhoisScanner(); scanner.initialize(DomainTarget("example.test", "domain", ["example.test"]))
    execution = scanner.run_scan()
    assert execution.status is ExecutionStatus.COMPLETED
    assert execution.findings[0].evidence["registrar"] == "Example Registrar"
    assert execution.findings[0].evidence["name_servers"] == ["ns.example.test"]


def test_ipwhois_mocked_rdap_data(monkeypatch):
    class FakeIPWhois:
        def __init__(self, address): assert address == "8.8.8.8"
        def lookup_rdap(self, depth):
            assert depth == 1
            return {"asn": "15169", "asn_description": "GOOGLE", "asn_country_code": "US", "network": {"name": "Google", "start_address": "8.8.8.0", "end_address": "8.8.8.255", "country": "US"}}
    module = types.ModuleType("ipwhois"); module.IPWhois = FakeIPWhois
    monkeypatch.setitem(sys.modules, "ipwhois", module)
    scanner = IPWhoisScanner(); scanner.initialize(IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"]))
    execution = scanner.run_scan()
    assert execution.status is ExecutionStatus.COMPLETED
    assert execution.findings[0].evidence["asn"] == "15169"
    assert execution.findings[0].evidence["network_name"] == "Google"


def test_whois_and_rdap_errors_are_reported_without_sensitive_details(monkeypatch):
    whois = types.ModuleType("whois"); whois.whois = lambda domain: (_ for _ in ()).throw(RuntimeError("upstream detail"))
    monkeypatch.setitem(sys.modules, "whois", whois)
    scanner = WhoisScanner(); scanner.initialize(DomainTarget("example.test", "domain", ["example.test"]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.FAILED and "upstream detail" not in result.message

    module = types.ModuleType("ipwhois"); module.IPWhois = lambda address: types.SimpleNamespace(lookup_rdap=lambda depth: (_ for _ in ()).throw(TimeoutError("private detail")))
    monkeypatch.setitem(sys.modules, "ipwhois", module)
    scanner = IPWhoisScanner(); scanner.initialize(IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.FAILED and "private detail" not in result.message


def test_public_intelligence_scanners_reject_private_ip():
    target = IPAddressTarget("192.168.1.10", "ip", ["192.168.1.0/24"])
    for cls in (ShodanScanner, CensysScanner):
        with pytest.raises(ValueError): cls().validate_target(target)


@pytest.mark.parametrize("cls,env", [(ShodanScanner, "SHODAN_API_KEY"), (CensysScanner, "CENSYS_API_ID")])
def test_api_scanners_report_missing_credentials(cls, env, monkeypatch):
    monkeypatch.delenv(env, raising=False)
    scanner = cls()
    monkeypatch.setattr(scanner, "_dependency", lambda name: (True, ""))
    ok, message = scanner.check_dependencies()
    assert not ok and message.startswith("CONFIG:")


def test_shodan_mocked_api_response_parsing(monkeypatch):
    class FakeShodan:
        def __init__(self, key): assert key == "test-key"
        def host(self, ip): return {"ip_str": ip, "ports": [443], "data": [{"port": 443, "product": "HTTPS"}]}
    module = types.ModuleType("shodan"); module.Shodan = FakeShodan; module.APIError = type("APIError", (Exception,), {})
    monkeypatch.setitem(sys.modules, "shodan", module); monkeypatch.setenv("SHODAN_API_KEY", "test-key")
    scanner = ShodanScanner(); scanner.initialize(IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"]))
    execution = scanner.run_scan()
    assert execution.status is ExecutionStatus.COMPLETED
    assert execution.findings[0].evidence["services"][0]["product"] == "HTTPS"


def test_censys_mocked_client_response_parsing(monkeypatch):
    class FakeHosts:
        def __init__(self, **kwargs): assert kwargs == {"api_id": "id", "api_secret": "secret"}
        def view(self, ip): return {"ip": ip, "services": [{"port": 443, "service_name": "HTTPS"}]}
    censys = types.ModuleType("censys"); censys.__path__ = []
    search = types.ModuleType("censys.search"); search.CensysHosts = FakeHosts
    monkeypatch.setitem(sys.modules, "censys", censys); monkeypatch.setitem(sys.modules, "censys.search", search)
    monkeypatch.setenv("CENSYS_API_ID", "id"); monkeypatch.setenv("CENSYS_API_SECRET", "secret")
    scanner = CensysScanner(); scanner.initialize(IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"]))
    execution = scanner.run_scan()
    assert execution.status is ExecutionStatus.COMPLETED
    assert execution.findings[0].evidence["services"][0]["port"] == 443


def test_plugin_registration_and_configuration_status(monkeypatch):
    pytest.importorskip("shodan")
    pytest.importorskip("censys")
    manager = register_reconnaissance_plugins(PluginManager())
    assert len(manager.names()) == 6
    for name in ("SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET"): monkeypatch.delenv(name, raising=False)
    # Never perform a real RDAP lookup during tests: the IPWhois scanner is stubbed offline.
    offline = types.ModuleType("ipwhois")
    offline.IPWhois = lambda address: types.SimpleNamespace(lookup_rdap=lambda depth: (_ for _ in ()).throw(TimeoutError("offline test stub")))
    monkeypatch.setitem(sys.modules, "ipwhois", offline)
    # Scope validation succeeds; missing secret is surfaced as configuration, not an executed scan.
    target = IPAddressTarget("8.8.8.8", "ip", ["8.8.8.8"])
    outcome = SecurityOrchestrator(manager).assess(target)
    assert next(x for x in outcome.executions if x.tool == "shodan").status is ExecutionStatus.REQUIRES_CONFIGURATION
