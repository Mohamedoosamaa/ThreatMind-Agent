import ipaddress
import importlib.util
import socket
import sys
import types

import pytest
from importlib.machinery import ModuleSpec

from _authorization import allowed, asks
from treatmind_security_engine.core import ExecutionStatus, PluginManager, SecurityOrchestrator
from treatmind_security_engine.scanners.network import (
    DpktScanner, NetworkAddressScanner, NetworkInterfaceScanner, NmapScanner,
    PySharkScanner, ScapyScanner, register_network_plugins,
)
from treatmind_security_engine.targets import CaptureTarget, InterfaceTarget, NetworkTarget


@pytest.fixture
def sample_pcap(tmp_path):
    dpkt = pytest.importorskip("dpkt")  # generating the fixture capture needs the optional 'network' extra
    path = tmp_path / "sample.pcap"
    eth = dpkt.ethernet.Ethernet(src=b"\x00\x11\x22\x33\x44\x55", dst=b"\xaa\xbb\xcc\xdd\xee\xff")
    eth.type = dpkt.ethernet.ETH_TYPE_IP
    ip = dpkt.ip.IP(src=socket.inet_aton("192.0.2.1"), dst=socket.inet_aton("198.51.100.2"), p=dpkt.ip.IP_PROTO_UDP)
    udp = dpkt.udp.UDP(sport=53000, dport=53, data=dpkt.dns.DNS(id=1, qd=[dpkt.dns.DNS.Q(name="example.test")]).pack())
    udp.ulen = len(udp)
    ip.data = udp; ip.len = len(ip); eth.data = ip
    with path.open("wb") as stream:
        writer = dpkt.pcap.Writer(stream); writer.writepkt(eth, ts=1); writer.close()
    return path


def test_target_scope_contains_subnet_and_rejects_outside():
    NetworkTarget("192.168.10.0/24", "network", ["192.168.0.0/16"]).validate()
    with pytest.raises(ValueError): NetworkTarget("192.169.10.0/24", "network", ["192.168.0.0/16"]).validate()


def test_nmap_profile_scope_cap_and_output_parsing(monkeypatch):
    scanner = NmapScanner(max_hosts=256)
    target = NetworkTarget("192.0.2.0/24", "network", ["192.0.2.0/24"])
    scanner.initialize(target); scanner.validate_target(target)
    with pytest.raises(ValueError):
        broad = NetworkTarget("10.0.0.0/8", "network", ["10.0.0.0/8"]); NmapScanner().validate_target(broad)
    class Host:
        def state(self): return "up"
        def hostnames(self): return []
        def all_protocols(self): return ["tcp"]
        def __getitem__(self, proto): return {22: {"state": "open", "name": "ssh", "product": "OpenSSH", "version": "9"}}
    fake = {"192.0.2.2": Host()}
    class FakeScanner:
        def all_hosts(self): return ["192.0.2.2"]
        def __getitem__(self, host): return fake[host]
        def scanstats(self): return {"uphosts": "1"}
    parsed = scanner.parse_results(FakeScanner())
    assert parsed["hosts"][0]["ports"][0]["product"] == "OpenSSH"
    assert scanner.generate_findings(parsed)[0].classification == "observation"


def _scoped_nmap_scanner(target_ip="192.0.2.103", scope=None):
    scanner = NmapScanner()
    target = NetworkTarget(target_ip, "network", scope or [target_ip])
    scanner.initialize(target)
    return scanner


def test_nmap_parses_documented_scan_dictionary_and_service_metadata():
    scanner = _scoped_nmap_scanner()
    parsed = scanner.parse_results({
        "nmap": {"scanstats": {"uphosts": "1", "downhosts": "0"}},
        "scan": {
            "192.0.2.103": {
                "status": {"state": "up", "reason": "syn-ack"},
                "hostnames": [{"name": "server.example.test", "type": "PTR"}],
                "tcp": {"22": {"state": "open", "reason": "syn-ack", "name": "ssh",
                                  "product": "OpenSSH", "version": "4.7p1"}},
            }
        },
    })
    assert parsed["statistics"]["uphosts"] == "1"
    host = parsed["hosts"][0]
    assert host["address"] == "192.0.2.103" and host["state"] == "up"
    assert host["hostnames"][0]["name"] == "server.example.test"
    assert host["ports"] == [{"protocol": "tcp", "port": 22, "state": "open", "reason": "syn-ack",
                              "name": "ssh", "product": "OpenSSH", "version": "4.7p1", "extrainfo": None,
                              "tunnel": None, "method": None, "conf": None, "cpe": []}]


def test_nmap_parses_multiple_hosts_cpe_extra_info_and_missing_version():
    scanner = _scoped_nmap_scanner("192.0.2.0/30", ["192.0.2.0/30"])
    parsed = scanner.parse_results({"scan": {
        "192.0.2.1": {"status": {"state": "up"}, "hostnames": [{"name": "server.lab", "type": "PTR"}],
                         "tcp": {"443": {"state": "open", "name": "https", "product": "Example Server",
                                           "extrainfo": "TLS", "cpe": ["cpe:/a:vendor:product:1"], "conf": "10"}}},
        "192.0.2.2": {"status": {"state": "up"}, "hostnames": [],
                         "tcp": {"8080": {"state": "filtered", "name": "http-proxy"}}},
    }})
    assert len(parsed["hosts"]) == 2
    assert parsed["hosts"][0]["hostnames"][0]["name"] == "server.lab"
    service = parsed["hosts"][0]["ports"][0]
    assert service["cpe"] == ["cpe:/a:vendor:product:1"] and service["extrainfo"] == "TLS"
    assert service["version"] is None
    assert parsed["hosts"][1]["ports"][0]["state"] == "filtered"


def test_nmap_run_consumes_scan_dictionary_return_value(monkeypatch):
    returned = {"nmap": {"scanstats": {"uphosts": "1"}}, "scan": {
        "192.0.2.103": {"status": {"state": "up"}, "hostnames": [],
                           "tcp": {"80": {"state": "open", "name": "http", "product": "Apache httpd", "version": "2.2.8"}}}
    }}
    captured = {}

    class FakePortScanner:
        def scan(self, **kwargs):
            captured.update(kwargs)
            return returned

    monkeypatch.setitem(sys.modules, "nmap", types.SimpleNamespace(PortScanner=FakePortScanner))
    scanner = _scoped_nmap_scanner()
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert captured["hosts"] == "192.0.2.103"
    assert "--top-ports 100" in captured["arguments"]
    assert scanner.raw_results["hosts"][0]["ports"][0]["product"] == "Apache httpd"


def test_nmap_full_safe_profile_is_explicit_opt_in(monkeypatch):
    captured={}
    class FakePortScanner:
        def scan(self,**kwargs):
            captured.update(kwargs)
            return {"nmap":{"scanstats":{"uphosts":"0"}},"scan":{}}
    monkeypatch.setitem(sys.modules,"nmap",types.SimpleNamespace(PortScanner=FakePortScanner))
    default=NmapScanner();default.initialize(NetworkTarget("192.0.2.103","network",["192.0.2.103"]))
    assert default.profile=="safe"
    full=NmapScanner(profile="full_safe");full.initialize(NetworkTarget("192.0.2.103","network",["192.0.2.103"]))
    assert full.run_scan().status is ExecutionStatus.COMPLETED
    assert captured["hosts"]=="192.0.2.103"
    assert "-sT -sV -T3 -p-" in captured["arguments"]  # -T2 pauses 0.4 s for each port, which is more than 7 hours for all of them
    assert "--script" not in captured["arguments"] and "-sU" not in captured["arguments"]


@pytest.mark.parametrize("profile, expected", [
    ("discovery", "-sn -T2"),
    ("safe", "-sT -sV -T2 --top-ports 100"),
    ("connect", "-sT -T2 --top-ports 100"),  # known to work on Windows, so it stays exactly like this
    ("full_safe", "-sT -sV -T3 -p-"),
])
def test_nmap_profiles_have_expected_conservative_configuration(profile, expected):
    config = NmapScanner(profile=profile).scan_configuration()
    assert config["arguments"] == expected
    assert config["process_timeout_seconds"] <= 1800
    assert config["host_timeout_seconds"] <= config["process_timeout_seconds"]


@pytest.mark.parametrize("ports, expected", [
    ("22,80,443", "22,80,443"),
    ("1-1000,8080,8443", "1-1000,8080,8443"),
    ("22,23-24,24,80", "22-24,80"),
])
def test_nmap_custom_ports_are_validated_and_canonicalized(ports, expected):
    assert NmapScanner.normalize_ports(ports) == expected
    config = NmapScanner(profile="custom", ports=ports).scan_configuration()
    assert f"-p {expected}" in config["arguments"]
    assert config["port_selection"] == expected


@pytest.mark.parametrize("ports", ["", "22,,80", "abc", "0", "65536", "80-22", "-5", "22;80", "1-65536"])
def test_nmap_custom_port_syntax_and_range_errors(ports):
    with pytest.raises(ValueError):
        NmapScanner.normalize_ports(ports)


def test_nmap_custom_profile_requires_ports_and_rejects_ports_on_other_profiles():
    with pytest.raises(ValueError, match="requires a non-empty"):
        NmapScanner(profile="custom").scan_configuration()
    with pytest.raises(ValueError, match="only be used"):
        NmapScanner(profile="safe", ports="22").scan_configuration()


def test_nmap_timeout_defaults_scale_by_profile_and_validate_upper_bounds():
    custom = NmapScanner(profile="custom", ports="1-1000")
    assert custom.scan_configuration()["process_timeout_seconds"] > NmapScanner(profile="safe").scan_configuration()["process_timeout_seconds"]
    assert NmapScanner(profile="custom", ports="1-1000", timeout=30).scan_configuration()["host_timeout_seconds"] == 30
    with pytest.raises(ValueError, match="between 1 and 1800"):
        NmapScanner(profile="safe", timeout=1801).scan_configuration()
    with pytest.raises(ValueError, match="cannot exceed"):
        NmapScanner(profile="safe", timeout=30, host_timeout=31).scan_configuration()
    single_host = NmapScanner(profile="safe").scan_configuration()["process_timeout_seconds"]
    subnet = NmapScanner(profile="safe")
    subnet.initialize(NetworkTarget("192.0.2.0/24", "network", ["192.0.2.0/24"]))
    assert subnet.scan_configuration()["process_timeout_seconds"] > single_host
    assert subnet.scan_configuration()["target_host_count"] == 256


def test_nmap_reports_process_timeout_separately_from_nmap_host_timeout(monkeypatch):
    class PortScannerTimeout(Exception):
        pass

    class FakePortScanner:
        def scan(self, **kwargs):
            assert kwargs["timeout"] == 10
            assert "--host-timeout 8s" in kwargs["arguments"]
            raise PortScannerTimeout("process timed out")

    monkeypatch.setitem(sys.modules, "nmap", types.SimpleNamespace(PortScanner=FakePortScanner, PortScannerTimeout=PortScannerTimeout))
    scanner = NmapScanner(timeout=10, host_timeout=8)
    scanner.initialize(NetworkTarget("192.0.2.103", "network", ["192.0.2.103"]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.FAILED
    assert "process exceeded 10s" in result.message and "per-host Nmap limit was 8s" in result.message
    assert result.details["process_timeout_seconds"] == 10
    assert result.details["host_timeout_seconds"] == 8


def test_nmap_cli_options_flow_to_scanner_configuration(monkeypatch):
    from treatmind_security_engine.cli import main
    import treatmind_security_engine.cli as cli

    captured = {}

    class OfflineOrchestrator:
        def __init__(self, plugins):
            pass

        def assess(self, target):
            captured.update(target.scanner_options)
            from treatmind_security_engine.core import AssessmentResult
            result = AssessmentResult(target.target_id, target.authorized_scope)
            result.executions = []
            from treatmind_security_engine.core.assessment import RiskAssessmentEngine, FindingCorrelator
            result.completed_at = "2026-01-01T00:00:00+00:00"
            result.consolidated = RiskAssessmentEngine().assess([], result.assessment_id, target, target.authorized_scope,
                result.started_at, result.completed_at, [], [])
            return result

    monkeypatch.setattr(cli, "SecurityOrchestrator", OfflineOrchestrator)
    assert main(["--target", "192.0.2.8", "--type", "network", "--scope", "192.0.2.0/24",
                 "--nmap-profile", "custom", "--ports", "80,443,8000-8100", "--nmap-timeout", "90"]) == 2
    assert captured["nmap"] == {"profile": "custom", "ports": "80,443,8000-8100", "timeout": 90}


def test_nmap_scan_failure_is_failed(monkeypatch):
    class FakePortScanner:
        def scan(self, **_kwargs):
            raise OSError("controlled nmap command failure")

    monkeypatch.setitem(sys.modules, "nmap", types.SimpleNamespace(PortScanner=FakePortScanner))
    result = _scoped_nmap_scanner().run_scan()
    assert result.status is ExecutionStatus.FAILED
    assert "OSError" in result.message and "controlled nmap command failure" in result.message


def test_nmap_empty_result_completes_without_findings():
    scanner = _scoped_nmap_scanner()
    parsed = scanner.parse_results({"nmap": {"scanstats": {"uphosts": "0"}}, "scan": {}})
    assert parsed["hosts"] == []
    assert parsed["statistics"]["uphosts"] == "0"
    assert scanner.generate_findings(parsed) == []


def test_nmap_malformed_dictionary_result_is_failed(monkeypatch):
    class FakePortScanner:
        def scan(self, **_kwargs):
            return {"nmap": {}, "scan": ["not", "a", "host mapping"]}

    monkeypatch.setitem(sys.modules, "nmap", types.SimpleNamespace(PortScanner=FakePortScanner))
    result = _scoped_nmap_scanner().run_scan()
    assert result.status is ExecutionStatus.FAILED
    assert "malformed Nmap result" in result.message


def test_nmap_rejects_malformed_scan_metadata():
    scanner = _scoped_nmap_scanner()
    with pytest.raises(ValueError, match="scan information must be a mapping"):
        scanner.parse_results({"nmap": {"scaninfo": ["bad"]}, "scan": {}})


def test_nmap_rejects_out_of_scope_hosts_and_never_starts_out_of_scope_scan(monkeypatch):
    scanner = _scoped_nmap_scanner(scope=["192.0.2.0/24"])
    with pytest.raises(ValueError, match="outside requested target"):
        scanner.parse_results({"scan": {"192.0.2.104": {"status": {"state": "up"}}}})

    constructed = []
    class FakePortScanner:
        def __init__(self):
            constructed.append(True)

    monkeypatch.setitem(sys.modules, "nmap", types.SimpleNamespace(PortScanner=FakePortScanner))
    out_of_scope = _scoped_nmap_scanner("192.0.2.103", ["198.51.100.0/24"])
    result = out_of_scope.run_scan()
    assert result.status is ExecutionStatus.FAILED
    assert "scope" in result.message.lower()
    assert constructed == []


def test_nmap_missing_executable(monkeypatch):
    monkeypatch.setattr("treatmind_security_engine.scanners.network.shutil.which", lambda name: None)
    monkeypatch.setattr("treatmind_security_engine.scanners.network.importlib.util.find_spec", lambda name: object())
    ok, message = NmapScanner().check_dependencies()
    assert not ok and "Nmap executable" in message


def test_dpkt_parses_generated_capture(sample_pcap):
    scanner = DpktScanner(); scanner.initialize(CaptureTarget(str(sample_pcap), "pcap", [str(sample_pcap)]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert result.findings == []
    assert scanner.raw_results["packet_count"] == 1
    assert scanner.raw_results["protocol_counts"]["DNS"] == 1
    assert scanner.raw_results["top_sources"][0][0] == "192.0.2.1"


def test_scapy_parses_generated_capture(sample_pcap):
    scanner = ScapyScanner(); scanner.initialize(CaptureTarget(str(sample_pcap), "pcap", [str(sample_pcap)]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["packet_count"] == 1
    assert scanner.raw_results["protocol_counts"]["UDP"] == 1
    assert scanner.raw_results["sample_metadata"][0]["src"] == "192.0.2.1"


def test_pyshark_parses_mocked_capture_metadata(sample_pcap, monkeypatch):
    class Capture:
        def __init__(self, *args, **kwargs): assert kwargs["only_summaries"] is True
        def __iter__(self): return iter([types.SimpleNamespace(highest_layer="DNS", source="192.0.2.1", destination="192.0.2.2", number="1", length="70")])
        def close(self): self.closed = True
    module = types.ModuleType("pyshark"); module.FileCapture = Capture
    monkeypatch.setitem(sys.modules, "pyshark", module)
    scanner = PySharkScanner(); scanner.initialize(CaptureTarget(str(sample_pcap), "pcap", [str(sample_pcap)]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["protocol_counts"] == {"DNS": 1}


def test_netaddr_range_analysis_and_scope_block():
    pytest.importorskip("netaddr")
    scanner = NetworkAddressScanner(); scanner.initialize(NetworkTarget("192.0.2.0/24", "network", ["192.0.0.0/16"]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["broadcast"] == "192.0.2.255"
    scanner.initialize(NetworkTarget("198.51.100.0/24", "network", ["192.0.0.0/16"]))
    assert scanner.run_scan().status is ExecutionStatus.FAILED


def test_netifaces_mock_enumeration_and_dependency_status(monkeypatch):
    module = types.ModuleType("netifaces"); module.AF_INET = 2; module.AF_INET6 = 10
    module.interfaces = lambda: ["eth-test"]
    module.ifaddresses = lambda name: {2: [{"addr": "192.0.2.4", "netmask": "255.255.255.0"}], 10: [{"addr": "2001:db8::1/64", "netmask": "64"}]}
    module.gateways = lambda: {"default": [("192.0.2.1", "eth-test")]}
    monkeypatch.setitem(sys.modules, "netifaces", module)
    scanner = NetworkInterfaceScanner(); scanner.initialize(InterfaceTarget("*", "interface", ["*"]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert scanner.raw_results["interfaces"][0]["ipv4"][0]["address"] == "192.0.2.4"
    assert scanner.raw_results["gateways"]["default"] == [("192.0.2.1", "eth-test")]


def test_netifaces_missing_is_not_installed_in_orchestration(monkeypatch):
    find_spec = importlib.util.find_spec
    monkeypatch.setattr("treatmind_security_engine.scanners.network.importlib.util.find_spec",
                        lambda name: None if name == "netifaces" else find_spec(name))
    target = InterfaceTarget("*", "interface", ["*"])
    outcome = SecurityOrchestrator(register_network_plugins(PluginManager())).assess(target)
    assert len(outcome.executions) == 1
    assert outcome.executions[0].tool == "netifaces"
    assert outcome.executions[0].status is ExecutionStatus.NOT_INSTALLED
    assert "netifaces" in outcome.executions[0].message
    assert [name for name, _, error in register_network_plugins(PluginManager()).compatible_entries(target)
            if error is None] == ["netifaces"]


def test_netifaces_missing_direct_execution_fails_explicitly(monkeypatch):
    monkeypatch.setitem(sys.modules, "netifaces", None)
    scanner = NetworkInterfaceScanner()
    scanner.initialize(InterfaceTarget("*", "interface", ["*"]))
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.FAILED
    assert result.message.startswith("Interface enumeration failed: ModuleNotFoundError:")


def test_other_network_scanners_run_when_netifaces_is_missing(monkeypatch, tmp_path):
    pytest.importorskip("netaddr")
    find_spec = importlib.util.find_spec
    monkeypatch.setattr("treatmind_security_engine.scanners.network.importlib.util.find_spec",
                        lambda name: None if name == "netifaces" else find_spec(name))
    # Where Nmap is installed, this would otherwise start a real scan of the range.
    monkeypatch.setattr(NmapScanner, "check_dependencies", lambda self: (False, "Nmap disabled for this unit test."))
    target = NetworkTarget("192.0.2.0/24", "network", ["192.0.0.0/16"])
    outcome = SecurityOrchestrator(register_network_plugins(PluginManager()), **allowed(tmp_path, approvals=asks("netaddr.analyze_range"))).assess(target)
    by_tool = {execution.tool: execution for execution in outcome.executions}
    assert "netifaces" not in by_tool
    assert by_tool["netaddr"].status is ExecutionStatus.COMPLETED
    assert "nmap" in by_tool


def test_scapy_interface_requires_explicit_matching_capture_configuration():
    wildcard = InterfaceTarget("*", "interface", ["*"])
    manager = register_network_plugins(PluginManager())
    assert "scapy" not in [scanner.name for scanner in manager.compatible(wildcard)]
    scapy = ScapyScanner()
    scapy.initialize(wildcard)
    with pytest.raises(ValueError, match="explicit matching network_interface"):
        scapy.validate_target(wildcard)

    explicit = InterfaceTarget("eth-test", "interface", ["eth-test"], network_interface="eth-test")
    compatible = manager.compatible(explicit)
    assert {scanner.name for scanner in compatible} == {"scapy", "netifaces"}
    explicit_scapy = next(scanner for scanner in compatible if scanner.name == "scapy")
    explicit_scapy.initialize(explicit)
    explicit_scapy.validate_target(explicit)


def test_network_plugin_registration_and_interface_execution_counts():
    manager = register_network_plugins(PluginManager())
    assert len(manager.names()) == 6
    wildcard = InterfaceTarget("*", "interface", ["*"])
    wildcard_entries = manager.compatible_entries(wildcard)
    assert [name for name, _, _ in wildcard_entries] == ["netifaces"]

    explicit = InterfaceTarget("eth-test", "interface", ["eth-test"], network_interface="eth-test")
    explicit_entries = manager.compatible_entries(explicit)
    assert [name for name, _, _ in explicit_entries] == ["scapy", "netifaces"]


def test_pcap_invalid_file_and_target_compatibility(tmp_path):
    invalid = tmp_path / "bad.pcap"; invalid.write_bytes(b"invalid")
    scanner = DpktScanner(); scanner.initialize(CaptureTarget(str(invalid), "pcap", [str(invalid)]))
    assert scanner.run_scan().status is ExecutionStatus.FAILED
    with pytest.raises(ValueError): DpktScanner().validate_target(NetworkTarget("192.0.2.1", "network", ["192.0.2.1"]))


def test_network_plugin_registration_and_orchestration_scope(monkeypatch, tmp_path):
    pytest.importorskip("netaddr")

    monkeypatch.setattr(
        NmapScanner,
        "check_dependencies",
        lambda self: (False, "Nmap disabled for this unit test."),
    )

    manager = register_network_plugins(PluginManager())
    assert len(manager.names()) == 6

    target = NetworkTarget("192.0.2.0/24", "network", ["192.0.0.0/16"])
    outcome = SecurityOrchestrator(manager, **allowed(tmp_path, approvals=asks("netaddr.analyze_range"))).assess(target)

    assert {execution.tool for execution in outcome.executions} == {"nmap", "netaddr"}
    assert next(item for item in outcome.executions if item.tool == "netaddr").status is ExecutionStatus.COMPLETED
    assert next(item for item in outcome.executions if item.tool == "nmap").status is ExecutionStatus.NOT_INSTALLED