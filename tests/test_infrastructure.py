import json
import os
import subprocess
import sys
import types

import pytest

from _authorization import SharedCalls, needs_copied_process
from treatmind_security_engine.core import (
    ExecutionStatus, FindingCorrelator, FindingDeduplicator, FindingNormalizer, PluginManager, SecurityOrchestrator,
)
from treatmind_security_engine.scanners.infrastructure import DockerScanner, ImpacketScanner, LDAPScanner, register_infrastructure_plugins
from treatmind_security_engine.scanners.network import NmapScanner
from treatmind_security_engine.targets import DockerTarget, NetworkTarget, WindowsTarget


def test_impacket_smb_negotiation_parsing_and_cleanup(monkeypatch):
    pytest.importorskip("impacket")
    constants=__import__("impacket.smbconnection",fromlist=["SMBConnection"])
    class FakeSMB:
        def __init__(self,*args,**kwargs):assert kwargs["sess_port"]==445
        def getDialect(self):return constants.SMB2_DIALECT_21
        def isSigningRequired(self):return False
        def getServerName(self):return "LAB-SMB"
        def close(self):self.closed=True
    monkeypatch.setattr(constants,"SMBConnection",FakeSMB)
    scanner=ImpacketScanner();scanner.initialize(WindowsTarget("192.0.2.10","windows",["192.0.2.0/24"]))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert {f.title for f in result.findings}=={"SMB signing not required"}
    assert scanner.connection is None


def test_impacket_rejects_cidr_range_and_reports_network_error(monkeypatch):
    pytest.importorskip("impacket")
    scanner=ImpacketScanner();scanner.initialize(NetworkTarget("192.0.2.0/24","network",["192.0.2.0/24"]))
    assert scanner.run_scan().status is ExecutionStatus.FAILED
    module=__import__("impacket.smbconnection",fromlist=["SMBConnection"])
    monkeypatch.setattr(module,"SMBConnection",lambda *a,**k:(_ for _ in ()).throw(TimeoutError()))
    scanner=ImpacketScanner();scanner.initialize(NetworkTarget("192.0.2.10","network",["192.0.2.0/24"]))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.FAILED and "TimeoutError" in result.message


def test_smb_requires_explicit_service_authorization():
    pytest.importorskip("impacket")
    scanner=ImpacketScanner();scanner.initialize(NetworkTarget("192.0.2.10","network",["192.0.2.0/24"]))
    ok,message=scanner.check_dependencies()
    assert not ok and message.startswith("SKIP:")
    scanner.target.available_services.append("smb")
    assert scanner.check_dependencies()[0] is True


def test_ldap_root_dse_anonymous_tls_and_redaction(monkeypatch):
    captured={}
    class Tls:
        def __init__(self,**kwargs):captured["tls"]=kwargs
    class Server:
        def __init__(self,*args,**kwargs):captured["server"]=kwargs
    class Connection:
        def __init__(self,server,**kwargs):captured["connection"]=kwargs;self.response=[]
        def bind(self):return True
        def search(self,*args,**kwargs):
            self.response=[{"attributes":{"namingContexts":["DC=lab,DC=test"],"supportedLDAPVersion":["3"],"vendorName":"Example"}}]
            return True
        def unbind(self):pass
    fake=types.ModuleType("ldap3");fake.Tls=Tls;fake.Server=Server;fake.Connection=Connection;fake.NONE=0;fake.BASE=0
    monkeypatch.setitem(sys.modules,"ldap3",fake);monkeypatch.setenv("TREATMIND_LDAP_URL","ldaps://192.0.2.10:636");monkeypatch.setenv("TREATMIND_LDAP_ALLOW_ANONYMOUS","1")
    monkeypatch.delenv("TREATMIND_LDAP_USERNAME",raising=False);monkeypatch.delenv("TREATMIND_LDAP_PASSWORD",raising=False)
    scanner=LDAPScanner();scanner.initialize(NetworkTarget("192.0.2.10","network",["192.0.2.0/24"]))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert captured["tls"]["validate"]==__import__("ssl").CERT_REQUIRED
    assert result.findings[0].title=="Anonymous LDAP bind accepted"
    assert "DC=lab,DC=test" in scanner.raw_results["root_dse"]["namingContexts"]


def test_ldap_cleartext_warning_and_endpoint_scope(monkeypatch):
    monkeypatch.setenv("TREATMIND_LDAP_URL","ldap://192.0.2.10:389")
    scanner=LDAPScanner();scanner.initialize(NetworkTarget("192.0.2.10","network",["192.0.2.0/24"]))
    scanner.validate_target(scanner.target)
    assert scanner.generate_findings({"transport":"LDAP (cleartext)","port":389})[0].severity.value=="MEDIUM"
    scanner.url="ldap://198.51.100.8"
    with pytest.raises(ValueError):scanner.validate_target(scanner.target)


def test_ldap_missing_endpoint_requires_configuration_without_network(monkeypatch):
    monkeypatch.delenv("TREATMIND_LDAP_URL", raising=False)
    scanner=LDAPScanner();scanner.initialize(NetworkTarget("192.0.2.10","network",["192.0.2.0/24"]))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.REQUIRES_CONFIGURATION
    assert "TREATMIND_LDAP_URL" in result.message
    manager=PluginManager();manager.register(LDAPScanner)
    outcome=SecurityOrchestrator(manager).assess(NetworkTarget("192.0.2.10","network",["192.0.2.0/24"]))
    assert outcome.executions[0].status is ExecutionStatus.REQUIRES_CONFIGURATION


def test_ldap_configured_connection_failure_remains_failed(monkeypatch):
    class Server:
        def __init__(self,*_args,**_kwargs):pass
    class Connection:
        def __init__(self,*_args,**_kwargs):pass
        def open(self):return False
        def unbind(self):pass
    fake=types.ModuleType("ldap3");fake.Tls=lambda **_kwargs:None;fake.Server=Server;fake.Connection=Connection;fake.NONE=0
    monkeypatch.setitem(sys.modules,"ldap3",fake)
    monkeypatch.setenv("TREATMIND_LDAP_URL","ldap://192.0.2.10:389")
    monkeypatch.delenv("TREATMIND_LDAP_USERNAME",raising=False)
    monkeypatch.delenv("TREATMIND_LDAP_PASSWORD",raising=False)
    monkeypatch.delenv("TREATMIND_LDAP_ALLOW_ANONYMOUS",raising=False)
    scanner=LDAPScanner();scanner.initialize(NetworkTarget("192.0.2.10","network",["192.0.2.0/24"]))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.FAILED
    assert "ConnectionError" in result.message


@needs_copied_process
def test_impacket_explicit_authorization_and_scope_are_both_required(monkeypatch,tmp_path):
    pytest.importorskip("impacket")
    constants=__import__("impacket.smbconnection",fromlist=["SMBConnection"])
    calls=SharedCalls(tmp_path/"calls")
    class FakeSMB:
        def __init__(self,*_args,**_kwargs):calls.append("connected")
        def getDialect(self):return constants.SMB2_DIALECT_21
        def isSigningRequired(self):return True
        def getServerName(self):return "LAB"
        def close(self):pass
    monkeypatch.setattr(constants,"SMBConnection",FakeSMB)
    monkeypatch.setattr(ImpacketScanner,"_dependency",lambda self,_name:(True,""))
    manager=PluginManager();manager.register(ImpacketScanner)

    authorized=NetworkTarget("192.0.2.10","network",["192.0.2.0/24"])
    skipped=SecurityOrchestrator(manager).assess(authorized)
    assert skipped.executions[0].status is ExecutionStatus.SKIPPED
    assert calls==[]

    # This is the same target mutation performed by the CLI's --enable-smb flag.
    authorized.available_services.append("smb")
    completed=SecurityOrchestrator(manager).assess(authorized)
    assert completed.executions[0].status is ExecutionStatus.COMPLETED
    assert calls==["connected"]

    out_of_scope=NetworkTarget("192.0.2.10","network",["198.51.100.0/24"],available_services=["smb"])
    with pytest.raises(ValueError,match="scope"):
        SecurityOrchestrator(manager).assess(out_of_scope)
    assert calls==["connected"]


@needs_copied_process
def test_cli_enable_smb_runs_only_for_scoped_target(monkeypatch,capsys,tmp_path):
    pytest.importorskip("impacket")
    from treatmind_security_engine import cli
    constants=__import__("impacket.smbconnection",fromlist=["SMBConnection"])
    calls=SharedCalls(tmp_path/"calls")
    class FakeSMB:
        def __init__(self,*_args,**_kwargs):calls.append("connected")
        def getDialect(self):return constants.SMB2_DIALECT_21
        def isSigningRequired(self):return True
        def getServerName(self):return "LAB"
        def close(self):pass
    monkeypatch.setattr(constants,"SMBConnection",FakeSMB)
    monkeypatch.setattr(ImpacketScanner,"_dependency",lambda self,_name:(True,""))
    manager=PluginManager();manager.register(ImpacketScanner)
    monkeypatch.setattr(cli,"build_default_plugin_manager",lambda _registerers:manager)

    common=["--target","192.0.2.10","--type","network","--scope","192.0.2.0/24","--enable-smb"]
    assert cli.main(common)==0
    assert calls==["connected"]
    capsys.readouterr()

    with pytest.raises(SystemExit) as error:
        cli.main(["--target","192.0.2.10","--type","network","--scope","198.51.100.0/24","--enable-smb"])
    assert error.value.code==2
    assert calls==["connected"]


def docker_fixture():
    return [{"Id":"container-123","Image":"sha256:image","Name":"/lab-app","State":{"Status":"running"},"Config":{"Image":"lab/app:latest","User":"","Env":["PASSWORD=do-not-print"]},"HostConfig":{"Privileged":True,"CapAdd":["NET_ADMIN"],"NetworkMode":"host","RestartPolicy":{"Name":"always"}},"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]},"Networks":{"bridge":{}}},"Mounts":[{"Type":"bind","Source":"C:/Users/private/.docker/run/docker.sock","Destination":"/var/run/docker.sock","RW":True}]}]


def test_docker_container_image_inspection_redacts_sensitive_data(monkeypatch):
    scanner=DockerScanner();scanner.initialize(DockerTarget("lab-app","docker",["lab-app"]))
    monkeypatch.setattr("treatmind_security_engine.scanners.infrastructure.shutil.which",lambda _:"docker")
    outputs={("info","--format","{{json .}}"):{"ServerVersion":"27.0","OperatingSystem":"Docker Desktop","Architecture":"x86_64","Driver":"overlay2","SecurityOptions":["name=seccomp"]},("inspect","lab-app"):docker_fixture(),("image","inspect","sha256:image"):[{"Id":"sha256:image","RepoTags":["lab/app:latest"],"Created":"2024-01-01","Architecture":"amd64","Os":"linux"}]}
    monkeypatch.setattr(scanner,"_json",lambda args:outputs[tuple(args)])
    monkeypatch.setattr(scanner,"_run",lambda args:types.SimpleNamespace(returncode=0,stdout='{"CreatedAt":"today","Size":"20MB"}\n',stderr=""))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED
    assert {f.title for f in result.findings}>={"Privileged container","Container runs as root","Sensitive host mount detected","Host network mode enabled"}
    assert "PASSWORD=do-not-print" not in str(scanner.raw_results)
    assert "C:/Users/private" not in str(scanner.raw_results)
    assert scanner.raw_results["image"]["history"][0]["size"]=="20MB"


def test_docker_missing_daemon_and_remote_endpoint_scope(monkeypatch):
    scanner=DockerScanner();scanner.initialize(DockerTarget("lab-app","docker",["lab-app"]))
    monkeypatch.setattr("treatmind_security_engine.scanners.infrastructure.shutil.which",lambda _:"docker")
    monkeypatch.setattr(scanner,"_json",lambda args:(_ for _ in ()).throw(RuntimeError("daemon unavailable")))
    assert scanner.run_scan().status is ExecutionStatus.FAILED
    monkeypatch.setenv("DOCKER_HOST","tcp://docker.remote.test:2376")
    assert scanner.check_dependencies()[0] is False
    scanner.target.authorized_scope.append("docker.remote.test")
    assert scanner.check_dependencies()[0] is True


def test_infrastructure_plugin_registration_and_target_filtering():
    manager=register_infrastructure_plugins(PluginManager())
    assert len(manager.names())==3
    assert {x.name for x in manager.compatible(NetworkTarget("192.0.2.1","network",["192.0.2.1"]))}=={"impacket","ldap3"}
    assert {x.name for x in manager.compatible(DockerTarget("lab-app","docker",["lab-app"]))}=={"docker"}


def test_infrastructure_scope_rejected_before_network_operation():
    scanner=ImpacketScanner();scanner.initialize(NetworkTarget("192.0.2.10","network",["198.51.100.0/24"]))
    result=scanner.run_scan()
    assert result.status is ExecutionStatus.FAILED and "scope" in result.message.lower()


def test_ldap_reachability_check_works_with_the_real_library(monkeypatch):
    """ldap3 returns None from a successful open(); the check once took that for a failure."""
    pytest.importorskip("ldap3")
    import socket
    listener=socket.create_server(("127.0.0.1",0))
    monkeypatch.setenv("TREATMIND_LDAP_URL",f"ldap://127.0.0.1:{listener.getsockname()[1]}")
    for name in ("TREATMIND_LDAP_USERNAME","TREATMIND_LDAP_PASSWORD","TREATMIND_LDAP_ALLOW_ANONYMOUS"):monkeypatch.delenv(name,raising=False)
    try:
        scanner=LDAPScanner();scanner.initialize(NetworkTarget("127.0.0.1","network",["127.0.0.1"]))
        assert scanner.run_scan().status is ExecutionStatus.COMPLETED
    finally:listener.close()
    scanner=LDAPScanner(timeout=1);scanner.initialize(NetworkTarget("127.0.0.1","network",["127.0.0.1"]))
    assert scanner.run_scan().status is ExecutionStatus.FAILED


def _run_smb(monkeypatch, host="192.0.2.10", dialect=0x311, signing=False, **options):
    """Run the real Impacket scanner; only the network connection is replaced. Returns its result and the connection used."""
    used = {}

    class Connection:
        def __init__(self, name, address, sess_port, timeout): used.update(host=address, port=sess_port)
        def getDialect(self): return dialect
        def isSigningRequired(self): return signing
        def getServerName(self): return "LAB-SMB"
        def close(self): pass

    module = types.SimpleNamespace(SMBConnection=Connection, SMB_DIALECT="NT LM 0.12",
                                   SMB2_DIALECT_002=0x202, SMB2_DIALECT_21=0x210)
    monkeypatch.setitem(sys.modules, "impacket", types.ModuleType("impacket"))
    monkeypatch.setitem(sys.modules, "impacket.smbconnection", module)
    scanner = ImpacketScanner(**options)
    scanner.initialize(NetworkTarget(host, "network", ["192.0.2.0/24"], target_id="lab"))
    return scanner.run_scan(), used


def _run_nmap(monkeypatch, host="192.0.2.10", ports=None):
    """Run the real Nmap scanner; only the program is replaced."""
    answer = {"nmap": {}, "scan": {host: {"status": {"state": "up"}, "tcp": ports or {445: {"state": "open"}}}}}
    monkeypatch.setitem(sys.modules, "nmap", types.SimpleNamespace(
        PortScanner=lambda: types.SimpleNamespace(scan=lambda **_: answer)))
    scanner = NmapScanner()
    scanner.initialize(NetworkTarget(host, "network", ["192.0.2.0/24"], target_id="lab"))
    return scanner.run_scan()


def _links(*executions):
    assert all(item.status is ExecutionStatus.COMPLETED and item.findings for item in executions)
    return FindingCorrelator().correlate(FindingDeduplicator().deduplicate(FindingNormalizer().normalize(list(executions))))


def test_smb_findings_record_the_host_and_port_that_were_used(monkeypatch):
    monkeypatch.delenv("TREATMIND_SMB_PORT", raising=False)
    for options, port in (({}, 445), ({"port": 1445}, 1445)):
        result, used = _run_smb(monkeypatch, dialect="NT LM 0.12", **options)
        assert used == {"host": "192.0.2.10", "port": port}
        assert [item.evidence for item in result.findings] == [
            {**used, "dialect": "SMB1"}, {**used, "signing_required": False}]


def test_nmap_and_smb_findings_for_the_same_host_and_port_are_linked(monkeypatch):
    monkeypatch.delenv("TREATMIND_SMB_PORT", raising=False)
    nmap = _run_nmap(monkeypatch, ports={22: {"state": "open"}, 445: {"state": "open", "name": "microsoft-ds"}})
    link, = _links(nmap, _run_smb(monkeypatch)[0])
    assert link.relationship_type == "exposed_service_and_infrastructure_configuration"
    assert link.scanners_involved == ["impacket", "nmap"]
    assert link.evidence_support == [{"field": "host", "value": "192.0.2.10"}, {"field": "port", "value": 445}]


def test_nmap_and_smb_findings_for_different_hosts_are_not_linked(monkeypatch):
    # Both targets have the same target ID here, so only the host can tell them apart.
    assert _links(_run_nmap(monkeypatch, host="192.0.2.11"), _run_smb(monkeypatch, port=445)[0]) == []


@pytest.mark.parametrize("ports", [
    {139: {"state": "open"}},
    {22: {"state": "open"}, 445: {"state": "closed"}},
])
def test_nmap_and_smb_findings_for_different_ports_are_not_linked(monkeypatch, ports):
    assert _links(_run_nmap(monkeypatch, ports=ports), _run_smb(monkeypatch, port=445)[0]) == []


def test_custom_smb_port_is_linked_only_to_the_same_port(monkeypatch):
    monkeypatch.setenv("TREATMIND_SMB_PORT", "1445")
    smb, used = _run_smb(monkeypatch)
    assert used["port"] == 1445
    link, = _links(_run_nmap(monkeypatch, ports={1445: {"state": "open"}}), smb)
    assert {"field": "port", "value": 1445} in link.evidence_support
    assert _links(_run_nmap(monkeypatch, ports={445: {"state": "open"}}), smb) == []
