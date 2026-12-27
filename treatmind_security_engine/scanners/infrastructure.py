"""Read-only SMB, LDAP and Docker infrastructure assessment plugins."""
from __future__ import annotations

import importlib.util
import ipaddress
import json
import os
import shutil
import ssl
import subprocess
import time
from urllib.parse import urlparse

from ..core.base_scanner import BaseScanner
from ..core.execution_monitor import run_program
from ..core.result import ExecutionStatus, Finding, Severity, ToolExecution
from ..core.tool_environment import for_program_of
from ..targets import DockerTarget, NetworkTarget


class InfrastructureScanner(BaseScanner):
    def _dependency(self, package):
        try: ok = importlib.util.find_spec(package) is not None
        except (ImportError, ValueError): ok = False
        return ok, f"Install Python dependency '{package}'."
    def _start(self): self._started = time.perf_counter()
    def _elapsed(self): return round(time.perf_counter()-self._started, 4)
    def _finding(self,title,description,evidence,severity=Severity.INFORMATIONAL,classification="observation"):
        return Finding(title,description,self.target.target_id,self.name,severity,evidence=evidence,recommendation="Review this configuration with the infrastructure owner.",confidence=0.9,classification=classification)
    def parse_results(self,raw):return raw
    def generate_findings(self,parsed):return []


def _network_host(target):
    try:
        net=ipaddress.ip_network(target.identifier,strict=False)
        if net.num_addresses != 1: raise ValueError("Infrastructure protocol target must be one host, not a CIDR range")
        return str(net.network_address)
    except ValueError:
        try:return str(ipaddress.ip_address(target.identifier))
        except ValueError as exc:raise ValueError("Infrastructure target must be a valid IP address") from exc


class ImpacketScanner(InfrastructureScanner):
    name="impacket"
    supported_target_types={"network","windows"}
    def __init__(self,timeout=5,port=None):self.timeout=max(1,min(int(timeout),20));self.port=int(port or os.getenv("TREATMIND_SMB_PORT","445"));self.connection=None
    def validate_target(self,target):
        super().validate_target(target)
        host=_network_host(target)
        if not 1<=self.port<=65535:raise ValueError("SMB port must be between 1 and 65535")
        self.host=host
    def check_dependencies(self):
        if "smb" not in {str(x).casefold() for x in getattr(self.target,"available_services",[])}:
            return False,"SKIP: SMB assessment requires explicit smb authorization in target.available_services or the --enable-smb CLI option."
        return self._dependency("impacket")
    def run_scan(self):
        self._start()
        try:
            self.validate_target(self.target)
            from impacket.smbconnection import SMBConnection, SMB_DIALECT, SMB2_DIALECT_002, SMB2_DIALECT_21
            # Constructing SMBConnection performs a protocol negotiation. No login or share access is attempted.
            self.connection=SMBConnection(self.host,self.host,sess_port=self.port,timeout=self.timeout)
            dialect=self.connection.getDialect()
            names={SMB_DIALECT:"SMB1",SMB2_DIALECT_002:"SMB2.0",SMB2_DIALECT_21:"SMB2.1"}
            dialect_name=names.get(dialect,"SMB3.x" if isinstance(dialect,int) and dialect>=0x300 else str(dialect))
            signing=bool(self.connection.isSigningRequired()) if hasattr(self.connection,"isSigningRequired") else None
            server_name=self.connection.getServerName() if hasattr(self.connection,"getServerName") else None
            data={"host":self.host,"port":self.port,"dialect":dialect_name,"signing_required":signing,"server_name":server_name,"authenticated":False}
            self.raw_results=data
            parsed=self.parse_results(data);findings=self.generate_findings(parsed)
            return ToolExecution(self.name,ExecutionStatus.COMPLETED,"SMB negotiation completed without authentication.",findings,self._elapsed())
        except Exception as exc:
            msg=type(exc).__name__
            return ToolExecution(self.name,ExecutionStatus.FAILED,f"SMB negotiation failed: {msg}: {str(exc)[:140]}",duration_seconds=self._elapsed())
        finally:self.cleanup()
    def parse_results(self,raw):return dict(raw)
    def generate_findings(self,parsed):
        out=[]
        endpoint={"host":parsed["host"],"port":parsed["port"]}
        if parsed.get("dialect")=="SMB1":out.append(self._finding("Legacy SMB dialect negotiated","The server negotiated SMB1, which lacks protections available in modern SMB dialects.",{**endpoint,"dialect":"SMB1"},Severity.HIGH,"configuration_warning"))
        if parsed.get("signing_required") is False:out.append(self._finding("SMB signing not required","SMB signing was not required by the server negotiation.",{**endpoint,"signing_required":False},Severity.MEDIUM,"configuration_warning"))
        return out
    def cleanup(self):
        if self.connection:
            try:self.connection.close()
            except Exception:pass
            self.connection=None


class LDAPScanner(InfrastructureScanner):
    name="ldap3"
    supported_target_types={"network","windows"}
    def __init__(self,timeout=5,url=None):self.timeout=max(1,min(int(timeout),30));self.url=url or os.getenv("TREATMIND_LDAP_URL");self.connection=None
    def validate_target(self,target):
        super().validate_target(target)
        self.target_host=_network_host(target)
        if not self.url:return
        parsed=urlparse(self.url)
        if parsed.scheme not in {"ldap","ldaps"} or not parsed.hostname:raise ValueError("LDAP URL must use ldap:// or ldaps://")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:raise ValueError("LDAP URL must not include credentials, query or fragment")
        try:
            allowed=ipaddress.ip_address(parsed.hostname) in ipaddress.ip_network(self.target.identifier,strict=False)
        except ValueError:allowed=parsed.hostname.casefold()==self.target_host.casefold()
        if not allowed:raise ValueError("LDAP endpoint host does not match the authorized target")
        self.host=parsed.hostname;self.port=parsed.port or (636 if parsed.scheme=="ldaps" else 389);self.use_ssl=parsed.scheme=="ldaps"
    def check_dependencies(self):
        if not self.url:return False,"CONFIG: Set TREATMIND_LDAP_URL to an explicitly authorized LDAP endpoint."
        ok,msg=self._dependency("ldap3")
        if not ok:return ok,msg
        return True,""
    def run_scan(self):
        self._start()
        try:
            self.validate_target(self.target)
            if not self.url:
                return ToolExecution(self.name,ExecutionStatus.REQUIRES_CONFIGURATION,
                                     "Set TREATMIND_LDAP_URL to an explicitly authorized LDAP endpoint.",
                                     duration_seconds=self._elapsed())
            import ldap3
            tls=ldap3.Tls(validate=ssl.CERT_REQUIRED) if self.use_ssl else None
            server=ldap3.Server(self.host,port=self.port,use_ssl=self.use_ssl,tls=tls,connect_timeout=self.timeout,get_info=ldap3.NONE)
            username=os.getenv("TREATMIND_LDAP_USERNAME");password=os.getenv("TREATMIND_LDAP_PASSWORD")
            anonymous_allowed=os.getenv("TREATMIND_LDAP_ALLOW_ANONYMOUS","0")=="1"
            if not (username and password) and not anonymous_allowed:
                conn=ldap3.Connection(server,receive_timeout=self.timeout,auto_bind=False,raise_exceptions=False)
                self.connection=conn
                # ldap3 returns None from a successful open() and raises when it cannot connect.
                if conn.open() is False or getattr(conn,"closed",False):raise ConnectionError("LDAP TCP connection failed")
                data={"host":self.host,"port":self.port,"transport":"LDAPS" if self.use_ssl else "LDAP (cleartext)","tls_verified":self.use_ssl,"bound":False,"anonymous_bind_tested":False,"root_dse":{}}
            else:
                conn=ldap3.Connection(server,user=username,password=password,receive_timeout=self.timeout,auto_bind=False,raise_exceptions=False)
                if not conn.bind():raise PermissionError("LDAP bind was rejected")
                self.connection=conn
                info={}
                if conn.search("","(objectClass=*)",search_scope=ldap3.BASE,attributes=["namingContexts","supportedLDAPVersion","supportedCapabilities","supportedControl","supportedExtension","vendorName","vendorVersion"]):
                    if conn.response and conn.response[0].get("attributes"):info=conn.response[0]["attributes"]
                safe={key: value for key,value in info.items() if key in {"namingContexts","supportedLDAPVersion","supportedCapabilities","supportedControl","supportedExtension","vendorName","vendorVersion"}}
                data={"host":self.host,"port":self.port,"transport":"LDAPS" if self.use_ssl else "LDAP (cleartext)","tls_verified":self.use_ssl,"bound":True,"anonymous_bind_tested":not bool(username),"root_dse":safe}
            self.raw_results=data
            findings=self.generate_findings(data)
            return ToolExecution(self.name,ExecutionStatus.COMPLETED,"LDAP connectivity and permitted metadata inspection completed.",findings,self._elapsed())
        except PermissionError as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,str(exc),duration_seconds=self._elapsed())
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"LDAP assessment failed: {type(exc).__name__}",duration_seconds=self._elapsed())
        finally:self.cleanup()
    def parse_results(self,raw):return raw
    def generate_findings(self,parsed):
        findings=[]
        if parsed.get("transport")=="LDAP (cleartext)":findings.append(self._finding("LDAP connection is not TLS protected","LDAP data is being transported without LDAPS; prefer TLS-protected LDAP.",{"transport":"LDAP","port":parsed.get("port")},Severity.MEDIUM,"configuration_warning"))
        if parsed.get("anonymous_bind_tested") and parsed.get("bound"):
            findings.append(self._finding("Anonymous LDAP bind accepted","An explicitly authorized anonymous bind succeeded.",{"anonymous_bind_accepted":True,"root_dse_attributes":sorted(parsed.get("root_dse",{}))},Severity.LOW,"potential_risk"))
        return findings
    def cleanup(self):
        if self.connection:
            try:self.connection.unbind()
            except Exception:pass
            self.connection=None


class DockerScanner(InfrastructureScanner):
    name="docker"
    supported_target_types={"docker"}
    sensitive_mounts={"/","/etc","/var/run/docker.sock","/run/docker.sock","/root","/home"}
    def __init__(self,timeout=10):self.timeout=max(1,min(int(timeout),60))
    def validate_target(self,target):super().validate_target(target);target.validate()
    def check_dependencies(self):
        if not shutil.which("docker"):return False,"Docker CLI was not found on PATH."
        endpoint=os.getenv("DOCKER_HOST","")
        if not endpoint:
            try:
                context=self._run(["context","inspect"])
                if context.returncode==0:
                    parsed=json.loads(context.stdout)
                    endpoint=parsed[0].get("Endpoints",{}).get("docker",{}).get("Host","")
            except Exception:pass
        if endpoint.startswith(("tcp://","http://","https://","ssh://")):
            host=urlparse(endpoint.replace("tcp://","http://",1)).hostname or ""
            allowed={x.casefold() for x in getattr(getattr(self,"target",None),"authorized_scope",[])}
            if host not in {"localhost","127.0.0.1","::1"} and host.casefold() not in allowed:return False,"CONFIG: Remote Docker endpoint host must be explicitly included in authorized scope."
        return True,""
    def _run(self,args):
        return run_program(["docker",*args],timeout=self.timeout,env=for_program_of(self),shown=lambda _line:False)
    def _json(self,args):
        result=self._run(args)
        if result.returncode!=0:raise RuntimeError("Docker CLI command failed")
        return json.loads(result.stdout)
    def run_scan(self):
        self._start()
        try:
            self.validate_target(self.target)
            info=self._json(["info","--format","{{json .}}"])
            containers=self._json(["inspect",self.target.identifier])
            container=containers[0] if isinstance(containers,list) else containers
            image_id=container.get("Image")
            image_data={}
            if image_id:image_data=self._json(["image","inspect",image_id])[0]
            history=[]
            if image_id:
                history_result=self._run(["image","history","--format","{{json .}}",image_id])
                if history_result.returncode==0:
                    for line in history_result.stdout.splitlines()[:50]:
                        try:
                            entry=json.loads(line)
                            history.append({"created_at":entry.get("CreatedAt"),"size":entry.get("Size")})
                        except json.JSONDecodeError:continue
            cfg=container.get("Config") or {};host_cfg=container.get("HostConfig") or {};net_settings=container.get("NetworkSettings") or {}
            mounts=[]
            for item in container.get("Mounts",[]):
                source=str(item.get("Source",""));destination=str(item.get("Destination",""))
                mounts.append({"type":item.get("Type"),"destination":destination,"read_write":item.get("RW"),"sensitive_host_path":destination in self.sensitive_mounts or source.replace("\\","/").endswith(("/docker.sock","/var/run/docker.sock"))})
            data={"daemon":{"server_version":info.get("ServerVersion"),"os":info.get("OperatingSystem"),"architecture":info.get("Architecture"),"driver":info.get("Driver"),"security_options":info.get("SecurityOptions",[])},"container":{"id":container.get("Id"),"name":container.get("Name","/"+self.target.identifier).lstrip("/"),"status":(container.get("State") or {}).get("Status"),"image_id":image_id,"image_name":cfg.get("Image"),"running_as":cfg.get("User") or "root (default)","privileged":bool(host_cfg.get("Privileged")),"cap_add":host_cfg.get("CapAdd") or [],"network_mode":host_cfg.get("NetworkMode"),"restart_policy":(host_cfg.get("RestartPolicy") or {}).get("Name"),"ports":net_settings.get("Ports") or {},"networks":sorted((net_settings.get("Networks") or {}).keys()),"mounts":mounts},"image":{"id":image_data.get("Id"),"tags":image_data.get("RepoTags") or [],"created":image_data.get("Created"),"architecture":image_data.get("Architecture"),"os":image_data.get("Os"),"history":history}}
            self.raw_results=data
            findings=self.generate_findings(data)
            return ToolExecution(self.name,ExecutionStatus.COMPLETED,"Read-only Docker daemon, container, and image inspection completed.",findings,self._elapsed())
        except subprocess.TimeoutExpired:return ToolExecution(self.name,ExecutionStatus.FAILED,"Docker inspection timed out.",duration_seconds=self._elapsed())
        except Exception as exc:return ToolExecution(self.name,ExecutionStatus.FAILED,f"Docker inspection failed: {type(exc).__name__}",duration_seconds=self._elapsed())
    def parse_results(self,raw):return raw
    def generate_findings(self,parsed):
        c=parsed.get("container",{});findings=[]
        if c.get("privileged"):findings.append(self._finding("Privileged container","Container runs with privileged host access.",{"privileged":True},Severity.HIGH,"configuration_warning"))
        if str(c.get("running_as","root (default)")).lower() in {"","root","0","0:0","root (default)"}:findings.append(self._finding("Container runs as root","Container configuration indicates a root user or defaults to root.",{"running_as":c.get("running_as")},Severity.MEDIUM,"configuration_warning"))
        sensitive=[m for m in c.get("mounts",[]) if m.get("sensitive_host_path")]
        if sensitive:findings.append(self._finding("Sensitive host mount detected","Container mount metadata references a sensitive host path or Docker socket.",{"mounts":sensitive},Severity.HIGH,"potential_risk"))
        if c.get("cap_add"):findings.append(self._finding("Additional container capabilities configured","Container has explicitly added Linux capabilities.",{"capabilities":c["cap_add"]},Severity.MEDIUM,"configuration_warning"))
        if c.get("network_mode")=="host":findings.append(self._finding("Host network mode enabled","Container shares the host network namespace.",{"network_mode":"host"},Severity.MEDIUM,"configuration_warning"))
        published=[]
        for container_port,bindings in (c.get("ports") or {}).items():
            for binding in bindings or []:
                if binding.get("HostIp") in {"0.0.0.0","::",""}:published.append({"container_port":container_port,"host_port":binding.get("HostPort"),"host_ip":binding.get("HostIp")})
        if published:findings.append(self._finding("Container ports published on all interfaces","One or more container ports are bound to all host network interfaces.",{"bindings":published},Severity.LOW,"configuration_warning"))
        return findings


INFRASTRUCTURE_SCANNERS=(ImpacketScanner,LDAPScanner,DockerScanner)
def register_infrastructure_plugins(plugin_manager):
    for scanner in INFRASTRUCTURE_SCANNERS:plugin_manager.register(scanner)
    return plugin_manager
