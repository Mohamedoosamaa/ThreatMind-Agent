"""Scope-aware network assessment and offline capture analysis adapters."""
from __future__ import annotations

import importlib.util
import ipaddress
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ..core.base_scanner import BaseScanner
from ..core.execution_monitor import note, run_program
from ..core.result import ExecutionStatus, Finding, FindingKind, Severity, ToolExecution
from ..core.scope_manager import ScopeManager
from ..core.tool_environment import for_program_of
from ..targets import CaptureTarget, IPAddressTarget, InterfaceTarget, NetworkTarget
from .nmap_checks import CHECKS_BY_SCRIPT, KNOWN_VERSIONS, WEAKNESSES, Weakness, script_database, usable_checks
from .nmap_output import read_extras


class NetworkScanner(BaseScanner):
    def _dependency(self, package):
        try: present = importlib.util.find_spec(package) is not None
        except (ImportError, ValueError): present = False
        return present, f"Install the Python dependency '{package}'."

    def _start(self): self._started = time.perf_counter()
    def _elapsed(self): return round(time.perf_counter() - self._started, 4)
    def _finding(self, title, description, evidence, severity=Severity.INFORMATIONAL, classification="observation"):
        return Finding(title, description, self.target.target_id, self.name, severity,
                       evidence=evidence, recommendation="Review the observed data against the system's approved configuration.",
                       confidence=0.9, classification=classification)
    def _complete(self, data, message=""):
        self.raw_results = data
        parsed = self.parse_results(data)
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, message, self.generate_findings(parsed), self._elapsed())


# One probe with -T2 takes 0.4 s because of its pause; on Windows, a closed port took about twice as long (measured: 100 ports in 85 s).
POLITE_SECONDS_PER_PORT = 0.9
MAXIMUM_POLITE_PORTS = 1000
MAXIMUM_PROCESS_SECONDS = 1800


class NmapScanner(NetworkScanner):
    """Nmap in one or more stages. Every stage is one start of the program with a fixed list of arguments.

    Only the profile ``vulnerability`` runs scripts: first it looks for open ports, then it asks these ports for versions and
    lets the reviewed checks of ``nmap_checks`` look at them.
    """
    name = "nmap"
    supported_target_types = {"network", "ip"}
    profiles = {
        "discovery": "-sn -T2",
        "safe": "-sT -sV -T2 --top-ports 100",
        # Without version detection, which sends requests of its own to open ports.
        "connect": "-sT -T2 --top-ports 100",
        # Explicit opt-in to all TCP ports. No scripts, UDP scan, or evasion options. With -T2, all ports would take more than seven hours.
        "full_safe": "-sT -sV -T3 -p-",
        "custom": "-sT -sV -T2",
        "vulnerability": "-sT -T3 --top-ports 100",
    }
    PORT_SELECTION = {"discovery": "host discovery only", "safe": "top 100 TCP ports", "connect": "top 100 TCP ports", "full_safe": "TCP ports 1-65535",
                      "vulnerability": "top 100 TCP ports"}
    OPEN_PORTS = "<open ports of stage 1>"

    def __init__(self, profile=None, ports=None, timeout=None, host_timeout=None, max_hosts=None):
        self.profile = profile if profile is not None else os.getenv("TREATMIND_NMAP_PROFILE", "safe")
        self.ports = ports if ports is not None else os.getenv("TREATMIND_NMAP_PORTS")
        self.timeout = self._env_int(timeout, "TREATMIND_NMAP_TIMEOUT", None)
        self.host_timeout = self._env_int(host_timeout, "TREATMIND_NMAP_HOST_TIMEOUT", None)
        self.max_hosts = self._env_int(max_hosts, "TREATMIND_NMAP_MAX_HOSTS", 256)

    @staticmethod
    def _env_int(value, name, default):
        raw = value if value is not None else os.getenv(name)
        if raw is None or raw == "":
            return default
        try:
            return int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{name} must be an integer") from exc

    @staticmethod
    def normalize_ports(value):
        """Validate and canonicalize a comma-separated TCP port/range list."""
        if not isinstance(value, str) or not value.strip():
            raise ValueError("custom Nmap profile requires a non-empty --ports list")
        intervals = []
        for part in value.split(","):
            item = part.strip()
            match = re.fullmatch(r"(\d+)(?:-(\d+))?", item)
            if not match:
                raise ValueError(f"invalid Nmap port expression: {item!r}")
            start = int(match.group(1))
            end = int(match.group(2) or start)
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ValueError("Nmap ports must be between 1 and 65535")
            if end < start:
                raise ValueError(f"Nmap port range ends before it starts: {item!r}")
            intervals.append((start, end))
        intervals.sort()
        merged = []
        for start, end in intervals:
            if merged and start <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return ",".join(str(start) if start == end else f"{start}-{end}" for start, end in merged)

    def initialize(self, target):
        super().initialize(target)
        options = getattr(target, "scanner_options", {}).get("nmap", {})
        if not isinstance(options, Mapping):
            raise ValueError("target scanner_options['nmap'] must be a mapping")
        if "profile" in options:
            self.profile = options["profile"]
        if "ports" in options:
            self.ports = options["ports"]
        if "timeout" in options:
            self.timeout = self._env_int(options["timeout"], "Nmap process timeout", None)
        if "host_timeout" in options:
            self.host_timeout = self._env_int(options["host_timeout"], "Nmap host timeout", None)

    def _port_count(self):
        return sum(end - start + 1 for start, end in
                   (tuple(map(int, item.split("-"))) if "-" in item else (int(item), int(item))
                    for item in self.normalize_ports(self.ports).split(",")))

    def own_time_limit(self):
        return float(self._timeouts()[0])

    def _host_count(self):
        try:
            return min(ipaddress.ip_network(self.target.identifier, strict=False).num_addresses, self.max_hosts) if hasattr(self, "target") else 1
        except ValueError:
            return 1

    def _timing(self):
        """Above some hundred ports, the pause of -T2 alone takes longer than a scan may run at all."""
        return "-T3" if self.profile == "custom" and self._port_count() > MAXIMUM_POLITE_PORTS else None

    def _timeouts(self):
        """(whole run, one host) in seconds. The whole run includes every stage; ``--host-timeout`` is Nmap's own limit for a host.

        The values follow from measurements: 100 ports took 41 s on Linux and 85 s on Windows, with version detection 99 s on Linux.
        """
        additional_hosts = max(0, self._host_count() - 1)
        if self.profile == "custom":
            count = self._port_count()
            host_default = int(330 + (count * POLITE_SECONDS_PER_PORT if count <= MAXIMUM_POLITE_PORTS else 900))
            process_default = host_default + 30 + additional_hosts * 20
        else:
            host_default, per_host = {"discovery": (30, 1), "safe": (300, 20), "connect": (180, 20), "full_safe": (1500, 30), "vulnerability": (600, 60)}[self.profile]
            process_default = {"discovery": 60, "vulnerability": 900}.get(self.profile, host_default + 30) + additional_hosts * per_host
        process_timeout = self.timeout if self.timeout is not None else min(MAXIMUM_PROCESS_SECONDS, process_default)
        host_timeout = self.host_timeout if self.host_timeout is not None else min(host_default, process_timeout)
        if not 1 <= process_timeout <= MAXIMUM_PROCESS_SECONDS:
            raise ValueError("Nmap process timeout must be between 1 and 1800 seconds")
        if not 1 <= host_timeout <= MAXIMUM_PROCESS_SECONDS:
            raise ValueError("Nmap host timeout must be between 1 and 1800 seconds")
        if host_timeout > process_timeout:
            raise ValueError("Nmap host timeout cannot exceed the process timeout")
        return process_timeout, host_timeout

    def scan_configuration(self):
        if self.profile not in self.profiles:
            raise ValueError("profile must be 'discovery', 'safe', 'connect', 'full_safe', 'custom', or 'vulnerability'")
        base = self.profiles[self.profile]
        if self.profile == "custom" or (self.profile == "vulnerability" and self.ports not in (None, "")):
            selection = self.normalize_ports(self.ports)
            base = base.replace(" --top-ports 100", "")
            arguments = f"{base.replace('-T2', self._timing() or '-T2')} -p {selection}"
        else:
            if self.ports not in (None, ""):
                raise ValueError("--ports can only be used with --nmap-profile custom or vulnerability")
            arguments, selection = base, self.PORT_SELECTION[self.profile]
        process_timeout, host_timeout = self._timeouts()
        configuration = {"profile": self.profile, "port_selection": selection, "arguments": arguments, "target_host_count": self._host_count(),
                         "process_timeout_seconds": process_timeout, "host_timeout_seconds": host_timeout}
        if self.profile == "vulnerability":
            checks, refused = self._checks()
            configuration.update(scripts=[item.script for item in checks], unavailable_scripts=refused)
        return configuration

    @staticmethod
    def _checks():
        program = shutil.which("nmap")
        return usable_checks(script_database(program) if program else None)

    def planned_stages(self):
        """(name, arguments) of every start of Nmap, for the question before the run and for the run itself."""
        configuration = self.scan_configuration()
        limit = f"--host-timeout {configuration['host_timeout_seconds']}s"
        stages = []
        if self.profile == "vulnerability":
            if self._host_count() > 1:
                stages.append(("Find hosts", f"-n -sn -T3 {limit}"))
            stages.append(("Find open ports", f"-n {configuration['arguments']} {limit}"))
            if configuration["scripts"]:
                stages.append(("Detect versions and check for vulnerabilities",
                               f"-n -Pn -sT -sV -T3 -p {self.OPEN_PORTS} --script {','.join(configuration['scripts'])} {limit}"))
        else:
            stages.append(("Scan", f"-n {configuration['arguments']} {limit}"))
        return stages

    def validate_target(self, target):
        super().validate_target(target)
        target.validate()  # recheck scope immediately before scan
        network = ipaddress.ip_network(target.identifier, strict=False)
        if network.num_addresses > self.max_hosts:
            raise ValueError(f"network exceeds configured host cap ({self.max_hosts})")
        self.scan_configuration()
        if not isinstance(self.max_hosts, int) or self.max_hosts < 1:
            raise ValueError("Nmap maximum host count must be a positive integer")

    def check_dependencies(self):
        ok, msg = self._dependency("nmap")
        if not ok: return ok, msg
        if not shutil.which("nmap"): return False, "Nmap executable was not found on PATH. Install Nmap separately."
        return True, ""

    # ---- running
    def _scan(self, library, targets, arguments, seconds, limits):
        """One start of Nmap. Returns (result of python-nmap, extras by address)."""
        scanner = library.PortScanner()
        if not callable(getattr(scanner, "analyse_nmap_xml_scan", None)):
            # A wrapper or stand-in that only offers scan(). It cannot report its output while it runs.
            try:
                result = scanner.scan(hosts=targets, arguments=arguments, timeout=seconds)
            except getattr(library, "PortScannerTimeout", ()) as exc:
                raise _limit_reached(limits) from exc
            return (result if isinstance(result, Mapping) or callable(getattr(result, "all_hosts", None)) else scanner), {}
        with tempfile.TemporaryDirectory(prefix="treatmind-nmap-") as folder:
            report = os.path.join(folder, "result.xml")
            # -v and --stats-every change only what Nmap prints while it runs.
            command = [shutil.which("nmap") or "nmap", *shlex.split(arguments), "-v", "--stats-every", "10s", "-oX", "./result.xml", *targets.split()]  # in ``folder``, so the command names no folder of this computer
            try:
                done = run_program(command, timeout=seconds, env=for_program_of(self), cwd=folder)
            except subprocess.TimeoutExpired as exc:
                raise _limit_reached(limits) from exc
            try:
                with open(report, encoding="utf-8", errors="replace") as stream:
                    xml = stream.read()
            except OSError:
                xml = ""
        if done.returncode != 0 or not xml.strip():
            raise RuntimeError("Nmap ended with exit code %s: %s" % (done.returncode, " ".join((done.stderr or done.stdout).split())[-300:] or "no message"))
        self._raw_evidence.append({"name": f"nmap-stage-{len(self._raw_evidence) + 1}.xml", "media_type": "application/xml", "text": xml})
        extras = read_extras(xml)
        return scanner.analyse_nmap_xml_scan(xml, done.stderr), extras

    def run_scan(self):
        self._start()
        started = datetime.now(timezone.utc).isoformat()
        config, commands, incomplete, result = None, [], [], None
        self._raw_evidence = []

        def details(**more):
            values = {key: value for key, value in config.items() if key != "arguments"} if config else {}
            if config:
                values["scan_arguments"] = config["arguments"]
            return {**values, "commands": commands, "started_at": started, "completed_at": datetime.now(timezone.utc).isoformat(), "evidence_mode": "tool_output",
                    **({"incomplete": incomplete} if incomplete else {}), **more}
        try:
            self.validate_target(self.target)
            import nmap
            config = self.scan_configuration()
            end = time.monotonic() + config["process_timeout_seconds"]
            limits = {"process": config["process_timeout_seconds"], "host": config["host_timeout_seconds"]}
            targets = self.target.identifier
            stages = self.planned_stages()
            for number, (name, arguments) in enumerate(stages, 1):
                if self.OPEN_PORTS in arguments:
                    opened = sorted({port["port"] for host in result["hosts"] for port in host["ports"] if port["state"] == "open" and port["protocol"] == "tcp"})
                    targets = " ".join(host["address"] for host in result["hosts"] if any(port["state"] == "open" for port in host["ports"]))
                    if not opened:
                        note("No open port was found, so there is nothing to check for vulnerabilities.")
                        break
                    arguments = arguments.replace(self.OPEN_PORTS, ",".join(map(str, opened)))
                if len(stages) > 1:
                    note(f"Stage {number} of {len(stages)}: {name}")
                seconds = max(1.0, round(end - time.monotonic(), 1))
                begun = time.monotonic()
                try:
                    raw, extras = self._scan(nmap, targets, arguments, seconds, limits)
                except TimeLimitReached as exc:
                    commands.append({"stage": name, "arguments": arguments, "seconds": round(time.monotonic() - begun, 3), "outcome": "time limit"})
                    if result is None or not result["hosts"]:
                        raise
                    # What earlier stages found is complete and stays.
                    incomplete.append({"part": name, "reason": str(exc), "limit": "process", "seconds": limits["process"]})
                    break
                commands.append({"stage": name, "arguments": arguments, "seconds": round(time.monotonic() - begun, 3), "outcome": "completed"})
                parsed = self.parse_results(raw)
                self._add_extras(parsed, extras, name, limits, incomplete)
                if name == "Find hosts":
                    targets = " ".join(host["address"] for host in parsed["hosts"] if host["state"] == "up") or targets
                    if not any(host["state"] == "up" for host in parsed["hosts"]):
                        result = parsed
                        note("No host answered.")
                        break
                    continue
                result = _merged(result, parsed)
            given_up = [host["address"] for host in result["hosts"] if host.get("timed_out")]
            if given_up and len(given_up) == len(result["hosts"]):
                raise TimeLimitReached("host", limits["host"], f"Nmap gave up {', '.join(given_up[:5])} after its limit of {limits['host']} s for one host and discarded what it had found there")
            if self.profile != "discovery" and not any(host["state"] == "up" for host in result["hosts"]):
                # Nmap ends without an error then, but it looked at no port. That is no result about the target.
                incomplete.append({"part": "Ports", "reason": "No host answered, so no port was examined. The target may be off, not reachable from here, or drop the packets"})
            self.raw_results = result
            findings = self.generate_findings(result)
            counted = sum(port["state"] == "open" for host in result["hosts"] for port in host["ports"])
            message = "Nmap scan completed." if not incomplete else "Nmap scan completed in part: " + "; ".join(item["reason"] for item in incomplete)[:400]
            return ToolExecution(self.name, ExecutionStatus.COMPLETED, message, findings, self._elapsed(),
                                 details=details(open_ports=counted, hosts=len(result["hosts"]), scripts_with_answer=result.get("scripts_with_answer", []), script_errors=result.get("script_errors", []), results=_for_evidence(result)),
                                 raw_evidence=self._raw_evidence)
        except TimeLimitReached as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"Nmap scan failed: {exc}", duration_seconds=self._elapsed(),
                                 details=details(limit_reached={"limit": exc.limit, "seconds": exc.seconds}), raw_evidence=self._raw_evidence)
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"Nmap scan failed: {type(exc).__name__}: {str(exc)[:300]}",
                                 duration_seconds=self._elapsed(), details=details())

    @staticmethod
    def _add_extras(parsed, extras, stage, limits, incomplete):
        """Mark hosts that Nmap gave up, and attach the answers of the scripts to their ports."""
        errors = []
        for host in parsed["hosts"]:
            found = extras.get(host["address"])
            if found is None:
                continue
            if found.timed_out:
                host["timed_out"] = True
                incomplete.append({"part": f"{stage} of {host['address']}", "limit": "host", "seconds": limits["host"],
                                   "reason": f"Nmap gave up {host['address']} after its limit of {limits['host']} s for one host"})
            if found.scripts:
                host["script_answers"] = found.scripts
                errors += [{"script": item.script, "port": item.port, "error": item.error} for item in found.scripts if item.error]
        if errors:
            parsed["script_errors"] = errors
        scripts = sorted({item.script for host in extras.values() for item in host.scripts if item.script in CHECKS_BY_SCRIPT})
        if scripts:
            parsed["scripts_with_answer"] = scripts  # Nmap names a script only if it had something to say; "scripts" lists what was asked for

    def parse_results(self, scanner):
        parsed = {"target": self.target.identifier, "profile": self.profile, "hosts": [], "statistics": {}}
        nmap_metadata = {}
        if isinstance(scanner, Mapping):
            if "scan" in scanner:
                host_map = scanner.get("scan")
                if not isinstance(host_map, Mapping):
                    raise ValueError("malformed Nmap result: 'scan' must be a host mapping")
                nmap_metadata = scanner.get("nmap") or {}
                if not isinstance(nmap_metadata, Mapping):
                    raise ValueError("malformed Nmap result: 'nmap' metadata must be a mapping")
                scaninfo = nmap_metadata.get("scaninfo") or {}
                if not isinstance(scaninfo, Mapping):
                    raise ValueError("malformed Nmap result: scan information must be a mapping")
                if scaninfo.get("error"):
                    raise RuntimeError(f"Nmap reported a scan error: {scaninfo['error']}")
                if nmap_metadata.get("error"):
                    raise RuntimeError(f"Nmap reported a scan error: {nmap_metadata['error']}")
            else:
                # Accept a direct {host: host_data} mapping as produced by a few
                # wrappers, while treating an empty mapping as an empty scan.
                host_map = scanner
            stats = nmap_metadata.get("scanstats", {}) if isinstance(nmap_metadata, Mapping) else {}
            if stats:
                if not isinstance(stats, Mapping):
                    raise ValueError("malformed Nmap result: scan statistics must be a mapping")
                parsed["statistics"] = dict(stats)
        else:
            all_hosts = getattr(scanner, "all_hosts", None)
            if not callable(all_hosts):
                raise ValueError("malformed Nmap result: expected a scan dictionary or PortScanner-like object")
            host_map = None
            try:
                stats = scanner.scanstats()
                if isinstance(stats, Mapping):
                    parsed["statistics"] = dict(stats)
            except Exception:
                pass
            hosts = all_hosts()

        if isinstance(scanner, Mapping):
            hosts = list(host_map.keys())

        requested_network = ipaddress.ip_network(self.target.identifier, strict=False)
        authorized_networks = []
        for rule in self.target.authorized_scope:
            try:
                authorized_networks.append(ipaddress.ip_network(rule, strict=False))
            except ValueError:
                continue
        scanner_api = not isinstance(scanner, Mapping)
        for host in hosts:
            try:
                host_address = ipaddress.ip_address(str(host))
            except ValueError as exc:
                raise ValueError(f"malformed Nmap result: invalid host address {host!r}") from exc
            in_authorized_scope = any(host_address.version == allowed.version and host_address in allowed
                                      for allowed in authorized_networks)
            if host_address not in requested_network or not in_authorized_scope:
                raise ValueError(f"Nmap returned host outside requested target or authorized scope: {host_address}")

            if scanner_api:
                info = scanner[host]
                state = info.state() if callable(getattr(info, "state", None)) else "unknown"
                hostnames = info.hostnames() if callable(getattr(info, "hostnames", None)) else []
                protocols = info.all_protocols() if callable(getattr(info, "all_protocols", None)) else []
                protocol_data = {proto: info[proto] for proto in protocols}
            else:
                info = host_map[host]
                if not isinstance(info, Mapping):
                    raise ValueError(f"malformed Nmap result: host {host_address} must map to host details")
                status = info.get("status") or {}
                state = status.get("state", info.get("state", "unknown")) if isinstance(status, Mapping) else str(status)
                hostnames = info.get("hostnames") or []
                protocol_data = {str(key).casefold(): value for key, value in info.items()
                                 if str(key).casefold() in {"tcp", "udp", "sctp"}}

            if not isinstance(hostnames, (list, tuple)):
                raise ValueError(f"malformed Nmap result: hostnames for {host_address} must be a list")
            host_data = {"address": str(host_address), "state": str(state), "hostnames": list(hostnames), "ports": []}
            for proto, ports in protocol_data.items():
                if not isinstance(ports, Mapping):
                    raise ValueError(f"malformed Nmap result: {proto} ports for {host_address} must be a mapping")
                for port, details in ports.items():
                    try:
                        port_number = int(port)
                    except (TypeError, ValueError) as exc:
                        raise ValueError(f"malformed Nmap result: invalid port {port!r}") from exc
                    if not 1 <= port_number <= 65535:
                        raise ValueError(f"malformed Nmap result: port {port_number} is out of range")
                    if not isinstance(details, Mapping):
                        raise ValueError(f"malformed Nmap result: details for {proto}/{port_number} must be a mapping")
                    cpe = details.get("cpe") or []
                    if isinstance(cpe, str):
                        cpe = [cpe]
                    if not isinstance(cpe, (list, tuple)):
                        raise ValueError(f"malformed Nmap result: CPE data for {proto}/{port_number} must be a string or list")
                    host_data["ports"].append({
                        "protocol": str(proto), "port": port_number,
                        "state": details.get("state"), "reason": details.get("reason"),
                        "name": details.get("name"), "product": details.get("product"),
                        "version": details.get("version"), "extrainfo": details.get("extrainfo"),
                        "tunnel": details.get("tunnel"), "method": details.get("method"),
                        "conf": details.get("conf"), "cpe": list(cpe),
                    })
            parsed["hosts"].append(host_data)
        return parsed

    # ---- findings
    def generate_findings(self, parsed):
        findings = []
        for host in parsed.get("hosts", []):
            opened = [port for port in host["ports"] if port.get("state") == "open"]
            if opened:
                finding = self._finding("Open network services observed", "Nmap reported open network services. Open ports are observations and do not by themselves establish a vulnerability.",
                                        {"address": host["address"], "ports": opened, "open_port_count": len(opened), "scan_profile": self.profile}, classification="observation")
                finding.detection_method = "TCP connection to each port"
                finding.verification_status = "Observed"
                findings.append(finding)
            findings += self._script_findings(host)
            findings += self._version_findings(host, opened, {cve for item in findings for cve in [item.cve] if cve})
        return findings

    def _script_findings(self, host):
        findings = []
        for answer in host.get("script_answers", []):
            check = CHECKS_BY_SCRIPT.get(answer.script)
            if check is None:
                continue
            service = next((port for port in host["ports"] if port["port"] == answer.port and port["protocol"] == answer.protocol), {})
            for weakness in answer.weaknesses:
                kind = _KINDS.get(weakness["state"].upper().split(" (")[0])
                if kind is FindingKind.CONFIRMED and not check.direct:
                    kind = FindingKind.STRONG_INDICATION
                if kind is not None:
                    findings.append(self._weakness_finding(host, answer, check, service, weakness, kind))
            findings += self._setting_findings(host, answer, check, service)
        return findings

    def _place(self, host, answer, service):
        evidence = {"address": host["address"], "script": answer.script}
        if answer.port is not None:
            evidence.update(port=answer.port, protocol=answer.protocol, service=service.get("name"))
        return evidence, f"{host['address']}:{answer.port}" if answer.port is not None else host["address"]

    def _weakness_finding(self, host, answer, check, service, weakness, kind):
        cve = weakness["cves"][0] if weakness["cves"] else None
        known = WEAKNESSES.get(cve or "", Weakness())
        evidence, place = self._place(host, answer, service)
        severity, source = _severity(known.cvss, weakness["risk_factor"])
        evidence.update({"state": weakness["state"], "check_results": weakness["check_results"], "extra_information": weakness["extra"], "severity_source": source,
                         "script_output": _part_about(answer, weakness)[:4000]})
        if cve:
            evidence.update(cve=cve, cve_source=weakness["cve_source"], related_cves=weakness["cves"][1:])
        score, version, vector = known.cvss or (None, None, None)
        return Finding(f"{weakness['title']} on {place}"[:300], weakness["description"] or check.about + ".", self.target.target_id, self.name, severity, evidence={key: value for key, value in evidence.items() if value not in (None, [], "")},
                       recommendation=_ADVICE.get(answer.script, "Update the affected software or switch the affected function off, then run this check again."),
                       confidence=0.95 if kind is FindingKind.CONFIRMED else 0.7, classification=kind.value, cwe=known.cwe, cve=cve, kind=kind.value,
                       cvss_score=score, cvss_version=version, cvss_vector=vector, affected_product=service.get("product") or None, affected_version=service.get("version") or None,
                       detection_method=f"Nmap script {answer.script}: {check.about}",
                       verification_status={FindingKind.CONFIRMED: "Confirmed by an active check of the service", FindingKind.STRONG_INDICATION: "Indicated by an active check, not confirmed"}[kind],
                       references=weakness["references"])

    def _setting_findings(self, host, answer, check, service):
        """Answers of scripts that report a setting and not a vulnerability with a number."""
        output, found = answer.output.strip(), None
        if answer.script == "http-trace" and output.startswith("TRACE is enabled"):
            found = ("HTTP TRACE is enabled", "The web server answers TRACE requests and repeats their headers.", "Switch the TRACE method off.", Severity.LOW, "CWE-16")
        elif answer.script == "sshv1" and "supports SSHv1" in output:
            found = ("SSH protocol 1 is enabled", "The server accepts the outdated SSH protocol 1.", "Allow only SSH protocol 2.", Severity.HIGH, "CWE-327")
        elif answer.script == "smb-protocols" and "NT LM 0.12" in output:
            found = ("SMBv1 is enabled", "The server accepts SMBv1, which lacks protections of later versions.", "Switch SMBv1 off.", Severity.MEDIUM, "CWE-327")
        if found is None:
            return []
        title, text, advice, severity, cwe = found
        evidence, place = self._place(host, answer, service)
        return [Finding(f"{title} on {place}", text, self.target.target_id, self.name, severity, evidence={**{key: value for key, value in evidence.items() if value}, "script_output": output[:2000]},
                        recommendation=advice, confidence=0.95, classification="configuration_warning", cwe=cwe, affected_product=service.get("product") or None,
                        affected_version=service.get("version") or None, detection_method=f"Nmap script {answer.script}: {check.about}", verification_status="Observed")]

    def _version_findings(self, host, opened, already):
        """Versions for which a weakness is documented. A banner proves neither the version nor the weakness."""
        findings = []
        if self.profile != "vulnerability":
            return findings
        for port in opened:
            for item in KNOWN_VERSIONS:
                if item.cve in already or (port.get("product") or "") != item.product or not re.fullmatch(item.version, (port.get("version") or "").split(" ")[0]):
                    continue
                known = WEAKNESSES.get(item.cve, Weakness())
                score, version, vector = known.cvss or (None, None, None)
                findings.append(Finding(
                    f"{item.title} on {host['address']}:{port['port']}",
                    f"The service says that it is {item.product} {port['version']}. {item.cve} is documented for this version. {item.condition} The weakness itself was not checked.".replace("  ", " "),
                    self.target.target_id, self.name, Severity.MEDIUM,
                    evidence={"address": host["address"], "port": port["port"], "protocol": port["protocol"], "service": port.get("name"), "product": port["product"], "version": port["version"],
                              "cpe": port.get("cpe"), "cve": item.cve, "matched_by": "version in the banner only", "severity_source": "TreatMind: medium until it is verified"},
                    recommendation=item.advice, confidence=0.4, classification=FindingKind.POTENTIAL.value, cwe=known.cwe, cve=item.cve, kind=FindingKind.POTENTIAL.value,
                    cvss_score=score, cvss_version=version, cvss_vector=vector, affected_product=port["product"], affected_version=port["version"],
                    detection_method="Version comparison", verification_status="Not verified", references=[f"https://nvd.nist.gov/vuln/detail/{item.cve}"]))
        return findings


class TimeLimitReached(TimeoutError):
    """``limit``: ``process`` (the whole run) or ``host`` (Nmap's own limit for one host)."""

    def __init__(self, limit, seconds, message):
        super().__init__(message)
        self.limit, self.seconds = limit, seconds


def _limit_reached(limits):
    return TimeLimitReached("process", limits["process"], f"TimeoutError: Nmap process exceeded {limits['process']}s; per-host Nmap limit was {limits['host']}s")


def _part_about(answer, weakness):
    """The part of the output that belongs to one weakness, if the script reported several."""
    output = answer.output.strip()
    places = sorted(place for item in answer.weaknesses if (place := output.find(item["title"])) >= 0)
    start = output.find(weakness["title"])
    if len(places) < 2 or start < 0:
        return output
    return output[start:next((place for place in places if place > start), None)].strip()


def _for_evidence(result):
    """Hosts and open ports for people. The complete XML is kept as evidence of its own."""
    return [{"address": host["address"], "state": host["state"], "open_ports": [
        {key: port[key] for key in ("port", "protocol", "name", "product", "version") if port.get(key)} for port in host["ports"] if port["state"] == "open"],
        "checks": [{"script": item.script, "port": item.port, "result": "error" if item.error else "; ".join(f"{weakness['title']}: {weakness['state']}" for weakness in item.weaknesses) or "no weakness reported"}
                   for item in host.get("script_answers", []) if item.script in CHECKS_BY_SCRIPT]} for host in result["hosts"][:256]]


def _merged(before, now):
    """A later stage knows more about a port than an earlier one. Ports that it did not look at stay."""
    if before is None:
        return now
    later = {host["address"]: host for host in now["hosts"]}
    hosts = []
    for host in before["hosts"]:
        newer = later.pop(host["address"], None)
        if newer is not None and not (newer.get("timed_out") and not newer["ports"]):
            seen = {(port["protocol"], port["port"]) for port in newer["ports"]}
            newer["ports"] = sorted([*newer["ports"], *(port for port in host["ports"] if (port["protocol"], port["port"]) not in seen)], key=lambda port: (port["protocol"], port["port"]))
            host = newer
            host.pop("timed_out", None)  # reported as incomplete; the open ports of the stage before are known
        hosts.append(host)
    return {**before, **now, "hosts": [*hosts, *later.values()]}


# What the states of Nmap's vulnerability library mean here. "NOT VULNERABLE" and unknown states give no finding.
_KINDS = {"VULNERABLE": FindingKind.CONFIRMED, "LIKELY VULNERABLE": FindingKind.STRONG_INDICATION}
_ADVICE = {
    "ssl-heartbleed": "Update OpenSSL, then replace certificates and passwords, because they may have been read.",
    "ssl-ccs-injection": "Update OpenSSL to a version without this weakness.",
    "ssl-poodle": "Switch SSL 3.0 off and allow only TLS 1.2 or later.",
    "ssl-dh-params": "Use groups of at least 2048 bits, and switch export and anonymous ciphers off.",
    "ssl-known-key": "Create a new private key and certificate.",
    "rsa-vuln-roca": "Create a new key with other software or updated firmware.",
    "smb-vuln-ms17-010": "Install the Windows update MS17-010 and switch SMBv1 off.",
    "http-vuln-cve2015-1635": "Install the Windows update MS15-034.",
}


def _severity(cvss, risk_factor):
    """From the published CVSS score, else from the script. Without either it is medium, and the evidence says so."""
    if cvss is not None:
        score = cvss[0]
        level = Severity.CRITICAL if score >= 9 and cvss[1] != "2.0" else Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4 else Severity.LOW
        return level, f"CVSS {cvss[1]} base score {score} of the NVD"
    stated = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}.get((risk_factor or "").split(" ")[0].casefold())
    return (stated, "Risk factor of the Nmap script") if stated else (Severity.MEDIUM, "Not published by the script or checked by TreatMind, so medium is assumed")


class ScapyScanner(NetworkScanner):
    name = "scapy"
    supported_target_types = {"pcap", "interface"}
    def __init__(self, live_duration=3, packet_limit=500): self.live_duration = min(max(int(live_duration), 1), 10); self.packet_limit = min(max(int(packet_limit), 1), 2000)
    def is_compatible(self, target):
        if target.target_type == "interface":
            return bool(target.network_interface) and target.identifier == target.network_interface
        return super().is_compatible(target)
    def check_dependencies(self): return self._dependency("scapy")
    def validate_target(self, target):
        super().validate_target(target)
        if target.target_type == "pcap": target.validate()
        elif target.target_type == "interface":
            target.validate()
            if not target.network_interface or target.identifier != target.network_interface: raise ValueError("live Scapy capture requires explicit matching network_interface selection")

    def run_scan(self):
        self._start()
        try:
            self.validate_target(self.target)
            from scapy.all import ARP, DNS, ICMP, IP, IPv6, TCP, UDP, PcapReader, sniff
            if self.target.target_type == "pcap":
                packets = PcapReader(self.target.identifier)
            else:
                packets = sniff(iface=self.target.network_interface, timeout=self.live_duration, count=self.packet_limit, store=True)
            counts, sources, destinations, ports, samples = Counter(), Counter(), Counter(), Counter(), []
            packet_count = 0
            syn_only_count = 0
            for packet in packets:
                packet_count += 1
                layers = []
                for layer, name in ((ARP, "ARP"), (IP, "IPv4"), (IPv6, "IPv6"), (TCP, "TCP"), (UDP, "UDP"), (ICMP, "ICMP"), (DNS, "DNS")):
                    if layer in packet: layers.append(name)
                counts.update(layers)
                ip_layer = packet.getlayer(IP) or packet.getlayer(IPv6)
                if ip_layer:
                    sources[ip_layer.src] += 1; destinations[ip_layer.dst] += 1
                if TCP in packet:
                    ports[str(packet[TCP].sport)] += 1; ports[str(packet[TCP].dport)] += 1
                    flags = int(packet[TCP].flags)
                    if flags & 0x02 and not flags & 0x10: syn_only_count += 1
                elif UDP in packet: ports[str(packet[UDP].sport)] += 1; ports[str(packet[UDP].dport)] += 1
                if len(samples) < 20: samples.append({"protocols": layers, "src": getattr(ip_layer, "src", None), "dst": getattr(ip_layer, "dst", None)})
            if hasattr(packets, "close"): packets.close()
            data = {"packet_count": packet_count, "syn_only_count": syn_only_count, "protocol_counts": dict(counts), "top_sources": sources.most_common(10), "top_destinations": destinations.most_common(10), "port_frequency": ports.most_common(20), "sample_metadata": samples}
            return self._complete(data)
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"Scapy analysis failed: {type(exc).__name__}: {str(exc)[:160]}", duration_seconds=self._elapsed())
    def parse_results(self, raw): return raw
    def generate_findings(self, parsed):
        findings = []
        if parsed.get("protocol_counts", {}).get("ARP"):
            findings.append(self._finding("ARP packets observed", "ARP traffic was present in the analyzed capture.", {"arp_layer_count": parsed["protocol_counts"].get("ARP", 0)}))
        if parsed.get("syn_only_count", 0) >= 20:
            findings.append(self._finding("High TCP SYN-only packet count", "Many TCP SYN packets without a corresponding ACK were observed; this can occur during connection attempts or port discovery and needs context.", {"syn_only_count": parsed["syn_only_count"], "packet_count": parsed["packet_count"]}, Severity.LOW, "potential_risk"))
        return findings


def _keep_buffered_summaries(capture):
    """Work around PyShark 0.6 losing packets in summary mode.

    Its parser re-reads the summary header on every call and discards the data it
    had already buffered, so most packets silently disappear. Read the header once
    and hand the remaining buffer to the shared parser.
    """
    create = getattr(capture, "_setup_tshark_output_parser", None)
    if not callable(create):
        return

    def corrected():
        parser = create()
        read_packets = getattr(super(type(parser), parser), "get_packets_from_stream", None)
        if not hasattr(parser, "_psml_structure") or read_packets is None:
            return parser

        async def get_packets_from_stream(stream, existing_data, got_first_packet=True):
            if parser._psml_structure is None:
                existing_data = await parser._get_psml_struct(stream)
            return await read_packets(stream, existing_data, got_first_packet=got_first_packet)
        parser.get_packets_from_stream = get_packets_from_stream
        return parser
    capture._setup_tshark_output_parser = corrected


class PySharkScanner(NetworkScanner):
    name = "pyshark"
    supported_target_types = {"pcap"}
    def check_dependencies(self):
        ok, message = self._dependency("pyshark")
        if not ok: return ok, message
        if not shutil.which("tshark"): return False, "TShark executable was not found on PATH. Install Wireshark/TShark separately."
        return True, ""
    def validate_target(self, target): super().validate_target(target); target.validate()
    def run_scan(self):
        self._start()
        try:
            self.validate_target(self.target)
            import pyshark
            capture = pyshark.FileCapture(self.target.identifier, keep_packets=False, only_summaries=True)
            _keep_buffered_summaries(capture)
            protocols, conversations, samples, count = Counter(), Counter(), [], 0
            try:
                for packet in capture:
                    count += 1
                    names = str(getattr(packet, "highest_layer", None) or getattr(packet, "protocol", None) or "UNKNOWN").upper()
                    protocols[names] += 1
                    src, dst = getattr(packet, "source", None), getattr(packet, "destination", None)
                    if src and dst: conversations[f"{src} -> {dst}"] += 1
                    if len(samples) < 30: samples.append({"number": getattr(packet, "number", None) or getattr(packet, "no", None), "protocol": names, "length": getattr(packet, "length", None), "source": src, "destination": dst})
            finally: capture.close()
            return self._complete({"packet_count": count, "protocol_counts": dict(protocols), "top_conversations": conversations.most_common(20), "packet_metadata": samples})
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"PyShark/TShark analysis failed: {type(exc).__name__}: {str(exc)[:160]}", duration_seconds=self._elapsed())
    def parse_results(self, raw): return raw
    def generate_findings(self, parsed):
        return [self._finding("Unusual protocol volume observed", "A protocol appeared in a high proportion of captured packets; investigate in capture context.", {"protocol_counts": parsed["protocol_counts"]}, classification="potential_risk")] if parsed.get("packet_count", 0) > 0 and parsed.get("protocol_counts", {}).get("UNKNOWN", 0) else []


class DpktScanner(NetworkScanner):
    name = "dpkt"
    supported_target_types = {"pcap"}
    def check_dependencies(self): return self._dependency("dpkt")
    def validate_target(self, target): super().validate_target(target); target.validate()
    def run_scan(self):
        self._start()
        try:
            self.validate_target(self.target)
            import dpkt
            protocols, sources, destinations, ports, samples = Counter(), Counter(), Counter(), Counter(), []
            count = malformed = 0
            with open(self.target.identifier, "rb") as stream:
                # Capture targets may be classic PCAP or PCAPNG.
                reader = getattr(dpkt.pcap, "UniversalReader", dpkt.pcap.Reader)(stream)
                for timestamp, buffer in reader:
                    count += 1
                    try:
                        eth = dpkt.ethernet.Ethernet(buffer)
                        ip = eth.data
                        if isinstance(ip, dpkt.ip.IP): src, dst, trans = ip.src, ip.dst, ip.data
                        elif isinstance(ip, dpkt.ip6.IP6): src, dst, trans = ip.src, ip.dst, ip.data
                        else: protocols["ETHERNET"] += 1; continue
                        src, dst = dpkt.utils.inet_to_str(src), dpkt.utils.inet_to_str(dst)
                        sources[src] += 1; destinations[dst] += 1
                        if isinstance(trans, dpkt.tcp.TCP): proto = "TCP"; ports[str(trans.sport)] += 1; ports[str(trans.dport)] += 1
                        elif isinstance(trans, dpkt.udp.UDP):
                            proto = "UDP"; ports[str(trans.sport)] += 1; ports[str(trans.dport)] += 1
                            if trans.sport == 53 or trans.dport == 53:
                                try: dpkt.dns.DNS(trans.data); proto = "DNS"
                                except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError): pass
                        elif isinstance(trans, dpkt.icmp.ICMP): proto = "ICMP"
                        else: proto = str(ip.p)
                        protocols[proto] += 1
                        if len(samples) < 30: samples.append({"timestamp": timestamp, "protocol": proto, "source": src, "destination": dst})
                    except (dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError, ValueError, AttributeError): malformed += 1
            return self._complete({"packet_count": count, "malformed_packets": malformed, "protocol_counts": dict(protocols), "top_sources": sources.most_common(10), "top_destinations": destinations.most_common(10), "port_frequency": ports.most_common(20), "packet_metadata": samples})
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"dpkt capture analysis failed: {type(exc).__name__}: {str(exc)[:160]}", duration_seconds=self._elapsed())
    def parse_results(self, raw): return raw
    def generate_findings(self, parsed):
        return [self._finding("Malformed packets in capture", "Some frames could not be decoded. This may indicate truncation or malformed capture data.", {"malformed_packets": parsed["malformed_packets"]}, classification="potential_risk")] if parsed.get("malformed_packets", 0) else []


class NetworkAddressScanner(NetworkScanner):
    name = "netaddr"
    supported_target_types = {"network", "ip"}
    def check_dependencies(self): return self._dependency("netaddr")
    def validate_target(self, target): super().validate_target(target); target.validate()
    def run_scan(self):
        self._start()
        try:
            self.validate_target(self.target)
            from netaddr import IPAddress, IPNetwork
            network = IPNetwork(self.target.identifier)
            if network.size > 2**32: raise ValueError("network is too large to summarize")
            ranges = []
            for allowed in self.target.authorized_scope:
                try: ranges.append(IPNetwork(allowed))
                except Exception: continue
            if not any(network.first >= item.first and network.last <= item.last for item in ranges):
                raise ValueError("requested target range exceeds authorized scope")
            data = {"ip_version": network.version, "cidr": str(network.cidr), "network": str(network.network), "broadcast": str(network.broadcast), "netmask": str(network.netmask), "prefixlen": network.prefixlen, "size": network.size, "first": str(network[0]), "last": str(network[-1]), "scope_ranges": [str(r.cidr) for r in ranges]}
            return self._complete(data)
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"Network range analysis failed: {type(exc).__name__}: {str(exc)[:160]}", duration_seconds=self._elapsed())
    def parse_results(self, raw): return raw
    def generate_findings(self, parsed): return []


class NetworkInterfaceScanner(NetworkScanner):
    name = "netifaces"
    supported_target_types = {"interface"}
    def check_dependencies(self): return self._dependency("netifaces")
    def validate_target(self, target): super().validate_target(target); target.validate()
    def run_scan(self):
        self._start()
        try:
            self.validate_target(self.target)
            import netifaces
            data = {"interfaces": [], "gateways": {}}
            gateways = netifaces.gateways()
            data["gateways"] = {key: [(entry[0], entry[1]) for entry in entries] for key, entries in gateways.items() if isinstance(entries, list)}
            names = [self.target.identifier] if self.target.identifier != "*" else netifaces.interfaces()
            for name in names:
                if name not in netifaces.interfaces(): continue
                addresses = netifaces.ifaddresses(name)
                data["interfaces"].append({"name": name, "ipv4": [{"address": x.get("addr"), "netmask": x.get("netmask")} for x in addresses.get(netifaces.AF_INET, [])], "ipv6": [{"address": x.get("addr"), "netmask": x.get("netmask")} for x in addresses.get(netifaces.AF_INET6, [])]})
            return self._complete(data)
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"Interface enumeration failed: {type(exc).__name__}: {str(exc)[:160]}", duration_seconds=self._elapsed())
    def parse_results(self, raw): return raw
    def generate_findings(self, parsed): return []


NETWORK_SCANNERS = (NmapScanner, ScapyScanner, PySharkScanner, DpktScanner, NetworkAddressScanner, NetworkInterfaceScanner)


def register_network_plugins(plugin_manager):
    for scanner in NETWORK_SCANNERS: plugin_manager.register(scanner)
    return plugin_manager
