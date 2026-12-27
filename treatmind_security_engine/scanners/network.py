"""Scope-aware network assessment and offline capture analysis adapters."""
from __future__ import annotations

import importlib.util
import ipaddress
import os
import re
import shutil
import time
from collections.abc import Mapping
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ..core.base_scanner import BaseScanner
from ..core.result import ExecutionStatus, Finding, Severity, ToolExecution
from ..core.scope_manager import ScopeManager
from ..targets import CaptureTarget, IPAddressTarget, InterfaceTarget, NetworkTarget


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


class NmapScanner(NetworkScanner):
    name = "nmap"
    supported_target_types = {"network", "ip"}
    profiles = {
        "discovery": "-sn -T2",
        "safe": "-sT -sV -T2 --top-ports 100",
        # Without version detection, which sends requests of its own to open ports.
        "connect": "-sT -T2 --top-ports 100",
        # Explicit opt-in to all TCP ports, with connect/version detection and
        # conservative timing. No NSE scripts, UDP scan, or evasion options.
        "full_safe": "-sT -sV -T2 -p-",
        "custom": "-sT -sV -T2",
    }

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

    def _timeouts(self):
        # python-nmap's timeout is a wall-clock deadline for the child process.
        # --host-timeout is Nmap's per-host upper bound. Defaults scale by profile.
        count = self._port_count() if self.profile == "custom" else 0
        try:
            host_count = min(ipaddress.ip_network(self.target.identifier, strict=False).num_addresses,
                             self.max_hosts) if hasattr(self, "target") else 1
        except ValueError:
            host_count = 1
        additional_hosts = max(0, host_count - 1)
        defaults = {
            "discovery": (min(1800, 60 + additional_hosts), 30),
            "safe": (min(1800, 120 + additional_hosts * 3), 120),
            "connect": (min(1800, 120 + additional_hosts * 3), 120),
            "full_safe": (min(1800, 900 + min(additional_hosts, 75) * 12), 600),
        }
        if self.profile == "custom":
            blocks = (count + 999) // 1000
            process_default = min(1800, 120 + blocks * 30 + additional_hosts * min(10, blocks * 3))
            host_default = min(process_default, 60 + ((count + 999) // 1000) * 20)
        else:
            process_default, host_default = defaults[self.profile]
        process_timeout = self.timeout if self.timeout is not None else process_default
        host_timeout = self.host_timeout if self.host_timeout is not None else min(host_default, process_timeout)
        if not 1 <= process_timeout <= 1800:
            raise ValueError("Nmap process timeout must be between 1 and 1800 seconds")
        if not 1 <= host_timeout <= 1800:
            raise ValueError("Nmap host timeout must be between 1 and 1800 seconds")
        if host_timeout > process_timeout:
            raise ValueError("Nmap host timeout cannot exceed the process timeout")
        return process_timeout, host_timeout

    def scan_configuration(self):
        if self.profile not in self.profiles:
            raise ValueError("profile must be 'discovery', 'safe', 'connect', 'full_safe', or 'custom'")
        if self.profile == "custom":
            ports = self.normalize_ports(self.ports)
            arguments = f"{self.profiles[self.profile]} -p {ports}"
            selection = ports
        else:
            if self.ports not in (None, ""):
                raise ValueError("--ports can only be used with --nmap-profile custom")
            arguments = self.profiles[self.profile]
            selection = {"discovery": "host discovery only", "safe": "top 100 TCP ports", "connect": "top 100 TCP ports", "full_safe": "TCP ports 1-65535"}[self.profile]
        process_timeout, host_timeout = self._timeouts()
        return {"profile": self.profile, "port_selection": selection, "arguments": arguments,
                "target_host_count": min(ipaddress.ip_network(self.target.identifier, strict=False).num_addresses,
                                          self.max_hosts) if hasattr(self, "target") else 1,
                "process_timeout_seconds": process_timeout, "host_timeout_seconds": host_timeout}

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

    def run_scan(self):
        self._start()
        scan_started_at = datetime.now(timezone.utc).isoformat()
        config = None
        try:
            self.validate_target(self.target)
            import nmap
            scanner = nmap.PortScanner()
            config = self.scan_configuration()
            # -n: no name lookups of the scanned addresses.
            args = f"-n {config['arguments']} --host-timeout {config['host_timeout_seconds']}s"
            try:
                scan_result = scanner.scan(hosts=self.target.identifier, arguments=args,
                                           timeout=config["process_timeout_seconds"])
            except getattr(nmap, "PortScannerTimeout", ()) as exc:
                raise TimeoutError(
                    f"Nmap process exceeded {config['process_timeout_seconds']}s; "
                    f"per-host Nmap limit was {config['host_timeout_seconds']}s"
                ) from exc
            # python-nmap's documented scan() API returns a nested dictionary.
            # Keep compatibility with PortScanner-like test doubles/wrappers too.
            source = scan_result if isinstance(scan_result, Mapping) or callable(getattr(scan_result, "all_hosts", None)) else scanner
            result = self.parse_results(source)
            self.raw_results = result
            return ToolExecution(self.name, ExecutionStatus.COMPLETED, "Nmap scan completed.",
                                 self.generate_findings(result), self._elapsed(),
                                 details={**{key: value for key, value in config.items() if key != "arguments"},
                                          "scan_arguments": config["arguments"],
                                          "started_at": scan_started_at,
                                          "completed_at": datetime.now(timezone.utc).isoformat(),
                                          "evidence_mode": "tool_output"})
        except Exception as exc:
            failure_details = {key: value for key, value in config.items() if key != "arguments"} if config else {}
            if config:
                failure_details["scan_arguments"] = config["arguments"]
            failure_details.update({"started_at": scan_started_at,
                                    "completed_at": datetime.now(timezone.utc).isoformat(),
                                    "evidence_mode": "tool_output"})
            return ToolExecution(self.name, ExecutionStatus.FAILED,
                                 f"Nmap scan failed: {type(exc).__name__}: {str(exc)[:180]}",
                                 duration_seconds=self._elapsed(), details=failure_details)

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

    def generate_findings(self, parsed):
        findings = []
        for host in parsed.get("hosts", []):
            opened = [port for port in host["ports"] if port.get("state") == "open"]
            if opened:
                findings.append(self._finding("Open network services observed", "Nmap reported open network services. Open ports are observations and do not by themselves establish a vulnerability.", {"address": host["address"], "ports": opened}, classification="observation"))
        return findings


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
