"""Detection over logs and captures: Sigma, built-in log rules, Suricata, and capture anomalies."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import statistics
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from ...core.result import Severity
from .base import CONTENT_DIRECTORY, AdapterError, DefensiveScanner, load_json_events, severity_from


# --------------------------------------------------------------------------- Sigma
class UnsupportedSigmaFeature(ValueError):
    """The rule uses a feature this evaluator cannot decide; it is reported, not guessed."""


def _lookup(event: dict[str, Any], field: str) -> tuple[bool, Any]:
    """Find a field by exact key, then by dotted path, then case-insensitively."""
    if field in event:
        return True, event[field]
    current: Any = event
    for part in field.split("."):
        if not isinstance(current, dict):
            current = None
            break
        if part not in current:
            part = next((key for key in current if str(key).casefold() == part.casefold()), None)
            if part is None:
                current = None
                break
        current = current[part]
    else:
        return True, current
    # Common Windows export layouts nest the fields under one of these objects.
    for container in ("EventData", "event_data", "winlog", "data"):
        nested = event.get(container)
        if isinstance(nested, dict):
            found, value = _lookup(nested, field)
            if found:
                return True, value
    return False, None


def _scalars(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple)):
        return [item for part in value for item in _scalars(part)]
    if isinstance(value, dict):
        return [item for part in value.values() for item in _scalars(part)]
    return [value]


def _wildcard_regex(value) -> re.Pattern:
    from sigma.types import SigmaCasedString, SpecialChars
    parts = []
    for part in value.s:
        if part is SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part is SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        elif isinstance(part, str):
            parts.append(re.escape(part))
        else:
            raise UnsupportedSigmaFeature("placeholder")
    flags = re.DOTALL if isinstance(value, SigmaCasedString) else re.DOTALL | re.IGNORECASE
    return re.compile("".join(parts), flags)


class SigmaEvaluator:
    """Evaluate a parsed pySigma condition tree directly against one event."""

    def __init__(self, condition):
        self.condition = condition
        self._patterns: dict[int, re.Pattern] = {}

    def matches(self, event: dict[str, Any]) -> bool:
        return self._evaluate(self.condition, event)

    def _evaluate(self, node, event) -> bool:
        from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR,
                                      ConditionValueExpression)
        if isinstance(node, ConditionAND):
            return all(self._evaluate(item, event) for item in node.args)
        if isinstance(node, ConditionOR):
            return any(self._evaluate(item, event) for item in node.args)
        if isinstance(node, ConditionNOT):
            return not self._evaluate(node.args[0], event)
        if isinstance(node, ConditionFieldEqualsValueExpression):
            return self._field(node, event)
        if isinstance(node, ConditionValueExpression):
            pattern = self._pattern(node.value)
            return any(pattern.search(str(item)) for item in _scalars(event) if item is not None)
        raise UnsupportedSigmaFeature(type(node).__name__)

    def _pattern(self, value) -> re.Pattern:
        from sigma.types import SigmaRegularExpression, SigmaRegularExpressionFlag, SigmaString
        cached = self._patterns.get(id(value))
        if cached is None:
            if isinstance(value, SigmaRegularExpression):
                flags = 0
                for flag in value.flags:
                    flags |= {SigmaRegularExpressionFlag.IGNORECASE: re.IGNORECASE,
                              SigmaRegularExpressionFlag.MULTILINE: re.MULTILINE,
                              SigmaRegularExpressionFlag.DOTALL: re.DOTALL}[flag]
                cached = re.compile(str(value.regexp), flags)
            elif isinstance(value, SigmaString):
                cached = _wildcard_regex(value)
            else:
                cached = re.compile(re.escape(str(value)), re.IGNORECASE)
            self._patterns[id(value)] = cached
        return cached

    def _field(self, node, event) -> bool:
        from sigma.types import (SigmaBool, SigmaCIDRExpression, SigmaCompareExpression, SigmaExists, SigmaNull,
                                 SigmaNumber, SigmaRegularExpression, SigmaString)
        present, actual = _lookup(event, node.field)
        value = node.value
        if isinstance(value, SigmaExists):
            return present is bool(value)
        if isinstance(value, SigmaNull):
            return not present or actual is None
        if not present or actual is None:
            return False
        actual_values = _scalars(actual)
        if isinstance(value, SigmaRegularExpression):
            return any(self._pattern(value).search(str(item)) for item in actual_values)
        if isinstance(value, SigmaString):
            return any(self._pattern(value).fullmatch(str(item)) for item in actual_values)
        if isinstance(value, SigmaBool):
            return any(str(item).casefold() == str(bool(value)).casefold() for item in actual_values)
        if isinstance(value, SigmaNumber):
            return any(self._number(item) == float(value.number) for item in actual_values)
        if isinstance(value, SigmaCompareExpression):
            limit, operator = float(value.number.number), value.op.name
            compare = {"LT": lambda x: x < limit, "LTE": lambda x: x <= limit,
                       "GT": lambda x: x > limit, "GTE": lambda x: x >= limit}.get(operator)
            if compare is None:
                raise UnsupportedSigmaFeature(f"comparison {operator}")
            return any(number is not None and compare(number) for number in map(self._number, actual_values))
        if isinstance(value, SigmaCIDRExpression):
            network = ipaddress.ip_network(value.cidr, strict=False)
            for item in actual_values:
                try:
                    if ipaddress.ip_address(str(item)) in network:
                        return True
                except ValueError:
                    continue
            return False
        raise UnsupportedSigmaFeature(type(value).__name__)

    @staticmethod
    def _number(value) -> float | None:
        try:
            return None if isinstance(value, bool) else float(value)
        except (TypeError, ValueError):
            return None


class SigmaScanner(DefensiveScanner):
    """Evaluate Sigma rules against exported JSON events."""
    name = "sigma"
    supported_target_types = {"log"}
    modules = ("sigma", "yaml")

    def analyze(self):
        from sigma.collection import SigmaCollection
        from sigma.exceptions import SigmaError
        files = self.rule_files("TREATMIND_SIGMA_RULES", CONTENT_DIRECTORY / "sigma", (".yml", ".yaml"))
        lines = list(self.text_lines())
        events, rejected = load_json_events(lines)
        if not events:
            # Plain-text logs still support keyword rules through one message field.
            events, rejected = [{"message": line} for line in lines if line.strip()], 0
        findings, matched, unusable, evaluated = [], [], [], 0
        for item in files:
            try:
                collection = SigmaCollection.from_yaml(item.read_text(encoding="utf-8"))
                rules = [rule for rule in collection.rules if hasattr(rule, "detection")]
                if len(rules) != len(collection.rules):
                    unusable.append({"file": item.name, "reason": "correlation rules are not supported"})
            except (SigmaError, ValueError, OSError) as exc:
                unusable.append({"file": item.name, "reason": type(exc).__name__})
                continue
            for rule in rules:
                try:
                    evaluators = [SigmaEvaluator(parsed.parsed) for parsed in rule.detection.parsed_condition]
                    hits = [index for index, event in enumerate(events)
                            if any(evaluator.matches(event) for evaluator in evaluators)]
                except (SigmaError, UnsupportedSigmaFeature, re.error) as exc:
                    unusable.append({"file": item.name, "reason": f"{type(exc).__name__}: {str(exc)[:80]}"})
                    continue
                evaluated += 1
                if hits:
                    level = rule.level.name if rule.level is not None else "medium"
                    tags = [str(tag) for tag in rule.tags][:20]
                    matched.append({"rule_id": str(rule.id), "title": rule.title, "level": level, "event_count": len(hits)})
                    findings.append(self.finding(
                        f"Sigma rule matched: {rule.title}", str(rule.description or "A configured Sigma rule matched."),
                        severity_from(level),
                        {"rule_id": str(rule.id), "event_count": len(hits), "first_event_indexes": hits[:10], "tags": tags},
                        recommendation="Review the matching events and the listed false positives before escalating."))
        if not evaluated:
            raise AdapterError("None of the configured Sigma rules could be evaluated.")
        return ({"rules_evaluated": evaluated, "rules_unusable": unusable[:50], "events_examined": len(events),
                 "entries_rejected": rejected, "input_truncated": self.input_truncated, "matches": matched}, findings,
                f"{evaluated} Sigma rule(s) evaluated against {len(events)} event(s); {len(matched)} matched.")


# --------------------------------------------------------------------------- log analysis
_FAILED = re.compile(r"sshd\S*: Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_ACCEPTED = re.compile(r"sshd\S*: Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_NEW_USER = re.compile(r"useradd\S*: new user: name=(?P<user>[^,\s]+)(?:.*?UID=(?P<uid>\d+))?")
_SUDO_DENIED = re.compile(r"sudo\S*:\s+(?P<user>\S+) : .*(?:NOT in sudoers|authentication failure|incorrect password)")
_LOG_CLEARED = re.compile(r"(?i)(?:audit log was cleared|rm\s+-\S*\s*/var/log/|truncate\s+-s\s*0\s+/var/log/)")


class LogAnalysisScanner(DefensiveScanner):
    """Built-in detections for authentication and system logs."""
    name = "log-analysis"
    supported_target_types = {"log"}

    def analyze(self):
        try:
            threshold = min(1000, max(2, int(os.getenv("TREATMIND_BRUTE_FORCE_THRESHOLD", "5"))))
        except ValueError:
            raise AdapterError("TREATMIND_BRUTE_FORCE_THRESHOLD must be an integer.") from None
        failures: Counter = Counter()
        failed_users: dict[str, set] = defaultdict(set)
        compromised: dict[str, dict[str, Any]] = {}
        sudo_denied: Counter = Counter()
        findings, total, new_users, cleared = [], 0, [], []
        for number, line in enumerate(self.text_lines(), 1):
            total = number
            if match := _FAILED.search(line):
                failures[match["ip"]] += 1
                failed_users[match["ip"]].add(match["user"])
            elif match := _ACCEPTED.search(line):
                # Order matters: only failures seen before this login count.
                if failures[match["ip"]] >= threshold and match["ip"] not in compromised:
                    compromised[match["ip"]] = {"user": match["user"], "line": number,
                                                "failures_before": failures[match["ip"]]}
            elif match := _NEW_USER.search(line):
                new_users.append({"user": match["user"], "uid": match["uid"], "line": number})
            elif match := _SUDO_DENIED.search(line):
                sudo_denied[match["user"]] += 1
            elif _LOG_CLEARED.search(line):
                cleared.append(number)
        for ip, count in failures.most_common():
            if ip in compromised:
                detail = compromised[ip]
                findings.append(self.finding(
                    "Successful login after repeated failures",
                    "An address that failed many SSH logins later succeeded, which can indicate a guessed password.",
                    Severity.CRITICAL, {"source_ip": ip, **detail},
                    recommendation="Disable the account's sessions, rotate its password, and review activity after the login.",
                    confidence=0.9))
            elif count >= threshold:
                findings.append(self.finding(
                    "SSH brute-force attempts", "One address produced repeated failed SSH logins.", Severity.HIGH,
                    {"source_ip": ip, "failure_count": count, "distinct_users": len(failed_users[ip])},
                    recommendation="Block the address, restrict SSH exposure, and prefer key-based login.", confidence=0.9))
        for item in new_users[:50]:
            findings.append(self.finding(
                "Local account created", "A new local account was recorded in the log.",
                Severity.CRITICAL if item["uid"] == "0" else Severity.MEDIUM, item,
                recommendation="Confirm that the account creation was approved.", classification="activity"))
        for user, count in sudo_denied.items():
            findings.append(self.finding(
                "Privilege escalation denied", "sudo rejected an account.", Severity.MEDIUM if count >= 3 else Severity.LOW,
                {"user": user, "count": count}, recommendation="Confirm the attempts with the account owner."))
        if cleared:
            findings.append(self.finding(
                "Log tampering indicator", "The log records a command or event that clears logs.", Severity.HIGH,
                {"lines": cleared[:20], "count": len(cleared)}, recommendation="Compare with a remote log copy."))
        return ({"lines_examined": total, "failed_logins": sum(failures.values()), "sources": len(failures),
                 "threshold": threshold, "input_truncated": self.input_truncated}, findings,
                f"{total} log line(s) examined.")


# --------------------------------------------------------------------------- network detection
class SuricataScanner(DefensiveScanner):
    """Replay a capture offline through Suricata and collect its alerts."""
    name = "suricata"
    supported_target_types = {"pcap"}
    programs = ("suricata",)

    def analyze(self):
        rules = self.configured_path("TREATMIND_SURICATA_RULES", CONTENT_DIRECTORY / "suricata.rules")
        with tempfile.TemporaryDirectory(prefix="treatmind-suricata-") as directory:
            # -r reads the file; no interface is opened and no traffic is sent.
            self.run_program(["suricata", "-r", str(self.path), "-S", str(rules), "-l", directory, "-k", "none",
                              "--runmode", "single"], timeout=150)
            alerts, flows = [], 0
            log = Path(directory) / "eve.json"
            if not log.is_file():
                raise AdapterError("Suricata finished without writing its event log.")
            with log.open("r", encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    try:
                        event = json.loads(line)
                    except ValueError:
                        continue
                    if event.get("event_type") == "alert":
                        alerts.append(event)
                    elif event.get("event_type") == "flow":
                        flows += 1
        grouped: dict[int, dict[str, Any]] = {}
        for event in alerts:
            alert = event.get("alert") or {}
            entry = grouped.setdefault(int(alert.get("signature_id", 0)), {
                "signature": str(alert.get("signature", "unknown"))[:200], "category": str(alert.get("category", ""))[:200],
                "priority": int(alert.get("severity", 3)), "count": 0, "connections": []})
            entry["count"] += 1
            if len(entry["connections"]) < 10:
                entry["connections"].append({key: event.get(key) for key in ("src_ip", "src_port", "dest_ip", "dest_port", "proto")})
        severities = {1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW}
        findings = [self.finding(f"Suricata alert: {entry['signature']}", entry["category"] or "A Suricata signature matched.",
                                 severities.get(entry["priority"], Severity.INFORMATIONAL),
                                 {"signature_id": sid, "count": entry["count"], "connections": entry["connections"]},
                                 recommendation="Review the listed connections and the affected hosts.")
                    for sid, entry in sorted(grouped.items())]
        return ({"alert_count": len(alerts), "signatures": len(grouped), "flow_records": flows}, findings,
                f"Suricata replayed the capture offline and raised {len(alerts)} alert(s).")


class CaptureAnomalyScanner(DefensiveScanner):
    """Built-in detection of port scans and beacon-like traffic in a capture."""
    name = "capture-anomaly"
    supported_target_types = {"pcap"}
    modules = ("dpkt",)
    MAX_PACKETS = 1_000_000

    def analyze(self):
        import dpkt
        packets = undecoded = 0
        probes: dict[tuple[str, str], set[int]] = defaultdict(set)
        answered: dict[tuple[str, str], set[int]] = defaultdict(set)
        contacts: dict[tuple[str, str, int], list[float]] = defaultdict(list)
        with self.path.open("rb") as stream:
            try:
                reader = dpkt.pcap.UniversalReader(stream)
            except (ValueError, dpkt.dpkt.Error):
                raise AdapterError("The capture is not a readable PCAP or PCAPNG file.") from None
            link = reader.datalink()
            for timestamp, frame in reader:
                packets += 1
                if packets > self.MAX_PACKETS:
                    break
                try:
                    if link == dpkt.pcap.DLT_EN10MB:
                        ip = dpkt.ethernet.Ethernet(frame).data
                    elif link in (dpkt.pcap.DLT_RAW, 101, 12):
                        ip = dpkt.ip.IP(frame) if frame[0] >> 4 == 4 else dpkt.ip6.IP6(frame)
                    elif link == dpkt.pcap.DLT_LINUX_SLL:
                        ip = dpkt.sll.SLL(frame).data
                    else:
                        raise AdapterError("The capture link type is not supported.")
                    if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) or not isinstance(ip.data, dpkt.tcp.TCP):
                        continue
                    tcp = ip.data
                    source, destination = str(ipaddress.ip_address(ip.src)), str(ipaddress.ip_address(ip.dst))
                except (dpkt.dpkt.Error, IndexError, ValueError):
                    undecoded += 1
                    continue
                syn, ack = tcp.flags & dpkt.tcp.TH_SYN, tcp.flags & dpkt.tcp.TH_ACK
                if syn and not ack:
                    probes[(source, destination)].add(tcp.dport)
                    contacts[(source, destination, tcp.dport)].append(float(timestamp))
                elif syn and ack:
                    answered[(destination, source)].add(tcp.sport)
        findings = []
        for (source, destination), ports in sorted(probes.items()):
            if len(ports) >= 15:
                opened = sorted(answered.get((source, destination), ()))
                findings.append(self.finding(
                    "TCP port scan", "One host attempted connections to many ports on another host.",
                    Severity.HIGH if opened else Severity.MEDIUM,
                    {"source_ip": source, "destination_ip": destination, "port_count": len(ports),
                     "ports_that_answered": opened[:50]},
                    recommendation="Confirm whether the source is an authorized scanner; otherwise isolate it.", confidence=0.9))
        for (source, destination, port), times in sorted(contacts.items()):
            if len(times) < 8:
                continue
            times.sort()
            gaps = [later - earlier for earlier, later in zip(times, times[1:])]
            average = statistics.fmean(gaps)
            if average >= 1 and statistics.pstdev(gaps) / average <= 0.1:
                findings.append(self.finding(
                    "Beacon-like connection pattern",
                    "Connections repeat at a nearly constant interval. Update checks and monitoring agents can look the same.",
                    Severity.MEDIUM, {"source_ip": source, "destination_ip": destination, "port": port,
                                      "connection_count": len(times), "interval_seconds": round(average, 2)},
                    recommendation="Identify the process that opens these connections.", confidence=0.6))
        return ({"packets_examined": min(packets, self.MAX_PACKETS), "packets_undecoded": undecoded,
                 "input_truncated": packets > self.MAX_PACKETS, "host_pairs": len(probes)}, findings,
                f"{packets} packet(s) examined offline.")


SCANNERS = (SigmaScanner, LogAnalysisScanner, SuricataScanner, CaptureAnomalyScanner)
