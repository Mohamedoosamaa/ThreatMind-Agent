"""Threat intelligence and SIEM lookups.

The local matcher works offline. The remaining adapters call a service that the
operator configured; each is registered as RESTRICTED because running it sends an
indicator to that service.
"""
from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from ...core.result import Severity
from ...targets import DomainTarget, IPAddressTarget
from .base import AdapterError, DefensiveScanner, ServiceClient, service_base_url, severity_from

_PATTERNS = {
    "ipv4": re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),
    "domain": re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b"),
    "url": re.compile(r"(?i)\bhttps?://[^\s\"'<>]+"),
    "sha256": re.compile(r"\b[A-Fa-f0-9]{64}\b"),
    "sha1": re.compile(r"\b[A-Fa-f0-9]{40}\b"),
    "md5": re.compile(r"\b[A-Fa-f0-9]{32}\b"),
}
_STIX_COMPARISON = re.compile(
    r"(ipv4-addr:value|domain-name:value|url:value|file:hashes\.(?:'[^']+'|\"[^\"]+\"|[A-Za-z0-9_-]+))\s*=\s*'([^']*)'")
_TYPE_ALIASES = {"ip": "ipv4", "ipv4": "ipv4", "ipv4-addr": "ipv4", "ip-dst": "ipv4", "ip-src": "ipv4",
                 "domain": "domain", "domain-name": "domain", "hostname": "domain", "url": "url",
                 "md5": "md5", "sha1": "sha1", "sha-1": "sha1", "sha256": "sha256", "sha-256": "sha256"}


def _guess_type(value: str) -> str | None:
    for kind in ("url", "sha256", "sha1", "md5", "ipv4", "domain"):
        if _PATTERNS[kind].fullmatch(value):
            return kind
    return None


def load_indicator_feed(path) -> dict[str, dict[str, str]]:
    """Load ``{type: {value: label}}`` from STIX 2.x JSON, CSV (type,value,label), or plain text."""
    indicators: dict[str, dict[str, str]] = {kind: {} for kind in _PATTERNS}

    def add(kind, value, label):
        kind = _TYPE_ALIASES.get(str(kind or "").strip().casefold()) or _guess_type(str(value).strip())
        value = str(value or "").strip()
        if kind and value:
            indicators[kind][value if kind == "url" else value.casefold()] = str(label or "indicator")[:200]

    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.casefold() == ".json":
        document = json.loads(text)
        for item in document.get("objects", []) if isinstance(document, dict) else []:
            if isinstance(item, dict) and item.get("type") == "indicator" and not item.get("revoked"):
                for field, value in _STIX_COMPARISON.findall(str(item.get("pattern", ""))):
                    kind = field.split(":", 1)[0] if not field.startswith("file:") else field.split(".", 1)[1].strip("'\"")
                    add(kind, value, item.get("name"))
    elif path.suffix.casefold() == ".csv":
        for row in csv.reader(text.splitlines()):
            if len(row) >= 2 and row[0].strip().casefold() not in {"type", ""} and not row[0].startswith("#"):
                add(row[0], row[1], row[2] if len(row) > 2 else None)
    else:
        for line in text.splitlines():
            if line.strip() and not line.startswith("#"):
                add(None, line, None)
    return indicators


class IndicatorMatchScanner(DefensiveScanner):
    """Compare a file or log with an operator-supplied indicator feed, offline."""
    name = "ioc-match"
    supported_target_types = {"artifact", "log"}
    configuration = ("TREATMIND_IOC_FEED",)

    def analyze(self):
        feed_path = self.configured_path("TREATMIND_IOC_FEED")
        try:
            feed = load_indicator_feed(feed_path)
        except (OSError, ValueError, AttributeError):
            raise AdapterError("The indicator feed could not be parsed.") from None
        total = sum(len(values) for values in feed.values())
        if not total:
            raise AdapterError("The indicator feed contains no supported indicators.")
        hits: dict[tuple[str, str], dict] = {}

        def record(kind, value, line):
            label = feed[kind].get(value if kind == "url" else value.casefold())
            if label is not None:
                entry = hits.setdefault((kind, value), {"label": label, "count": 0, "lines": []})
                entry["count"] += 1
                if line is not None and len(entry["lines"]) < 10:
                    entry["lines"].append(line)

        if self.target.target_type == "artifact":
            from .malware import file_digests
            for kind, value in file_digests(self.path).items():
                record(kind, value, None)
        lines = 0
        for lines, line in enumerate(self.text_lines(), 1):
            for kind, pattern in _PATTERNS.items():
                if feed[kind]:
                    for value in set(pattern.findall(line)):
                        record(kind, value, lines)
        findings = [self.finding(
            f"Known indicator observed: {kind}", f"The value matches the configured feed entry '{entry['label']}'.",
            Severity.HIGH, {"indicator_type": kind, "value": value, **entry},
            recommendation="Identify the affected system and check for related activity.", confidence=0.85,
            classification="threat_intelligence") for (kind, value), entry in sorted(hits.items())]
        return ({"feed_indicator_count": total, "lines_examined": lines, "matched_indicators": len(hits),
                 "input_truncated": self.input_truncated}, findings,
                f"{len(hits)} of {total} feed indicator(s) were observed.")


class VirusTotalScanner(DefensiveScanner):
    """Look up a file's SHA-256 in VirusTotal. The file itself is never uploaded."""
    name = "virustotal"
    supported_target_types = {"artifact"}
    modules = ("requests",)
    configuration = ("TREATMIND_VIRUSTOTAL_API_KEY",)
    base_url = "https://www.virustotal.com/api/v3"

    def analyze(self):
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        client = ServiceClient("VirusTotal", {"x-apikey": os.environ["TREATMIND_VIRUSTOTAL_API_KEY"]})
        document = client.json("GET", f"{self.base_url}/files/{digest}", missing_ok=True)
        if document is None:
            return ({"sha256": digest, "known": False}, [], "VirusTotal has no record of this file. This is not proof that it is safe.")
        try:
            attributes = document["data"]["attributes"]
            stats = {key: int(value) for key, value in attributes["last_analysis_stats"].items()}
        except (KeyError, TypeError, ValueError, AttributeError):
            raise AdapterError("VirusTotal returned an unexpected response.") from None
        malicious = stats.get("malicious", 0)
        findings = []
        if malicious or stats.get("suspicious", 0):
            findings.append(self.finding(
                "File flagged by VirusTotal engines", f"{malicious} engine(s) reported this file as malicious.",
                Severity.CRITICAL if malicious >= 10 else Severity.HIGH if malicious >= 3 else Severity.MEDIUM,
                {"sha256": digest, "engine_counts": stats}, recommendation="Quarantine the file and investigate its origin.",
                confidence=min(0.95, 0.5 + malicious / 40), classification="threat_intelligence"))
        return {"sha256": digest, "known": True, "engine_counts": stats}, findings, "VirusTotal hash lookup completed."


class _IndicatorLookup(DefensiveScanner):
    def validate_target(self, target):
        super().validate_target(target)
        kind = IPAddressTarget if target.target_type == "ip" else DomainTarget
        kind(target.identifier, target.target_type, list(target.authorized_scope)).validate()


class AbuseIPDBScanner(_IndicatorLookup):
    """Look up a public IP address in AbuseIPDB."""
    name = "abuseipdb"
    supported_target_types = {"ip"}
    modules = ("requests",)
    configuration = ("TREATMIND_ABUSEIPDB_API_KEY",)
    base_url = "https://api.abuseipdb.com/api/v2"

    def analyze(self):
        if not ipaddress.ip_address(self.target.identifier).is_global:
            raise AdapterError("AbuseIPDB covers public addresses only.")
        client = ServiceClient("AbuseIPDB", {"Key": os.environ["TREATMIND_ABUSEIPDB_API_KEY"]})
        document = client.json("GET", f"{self.base_url}/check", params={"ipAddress": self.target.identifier, "maxAgeInDays": 90})
        try:
            data = document["data"]
            score = int(data["abuseConfidenceScore"])
            details = {"abuse_score": score, "report_count": int(data.get("totalReports") or 0),
                       "country": data.get("countryCode"), "usage_type": data.get("usageType"),
                       "last_reported_at": data.get("lastReportedAt")}
        except (KeyError, TypeError, ValueError):
            raise AdapterError("AbuseIPDB returned an unexpected response.") from None
        findings = [] if score < 25 else [self.finding(
            "IP address has an abuse history", f"AbuseIPDB reports an abuse score of {score}%.",
            Severity.HIGH if score >= 75 else Severity.MEDIUM, {"value": self.target.identifier, **details},
            recommendation="Review connections to this address and consider blocking it.", confidence=score / 100,
            classification="threat_intelligence")]
        return details, findings, "AbuseIPDB lookup completed."


class MISPScanner(_IndicatorLookup):
    """Search a MISP instance for an address or domain."""
    name = "misp"
    supported_target_types = {"ip", "domain"}
    modules = ("requests",)
    configuration = ("TREATMIND_MISP_URL", "TREATMIND_MISP_API_KEY")

    def analyze(self):
        client = ServiceClient("MISP", {"Authorization": os.environ["TREATMIND_MISP_API_KEY"]})
        document = client.json("POST", service_base_url("TREATMIND_MISP_URL") + "/attributes/restSearch",
                               json={"returnFormat": "json", "value": self.target.identifier, "limit": 100})
        try:
            attributes = document["response"]["Attribute"]
            matches = [{"event_id": str(item.get("event_id")), "type": item.get("type"), "category": item.get("category"),
                        "for_detection": bool(item.get("to_ids")), "event": str((item.get("Event") or {}).get("info", ""))[:200]}
                       for item in attributes]
        except (KeyError, TypeError, AttributeError):
            raise AdapterError("MISP returned an unexpected response.") from None
        actionable = any(item["for_detection"] for item in matches)
        findings = [] if not matches else [self.finding(
            "Indicator present in MISP", f"{len(matches)} MISP attribute(s) reference this value.",
            Severity.HIGH if actionable else Severity.MEDIUM, {"value": self.target.identifier, "matches": matches[:20]},
            recommendation="Review the linked MISP events.", classification="threat_intelligence")]
        return {"match_count": len(matches)}, findings, "MISP search completed."


def _window_hours() -> int:
    try:
        return min(24 * 90, max(1, int(os.getenv("TREATMIND_SIEM_WINDOW_HOURS", "24"))))
    except ValueError:
        raise AdapterError("TREATMIND_SIEM_WINDOW_HOURS must be an integer.") from None


class ElasticsearchScanner(_IndicatorLookup):
    """Find Elastic Security alerts that mention an address or domain (read-only search)."""
    name = "elasticsearch"
    supported_target_types = {"ip", "domain"}
    modules = ("requests",)
    configuration = ("TREATMIND_ELASTIC_URL", "TREATMIND_ELASTIC_API_KEY")

    def analyze(self):
        index = os.getenv("TREATMIND_ELASTIC_INDEX", ".alerts-security.alerts-*")
        if not re.fullmatch(r"[A-Za-z0-9._*,-]{1,200}", index) or index.strip("*,") == "":
            raise AdapterError("TREATMIND_ELASTIC_INDEX must name an index or a prefixed pattern.")
        hours = _window_hours()
        fields = (["source.ip", "destination.ip", "host.ip"] if self.target.target_type == "ip"
                  else ["host.name", "destination.domain", "dns.question.name", "url.domain"])
        query = {"size": 100, "sort": [{"@timestamp": "desc"}], "query": {"bool": {
            "filter": [{"range": {"@timestamp": {"gte": f"now-{hours}h"}}}],
            "should": [{"term": {field: self.target.identifier}} for field in fields], "minimum_should_match": 1}}}
        client = ServiceClient("Elasticsearch", {"Authorization": "ApiKey " + os.environ["TREATMIND_ELASTIC_API_KEY"]})
        document = client.json("POST", f"{service_base_url('TREATMIND_ELASTIC_URL')}/{quote(index, safe='*,.-')}/_search", json=query)
        try:
            hits = document["hits"]["hits"]
            total = document["hits"].get("total", len(hits))
            total = int(total["value"] if isinstance(total, dict) else total)
            grouped: dict[str, dict] = {}
            for hit in hits:
                source = hit["_source"]
                rule = (source.get("kibana.alert.rule.name") or ((source.get("rule") or {}).get("name"))
                        or ((source.get("event") or {}).get("action")) or "alert")
                level = source.get("kibana.alert.severity") or ((source.get("event") or {}).get("severity_name"))
                entry = grouped.setdefault(str(rule)[:200], {"count": 0, "level": level, "latest": source.get("@timestamp")})
                entry["count"] += 1
        except (KeyError, TypeError, ValueError, AttributeError):
            raise AdapterError("Elasticsearch returned an unexpected response.") from None
        findings = [self.finding(f"SIEM alert: {rule}", "An alert in Elasticsearch references this target.",
                                 severity_from(entry["level"]),
                                 {"value": self.target.identifier, "count": entry["count"], "latest_at": entry["latest"]},
                                 recommendation="Open the alert in the SIEM and follow the response procedure.",
                                 classification="siem_alert") for rule, entry in sorted(grouped.items())]
        return {"alert_total": total, "alerts_examined": len(hits), "window_hours": hours}, findings, "Elasticsearch alert search completed."


class SplunkScanner(_IndicatorLookup):
    """Summarize Splunk notable events that mention an address or domain (read-only search)."""
    name = "splunk"
    supported_target_types = {"ip", "domain"}
    modules = ("requests",)
    configuration = ("TREATMIND_SPLUNK_URL", "TREATMIND_SPLUNK_API_KEY")

    def analyze(self):
        index = os.getenv("TREATMIND_SPLUNK_INDEX", "notable")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", index):
            raise AdapterError("TREATMIND_SPLUNK_INDEX must be a single index name.")
        hours = _window_hours()
        earliest = datetime.now(timezone.utc) - timedelta(hours=hours)
        # The identifier passed IP/hostname validation, so it cannot contain SPL syntax.
        search = f'search index="{index}" "{self.target.identifier}" | stats count by search_name urgency | head 100'
        client = ServiceClient("Splunk", {"Authorization": "Bearer " + os.environ["TREATMIND_SPLUNK_API_KEY"]}, timeout=45.0)
        body = client.request("POST", service_base_url("TREATMIND_SPLUNK_URL") + "/services/search/jobs/export",
                              data={"search": search, "output_mode": "json", "earliest_time": str(int(earliest.timestamp())),
                                    "latest_time": "now"})
        rows = []
        for line in body.decode("utf-8", "replace").splitlines():
            if line.strip():
                try:
                    result = json.loads(line)
                except ValueError:
                    raise AdapterError("Splunk returned an unexpected response.") from None
                if isinstance(result, dict) and isinstance(result.get("result"), dict) and not result.get("preview"):
                    rows.append(result["result"])
        findings = [self.finding(f"SIEM alert: {row.get('search_name', 'notable event')}", "A Splunk notable event references this target.",
                                 severity_from(row.get("urgency")), {"value": self.target.identifier, "count": row.get("count")},
                                 recommendation="Open the notable event in Splunk and follow the response procedure.",
                                 classification="siem_alert") for row in rows]
        return {"alert_groups": len(rows), "window_hours": hours}, findings, "Splunk alert search completed."


SCANNERS = (IndicatorMatchScanner, VirusTotalScanner, AbuseIPDBScanner, MISPScanner, ElasticsearchScanner, SplunkScanner)
