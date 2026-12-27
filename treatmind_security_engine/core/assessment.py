"""Evidence-preserving Phase 9 finding normalization, correlation, and risk scoring."""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass, field
from difflib import SequenceMatcher
from typing import Any

from .coverage import CoverageReport, coverage_from_executions
from .result import ExecutionStatus, Finding, FindingKind, Severity, ToolExecution


SEVERITY_ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFORMATIONAL": 1, "UNKNOWN": 0}
KIND_ORDER = {FindingKind.OBSERVATION.value: 0, FindingKind.POTENTIAL.value: 1, FindingKind.STRONG_INDICATION.value: 2, FindingKind.CONFIRMED.value: 3}
SEVERITY_BASE = {"CRITICAL": 100.0, "HIGH": 80.0, "MEDIUM": 60.0, "LOW": 35.0, "INFORMATIONAL": 15.0, "UNKNOWN": 0.0}
SEVERITY_ALIASES = {"INFO": "INFORMATIONAL", "INFORMATION": "INFORMATIONAL", "MODERATE": "MEDIUM", "WARNING": "MEDIUM", "ERROR": "HIGH"}
STATUS_WEIGHT = {ExecutionStatus.COMPLETED.value: 1.0, ExecutionStatus.FAILED.value: 0.2}
# How far the origin of a result supports it. "tool_output" is what a real tool reported about the real target.
# "external" is what an outside service says about it, "unknown" is a program's own scanner that does not state its origin.
PROVENANCE = {"live": 1.0, "tool_output": 1.0, "static": 0.9, "local": 0.9, "external": 0.9, "unknown": 0.75, "unverified": 0.6, "mocked": 0.0}
CONFIDENCE_FORMULA = "confidence of the tool x (0.4 + 0.6 x quality of the evidence) x origin of the result x completion of the run"
STATIC_TOOLS = {"pefile", "lief", "capstone", "pwntools", "angr", "construct", "ropper"}
_ORIGIN_BY_ACCESS = {"none": "local", "target": "live", "external_service": "external"}


def origin_of(tool: str, *stated: Any) -> str:
    """Where a result comes from: what the tool states, else what the reviewed catalog says about it."""
    found = next((str(item) for item in stated if item), None)
    if found:
        return found.casefold()
    if tool in STATIC_TOOLS:
        return "static"
    from ..registry.platform_catalog import tool_profile  # the catalog imports parts of the core
    profile = tool_profile(tool)
    return _ORIGIN_BY_ACCESS.get(profile.network, "unknown") if profile is not None else "unknown"


CATEGORY_BY_TOOL = {
    "nmap": "network", "scapy": "network", "pyshark": "network", "dpkt": "network", "netaddr": "network", "netifaces": "network", "impacket": "infrastructure", "ldap3": "infrastructure", "docker": "infrastructure",
    "requests": "web", "httpx": "web", "aiohttp": "web", "beautifulsoup4": "web", "selenium": "web", "playwright": "web", "wafw00f": "web", "mitmproxy": "web",
    "passlib": "authentication", "bcrypt": "authentication", "argon2-cffi": "authentication", "pyjwt": "authentication", "python-jose": "authentication",
    "pefile": "binary", "lief": "binary", "capstone": "binary", "keystone": "binary", "ropper": "binary", "pwntools": "binary", "angr": "binary", "frida": "binary", "unicorn": "binary", "construct": "binary",
    "dns": "reconnaissance", "whois": "reconnaissance", "ipwhois": "reconnaissance", "shodan": "reconnaissance", "censys": "reconnaissance",
}
ASSET_KEYS = ("affected_asset", "asset", "host", "hostname", "ip", "address", "endpoint", "url", "file_name", "sha256")
ENDPOINT_KEYS = ("endpoint", "url", "path", "service", "port", "protocol")
EVIDENCE_IDENTITY_KEYS = {"cve", "cwe", "rule_id", "check_id", "issue_id", "vulnerability_id", "host", "hostname", "ip", "address", "endpoint", "url", "path", "port", "service", "protocol", "algorithm", "scheme", "sha256", "file_name", "section", "certificate_fingerprint", "tls_version", "auth_method"}


def _field(obj: Any, key: str, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _norm(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip()).casefold()


def _status(value: Any) -> str:
    return getattr(value, "value", str(value or "UNKNOWN")).upper()


def _severity(value: Any) -> str:
    value = getattr(value, "value", value)
    if value is None:
        return "UNKNOWN"
    normalized = _norm(value).upper()
    normalized = SEVERITY_ALIASES.get(normalized, normalized)
    return normalized if normalized in SEVERITY_ORDER else "UNKNOWN"


def _evidence_quality(evidence: dict[str, Any]) -> float:
    populated = sum(1 for key, value in evidence.items() if str(key).casefold() not in {"evidence_mode", "mocked", "source", "timestamp"} and value not in (None, "", [], {}))
    return 0.0 if populated == 0 else min(0.95, 0.35 + 0.15 * min(populated, 4))


def _confidence_band(score: float, status: str, mode: str, explicit_confirmed: bool, evidence_quality: float) -> str:
    if status != ExecutionStatus.COMPLETED.value or mode == "mocked" or evidence_quality == 0:
        return "Unverified result"
    if explicit_confirmed:
        return "Confirmed evidence"
    if score >= 0.75:
        return "Strong indication"
    if score >= 0.4:
        return "Weak indication"
    return "Unverified result"


@dataclass
class NormalizedFinding:
    source_finding_id: str
    title: str
    description: str
    category: str | None
    target_id: str
    target: dict[str, Any]
    affected_asset: str
    affected_endpoint: str | None
    source_scanner: str
    source_tool: str
    severity: str
    source_confidence: float
    confidence_score: float
    confidence_tier: str
    evidence_quality: float
    evidence: dict[str, Any]
    references: list[str]
    remediation: str | None
    detection_timestamp: str | None
    technical_metadata: dict[str, Any]
    classification: str | None
    cve: str | None
    cwe: str | None
    scanner_status: str
    evidence_mode: str
    original_finding: dict[str, Any]
    confidence_explained: dict[str, Any] = field(default_factory=dict)


@dataclass
class ConsolidatedFinding:
    canonical_finding_id: str
    title: str
    description: str
    category: str | None
    target_ids: list[str]
    affected_asset: str
    affected_endpoints: list[str]
    source_scanners: list[str]
    source_tools: list[str]
    source_finding_ids: list[str]
    severity: str
    confidence_score: float
    confidence_tier: str
    evidence_quality: float
    evidence_records: list[dict[str, Any]]
    references: list[str]
    remediation: list[str]
    detection_timestamps: list[str]
    technical_metadata: list[dict[str, Any]]
    classification: str | None
    cve: str | None
    cwe: str | None
    duplicate_reasons: list[str]
    source_findings: list[NormalizedFinding]
    risk_score: float = 0.0
    risk_level: str = "UNKNOWN"
    priority: int | None = None
    source_confidence: float | None = None       # what the tool stated; the highest one if several tools agree
    correlation_confidence: float | None = None  # of the strongest link to a finding of another tool; it does not change confidence_score
    kind: str = FindingKind.OBSERVATION.value
    cvss_score: float | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    affected_product: str | None = None
    affected_version: str | None = None
    detection_methods: list[str] = field(default_factory=list)
    verification_status: str = ""
    target_type: str | None = None


@dataclass
class CorrelationGroup:
    correlation_id: str
    finding_ids: list[str]
    relationship_type: str
    scanners_involved: list[str]
    evidence_support: list[dict[str, Any]]
    confidence_score: float
    interpretation: str = "Related observations; correlation does not establish exploitability."


@dataclass
class ConsolidatedAssessment:
    assessment_id: str
    target: dict[str, Any]
    assessed_at: str
    overall_risk_score: float
    overall_risk_level: str
    confidence_summary: dict[str, Any]
    total_findings: int
    findings_by_severity: dict[str, int]
    deduplicated_findings: list[ConsolidatedFinding]
    correlated_finding_groups: list[CorrelationGroup]
    prioritized_findings: list[ConsolidatedFinding]
    scanner_execution_summary: dict[str, Any]
    successful_scanner_count: int
    failed_scanner_count: int
    skipped_scanner_count: int
    unavailable_scanner_count: int
    configuration_required_scanner_count: int
    assessment_warnings: list[str]
    evidence_references: list[dict[str, Any]]
    asset_risks: dict[str, dict[str, Any]]
    coverage: dict[str, Any] = field(default_factory=dict)
    status: dict[str, Any] = field(default_factory=dict)
    findings_by_kind: dict[str, int] = field(default_factory=dict)
    risk_methodology: str = "severity_base × confidence × evidence_quality × evidence-backed exposure factor; scores capped at 100"


class ConfidenceAssessor:
    """Confidence is independent of severity; mocks/unavailable runs never become confirmed."""
    def assess(self, raw_confidence: Any, evidence: dict[str, Any], status: str, mode: str, classification: str | None):
        explained = self.explain(raw_confidence, evidence, status, mode, classification)
        return explained["normalized_confidence"], explained["tier"], explained["evidence_quality"]

    def explain(self, raw_confidence: Any, evidence: dict[str, Any], status: str, mode: str, classification: str | None) -> dict[str, Any]:
        """Every number on the way from the confidence of the tool to the one in the report."""
        try:
            raw = float(raw_confidence)
            if not math.isfinite(raw):
                raw = 0.5
        except (TypeError, ValueError):
            raw = 0.5
        raw = min(1.0, max(0.0, raw))
        evidence_quality = _evidence_quality(evidence)
        provenance_factor = PROVENANCE.get(mode, 0.6)
        completion_factor = STATUS_WEIGHT.get(status, 0.15)
        # A lack of evidence cannot raise confidence; empty evidence remains unverified.
        evidence_factor = 0.4 + 0.6 * evidence_quality
        score = raw * evidence_factor * provenance_factor * completion_factor
        explicit = bool(evidence.get("verified") is True or (classification or "").casefold().startswith("confirmed_"))
        tier = _confidence_band(score, status, mode, explicit, evidence_quality)
        return {"source_confidence": round(raw, 4), "evidence_quality": evidence_quality, "evidence_factor": round(evidence_factor, 4), "origin": mode,
                "origin_factor": provenance_factor, "completion_factor": completion_factor, "normalized_confidence": round(score, 4), "tier": tier, "formula": CONFIDENCE_FORMULA}

    @staticmethod
    def combine(items: list[NormalizedFinding]) -> tuple[float, str]:
        # Keep one best observation per scanner; scanner count boosts confidence only.
        by_scanner = {}
        for item in items:
            by_scanner[item.source_scanner] = max(by_scanner.get(item.source_scanner, 0.0), item.confidence_score)
        confidence = 1.0
        for score in by_scanner.values():
            confidence *= 1.0 - score
        confidence = min(0.98, 1.0 - confidence)
        tiers = {x.confidence_tier for x in items}
        if "Confirmed evidence" in tiers and confidence > 0:
            tier = "Confirmed evidence"
        elif confidence >= 0.75:
            tier = "Strong indication"
        elif confidence >= 0.4:
            tier = "Weak indication"
        else:
            tier = "Unverified result"
        return round(confidence, 4), tier


class FindingNormalizer:
    """Normalize scanner findings without discarding the original finding/evidence."""
    def __init__(self, confidence_assessor: ConfidenceAssessor | None = None):
        self.confidence_assessor = confidence_assessor or ConfidenceAssessor()

    def normalize(self, executions: list[ToolExecution], target: Any = None) -> list[NormalizedFinding]:
        normalized = []
        target_id = str(_field(target, "target_id", ""))
        target_info = {
            "target_id": target_id,
            "target_type": _field(target, "target_type"),
            "identifier": _field(target, "identifier"),
        }
        for execution in executions:
            status = _status(_field(execution, "status"))
            exec_tool = str(_field(execution, "tool", "unknown") or "unknown")
            details = _field(execution, "details", {}) or {}
            if not isinstance(details, dict):
                details = {}
            for finding in (_field(execution, "findings", []) or []):
                evidence_value = _field(finding, "evidence", {}) or {}
                evidence = {str(key): copy.deepcopy(value) for key, value in evidence_value.items()} if isinstance(evidence_value, dict) else {"original_evidence": copy.deepcopy(evidence_value)}
                tool = str(_field(finding, "tool", "") or exec_tool)
                scanner = tool or exec_tool
                mode = origin_of(scanner, details.get("evidence_mode"), evidence.get("evidence_mode"))
                classification = _field(finding, "classification")
                source_confidence = _field(finding, "confidence", 0.5)
                explained = self.confidence_assessor.explain(source_confidence, evidence, status, mode, classification)
                confidence, tier, evidence_quality = explained["normalized_confidence"], explained["tier"], explained["evidence_quality"]
                source_target_id = str(_field(finding, "target_id", "") or target_id)
                asset = next((str(evidence[k]) for k in ASSET_KEYS if evidence.get(k) not in (None, "", [], {})), None) or str(target_info.get("identifier") or source_target_id or "unknown")
                endpoint = next((str(evidence[k]) for k in ENDPOINT_KEYS if evidence.get(k) not in (None, "", [], {})), None)
                cve = _field(finding, "cve") or evidence.get("cve")
                cwe = _field(finding, "cwe") or evidence.get("cwe")
                refs = []
                for value in [cve, cwe, *(evidence.get("references", []) if isinstance(evidence.get("references", []), list) else []), *(_field(finding, "references") or [])]:
                    if value and str(value) not in refs:
                        refs.append(str(value))
                category = _field(finding, "category") or evidence.get("category") or CATEGORY_BY_TOOL.get(scanner)
                original = asdict(finding) if hasattr(finding, "__dataclass_fields__") else copy.deepcopy(finding) if isinstance(finding, dict) else {"title": str(_field(finding, "title", "")), "description": str(_field(finding, "description", "")), "evidence": copy.deepcopy(evidence)}
                source_id = str(_field(finding, "finding_id", "") or hashlib.sha256(_json([source_target_id, scanner, _field(finding, "title", ""), evidence]).encode()).hexdigest()[:24])
                finding_target_info = copy.deepcopy(target_info)
                finding_target_info["target_id"] = source_target_id
                normalized.append(NormalizedFinding(
                    source_finding_id=source_id,
                    title=str(_field(finding, "title", "Untitled finding") or "Untitled finding"),
                    description=str(_field(finding, "description", "") or ""),
                    category=str(category) if category else None,
                    target_id=source_target_id,
                    target=finding_target_info,
                    affected_asset=asset,
                    affected_endpoint=endpoint,
                    source_scanner=scanner,
                    source_tool=exec_tool,
                    severity=_severity(_field(finding, "severity")),
                    source_confidence=round(min(1.0, max(0.0, float(source_confidence))) if isinstance(source_confidence, (int, float)) and math.isfinite(float(source_confidence)) else 0.5, 4),
                    confidence_score=confidence,
                    confidence_tier=tier,
                    evidence_quality=evidence_quality,
                    evidence=evidence,
                    references=refs,
                    remediation=_field(finding, "recommendation") or _field(finding, "remediation"),
                    detection_timestamp=_field(finding, "timestamp") or _field(finding, "detected_at"),
                    technical_metadata=copy.deepcopy(_field(finding, "technical_metadata", {}) or {}),
                    classification=str(classification) if classification else None,
                    cve=str(cve) if cve else None,
                    cwe=str(cwe) if cwe else None,
                    scanner_status=status,
                    evidence_mode=mode,
                    original_finding=original,
                    confidence_explained=explained,
                ))
        return normalized


def _shared_identity_evidence(left: dict[str, Any], right: dict[str, Any]) -> list[tuple[str, str]]:
    matches = []
    for key in sorted(set(left) & set(right)):
        if key.casefold() in EVIDENCE_IDENTITY_KEYS and left[key] not in (None, "", [], {}) and _json(left[key]) == _json(right[key]):
            matches.append((key, _json(left[key])))
    return matches


def _same_asset(left: NormalizedFinding, right: NormalizedFinding) -> bool:
    return left.target_id == right.target_id and _norm(left.affected_asset) == _norm(right.affected_asset)


class FindingDeduplicator:
    """Conservative deterministic merging. Title similarity alone never merges records."""
    @staticmethod
    def _match(left: NormalizedFinding, right: NormalizedFinding) -> str | None:
        if left.target_id != right.target_id or not _same_asset(left, right):
            return None
        endpoint_compatible = not left.affected_endpoint or not right.affected_endpoint or _norm(left.affected_endpoint) == _norm(right.affected_endpoint)
        if endpoint_compatible and left.cve and right.cve and left.cve.casefold() == right.cve.casefold():
            return "Same CVE identifier and affected asset"
        shared = _shared_identity_evidence(left.evidence, right.evidence)
        if not shared:
            return None
        descriptions_match = SequenceMatcher(None, _norm(left.description), _norm(right.description)).ratio() >= 0.94
        issue_keys = {"rule_id", "check_id", "issue_id", "vulnerability_id"}
        same_explicit_issue = any(key in issue_keys for key, _ in shared)
        if endpoint_compatible and same_explicit_issue:
            return "Same asset, matching issue identifier, and technical evidence: " + ", ".join(k for k, _ in shared)
        # Classification, CWE, category, or title alone is too broad; description and
        # endpoint-aware technical evidence must also agree.
        if endpoint_compatible and bool(_norm(left.description)) and descriptions_match and (left.classification == right.classification or (left.cwe and right.cwe and left.cwe.casefold() == right.cwe.casefold())):
            return "Same asset, endpoint-compatible evidence, and near-identical descriptions"
        return None

    @staticmethod
    def _stable_id(items: list[NormalizedFinding]) -> str:
        signatures = []
        for item in items:
            signatures.append([item.target_id, _norm(item.affected_asset), _norm(item.affected_endpoint), _norm(item.title), item.category, item.classification, item.cve, item.cwe, item.evidence])
        return "finding-" + hashlib.sha256(_json(sorted(signatures, key=_json)).encode()).hexdigest()[:20]

    def deduplicate(self, findings: list[NormalizedFinding]) -> list[ConsolidatedFinding]:
        groups: list[list[NormalizedFinding]] = []
        group_reasons: list[set[str]] = []
        for finding in sorted(findings, key=lambda x: (x.target_id, _norm(x.affected_asset), _norm(x.title), x.source_scanner, x.source_finding_id)):
            candidates = []
            for index, group in enumerate(groups):
                matches = [self._match(finding, member) for member in group]
                if matches and all(matches):
                    candidates.append((index, matches))
            if candidates:
                index, matches = candidates[0]
                groups[index].append(finding)
                group_reasons[index].update(matches)
            else:
                groups.append([finding])
                group_reasons.append(set())
        output = []
        for items, duplicate_reasons_set in zip(groups, group_reasons):
            items.sort(key=lambda x: (x.source_scanner, x.source_finding_id, x.title))
            severity = max((x.severity for x in items), key=lambda x: SEVERITY_ORDER[x])
            confidence, tier = ConfidenceAssessor.combine(items)
            evidence_records = [{"source_finding_id": x.source_finding_id, "source_scanner": x.source_scanner, "source_tool": x.source_tool, "scanner_status": x.scanner_status, "evidence_mode": x.evidence_mode, "evidence": copy.deepcopy(x.evidence)} for x in items]
            duplicate_reasons = sorted(duplicate_reasons_set)
            first = items[0]
            strongest = max(items, key=lambda x: KIND_ORDER.get(x.original_finding.get("kind"), 0)).original_finding
            scored = next((x.original_finding for x in items if x.original_finding.get("cvss_score") is not None), {})
            product = next((x.original_finding for x in items if x.original_finding.get("affected_product")), {})
            output.append(ConsolidatedFinding(
                canonical_finding_id=self._stable_id(items), title=first.title, description=first.description,
                category=first.category, target_ids=sorted({x.target_id for x in items}),
                affected_asset=first.affected_asset,
                affected_endpoints=sorted({x.affected_endpoint for x in items if x.affected_endpoint}),
                source_scanners=sorted({x.source_scanner for x in items}),
                source_tools=sorted({x.source_tool for x in items}),
                source_finding_ids=sorted({x.source_finding_id for x in items}),
                severity=severity, confidence_score=confidence, confidence_tier=tier,
                evidence_quality=max((x.evidence_quality for x in items), default=0.0),
                evidence_records=evidence_records,
                references=sorted({ref for x in items for ref in x.references}),
                remediation=sorted({x.remediation for x in items if x.remediation}),
                detection_timestamps=sorted({x.detection_timestamp for x in items if x.detection_timestamp}),
                technical_metadata=[copy.deepcopy(x.technical_metadata) for x in items if x.technical_metadata],
                classification=first.classification,
                cve=next((x.cve for x in items if x.cve), None), cwe=next((x.cwe for x in items if x.cwe), None),
                duplicate_reasons=duplicate_reasons, source_findings=items,
                source_confidence=max(x.source_confidence for x in items), kind=strongest.get("kind") or FindingKind.OBSERVATION.value,
                cvss_score=scored.get("cvss_score"), cvss_version=scored.get("cvss_version"), cvss_vector=scored.get("cvss_vector"),
                affected_product=product.get("affected_product"), affected_version=product.get("affected_version"),
                detection_methods=sorted({x.original_finding["detection_method"] for x in items if x.original_finding.get("detection_method")}),
                verification_status=strongest.get("verification_status") or "", target_type=first.target.get("target_type"),
            ))
        output.sort(key=lambda x: x.canonical_finding_id)
        return output


class FindingCorrelator:
    """Deterministic cross-category links backed by shared technical evidence."""
    NETWORK_TOOLS = {"nmap", "impacket", "scapy", "pyshark", "dpkt"}
    INFRA_TOOLS = {"impacket", "ldap3", "docker"}
    WEB_TOOLS = {"requests", "httpx", "aiohttp", "beautifulsoup4", "selenium", "playwright", "wafw00f", "mitmproxy"}
    AUTH_TOOLS = {"passlib", "bcrypt", "argon2-cffi", "pyjwt", "python-jose"}
    BINARY_TOOLS = {"pefile", "lief", "capstone", "keystone", "ropper", "pwntools", "angr", "frida", "unicorn", "construct"}

    @staticmethod
    def _values(finding: ConsolidatedFinding) -> dict[str, Any]:
        values = {}
        for source in finding.source_findings:
            for key, value in source.evidence.items():
                if key.casefold() in EVIDENCE_IDENTITY_KEYS and value not in (None, "", [], {}):
                    values.setdefault(key.casefold(), []).append(value)
        return {key: vals[0] for key, vals in values.items() if all(_json(v) == _json(vals[0]) for v in vals)}

    @staticmethod
    def _endpoints(finding: ConsolidatedFinding) -> set[tuple[str, int]]:
        """Host and TCP port pairs in the evidence. Nmap records an address and a list of open ports."""
        endpoints = set()
        for source in finding.source_findings:
            evidence = source.evidence
            host = evidence.get("host") or evidence.get("address")
            listed = [item.get("port") for item in evidence.get("ports") or [] if item.get("protocol") == "tcp"]
            endpoints.update((host, port) for port in (evidence.get("port"), *listed) if host and port)
        return endpoints

    def _relationship(self, left: ConsolidatedFinding, right: ConsolidatedFinding, shared: dict[str, Any]) -> str | None:
        ltools, rtools = set(left.source_scanners), set(right.source_scanners)
        combined = ltools | rtools
        if ltools & rtools or not shared:
            return None
        if (combined & self.NETWORK_TOOLS) and (combined & self.INFRA_TOOLS) and ("service" in shared or "port" in shared):
            return "exposed_service_and_infrastructure_configuration"
        if ((ltools & self.WEB_TOOLS) and (rtools & {"requests", "httpx", "aiohttp", "mitmproxy"})) or ((rtools & self.WEB_TOOLS) and (ltools & {"requests", "httpx", "aiohttp", "mitmproxy"})):
            if ("endpoint" in shared or "url" in shared or "host" in shared) and (set(shared) & {"tls_version", "certificate_fingerprint", "protocol"}):
                return "web_and_tls_configuration"
        if ltools & self.AUTH_TOOLS and rtools & self.AUTH_TOOLS and set(shared) & {"algorithm", "scheme", "auth_method"}:
            return "authentication_configuration_relationship"
        if ((ltools & self.BINARY_TOOLS) and (rtools & self.INFRA_TOOLS)) or ((rtools & self.BINARY_TOOLS) and (ltools & self.INFRA_TOOLS)):
            if set(shared) & {"sha256", "file_name"}:
                return "binary_and_infrastructure_artifact"
        return None

    def correlate(self, findings: list[ConsolidatedFinding]) -> list[CorrelationGroup]:
        output = []
        for i, left in enumerate(findings):
            left_values = self._values(left)
            for right in findings[i + 1:]:
                if not set(left.target_ids) & set(right.target_ids):
                    continue
                left_verified_scanners = {x.source_scanner for x in left.source_findings if x.scanner_status == ExecutionStatus.COMPLETED.value and x.evidence_mode != "mocked"}
                right_verified_scanners = {x.source_scanner for x in right.source_findings if x.scanner_status == ExecutionStatus.COMPLETED.value and x.evidence_mode != "mocked"}
                if not left_verified_scanners or not right_verified_scanners or left_verified_scanners & right_verified_scanners:
                    continue
                right_values = self._values(right)
                shared = {key: left_values[key] for key in sorted(set(left_values) & set(right_values)) if _json(left_values[key]) == _json(right_values[key])}
                if sorted(left.source_scanners + right.source_scanners) == ["impacket", "nmap"]:
                    # Both must have seen the same service: one host and one port, not only one of them.
                    common = sorted(self._endpoints(left) & self._endpoints(right))
                    shared = dict(zip(("host", "port"), common[0])) if common else {}
                    relation = "exposed_service_and_infrastructure_configuration" if common else None
                else:
                    relation = self._relationship(left, right, shared)
                if not relation:
                    continue
                support = [{"field": key, "value": value} for key, value in shared.items()]
                confidence = min(0.95, 0.45 + 0.1 * min(3, len(support)) + 0.25 * min(left.confidence_score, right.confidence_score))
                identifiers = sorted([left.canonical_finding_id, right.canonical_finding_id])
                correlation_id = "correlation-" + hashlib.sha256(_json([identifiers, relation, support]).encode()).hexdigest()[:16]
                output.append(CorrelationGroup(correlation_id, identifiers, relation, sorted(set(left.source_scanners + right.source_scanners)), support, round(confidence, 4)))
        output.sort(key=lambda x: x.correlation_id)
        return output


class RiskAssessmentEngine:
    """Documented 0-100 risk model; corroboration changes confidence, not finding count."""
    def __init__(self, severity_base: dict[str, float] | None = None):
        self.severity_base = {**SEVERITY_BASE, **(severity_base or {})}

    @staticmethod
    def risk_level(score: float, no_findings: bool = False) -> str:
        if no_findings:
            return "UNKNOWN"
        if score >= 75:
            return "CRITICAL"
        if score >= 50:
            return "HIGH"
        if score >= 30:
            return "MEDIUM"
        if score >= 10:
            return "LOW"
        return "INFORMATIONAL"

    @staticmethod
    def _exposure_factor(findings: list[NormalizedFinding]) -> float:
        values = [str(x.evidence.get("exposure_context", "")).casefold() for x in findings]
        if any(value in {"public", "internet", "external"} for value in values):
            return 1.15
        if any(value in {"internal", "private", "loopback"} for value in values):
            return 0.9
        return 1.0

    def assess(self, findings: list[ConsolidatedFinding], assessment_id: str, target: Any, scope: list[str], started_at: str, completed_at: str, executions: list[ToolExecution], correlations: list[CorrelationGroup], *, coverage: CoverageReport | None = None, lifecycle: dict[str, Any] | None = None) -> ConsolidatedAssessment:
        for item in findings:
            evidence_factor = item.evidence_quality
            exposure_factor = self._exposure_factor(item.source_findings)
            item.risk_score = round(min(100.0, self.severity_base.get(item.severity, 0.0) * item.confidence_score * evidence_factor * exposure_factor), 2)
            item.risk_level = self.risk_level(item.risk_score)
        severity_counts = {severity: 0 for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN")}
        risk_distribution = {level: 0 for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")}
        for finding in findings:
            severity_counts[finding.severity] += 1
            risk_distribution[finding.risk_level] += 1
        for finding in findings:
            linked = [group.confidence_score for group in correlations if finding.canonical_finding_id in group.finding_ids]
            finding.correlation_confidence = max(linked, default=None)
        asset_items: dict[str, list[ConsolidatedFinding]] = {}
        for finding in findings:
            asset_items.setdefault(finding.affected_asset or finding.target_ids[0], []).append(finding)
        asset_risks = {}
        for asset, items in sorted(asset_items.items()):
            scores = sorted((x.risk_score for x in items), reverse=True)
            score = min(100.0, scores[0] + 0.15 * sum(scores[1:]))
            asset_risks[asset] = {"risk_score": round(score, 2), "risk_level": self.risk_level(score), "finding_count": len(items)}
        target_scores = sorted((x["risk_score"] for x in asset_risks.values()), reverse=True)
        overall_score = min(100.0, target_scores[0] + 0.1 * sum(target_scores[1:])) if target_scores else 0.0
        overall_level = self.risk_level(overall_score, no_findings=not findings)
        prioritized = sorted(findings, key=lambda x: (-x.risk_score, -SEVERITY_ORDER.get(x.severity, 0), -x.confidence_score, x.canonical_finding_id))
        for position, finding in enumerate(prioritized, 1):
            finding.priority = position
        if findings:
            average_confidence = round(sum(x.confidence_score for x in findings) / len(findings), 4)
            tier_counts = {tier: sum(1 for x in findings if x.confidence_tier == tier) for tier in ("Confirmed evidence", "Strong indication", "Weak indication", "Unverified result")}
            confidence_summary = {"mean_score": average_confidence, "label": "Evidence confidence; not severity", "tier_counts": tier_counts,
                                  "mean_source_confidence": round(sum(x.source_confidence or 0 for x in findings) / len(findings), 4), "formula": CONFIDENCE_FORMULA}
        else:
            confidence_summary = {"mean_score": None, "label": "Unverified result", "tier_counts": {"Confirmed evidence": 0, "Strong indication": 0, "Weak indication": 0, "Unverified result": 0}}
        counts = {status.value: 0 for status in ExecutionStatus}
        execution_rows = []
        for execution in executions:
            status = _status(execution.status)
            counts[status] = counts.get(status, 0) + 1
            details = execution.details if isinstance(execution.details, dict) else {}
            mode = str(details.get("evidence_mode", "unknown")).casefold()
            execution_rows.append({"tool": execution.tool, "status": status, "evidence_mode": mode,
                                   "message": execution.message, "duration_seconds": round(float(execution.duration_seconds or 0), 4),
                                   "details": copy.deepcopy(details)})
        warnings = []
        for row in execution_rows:
            if row["status"] != ExecutionStatus.COMPLETED.value:
                warnings.append(f"Scanner {row['tool']} did not complete ({row['status']}); this is incomplete coverage, not a clean result.")
            if row["evidence_mode"] == "mocked":
                warnings.append(f"Scanner {row['tool']} evidence is mocked and is not a real-world security finding.")
        if any(source.evidence_mode == "mocked" for item in findings for source in item.source_findings) and not any("evidence is mocked" in warning for warning in warnings):
            warnings.append("Mocked evidence was retained for traceability, marked unverified, and excluded from risk scoring.")
        coverage = coverage or coverage_from_executions(getattr(target, "target_type", None), executions)
        named = {row["tool"] for row in execution_rows if row["status"] != ExecutionStatus.COMPLETED.value}
        for item in coverage.items:
            if item.category not in (None, "successful") and item.tool_id not in named:
                warnings.append(f"{item.tool_id} is not covered ({item.category.replace('_', ' ')}): {item.explanation or item.reason_code.replace('_', ' ')}"[:600])
        if not findings:
            warnings.append("No findings were returned; absence of findings does not establish that the target is secure.")
        if not executions:
            warnings.append("No compatible scanners executed for this target.")
        evidence_refs = []
        for item in findings:
            for record in item.evidence_records:
                evidence_refs.append({"canonical_finding_id": item.canonical_finding_id, "source_finding_id": record["source_finding_id"], "source_scanner": record["source_scanner"], "source_tool": record["source_tool"], "evidence": copy.deepcopy(record["evidence"])})
        # All tools that ran finished, and none of their results is made up. This is not the coverage of the assessment.
        finished = bool(execution_rows) and all(x["status"] == ExecutionStatus.COMPLETED.value and x["evidence_mode"] != "mocked" for x in execution_rows) and not any(
            source.evidence_mode == "mocked" for item in findings for source in item.source_findings)
        target_info = {"target_id": getattr(target, "target_id", ""), "target_type": getattr(target, "target_type", None), "identifier": getattr(target, "identifier", None), "scope": list(scope)}
        return ConsolidatedAssessment(
            assessment_id=assessment_id, target=target_info, assessed_at=completed_at or started_at,
            overall_risk_score=round(overall_score, 2), overall_risk_level=overall_level,
            confidence_summary=confidence_summary, total_findings=len(findings), findings_by_severity=severity_counts,
            deduplicated_findings=findings, correlated_finding_groups=correlations, prioritized_findings=prioritized,
            scanner_execution_summary={"counts": counts, "executions": execution_rows, "risk_distribution": risk_distribution, "executed_scanners_complete": finished, "coverage_complete": finished and coverage.complete},
            successful_scanner_count=counts.get(ExecutionStatus.COMPLETED.value, 0),
            failed_scanner_count=counts.get(ExecutionStatus.FAILED.value, 0),
            skipped_scanner_count=counts.get(ExecutionStatus.SKIPPED.value, 0) + counts.get(ExecutionStatus.NOT_TESTED.value, 0),
            unavailable_scanner_count=counts.get(ExecutionStatus.NOT_INSTALLED.value, 0) + counts.get(ExecutionStatus.NOT_SUPPORTED.value, 0),
            configuration_required_scanner_count=counts.get(ExecutionStatus.REQUIRES_CONFIGURATION.value, 0),
            assessment_warnings=warnings, evidence_references=evidence_refs, asset_risks=asset_risks,
            coverage={**coverage.summary(), "complete": finished and coverage.complete, "items": [item.to_dict() for item in coverage.items]},
            status={"assessment_state": None, **(lifecycle or {}), "assessment_completed": (lifecycle or {}).get("assessment_completed", True), "scanner_execution_completed": finished,
                    "coverage_complete": finished and coverage.complete},
            findings_by_kind={kind.value: sum(x.kind == kind.value for x in findings) for kind in FindingKind},
        )
