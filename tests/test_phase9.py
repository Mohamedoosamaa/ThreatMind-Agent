import json
import pytest

from _authorization import allowed, asks
from treatmind_security_engine.core import (
    BaseScanner, ConfidenceAssessor, ExecutionStatus, Finding, FindingCorrelator,
    FindingDeduplicator, FindingNormalizer, PluginManager, RiskAssessmentEngine,
    SecurityOrchestrator, Severity, ToolExecution,
)
from treatmind_security_engine.core.assessment import CATEGORY_BY_TOOL
from treatmind_security_engine.policy import DeclaredBehavior
from treatmind_security_engine.registry import build_platform_tool_registry
from treatmind_security_engine.targets import NetworkTarget


def target():
    return NetworkTarget("192.0.2.10", "network", ["192.0.2.0/24"])


def finding(title="Finding", description="Observed condition", tool="nmap", evidence=None,
            severity=Severity.MEDIUM, classification="configuration_warning", **kwargs):
    return Finding(title, description, kwargs.pop("target_id", "target-1"), tool, severity,
                   evidence=evidence or {}, confidence=kwargs.pop("confidence", 0.8),
                   classification=classification, **kwargs)


def normalize(findings, status=ExecutionStatus.COMPLETED, tool="nmap", details=None, target_obj=None):
    execution = ToolExecution(tool, status, findings=findings, details=details or {})
    return FindingNormalizer().normalize([execution], target_obj or target())


def assess_risk(findings, executions=None):
    return RiskAssessmentEngine().assess(
        findings, "assessment-test", target(), ["192.0.2.0/24"], "started", "completed",
        executions or [], [],
    )


def test_normalizer_preserves_original_finding_and_evidence_and_optional_fields():
    original = finding(evidence={"host": "192.0.2.10", "port": 443, "observed": True})
    normalized = normalize([original])[0]
    assert normalized.evidence == original.evidence
    assert normalized.original_finding["finding_id"] == original.finding_id
    assert normalized.source_scanner == "nmap"
    assert normalized.source_tool == "nmap"
    assert normalized.affected_asset == "192.0.2.10"
    assert normalized.severity == "MEDIUM"
    assert normalized.category == "network"

    sparse = normalize([{"title": "Sparse", "description": "No extra metadata"}])[0]
    assert sparse.severity == "UNKNOWN"
    assert sparse.evidence == {}
    assert sparse.references == []
    assert sparse.confidence_tier == "Unverified result"


def test_severity_normalization_unknown_and_empty_evidence_do_not_add_risk():
    item = finding(severity="not-a-severity", evidence={}, confidence=1.0)
    normalized = normalize([item])[0]
    assert normalized.severity == "UNKNOWN"
    assert normalized.evidence_quality == 0
    assert normalized.confidence_tier == "Unverified result"
    canonical = FindingDeduplicator().deduplicate([normalized])
    assessment = assess_risk(canonical, [ToolExecution("nmap", ExecutionStatus.COMPLETED, findings=[item])])
    assert canonical[0].risk_score == 0
    assert assessment.overall_risk_level == "INFORMATIONAL"


def test_mocked_evidence_is_unverified_excluded_from_risk_and_warned():
    item = finding("Mocked TLS observation", "Fixture data only.", "requests", {"host": "192.0.2.10", "port": 443}, severity=Severity.HIGH)
    execution = ToolExecution("requests", ExecutionStatus.COMPLETED, findings=[item], details={"evidence_mode": "mocked"})
    normalized = FindingNormalizer().normalize([execution], target())
    canonical = FindingDeduplicator().deduplicate(normalized)
    summary = assess_risk(canonical, [execution])
    assert canonical[0].confidence_tier == "Unverified result"
    assert canonical[0].risk_score == 0
    assert not summary.scanner_execution_summary["coverage_complete"]
    assert any("mocked" in warning for warning in summary.assessment_warnings)


def test_deduplicator_merges_supported_same_issue_and_preserves_all_sources():
    evidence_a = {"host": "192.0.2.10", "port": 445, "rule_id": "SMB-SIGNING-01", "observed": True}
    evidence_b = {"host": "192.0.2.10", "port": 445, "rule_id": "SMB-SIGNING-01", "signing_required": False}
    left = finding("SMB policy issue", "Signing is optional on this service.", "nmap", evidence_a)
    right = finding("SMB signing not required", "The service permits unsigned SMB sessions.", "impacket-smb", evidence_b)
    result = FindingDeduplicator().deduplicate(normalize([left], tool="nmap") + normalize([right], tool="impacket-smb"))
    assert len(result) == 1
    merged = result[0]
    assert merged.source_scanners == ["impacket-smb", "nmap"]
    assert len(merged.evidence_records) == 2
    assert {r["evidence"]["rule_id"] for r in merged.evidence_records} == {"SMB-SIGNING-01"}
    assert merged.duplicate_reasons and merged.canonical_finding_id.startswith("finding-")


def test_deduplicator_does_not_merge_title_only_or_distinct_endpoints():
    left = finding("Weak TLS configuration", "TLS policy should be reviewed.", "requests", {"host": "192.0.2.10", "port": 443})
    title_only = finding("Weak TLS configuration", "TLS policy should be reviewed.", "httpx", {})
    different_port = finding("Weak TLS configuration", "TLS policy should be reviewed.", "aiohttp", {"host": "192.0.2.10", "port": 8443})
    output = FindingDeduplicator().deduplicate(normalize([left, title_only, different_port], tool="requests"))
    assert len(output) == 3
    assert all(len(item.source_finding_ids) == 1 for item in output)


def test_deduplication_ids_and_order_are_deterministic():
    a = finding("Policy", "Same rule observation.", "nmap", {"host": "192.0.2.10", "rule_id": "R-1"})
    b = finding("Policy detail", "Same rule observation.", "impacket-smb", {"host": "192.0.2.10", "rule_id": "R-1"})
    items = normalize([a], tool="nmap") + normalize([b], tool="impacket-smb")
    first = FindingDeduplicator().deduplicate(items)
    second = FindingDeduplicator().deduplicate(list(reversed(items)))
    assert [x.canonical_finding_id for x in first] == [x.canonical_finding_id for x in second]


def test_same_cve_on_different_targets_is_not_deduplicated():
    a = finding("Affected dependency", "Known component issue.", "scanner-a", {"host": "one"}, cve="CVE-2026-1234", target_id="target-a")
    b = finding("Affected dependency", "Known component issue.", "scanner-b", {"host": "two"}, cve="CVE-2026-1234", target_id="target-b")
    items = normalize([a, b])
    assert len(FindingDeduplicator().deduplicate(items)) == 2


def test_finding_rejects_malformed_cve_syntax_without_claiming_existence_verification():
    with pytest.raises(ValueError, match="CVE-YYYY-NNNN syntax"):
        finding("Malformed CVE", "Synthetic", "scanner-a", {"host": "192.0.2.1"}, cve="CVE-2026-not-a-number")
    valid = finding("CVE format", "Synthetic", "scanner-a", {"host": "192.0.2.1"}, cve="cve-2026-12345")
    assert valid.cve == "cve-2026-12345"


def test_correlator_links_shared_network_service_and_infrastructure_evidence():
    network_finding = finding("Exposed SMB service", "SMB is reachable.", "nmap", {"host": "192.0.2.10", "port": 445, "service": "smb"}, classification="exposure_observation")
    infra_finding = finding("SMB signing is optional", "SMB signing configuration should be reviewed.", "ldap3", {"host": "192.0.2.10", "port": 445, "service": "smb", "signing_required": False}, classification="configuration_warning")
    normalized = normalize([network_finding], tool="nmap") + normalize([infra_finding], tool="ldap3")
    canonical = FindingDeduplicator().deduplicate(normalized)
    groups = FindingCorrelator().correlate(canonical)
    assert len(canonical) == 2
    assert len(groups) == 1
    assert groups[0].relationship_type == "exposed_service_and_infrastructure_configuration"
    assert {item["field"] for item in groups[0].evidence_support} >= {"port", "service"}
    assert 0 <= groups[0].confidence_score <= 1


def test_correlator_links_nmap_and_impacket_by_their_registered_identifiers():
    registry = build_platform_tool_registry()
    nmap, impacket = (registry.scanner_id(tool_id) for tool_id in ("nmap", "impacket"))
    evidence = {"host": "192.0.2.10", "port": 445}
    exposed = finding("Exposed SMB service", "SMB is reachable.", nmap, evidence, classification="exposure_observation")
    unsigned = finding("SMB signing not required", "The server does not require signing.", impacket,
                       {**evidence, "signing_required": False})
    canonical = FindingDeduplicator().deduplicate(normalize([exposed], tool=nmap) + normalize([unsigned], tool=impacket))
    groups = FindingCorrelator().correlate(canonical)
    assert [group.relationship_type for group in groups] == ["exposed_service_and_infrastructure_configuration"]
    assert set(groups[0].scanners_involved) == {"nmap", "impacket"}


def test_assessment_uses_only_registered_tool_identifiers():
    registry = build_platform_tool_registry()
    registered = {registry.scanner_id(item.tool_id) for item in registry.definitions()}
    groups = [value for name, value in vars(FindingCorrelator).items() if name.endswith("_TOOLS")]
    assert len(groups) == 5
    assert set().union(CATEGORY_BY_TOOL, *groups) <= registered
    assert (CATEGORY_BY_TOOL["impacket"], CATEGORY_BY_TOOL["beautifulsoup4"]) == ("infrastructure", "web")


def test_correlator_requires_cross_scanner_support_and_matching_evidence():
    a = finding("Web observation", "First distinct issue", "requests", {"host": "192.0.2.10"})
    b = finding("Infrastructure observation", "Second distinct issue", "docker", {"host": "192.0.2.10"})
    canonical = FindingDeduplicator().deduplicate(normalize([a], tool="requests") + normalize([b], tool="docker"))
    assert FindingCorrelator().correlate(canonical) == []


def test_risk_formula_confidence_and_threshold_bands():
    item = finding("External TLS issue", "Certificate configuration evidence.", "requests",
                   {"host": "192.0.2.10", "check_id": "TLS-01", "exposure_context": "public"},
                   severity=Severity.HIGH, confidence=0.8, classification="confirmed_validation_failure")
    normalized = normalize([item], details={"evidence_mode": "live"})
    canonical = FindingDeduplicator().deduplicate(normalized)
    assessment = assess_risk(canonical, [ToolExecution("requests", ExecutionStatus.COMPLETED, findings=[item], details={"evidence_mode": "live"})])
    expected_confidence = 0.8 * (0.4 + 0.6 * 0.8)
    expected_risk = min(100, 80 * expected_confidence * 0.8 * 1.15)
    assert canonical[0].confidence_score == round(expected_confidence, 4)
    assert canonical[0].risk_score == round(expected_risk, 2)
    assert canonical[0].confidence_tier == "Confirmed evidence"
    assert assessment.overall_risk_level == "HIGH"
    engine = RiskAssessmentEngine()
    assert [engine.risk_level(x) for x in (75, 50, 30, 10, 9)] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]
    assert engine.risk_level(0, no_findings=True) == "UNKNOWN"


def test_duplicates_are_one_risk_item_while_independent_sources_raise_confidence():
    ev = {"host": "192.0.2.10", "rule_id": "TLS-01", "port": 443}
    first = finding("TLS policy", "TLS policy issue.", "requests", ev, severity=Severity.HIGH)
    second = finding("TLS policy report", "TLS policy issue.", "httpx", ev, severity=Severity.HIGH)
    single = FindingDeduplicator().deduplicate(normalize([first], tool="requests"))
    combined = FindingDeduplicator().deduplicate(normalize([first], tool="requests") + normalize([second], tool="httpx"))
    assess_risk(single)
    assess_risk(combined)
    assert len(combined) == 1
    assert combined[0].confidence_score > single[0].confidence_score
    assert combined[0].risk_score > single[0].risk_score
    assert combined[0].source_scanners == ["httpx", "requests"]


def test_execution_statuses_partial_coverage_and_cleanup_failure_are_reported(tmp_path):
    class Complete(BaseScanner):
        name = "complete"
        supported_target_types = {"network"}
        declared_behavior = DeclaredBehavior(network=False)
        def run_scan(self):
            return ToolExecution(self.name, ExecutionStatus.COMPLETED, findings=[finding("Observed", "Evidence available.", self.name, {"host": self.target.identifier})])

    class Broken(BaseScanner):
        name = "broken"
        supported_target_types = {"network"}
        declared_behavior = DeclaredBehavior(network=False)
        def run_scan(self): raise RuntimeError("controlled scanner error")

    class ConstructorBroken(Complete):
        name = "constructor-broken"
        def __init__(self): raise RuntimeError("controlled constructor error")

    class CleanupBroken(Complete):
        name = "cleanup-broken"
        def run_scan(self): return ToolExecution(self.name, ExecutionStatus.COMPLETED)
        def cleanup(self): raise RuntimeError("cleanup error")

    class RequiresConfig(Complete):
        name = "configured"
        def check_dependencies(self): return False, "CONFIG: missing controlled test config"

    class Missing(Complete):
        name = "missing"
        def check_dependencies(self): return False, "Install controlled test dependency"

    class Skipped(Complete):
        name = "skipped"
        def check_dependencies(self): return False, "SKIP: incompatible controlled fixture"

    class Unsupported(Complete):
        name = "unsupported"
        def check_dependencies(self): return False, "UNSUPPORTED: controlled platform restriction"

    manager = PluginManager()
    for scanner in (Complete, Broken, ConstructorBroken, CleanupBroken, RequiresConfig, Missing, Skipped, Unsupported):
        manager.register(scanner)
    result = SecurityOrchestrator(manager, **allowed(tmp_path, approvals=asks(*(f"{scanner.name}.run" for scanner in (Complete, Broken, ConstructorBroken, CleanupBroken, RequiresConfig, Missing, Skipped, Unsupported))))).assess(target())
    summary = result.consolidated
    assert summary.successful_scanner_count == 2
    assert summary.failed_scanner_count == 3  # constructor, scanner, and cleanup errors
    assert summary.configuration_required_scanner_count == 1
    assert summary.unavailable_scanner_count == 2
    assert summary.skipped_scanner_count == 1
    assert summary.total_findings == 1
    assert any("incomplete coverage" in warning for warning in summary.assessment_warnings)


def test_empty_results_are_unknown_and_warn_against_clean_security_claim():
    result = SecurityOrchestrator(PluginManager()).assess(target())
    assert result.consolidated.overall_risk_score == 0
    assert result.consolidated.overall_risk_level == "UNKNOWN"
    assert result.consolidated.total_findings == 0
    assert any("does not establish" in warning for warning in result.consolidated.assessment_warnings)
    assert result.consolidated.successful_scanner_count == 0


def test_cli_json_and_summary_show_consolidated_assessment(monkeypatch, tmp_path, capsys):
    from treatmind_security_engine import cli

    class CliScanner(BaseScanner):
        name = "cli-test"
        supported_target_types = {"network"}
        declared_behavior = DeclaredBehavior(network=False)
        def run_scan(self):
            return ToolExecution(self.name, ExecutionStatus.COMPLETED, findings=[finding("CLI finding", "Controlled CLI evidence.", self.name, {"host": self.target.identifier, "port": 443})])

    def register_test(manager):
        manager.register(CliScanner)
        return manager

    monkeypatch.setattr(cli, "register_binary_plugins", lambda manager: manager)
    monkeypatch.setattr(cli, "register_authentication_plugins", register_test)
    monkeypatch.setattr(cli, "register_infrastructure_plugins", lambda manager: manager)
    monkeypatch.setattr(cli, "register_api_plugins", lambda manager: manager)
    monkeypatch.setattr(cli, "register_web_plugins", lambda manager: manager)
    monkeypatch.setattr(cli, "register_network_plugins", lambda manager: manager)
    monkeypatch.setattr(cli, "register_reconnaissance_plugins", lambda manager: manager)

    common = ["--target", "192.0.2.10", "--type", "network", "--scope", "192.0.2.0/24", *(part for name in asks("cli-test.run") for part in ("--approve", name))]
    assert cli.main(common + ["--summary"]) == 0
    summary_output = capsys.readouterr().out
    assert "Overall risk:" in summary_output
    assert "CLI finding" in summary_output
    output_file = tmp_path / "assessment.json"
    assert cli.main(common + ["--output", str(output_file)]) == 0
    data = json.loads(output_file.read_text(encoding="utf-8"))
    assert data["consolidated"]["total_findings"] == 1
    assert data["consolidated"]["deduplicated_findings"][0]["title"] == "CLI finding"
