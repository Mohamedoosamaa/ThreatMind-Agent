"""The reviewed platform catalog, its policy behavior, and the controlled verifier."""
from pathlib import Path

import pytest

from _authorization import allowed, asks
from treatmind_security_engine.agent.engine_adapter import EngineAdapter, ToolSelection
from treatmind_security_engine.engine import SecurityEngine, build_default_plugin_manager
from treatmind_security_engine.policy.engine import ExecutionPolicyConfig
from treatmind_security_engine.registry import build_default_tool_registry
from treatmind_security_engine.registry.defaults import (default_safe_execution_operations, platform_safe_execution_operations,
                                                         trusted_execution_binding)
from treatmind_security_engine.registry.models import SafetyClassification, ToolCategory
from treatmind_security_engine.registry.platform_catalog import TOOL_PROFILES, Team, build_platform_tool_registry
from treatmind_security_engine.targets import LogTarget
from treatmind_security_engine.verification import CASES, SKIPPED, VERIFIED, environment_fingerprint, verify_in_subprocess, verify_tool
from treatmind_security_engine.verification import fixtures


def test_catalog_matches_the_engine_exactly():
    registry = build_platform_tool_registry()
    plugins = build_default_plugin_manager()
    ids = {definition.tool_id for definition in registry.definitions()}
    assert ids == set(plugins.names()) == set(TOOL_PROFILES) == set(CASES)
    for definition in registry.definitions():
        scanner = plugins._plugins[registry.scanner_id(definition.tool_id)]
        assert set(definition.supported_target_types) <= set(scanner.supported_target_types), definition.tool_id
        assert trusted_execution_binding(definition.tool_id) is not None


def test_original_registry_and_default_policy_are_unchanged():
    ids = {definition.tool_id for definition in build_default_tool_registry().definitions()}
    assert len(ids) == 11
    assert {tool for tool, _ in default_safe_execution_operations()} <= ids


def test_tools_that_reach_a_target_or_service_are_never_automatic():
    registry = build_platform_tool_registry()
    automatic = {tool for tool, _ in platform_safe_execution_operations()}
    for tool, profile in TOOL_PROFILES.items():
        if profile.network != "none" and tool != "dns":  # dns has always been a default read-only lookup
            assert registry.get(tool).safety_classification is SafetyClassification.RESTRICTED, tool
            assert tool not in automatic


def test_blue_team_bindings_must_be_reviewed():
    registry = build_platform_tool_registry()
    for tool, profile in TOOL_PROFILES.items():
        assert (registry.get(tool).category is ToolCategory.BLUE_TEAM) is (profile.team is Team.BLUE), tool


def test_restricted_tool_is_denied_until_enabled(tmp_path):
    path = tmp_path / "a.log"
    path.write_text(fixtures.AUTH_LOG)
    target = LogTarget(str(path), "log", [str(path)])
    registry = build_platform_tool_registry()
    with pytest.raises(PermissionError, match="operation_not_enabled"):
        EngineAdapter(registry, SecurityEngine()).run_assessment(target, (ToolSelection("log-analysis", "analyze_log"),))
    policy = ExecutionPolicyConfig(platform_safe_execution_operations())
    result = EngineAdapter(registry, SecurityEngine(), policy).run_assessment(target, (ToolSelection("log-analysis", "analyze_log"),))
    assert result.executions[0].details["timeout_enforced"] is True


def test_unconfigured_tool_is_denied_by_policy(tmp_path, monkeypatch):
    monkeypatch.delenv("TREATMIND_IOC_FEED", raising=False)
    path = tmp_path / "a.log"
    path.write_text("x")
    adapter = EngineAdapter(build_platform_tool_registry(), SecurityEngine(), ExecutionPolicyConfig(platform_safe_execution_operations()))
    with pytest.raises(PermissionError, match="tool_unavailable"):
        adapter.run_assessment(LogTarget(str(path), "log", [str(path)]), (ToolSelection("ioc-match", "match_indicators"),))


# ---------------------------------------------------------------- controlled verification
def answers(tool, folder):
    return allowed(folder, approvals=asks(*(f"{tool}.{name}" for name in build_platform_tool_registry().get(tool).supported_operation_ids)))


@pytest.mark.parametrize("tool", ["log-analysis", "file-triage", "ioc-match", "file-integrity", "cloudtrail", "config-audit"])
def test_built_in_tools_verify_for_real(tool, tmp_path):
    result = verify_tool(tool, **answers(tool, tmp_path))
    assert (result.outcome, result.execution_status) == (VERIFIED, "COMPLETED"), result.reason
    assert result.evidence_sha256.startswith("sha256:") and result.environment == environment_fingerprint(tool)


def test_verification_never_contacts_a_service_unless_allowed():
    for tool in ("dns", "misp", "pip-audit", "virustotal"):
        result = verify_tool(tool)
        assert result.outcome == SKIPPED and "external" in result.reason


def test_wrong_output_is_not_verified(monkeypatch, tmp_path):
    import dataclasses
    from treatmind_security_engine.verification import runner
    monkeypatch.setattr(runner, "CASES", {**CASES, "log-analysis": dataclasses.replace(CASES["log-analysis"], check=lambda _: False)})
    result = verify_tool("log-analysis", **answers("log-analysis", tmp_path))
    assert result.outcome == "FAILED" and "did not match" in result.reason


def test_verification_runs_in_a_separate_process(tmp_path):
    assert verify_in_subprocess("file-triage", approvals=asks("file-triage.triage_file"), audit_database=tmp_path / "audit.db").outcome == VERIFIED


@pytest.mark.parametrize("tool,module", [("angr", "angr"), ("unicorn", "unicorn"), ("pyshark", "pyshark"), ("wafw00f", "wafw00f")])
def test_regressions_found_by_verification(tool, module, tmp_path):
    """angr/unicorn could not start their worker under a deadline; pyshark lost packets; wafw00f invented a firewall."""
    pytest.importorskip(module)
    operation = build_platform_tool_registry().get(tool).supported_operation_ids[0]
    result = verify_in_subprocess(tool, approvals=[f"{tool}.{operation}"], audit_database=tmp_path / "audit.db")
    if result.outcome == SKIPPED:
        pytest.skip(result.reason)
    assert result.outcome == VERIFIED, result.reason


def test_wafw00f_none_is_not_a_firewall():
    from treatmind_security_engine.scanners.web import WAFScanner
    parsed = WAFScanner().parse_results([{"detected": False, "firewall": "None", "manufacturer": "None"}])
    assert parsed["detected"] is False and parsed["findings"] == []


def test_every_bundled_rule_file_is_packaged():
    content = Path(fixtures.__file__).parents[1] / "scanners" / "blue_team" / "content"
    assert {path.suffix for path in content.rglob("*") if path.is_file()} == {".yar", ".rules", ".yml"}
