"""Seven answers for each tool, and a summary that never says more than was proven."""
import json
import sys

import pytest

from treatmind_security_engine.dependencies import report
from treatmind_security_engine.registry import build_platform_tool_registry
from treatmind_security_engine.registry.dependency_manifest import tool_needs
from treatmind_security_engine.registry.models import ToolAvailability, ToolAvailabilityState
from treatmind_security_engine.verification import environment_fingerprint

REGISTRY = build_platform_tool_registry()


def status(tool, *, absent=(), unset=(), service=True, monkeypatch=None, **options):
    needs = tool_needs(tool)
    pairs = lambda names: tuple((name, name not in absent and name not in unset) for name in names)
    found = ToolAvailability(tool, ToolAvailabilityState.AVAILABLE, pairs(needs.modules), pairs(needs.programs), pairs(needs.configuration), pairs(needs.credentials))
    if monkeypatch:
        monkeypatch.setattr(report, "service_state", lambda name: (service, "" if service else "Not running."))
    return report.tool_status(REGISTRY.get(tool), found, **options)


def proof(tool, outcome="VERIFIED", environment=None):
    return {"outcome": outcome, "environment": environment or environment_fingerprint(tool), "reason": "The tool ran and returned the expected result."}


@pytest.fixture(autouse=True)
def services(monkeypatch):
    monkeypatch.setattr(report, "service_state", lambda name: (True, ""))


@pytest.mark.parametrize("tool,options,summary,text", [
    ("requests", {"absent": ("requests",)}, "NOT_INSTALLED", "requests"), ("nmap", {"absent": ("nmap",)}, "NOT_INSTALLED", "program nmap"),
    ("shodan", {"unset": ("SHODAN_API_KEY",)}, "REQUIRES_CREDENTIALS", "SHODAN_API_KEY: key from shodan.io"),
    ("ldap3", {"unset": ("TREATMIND_LDAP_URL",)}, "REQUIRES_EXTERNAL_SERVICE", "address of the directory server"),
    ("misp", {"unset": ("TREATMIND_MISP_URL", "TREATMIND_MISP_API_KEY")}, "REQUIRES_CREDENTIALS", "TREATMIND_MISP_API_KEY"),
    ("ioc-match", {"unset": ("TREATMIND_IOC_FEED",)}, "REQUIRES_INPUT", "file with indicators"),
    ("frida", {"unset": ("TREATMIND_FRIDA_ISOLATED",)}, "INSTALLED_BUT_NOT_CONFIGURED", "isolated test machine"),
    ("requests", {}, "NOT_VERIFIED", "No controlled run"), ("requests", {"proof": proof("requests")}, "INSTALLED_AND_VERIFIED", "expected result"),
    ("requests", {"proof": proof("requests", "FAILED")}, "NOT_VERIFIED", ""), ("requests", {"proof": proof("requests", environment="sha256:old")}, "NOT_VERIFIED", "changed since"),
    ("requests", {"proof": proof("requests", "SKIPPED")}, "NOT_VERIFIED", "skipped"),
    ("yara-x", {"failed": {"yara-x": "The installation failed. Log: x"}}, "INSTALLATION_FAILED", "Log: x"),
    ("log-analysis", {"proof": proof("log-analysis")}, "INSTALLED_AND_VERIFIED", "")])
def test_the_first_match_wins(tool, options, summary, text):
    value = status(tool, **options)
    assert value["summary"] == summary and text in value["reason"]


def test_the_seven_answers_stay_separate():
    value = status("ldap3", absent=("ldap3",), unset=("TREATMIND_LDAP_URL",))["answers"]
    assert value["package"] == "missing" and value["service"] == "missing" and value["proof"] == "missing" and value["program"] == "not needed"
    assert set(value) == {"package", "program", "configuration", "service", "input", "proof", "permission"}


def test_permission_never_changes_the_summary():
    value = status("nmap", proof=proof("nmap"))
    assert value["summary"] == "INSTALLED_AND_VERIFIED" and value["answers"]["permission"] == "ask"


def test_a_missing_browser_or_docker_service_is_not_called_ready(monkeypatch):
    for tool in ("selenium", "playwright", "docker"):
        value = status(tool, monkeypatch=monkeypatch, service=False, proof=proof(tool))
        assert value["summary"] == "REQUIRES_EXTERNAL_SERVICE" and value["reason"] == "Not running."


@pytest.mark.parametrize("version,tool,summary", [((3, 11), "mitmproxy", "INCOMPATIBLE"), ((3, 14), "ropper", "NOT_INSTALLED")])
def test_incompatible_is_used_only_when_the_publisher_says_so(monkeypatch, version, tool, summary):
    monkeypatch.setattr(report.sys, "version_info", (*version, 0))
    assert status(tool, absent=("mitmproxy", "ropper"))["summary"] == summary


def test_a_tool_that_is_not_offered_on_a_system_says_that(monkeypatch):
    monkeypatch.setattr(report.sys, "platform", "win32")
    value = status("suricata", absent=("suricata",))
    assert value["summary"] == "NOT_INSTALLED" and "does not offer this tool" in value["reason"]


def test_the_written_reports_contain_no_value_of_a_setting(tmp_path, monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "synthetic-0123456789")
    monkeypatch.setenv("TREATMIND_MISP_URL", "https://misp.private.example")
    value = report.inspect_tools(tmp_path)
    assert len(value["tools"]) == 62 == sum(value["summary"].values()) and list(value["summary"]) == list(report.SUMMARIES)
    markdown, data = report.write_reports(tmp_path, value)
    text = markdown.read_text() + data.read_text()
    assert "synthetic-0123456789" not in text and "misp.private.example" not in text
    assert "says nothing about others" in markdown.read_text() and json.loads(data.read_text())["system"]["python"].startswith(f"{sys.version_info[0]}.")
