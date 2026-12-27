"""The Nmap assessment: which checks may run, what their answers mean, and what a time limit or a silent host does to the result.

``samples/nmap_lab_stage*.xml`` is what Nmap 7.94 really wrote about a deliberately vulnerable system (Metasploitable 2) in an
isolated network. Only its address was replaced.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from treatmind_security_engine.core.execution_monitor import ConsoleMessage, listening
from treatmind_security_engine.core.result import ExecutionStatus
from treatmind_security_engine.scanners import network
from treatmind_security_engine.scanners.network import NmapScanner
from treatmind_security_engine.scanners.nmap_checks import CHECKS, FORBIDDEN_CATEGORIES, KNOWN_VERSIONS, WEAKNESSES, usable_checks
from treatmind_security_engine.scanners.nmap_output import read_extras
from treatmind_security_engine.targets import NetworkTarget

SAMPLES = Path(__file__).parent / "samples"
STAGES = [(SAMPLES / f"nmap_lab_stage{number}.xml").read_text(encoding="utf-8") for number in (1, 2)]
nmap = pytest.importorskip("nmap")


def scanner_for(answers, monkeypatch, *, identifier="192.0.2.10", **options):
    """A scanner that starts no program: each start of Nmap gives the next answer, an XML text or an exception."""
    target = NetworkTarget(identifier, "network", [identifier])
    target.scanner_options = {"nmap": {"profile": "vulnerability", **options}}
    scanner = NmapScanner()
    scanner.initialize(target)
    scanner.started = []
    answers = iter(answers)

    def scan(library, targets, arguments, seconds, limits):
        scanner.started.append((targets, arguments))
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        reader = object.__new__(nmap.PortScanner)  # the constructor would look for the program
        scanner._raw_evidence.append({"name": "x.xml", "media_type": "application/xml", "text": answer})
        return reader.analyse_nmap_xml_scan(answer), read_extras(answer)
    monkeypatch.setattr(scanner, "_scan", scan)
    monkeypatch.setattr(NmapScanner, "_checks", staticmethod(lambda: (CHECKS, {})))
    return scanner


# ---- which scripts may run
def database(tmp_path, **categories):
    path = tmp_path / "script.db"
    path.write_text("".join(f'Entry {{ filename = "{name.replace("_", "-")}.nse", categories = {{ {", ".join(f"{chr(34)}{item}{chr(34)}" for item in values)}, }} }}\n' for name, values in categories.items()))
    return path


def test_a_check_runs_only_if_the_installed_nmap_files_it_as_safe(tmp_path):
    usable, refused = usable_checks(database(tmp_path, ssl_heartbleed=["vuln", "safe"], ssl_poodle=["vuln", "safe", "intrusive"], http_trace=["vuln", "discovery"]))
    assert [item.script for item in usable] == ["ssl-heartbleed"]
    assert "intrusive" in refused["ssl-poodle"] and "http-trace" in refused and "does not include" in refused["sshv1"]
    assert usable_checks(None)[0] == () and usable_checks(tmp_path / "missing")[0] == ()


@pytest.mark.parametrize("category", sorted(FORBIDDEN_CATEGORIES))
def test_no_forbidden_category_is_ever_accepted(tmp_path, category):
    assert usable_checks(database(tmp_path, ssl_heartbleed=["safe", category]))[0] == ()


def test_the_list_contains_no_script_that_attacks_guesses_or_disturbs():
    names = [item.script for item in CHECKS]
    assert len(names) == len(set(names)) and not [name for name in names if re.search(r"brute|exploit|dos|slowloris|fuzz|psexec|backdoor|shell", name)]


def test_scripts_run_only_in_the_profile_that_a_person_chooses(monkeypatch):
    monkeypatch.setattr(NmapScanner, "_checks", staticmethod(lambda: (CHECKS, {})))
    for profile in ("discovery", "safe", "connect", "full_safe", "custom"):
        scanner = NmapScanner(profile=profile, ports="80" if profile == "custom" else None)
        assert "--script" not in str(scanner.planned_stages()) and " -A" not in str(scanner.planned_stages())
    assert NmapScanner().profile != "vulnerability"
    first, second = NmapScanner(profile="vulnerability").planned_stages()
    assert "--script" not in first[1] and NmapScanner.OPEN_PORTS in second[1]
    assert re.search(r"--script (\S+)", second[1])[1].split(",") == [item.script for item in CHECKS] and "--script-args" not in second[1]


def test_the_connect_baseline_is_unchanged():
    assert NmapScanner.profiles["connect"] == "-sT -T2 --top-ports 100" and NmapScanner(profile="connect").planned_stages() == [("Scan", "-n -sT -T2 --top-ports 100 --host-timeout 180s")]


# ---- what the real answers mean
def test_the_real_answers_of_a_vulnerable_system(monkeypatch):
    scanner = scanner_for(STAGES, monkeypatch)
    result = scanner.run_scan()
    assert result.status is ExecutionStatus.COMPLETED and "incomplete" not in result.details
    assert [number for _, arguments in scanner.started[1:] for number in re.findall(r"-p (\S+)", arguments)] == ["21,22,23,25,80,111,139,445,513,514,2121,3306,5432,5900,6000,8009"]
    found = {(item.kind, item.cve, item.evidence.get("port")) for item in result.findings if item.cve}
    assert found == {("confirmed_vulnerability", "CVE-2014-3566", 25), ("confirmed_vulnerability", "CVE-2014-3566", 5432), ("confirmed_vulnerability", "CVE-2015-4000", 25),
                     ("confirmed_vulnerability", "CVE-2014-0224", 5432), ("potential_vulnerability", "CVE-2011-2523", 21)}
    for item in result.findings:
        assert item.severity and 0 < item.confidence <= 1 and item.evidence and item.detection_method and item.verification_status, item.title
        if item.kind == "confirmed_vulnerability":
            assert item.recommendation and item.references and item.evidence["script_output"] and item.evidence["state"] == "VULNERABLE"
    # The commands, the scripts and the raw answers are kept.
    assert [entry["outcome"] for entry in result.details["commands"]] == ["completed", "completed"] and result.details["scripts_with_answer"] and set(result.details["scripts_with_answer"]) <= set(result.details["scripts"])
    assert [item["text"] for item in result.raw_evidence] == STAGES


def test_each_weakness_shows_only_its_own_part_of_the_output(monkeypatch):
    """One script reported four weaknesses on port 25. Before, each finding repeated all of them."""
    shown = [item for item in scanner_for(STAGES, monkeypatch).run_scan().findings if item.evidence.get("script") == "ssl-dh-params" and item.evidence.get("port") == 25]
    assert len(shown) == 3
    for item in shown:
        others = [other.title.split(" on 192.")[0] for other in shown if other is not item]
        assert item.evidence["script_output"].startswith(item.title.split(" on 192.")[0]) and not [title for title in others if title in item.evidence["script_output"]]


def test_a_banner_alone_is_only_a_potential_vulnerability(monkeypatch):
    banner = next(item for item in scanner_for(STAGES, monkeypatch).run_scan().findings if item.cve == "CVE-2011-2523")
    assert banner.verification_status == "Not verified" and banner.confidence <= 0.5 and "was not checked" in banner.description and banner.evidence["matched_by"] == "version in the banner only"


def test_an_open_port_alone_gives_no_vulnerability(monkeypatch):
    without_scripts = re.sub(r"<script .*?</script>|<script [^>]*/>", "", STAGES[1], flags=re.S).replace('version="2.3.4"', 'version="3.0.5"')
    findings = scanner_for([STAGES[0], without_scripts], monkeypatch).run_scan().findings
    assert [item.kind for item in findings] == ["observation"] and not [item for item in findings if item.cve or item.cvss_score]


@pytest.mark.parametrize("state", ["NOT VULNERABLE", "UNKNOWN (unable to test)", "IMMUNE"])
def test_other_states_give_no_finding(monkeypatch, state):
    changed = STAGES[1].replace('<elem key="state">VULNERABLE</elem>', f'<elem key="state">{state}</elem>')
    assert changed != STAGES[1]
    assert not [item for item in scanner_for([STAGES[0], changed], monkeypatch).run_scan().findings if item.kind == "confirmed_vulnerability"]


def test_a_script_error_is_reported_and_is_no_finding(monkeypatch):
    broken = re.sub(r'<script id="ssl-poodle".*?</script>', '<script id="ssl-poodle" output="ERROR: Script execution failed"/>', STAGES[1], flags=re.S)
    result = scanner_for([STAGES[0], broken], monkeypatch).run_scan()
    assert {item["script"] for item in result.details["script_errors"]} >= {"ssl-poodle"} and "CVE-2014-3566" not in {item.cve for item in result.findings}


def test_cvss_values_appear_only_where_they_are_documented():
    for cve, item in WEAKNESSES.items():
        assert re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve)
        if item.cvss:
            score, version, vector = item.cvss
            assert 0 < score <= 10 and (version == "2.0" or vector.startswith(f"CVSS:{version}/"))
    assert all(re.fullmatch(r"CVE-\d{4}-\d{4,7}", item.cve) for item in KNOWN_VERSIONS)


def test_every_known_version_and_every_named_cve_has_a_rating():
    assert {item.cve for item in KNOWN_VERSIONS} <= set(WEAKNESSES) and all(item.cvss for item in WEAKNESSES.values())
    from treatmind_security_engine.scanners.network import _severity
    # Version 2 of CVSS has no level "critical", so 10.0 there is high.
    assert _severity((10.0, "2.0", ""), None)[0].value.lower() == "high" and _severity((9.8, "3.1", ""), None)[0].value.lower() == "critical"


def test_several_cves_in_the_references_are_not_guessed_from():
    table = ('<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/><hostscript><script id="x" output="y"><table key="N"><elem key="title">T</elem><elem key="state">VULNERABLE</elem>'
             '<table key="refs"><elem>https://a/CVE-2020-1111</elem>{}</table></table></script></hostscript></host></nmaprun>')
    one, two = (read_extras(table.format(more))["192.0.2.10"].scripts[0].weaknesses[0]["cves"] for more in ("", "<elem>https://a/CVE-2020-2222</elem>"))
    assert one == ["CVE-2020-1111"] and two == []


@pytest.mark.parametrize("text", ["", "<nmaprun>", "<other/>", '<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>'])
def test_xml_that_is_not_acceptable_is_refused(text):
    with pytest.raises(ValueError):
        read_extras(text)


# ---- limits
def limit(name):
    return network.TimeLimitReached(name, 5, "the limit was reached")


def test_a_limit_in_the_first_stage_fails_and_names_the_limit(monkeypatch):
    result = scanner_for([limit("process")], monkeypatch).run_scan()
    assert result.status is ExecutionStatus.FAILED and result.details["limit_reached"] == {"limit": "process", "seconds": 5} and not result.findings
    assert result.details["commands"][0]["outcome"] == "time limit"


def test_a_limit_in_the_second_stage_keeps_the_ports_and_says_what_is_missing(monkeypatch):
    result = scanner_for([STAGES[0], limit("process")], monkeypatch).run_scan()
    assert result.status is ExecutionStatus.COMPLETED and result.details["open_ports"] == 16
    assert result.details["incomplete"][0]["limit"] == "process" and "in part" in result.message
    assert [item.kind for item in result.findings] == ["observation"]


def test_a_host_that_nmap_gave_up_is_no_clean_result(monkeypatch):
    given_up = re.sub(r"<host ", '<host timedout="true" ', STAGES[0], count=1)
    given_up = re.sub(r"<ports>.*?</ports>", "", given_up, flags=re.S)
    result = scanner_for([given_up], monkeypatch, profile="connect").run_scan()
    assert result.status is ExecutionStatus.FAILED and result.details["limit_reached"] == {"limit": "host", "seconds": 180}


def test_a_target_that_does_not_answer_is_not_covered(monkeypatch):
    silent = '<nmaprun><runstats><finished time="1" timestr="x" elapsed="2" summary="" exit="success"/><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
    result = scanner_for([silent], monkeypatch, profile="connect").run_scan()
    assert result.details["incomplete"] and "No host answered" in result.message
    discovery = scanner_for([silent], monkeypatch, profile="discovery").run_scan()
    assert "incomplete" not in discovery.details  # whether a host answers is all it asks


def test_a_network_is_searched_for_hosts_first(monkeypatch):
    scanner = scanner_for([STAGES[0], *STAGES], monkeypatch, identifier="192.0.2.8/29")
    assert scanner.run_scan().status is ExecutionStatus.COMPLETED
    assert scanner.started[0][0] == "192.0.2.8/29" and "-sn" in scanner.started[0][1] and [targets for targets, _ in scanner.started[1:]] == ["192.0.2.10", "192.0.2.10"]


@pytest.mark.parametrize("profile", ["discovery", "safe", "connect", "full_safe", "vulnerability"])
def test_the_limits_of_every_layer_fit_into_each_other(profile):
    """Host, then Nmap's process, then TreatMind's own deadline, then the reviewed maximum."""
    from treatmind_security_engine.agent.engine_adapter import EngineAdapter
    from treatmind_security_engine.registry.defaults import trusted_execution_binding
    from treatmind_security_engine.registry.service import build_default_tool_registry
    target = NetworkTarget("192.0.2.10", "network", ["192.0.2.10"])
    target.scanner_options = {"nmap": {"profile": profile}}
    scanner = NmapScanner()
    scanner.initialize(target)
    process, host = scanner._timeouts()
    registry = build_default_tool_registry()
    outer = EngineAdapter(registry).time_limit(trusted_execution_binding("nmap"), target)
    assert host <= process < outer <= registry.get("nmap").maximum_timeout_seconds


# ---- the program itself
def test_a_program_that_exceeds_its_limit_is_stopped_and_its_lines_are_kept():
    lines = []
    from treatmind_security_engine.core.execution_monitor import run_program
    with listening(lines.append), pytest.raises(subprocess.TimeoutExpired) as caught:
        run_program([sys.executable, "-c", "import time; print('started', flush=True); time.sleep(60)"], timeout=3, env=dict(os.environ))
    assert "started" in caught.value.stdout
    assert [item.kind for item in lines] == ["command", "output", "exit"] and lines[-1].data["timed_out"] is True and isinstance(lines[0], ConsoleMessage)
