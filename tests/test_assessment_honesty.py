"""What an assessment says about itself: completeness, confidence, readiness, failures. One test or more for each error of docs/ASSESSMENT_AUDIT.md."""
import json
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from _authorization import LIMITED
from test_platform_api import call, dashboard, log_request

from treatmind_security_engine.agent import connection_check
from treatmind_security_engine.agent.assessment_results import outcome_of_assessment
from treatmind_security_engine.core.assessment import ConfidenceAssessor, FindingCorrelator, FindingDeduplicator, FindingNormalizer, RiskAssessmentEngine, origin_of
from treatmind_security_engine.core.coverage import CATEGORIES, CoverageReport, ExecutionOutcome, build_coverage, coverage_from_executions, outcome_of
from treatmind_security_engine.core.result import ExecutionStatus, Finding, Severity, ToolExecution
from treatmind_security_engine.registry.readiness import explain, with_question
from treatmind_security_engine.reporting.content import confidence_text, document, status_rows
from treatmind_security_engine.reporting.generator import report_data
from treatmind_security_engine.targets import NetworkTarget

TARGET = NetworkTarget("192.0.2.10", "network", ["192.0.2.10"])
REASONS = {("impacket", "x"): "approval_required", ("ldap3", "x"): "tool_unavailable", ("netaddr", "x"): "operation_refused"}
ALL = [("nmap", "x"), *REASONS]


def coverage(planned, outcomes, **more):
    return build_coverage("network", "rules", ALL, planned, REASONS).with_execution(outcomes, **more)


def report(executions, covered=None, lifecycle=None):
    normalized = FindingDeduplicator().deduplicate(FindingNormalizer().normalize(executions, TARGET))
    consolidated = RiskAssessmentEngine().assess(normalized, "a", TARGET, ["192.0.2.10"], "2026-01-01T00:00:00+00:00", "2026-01-01T00:01:00+00:00", executions,
                                                 FindingCorrelator().correlate(normalized), coverage=covered, lifecycle=lifecycle or {})
    return report_data(consolidated)


# ---- A, B4: completeness
def test_three_missing_tools_are_never_complete_coverage():
    covered = coverage([("nmap", "x")], {"nmap": ExecutionOutcome.COMPLETED}, started=["nmap"])
    data = report([ToolExecution("nmap", ExecutionStatus.COMPLETED)], covered, {"assessment_completed": True})
    assert data["status"]["coverage_complete"] is False and data["scanner_execution_summary"]["coverage_complete"] is False
    # The three statements are separate: the assessment ended, its tools finished, and yet the coverage is not complete.
    assert dict(status_rows(data)) == {"Assessment completed": "Yes", "All tools that ran finished": "Yes", "Coverage complete": "No"}
    assert {name: data["coverage"][name] for name in ("requested", "planned", "executed", "successful", "not_approved", "unavailable", "refused")} == {
        "requested": 4, "planned": 1, "executed": 1, "successful": 1, "not_approved": 1, "unavailable": 1, "refused": 1}
    assert len([text for text in data["coverage_warnings"] if "is not covered" in text]) == 3


@pytest.mark.parametrize("outcome, category", [(ExecutionOutcome.COMPLETED, "successful"), (ExecutionOutcome.PARTIAL, "partial"), (ExecutionOutcome.FAILED, "failed"), (ExecutionOutcome.CANCELLED, "cancelled"),
                                               (ExecutionOutcome.SKIPPED, "skipped"), (ExecutionOutcome.NOT_EXECUTED, "skipped"), (ExecutionOutcome.UNAVAILABLE, "unavailable"), (ExecutionOutcome.NOT_APPROVED, "not_approved")])
def test_every_outcome_is_counted_once_and_survives_storage(outcome, category):
    covered = coverage(ALL, {tool: outcome for tool, _ in ALL}, started=[tool for tool, _ in ALL])
    counts = covered.summary()
    assert counts[category] == 4 and sum(counts[name] for name in CATEGORIES) == counts["requested"] and counts["complete"] is (category == "successful")
    assert CoverageReport.from_payload(json.loads(json.dumps(covered.to_payload()))).summary() == counts


def test_a_plan_alone_is_not_coverage():
    assert build_coverage("network", "rules", [("nmap", "x")], [("nmap", "x")], {}).complete is False
    assert coverage_from_executions("network", []).complete is False


@pytest.mark.parametrize("status, details, expected", [
    ("COMPLETED", {}, "COMPLETED"), ("COMPLETED", {"incomplete": [{"part": "x"}]}, "PARTIAL"), ("FAILED", {}, "FAILED"), ("FAILED", {"cancelled": True}, "CANCELLED"),
    ("SKIPPED", {"left_out": "approval_required"}, "NOT_APPROVED"), ("SKIPPED", {}, "SKIPPED"), ("NOT_INSTALLED", {}, "UNAVAILABLE"), ("SOMETHING_NEW", {}, "FAILED")])
def test_the_outcome_of_one_execution(status, details, expected):
    assert outcome_of(status, details).value == expected


@pytest.mark.parametrize("state, counts, expected", [("FAILED", {"successful": 1, "partial": 0}, "PARTIALLY_COMPLETED"), ("FAILED", {"successful": 0, "partial": 0}, "FAILED"), ("FAILED", None, "FAILED"),
                                                     ("CANCELLED", {"successful": 1, "partial": 0}, "CANCELLED"), ("COMPLETED", {"successful": 1, "partial": 0}, "COMPLETED")])
def test_how_a_target_ended(state, counts, expected):
    assert outcome_of_assessment(state, counts) == expected


def test_dashboard_and_all_reports_show_the_same_coverage(tmp_path):
    with dashboard(tmp_path) as board:
        identifier = call(board, "/api/v1/assessments", log_request())[1]["assessment_id"]
        board.controller.wait(identifier, 60)
        shown = call(board, "/api/v1/assessments/" + identifier)[1]["coverage"]["summary"]
        base = f"/api/v1/assessments/{identifier}/reports"
        for kind in ("json", "html", "csv"):
            assert call(board, base, {"format": kind})[0] == 201
        data = call(board, base + "/json")[1]
        assert str(tmp_path) not in json.dumps(data) and str(tmp_path).replace("\\", "\\\\") not in json.dumps(data)
        assert {key: value for key, value in data["coverage"].items() if key in shown} == shown and data["status"]["coverage_complete"] is shown["complete"] is False
        html, table = call(board, base + "/html")[1].decode(), call(board, base + "/csv")[1].decode("utf-8-sig")
        assert '<th scope="row">Coverage complete</th><td>No</td>' in html and f'<th scope="row">Successful</th><td>{shown["successful"]}</td>' in html
        assert f"Successful: {shown['successful']}" in table and f"Not available: {shown['unavailable']}" in table


# ---- C: confidence
def finding(confidence=0.9, **evidence):
    return Finding("Open network services observed", "x", "t", "nmap", Severity.INFORMATIONAL, evidence=evidence or {"address": "192.0.2.10", "ports": [22]}, confidence=confidence)


def test_every_step_of_the_confidence_is_stated_and_adds_up():
    explained = ConfidenceAssessor().explain(0.9, {"address": "192.0.2.10"}, "COMPLETED", "tool_output", None)
    product = explained["source_confidence"] * explained["evidence_factor"] * explained["origin_factor"] * explained["completion_factor"]
    assert explained["source_confidence"] == 0.9 and explained["normalized_confidence"] == pytest.approx(product, abs=1e-3) and 0 < explained["evidence_quality"] <= 1 and explained["formula"]


def test_the_output_of_a_real_tool_is_not_counted_as_unknown():
    """0.9 became 0.4266, because ``tool_output`` was missing from the list of origins and fell back to 0.6."""
    evidence = {"address": "192.0.2.10", "ports": [22]}
    known, unknown = (ConfidenceAssessor().explain(0.9, evidence, "COMPLETED", mode, None) for mode in ("tool_output", "unheard-of"))
    assert known["origin_factor"] == 1.0 and unknown["origin_factor"] == 0.6 and known["normalized_confidence"] == pytest.approx(unknown["normalized_confidence"] / 0.6, abs=1e-3)


def test_every_built_in_tool_has_a_known_origin():
    """Only Nmap stated one, so the findings of 61 tools lost a quarter of their confidence as "unknown"."""
    from treatmind_security_engine.registry.platform_catalog import build_platform_tool_registry
    origins = {item.tool_id: origin_of(item.tool_id) for item in build_platform_tool_registry().definitions()}
    assert len(origins) >= 62 and "unknown" not in origins.values()
    assert origins["impacket"] == "live" and origins["log-analysis"] == "local" and origins["shodan"] == "external" and origins["pefile"] == "static"
    assert origin_of("a-scanner-of-someone-else") == "unknown" and origin_of("impacket", "mocked") == "mocked"  # what is stated comes first


def test_the_report_states_the_confidence_of_the_tool_and_its_own():
    item = report([ToolExecution("nmap", ExecutionStatus.COMPLETED, findings=[finding()], details={"evidence_mode": "tool_output"})])["findings"][0]
    assert item["source_confidence"] == 0.9 and item["confidence_score"] < 0.9 and f"= {item['confidence_score']:.2f}" in confidence_text(item) and "0.90 (tool)" in confidence_text(item)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), None, "high", -1, 7])
def test_a_confidence_that_is_no_number_stays_within_its_limits(value):
    assert 0 <= ConfidenceAssessor().explain(value, {}, "COMPLETED", "tool_output", None)["normalized_confidence"] <= 1


# ---- N2: nothing ran; a failure does not end the rest; a partial result is named so
def test_an_assessment_without_any_tool_is_not_completed(tmp_path):
    with dashboard(tmp_path, operations=()) as board:
        identifier = call(board, "/api/v1/assessments", log_request())[1]["assessment_id"]
        board.controller.wait(identifier, 60)
        value = call(board, "/api/v1/assessments/" + identifier)[1]
        assert value["state"] == "FAILED" and value["failure_code"] == "nothing_assessed" and value["failure_message"] and value["coverage"]["summary"]["executed"] == 0


def test_a_document_never_calls_an_empty_result_secure():
    text = json.dumps([block.__dict__ for block in document(report([ToolExecution("nmap", ExecutionStatus.COMPLETED)]))])
    assert "does not establish" in text


# ---- E, F, G: readiness in words
def availability(tool_id, **missing):
    names = ("python_packages", "external_executables", "configuration", "credentials")
    return SimpleNamespace(state=SimpleNamespace(value="AVAILABLE" if not missing else "UNAVAILABLE"), reason="", missing_requirements={name: tuple(missing.get(name, ())) for name in names})


def test_a_missing_setting_is_explained_with_the_next_step(monkeypatch):
    monkeypatch.setenv("TREATMIND_LDAP_PASSWORD", "hidden" + "value9")
    found = explain("ldap3", availability("ldap3", configuration=["TREATMIND_LDAP_URL"]))
    assert found.category == "needs_configuration" and "TREATMIND_LDAP_URL" in found.reason and "ldaps://" in found.steps[0] and "restart" in found.steps[0]
    assert "hidden" not in json.dumps(found.to_dict())


def test_each_state_has_its_own_name(monkeypatch):
    import sys
    from treatmind_security_engine.registry import readiness
    assert explain("ldap3", availability("ldap3", python_packages=["ldap3"])).category == "not_installed"
    ready = explain("netaddr", availability("netaddr"))
    assert ready.category == "ready" and with_question(ready, "run", "").category == "ready" and with_question(ready, "approve", "Why.").category == "needs_approval"
    linux_only = next(item.tool_id for item in readiness_profiles() if item.platforms and not any("win32".startswith(name) for name in item.platforms))
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(readiness.platform, "system", lambda: "Windows")
    found = explain(linux_only, availability(linux_only))
    assert found.category == "unsupported" and "Windows" in found.reason
    assert with_question(found, "approve", "x").category == "unsupported"  # an answer would not help


def readiness_profiles():
    from treatmind_security_engine.registry.platform_catalog import tool_profile
    from treatmind_security_engine.registry.platform_catalog import build_platform_tool_registry
    return [profile for definition in build_platform_tool_registry().definitions() if (profile := tool_profile(definition.tool_id)) is not None]


def test_impacket_says_what_is_missing_and_runs_when_the_target_offers_smb(tmp_path):
    from treatmind_security_engine.policy import AuditLog, Authorization, OperationRules
    base = {"target_type": "network", "identifier": "192.0.2.10", "authorized_scope": ["192.0.2.10"], "objective": "x"}
    with dashboard(tmp_path, rules=OperationRules(AuditLog(tmp_path / "a.db"), Authorization(actor="t"), entry_point="dashboard")) as board:
        def shown(options):
            operations = call(board, "/api/v1/assessments/preview", {**base, "options": options})[1]["operations"]
            return next(item for item in operations if item["tool_id"] == "impacket")
        without = shown({})
        if without["reason_code"] == "tool_unavailable":
            pytest.skip("Impacket is not installed")
        assert without["status"] == "not_possible" and "SMB" in without["reason"]
        asked = shown({"services": {"smb": True}})
        assert asked["status"] == ("run" if LIMITED else "ask") and asked["preview"]["digest"]  # only the kernel of Linux keeps it at the target without a question
        assert call(board, "/api/v1/assessments/preview", {**base, "options": {"services": {"smb": "yes"}}})[0] == 400


@pytest.mark.parametrize("options, accepted", [
    ({"profile": "vulnerability"}, True), ({"profile": "custom", "ports": "22,80-90"}, True), ({"profile": "connect", "timeout": 600, "host_timeout": 500}, True),
    ({"profile": "exploit"}, False), ({"ports": "80; ls"}, False), ({"ports": "-sU"}, False), ({"timeout": 0}, False), ({"timeout": 999999}, False), ({"timeout": True}, False), ({"arguments": "-A"}, False), ({"scripts": "all"}, False)])
def test_nmap_options_are_a_closed_list(tmp_path_factory, options, accepted, options_board):
    controller = options_board.controller
    request = {"target_type": "network", "identifier": "192.0.2.10", "authorized_scope": ["192.0.2.10"], "objective": "x", "options": {"nmap": options}}
    if accepted:
        controller.check_request(request)
    else:
        with pytest.raises(ValueError):
            controller.check_request(request)


@pytest.fixture(scope="module")
def options_board(tmp_path_factory):
    with dashboard(tmp_path_factory.mktemp("options")) as value:
        yield value


# ---- N1: networks are no names
def test_a_network_is_not_looked_up_as_a_name(monkeypatch):
    from treatmind_security_engine.policy import operation_risk
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **__: pytest.fail("a network was looked up"))
    target = NetworkTarget("192.0.2.0/29", "network", ["192.0.2.0/29"])
    target.scanner_options = {"nmap": {"profile": "discovery"}}
    shown = operation_risk.describe_operation("nmap", "scan_network", target).to_dict()
    assert "192.0.2.0/29" in json.dumps(shown) and "--host-timeout" in json.dumps(shown)  # the exact command is part of what a person approves


# ---- H: the connection check
class Listener:
    """A server that accepts, ignores or refuses connections, with the marks that the dashboard's server keeps."""

    def __init__(self, listening=True):
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", 0))
        self.server_address, self.accepted_connections, self.last_loop = self.socket.getsockname(), 0, time.monotonic()
        if listening:
            self.socket.listen(16)
        else:
            self.socket.close()

    def close(self):
        self.socket.close()


def test_a_reachable_server_is_healthy():
    server = Listener()
    assert connection_check.ConnectionCheck().run(server)[0] == "HEALTHY"
    server.close()


@pytest.mark.parametrize("silent_for, status", [(0, "DEGRADED"), (60, "FAILED")])
def test_nobody_listens(silent_for, status):
    server = Listener(listening=False)
    server.last_loop -= silent_for
    found, text = connection_check.ConnectionCheck().run(server)
    assert found == status and ("refused" in text or "no answer" in text)  # Windows may need longer to say so


def test_one_missed_attempt_is_no_failure_and_names_its_kind(monkeypatch):
    answers = iter([connection_check.Attempt("timed_out", 3.0, "TimeoutError"), connection_check.Attempt("accepted", 0.001), connection_check.Attempt("accepted", 0.002)])
    monkeypatch.setattr(connection_check, "attempt", lambda *_: next(answers))
    check, server = connection_check.ConnectionCheck(), SimpleNamespace(server_address=("127.0.0.1", 1), accepted_connections=5, last_loop=time.monotonic())
    status, text = check.run(server)
    assert status == "DEGRADED" and "timed_out" in text and "a second one was accepted" in text
    status, text = check.run(server)
    assert status == "HEALTHY" and "1 of the last 3" in text  # it is not forgotten


@pytest.mark.parametrize("error, kind", [(ConnectionRefusedError(111, "x"), "refused"), (TimeoutError(), "timed_out"), (ConnectionResetError(104, "x"), "reset"), (OSError(99, "x"), "other")])
def test_each_kind_of_failure_has_a_name(monkeypatch, error, kind):
    def connect(*_, **__):
        raise error
    monkeypatch.setattr(socket, "create_connection", connect)
    assert connection_check.attempt(("127.0.0.1", 1)).outcome == kind


def test_the_dashboard_stays_healthy_under_many_connections(tmp_path):
    with dashboard(tmp_path) as board:
        stop, errors = threading.Event(), []

        def ask():
            while not stop.is_set():
                try:
                    assert call(board, "/api/v1/overview")[0] in (200, 429, 503)
                except OSError as exc:
                    errors.append(exc)
        workers = [threading.Thread(target=ask, daemon=True) for _ in range(6)]
        for worker in workers:
            worker.start()
        try:
            check = connection_check.ConnectionCheck()
            found = [check.run(board.server) for _ in range(40)]
        finally:
            stop.set()
            for worker in workers:
                worker.join(20)
        assert not [item for item in found if item[0] == "FAILED"] and time.monotonic() - board.server.last_loop < 5
