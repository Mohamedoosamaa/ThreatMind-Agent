"""Assessments of several targets: each one keeps its own scope, answers, results and failures."""
import csv
import io
import threading
import time
from importlib.util import find_spec
from types import SimpleNamespace

import pytest

from test_platform_api import call, dashboard, log_request

from treatmind_security_engine.agent.target_groups import MAXIMUM_CONCURRENCY, MAXIMUM_TARGETS, TargetGroups, group_state
from treatmind_security_engine.policy import AuditLog, Authorization, OperationRules
from treatmind_security_engine.reporting.content import combine


@pytest.fixture(scope="module")
def board(tmp_path_factory):
    with dashboard(tmp_path_factory.mktemp("groups")) as value:
        for name in ("second.log", "third.log"):
            (value.evidence / name).write_text((value.evidence / "auth.log").read_text())
        yield value


def target(name="auth.log", **more):
    return {"target_type": "log", "identifier": name, "authorized_scope": [name], **more}


def finish(board, group_id):  # noqa: F811
    assert board.platform.groups.wait(group_id, 90)
    status, value = call(board, "/api/v1/assessment-groups/" + group_id)
    assert status == 200
    return value


@pytest.fixture(scope="module")
def group(board):  # noqa: F811
    status, body = call(board, "/api/v1/assessments", {"name": "Two logs and a file", "objective": "Find attacks", "concurrency": 2,
                                                         "targets": [target(), target("second.log", objective="Only this one"), {"target_type": "directory", "identifier": ".", "authorized_scope": ["."]}]})
    assert status == 202, body
    return finish(board, body["group_id"])


# ---- running
def test_targets_of_different_types_are_assessed_independently(board, group):  # noqa: F811
    assert group["state"] in ("COMPLETED", "PARTIALLY_COMPLETED") and [item["position"] for item in group["targets"]] == [1, 2, 3]
    assert [item["target_type"] for item in group["targets"]] == ["log", "log", "directory"] and len({item["assessment_id"] for item in group["targets"]}) == 3
    assert [item["objective"] for item in group["targets"]] == ["Find attacks", "Only this one", "Find attacks"]
    for item in group["targets"]:
        single = call(board, "/api/v1/assessments/" + item["assessment_id"])[1]
        assert single["group"]["group_id"] == group["group_id"] and single["group"]["position"] == item["position"]
        assert single["finding_count"] == item["findings"] and single["coverage"]["summary"] == item["coverage"]
        assert {finding["assessment_id"] for finding in call(board, "/api/v1/findings?assessment_id=" + item["assessment_id"])[1]["items"]} <= {item["assessment_id"]}
    assert group["totals"]["findings"] == sum(item["findings"] for item in group["targets"]) > 0
    assert group["coverage"]["requested"] == sum(item["coverage"]["requested"] for item in group["targets"])


def test_the_list_finds_groups_by_name_and_target(board, group):  # noqa: F811
    for search in ("two+logs", "SECOND.log", group["group_id"]):
        found = call(board, "/api/v1/assessment-groups?search=" + search)[1]
        assert group["group_id"] in {item["group_id"] for item in found["items"]}
    assert call(board, "/api/v1/assessment-groups?search=nothing-like-this")[1]["total"] == 0
    assert call(board, "/api/v1/assessment-groups/group-unknown")[0] == 404


def test_the_common_log_contains_every_target_in_order(board, group):  # noqa: F811
    page = call(board, f"/api/v1/assessment-groups/{group['group_id']}/console?limit=2000")[1]
    assert not page["more"] and [item["line_id"] for item in page["items"]] == sorted(item["line_id"] for item in page["items"])
    assert {item["assessment_id"] for item in page["items"]} == {group["group_id"], *(item["assessment_id"] for item in group["targets"])}
    text = call(board, f"/api/v1/assessment-groups/{group['group_id']}/console/log")[1].decode()
    assert "[target 2 log-analysis]" in text and "All targets have ended" in text


def test_one_failure_does_not_stop_the_others(board, monkeypatch):  # noqa: F811
    real = board.controller.start_target

    def start(request, authorization, **more):
        if request["identifier"] == "auth.log":
            raise RuntimeError("password=hidden")
        return real(request, authorization, **more)
    monkeypatch.setattr(board.controller, "start_target", start)
    value = finish(board, call(board, "/api/v1/assessments", {"objective": "x", "targets": [target(), target("second.log")]})[1]["group_id"])
    assert [item["state"] for item in value["targets"]] == ["FAILED", "COMPLETED"] and value["state"] == "PARTIALLY_COMPLETED"
    assert "RuntimeError" in value["targets"][0]["reason"] and "hidden" not in value["targets"][0]["reason"]


# ---- refusing
@pytest.mark.parametrize("change", [
    {"targets": []}, {"targets": [target()] * (MAXIMUM_TARGETS + 1)}, {"concurrency": 0}, {"concurrency": MAXIMUM_CONCURRENCY + 1}, {"concurrency": True}, {"concurrency": "2"},
    {"name": "x" * 121}, {"name": "password=abcdefgh123"}, {"unlimited": True}, {"targets": "auth.log"}, {"objective": "x" * 2001}])
def test_unexpected_requests_are_refused(board, change):  # noqa: F811
    before = call(board, "/api/v1/assessment-groups")[1]["total"]
    assert call(board, "/api/v1/assessments", {"objective": "x", "targets": [target()], **change})[0] == 400
    assert call(board, "/api/v1/assessment-groups")[1]["total"] == before


@pytest.mark.parametrize("bad, words", [(target("../platform.db"), "evidence"), (target("second.log", authorized_scope=["auth.log"]), "scope"), (target(), "same as target 1"),
                                        (target("missing.log"), ""), ({**target("second.log"), "command": "ls"}, "needs"), ("second.log", "needs"),
                                        ({"target_type": "network", "identifier": "192.0.2.1", "authorized_scope": ["10.0.0.0/8"]}, "scope")])
def test_nothing_starts_if_one_target_is_not_acceptable(board, bad, words):  # noqa: F811
    before = call(board, "/api/v1/assessments")[1]["total"]
    status, body = call(board, "/api/v1/assessments", {"objective": "x", "targets": [target(), bad]})
    assert status == 400 and "Target 2" in body["error"] and words in body["error"].casefold() and "Target 1:" not in body["error"]
    assert call(board, "/api/v1/assessments")[1]["total"] == before


def test_the_preview_names_a_wrong_target_and_still_shows_the_others(tmp_path):
    with dashboard(tmp_path, rules=OperationRules(AuditLog(tmp_path / "a.db"), Authorization(actor="t"), entry_point="dashboard")) as board:  # noqa: F811
        (board.evidence / "second.log").write_text("x")
        status, value = call(board, "/api/v1/assessments/preview", {"objective": "x", "targets": [target(), target("missing.log"), target("second.log")]})
    assert status == 200 and [item["valid"] for item in value["targets"]] == [True, False, True] and value["targets"][1]["error"] and value["targets"][1]["preview"] is None
    shown = value["targets"][0]["preview"]["operations"]
    assert {item["operation"] for item in shown} >= {"log-analysis.analyze_log", "sigma.evaluate_rules", "ioc-match.match_indicators"}  # what cannot run is shown too
    left_out = next(item for item in shown if item["operation"].startswith("ioc-match"))
    assert left_out["status"] == "not_possible" and left_out["reason"] and left_out["readiness"]["category"] == "needs_configuration" and left_out["readiness"]["steps"]
    assert value["targets"][0]["preview"]["preview_id"] != value["targets"][2]["preview"]["preview_id"]


def test_the_answers_for_one_target_do_not_work_for_another(tmp_path):
    rules = OperationRules(AuditLog(tmp_path / "a.db"), Authorization(actor="t"), entry_point="dashboard")
    with dashboard(tmp_path, rules=rules) as value:
        (value.evidence / "second.log").write_text("x")
        targets = [target(), target("second.log")]
        shown = call(value, "/api/v1/assessments/preview", {"objective": "x", "targets": targets})[1]["targets"]
        exchanged = [{**item, "preview_id": shown[1 - index]["preview"]["preview_id"], "approvals": [], "consents": [], "acknowledged": []} for index, item in enumerate(targets)]
        status, body = call(value, "/api/v1/assessments", {"objective": "x", "targets": exchanged})
        assert status == 400 and "Target 1" in body["error"] and "Target 2" in body["error"]
        # The previews were not used up by the refused attempt, and each works once.
        right = [{**item, "preview_id": shown[index]["preview"]["preview_id"], "approvals": [], "consents": [], "acknowledged": []} for index, item in enumerate(targets)]
        status, body = call(value, "/api/v1/assessments", {"objective": "x", "targets": right})
        assert status == 202, body
        assert call(value, "/api/v1/assessments", {"objective": "x", "targets": right})[0] == 400
        finish(value, body["group_id"])


# ---- order, number at the same time, cancelling: with a controller whose assessments the test ends itself
class Controller:
    def __init__(self):
        self.running, self.most, self.started, self.cancelled, self.lock = {}, 0, [], [], threading.Lock()

    def check_request(self, request):
        pass

    def read_answers(self, request, consume=True):
        return request.get("options")

    def start_target(self, request, authorization, started=None, cancelled=None):
        name = request["identifier"]
        with self.lock:
            self.running[name] = threading.Event()
            self.most = max(self.most, len(self.running))
            self.started.append(name)
        started(name)
        return name

    def wait(self, name, timeout=None):
        assert self.running[name].wait(20)
        with self.lock:
            self.running.pop(name)
        state = "CANCELLED" if name in self.cancelled else "COMPLETED"
        return SimpleNamespace(record=SimpleNamespace(state=SimpleNamespace(value=state), failure_message=None))

    def cancel(self, name):
        self.cancelled.append(name)
        self.running[name].set()


@pytest.fixture
def queue(tmp_path):
    from treatmind_security_engine.agent.runtime import SQLiteAssessmentRepository
    from treatmind_security_engine.agent.platform_store import PlatformStore
    SQLiteAssessmentRepository(tmp_path / "q.db", local_filesystem_confirmed=True).close()
    store = PlatformStore(tmp_path / "q.db")
    store.assessment = lambda _: {"coverage": None, "state": "COMPLETED", "steps_total": 0, "steps_finished": 0, "finding_count": 0, "evidence_count": 0, "risk_score": None,
                                  "severity_counts": {name: 0 for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")}, "started_at": None, "ended_at": None, "steps": []}
    controller = Controller()
    yield SimpleNamespace(groups=TargetGroups(controller, store), controller=controller, store=store)
    store.close()


def until(condition):
    end = time.monotonic() + 15
    while not condition():
        assert time.monotonic() < end
        time.sleep(0.01)


def names(*items, **more):
    return {"objective": "x", "targets": [{"target_type": "log", "identifier": name, "authorized_scope": [name], **more} for name in items]}


@pytest.mark.parametrize("concurrency, most", [(None, 1), (1, 1), (3, 3)])
def test_no_more_targets_run_at_once_than_chosen(queue, concurrency, most):
    group = queue.groups.start({**names("a", "b", "c", "d", "e"), **({"concurrency": concurrency} if concurrency else {})})
    for number in range(1, 6):
        until(lambda number=number: len(queue.controller.started) >= min(number + most - 1, 5))
        time.sleep(0.05)
        assert len(queue.controller.started) == min(number + most - 1, 5)
        queue.controller.running[sorted(queue.controller.running)[0]].set()
        until(lambda number=number: sum(item["state"] == "COMPLETED" for item in queue.store.group(group)["targets"]) == number)
    assert queue.groups.wait(group, 10) and queue.controller.most == most and queue.store.group(group)["state"] == "COMPLETED"


def test_cancelling_stops_what_runs_and_starts_nothing_more(queue):
    group = queue.groups.start(names("a", "b", "c"))
    until(lambda: "a" in queue.controller.running and queue.store.group(group)["targets"][0]["state"] == "RUNNING")
    assert queue.groups.cancel(group) is True and queue.groups.wait(group, 10)
    value = queue.store.group(group)
    assert [item["state"] for item in value["targets"]] == ["CANCELLED", "SKIPPED", "SKIPPED"] and value["state"] == "CANCELLED" and queue.controller.started == ["a"]
    assert "cancelled before" in value["targets"][1]["reason"] and queue.groups.cancel(group) is False


def test_the_end_of_the_dashboard_leaves_waiting_targets_not_started(tmp_path):
    from treatmind_security_engine.agent.platform_store import PlatformStore
    with dashboard(tmp_path) as board:
        (board.evidence / "second.log").write_text("x")
        running, real = threading.Event(), board.controller.runtime.execute

        def slow(assessment_id, *args):
            running.set()
            end = time.monotonic() + 20
            while not board.platform.groups._closed and time.monotonic() < end:
                time.sleep(0.01)
            return real(assessment_id, *args)
        board.controller.runtime.execute = slow
        group = call(board, "/api/v1/assessments", {"objective": "x", "targets": [target(), target("second.log")]})[1]["group_id"]
        assert running.wait(20)
    store = PlatformStore(tmp_path / "platform.db")
    value = store.group(group)
    store.close()
    assert value["state"] == "CANCELLED" and [item["state"] for item in value["targets"]] == ["CANCELLED", "SKIPPED"] and "cancelled before" in value["targets"][1]["reason"]


def test_approvals_that_became_too_old_while_waiting_are_not_used(queue):
    old = SimpleNamespace(approvals_expired=lambda: True)
    queue.controller.read_answers = lambda request, consume=True: old if request["identifier"] == "b" else None
    group = queue.groups.start(names("a", "b"))
    until(lambda: "a" in queue.controller.running)
    queue.controller.running["a"].set()
    assert queue.groups.wait(group, 10)
    second = queue.store.group(group)["targets"][1]
    assert second["state"] == "SKIPPED" and "15 minutes" in second["reason"] and queue.controller.started == ["a"]


def test_a_restart_leaves_no_group_running(queue):
    queue.store.create_group("group-old", "Old", "x", 1, [(1, "log", "a", ["a"], "x", {}), (2, "log", "b", ["b"], "x", {})])
    queue.store.update_group_target("group-old", 1, state="RUNNING", assessment_id="gone")
    assert queue.store.recover_groups() == 1 and queue.store.recover_groups() == 0
    value = queue.store.group("group-old")
    assert value["state"] == "INTERRUPTED" and [item["state"] for item in value["targets"]] == ["INTERRUPTED", "SKIPPED"]


@pytest.mark.parametrize("states, expected", [
    (["COMPLETED"] * 2, "COMPLETED"), (["COMPLETED", "FAILED"], "PARTIALLY_COMPLETED"), (["FAILED", "FAILED"], "FAILED"), (["SKIPPED"], "FAILED"), (["CANCELLED", "SKIPPED"], "CANCELLED"),
    (["PARTIALLY_COMPLETED", "COMPLETED"], "PARTIALLY_COMPLETED"), (["COMPLETED", "WAITING"], "RUNNING"), (["INTERRUPTED", "SKIPPED"], "INTERRUPTED"), ([], "RUNNING")])
def test_the_common_state(states, expected):
    assert group_state(states) == expected


# ---- reports
def test_every_format_tells_the_same(board, group):  # noqa: F811
    base = f"/api/v1/assessment-groups/{group['group_id']}/reports"
    found = {}
    for kind in ("json", "html", "csv", *(["pdf"] if find_spec("reportlab") else [])):
        status, body = call(board, base, {"format": kind})
        assert status == 201, body
        status, found[kind] = call(board, f"{base}/{kind}")
        assert status == 200
    data = found["json"]
    assert data["status"]["targets"]["total"] == 3 and data["total_findings"] == sum(item["report"]["total_findings"] for item in data["targets"]) == len(data["findings"])
    assert data["status"]["outcome"] == group["state"] and data["status"]["coverage_complete"] is (group["coverage"]["complete"] is True)
    for item, shown in zip(data["targets"], group["targets"]):
        assert item["coverage"] == shown["coverage"] and item["outcome"] == shown["state"] and item["findings"] == shown["findings"]
        assert item["risk_score"] == shown["risk_score"] or (shown["risk_score"] is None and not item["findings"])
    page = found["html"].decode()
    rows = list(csv.DictReader(io.StringIO(found["csv"].decode("utf-8-sig"))))
    assert len(rows) == sum(max(1, item["findings"]) for item in data["targets"]) and {row["Target Number"] for row in rows} == {"1", "2", "3"}
    for finding in data["findings"]:
        assert finding["canonical_finding_id"] in page and any(row["Finding ID"] == finding["canonical_finding_id"] and row["Severity"] == finding["severity"] for row in rows)
    for row in rows:
        report = data["targets"][int(row["Target Number"]) - 1]["report"]["status"]
        assert row["Coverage Complete"] == ("Yes" if report["coverage_complete"] else "No") and row["Assessment Completed"] == ("Yes" if report["assessment_completed"] else "No")
    for words in ("Assessment completed", "All tools that ran finished", "Coverage complete"):
        assert page.count(words) >= 4  # for all targets together and for each one
    assert str(board.evidence) not in page


def test_a_changed_report_is_not_sent(board, group):  # noqa: F811
    base = f"/api/v1/assessment-groups/{group['group_id']}/reports"
    name = call(board, base, {"format": "json"})[1]["file_name"]
    path = board.controller.report_output_dir / group["group_id"] / name
    path.write_bytes(path.read_bytes() + b" ")
    assert call(board, base + "/json")[0] == 409
    assert call(board, base, {"format": "exe"})[0] == 400 and call(board, base + "/exe")[0] == 404
    assert call(board, "/api/v1/assessment-groups/group-unknown/reports", {"format": "json"})[0] == 404


def test_a_target_without_a_result_is_named_in_the_report():
    value = combine({"assessment_id": "g", "state": "FAILED"}, [{"position": 1, "target_type": "log", "identifier": "a", "scope": ["a"], "objective": "x", "assessment_id": None, "outcome": "SKIPPED", "reason": "Too late.", "report": None}])
    assert value["status"]["coverage_complete"] is False and value["overall_risk_level"] == "UNKNOWN" and value["coverage_warnings"] == ["a: Too late."]


# ---- one target as before
def test_a_request_for_one_target_works_as_before(board):  # noqa: F811
    status, body = call(board, "/api/v1/assessments", log_request())
    assert status == 202 and set(body) == {"assessment_id", "state"}
    board.controller.wait(body["assessment_id"], 60)
    assert call(board, "/api/v1/assessments/" + body["assessment_id"])[1]["group"] is None
