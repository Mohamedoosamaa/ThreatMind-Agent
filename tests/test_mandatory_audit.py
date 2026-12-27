"""No record, no run: for every entry point and every way in which writing can fail."""
import json
import os
import sqlite3
import subprocess
import sys

from pathlib import Path
import pytest

from _authorization import LIMITED

from treatmind_security_engine import AuditLog, Authorization, SecurityEngine, SecurityOrchestrator, create_runtime
from treatmind_security_engine.core import BaseScanner, ExecutionStatus, PluginManager, ToolExecution
from treatmind_security_engine.engine import EngineConfig
from treatmind_security_engine.policy import AuditError, DeclaredBehavior
from treatmind_security_engine.targets import NetworkTarget

APPROVED = {"approvals": ["needs-approval.run"]}


class NeedsApproval(BaseScanner):
    """Leaves a file when it runs, so that a test sees it even from the tool's own process."""
    name = "needs-approval"
    supported_target_types = {"network"}
    declared_behavior = DeclaredBehavior(network=True)

    def run_scan(self):
        Path(os.environ["SAMPLE_MARKER"]).write_text("ran")  # a setting, because Windows starts the process of a tool without the state of this one
        return ToolExecution(self.name, ExecutionStatus.COMPLETED)


class NeedsNothing(NeedsApproval):
    name = "needs-nothing"
    declared_behavior = DeclaredBehavior(network=False)


@pytest.fixture
def ran(tmp_path, monkeypatch):
    monkeypatch.setenv("SAMPLE_MARKER", str(tmp_path / "ran"))
    return tmp_path / "ran"


def assess(scanner, entry_point="orchestrator", **options):
    manager = PluginManager()
    manager.register(scanner)
    target = NetworkTarget("192.0.2.10", "network", ["192.0.2.10"])
    if entry_point == "engine":
        return SecurityEngine(EngineConfig(plugin_manager=manager)).run_assessment(target, scanners=[scanner.name], **options).executions[0]
    return SecurityOrchestrator(manager, **options).assess(target).executions[0]


class Broken(AuditLog):
    """Fails from the n-th record on, as with a full disk."""
    fail_from = 1

    def _append(self, kind, content):
        if self.position()[0] + 1 >= self.fail_from:
            raise AuditError("The audit record could not be written (disk full).")
        return super()._append(kind, content)


@pytest.mark.parametrize("entry_point", ["orchestrator", "engine"])
@pytest.mark.parametrize("fail_from,state", [(1, "decision"), (2, "start")])
def test_a_failed_decision_or_start_record_prevents_the_run(tmp_path, ran, entry_point, fail_from, state):
    log = Broken(tmp_path / "audit.db")
    log.fail_from = fail_from
    execution = assess(NeedsApproval, entry_point, authorization=Authorization(**APPROVED), audit=log)
    assert execution.status is ExecutionStatus.SKIPPED and execution.details["left_out"] == "audit_failed", state
    assert "audit record could not be written" in execution.message and not ran.exists()


@pytest.mark.parametrize("entry_point", ["orchestrator", "engine"])
def test_without_a_destination_an_approved_operation_does_not_run(ran, entry_point):
    execution = assess(NeedsApproval, entry_point, authorization=Authorization(**APPROVED))
    assert execution.details["left_out"] == "audit_missing" and "no audit destination was given" in execution.message and not ran.exists()


def test_a_failed_end_record_keeps_the_result_and_stops_the_next_one(tmp_path, ran):
    log = Broken(tmp_path / "audit.db")
    log.fail_from = 3
    first = assess(NeedsApproval, authorization=Authorization(**APPROVED), audit=log)
    assert first.status is ExecutionStatus.COMPLETED and first.details["control"]["audit"] == "audit incomplete" and log.incomplete
    ran.unlink()
    second = assess(NeedsApproval, authorization=Authorization(**APPROVED), audit=log)
    assert second.details["left_out"] == "audit_failed" and not ran.exists()
    log.fail_from = 10**9  # writing works again: the missing end is written first
    third = assess(NeedsApproval, authorization=Authorization(**APPROVED), audit=log)
    assert third.status is ExecutionStatus.COMPLETED and not log.incomplete
    assert [item["kind"] for item in log.records()] == ["decision", "start", "end", "decision", "start", "end"]


@pytest.mark.skipif(sys.platform != "linux", reason="needs the kernel limit")
def test_what_needs_no_answer_runs_without_a_record_and_says_so(tmp_path, ran):
    log = Broken(tmp_path / "audit.db")
    assert assess(NeedsNothing, audit=log).details["control"]["audit"] == "no audit record" and ran.exists()
    assert assess(NeedsNothing).details["control"]["audit"] == "no audit record"
    with AuditLog(tmp_path / "good.db") as good:
        assert assess(NeedsNothing, audit=good).details["control"]["audit"] == "record 2"


def test_the_record_says_who_what_and_which_limit(tmp_path, ran):
    with AuditLog(tmp_path / "audit.db") as log:
        assess(NeedsApproval, authorization=Authorization(actor="a program", **APPROVED), audit=log)
        decision, start, end = log.records()
    assert decision["allowed_by"] == "approved" and decision["actor"] == "a program" and decision["entry_point"] == "library"
    assert decision["operation"] == "needs-approval.run" and decision["target"] == "192.0.2.10" and decision["scope"] == ["192.0.2.10"]
    assert decision["limit"] == "program" and decision["digest"].startswith("sha256:") and decision["text_version"]
    assert start["decision"] == decision["seq"] and end["start"] == start["seq"] and end["outcome"] == "COMPLETED"


def test_left_out_operations_are_recorded_too(tmp_path, ran):
    with AuditLog(tmp_path / "audit.db") as log:
        assess(NeedsApproval, audit=log)
        record, = log.records()
    assert record["decision"] == "left out" and "approval" in record["questions"] and not ran.exists()


def test_a_crash_is_closed_as_unknown_at_the_next_start(tmp_path):
    path = tmp_path / "audit.db"
    code = ("import os,sys\nfrom treatmind_security_engine.policy import AuditLog\n"
            "log=AuditLog(sys.argv[1]); log.start(log.decision({'operation':'x.y'}),{'operation':'x.y'}); os._exit(9)")
    assert subprocess.run([sys.executable, "-c", code, str(path)], cwd=os.path.dirname(os.path.dirname(__file__))).returncode == 9
    with AuditLog(path) as log:
        last = log.records()[-1]
        assert last["kind"] == "end" and last["outcome"] == "outcome unknown" and last["operation"] == "x.y"
        with AuditLog(path) as second:  # a start of this running process is not a crash
            second.start(second.decision({"operation": "a.b"}), {"operation": "a.b"})
            with AuditLog(path) as third:
                assert third.records()[-1]["kind"] == "start"


def test_records_cannot_be_changed_or_deleted_through_normal_access(tmp_path):
    with AuditLog(tmp_path / "audit.db") as log:
        log.decision({"operation": "x.y"})
        for statement in ("UPDATE audit_log SET record_json='{}'", "DELETE FROM audit_log"):
            with pytest.raises(sqlite3.Error):
                log._connection.execute(statement)
        assert log.check_chain() == "matches"


def test_an_unusable_file_is_refused(tmp_path):
    (tmp_path / "file").write_text("x" * 4096)
    for path in (tmp_path / "file", tmp_path / "file" / "audit.db", tmp_path):
        with pytest.raises(AuditError):
            AuditLog(path)


def test_the_command_line_shows_the_file_and_does_not_run_without_it(tmp_path, capsys):
    from treatmind_security_engine.cli import main
    common = ["--target", "example.com", "--type", "domain", "--scope", "example.com", "--no-questions", "--approve", "whois.lookup_registration"]
    (tmp_path / "file").write_text("x")
    main([*common, "--audit-database", str(tmp_path / "file" / "a.db")])
    shown = capsys.readouterr()
    assert "No audit records" in shown.err
    main([*common, "--audit-database", str(tmp_path / "a.db")])
    shown = capsys.readouterr()
    assert f"Audit records: {tmp_path / 'a.db'}" in shown.err
    pytest.importorskip("dns")
    left_out = {item["tool"]: item for item in json.loads(shown.out)["executions"]}
    assert left_out["dns"]["details"]["left_out"] == ("consent_required" if LIMITED else "approval_required")


def test_the_agent_leaves_out_what_cannot_be_recorded(tmp_path):
    runtime = create_runtime(tmp_path / "r.db", authorization=Authorization(standing=["nmap.scan_network"]), local_filesystem_confirmed=True)
    try:
        prepared = runtime.prepare(NetworkTarget("192.0.2.10", "network", ["192.0.2.10"]), "sample")
        codes = {item.tool_id: item.reason_code for item in prepared.decisions}
        assert codes["nmap"] in ("audit_missing", "tool_unavailable") and "nmap" not in [step.tool_id for step in prepared.plan.steps]
    finally:
        runtime.close()
