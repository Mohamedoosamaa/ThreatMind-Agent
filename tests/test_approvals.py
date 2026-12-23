"""An answer counts for exactly what was shown, once, for 15 minutes."""
import time

import pytest

from _authorization import allowed
from treatmind_security_engine import Authorization, SecurityOrchestrator
from treatmind_security_engine.core import BaseScanner, ExecutionStatus, PluginManager, ToolExecution
from treatmind_security_engine.policy import Approval, DeclaredBehavior, approvals
from treatmind_security_engine.policy.approvals import question_text
from treatmind_security_engine.policy.operation_risk import describe_operation
from treatmind_security_engine.registry.platform_catalog import OperationBehavior
from treatmind_security_engine.targets import NetworkTarget


class Sample(BaseScanner):
    name = "sample"
    supported_target_types = {"network"}
    declared_behavior = DeclaredBehavior()

    def run_scan(self):
        return ToolExecution(self.name, ExecutionStatus.COMPLETED)


def assess(orchestrator, address="192.0.2.10"):
    return orchestrator.assess(NetworkTarget(address, "network", [address])).executions[0]


def orchestrator(**options):
    manager = PluginManager()
    manager.register(Sample)
    return SecurityOrchestrator(manager, **options)


def test_an_approval_works_once_and_for_one_assessment(tmp_path):
    runner = orchestrator(**allowed(tmp_path, approvals=["sample.run"]))
    assert assess(runner).status is ExecutionStatus.COMPLETED
    assert assess(runner).details["left_out"] == "approval_required"


def test_a_standing_approval_stays(tmp_path):
    runner = orchestrator(**allowed(tmp_path, standing=["sample.run"]))
    assert [assess(runner).status for _ in range(2)] == [ExecutionStatus.COMPLETED] * 2
    assert {item.get("allowed_by") for item in runner.audit.records() if item["kind"] == "decision"} == {"standing"}


def test_an_approval_expires(monkeypatch):
    item = Approval("sample.run", "sha256:a")
    now = time.monotonic()
    assert item.valid_for("sample.run", "sha256:a") and not item.valid_for("sample.run", "sha256:b") and not item.valid_for("other.run", "sha256:a")
    monkeypatch.setattr(approvals.time, "monotonic", lambda: now + approvals.APPROVAL_SECONDS + 1)
    assert not item.valid_for("sample.run", "sha256:a")


def test_the_question_function_sees_everything_and_only_true_counts(tmp_path):
    shown = []

    def answer(value):
        def ask(preview):
            shown.append(preview)
            return value
        return ask
    for value in (False, None, "yes", 1):
        assert assess(orchestrator(**allowed(tmp_path / str(value), ask=answer(value)))).details["left_out"] == "approval_required"
    assert assess(orchestrator(**allowed(tmp_path / "true", ask=answer(True)))).status is ExecutionStatus.COMPLETED
    text = question_text(shown[0])
    assert "sample.run" in text and "Needs approval" in text and "TreatMind does not limit it" in text


def test_an_answer_belongs_to_the_shown_settings(tmp_path):
    first = describe_operation("sample", "run", NetworkTarget("192.0.2.10", "network", ["192.0.2.10"]),
                               behavior=OperationBehavior("program"))
    runner = orchestrator(**allowed(tmp_path, approvals=[Approval("sample.run", first.digest)]))
    assert assess(runner, "192.0.2.11").details["left_out"] == "approval_required"
    runner = orchestrator(**allowed(tmp_path, approvals=[Approval("sample.run", first.digest)]))
    assert assess(runner).status is ExecutionStatus.COMPLETED


@pytest.mark.parametrize("change", [{"approvals": ["nmap"]}, {"approvals": [""]}, {"standing": ["all."]}, {"consents": [""]}, {"consents": ["two words"]},
                                    {"actor": ""}, {"ask": "yes"}])
def test_there_is_no_approve_all_and_no_vague_answer(change):
    with pytest.raises((ValueError, TypeError)):
        Authorization(**change)


def test_text_from_a_target_cannot_answer():
    """The gate reads answers only from the Authorization object. Options of a target that look like answers are refused or ignored."""
    target = NetworkTarget("192.0.2.10", "network", ["192.0.2.10"])
    target.scanner_options["sample"] = {"approved": True, "approvals": ["sample.run"], "authorization": "yes"}
    manager = PluginManager()
    manager.register(Sample)
    assert SecurityOrchestrator(manager).assess(target).executions[0].details["left_out"] == "approval_required"


@pytest.mark.parametrize("typed,status", [("yes\n", ExecutionStatus.COMPLETED), ("y\n", ExecutionStatus.COMPLETED), ("\n", ExecutionStatus.SKIPPED),
                                          ("no\n", ExecutionStatus.SKIPPED), ("", ExecutionStatus.SKIPPED), ("yes please\n", ExecutionStatus.SKIPPED)])
def test_the_question_in_the_terminal(tmp_path, monkeypatch, capsys, typed, status):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(typed))
    result = assess(orchestrator(**allowed(tmp_path, ask=approvals.ask_in_terminal)))
    shown = capsys.readouterr()
    assert result.status is status and "Allow exactly this, once?" in shown.err and shown.out == ""  # results on stdout stay readable for programs
