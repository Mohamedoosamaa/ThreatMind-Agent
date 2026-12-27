"""Every supported way to start a tool applies the same rules and offers every tool."""
import warnings

import pytest

import treatmind_security_engine as public
from _authorization import LIMITED, allowed
from _sample_targets import sample_targets
from treatmind_security_engine import AuditLog, Authorization, SecurityEngine, SecurityOrchestrator, create_runtime
from treatmind_security_engine.agent.dashboard_control import RuntimeDashboardController
from treatmind_security_engine.core import BaseScanner, ExecutionStatus, PluginManager, ToolExecution
from treatmind_security_engine.policy import ExecutionPolicyConfig, PolicyEngine
from treatmind_security_engine.policy.engine import AssessmentContext
from treatmind_security_engine.policy.operation_risk import NotAdmitted, OperationGate, usual_answer
from treatmind_security_engine.registry.models import OperationalReadiness, ToolAvailability, ToolAvailabilityState
from treatmind_security_engine.registry.platform_catalog import OPERATION_BEHAVIOR, build_platform_tool_registry
from treatmind_security_engine.targets import NetworkTarget

RULE_CODES = {None, "approval_required", "consent_required", "acknowledgement_required", "operation_refused"}
SETTINGS = {"TREATMIND_MISP_URL": "https://misp.example", "TREATMIND_ELASTIC_URL": "https://elastic.example", "TREATMIND_SPLUNK_URL": "https://splunk.example",
            "TREATMIND_LDAP_URL": "ldap://192.0.2.10", "TREATMIND_MITMPROXY_URL": "http://127.0.0.1:8080"}


class Everything:
    """Reports every package, program and setting as present, so that only the rules answer."""

    def inspect(self, definition):
        return ToolAvailability(definition.tool_id, ToolAvailabilityState.AVAILABLE, operational_readiness=OperationalReadiness.UNKNOWN)

    def invalidate(self):
        pass


@pytest.fixture
def settings(monkeypatch):
    for name, value in SETTINGS.items():
        monkeypatch.setenv(name, value)


@pytest.fixture
def runtime(tmp_path, settings):
    audit = AuditLog(tmp_path / "audit.db")
    value = create_runtime(tmp_path / "runtime.db", audit=audit, registry=build_platform_tool_registry(Everything()), local_filesystem_confirmed=True)
    yield value
    value.close()
    audit.close()


def test_every_operation_is_offered_and_answered_the_same_everywhere(runtime, tmp_path):
    files = tmp_path / "files"
    files.mkdir()
    targets, seen = sample_targets(files), {}
    definitions = runtime.adapter.registry.definitions()
    assert {item.tool_id for item in definitions} == set(OPERATION_BEHAVIOR) and len(definitions) == 62
    for definition in definitions:
        target = next(targets[kind] for kind in definition.supported_target_types if kind in targets)
        operation, = definition.supported_operation_ids
        name = f"assessment-{definition.tool_id}"
        context = AssessmentContext(name, target, tuple(target.authorized_scope))
        by_agent = [part.policy_engine.evaluate(context, definition.tool_id, operation, "step-1", parameters={})
                    for part in (runtime.planner, runtime.adapter)]
        codes = {item.reason_code if item.decision.value != "ALLOW" else None for item in by_agent}
        try:  # what SecurityEngine, SecurityOrchestrator, the command line and treatmind-verify use
            OperationGate(Authorization(), runtime.operation_rules.audit).admit(definition.tool_id, operation, target)
            codes.add(None)
        except NotAdmitted as exc:
            codes.add(exc.code)
        assert len(codes) == 1 and codes <= RULE_CODES, (definition.tool_id, codes)
        seen[definition.tool_id] = codes.pop()
    assert "operation_refused" not in seen.values(), {tool for tool, code in seen.items() if code == "operation_refused"}
    # The general status in the tool list never promises more than the exact answer for a target.
    for tool, code in seen.items():
        if usual_answer(tool)["answer"] == "run":
            assert code is None, tool


def test_no_supported_entry_point_warns_and_the_internal_part_does(runtime, tmp_path):
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        create_runtime(tmp_path / "second.db", registry=runtime.adapter.registry, local_filesystem_confirmed=True).close()
        SecurityEngine()
        SecurityOrchestrator(PluginManager())
    with pytest.warns(UserWarning, match="Use create_runtime"):
        PolicyEngine(runtime.adapter.registry)


def test_the_public_names_that_can_run_a_tool_are_known():
    """A new public name must be added here and covered by the rules before it may run a tool."""
    assert set(public.__all__) == {
        "SecurityEngine", "SecurityOrchestrator", "create_runtime",                       # run tools, under the rules
        "EngineConfig", "PluginManager", "ScopeManager", "AuditLog", "Authorization", "DeclaredBehavior",  # settings
        "AssessmentResult", "ExecutionStatus", "Finding", "Severity", "ToolExecution", "ReportGenerationError", "ReportGenerator"}
    for name in public.__all__:
        assert getattr(public, name)


def test_an_explicit_list_is_a_standing_approval_and_hides_nothing(tmp_path, settings):
    registry = build_platform_tool_registry(Everything())
    with AuditLog(tmp_path / "audit.db") as audit:
        runtime = create_runtime(tmp_path / "r.db", audit=audit, registry=registry, local_filesystem_confirmed=True,
                                 execution_policy=ExecutionPolicyConfig((("nmap", "scan_network"), ("dns", "lookup_records"))))
        targets = sample_targets(tmp_path)

        def code(tool, operation, kind):
            target = targets[kind]
            decision = runtime.planner.policy_engine.evaluate(AssessmentContext("a-" + tool, target, tuple(target.authorized_scope)), tool, operation, "s", parameters={})
            return decision.reason_code if decision.decision.value != "ALLOW" else None
        assert code("nmap", "scan_network", "network") is None
        assert code("dns", "lookup_records", "domain") == "consent_required"  # a list never replaces consent
        assert code("netaddr", registry.get("netaddr").supported_operation_ids[0], "network") == (None if LIMITED else "approval_required")
        runtime.close()


def test_answers_for_one_assessment_cannot_become_a_default(tmp_path):
    with pytest.raises(ValueError, match="valid for one assessment"):
        create_runtime(tmp_path / "r.db", authorization=Authorization(approvals=["nmap.scan_network"]), local_filesystem_confirmed=True)
    used = Authorization(approvals=["nmap.scan_network"])
    OperationGate(used, assessment_id="first")
    with pytest.raises(ValueError, match="another assessment"):
        OperationGate(used, assessment_id="second")


class Undeclared(BaseScanner):
    name = "undeclared"
    supported_target_types = {"network"}

    def run_scan(self):
        return ToolExecution(self.name, ExecutionStatus.COMPLETED)


class Pretender(Undeclared):
    name = "netaddr"  # the name of a reviewed tool, but not its code


@pytest.mark.parametrize("scanner", [Undeclared, Pretender])
def test_a_scanner_nobody_reviewed_is_refused_even_with_an_approval(scanner, tmp_path):
    manager = PluginManager()
    manager.register(scanner)
    execution = SecurityOrchestrator(manager, **allowed(tmp_path, approvals=[f"{scanner.name}.run"])).assess(
        NetworkTarget("192.0.2.10", "network", ["192.0.2.10"])).executions[0]
    assert execution.status is ExecutionStatus.SKIPPED and execution.details["left_out"] == "operation_refused"


# ---------------------------------------------------------------- the dashboard's preview and answers
REQUEST = {"target_type": "network", "identifier": "192.0.2.10", "authorized_scope": ["192.0.2.10"], "objective": "Check the sample host"}


@pytest.fixture
def controller(runtime):
    value = RuntimeDashboardController(runtime)
    yield value
    value.close()


def by_name(preview):
    return {item["operation"]: item for item in preview["operations"]}


def test_the_preview_names_everything_and_contacts_nobody(controller):
    preview = controller.preview(REQUEST)
    nmap = by_name(preview)["nmap.scan_network"]
    assert nmap["status"] == "ask" and "limited only by its arguments: -n " in " ".join(nmap["preview"]["approval_reasons"])
    assert preview["audit_available"] and "including GET and HEAD" in preview["risk_text"] and preview["ai_provider"] is None
    assert all(item["reason_code"] != "operation_not_enabled" for item in preview["operations"])


def test_answers_need_the_preview_that_was_shown_and_work_once(controller, monkeypatch):
    prepared = []
    monkeypatch.setattr(controller.runtime, "prepare", lambda *args, **options: prepared.append(options) or (_ for _ in ()).throw(RuntimeError("stop here")))
    shown = controller.preview(REQUEST)["preview_id"]
    answers = {"preview_id": shown, "approvals": ["nmap.scan_network"]}
    with pytest.raises(ValueError, match="differs from the preview"):
        controller.start({**REQUEST, "identifier": "192.0.2.11", "authorized_scope": ["192.0.2.11"], **answers})
    with pytest.raises(ValueError, match="did not show"):
        controller.start({**REQUEST, "preview_id": shown, "consents": ["api.shodan.io.example"]})
    with pytest.raises(ValueError, match="expired or was already used"):
        controller.start({**REQUEST, "preview_id": "preview-unknown", "approvals": ["nmap.scan_network"]})
    with pytest.raises(RuntimeError, match="stop here"):
        controller.start({**REQUEST, **answers})
    assert prepared[0]["authorization"].approval_source("nmap.scan_network", "sha256:other") is None  # bound to the exact settings
    with pytest.raises(ValueError, match="expired or was already used"):
        controller.start({**REQUEST, **answers})


def test_secrets_in_text_from_people_are_refused(controller):
    for change in ({"objective": "use ghp_" + "a1B2" * 9}, {"objective": "my password is hunter2x"}, {"authorized_scope": ["https://user:pw123456@192.0.2.10"]}):
        with pytest.raises(ValueError, match="seems to contain a password, key or token"):
            controller.preview({**REQUEST, **change})
    with pytest.raises(ValueError, match="unsupported"):
        controller.preview({**REQUEST, "options": {"web": {"cookies": "x"}}})
