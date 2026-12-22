from io import StringIO

import pytest

from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository
from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.dashboard import TerminalDashboard


def _dashboard_repo(path):
    repository = SQLiteAssessmentRepository(path, local_filesystem_confirmed=True)
    lifecycle = AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False))
    record = lifecycle.create(TargetReference("dashboard-target", "network"), "dashboard-assessment")
    return repository, lifecycle, record.assessment_id


def test_dashboard_renders_persisted_state_and_event_sequence_without_execution(tmp_path):
    repository, lifecycle, assessment_id = _dashboard_repo(tmp_path / "dashboard.db")
    lifecycle.transition(assessment_id, AssessmentState.VALIDATING)
    rendered = TerminalDashboard(repository).render(assessment_id)
    assert "State: VALIDATING" in rendered
    assert "[1] assessment.validating" in rendered
    assert "dashboard-target" in rendered
    repository.close()


def test_dashboard_follow_replays_events_and_stops_at_terminal_state(tmp_path):
    repository, lifecycle, assessment_id = _dashboard_repo(tmp_path / "follow.db")
    for state in (AssessmentState.VALIDATING, AssessmentState.PLANNING,
                  AssessmentState.READY, AssessmentState.RUNNING, AssessmentState.COMPLETED):
        lifecycle.transition(assessment_id, state)
    output = StringIO()
    TerminalDashboard(repository).follow(assessment_id, output)
    assert "[0] assessment.created" in output.getvalue()
    assert "[5] assessment.completed" in output.getvalue()
    repository.close()


def test_dashboard_follow_requires_bounded_poll_interval(tmp_path):
    repository, _, assessment_id = _dashboard_repo(tmp_path / "interval.db")
    with pytest.raises(ValueError, match="interval_seconds"):
        TerminalDashboard(repository).follow(assessment_id, StringIO(), interval_seconds=0)
    repository.close()
