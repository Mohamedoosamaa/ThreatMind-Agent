import pytest

from treatmind_security_engine.agent.models import TargetReference
from treatmind_security_engine.agent.runtime import AssessmentLifecycleManager, AssessmentState, EventBus, SQLiteAssessmentRepository


def test_history_keyset_pages_are_stable_and_support_state_filter(tmp_path):
    repository = SQLiteAssessmentRepository(tmp_path / "history.db", local_filesystem_confirmed=True)
    lifecycle = AssessmentLifecycleManager(EventBus(repository, recover_on_startup=False))
    for assessment_id in ("history-one", "history-two", "history-three"):
        lifecycle.create(TargetReference("target-history", "network"), assessment_id)
    first = repository.list_assessments_page(limit=1)
    assert [item.assessment_id for item in first.records] == ["history-three"]
    assert first.next_cursor is not None
    second = repository.list_assessments_page(limit=1, before=first.next_cursor)
    assert [item.assessment_id for item in second.records] == ["history-two"]
    third = repository.list_assessments_page(limit=1, before=second.next_cursor)
    assert [item.assessment_id for item in third.records] == ["history-one"]
    assert third.next_cursor is None

    lifecycle.transition("history-two", AssessmentState.VALIDATING)
    filtered = repository.list_assessments_page(limit=10, state=AssessmentState.VALIDATING)
    assert [item.assessment_id for item in filtered.records] == ["history-two"]
    repository.close()


def test_history_pagination_rejects_invalid_bounds_and_cursor(tmp_path):
    repository = SQLiteAssessmentRepository(tmp_path / "history-invalid.db", local_filesystem_confirmed=True)
    with pytest.raises(ValueError):
        repository.list_assessments_page(limit=0)
    with pytest.raises(TypeError):
        repository.list_assessments_page(before=("2026-01-01T00:00:00+00:00", "x"))
    repository.close()
import pytest

