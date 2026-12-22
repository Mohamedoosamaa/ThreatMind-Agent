from datetime import datetime, timezone
import json

import pytest

from treatmind_security_engine.policy.models import AuthorizationReference, PolicyDecision, PolicyDecisionType


def test_authorization_reference_bound_to_assessment_step_and_operation():
    auth = AuthorizationReference("approval-1", "assessment-1", "step-1", "scan.deep", "reviewer-1", datetime.now(timezone.utc))
    decision = PolicyDecision("assessment-1", "step-1", "scan.deep", PolicyDecisionType.ALLOW,
                              "APPROVED", "Approved operation", "1.0", auth)
    assert decision.to_dict()["authorization_ref"]["operation_id"] == "scan.deep"
    assert PolicyDecision.from_dict(json.loads(json.dumps(decision.to_dict()))) == decision
    with pytest.raises(ValueError, match="exact assessment"):
        PolicyDecision("assessment-1", "step-other", "scan.deep", PolicyDecisionType.ALLOW,
                       "APPROVED", "Approved operation", "1.0", auth)
    with pytest.raises(ValueError, match="exact assessment"):
        PolicyDecision("assessment-1", "step-1", "scan.other", PolicyDecisionType.ALLOW,
                       "APPROVED", "Approved operation", "1.0", auth)


def test_deny_never_carries_authorization_reference_and_string_reference_is_rejected():
    auth = AuthorizationReference("approval-1", "assessment-1", "step-1", "scan.deep", "reviewer-1", datetime.now(timezone.utc))
    with pytest.raises(ValueError, match="DENY"):
        PolicyDecision("assessment-1", "step-1", "scan.deep", PolicyDecisionType.DENY,
                       "PROHIBITED", "Operation is prohibited", "1.0", auth)
    with pytest.raises(TypeError, match="AuthorizationReference"):
        PolicyDecision("assessment-1", "step-1", "scan.deep", PolicyDecisionType.ALLOW,
                       "OK", "Allowed", "1.0", "approval-1")


def test_policy_models_reject_naive_timestamps():
    with pytest.raises(ValueError, match="timezone-aware"):
        AuthorizationReference("approval-1", "assessment-1", "step-1", "inspect", "reviewer-1", datetime(2026, 1, 1))
