from datetime import datetime, timezone
import json

import pytest

from treatmind_security_engine.agent.evidence import EvidenceReference
from treatmind_security_engine.core.result import AssessmentResult
from treatmind_security_engine.reporting import ReportGenerator


def test_report_exports_only_bound_evidence_provenance_references(tmp_path):
    result = AssessmentResult("target-report", ["192.0.2.0/24"], assessment_id="assessment-report")
    reference = EvidenceReference("evidence-report", result.assessment_id, "netaddr",
                                  "sha256:" + "a" * 64, 32, datetime.now(timezone.utc))
    path = ReportGenerator().generate(result, "json", tmp_path,
                                      evidence_references=(reference, reference))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["evidence_references"] == [reference.to_dict()]
    assert "payload" not in data["evidence_references"][0]


def test_report_rejects_untyped_or_cross_assessment_evidence_reference(tmp_path):
    result = AssessmentResult("target-report", ["192.0.2.0/24"], assessment_id="assessment-report")
    other = EvidenceReference("evidence-other", "assessment-other", "netaddr",
                              "sha256:" + "b" * 64, 12, datetime.now(timezone.utc))
    with pytest.raises(ValueError, match="different assessment"):
        ReportGenerator().generate(result, "json", tmp_path, evidence_references=(other,))
    with pytest.raises(TypeError, match="EvidenceReference"):
        ReportGenerator().generate(result, "json", tmp_path, evidence_references=({"evidence_id": "fake"},))
