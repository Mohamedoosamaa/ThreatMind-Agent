"""What a report says, independent of its format. HTML and PDF draw the same blocks, so they cannot differ in content.

Input is the cleaned content of the JSON report, of one target (``generator.report_data``) or of several (``combine``).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from ..core.assessment import RiskAssessmentEngine
from ..core.coverage import CATEGORIES

KIND_WORDS = {"observation": "Observation", "potential_vulnerability": "Potential vulnerability", "strong_indication": "Strong indication of a vulnerability", "confirmed_vulnerability": "Confirmed vulnerability"}
OUTCOME_WORDS = {"COMPLETED": "Completed", "PARTIALLY_COMPLETED": "Partly completed", "FAILED": "Failed", "CANCELLED": "Cancelled", "INTERRUPTED": "Interrupted", "SKIPPED": "Not started", "RUNNING": "Running"}
CATEGORY_WORDS = {"successful": "Successful", "partial": "Partly", "failed": "Failed", "cancelled": "Cancelled", "skipped": "Skipped", "not_approved": "Not approved", "unavailable": "Not available", "refused": "Not allowed"}
NO_FINDINGS = "No findings were reported. Absence of findings does not establish that a target is secure."
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNKNOWN")


@dataclass
class Block:
    """kind: heading (level 2 or 3), facts, table, finding, list, note, text or code."""
    kind: str
    title: str = ""
    level: int = 2
    rows: list = field(default_factory=list)
    columns: tuple = ()
    text: str = ""
    tone: str = ""


def _text(value: Any) -> str:
    return "" if value is None else value if isinstance(value, str) else str(value) if isinstance(value, (int, float, bool)) else json.dumps(value, ensure_ascii=False, default=str)


def yes_no(value: Any) -> str:
    return "Yes" if value is True else "No" if value is False else "Not known"


def percent(value: Any) -> str:
    return f"{value * 100:.0f} %" if isinstance(value, (int, float)) else "Not stated"


def status_rows(data: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The three questions that must not be mixed up."""
    status = data.get("status") or {}
    summary = data.get("scanner_execution_summary") or {}
    outcome = status.get("outcome") or status.get("assessment_state")
    rows = [("Result", OUTCOME_WORDS.get(outcome, _text(outcome)))] if outcome else []
    if status.get("failure_message"):
        rows.append(("Reason", _text(status["failure_message"])))
    return [*rows, ("Assessment completed", yes_no(status.get("assessment_completed"))),
            ("All tools that ran finished", yes_no(status.get("scanner_execution_completed", summary.get("executed_scanners_complete")))),
            ("Coverage complete", yes_no(status.get("coverage_complete", summary.get("coverage_complete", False))))]


def coverage_rows(coverage: Mapping[str, Any]) -> list[tuple[str, str]]:
    rows = [("Suitable tools", _text(coverage.get("requested"))), ("Planned", _text(coverage.get("planned"))), ("Approved", _text(coverage.get("approved"))), ("Started", _text(coverage.get("executed")))]
    return rows + [(CATEGORY_WORDS[name], _text(coverage.get(name, 0))) for name in CATEGORIES]


def finding_facts(item: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Everything about a finding except its texts and evidence. Values that nobody knows are left out."""
    sources = item.get("source_scanners") or item.get("source_tools") or ([item["tool"]] if item.get("tool") else [])
    cvss = f"{item['cvss_score']} (CVSS {item.get('cvss_version')}, {item.get('cvss_vector')})" if item.get("cvss_score") is not None else None
    product = " ".join(filter(None, (item.get("affected_product"), item.get("affected_version")))) or None
    own, final = item.get("source_confidence"), item.get("confidence_score", item.get("confidence"))
    rows = [("Type", KIND_WORDS.get(item.get("kind"), None)), ("Severity", item.get("severity", "UNKNOWN")), ("Risk", _text(item.get("risk_score"))),
            ("Confidence", f"{percent(final)}, {item['confidence_tier']}" if item.get("confidence_tier") else percent(final)), ("Confidence stated by the tool", percent(own) if own is not None else None),
            ("Confidence of the link to other findings", percent(item["correlation_confidence"]) if item.get("correlation_confidence") is not None else None),
            ("CVE", item.get("cve")), ("CWE", item.get("cwe")), ("CVSS", cvss), ("Affected", item.get("affected_asset")), ("Product", product), ("Found by", ", ".join(map(str, sources)) or None),
            ("Method", "; ".join(item.get("detection_methods") or []) or item.get("detection_method") or None), ("Verification", item.get("verification_status") or None),
            ("Finding ID", item.get("canonical_finding_id") or item.get("finding_id"))]
    return [(name, _text(value)) for name, value in rows if value not in (None, "")]


def confidence_text(item: Mapping[str, Any]) -> str:
    """How the confidence of the report follows from that of the tool, in numbers."""
    explained = next((source.get("confidence_explained") for source in item.get("source_findings") or [] if source.get("confidence_explained")), None)
    if not explained:
        return ""
    text = (f"{explained['source_confidence']:.2f} (tool) x {explained['evidence_factor']:.2f} (evidence) x {explained['origin_factor']:.2f} (origin: {explained['origin'].replace('_', ' ')}) x "
            f"{explained['completion_factor']:.2f} (completion) = {explained['normalized_confidence']:.2f}")
    return text + (f"; several tools together: {item['confidence_score']:.2f}" if len(item.get("source_scanners") or []) > 1 else "")


def _remediation(item: Mapping[str, Any]) -> str:
    value = item.get("remediation") or item.get("recommendation") or ""
    return "; ".join(map(str, value)) if isinstance(value, list) else str(value)


def _execution_rows(item: Mapping[str, Any]) -> list[tuple[str, str]]:
    """Status, exact commands, settings and times of one tool."""
    details = item.get("details") or {}
    rows = [("Status", _text(item.get("status"))), ("Message", _text(item.get("message")))]
    for number, command in enumerate(details.get("commands") or [], 1):
        if isinstance(command, Mapping):
            rows.append((f"Command {number}", f"{item.get('tool')} {command.get('arguments')}  [{command.get('stage')}: {command.get('outcome')} after {command.get('seconds')} s]"))
    for name, value in details.items():
        if name != "commands" and value not in (None, "", [], {}):
            text = _text(value)
            rows.append((name, text if len(text) <= 600 else "Too long for this format. It is in the JSON report."))
    return [row for row in rows if row[1]]


def _findings(findings: Iterable[Any]) -> list[Block]:
    blocks = [Block("finding", f"{index}. {item.get('title', 'Untitled finding')}", 3, rows=finding_facts(item), text=str(item.get("description", "")),
                    columns=(("Evidence", item.get("evidence_records") or item.get("evidence") or []), ("Remediation", _remediation(item)), ("References", [str(value) for value in item.get("references") or []]),
                             ("How the confidence was calculated", confidence_text(item))), tone=str(item.get("severity", "UNKNOWN")))
              for index, item in enumerate(findings, 1) if isinstance(item, Mapping)]
    return blocks or [Block("text", text=NO_FINDINGS)]


def one_target(data: Mapping[str, Any], level: int = 2) -> list[Block]:
    """The complete report of one target."""
    meta, coverage, summary = data.get("metadata") or {}, data.get("coverage") or {}, data.get("scanner_execution_summary") or {}
    target = data.get("target") or {}
    target = target if isinstance(target, Mapping) else {"identifier": target}
    blocks = [Block("heading", "Result", level), Block("facts", rows=status_rows(data)),
              Block("heading", "Target", level), Block("facts", rows=[(name, _text(value)) for name, value in (
                  ("Target", target.get("identifier") or target.get("target_id")), ("Type", target.get("target_type")), ("Authorized scope", ", ".join(map(str, target.get("scope") or meta.get("scope") or [])) or None),
                  ("Started", meta.get("started_at")), ("Ended", meta.get("completed_at") or meta.get("assessed_at"))) if value]),
              Block("heading", "Risk", level), Block("facts", rows=[("Risk", f"{data.get('overall_risk_level')} ({_text(data.get('overall_risk_score'))} of 100)"),
                                                                     *((severity.capitalize(), _text((data.get("findings_by_severity") or {}).get(severity, 0))) for severity in SEVERITIES if (data.get("findings_by_severity") or {}).get(severity)),
                                                                     *((KIND_WORDS[name], _text(number)) for name, number in (data.get("findings_by_kind") or {}).items() if number and name in KIND_WORDS)]),
              Block("heading", "Findings", level), *_findings(data.get("prioritized_findings") or data.get("findings") or [])]
    groups = [item for item in data.get("correlation_groups") or [] if isinstance(item, Mapping)]
    if groups:
        blocks += [Block("heading", "Correlated findings", level), Block("table", columns=("Relationship", "Findings", "Confidence"),
                                                                          rows=[(_text(item.get("relationship_type")), ", ".join(item.get("finding_ids", [])), _text(item.get("confidence_score"))) for item in groups])]
    blocks.append(Block("heading", "Coverage", level))
    if coverage:
        blocks += [Block("facts", rows=coverage_rows(coverage)),
                   Block("table", columns=("Tool", "Coverage", "Reason"), rows=[(item["tool_id"] + (f".{item['operation_id']}" if item.get("operation_id") not in (None, "run") else ""), CATEGORY_WORDS.get(item.get("category"), "Not ended"),
                                                                                 item.get("explanation") or ("" if item.get("category") == "successful" else str(item.get("reason_code", "")).replace("_", " "))) for item in coverage.get("items", [])])]
    else:
        blocks.append(Block("text", text="The planned coverage is not known for this assessment."))
    warnings = [str(item) for item in data.get("coverage_warnings") or []]
    blocks.append(Block("note", "Warnings", text="", rows=warnings, tone="warn") if warnings else Block("text", text="No warnings."))
    executions = [item for item in summary.get("executions") or [] if isinstance(item, Mapping)]
    blocks.append(Block("heading", "Tools that ran", level))
    for item in executions:
        blocks += [Block("heading", _text(item.get("tool")), 3), Block("facts", rows=_execution_rows(item))]
    if not executions:
        blocks.append(Block("text", text="No tool ran."))
    references = [item for item in data.get("evidence_references") or [] if isinstance(item, Mapping) and item.get("evidence_id")]
    if references:
        blocks += [Block("heading", "Stored evidence", level), Block("table", columns=("Evidence", "Tool", "SHA-256", "Bytes"),
                                                                      rows=[(item["evidence_id"], _text(item.get("tool_id")), str(item.get("sha256", "")).removeprefix("sha256:"), _text(item.get("byte_size"))) for item in references])]
    return blocks


def document(data: Mapping[str, Any]) -> list[Block]:
    methodology = data.get("risk_methodology") or "Scores and confidence come from the TreatMind assessment engine."
    formula = (data.get("confidence_summary") or {}).get("formula")
    closing = [Block("heading", "Method"), Block("text", text=f"Risk: {methodology}."), *([Block("text", text=f"Confidence: {formula}. It is no severity.")] if formula else [])]
    if data.get("kind") != "multi_target":
        return [*one_target(data), *closing]
    counts = data["status"]["targets"]
    blocks = [Block("heading", "Result of all targets"), Block("facts", rows=[*status_rows(data), *((f"Targets: {OUTCOME_WORDS[name].lower()}", _text(counts[name])) for name in ("COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED", "INTERRUPTED", "SKIPPED") if counts.get(name))]),
              Block("heading", "Targets"), Block("table", columns=("No.", "Target", "Type", "Authorized scope", "Result", "Risk", "Findings", "Coverage"), rows=[(
                  _text(item["position"]), item["identifier"], item["target_type"], ", ".join(item["scope"]), OUTCOME_WORDS.get(item["outcome"], item["outcome"]), f"{item['risk_level']} ({_text(item['risk_score'])})" if item.get("risk_level") else "Not assessed",
                  _text(item.get("findings", 0)), "Complete" if item.get("coverage_complete") else f"{(item.get('coverage') or {}).get('successful', 0)} of {(item.get('coverage') or {}).get('requested', 0)} tools") for item in data["targets"]]),
              Block("heading", "Risk of all targets"), Block("facts", rows=[("Risk", f"{data['overall_risk_level']} ({_text(data['overall_risk_score'])} of 100)"),
                                                                              *((severity.capitalize(), _text(data["findings_by_severity"].get(severity, 0))) for severity in SEVERITIES if data["findings_by_severity"].get(severity))]),
              Block("heading", "Coverage of all targets"), Block("facts", rows=coverage_rows(data["coverage"]))]
    for item in data["targets"]:
        blocks.append(Block("heading", f"Target {item['position']}: {item['identifier']}", 1))
        if item.get("report"):
            blocks += one_target(item["report"], 2)
        else:
            blocks.append(Block("note", OUTCOME_WORDS.get(item["outcome"], item["outcome"]), rows=[item.get("reason") or "This target was not assessed."], tone="warn"))
    return [*blocks, *closing]


def combine(assessment: Mapping[str, Any], targets: list[Mapping[str, Any]]) -> dict[str, Any]:
    """One report for several targets. ``targets``: position, target_type, identifier, scope, objective, assessment_id, outcome, reason and report (or None).

    The risk of all targets is that of the riskiest one plus a tenth of the others, as for several assets of one target.
    """
    reports = [item["report"] for item in targets if item.get("report")]
    scores = sorted((float(item.get("overall_risk_score") or 0) for item in reports), reverse=True)
    findings = sum(int(item.get("total_findings") or 0) for item in reports)
    score = round(min(100.0, scores[0] + 0.1 * sum(scores[1:])), 2) if scores else 0.0
    outcomes = {name: sum(item["outcome"] == name for item in targets) for name in ("COMPLETED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED", "INTERRUPTED", "SKIPPED")}
    total = lambda name: {key: sum(int((item.get(name) or {}).get(key, 0) or 0) for item in reports) for key in dict.fromkeys(key for item in reports for key in (item.get(name) or {}))}
    coverage = {name: sum(int((item.get("coverage") or {}).get(name, 0) or 0) for item in reports) for name in ("requested", "planned", "approved", "executed", *CATEGORIES)}
    complete = bool(targets) and len(reports) == len(targets) and all((item.get("status") or {}).get("coverage_complete") is True for item in reports)
    listed = []
    for item in targets:
        report = item.get("report") or {}
        listed.append({**item, "risk_score": report.get("overall_risk_score"), "risk_level": report.get("overall_risk_level"), "findings": report.get("total_findings", 0),
                       "coverage": {key: value for key, value in (report.get("coverage") or {}).items() if key != "items"}, "coverage_complete": (report.get("status") or {}).get("coverage_complete") is True})
    with_target = lambda name: [{**entry, "target": {"position": item["position"], "target_type": item["target_type"], "identifier": item["identifier"]}, "assessment_id": item["assessment_id"]}
                                for item in targets for entry in (item.get("report") or {}).get(name, []) if isinstance(entry, Mapping)]
    prioritized = sorted(with_target("prioritized_findings"), key=lambda entry: (-float(entry.get("risk_score") or 0), str(entry.get("canonical_finding_id"))))
    return {
        "schema_version": "1.0", "kind": "multi_target", "metadata": dict(assessment), "targets": listed,
        "status": {"assessment_state": assessment.get("state"), "outcome": assessment.get("state"), "assessment_completed": assessment.get("state") == "COMPLETED", "targets": {"total": len(targets), **outcomes},
                   "scanner_execution_completed": bool(reports) and all((item.get("status") or {}).get("scanner_execution_completed") is True for item in reports), "coverage_complete": complete},
        "overall_risk_score": score, "overall_risk_level": RiskAssessmentEngine.risk_level(score, no_findings=not findings), "total_findings": findings,
        "findings_by_severity": total("findings_by_severity"), "findings_by_kind": total("findings_by_kind"), "coverage": {**coverage, "complete": complete},
        "findings": with_target("findings"), "prioritized_findings": prioritized,
        "coverage_warnings": [f"{item['identifier']}: {text}" for item in targets for text in ((item.get("report") or {}).get("coverage_warnings") or ([item.get("reason") or "This target was not assessed."] if not item.get("report") else []))],
        "evidence_references": with_target("evidence_references"), "risk_methodology": next((item.get("risk_methodology") for item in reports if item.get("risk_methodology")), ""),
        "confidence_summary": {"formula": next((item["confidence_summary"]["formula"] for item in reports if (item.get("confidence_summary") or {}).get("formula")), None)},
    }
