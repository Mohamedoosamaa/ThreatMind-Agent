"""Generate JSON, HTML, CSV, and PDF views of a consolidated assessment."""
from __future__ import annotations

import csv
import html
import io
import json
import re
from dataclasses import asdict, is_dataclass
from datetime import date, datetime
from enum import Enum
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

from ..core.private_files import open_private, private_directory


class ReportGenerationError(RuntimeError):
    """Raised when an assessment cannot be safely rendered or written."""


_SECRET_KEY = re.compile(r"password|passwd|secret|token|authorization|api[_-]?key|private[_-]?key|credential|cookie|set-cookie", re.I)
_RAW_BODY_KEY = re.compile(r"(^|[_-])(raw[_-]?)?(request|response)[_-]?body$|^body$", re.I)
_INLINE_SECRET = re.compile(r"(?i)(\b(?:authorization\s*:\s*(?:bearer|basic)\s+|bearer\s+))[A-Za-z0-9._~+/-]+=*")
_INLINE_ASSIGNMENT = re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|private[_-]?key)\b(\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)")
_URL_USERINFO = re.compile(r"(?i)(https?://)[^/@\s]+@")
_URL_SECRET_PARAMETER = re.compile(r"(?i)([?&](?:password|passwd|secret|token|api[_-]?key|access_token|auth)=)[^&#\s]+")
# The last letter of "http://" is not a drive. Anything else that could be a path is still removed.
_WINDOWS_PATH = re.compile(r"(?i)(?:(?:(?<![A-Z0-9])[A-Z]:|[A-Z]:(?!//))[\\/]+(?:[^\\/\s]+[\\/]+)*[^\\/\s,;]*)|(?:\\\\[^\\/\s]+[\\/][^\\/\s,;]*)")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PEM = re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", re.S)
_SAFE = re.compile(r"[^A-Za-z0-9._-]+")
_PATH_FIELDS = {"identifier", "path", "file_path", "source_path", "target_path", "host_path", "mount_source"}


def _plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return asdict(value)
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(item) for item in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return _plain(value.to_dict())
    return value


def _write(destination: Path, content: str | bytes, **options) -> None:
    """Reports contain findings and addresses, so only the owner can read them, also when an older file is replaced."""
    with open_private(destination, "wb" if isinstance(content, bytes) else "w", restrict_existing=True, **options) as stream:
        stream.write(content)


def _safe_path(value: str) -> str:
    """Reduce explicit filesystem path fields to their final component."""
    parsed = urlsplit(value)
    if parsed.scheme and parsed.netloc:
        return value
    if re.match(r"^[A-Za-z]:[\\/]", value) or value.startswith("\\\\"):
        return PureWindowsPath(value).name or "[path redacted]"
    if value.startswith("/"):
        return PurePosixPath(value).name or "[path redacted]"
    candidate = Path(value)
    if candidate.is_absolute():
        return candidate.name or "[path redacted]"
    return value


def _sanitize(value: Any, key: str = "") -> Any:
    if _SECRET_KEY.search(key) or _RAW_BODY_KEY.search(key):
        return "[REDACTED]" if value not in (None, "", [], {}) else value
    if isinstance(value, dict):
        return {str(k): _sanitize(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize(item, key) for item in value]
    if isinstance(value, str):
        text = _PEM.sub("[REDACTED PRIVATE KEY]", value)
        text = _INLINE_SECRET.sub(r"\1[REDACTED]", text)
        text = _INLINE_ASSIGNMENT.sub(r"\1\2[REDACTED]", text)
        text = _URL_USERINFO.sub(r"\1[REDACTED]@", text)
        text = _URL_SECRET_PARAMETER.sub(r"\1[REDACTED]", text)
        text = _JWT.sub("[REDACTED TOKEN]", text)
        if key.casefold() in _PATH_FIELDS or re.match(r"^(?:[A-Za-z]:[\\/]|\\\\|/)", text):
            text = _safe_path(text)
        else:
            # Path-like evidence can also be copied into prose fields.
            text = _WINDOWS_PATH.sub("[path redacted]", text)
        return text
    return value


def _as_dict(assessment: Any) -> dict[str, Any]:
    if isinstance(assessment, dict):
        return assessment
    if hasattr(assessment, "to_dict"):
        result = assessment.to_dict()
    elif is_dataclass(assessment):
        result = asdict(assessment)
    else:
        raise TypeError("assessment must be an AssessmentResult, consolidated assessment, or mapping")
    if not isinstance(result, dict):
        raise TypeError("assessment serialization must produce an object")
    return result


def _report_data(assessment: Any, evidence_references=()) -> dict[str, Any]:
    raw = _plain(_as_dict(assessment))
    if "consolidated" in raw:
        consolidated = raw.get("consolidated") or {}
        executions = raw.get("executions") or []
        metadata = {key: raw.get(key) for key in ("assessment_id", "target_id", "scope", "started_at", "completed_at")}
    else:
        consolidated = raw
        metadata = {key: raw.get(key) for key in ("assessment_id", "assessed_at") if key in raw}
        executions = (raw.get("scanner_execution_summary") or {}).get("executions", [])
    if not isinstance(consolidated, dict):
        consolidated = {}
    references = list(consolidated.get("evidence_references", []))
    if evidence_references:
        from ..agent.evidence import EvidenceReference
        assessment_id = str((raw.get("metadata") or {}).get("assessment_id") or raw.get("assessment_id") or "")
        for reference in evidence_references:
            if not isinstance(reference, EvidenceReference):
                raise TypeError("evidence_references must contain EvidenceReference values")
            if not assessment_id or reference.assessment_id != assessment_id:
                raise ValueError("evidence reference belongs to a different assessment")
            references.append(reference.to_dict())
    deduplicated_references = []
    seen_references = set()
    for reference in references:
        if isinstance(reference, dict):
            identity = (reference.get("evidence_id"), reference.get("sha256"))
            if identity in seen_references:
                continue
            seen_references.add(identity)
        deduplicated_references.append(reference)
    result = {
        "schema_version": "1.0",
        "metadata": metadata,
        "target": consolidated.get("target", {"target_id": raw.get("target_id")}),
        "overall_risk_score": consolidated.get("overall_risk_score", 0),
        "overall_risk_level": consolidated.get("overall_risk_level", "UNKNOWN"),
        "confidence_summary": consolidated.get("confidence_summary", {}),
        "total_findings": consolidated.get("total_findings", len(consolidated.get("deduplicated_findings", []))),
        "findings_by_severity": consolidated.get("findings_by_severity", {}),
        "findings": consolidated.get("deduplicated_findings", []),
        "prioritized_findings": consolidated.get("prioritized_findings", []),
        "correlation_groups": consolidated.get("correlated_finding_groups", []),
        "scanner_execution_summary": consolidated.get("scanner_execution_summary", {"executions": executions}),
        "coverage_warnings": consolidated.get("assessment_warnings", []),
        "evidence_references": deduplicated_references,
        "asset_risks": consolidated.get("asset_risks", {}),
        "risk_methodology": consolidated.get("risk_methodology", ""),
    }
    if not result["findings"] and raw.get("findings"):
        # Backward-compatible export of older AssessmentResult objects lacking Phase 9 data.
        result["findings"] = raw["findings"]
        result["total_findings"] = len(result["findings"])
    return _sanitize(result)


def _finding_sources(finding: dict[str, Any]) -> list[str]:
    sources = finding.get("source_scanners") or finding.get("source_tools") or [finding.get("tool", "")]
    return [str(item) for item in sources if item]


def _correlation_for(finding: dict[str, Any], groups: list[dict[str, Any]]) -> str:
    finding_id = finding.get("canonical_finding_id") or finding.get("finding_id")
    return "; ".join(str(group.get("relationship_type", "related")) for group in groups if finding_id in group.get("finding_ids", []))


def _csv_cell(value: Any) -> Any:
    """Prevent spreadsheet formula execution from untrusted string cells."""
    if not isinstance(value, str):
        return value
    probe = value.lstrip(" \t\r\n\ufeff")
    if probe.startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


class ReportGenerator:
    """Write assessment reports only below the explicitly configured output directory."""

    FORMATS = ("json", "html", "csv", "pdf")

    def generate(self, assessment: Any, format: str = "json", output_dir: str | Path = "./reports", *,
                 evidence_references=()) -> Path:
        kind = str(format).casefold()
        if kind not in self.FORMATS:
            raise ValueError(f"unsupported report format: {format!r}; choose one of {', '.join(self.FORMATS)}")
        try:
            root = Path(output_dir).expanduser()
            private_directory(root)
            root = root.resolve(strict=True)
            data = _report_data(assessment, evidence_references)
            meta = data.get("metadata") or {}
            assessment_id = str(meta.get("assessment_id") or "assessment")
            target = data.get("target") or {}
            target_name = str(target.get("identifier") or target.get("target_id") or meta.get("target_id") or "target") if isinstance(target, dict) else str(target)
            slug = _SAFE.sub("_", Path(target_name).name).strip("._-")[:48] or "target"
            identifier = _SAFE.sub("", assessment_id)[:12] or "assessment"
            filename = f"treatmind_{slug}_{identifier}.{kind}"
            destination = (root / filename).resolve()
            if destination.parent != root:
                raise ReportGenerationError("generated report path escaped output directory")
            if kind == "json":
                content = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True, default=str) + "\n"
                _write(destination, content, encoding="utf-8")
            elif kind == "html":
                _write(destination, self._html(data), encoding="utf-8")
            elif kind == "csv":
                _write(destination, self._csv(data), encoding="utf-8-sig", newline="")
            else:
                self._pdf(data, destination)
            if destination.resolve().parent != root:
                destination.unlink(missing_ok=True)
                raise ReportGenerationError("report destination changed outside output directory")
            return destination
        except (ValueError, TypeError, ReportGenerationError):
            raise
        except Exception as exc:
            raise ReportGenerationError(f"could not generate {kind} report: {type(exc).__name__}: {exc}") from exc

    @staticmethod
    def _html(data: dict[str, Any]) -> str:
        e = lambda value: html.escape(str(value if value is not None else ""), quote=True)
        findings = data.get("prioritized_findings") or data.get("findings") or []
        severity = data.get("findings_by_severity") or {}
        severity_rows = "".join(f"<tr><th>{e(name)}</th><td>{e(count)}</td></tr>" for name, count in sorted(severity.items())) or "<tr><td colspan=\"2\">No findings</td></tr>"
        cards = []
        for item in findings:
            if not isinstance(item, dict):
                continue
            evidence = item.get("evidence_records") or item.get("evidence") or []
            if isinstance(evidence, dict):
                evidence = [evidence]
            cards.append(
                "<article class=\"finding\"><h3>" + e(item.get("priority", "")) + " " + e(item.get("title", "Untitled finding")) + "</h3>"
                + "<p><b>Severity:</b> " + e(item.get("severity", "UNKNOWN")) + " &nbsp; <b>Risk:</b> " + e(item.get("risk_score", "—"))
                + " &nbsp; <b>Confidence:</b> " + e(item.get("confidence_tier", item.get("confidence", "—"))) + "</p>"
                + "<p>" + e(item.get("description", "")) + "</p><h4>Evidence</h4><pre>" + e(json.dumps(evidence, ensure_ascii=False, indent=2, default=str))
                + "</pre><h4>Remediation</h4><p>" + e("; ".join(map(str, item.get("remediation", []))) if isinstance(item.get("remediation"), list) else item.get("remediation", ""))
                + "</p></article>")
        if not cards:
            cards = ["<p>No findings were reported. Absence of findings does not establish that a target is secure.</p>"]
        groups = data.get("correlation_groups") or []
        corr_rows = "".join(f"<tr><td>{e(g.get('relationship_type'))}</td><td>{e(', '.join(g.get('finding_ids', [])))}</td><td>{e(g.get('confidence_score'))}</td></tr>" for g in groups if isinstance(g, dict)) or "<tr><td colspan=\"3\">No correlated groups</td></tr>"
        exec_rows = "".join(f"<tr><td>{e(x.get('tool'))}</td><td>{e(x.get('status'))}</td><td>{e(x.get('message'))}</td><td><pre>{e(json.dumps(x.get('details') or {}, ensure_ascii=False, default=str))}</pre></td></tr>" for x in (data.get("scanner_execution_summary", {}).get("executions", []) or []) if isinstance(x, dict)) or "<tr><td colspan=\"4\">No scanner execution details</td></tr>"
        warnings = "".join(f"<li>{e(w)}</li>" for w in data.get("coverage_warnings", [])) or "<li>None reported.</li>"
        target = data.get("target") or {}
        target_str = json.dumps(target, ensure_ascii=False, indent=2, default=str)
        return ("""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>TreatMind Security Assessment</title>
<style>body{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#172033;margin:0;background:#f4f6fa}main{max-width:1100px;margin:auto;padding:2rem}header,.panel,.finding{background:white;border:1px solid #dce2ec;border-radius:12px;padding:1.25rem;margin:1rem 0}header{border-left:6px solid #274690}h1,h2,h3{line-height:1.2}h2{margin-top:2rem;color:#243b64}.score{font-size:2rem;font-weight:700;color:#274690}table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:.6rem;border-bottom:1px solid #e3e8ef;vertical-align:top}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:.8rem;border-radius:6px}article{break-inside:avoid}.muted{color:#53627a}@media(max-width:650px){main{padding:.8rem}table{font-size:.9rem}}</style></head><body><main>
<header><h1>TreatMind Security Assessment</h1><p class="muted">Assessment ID: """ + e((data.get("metadata") or {}).get("assessment_id")) + "</p><p class=\"score\">" + e(data.get("overall_risk_level")) + " · " + e(data.get("overall_risk_score")) + "/100</p><p>" + e(data.get("total_findings")) + " canonical findings</p></header>"
            + "<section class=\"panel\"><h2>Executive summary</h2><p>Risk level is " + e(data.get("overall_risk_level")) + " with an assessed score of " + e(data.get("overall_risk_score")) + ". Confidence summary: " + e(json.dumps(data.get("confidence_summary"), ensure_ascii=False, default=str)) + "</p></section>"
            + "<section class=\"panel\"><h2>Target and assessment</h2><pre>" + e(target_str) + "</pre><p>Started: " + e((data.get("metadata") or {}).get("started_at")) + " · Completed: " + e((data.get("metadata") or {}).get("completed_at")) + "</p></section>"
            + "<section class=\"panel\"><h2>Severity distribution</h2><table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>" + severity_rows + "</tbody></table></section>"
            + "<section><h2>Prioritized findings and evidence</h2>" + "".join(cards) + "</section>"
            + "<section class=\"panel\"><h2>Correlated findings</h2><table><thead><tr><th>Relationship</th><th>Finding IDs</th><th>Confidence</th></tr></thead><tbody>" + corr_rows + "</tbody></table></section>"
            + "<section class=\"panel\"><h2>Scanner coverage</h2><table><thead><tr><th>Scanner</th><th>Status</th><th>Message</th><th>Configuration and timing</th></tr></thead><tbody>" + exec_rows + "</tbody></table><h3>Coverage complete: " + e((data.get("scanner_execution_summary") or {}).get("coverage_complete", False)) + "</h3><h3>Coverage warnings</h3><ul>" + warnings + "</ul></section>"
            + "<section class=\"panel\"><h2>Methodology</h2><p>" + e(data.get("risk_methodology") or "Scores and confidence are produced by the TreatMind consolidated assessment engine.") + "</p></section></main></body></html>")

    @staticmethod
    def _csv(data: dict[str, Any]) -> str:
        output = io.StringIO(newline="")
        columns = ["Finding ID", "Title", "Severity", "Risk Score", "Confidence", "Category", "Target", "Affected Asset", "Source Scanners", "Description", "Evidence Summary", "Remediation", "Correlation Group", "Assessment Context"]
        writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore", lineterminator="\r\n")
        writer.writeheader()
        target = data.get("target") or {}
        target_name = target.get("identifier") or target.get("target_id") or "" if isinstance(target, dict) else str(target)
        groups = data.get("correlation_groups") or []
        context = json.dumps({"metadata": data.get("metadata", {}), "target": target,
                              "scanner_execution_summary": data.get("scanner_execution_summary", {}),
                              "coverage_warnings": data.get("coverage_warnings", [])},
                             ensure_ascii=False, sort_keys=True, default=str)
        findings = [finding for finding in (data.get("findings", []) or []) if isinstance(finding, dict)]
        if not findings:
            writer.writerow({"Title": "Assessment summary", "Target": target_name,
                             "Description": "No findings; scanner coverage details are in Assessment Context.",
                             "Assessment Context": _csv_cell(context)})
        for finding in data.get("findings", []) or []:
            if not isinstance(finding, dict):
                continue
            evidence = finding.get("evidence_records") or finding.get("evidence") or []
            remediation = finding.get("remediation") or finding.get("recommendation") or []
            row = {
                "Finding ID": finding.get("canonical_finding_id") or finding.get("finding_id", ""),
                "Title": finding.get("title", ""), "Severity": finding.get("severity", "UNKNOWN"),
                "Risk Score": finding.get("risk_score", ""), "Confidence": finding.get("confidence_score", finding.get("confidence", "")),
                "Category": finding.get("category", finding.get("classification", "")), "Target": target_name,
                "Affected Asset": finding.get("affected_asset", ""), "Source Scanners": "; ".join(_finding_sources(finding)),
                "Description": finding.get("description", ""), "Evidence Summary": json.dumps(evidence, ensure_ascii=False, sort_keys=True, default=str),
                "Remediation": "; ".join(map(str, remediation)) if isinstance(remediation, list) else remediation,
                "Correlation Group": _correlation_for(finding, groups),
                "Assessment Context": context,
            }
            writer.writerow({key: _csv_cell(value) for key, value in row.items()})
        return output.getvalue()

    @staticmethod
    def _pdf(data: dict[str, Any], destination: Path) -> None:
        try:
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_LEFT
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.lib.units import mm
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.ttfonts import TTFont
            from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, KeepTogether
        except ImportError as exc:
            raise ReportGenerationError("PDF reporting requires ReportLab; install project dependencies") from exc

        font = "Helvetica"
        for candidate in (Path("C:/Windows/Fonts/arial.ttf"), Path("C:/Windows/Fonts/ARIAL.TTF"), Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"), Path("/Library/Fonts/Arial.ttf")):
            if candidate.is_file():
                try:
                    pdfmetrics.registerFont(TTFont("TreatMindUnicode", str(candidate)))
                    font = "TreatMindUnicode"
                    break
                except Exception:
                    continue
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(name="TMTitle", parent=styles["Title"], fontName=font, fontSize=23, textColor=colors.HexColor("#274690"), spaceAfter=10))
        styles.add(ParagraphStyle(name="TMHeading", parent=styles["Heading2"], fontName=font, textColor=colors.HexColor("#243b64"), spaceBefore=10, spaceAfter=6))
        styles.add(ParagraphStyle(name="TMBody", parent=styles["BodyText"], fontName=font, leading=13, wordWrap="CJK"))
        styles.add(ParagraphStyle(name="TMTable", parent=styles["BodyText"], fontName=font, fontSize=8, leading=10, wordWrap="CJK"))
        esc = lambda x: html.escape(str(x if x is not None else ""), quote=True).replace("\n", "<br/>")
        story = [Paragraph("TreatMind Security Assessment", styles["TMTitle"]), Paragraph("Assessment ID: " + esc((data.get("metadata") or {}).get("assessment_id")), styles["TMBody"]), Spacer(1, 4 * mm)]
        story += [Paragraph("Executive summary", styles["TMHeading"]), Paragraph(f"Overall risk: <b>{esc(data.get('overall_risk_level'))}</b> ({esc(data.get('overall_risk_score'))}/100). Canonical findings: {esc(data.get('total_findings'))}.", styles["TMBody"]), Spacer(1, 3 * mm)]
        target = data.get("target") or {}
        story += [Paragraph("Assessment overview", styles["TMHeading"]), Paragraph(esc(json.dumps(target, ensure_ascii=False, indent=2, default=str)), styles["TMBody"]), Paragraph("Risk distribution", styles["TMHeading"])]
        dist = [[Paragraph("Severity", styles["TMTable"]), Paragraph("Count", styles["TMTable"])]] + [[Paragraph(esc(k), styles["TMTable"]), Paragraph(esc(v), styles["TMTable"])] for k, v in sorted((data.get("findings_by_severity") or {}).items())]
        if len(dist) == 1:
            dist.append([Paragraph("No findings", styles["TMTable"]), Paragraph("0", styles["TMTable"])])
        story.append(Table(dist, colWidths=[55 * mm, 25 * mm], repeatRows=1, splitByRow=1, style=TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e7edf7")), ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#cbd4e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5)])))
        story.append(Paragraph("Prioritized findings", styles["TMHeading"]))
        findings = data.get("prioritized_findings") or data.get("findings") or []
        if not findings:
            story.append(Paragraph("No findings were reported. Absence of findings does not establish that a target is secure.", styles["TMBody"]))
        for index, item in enumerate(findings, 1):
            if not isinstance(item, dict):
                continue
            evidence = item.get("evidence_records") or item.get("evidence") or []
            remediation = item.get("remediation") or item.get("recommendation") or []
            if isinstance(remediation, list):
                remediation = "; ".join(map(str, remediation))
            block = [Paragraph(f"{index}. {esc(item.get('title', 'Untitled finding'))}", styles["TMHeading"]), Paragraph(f"Severity: {esc(item.get('severity', 'UNKNOWN'))} | Risk: {esc(item.get('risk_score', '—'))} | Confidence: {esc(item.get('confidence_tier', item.get('confidence_score', '—')))}", styles["TMBody"]), Paragraph(esc(item.get("description", "")), styles["TMBody"]), Paragraph("Evidence: " + esc(json.dumps(evidence, ensure_ascii=False, default=str)), styles["TMBody"]), Paragraph("Remediation: " + esc(remediation), styles["TMBody"])]
            story.extend(block)
        story.append(Paragraph("Correlated findings", styles["TMHeading"]))
        correlations = data.get("correlation_groups") or []
        correlation_rows = [[Paragraph(x, styles["TMTable"]) for x in ("Relationship", "Finding IDs", "Confidence")]]
        correlation_rows.extend([[Paragraph(esc(x.get("relationship_type", "")), styles["TMTable"]),
                                  Paragraph(esc(", ".join(x.get("finding_ids", []))), styles["TMTable"]),
                                  Paragraph(esc(x.get("confidence_score", "")), styles["TMTable"])]
                                 for x in correlations if isinstance(x, dict)])
        if len(correlation_rows) == 1:
            correlation_rows.append([Paragraph("No correlated groups", styles["TMTable"]), Paragraph("", styles["TMTable"]), Paragraph("", styles["TMTable"])])
        story.append(Table(correlation_rows, colWidths=[45 * mm, 95 * mm, 35 * mm], repeatRows=1, splitByRow=1,
                           style=TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e7edf7")),
                                             ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#cbd4e1")),
                                             ("VALIGN", (0, 0), (-1, -1), "TOP")])))
        story.append(Paragraph("Scanner coverage", styles["TMHeading"]))
        executions = (data.get("scanner_execution_summary") or {}).get("executions", []) or []
        rows = [[Paragraph(x, styles["TMTable"]) for x in ("Scanner", "Status", "Message", "Configuration and timing")]]
        rows.extend([[Paragraph(esc(x.get(k, "")), styles["TMTable"]) for k in ("tool", "status", "message")] +
                     [Paragraph(esc(json.dumps(x.get("details") or {}, ensure_ascii=False, default=str)), styles["TMTable"])]
                     for x in executions if isinstance(x, dict)])
        if len(rows) == 1:
            rows.append([Paragraph("No scanner execution details", styles["TMTable"]), Paragraph("", styles["TMTable"]), Paragraph("", styles["TMTable"]), Paragraph("", styles["TMTable"])])
        story.append(Table(rows, colWidths=[28 * mm, 23 * mm, 53 * mm, 71 * mm], repeatRows=1, splitByRow=1, style=TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e7edf7")), ("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#cbd4e1")), ("VALIGN", (0, 0), (-1, -1), "TOP")])))
        story.append(Paragraph("Coverage complete: " + esc((data.get("scanner_execution_summary") or {}).get("coverage_complete", False)), styles["TMBody"]))
        story += [Paragraph("Coverage warnings", styles["TMHeading"]), Paragraph(esc("\n".join(map(str, data.get("coverage_warnings", []))) or "None reported."), styles["TMBody"]), Paragraph("Methodology", styles["TMHeading"]), Paragraph(esc(data.get("risk_methodology") or "TreatMind consolidated risk assessment methodology."), styles["TMBody"])]

        def footer(canvas, doc):
            canvas.saveState()
            canvas.setFont(font, 8)
            canvas.setFillColor(colors.HexColor("#53627a"))
            canvas.drawString(18 * mm, 12 * mm, "TreatMind Security Assessment")
            canvas.drawRightString(A4[0] - 18 * mm, 12 * mm, f"Page {doc.page}")
            canvas.restoreState()

        content = io.BytesIO()
        SimpleDocTemplate(content, pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm, topMargin=18 * mm, bottomMargin=20 * mm, title="TreatMind Security Assessment", author="TreatMind Security Engine").build(story, onFirstPage=footer, onLaterPages=footer)
        _write(destination, content.getvalue())
