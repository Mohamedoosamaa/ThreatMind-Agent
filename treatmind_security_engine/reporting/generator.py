"""Generate JSON, HTML, CSV, and PDF views of a consolidated assessment."""
from __future__ import annotations

import csv
import html
import io
import json
import re
from dataclasses import asdict, dataclass, is_dataclass
from datetime import date, datetime
from enum import Enum
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

from ..core.private_files import open_private, private_directory
from .content import KIND_WORDS, coverage_rows, document, status_rows


class ReportGenerationError(RuntimeError):
    """Raised when an assessment cannot be safely rendered or written."""


_SECRET_KEY = re.compile(r"password|passwd|secret|token|authorization|api[_-]?key|private[_-]?key|credential|cookie|set-cookie", re.I)
_RAW_BODY_KEY = re.compile(r"(^|[_-])(raw[_-]?)?(request|response)[_-]?body$|^body$", re.I)
_INLINE_SECRET = re.compile(r"(?i)(\b(?:authorization\s*:\s*(?:bearer|basic)\s+|bearer\s+))[A-Za-z0-9._~+/-]+=*")
_INLINE_ASSIGNMENT = re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key|private[_-]?key)\b(\s*[=:]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)")
_URL_USERINFO = re.compile(r"(?i)(https?://)[^/@\s]+@")
_URL_SECRET_PARAMETER = re.compile(r"(?i)([?&](?:password|passwd|secret|token|api[_-]?key|access_token|auth)=)[^&#\s]+")
# The last letter of "http://" is not a drive, nor is that of a product identifier such as "cpe:/a:apache:http_server". Anything else that could be a path is still removed.
_WINDOWS_PATH = re.compile(r"(?i)(?:(?:(?<![A-Z0-9])[A-Z]:|(?!(?<=cp)e:/[aho]:[a-z0-9])[A-Z]:(?!//))[\\/]+(?:[^\\/\s]+[\\/]+)*[^\\/\s,;]*)|(?:\\\\[^\\/\s]+[\\/][^\\/\s,;]*)")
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
        cleaned = {}
        for name, item in value.items():
            # A path can also be the name of an entry, such as the risk of a file. Two files of the same name stay two entries.
            shown = wanted = _sanitize(str(name))
            number = 1
            while shown in cleaned:
                number += 1
                shown = f"{wanted} ({number})"
            cleaned[shown] = _sanitize(item, str(name))
        return cleaned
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


def report_data(assessment: Any, evidence_references=()) -> dict[str, Any]:
    """The cleaned content that every format shows."""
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
        "findings_by_kind": consolidated.get("findings_by_kind", {}),
        "status": consolidated.get("status", {}),
        "coverage": consolidated.get("coverage", {}),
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


@dataclass(frozen=True)
class PreparedReport:
    """Content from ``report_data`` or ``content.combine``."""
    data: dict[str, Any]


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
            # Content that was cleaned before, for example of several targets, is used as it is.
            data = assessment.data if isinstance(assessment, PreparedReport) else report_data(assessment, evidence_references)
            meta = data.get("metadata") or {}
            assessment_id = str(meta.get("assessment_id") or "assessment")
            target = data.get("target") or {}
            target_name = str(meta.get("name") or "targets") if data.get("kind") == "multi_target" else str(target.get("identifier") or target.get("target_id") or meta.get("target_id") or "target") if isinstance(target, dict) else str(target)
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
        pretty = lambda value: e(json.dumps(value, ensure_ascii=False, indent=2, default=str))
        parts = []
        for block in document(data):
            if block.kind == "heading":
                parts.append(f"<h{block.level + 1 if block.level > 1 else 2} class=\"level{block.level}\">{e(block.title)}</h{block.level + 1 if block.level > 1 else 2}>")
            elif block.kind == "facts":
                parts.append("<table class=\"panel facts\"><tbody>" + "".join(f"<tr><th scope=\"row\">{e(name)}</th><td>{e(value)}</td></tr>" for name, value in block.rows) + "</tbody></table>")
            elif block.kind == "table":
                parts.append("<div class=\"panel wide\"><table><thead><tr>" + "".join(f"<th scope=\"col\">{e(name)}</th>" for name in block.columns) + "</tr></thead><tbody>"
                             + "".join("<tr>" + "".join(f"<td>{e(value)}</td>" for value in row) + "</tr>" for row in block.rows) + "</tbody></table></div>")
            elif block.kind == "finding":
                more = "".join(f"<h5>{e(name)}</h5>" + (f"<pre>{pretty(value)}</pre>" if name == "Evidence" else "<ul>" + "".join(f"<li>{e(item)}</li>" for item in value) + "</ul>" if isinstance(value, list) else f"<p>{e(value)}</p>")
                               for name, value in block.columns if value not in ("", [], None))
                parts.append(f"<article class=\"finding {e(block.tone.casefold())}\"><h4>{e(block.title)}</h4><p>{e(block.text)}</p><table class=\"facts\"><tbody>"
                             + "".join(f"<tr><th scope=\"row\">{e(name)}</th><td>{e(value)}</td></tr>" for name, value in block.rows) + f"</tbody></table>{more}</article>")
            elif block.kind == "note":
                parts.append(f"<section class=\"panel {e(block.tone)}\"><h4>{e(block.title)}</h4><ul>" + "".join(f"<li>{e(item)}</li>" for item in block.rows) + "</ul></section>")
            else:
                parts.append(f"<p>{e(block.text)}</p>")
        meta = data.get("metadata") or {}
        return ("""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>TreatMind Security Assessment</title>
<style>body{font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:#172033;margin:0;background:#f4f6fa}main{max-width:1100px;margin:auto;padding:2rem}header,.panel,.finding{background:white;border:1px solid #dce2ec;border-radius:12px;padding:1.25rem;margin:1rem 0}header{border-left:6px solid #274690}h1,h2,h3,h4{line-height:1.25}h2,h3{margin-top:2rem;color:#243b64}h2.level1{border-top:3px solid #274690;padding-top:1.5rem;margin-top:3rem}h5{margin:1rem 0 .3rem}.score{font-size:2rem;font-weight:700;color:#274690;margin:.3rem 0}table{width:100%;border-collapse:collapse}table.panel{display:table;padding:0}th,td{text-align:left;padding:.5rem .7rem;border-bottom:1px solid #e3e8ef;vertical-align:top;overflow-wrap:anywhere}.facts th{width:32%;font-weight:600;color:#3d4c66}.wide{overflow-x:auto}.warn{border-left:6px solid #b36b00}.finding{border-left:6px solid #8391a7}.finding.critical,.finding.high{border-left-color:#b3261e}.finding.medium{border-left-color:#b36b00}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:.8rem;border-radius:6px;font-size:.85rem}article{break-inside:avoid-page}.muted{color:#53627a}@media(max-width:650px){main{padding:.8rem}table{font-size:.9rem}}</style></head><body><main>
<header><h1>TreatMind Security Assessment</h1>""" + (f"<p><strong>{e(meta.get('name'))}</strong></p>" if meta.get("name") else "") + "<p class=\"muted\">Assessment ID: " + e(meta.get("assessment_id")) + "</p><p class=\"score\">" + e(data.get("overall_risk_level")) + " · " + e(data.get("overall_risk_score"))
                + "/100</p><p>" + e(data.get("total_findings")) + " findings</p></header>" + "".join(parts) + "</main></body></html>")

    @staticmethod
    def _csv(data: dict[str, Any]) -> str:
        output = io.StringIO(newline="")
        columns = ["Finding ID", "Title", "Severity", "Risk Score", "Confidence", "Category", "Target", "Affected Asset", "Source Scanners", "Description", "Evidence Summary", "Remediation", "Correlation Group", "Assessment Context",
                   "Type", "CVE", "CWE", "CVSS", "CVSS Version", "Product", "Version", "Method", "Verification", "Confidence Stated By Tool", "References",
                   "Target Number", "Target Type", "Authorized Scope", "Assessment Result", "Assessment Completed", "Tools That Ran Finished", "Coverage Complete", "Coverage"]
        writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore", lineterminator="\r\n")
        writer.writeheader()
        parts = ([(item, item.get("report") or {"target": {"identifier": item["identifier"], "target_type": item["target_type"], "scope": item["scope"]},
                                                 "status": {"outcome": item["outcome"], "assessment_completed": False, "scanner_execution_completed": False, "coverage_complete": False}, "coverage_warnings": [item.get("reason")]})
                  for item in data["targets"]] if data.get("kind") == "multi_target" else [({}, data)])
        for item, part in parts:
            ReportGenerator._csv_rows(writer, item, part)
        return output.getvalue()

    @staticmethod
    def _csv_rows(writer, item: dict[str, Any], data: dict[str, Any]) -> None:
        """The rows of one target: one for each finding, or one that says that there is none."""
        target = data.get("target") or {}
        target_name = target.get("identifier") or target.get("target_id") or "" if isinstance(target, dict) else str(target)
        groups = data.get("correlation_groups") or []
        coverage = data.get("coverage") or {}
        context = json.dumps({"metadata": data.get("metadata", {}), "target": target, "status": data.get("status", {}),
                              "scanner_execution_summary": data.get("scanner_execution_summary", {}), "coverage": coverage,
                              "coverage_warnings": data.get("coverage_warnings", [])},
                             ensure_ascii=False, sort_keys=True, default=str)
        answers = dict(status_rows(data))
        common = {"Target": target_name, "Assessment Context": context, "Target Number": item.get("position", ""), "Target Type": target.get("target_type", "") if isinstance(target, dict) else "",
                  "Authorized Scope": "; ".join(map(str, (target.get("scope") if isinstance(target, dict) else None) or [])), "Assessment Result": answers.get("Result", ""), "Assessment Completed": answers["Assessment completed"],
                  "Tools That Ran Finished": answers["All tools that ran finished"], "Coverage Complete": answers["Coverage complete"],
                  "Coverage": "; ".join(f"{name}: {value}" for name, value in coverage_rows(coverage)) if coverage else ""}
        findings = [finding for finding in (data.get("findings", []) or []) if isinstance(finding, dict)]
        if not findings:
            writer.writerow({key: _csv_cell(value) for key, value in {**common, "Title": "Assessment summary",
                             "Description": "No findings; scanner coverage details are in Assessment Context. Absence of findings does not establish that the target is secure."}.items()})
        for finding in findings:
            evidence = finding.get("evidence_records") or finding.get("evidence") or []
            remediation = finding.get("remediation") or finding.get("recommendation") or []
            row = {
                **common,
                "Finding ID": finding.get("canonical_finding_id") or finding.get("finding_id", ""),
                "Title": finding.get("title", ""), "Severity": finding.get("severity", "UNKNOWN"),
                "Risk Score": finding.get("risk_score", ""), "Confidence": finding.get("confidence_score", finding.get("confidence", "")),
                "Category": finding.get("category", finding.get("classification", "")),
                "Affected Asset": finding.get("affected_asset", ""), "Source Scanners": "; ".join(_finding_sources(finding)),
                "Description": finding.get("description", ""), "Evidence Summary": json.dumps(evidence, ensure_ascii=False, sort_keys=True, default=str),
                "Remediation": "; ".join(map(str, remediation)) if isinstance(remediation, list) else remediation,
                "Correlation Group": _correlation_for(finding, groups),
                "Type": KIND_WORDS.get(finding.get("kind"), ""), "CVE": finding.get("cve") or "", "CWE": finding.get("cwe") or "", "CVSS": finding.get("cvss_score") if finding.get("cvss_score") is not None else "",
                "CVSS Version": finding.get("cvss_version") or "", "Product": finding.get("affected_product") or "", "Version": finding.get("affected_version") or "",
                "Method": "; ".join(finding.get("detection_methods") or []), "Verification": finding.get("verification_status") or "",
                "Confidence Stated By Tool": finding.get("source_confidence") if finding.get("source_confidence") is not None else "", "References": "; ".join(map(str, finding.get("references") or [])),
            }
            writer.writerow({key: _csv_cell(value) for key, value in row.items()})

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
        styles.add(ParagraphStyle(name="TMPart", parent=styles["Heading1"], fontName=font, fontSize=17, textColor=colors.HexColor("#274690"), spaceBefore=18, spaceAfter=8))
        styles.add(ParagraphStyle(name="TMSmall", parent=styles["BodyText"], fontName=font, fontSize=7.5, leading=9.5, wordWrap="CJK"))
        esc = lambda x: html.escape(str(x if x is not None else ""), quote=True).replace("\n", "<br/>")
        width = A4[0] - 36 * mm
        grid = [("GRID", (0, 0), (-1, -1), .35, colors.HexColor("#cbd4e1")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5)]
        shortened = lambda text, most: text if len(text) <= most else text[:most] + " [shortened here; the JSON report contains everything]"

        def facts(rows):
            return Table([[Paragraph(esc(name), styles["TMTable"]), Paragraph(esc(shortened(value, 3000)), styles["TMTable"])] for name, value in rows] or [["", ""]], colWidths=[48 * mm, width - 48 * mm], splitByRow=1,
                         style=TableStyle([*grid, ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f4f9"))]))
        meta = data.get("metadata") or {}
        story = [Paragraph("TreatMind Security Assessment", styles["TMTitle"]), *([Paragraph(f"<b>{esc(meta['name'])}</b>", styles["TMBody"])] if meta.get("name") else []),
                 Paragraph("Assessment ID: " + esc(meta.get("assessment_id")), styles["TMBody"]),
                 Paragraph(f"Risk: <b>{esc(data.get('overall_risk_level'))}</b> ({esc(data.get('overall_risk_score'))}/100). Findings: {esc(data.get('total_findings'))}.", styles["TMBody"]), Spacer(1, 3 * mm)]
        for block in document(data):
            if block.kind == "heading":
                story.append(Paragraph(esc(block.title), styles["TMPart" if block.level == 1 else "TMHeading"]))
            elif block.kind == "facts":
                story += [facts(block.rows), Spacer(1, 2 * mm)]
            elif block.kind == "table":
                share = {4: (.17, .14, .31, .38), 3: (.25, .15, .60), 8: (.05, .19, .10, .17, .13, .14, .09, .13)}.get(len(block.columns), (1 / len(block.columns),) * len(block.columns))
                rows = [[Paragraph(esc(name), styles["TMTable"]) for name in block.columns]] + [[Paragraph(esc(shortened(str(value), 2500)), styles["TMSmall"]) for value in row] for row in block.rows]
                story += [Table(rows, colWidths=[width * part for part in share], repeatRows=1, splitByRow=1, splitInRow=1, style=TableStyle([*grid, ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e7edf7"))])), Spacer(1, 2 * mm)]
            elif block.kind == "finding":
                story += [KeepTogether([Paragraph(esc(block.title), styles["TMHeading"]), Paragraph(esc(shortened(block.text, 6000)), styles["TMBody"])]), facts(block.rows)]
                for name, value in block.columns:
                    if value in ("", [], None):
                        continue
                    text = json.dumps(value, ensure_ascii=False, default=str) if name == "Evidence" else "\n".join(value) if isinstance(value, list) else value
                    story.append(Paragraph(f"<b>{esc(name)}:</b> " + esc(shortened(text, 4000)), styles["TMSmall"]))
            elif block.kind == "note":
                story.append(Paragraph(f"<b>{esc(block.title)}</b><br/>" + "<br/>".join("- " + esc(item) for item in block.rows), styles["TMBody"]))
            else:
                story.append(Paragraph(esc(block.text), styles["TMBody"]))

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
