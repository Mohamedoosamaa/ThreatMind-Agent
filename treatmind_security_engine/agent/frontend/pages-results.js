// Findings, evidence and reports.
import { assessmentLink, badge, bytes, download, empty, facts, get, h, json, openDrawer, pager, panel, query, region, search, select, sentence, SEVERITIES, severity, table, time, toolLink, toast, loading } from "./core.js";
import { severityBars } from "./charts.js";

/** The confidence that the report uses, and in the title that of the tool. */
const final = (item) => item.confidence_explained?.normalized_confidence ?? item.confidence;
export const confidence = (item) => h("span", { title: `The tool itself stated ${Math.round(item.confidence * 100)}%.` }, Math.round(final(item) * 100) + "%");

export function openFinding(item) {
  const steps = item.confidence_explained, percent = (value) => Math.round(value * 100) + "%";
  const cvss = item.cvss_score !== null && item.cvss_score !== undefined && `${item.cvss_score} (CVSS ${item.cvss_version})`;
  openDrawer(item.title, facts([["Severity", severity(item.severity)], ["Kind", item.kind ? badge(item.kind) : sentence(item.classification)], ["Confidence", confidence(item)], item.cve && ["CVE", item.cve], item.cwe && ["CWE", item.cwe], cvss && ["CVSS", cvss],
    item.affected_product && ["Product", [item.affected_product, item.affected_version].filter(Boolean).join(" ")], item.verification_status && ["Verification", item.verification_status], item.detection_method && ["Method", item.detection_method],
    ["Tool", toolLink(item.tool_id)], ["Assessment", assessmentLink(item.assessment_id, item.target_label || undefined)], ["Reported", new Date(item.created_at).toLocaleString()], ["Finding ID", h("code", {}, item.finding_id)]]),
  h("div", {}, h("h3", {}, "What was found"), h("p", {}, item.description || "No description was given.")), item.recommendation && h("div", {}, h("h3", {}, "What to do"), h("p", {}, item.recommendation)),
  steps && h("div", { class: "stack" }, h("h3", {}, "How sure is this?"), facts([["Stated by the tool", percent(steps.source_confidence)], ["Quality of the evidence", `${percent(steps.evidence_quality)}, factor ${steps.evidence_factor.toFixed(2)}`],
    ["Origin", `${sentence(steps.origin)}, factor ${steps.origin_factor.toFixed(2)}`], ["Tool finished", `factor ${steps.completion_factor.toFixed(2)}`], ["Result", h("strong", {}, percent(steps.normalized_confidence))]]),
  h("p", { class: "muted small" }, "The result is the product of these values. It says how sure the finding is, not how serious.")),
  item.references?.length ? h("div", {}, h("h3", {}, "References"), h("ul", { class: "references" }, item.references.map((text) => h("li", {}, h("code", {}, text))))) : null,
  h("div", { class: "stack" }, h("h3", {}, "Supporting data"), Object.keys(item.details || {}).length ? json(item.details) : h("p", { class: "muted" }, "None recorded.")));
}

export async function openEvidence(id) {
  openDrawer("Evidence", loading());
  try {
    const item = await get("/api/v1/evidence/" + encodeURIComponent(id));
    openDrawer("Evidence from " + item.tool_id, item.integrity_verified ? null : h("div", { class: "notice bad", role: "alert" }, "This record no longer matches its hash, so its content is not shown."),
      facts([["Assessment", assessmentLink(item.assessment_id, item.target_label || undefined)], ["Tool", toolLink(item.tool_id)], ["Stored", new Date(item.created_at).toLocaleString()], ["Size", bytes(item.byte_size)], ["SHA-256", h("code", {}, item.sha256.replace("sha256:", ""))], ["Hash check", item.integrity_verified ? "Matches" : "Does not match"]]),
      item.content && h("div", { class: "stack" }, h("h3", {}, "Content"), h("p", { class: "muted small" }, "Secrets are removed and long values shortened before evidence is stored."), json(item.content)));
  } catch (error) { openDrawer("Evidence", h("div", { class: "notice bad", role: "alert" }, error.message)); }
}

export function findingsPage(page) {
  const filters = { severity: "", team: "", tool_id: "", search: "", ...page.query, offset: 0 };
  delete filters.open;
  const main = region(() => get("/api/v1/findings" + query({ ...filters, limit: 50 })), (data) => {
    const all = Object.values(data.by_severity).reduce((a, b) => a + b, 0);
    return [all ? panel("All findings by severity", "", severityBars(data.by_severity)) : null, data.items.length ? [table([
      { label: "Finding", value: (item) => [h("button", { class: "link-button", type: "button", onclick: () => openFinding(item) }, item.title), h("span", { class: "sub" }, item.description.slice(0, 140) + (item.description.length > 140 ? "…" : ""))] },
      { label: "Severity", value: (item) => severity(item.severity) }, { label: "Kind", value: (item) => item.kind ? badge(item.kind) : "—" }, { label: "Confidence", value: (item) => confidence(item), class: "number" }, { label: "Tool", value: (item) => toolLink(item.tool_id) }, { label: "Assessment", value: (item) => assessmentLink(item.assessment_id, item.target_label || undefined) }, { label: "Reported", value: (item) => time(item.created_at), class: "nowrap" }], data.items, "Findings"),
    pager(data, (offset) => { filters.offset = offset; main.refresh(); })] : all ? empty("No findings match", "Change or clear the filters.") : empty("No findings yet", "Findings appear here when an assessment reports them.")];
  });
  const set = (name) => (value) => { filters[name] = value; filters.offset = 0; main.refresh(); };
  page.root.append(h("div", { class: "filters" }, search("Search", "Title or description", set("search"), filters.search).node, select("Severity", [["", "All"], ...SEVERITIES.map((item) => [item, sentence(item)])], set("severity"), filters.severity).node,
    select("Team", [["", "All"], ["red", "Red Team"], ["blue", "Blue Team"]], set("team"), filters.team).node, search("Tool", "Exact tool ID", set("tool_id"), filters.tool_id).node), main.node);
  page.live((event) => (!event || event.event_type === "finding.created") && main.refresh(), 1500);
  if (page.query.open) get("/api/v1/findings/" + page.query.open.split("/").map(encodeURIComponent).join("/")).then(openFinding).catch((error) => toast(error.message, "bad"));
  return main.refresh();
}

export function evidencePage(page) {
  const filters = { tool_id: "", assessment_id: "", ...page.query, offset: 0 };
  const main = region(() => get("/api/v1/evidence" + query({ ...filters, limit: 50 })), (data) => data.items.length ? [table([
    { label: "Record", value: (item) => h("button", { class: "link-button", type: "button", onclick: () => openEvidence(item.evidence_id) }, "Output of " + item.tool_id) }, { label: "Assessment", value: (item) => assessmentLink(item.assessment_id, item.target_label || undefined) },
    { label: "Size", value: (item) => bytes(item.byte_size), class: "number" }, { label: "SHA-256", value: (item) => h("code", { title: item.sha256 }, item.sha256.slice(7, 23) + "…") }, { label: "Stored", value: (item) => time(item.created_at), class: "nowrap" }], data.items, "Evidence"),
  pager(data, (offset) => { filters.offset = offset; main.refresh(); })] : filters.tool_id || filters.assessment_id ? empty("No evidence matches", "Change or clear the filters.") : empty("No evidence yet", "The output of each completed tool is stored here with its hash."));
  const set = (name) => (value) => { filters[name] = value; filters.offset = 0; main.refresh(); };
  page.root.append(h("div", { class: "filters" }, search("Tool", "Exact tool ID", set("tool_id"), filters.tool_id).node, search("Assessment", "Exact assessment ID", set("assessment_id"), filters.assessment_id).node), main.node);
  page.live((event) => (!event || event.event_type === "evidence.collected") && main.refresh(), 1500);
  return main.refresh();
}

export function reportsPage(page) {
  let offset = 0;
  const main = region(() => get("/api/v1/reports" + query({ offset, limit: 50 })), (data) => data.items.length ? [table([
    { label: "Report", value: (item) => [h("button", { class: "link-button", type: "button", onclick: () => download(`/api/v1/assessments/${encodeURIComponent(item.assessment_id)}/reports/${item.format}`).catch((error) => toast(error.message, "bad")) }, item.file_name)] }, { label: "Format", value: (item) => item.format.toUpperCase() },
    { label: "Assessment", value: (item) => assessmentLink(item.assessment_id, item.target_label || undefined) }, { label: "Size", value: (item) => bytes(item.byte_size), class: "number" }, { label: "Created", value: (item) => time(item.created_at), class: "nowrap" }], data.items, "Reports"),
  pager(data, (value) => { offset = value; main.refresh(); })] : empty("No reports yet", "Open a completed assessment and choose a report format.", h("a", { class: "button", href: "#/assessments?state=COMPLETED" }, "Completed assessments")));
  page.root.append(main.node);
  page.live((event) => (!event || event.event_type === "report.generated") && main.refresh(), 500);
  return main.refresh();
}
