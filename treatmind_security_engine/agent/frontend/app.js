"use strict";

const content = document.querySelector("#content");
const alertBox = document.querySelector("#alert");
const title = document.querySelector("#page-title");
const csrfMeta = document.querySelector('meta[name="csrf-token"]');
const state = { assessments: [], capabilities: null, eventsByAssessment: new Map() };

function element(tag, className, text) {
  const item = document.createElement(tag);
  if (className) item.className = className;
  if (text !== undefined && text !== null) item.textContent = String(text);
  return item;
}

async function api(path, options = {}) {
  let response;
  try {
    response = await fetch(path, { cache: "no-store", credentials: "same-origin", ...options });
  } catch (_) {
    throw new Error("The local dashboard API could not be reached.");
  }
  if (response.status === 401) {
    window.location.assign("/login");
    throw new Error("Your dashboard session has expired. Please log in again.");
  }
  if (response.status === 403) throw new Error("The dashboard rejected this request's origin or CSRF protection.");
  if (!response.ok) throw new Error(`Dashboard request failed (${response.status}).`);
  return response;
}

async function json(path) {
  return (await api(path)).json();
}

function clearContent() {
  content.replaceChildren();
  alertBox.hidden = true;
  alertBox.textContent = "";
}

function showError(error) {
  alertBox.textContent = error instanceof Error ? error.message : "Dashboard data could not be loaded.";
  alertBox.hidden = false;
}

function heading(label, detail) {
  const section = element("section", "section-heading");
  const text = element("div");
  text.append(element("h2", "", label));
  if (detail) text.append(element("p", "", detail));
  section.append(text);
  return section;
}

function metric(label, value, foot) {
  const card = element("article", "metric-card");
  card.append(element("span", "metric-label", label));
  card.append(element("strong", "metric-value", value));
  card.append(element("span", "metric-foot", foot || "Persisted dashboard data"));
  return card;
}

function statusBadge(value) {
  const normalized = String(value || "UNKNOWN").toLowerCase().replaceAll(/[^a-z0-9_-]/g, "");
  return element("span", `status ${normalized}`, value || "UNKNOWN");
}

function table(headers, rows, className = "") {
  const wrap = element("div", `table-wrap ${className}`.trim());
  const tableNode = element("table");
  const thead = element("thead");
  const headRow = element("tr");
  headers.forEach((label) => headRow.append(element("th", "", label)));
  thead.append(headRow);
  const tbody = element("tbody");
  rows.forEach((cells) => {
    const row = element("tr");
    cells.forEach((cell) => {
      const td = element("td");
      if (cell instanceof Node) td.append(cell);
      else td.textContent = String(cell ?? "—");
      row.append(td);
    });
    tbody.append(row);
  });
  tableNode.append(thead, tbody);
  wrap.append(tableNode);
  return wrap;
}

function empty(titleText, detail) {
  const box = element("section", "empty-state");
  box.append(element("strong", "", titleText), element("span", "", detail));
  return box;
}

function eventsFor(assessmentId) {
  if (!state.eventsByAssessment.has(assessmentId)) {
    state.eventsByAssessment.set(assessmentId, json(`/api/assessments/${encodeURIComponent(assessmentId)}/events?from=0&limit=25`));
  }
  return state.eventsByAssessment.get(assessmentId);
}

function summarizeEvents(events) {
  const severity = new Map();
  let risk = null;
  for (const event of events) {
    if (event.event_type === "finding.created") {
      const name = String(event.payload?.severity || "UNKNOWN").toUpperCase();
      severity.set(name, (severity.get(name) || 0) + 1);
    }
    if (event.event_type === "risk.updated") {
      risk = { level: String(event.payload?.risk_level || "UNKNOWN"), score: Number(event.payload?.risk_score) };
    }
  }
  return { severity, risk };
}

async function loadBase() {
  const [assessmentPage, capabilityPayload] = await Promise.all([
    json("/api/assessments?limit=40"),
    json("/api/capabilities")
  ]);
  state.assessments = Array.isArray(assessmentPage.items) ? assessmentPage.items : [];
  state.capabilities = capabilityPayload;
  state.eventsByAssessment.clear();
  await Promise.all(state.assessments.slice(0, 10).map((item) => eventsFor(item.assessment_id).catch(() => [])));
}

function assessmentSummaries() {
  return state.assessments.map((assessment) => ({
    assessment,
    summary: summarizeEvents(state.eventsByAssessment.get(assessment.assessment_id) || [])
  }));
}

function renderOverview() {
  const overview = state.capabilities?.overview || {};
  const cards = element("section", "grid metrics");
  cards.append(
    metric("Registered tools", overview.total ?? "—", "Registry definitions"),
    metric("Available", overview.available ?? "—", "Offline-verified capabilities"),
    metric("Unverified", overview.unverified ?? "—", "Prerequisites present; not verified"),
    metric("Misconfigured", overview.misconfigured ?? "—", "Configuration needs attention"),
    metric("Unavailable", overview.unavailable ?? "—", "Prerequisite or status unavailable"),
    metric("Unknown", overview.unknown ?? "—", "Inspection status unknown")
  );
  content.append(cards, heading("Recent assessments", "Latest records and persisted event summaries."));
  if (!state.assessments.length) {
    content.append(empty("No assessments stored", "No assessment results are available yet. This view does not start an assessment."));
  } else {
    const rows = assessmentSummaries().slice(0, 8).map(({ assessment, summary }) => {
      const link = element("a", "", assessment.assessment_id);
      link.href = `#/assessment/${encodeURIComponent(assessment.assessment_id)}`;
      return [link, statusBadge(assessment.state), `${assessment.target_type}: ${assessment.target_id}`,
        summary.risk ? `${summary.risk.level} · ${Number.isFinite(summary.risk.score) ? summary.risk.score : "—"}` : "Not recorded"];
    });
    content.append(table(["Assessment", "State", "Target", "Latest risk event"], rows));
  }
  const lower = element("section", "grid two-column");
  const findingsPanel = element("article", "panel");
  findingsPanel.append(element("h2", "", "Finding events by severity"));
  const findingCounts = new Map();
  for (const { summary } of assessmentSummaries()) {
    for (const [severity, count] of summary.severity) findingCounts.set(severity, (findingCounts.get(severity) || 0) + count);
  }
  if (!findingCounts.size) findingsPanel.append(element("p", "muted", "No finding.created events were recorded in the displayed event pages."));
  else findingsPanel.append(table(["Severity", "Event count"], [...findingCounts.entries()].sort((a, b) => a[0].localeCompare(b[0]))));
  const riskPanel = element("article", "panel");
  riskPanel.append(element("h2", "", "Recorded risk levels"));
  const riskCounts = new Map();
  for (const { summary } of assessmentSummaries()) {
    if (summary.risk) riskCounts.set(summary.risk.level, (riskCounts.get(summary.risk.level) || 0) + 1);
  }
  if (!riskCounts.size) riskPanel.append(element("p", "muted", "No risk.updated events were recorded in the displayed event pages."));
  else {
    const total = [...riskCounts.values()].reduce((sum, value) => sum + value, 0);
    const list = element("div", "risk-list");
    for (const [level, count] of [...riskCounts.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
      const row = element("div", "risk-row");
      row.append(element("span", "", level));
      const track = element("div", "bar-track");
      const fill = element("div", "bar-fill");
      fill.style.width = `${Math.max(0, Math.min(100, (count / total) * 100))}%`;
      track.append(fill);
      row.append(track, element("span", "risk-count", count));
      list.append(row);
    }
    riskPanel.append(list);
  }
  lower.append(findingsPanel, riskPanel);
  content.append(lower);
}

function renderAssessments() {
  content.append(heading("Assessment history", "Persisted records. Findings are summarized only when matching events exist."));
  if (!state.assessments.length) {
    content.append(empty("No assessments stored", "Assessment records will appear here after an authorized runtime assessment."));
    return;
  }
  const rows = assessmentSummaries().map(({ assessment, summary }) => {
    const link = element("a", "", assessment.assessment_id);
    link.href = `#/assessment/${encodeURIComponent(assessment.assessment_id)}`;
    const severityText = [...summary.severity.entries()].map(([name, count]) => `${name}: ${count}`).join(" · ") || "Not recorded";
    return [link, statusBadge(assessment.state), `${assessment.target_type}: ${assessment.target_id}`,
      severityText, summary.risk ? `${summary.risk.level} (${Number.isFinite(summary.risk.score) ? summary.risk.score : "—"})` : "Not recorded",
      assessment.updated_at];
  });
  content.append(table(["Assessment", "Status", "Target", "Finding events", "Risk event", "Updated"], rows));
}

function tags(values) {
  const group = element("div", "tag-list");
  if (!Array.isArray(values) || !values.length) return element("span", "muted", "None reported");
  values.forEach((value) => group.append(element("span", "tag", value)));
  return group;
}

function renderCapabilities() {
  const records = state.capabilities?.items || [];
  content.append(heading("Registered capabilities", "Availability and readiness reported by the existing capability inspector."));
  if (!records.length) {
    content.append(empty("No capabilities returned", "The backend did not return registered capability records."));
    return;
  }
  const list = element("section", "capability-list");
  for (const item of records) {
    const card = element("article", "capability-card");
    const identity = element("div");
    identity.append(element("strong", "", item.display_name || item.tool_id), element("small", "", item.tool_id));
    const status = element("div");
    status.append(statusBadge(item.status), element("small", "", `${item.operational_readiness || "Unknown"} · ${item.verification || "Unknown"}`));
    const requirements = element("div");
    requirements.append(element("strong", "", "Prerequisites"), tags([...(item.missing_dependencies || []), ...(item.missing_executables || []), ...(item.missing_configuration || [])]));
    const details = element("div");
    details.append(element("strong", "", "Targets / operations"), tags([...(item.supported_target_types || []), ...(item.supported_operations || [])]));
    const access = element("div");
    access.append(element("strong", "", "Access requirements"),
      element("small", "", `${item.auth_items_required || 0} authentication items required; ${item.auth_items_missing || 0} missing`),
      element("small", "", `Permission status: ${item.permission_status || "Unknown"}`));
    card.append(identity, status, requirements, details, access);
    list.append(card);
  }
  content.append(list);
}

function renderSettings() {
  const settings = state.capabilities?.fallback_settings;
  content.append(heading("Planner settings", "Only non-secret settings exposed by the current backend API."));
  if (!settings) {
    content.append(empty("Settings unavailable", "The capabilities API did not return planner settings."));
    return;
  }
  const grid = element("section", "grid settings-grid");
  const panel = element("article", "panel");
  panel.append(element("h2", "", "Planning configuration"));
  const values = [
    ["Provider", settings.provider || "none"],
    ["Provider configured", settings.provider_configured ? "Yes" : "No"],
    ["Model", settings.provider_model || "Not configured"],
    ["Provider fallback", settings.provider_fallback_enabled === true ? "Enabled" : settings.provider_fallback_enabled === false ? "Disabled" : "Not applicable"],
    ["Tool fallback", settings.tool_fallback_enabled ? "Enabled" : "Disabled"]
  ];
  for (const [labelText, value] of values) {
    const row = element("div", "setting");
    row.append(element("span", "", labelText), element("strong", "", value));
    panel.append(row);
  }
  grid.append(panel, element("article", "panel", "Secrets and authentication tokens are intentionally not displayed."));
  content.append(grid);
}

const EVENT_LABELS = {
  "assessment.created": "Assessment created", "assessment.validating": "Target validation",
  "assessment.planning": "Agent planning", "assessment.ready": "Assessment ready",
  "assessment.started": "Execution started", "assessment.completed": "Assessment completed",
  "assessment.failed": "Assessment failed", "assessment.cancel_requested": "Cancellation requested",
  "assessment.cancelling": "Cancellation in progress", "assessment.cancelled": "Assessment cancelled",
  "assessment.interrupted": "Assessment interrupted", "target.validated": "Target validated",
  "dependencies.checked": "Dependencies checked", "plan.created": "Execution plan created",
  "agent.decision": "Agent decision", "agent.planner_unavailable": "AI planner unavailable",
  "policy.allowed": "Policy allowed", "policy.blocked": "Policy blocked",
  "tool.selected": "Tool selected", "tool.started": "Tool started",
  "tool.output": "Tool output recorded", "tool.progress": "Tool progress",
  "tool.completed": "Tool completed", "tool.failed": "Tool failed",
  "tool.interrupted": "Tool interrupted", "evidence.collected": "Evidence collected",
  "finding.created": "Finding created", "risk.updated": "Risk updated",
  "report.generated": "Report generated", "plan.source": "Planning source",
  "capability.inspected": "Capability inspection", "capability.unavailable": "Capability unavailable",
  "capability.misconfigured": "Capability misconfigured", "fallback.tool_selected": "Fallback tool selected",
  "fallback.tool_rejected": "Fallback tool rejected", "coverage.reported": "Coverage reported",
  "coverage.reduced": "Coverage reduced"
};

const EVENT_FIELDS = [
  "status", "reason_code", "operation_id", "planning_source", "provider_assisted",
  "fallback_used", "fallback_reason_code", "phase", "duration_seconds", "finding_count",
  "risk_level", "risk_score", "target_type", "scope_count", "not_covered_count",
  "partially_covered_count", "automatic_retry", "outcome_certainty", "recovery",
  "format", "tool_id", "selected"
];

function eventSummary(event) {
  const payload = event.payload || {};
  const descriptions = {
    "agent.decision": payload.selected === false ? "The planner did not select this tool." : "The planner evaluated this tool for the assessment.",
    "tool.started": "The selected tool began execution.",
    "tool.completed": "The tool finished successfully.",
    "tool.failed": "The tool did not complete successfully.",
    "tool.interrupted": "Execution stopped before an outcome was recorded.",
    "finding.created": `A ${String(payload.severity || "unknown").toLowerCase()} severity finding was recorded.`,
    "risk.updated": `Risk level: ${payload.risk_level || "unknown"}.`,
    "plan.source": `Planning used ${payload.planning_source || "an unspecified source"}.`,
    "capability.unavailable": "A required capability was reported unavailable.",
    "capability.misconfigured": "A capability needs configuration before it can be used.",
    "fallback.tool_selected": "An alternative tool was selected by the fallback policy.",
    "fallback.tool_rejected": "A proposed alternative tool was rejected.",
    "coverage.reduced": "The planned assessment cannot cover every requested area.",
    "assessment.interrupted": "The process stopped while the assessment was active."
  };
  return descriptions[event.event_type] || "A persisted assessment event was recorded.";
}

function eventDetails(event) {
  const payload = event.payload || {};
  const details = element("div", "event-details");
  for (const key of EVENT_FIELDS) {
    const value = payload[key];
    if (value === undefined || value === null || typeof value === "object") continue;
    if (typeof value === "string" && !value.trim()) continue;
    const label = key.replaceAll("_", " ");
    details.append(element("span", "event-detail", `${label}: ${String(value)}`));
  }
  return details;
}

function renderEventTimeline(events) {
  if (!events.length) return empty("No events", "No persisted events were returned for this assessment.");
  const timeline = element("ol", "event-timeline");
  for (const event of events) {
    const item = element("li", `event-card ${String(event.severity || "info").toLowerCase()}`);
    const top = element("div", "event-card-top");
    const identity = element("div", "event-identity");
    identity.append(element("strong", "event-title", EVENT_LABELS[event.event_type] || String(event.event_type || "Unknown event")));
    identity.append(element("span", "event-type", event.event_type || "unknown"));
    top.append(identity, statusBadge(event.severity || "INFO"));
    const meta = element("div", "event-meta", `#${event.sequence} · ${event.timestamp || "Timestamp unavailable"}${event.tool_id ? ` · ${event.tool_id}` : ""}`);
    item.append(top, meta, element("p", "event-description", eventSummary(event)));
    const details = eventDetails(event);
    if (details.childElementCount) item.append(details);
    timeline.append(item);
  }
  return timeline;
}

async function renderAssessment(assessmentId) {
  const assessment = state.assessments.find((item) => item.assessment_id === assessmentId);
  if (!assessment) throw new Error("Assessment not found in the loaded records.");
  title.textContent = assessment.assessment_id;
  const [events, evidence, planning, coverage] = await Promise.all([
    json(`/api/assessments/${encodeURIComponent(assessmentId)}/events?from=0&limit=25`),
    json(`/api/assessments/${encodeURIComponent(assessmentId)}/evidence`),
    json(`/api/assessments/${encodeURIComponent(assessmentId)}/planning`),
    json(`/api/assessments/${encodeURIComponent(assessmentId)}/coverage`)
  ]);
  const summary = summarizeEvents(events);
  const facts = element("section", "grid metrics");
  facts.append(metric("State", assessment.state, "Persisted lifecycle state"),
    metric("Finding events", [...summary.severity.values()].reduce((a, b) => a + b, 0), "From displayed persisted events"),
    metric("Risk level", summary.risk?.level || "Not recorded", "From risk.updated event"),
    metric("Evidence references", evidence.length, "Persisted references"));
  content.append(facts, heading("Assessment context", `${assessment.target_type}: ${assessment.target_id}`));
  const context = element("section", "grid two-column");
  const planPanel = element("article", "panel");
  planPanel.append(element("h2", "", "Plan"), element("p", "muted", planning.plan?.planning_mode || "No persisted plan details"));
  if (planning.plan?.steps?.length) planPanel.append(table(["Step", "Tool", "Operation"], planning.plan.steps.map((step) => [step.step_id, step.tool_id, step.operation_id])));
  const coveragePanel = element("article", "panel");
  coveragePanel.append(element("h2", "", "Coverage"), element("pre", "muted", JSON.stringify(coverage, null, 2)));
  context.append(planPanel, coveragePanel);
  content.append(context, heading("Execution timeline", "Persisted events in sequence order. Event details show approved summary fields only."));
  content.append(renderEventTimeline(events));
  if (events.length === 25) {
    content.append(element("p", "event-limit-note", "Showing the first 25 events. Older or later events may require event pagination."));
  }
  content.append(heading("Evidence references", "References only; evidence payloads are not exposed here."));
  if (!evidence.length) content.append(empty("No evidence references", "No evidence records are associated with this assessment."));
  else content.append(table(["Evidence", "Tool", "SHA-256", "Bytes"], evidence.map((item) => [item.evidence_id, item.tool_id, item.sha256, item.byte_size])));
  const reportFormats = [...new Set(events
    .filter((event) => event.event_type === "report.generated")
    .map((event) => event.payload?.format)
    .filter((format) => ["json", "html", "csv", "pdf"].includes(format)))];
  if (reportFormats.length) {
    const reports = element("section", "panel");
    reportFormats.forEach((format) => {
      const download = element("a", "button", `Download ${format.toUpperCase()} report`);
      download.href = `/api/assessments/${encodeURIComponent(assessmentId)}/report?format=${encodeURIComponent(format)}`;
      reports.append(download);
    });
    content.append(heading("Reports", "Existing persisted report artifacts."), reports);
  }
}

async function render() {
  clearContent();
  const route = (window.location.hash || "#/overview").slice(2).split("/").filter(Boolean);
  const view = route[0] || "overview";
  const titles = { overview: "Overview", assessments: "Assessments", capabilities: "Capabilities", settings: "Settings", assessment: "Assessment" };
  title.textContent = titles[view] || "Overview";
  document.querySelectorAll(".navigation a[data-view]").forEach((link) => link.classList.toggle("active", link.dataset.view === view));
  content.append(element("section", "loading-panel", "Loading persisted dashboard data…"));
  try {
    await loadBase();
    content.replaceChildren();
    if (view === "assessments") renderAssessments();
    else if (view === "capabilities") renderCapabilities();
    else if (view === "settings") renderSettings();
    else if (view === "assessment" && route[1]) await renderAssessment(decodeURIComponent(route[1]));
    else renderOverview();
  } catch (error) {
    content.replaceChildren();
    showError(error);
  }
}

async function initialize() {
  try {
    const session = await json("/api/session");
    if (session.csrf_token && csrfMeta) csrfMeta.content = session.csrf_token;
  } catch (error) {
    showError(error);
    return;
  }
  await render();
}

document.querySelectorAll(".navigation a[data-view]").forEach((link) => {
  link.addEventListener("click", () => {
    if (window.location.hash === link.hash) render();
  });
});
window.addEventListener("hashchange", render);
document.querySelector("#logout-button").addEventListener("click", async () => {
  try {
    const csrf = csrfMeta?.content || "";
    const body = new URLSearchParams({ csrf_token: csrf });
    const response = await fetch("/logout", {
      method: "POST", credentials: "same-origin", cache: "no-store",
      headers: { "Content-Type": "application/x-www-form-urlencoded" }, body
    });
    if (response.status === 401) window.location.assign("/login");
    else if (response.ok) window.location.assign("/login");
    else showError(new Error(`Logout failed (${response.status}).`));
  } catch (error) {
    showError(error);
  }
});

initialize();
