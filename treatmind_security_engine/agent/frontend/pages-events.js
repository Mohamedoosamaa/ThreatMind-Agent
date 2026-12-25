// Event presentation, live operations and the event history.
import { action, assessmentLink, badge, count, duration, empty, facts, fill, get, h, json, openDrawer, panel, query, region, search, select, sentence, severity, time, toolLink } from "./core.js";
import { eventColumns } from "./charts.js";
import { connection, onConnection, recent } from "./live.js";

const LABELS = {
  "assessment.created": "Assessment created", "assessment.validating": "Checking the target", "assessment.planning": "Planning", "assessment.ready": "Assessment ready",
  "assessment.started": "Assessment started", "assessment.completed": "Assessment completed", "assessment.failed": "Assessment failed", "assessment.cancel_requested": "Cancellation requested",
  "assessment.cancelling": "Cancelling", "assessment.cancelled": "Assessment cancelled", "assessment.interrupted": "Assessment interrupted", "target.validated": "Target is in scope",
  "dependencies.checked": "Dependencies checked", "plan.created": "Plan created", "plan.source": "Planning method recorded", "agent.decision": "Planner decision", "agent.planner_unavailable": "AI planner unavailable",
  "policy.allowed": "Policy allowed", "policy.blocked": "Policy blocked", "tool.selected": "Tool selected", "tool.started": "Tool started", "tool.output": "Tool output recorded", "tool.progress": "Tool progress",
  "tool.completed": "Tool completed", "tool.failed": "Tool failed", "tool.skipped": "Tool skipped this target", "tool.interrupted": "Tool interrupted", "tool.verification_requested": "Test requested",
  "tool.verification_started": "Test started", "tool.verification_finished": "Test finished", "tool.readiness_changed": "Readiness changed", "evidence.collected": "Evidence stored", "finding.created": "Finding reported",
  "risk.updated": "Risk updated", "report.generated": "Report generated", "capability.inspected": "Tools checked", "capability.unavailable": "Tool unavailable", "capability.misconfigured": "Tool needs configuration",
  "fallback.tool_selected": "Substitute tool chosen", "fallback.tool_rejected": "Substitute tool rejected", "coverage.reported": "Coverage recorded", "coverage.reduced": "Coverage reduced",
  "database.opened": "Database opened", "engine.started": "Engine started", "agent.started": "Agent started", "tool.discovery_finished": "Tools discovered", "api.action_accepted": "Request accepted", "system.started": "Dashboard started", "system.stopped": "Dashboard stopped", "system.health_changed": "Health changed", "events.pruned": "Old events removed", "auth.login_succeeded": "Signed in", "auth.login_failed": "Sign-in failed",
  "auth.logout": "Signed out", "auth.login_limited": "Many wrong sign-ins refused", "api.request_rejected": "Request rejected", "api.request_failed": "Request failed" };
export const eventLabel = (type) => LABELS[type] || sentence(type);

export function eventText(event) {
  const data = event.payload || {};
  switch (event.event_type) {
    case "agent.decision": return data.selected ? `Chosen for ${sentence(data.operation_id).toLowerCase()}` : "Not chosen: " + sentence(data.reason_code).toLowerCase();
    case "tool.completed": return `${duration(data.duration_seconds)}, ${count(data.finding_count, "finding")}`;
    case "tool.failed": return data.timed_out ? "Stopped at its time limit" : data.error_type ? "Error: " + data.error_type : sentence(data.status);
    case "finding.created": return sentence(data.severity) + " severity";
    case "risk.updated": return `Score ${Math.round(data.risk_score)}, ${sentence(data.risk_level).toLowerCase()}`;
    case "plan.source": return data.provider_assisted ? "By the AI provider" : data.provider_fallback_used ? "By rules, after the AI provider failed" : "By rules";
    case "database.opened": return `${count(data.stored_events, "event")} stored`;
    case "engine.started": return `${count(data.scanners, "scanner")} loaded`;
    case "agent.started": return data.planner === "rules" ? "Planning with the built-in rules" : "Planning with " + data.provider;
    case "tool.discovery_finished": return `${data.ready} of ${data.tools} ready`;
    case "api.action_accepted": return sentence(data.action);
    case "policy.blocked": return data.explanation || sentence(data.reason_code);
    case "tool.verification_finished": return data.reason;
    case "tool.readiness_changed": return `${sentence(data.previous)} to ${sentence(data.current).toLowerCase()}`;
    case "system.health_changed": return `${sentence(data.check)}: ${data.message}`;
    case "auth.login_limited": return count(data.refused_attempts, "attempt");
    case "api.request_rejected": return data.reason;
    case "api.request_failed": return "Error: " + data.error_type;
    case "events.pruned": return count(data.removed, "event") + " removed";
    case "report.generated": return data.file_name;
    case "evidence.collected": return `${data.byte_size} bytes`;
    case "coverage.reduced": return count(data.not_covered_count, "requested tool") + " not covered";
    case "capability.unavailable": case "capability.misconfigured": return data.reason;
    default: return "";
  }
}

export function openEvent(event) {
  openDrawer(eventLabel(event.event_type), facts([["Time", new Date(event.timestamp).toLocaleString()], ["Severity", severity(event.severity)], ["Type", h("code", {}, event.event_type)], ["Component", h("code", {}, event.component)],
    event.status && ["Status", badge(event.status)], event.tool_id && ["Tool", toolLink(event.tool_id)], event.assessment_id && ["Assessment", assessmentLink(event.assessment_id)],
    event.correlation_id && ["Related events", h("a", { href: "#/events?correlation_id=" + encodeURIComponent(event.correlation_id) }, "Show all")], ["Event ID", h("code", {}, event.event_id)], ["Log position", event.log_id]]),
  h("div", { class: "stack" }, h("h3", {}, "Recorded data"), Object.keys(event.payload).length ? json(event.payload) : h("p", { class: "muted" }, "This event carries no extra data.")));
}

export function eventFeed(events, isNew = () => false) {
  return h("ul", { class: "feed" }, events.map((event) => h("li", { class: isNew(event) && "new" }, h("button", { type: "button", onclick: () => openEvent(event) }, time(event.timestamp),
    h("span", { class: "severity " + event.severity }, sentence(event.severity)), h("span", { class: "text" }, eventLabel(event.event_type), event.tool_id && [": ", h("strong", {}, event.tool_id)], " ", h("span", { class: "sub" }, eventText(event)))))));
}

const COMPONENTS = ["agent.runtime", "security.engine", "platform.store", "policy.engine", "verification.runner", "registry.availability", "platform.health", "platform.service", "dashboard.server", "events.service"];
const SEVERITY_OPTIONS = [["", "All"], ["INFO", "Information"], ["WARNING", "Warning"], ["ERROR", "Error"], ["CRITICAL", "Critical"]];

export function livePage(page) {
  const filters = { severity: "", component: "", assessment_id: "", tool_id: "" };
  const shows = (event) => (!filters.severity || event.severity === filters.severity) && (!filters.component || event.component === filters.component)
    && (!filters.assessment_id || (event.assessment_id || "").includes(filters.assessment_id)) && (!filters.tool_id || (event.tool_id || "").includes(filters.tool_id.toLowerCase()));
  let frozen = null, events = [], waiting = 0;
  const fresh = new Set();  // log positions that arrived since the last drawing
  const feed = h("div"), trouble = h("div"), status = h("p", { class: "muted small", role: "status" });
  const draw = () => {
    const shown = (frozen || events).filter(shows).slice(0, 200);
    fill(feed, shown.length ? eventFeed(shown, (event) => fresh.has(event.log_id)) : h("p", { class: "muted", style: { padding: "0 1rem 1rem" } }, events.length ? "No events match the filters." : "Waiting for the first event."));
    status.textContent = frozen ? `Paused. ${count(waiting, "new event")} waiting. Events are still being recorded.` : `Showing ${count(shown.length, "event")}. New events appear at the top.`;
    fresh.clear();
    const problems = events.filter((event) => ["WARNING", "ERROR", "CRITICAL"].includes(event.severity)).slice(0, 5);
    fill(trouble, problems.length ? eventFeed(problems) : h("p", { class: "muted", style: { padding: "0 1rem 1rem" } }, "None in the events shown here."));
  };
  const pause = h("button", { class: "button", type: "button", "aria-pressed": "false", onclick: () => {
    frozen = frozen ? null : [...events];
    waiting = 0;
    pause.textContent = frozen ? "Resume" : "Pause";
    pause.setAttribute("aria-pressed", String(Boolean(frozen)));
    draw();
  } }, "Pause");
  const set = (name) => (value) => { filters[name] = value; draw(); };
  const connected = h("div");
  page.onLeave(onConnection((state) => fill(connected, facts([["Connection", { live: "Live", connecting: "Connecting", reconnecting: "Reconnecting", offline: "Offline" }[state.state]], ["Last message", state.lastMessage ? state.lastMessage.toLocaleTimeString() : "None yet"]]),
    state.missed && h("p", { class: "notice warn" }, "Some events were removed by retention before this page could show them."))));
  const now = region(() => Promise.all([get("/api/v1/assessments?state=RUNNING&limit=10"), get("/api/v1/tools")]), ([assessments, tools]) => {
    const running = tools.items.filter((item) => item.execution_status === "RUNNING"), testing = tools.items.filter((item) => item.verifying);
    return [panel("Running assessments", "", assessments.items.length ? h("ul", { class: "list" }, assessments.items.map((item) => h("li", {}, h("div", { class: "spread" }, assessmentLink(item.assessment_id, item.target_label || undefined), h("span", { class: "muted" }, `${item.steps_finished} of ${item.steps_total} steps`)),
      h("progress", { max: item.steps_total || 1, value: item.steps_finished, "aria-label": "Progress" })))) : h("p", { class: "muted" }, "None. ", h("a", { href: "#/assessments/new" }, "Start one"), ".")),
    panel("Tools in use", "", running.length || testing.length ? h("ul", { class: "list" }, running.map((item) => h("li", { class: "spread" }, toolLink(item.tool_id, item.name), badge("RUNNING"))), testing.map((item) => h("li", { class: "spread" }, toolLink(item.tool_id, item.name), h("span", { class: "row" }, h("span", { class: "muted small" }, "Test"), badge(item.verifying))))) : h("p", { class: "muted" }, "No tool is running."))];
  });
  page.root.append(h("div", { class: "columns wide-left" },
    h("section", { class: "panel flush" }, h("div", { class: "panel-head" }, h("h2", {}, "Live events"), pause, status), h("div", { class: "filters", style: { padding: "0 1rem 1rem" } }, select("Severity", SEVERITY_OPTIONS, set("severity")).node,
      select("Component", [["", "All"], ...COMPONENTS.map((item) => [item, item])], set("component")).node, search("Tool", "Tool ID", set("tool_id")).node, search("Assessment", "Assessment ID", set("assessment_id")).node), feed),
    h("div", { class: "stack" }, panel("Connection", "", connected), now.node, h("section", { class: "panel flush" }, h("div", { class: "panel-head" }, h("h2", {}, "Latest warnings and errors")), trouble))));
  page.onEvent((event) => {
    if (!event) return;
    events = [event, ...events].slice(0, 500);
    fresh.add(event.log_id);
    if (frozen) waiting += 1;
    draw();
  });
  page.live((event) => (!event || /^(assessment|tool)\./.test(event.event_type)) && now.refresh(), 700);
  return Promise.all([now.refresh(), get("/api/v1/events?limit=100").then((data) => {
    const known = new Set(events.map((item) => item.log_id));
    events = [...events, ...data.items.filter((item) => !known.has(item.log_id))].sort((a, b) => b.log_id - a.log_id);
    draw();
  })]);
}

export function eventsPage(page) {
  const filters = { severity: "", component: "", event_type: "", tool_id: "", assessment_id: "", correlation_id: "", ...page.query };
  let items = [], more = null, newer = 0;
  const results = h("div", { class: "stack" }), notice = h("div");
  const load = async (append) => {
    const data = await get("/api/v1/events" + query({ ...filters, limit: 50, before: append ? more : "" }));
    items = append ? [...items, ...data.items] : data.items;
    more = data.items.length === 50 ? data.next_before : null;
    if (!append) { newer = 0; fill(notice); }
    fill(results, items.length ? h("div", { class: "panel flush" }, eventFeed(items)) : empty("No events match", "Change or clear the filters."), more && h("div", {}, action("Load older events", () => load(true))));
  };
  const first = async () => { try { await load(false); } catch (error) { fill(results, h("div", { class: "notice bad", role: "alert" }, error.message)); } };
  const set = (name) => (value) => { filters[name] = value; return first(); };
  const chart = region(() => get("/api/v1/events/stats?hours=" + hours), (data) => panel("Events by hour", "", eventColumns(data.buckets)));
  let hours = "24";
  page.root.append(chart.node, h("div", { class: "filters" }, select("Period in chart", [["24", "24 hours"], ["72", "3 days"], ["168", "7 days"]], (value) => { hours = value; chart.refresh(); }).node, select("Severity", SEVERITY_OPTIONS, set("severity"), filters.severity).node,
    select("Component", [["", "All"], ...COMPONENTS.map((item) => [item, item])], set("component"), filters.component).node,
    select("Type", [["", "All"], ["assessment.*", "Assessments"], ["tool.*", "Tools"], ["policy.*", "Policy"], ["agent.*", "Planner"], ["finding.*", "Findings"], ["evidence.*", "Evidence"], ["report.*", "Reports"], ["system.*", "System"], ["database.*", "Database"], ["engine.*", "Engine"], ["auth.*", "Sign-in"], ["api.*", "Requests"]], set("event_type"), filters.event_type).node,
    search("Tool", "Exact tool ID", set("tool_id"), filters.tool_id).node, search("Assessment", "Exact assessment ID", set("assessment_id"), filters.assessment_id).node),
  filters.correlation_id && h("p", {}, "Showing related events only. ", h("a", { href: "#/events" }, "Show all events")), notice, results);
  // New events never move the list while it is being read; a button brings them in.
  page.onEvent((event) => {
    if (!event) return;
    newer += 1;
    fill(notice, h("button", { class: "button", type: "button", onclick: first }, `Show ${count(newer, "new event")}`));
  });
  return Promise.all([first(), chart.refresh()]);
}
