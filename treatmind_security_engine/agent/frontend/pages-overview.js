// Overview, and the Red Team and Blue Team pages.
import { assessmentLink, badge, count, duration, empty, facts, get, h, panel, region, sentence, severity, shortId, targetType, TEAMS, table, tile, time, toolLink } from "./core.js";
import { bars, eventColumns, segments, SEVERITY_COLORS, severityBars } from "./charts.js";
import { eventFeed } from "./pages-events.js";

export const readinessParts = (counts) => [
  { label: "Ready", value: counts.READY || 0, color: "var(--series-2)" },
  { label: "Off by policy", value: counts.DISABLED || 0, color: "var(--series-1)" },
  { label: "Needs configuration", value: counts.REQUIRES_CONFIGURATION || 0, color: "var(--series-3)" },
  { label: "Not available", value: (counts.NOT_INSTALLED || 0) + (counts.NOT_SUPPORTED || 0) + (counts.UNAVAILABLE || 0), color: "var(--series-idle)" }];
export const verificationParts = (counts) => [
  { label: "Operational", value: counts.OPERATIONAL || 0, color: "var(--series-2)" },
  { label: "Failed", value: counts.FAILED || 0, color: "var(--mark-critical)" },
  { label: "Not verified", value: counts.NOT_VERIFIED || 0, color: "var(--series-3)" },
  { label: "Never tested", value: counts.NEVER_TESTED || 0, color: "var(--series-idle)" }];
const statePart = (states, label, names, color) => ({ label, value: names.reduce((sum, name) => sum + (states[name] || 0), 0), color });

export const healthParts = (components) => {
  const tally = (...names) => components.filter((item) => names.includes(item.status)).length;
  return [{ label: "Healthy", value: tally("HEALTHY"), color: "var(--series-2)" }, { label: "Degraded", value: tally("DEGRADED"), color: "var(--series-3)" },
    { label: "Failed", value: tally("FAILED"), color: "var(--mark-critical)" }, { label: "Optional, not in use", value: tally("NOT_CONFIGURED", "NOT_VERIFIED"), color: "var(--series-idle)" }];
};
const RISK_LEVELS = [["CRITICAL", "Critical"], ["HIGH", "High"], ["MEDIUM", "Medium"], ["LOW", "Low"], ["INFORMATIONAL", "Informational"], ["UNKNOWN", "No findings to score"]];
const findingList = (items, none) => items.length ? h("ul", { class: "list" }, items.map((item) => h("li", {}, h("div", { class: "spread" }, h("a", { href: `#/findings?open=${item.assessment_id}/${item.finding_id}` }, item.title), severity(item.severity)),
  h("p", { class: "muted small" }, toolLink(item.tool_id), " on ", item.target_label || "an unrecorded target", ", ", time(item.created_at))))) : h("p", { class: "muted" }, none);

export function assessmentTable(items) {
  return table([
    { label: "Target", value: (item) => [assessmentLink(item.assessment_id, item.target_label || "Target not recorded"), h("span", { class: "sub" }, targetType(item.target_type), ", ID ", shortId(item.assessment_id))] },
    { label: "State", value: (item) => badge(item.state) },
    { label: "Steps", value: (item) => item.steps_total ? `${item.steps_finished} of ${item.steps_total}` : "—", class: "nowrap" },
    { label: "Findings", value: (item) => item.finding_count, class: "number" },
    { label: "Highest risk", value: (item) => item.risk_score === null ? "—" : Math.round(item.risk_score), class: "number" },
    { label: "Started", value: (item) => time(item.started_at || item.created_at), class: "nowrap" }], items, "Assessments");
}

export function overview(page) {
  const main = region(() => Promise.all([get("/api/v1/overview"), get("/api/v1/events/stats?hours=24")]), ([data, stats]) => {
    const { tools, assessments, findings, health } = data;
    const total = Object.values(findings.by_severity).reduce((a, b) => a + b, 0), urgent = findings.by_severity.CRITICAL + findings.by_severity.HIGH;
    const states = assessments.states, here = `this machine (Python ${data.environment.python})`;
    const teamRow = (team) => ({ team, ...data.teams[team] });
    return [
      h("div", { class: "tiles" },
        tile("System health", badge(health.status), health.summary, "#/health"),
        tile("Tools ready", [tools.ready, h("small", {}, ` of ${tools.total}`)], "Installed, configured and allowed", "#/tools?readiness=READY"),
        tile("Tools proven to work", [tools.operational, h("small", {}, ` of ${tools.total}`)], tools.operational ? "Passed a controlled test on " + here : "No controlled test was passed on " + here, "#/tools?operational=OPERATIONAL"),
        tile("Assessments", assessments.total, `${assessments.active} active, ${states.COMPLETED || 0} completed, ${(states.FAILED || 0) + (states.INTERRUPTED || 0)} failed`, "#/assessments"),
        tile("Findings", assessments.total ? total : "No data", assessments.total ? `${urgent} high or critical` : "Run an assessment first", "#/findings")),
      h("div", { class: "columns two" },
        panel("System status", `${health.summary} Checked every ${health.interval_seconds} seconds.`, segments(healthParts(health.components), "parts"),
          h("ul", { class: "list compact" }, health.components.map((item) => h("li", { class: "spread" }, h("span", { title: item.message }, item.name, !item.required && h("span", { class: "muted small" }, " Optional")), badge(item.status))),
            h("li", { class: "spread" }, "This page's live connection", h("span", { class: "live-status", "data-live": "" })))),
        h("div", { class: "stack" },
          panel("Critical alerts", "", findingList(data.findings.critical, assessments.total ? "No critical findings." : "No data yet. Run an assessment first.")),
          panel("Recent findings", "", findingList(data.findings.recent, assessments.total ? "No findings were reported." : "No data yet. Run an assessment first.")))),
      h("section", { class: "stack" }, h("h2", {}, "Teams"), table([
        { label: "Team", value: (item) => item.team === "shared" ? TEAMS.shared : h("a", { href: `#/${item.team}-team` }, TEAMS[item.team]) }, { label: "Tools", value: (item) => item.tools, class: "number" },
        { label: "Ready", value: (item) => item.ready, class: "number" }, { label: "Proven to work", value: (item) => item.operational, class: "number" }, { label: "Test failed", value: (item) => item.test_failed, class: "number" },
        { label: "Need configuration", value: (item) => item.requires_configuration, class: "number" }, { label: "Findings", value: (item) => item.findings, class: "number" }], ["red", "blue", "shared"].map(teamRow), "Teams")),
      h("div", { class: "columns two" },
        panel("Tool readiness", "Whether each tool could run right now.", segments(readinessParts(tools.readiness), "tools")),
        panel("Tool verification", `Whether the real tool gave the expected result in a controlled run on ${here}. Results from other machines do not count.`, segments(verificationParts(tools.operational_statuses), "tools")),
        panel("Assessment progress", "Current state of every stored assessment.", segments([
          statePart(states, "Completed", ["COMPLETED"], "var(--series-2)"), statePart(states, "Active", ["CREATED", "VALIDATING", "PLANNING", "READY", "RUNNING", "CANCELLING"], "var(--series-1)"),
          statePart(states, "Failed", ["FAILED", "INTERRUPTED"], "var(--mark-critical)"), statePart(states, "Cancelled", ["CANCELLED"], "var(--series-idle)")], "assessments")),
        panel("Team activity", "Tool runs in assessments, by team.", bars(Object.entries(data.teams).map(([team, item]) => ({ label: TEAMS[team], value: item.runs, note: count(item.findings, "finding") })), { headers: ["Team", "Tool runs"] })),
        panel("Findings by severity", "All stored assessments.", total ? severityBars(findings.by_severity) : h("p", { class: "muted" }, assessments.total ? "No findings were reported." : "No assessments yet.")),
        panel("Risk distribution", "Assessments by the level of their highest risk score.", data.risk.length ? bars(RISK_LEVELS.map(([level, label]) => ({ label, value: data.risk_distribution[level], color: SEVERITY_COLORS[level] || "var(--series-idle)" })), { headers: ["Risk level", "Assessments"] }) : h("p", { class: "muted" }, "No risk scores yet."))),
      panel("Events in the last 24 hours", "Everything the platform recorded, by hour.", eventColumns(stats.buckets)),
      h("div", { class: "columns two" },
        h("section", { class: "panel flush" }, h("div", { class: "panel-head" }, h("h2", {}, "Recent events"), h("a", { href: "#/live" }, "Live operations")), eventFeed(data.recent_events)),
        panel("Risk by assessment", "Highest risk score that any step reported, out of 100. Newest first.", data.risk.length ? bars(data.risk.map((item) => ({
          label: item.target_label || item.assessment_id, value: item.risk_score, node: assessmentLink(item.assessment_id, item.target_label || undefined), note: targetType(item.target_type) })),
        { maximum: 100, format: (value) => String(Math.round(value)), headers: ["Assessment", "Risk score"] }) : h("p", { class: "muted" }, "No risk scores yet."))),
      h("section", { class: "stack" }, h("div", { class: "spread" }, h("h2", {}, "Recent assessments"), h("a", { href: "#/assessments" }, "All assessments")),
        data.recent_assessments.length ? assessmentTable(data.recent_assessments) : empty("No assessments yet", "Choose a target you are authorized to assess.", h("a", { class: "button primary", href: "#/assessments/new" }, "New assessment")))];
  });
  page.actions(h("a", { class: "button primary", href: "#/assessments/new" }, "New assessment"));
  page.root.append(main.node);
  page.live(() => main.refresh(), 2000);
  return main.refresh();
}

const TEAM_TEXT = {
  red: ["Offensive assessment: reconnaissance, network, web, API, infrastructure and authentication checks. Every tool stays inside the scope you authorize.", "#/assessments/new?type=network"],
  blue: ["Defensive analysis of evidence and of this machine: malware, threat intelligence, detection, logs, forensics, cloud and hardening.", "#/assessments/new?type=log"] };

export function teamPage(team) {
  return (page) => {
    const main = region(() => Promise.all([get("/api/v1/tools"), get(`/api/v1/findings?team=${team}&limit=8`), get(`/api/v1/events?team=${team}&limit=12`)]), ([tools, findings, events]) => {
      const items = tools.items.filter((item) => item.team === team || item.team === "shared"), own = items.filter((item) => item.team === team);
      const tally = (key, value) => items.filter((item) => item[key] === value).length;
      const groups = new Map();
      for (const item of items) groups.set(item.category, [...(groups.get(item.category) || []), item]);
      const counts = (key) => items.reduce((all, item) => ({ ...all, [item[key]]: (all[item[key]] || 0) + 1 }), {});
      return [h("p", { class: "muted" }, TEAM_TEXT[team][0]),
        h("div", { class: "tiles" }, tile("Tools", items.length, `${own.length} for this team, ${items.length - own.length} used by both`), tile("Ready", tally("readiness_status", "READY")),
          tile("Proven to work", tally("operational_status", "OPERATIONAL")), tile("Tool runs", items.reduce((sum, item) => sum + item.run_counts.started, 0)), tile("Findings", findings.total)),
        h("div", { class: "columns" }, panel("Readiness", "", segments(readinessParts(counts("readiness_status")), "tools")), panel("Verification", "", segments(verificationParts(counts("operational_status")), "tools"))),
        h("div", { class: "columns" }, [...groups].sort((a, b) => a[0].localeCompare(b[0])).map(([category, members]) => panel(category, "", h("ul", { class: "list" }, members.map((item) => h("li", {},
          h("div", { class: "spread" }, toolLink(item.tool_id, item.name), badge(item.status)), h("p", { class: "muted small" }, item.description, item.team === "shared" ? " Used by both teams." : ""))))))),
        h("div", { class: "columns" },
          panel("Most severe findings", "", findings.items.length ? h("ul", { class: "list" }, findings.items.map((item) => h("li", {}, h("div", { class: "spread" }, h("a", { href: `#/findings?open=${item.assessment_id}/${item.finding_id}` }, item.title), severity(item.severity)),
            h("p", { class: "muted small" }, toolLink(item.tool_id), " on ", item.target_label || "an unrecorded target")))) : h("p", { class: "muted" }, "No findings from these tools yet.")),
          h("section", { class: "panel flush" }, h("div", { class: "panel-head" }, h("h2", {}, "Latest activity")), events.items.length ? eventFeed(events.items) : h("p", { class: "muted", style: { padding: "0 1rem 1rem" } }, "No activity yet.")))];
    });
    page.actions(h("a", { class: "button primary", href: TEAM_TEXT[team][1] }, "New assessment"));
    page.root.append(main.node);
    page.live((event) => (!event || event.tool_id || event.event_type.startsWith("assessment.")) && main.refresh(), 2000);
    return main.refresh();
  };
}

export function healthPage(page) {
  const main = region(() => get("/api/v1/health"), (data) => [
    h("div", { class: "tiles" }, tile("Overall", badge(data.status), data.summary), tile("Last check", time(data.checked_at)), tile("Running for", duration(data.uptime_seconds)), tile("Runs on", `Python ${data.environment.python}`, data.environment.system)),
    panel("Parts by status", "", segments(healthParts(data.components), "parts")),
    table([{ label: "Part", value: (item) => item.name }, { label: "Status", value: (item) => badge(item.status) }, { label: "Needed", value: (item) => item.required ? "Required" : "Optional" }, { label: "Details", value: (item) => item.message }, { label: "Check time", value: (item) => item.duration_ms + " ms", class: "number" }], data.components, "Health checks"),
    h("p", { class: "muted small" }, "Healthy: every required part works. Degraded: a required part is impaired, or an optional part that was set up does not work. Failed: a required part does not work. An optional part that is not set up does not lower the status.")]);
  const history = region(() => get("/api/v1/events?event_type=system.*,database.*,engine.*,agent.started,events.pruned&limit=20"), (data) => h("section", { class: "panel flush" },
    h("div", { class: "panel-head" }, h("h2", {}, "Health history"), h("p", {}, "Starts, stops and changes in a component's status.")), eventFeed(data.items)));
  page.root.append(main.node, history.node);
  page.live((event) => (!event || event.event_type.startsWith("system.")) && Promise.all([main.refresh(), history.refresh()]), 1000);
  const timer = setInterval(main.refresh, 15000);  // check times change without an event
  page.onLeave(() => clearInterval(timer));
  return Promise.all([main.refresh(), history.refresh()]);
}

export function agentPage(page) {
  const main = region(() => get("/api/v1/agent"), (data) => {
    const planner = data.planner, ai = planner.provider !== "none";
    return [h("div", { class: "columns" },
      panel("Planner", ai ? "An AI provider proposes the steps of each assessment." : "No AI provider is configured. A rule-based planner builds each plan from the registered tools.", facts([
        ["Mode", ai ? "AI provider" : "Rule-based"], ["Provider", ai ? planner.provider : "None (optional)"], ai && ["Model", planner.model || "Not reported"], planner.error && ["Problem", planner.error],
        ai && ["If the provider fails", planner.provider_fallback ? "Use the rule-based planner" : "Fail the assessment"], ["If a tool is unavailable", planner.tool_fallback ? "Use an approved substitute" : "Leave it out"], ["Most steps in a plan", planner.maximum_steps ?? "—"]])),
      panel("Limits on the agent", "", h("p", {}, data.decision_policy), h("p", { class: "muted small", style: { marginTop: ".75rem" } }, "To use an AI provider, set TREATMIND_PLANNER_PROVIDER and that provider's key in the server environment, then restart."))),
    h("section", { class: "stack" }, h("h2", {}, "Recent plans"), data.recent_plans.length ? table([
      { label: "Assessment", value: (item) => [assessmentLink(item.assessment_id, item.target_label || undefined), h("span", { class: "sub" }, item.objective)] },
      { label: "Planned by", value: (item) => item.provider_assisted ? "AI provider" : item.provider_fallback_used ? "Rules, after the provider failed" : "Rules" },
      { label: "Steps", value: (item) => item.steps ?? 0, class: "number" }, { label: "State", value: (item) => badge(item.state) }, { label: "Planned", value: (item) => time(item.timestamp), class: "nowrap" }], data.recent_plans, "Recent plans")
      : empty("No plans yet", "A plan is recorded for each assessment."))];
  });
  page.root.append(main.node);
  page.live((event) => (!event || event.event_type.startsWith("assessment.") || event.event_type.startsWith("plan.")) && main.refresh(), 1500);
  return main.refresh();
}
