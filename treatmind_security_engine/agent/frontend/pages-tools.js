// Tool registry and tool details.
import { action, append, badge, closeDrawer, count, duration, empty, facts, fill, get, h, json, openDrawer, panel, post, region, search, select, sentence, statusText, TEAMS, table, targetType, tile, time, toast, assessmentLink, toolLink } from "./core.js";

const NETWORK = { none: "None. It works on local data only", target: "Contacts the assessed target", external_service: "Contacts an external service" };
const optionsFrom = (items, key) => [["", "All"], ...[...new Set(items.map((item) => item[key]))].sort().map((value) => [value, key === "category" || key === "type" ? value : statusText(value)])];

async function runTests(ids) {
  const result = await post("/api/v1/tools/verify", { tool_ids: ids });
  toast(`${count(result.accepted.length, "test")} started.` + (result.refused.length ? ` ${result.refused.length} could not start: ${result.refused[0].reason}` : ""), result.accepted.length ? "" : "bad");
}

export function toolsPage(page) {
  const filters = { search: "", team: "", category: "", readiness: "", operational: "", ...page.query };
  let tools = [];
  const matching = () => tools.filter((item) => (!filters.team || item.team === filters.team) && (!filters.category || item.category === filters.category)
    && (!filters.readiness || item.readiness_status === filters.readiness) && (!filters.operational || item.operational_status === filters.operational)
    && (!filters.search || [item.name, item.tool_id, item.description, item.category, ...item.target_types].join(" ").toLowerCase().includes(filters.search.toLowerCase())));
  const summary = h("div"), controls = h("div", { class: "filters" }), results = h("div", { class: "stack" });
  const draw = () => {
    const shown = matching();
    fill(results, h("p", { class: "muted small", role: "status" }, `${shown.length} of ${count(tools.length, "tool")}`), shown.length ? table([
      { label: "Tool", value: (item) => [toolLink(item.tool_id, item.name), h("span", { class: "sub" }, item.description)] },
      { label: "Team", value: (item) => h("span", { class: "team" }, TEAMS[item.team]) }, { label: "Category", value: (item) => item.category },
      { label: "Version", value: (item) => item.version || "—", class: "nowrap" }, { label: "Installed", value: (item) => badge(item.installation_status) }, { label: "Registered", value: (item) => item.registration_status === "REGISTERED" ? "Yes" : "No" },
      { label: "Can it run here?", value: (item) => [badge(item.availability.category), !["ready", "needs_approval"].includes(item.availability.category) && h("span", { class: "sub" }, item.availability.reason)] }, { label: "Proven", value: (item) => [item.verifying ? badge(item.verifying) : badge(item.operational_status), item.operational_status === "FAILED" && h("span", { class: "sub" }, item.operational_reason)] },
      { label: "Now", value: (item) => item.execution_status === "RUNNING" ? badge("RUNNING") : "Idle" },
      { label: "Last run", value: (item) => item.last_execution ? [time(item.last_execution), h("span", { class: "sub" }, lastResult(item))] : "Never", class: "nowrap" }], shown, "Registered tools") : empty("No tools match", "Change or clear the filters."));
  };
  const main = region(() => get("/api/v1/tools"), (data) => {
    tools = data.items;
    if (!controls.childElementCount) {
      const set = (name) => (value) => { filters[name] = value; draw(); };
      append(controls, [search("Search", "Name, category or target type", set("search"), filters.search).node, select("Team", [["", "All"], ...Object.entries(TEAMS)], set("team"), filters.team).node,
        select("Category", optionsFrom(tools, "category"), set("category"), filters.category).node, select("Ready", optionsFrom(tools, "readiness_status"), set("readiness"), filters.readiness).node,
        select("Proven", [["", "All"], ...["OPERATIONAL", "FAILED", "NOT_VERIFIED", "NEVER_TESTED"].map((value) => [value, statusText(value)])], set("operational"), filters.operational).node]);
    }
    const s = data.summary;
    fill(summary, h("div", { class: "tiles" }, tile("Registered", s.registered, `${s.red} red, ${s.blue} blue, ${s.shared} both`), tile("Installed", s.installed), tile("Ready", s.ready), tile("Proven to work", s.operational, s.verification_failed ? `On this machine; ${s.verification_failed} failed their test` : "On this machine"),
      tile("Need configuration", s.requires_configuration), tile("Off by policy", s.readiness.DISABLED || 0)));
    draw();
    return summary;
  });
  page.actions(action("Check again", async () => { await post("/api/v1/tools/refresh"); await main.refresh(); toast("Installation and configuration were checked again."); }),
    action("Test shown tools", () => {
      const ids = matching().filter((item) => ["READY", "DISABLED"].includes(item.readiness_status) && item.verification_permitted && !item.verifying).map((item) => item.tool_id);
      if (!ids.length) throw new Error("None of the shown tools can be tested now.");
      return runTests(ids);
    }, { title: "Runs each real tool on built-in sample data. Tools that contact external services are left out unless the server allows them." }));
  page.root.append(main.node, controls, results);  // the filters stay outside the region, so a refresh keeps focus
  page.live((event) => (!event || event.event_type.startsWith("tool.")) && main.refresh(), 1500);
  return main.refresh();
}

/** The outcome of the newest run, from the time of the last success, failure and skip. */
function lastResult(item) {
  const [name] = [["Completed", item.last_success], ["Failed", item.last_failure], ["Skipped", item.last_skipped]].filter(([, when]) => when).sort((a, b) => b[1].localeCompare(a[1]))[0] || ["Not finished"];
  return item.execution_status === "RUNNING" ? "Running" : name;
}

export function toolPage(page, toolId) {
  const main = region(() => get("/api/v1/tools/" + encodeURIComponent(toolId)), (tool) => {
    page.title(tool.name);
    const testable = ["READY", "DISABLED"].includes(tool.readiness_status) && tool.verification_permitted && !tool.verifying;
    page.actions(action(tool.verifying ? "Test " + statusText(tool.verifying).toLowerCase() : "Run controlled test", () => askForTest(tool), { class: "button primary", disabled: !testable }));
    const requirement = { package: "Python package", program: "Program", setting: "Setting", credential: "Credential", privilege: "Privilege" };
    const latest = tool.verifications[0];
    return [h("p", {}, tool.description),
      h("div", { class: "tiles" }, tile("Installation", badge(tool.installation_status)), tile("Registration", badge(tool.registration_status)), tile("Configuration", badge(tool.configuration_status)), tile("Permission", tool.policy_status === "ENABLED" ? permissionBadge(tool) : badge("DISABLED")),
        tile("Readiness", badge(tool.readiness_status)), tile("Controlled test", badge(tool.operational_status)), tile("Now", badge(tool.execution_status))),
      h("div", { class: "columns" },
        panel("Status", "", h("ul", { class: "list" }, h("li", {}, h("h3", {}, "Can it run here?"), h("p", { class: "row" }, badge(tool.availability.category)), h("p", { class: "muted" }, tool.availability.reason), tool.availability.steps.length ? h("ol", { class: "steps" }, tool.availability.steps.map((step) => h("li", {}, step))) : null), h("li", {}, h("h3", {}, "What limits it"), h("p", { class: "muted" }, tool.permission.limit_text)), h("li", {}, h("h3", {}, "Controlled test"), h("p", { class: "muted" }, tool.operational_reason)),
          tool.running_in && h("li", {}, "Running now in ", assessmentLink(tool.running_in), "."), !testable && !tool.verifying && tool.verification_external && h("li", { class: "muted" }, "This tool's test contacts an external service, which this server does not allow."))),
        panel("About", "", facts([["Identifier", h("code", {}, tool.tool_id)], ["Team", TEAMS[tool.team]], ["Category", tool.category], ["Type", tool.type], ["Version", tool.version || "Not reported"], ["Operations", tool.operations.map(sentence).join(", ")],
          ["Target types", tool.target_types.map(targetType).join(", ")], ["Network use", NETWORK[tool.network_access] || tool.network_access], ["Time limit", duration(tool.timeout_seconds)], ["Risk class", sentence(tool.safety)], ["Runs on", tool.platforms.map((item) => ({ linux: "Linux", darwin: "macOS", win32: "Windows" })[item] || item).join(", ")], tool.notes && ["Notes", tool.notes]])),
        panel("Dependencies", "", facts([["Status", badgeText(DEPENDENCY[tool.dependency_status.summary][0], DEPENDENCY[tool.dependency_status.summary][1])], ["Reason", tool.dependency_status.reason], ...Object.entries(tool.dependency_status.answers).filter(([name]) => name !== "permission").map(([name, answer]) => [sentence(name), sentence(answer)])]),
          h("p", { class: "muted small" }, "Install with: ", h("code", {}, "python tools/install_dependencies.py --groups all"))),
        panel("Requirements", "", tool.requirements.length || tool.optional_settings.length ? h("ul", { class: "list" }, tool.requirements.map((item) => h("li", { class: "spread" }, h("span", {}, h("code", {}, item.name), h("span", { class: "muted small" }, " " + requirement[item.kind])), badgeText(item.present ? "Present" : "Missing", item.present ? "good" : "warn"))),
          tool.optional_settings.map((item) => h("li", { class: "spread" }, h("span", {}, h("code", {}, item.name), h("span", { class: "muted small" }, " Optional setting")), badgeText(item.present ? "Set" : "Default in use", "")))) : h("p", { class: "muted" }, "Nothing beyond TreatMind itself.")),
        panel("Activity in assessments", "", facts([["Runs", tool.run_counts.started], ["Completed", tool.run_counts.completed], ["Failed", tool.run_counts.failed], ["Skipped", tool.run_counts.skipped], ["Last result", tool.last_execution ? lastResult(tool) : "Never run"], ["Last run", time(tool.last_execution)], ["Last success", time(tool.last_success)], ["Last failure", time(tool.last_failure)]]))),
      h("section", { class: "stack" }, h("h2", {}, "Controlled tests"), h("p", { class: "muted" }, tool.verification_expected ? "The real tool runs on built-in sample data. Expected: " + tool.verification_expected : "No controlled test exists for this tool."),
        tool.verifications.length ? table([{ label: "Finished", value: (item) => time(item.finished_at), class: "nowrap" }, { label: "Result", value: (item) => badge(item.outcome) }, { label: "Details", value: (item) => [item.reason, item.finding_titles.length ? h("span", { class: "sub" }, "Found: " + item.finding_titles.join(", ")) : null] },
          { label: "Version", value: (item) => item.version || "—" }, { label: "Ran on", value: (item) => item.runtime || "Not recorded" }, { label: "Took", value: (item) => duration(item.duration_seconds), class: "number" }], tool.verifications, "Controlled tests") : empty("Never tested here", "Run the controlled test to prove that this tool works on this machine."),
        latest && h("details", { class: "table-view" }, h("summary", {}, "Latest test record"), json(latest))),
      h("section", { class: "stack" }, h("h2", {}, "Recent runs"), tool.runs.length ? table([{ label: "Finished", value: (item) => time(item.timestamp), class: "nowrap" }, { label: "Assessment", value: (item) => assessmentLink(item.assessment_id) }, { label: "Result", value: (item) => badge(item.status || "FAILED") },
        { label: "Findings", value: (item) => item.finding_count ?? "—", class: "number" }, { label: "Took", value: (item) => duration(item.duration_seconds), class: "number" }], tool.runs, "Recent runs") : empty("No runs yet", "This tool has not been used in an assessment."))];
  });
  page.root.append(main.node);
  page.live((event) => (!event || event.tool_id === toolId) && main.refresh(), 500);
  return main.refresh();
}
const DEPENDENCY = { INCOMPATIBLE: ["Incompatible", "bad"], INSTALLATION_FAILED: ["Installation failed", "bad"], NOT_INSTALLED: ["Not installed", ""], REQUIRES_CREDENTIALS: ["Needs credentials", ""], REQUIRES_EXTERNAL_SERVICE: ["Needs a service", ""],
  REQUIRES_INPUT: ["Needs input", ""], INSTALLED_BUT_NOT_CONFIGURED: ["Not configured", ""], NOT_VERIFIED: ["Not verified", "warn"], INSTALLED_AND_VERIFIED: ["Installed and verified", "good"] };
const PERMISSION = { run: ["Runs by itself", "good"], ask: ["Asks each time", "info"], consent: ["Needs consent", "info"], acknowledge: ["Asks for each address", "info"], refused: ["Refused", "bad"] };
const permissionBadge = (tool) => tool.permission.standing_approval ? badgeText("Approved in advance", "good") : badgeText(...PERMISSION[tool.permission.answer]);

/** Queue a controlled test. A tool that needs an answer shows the question first. */
async function askForTest(tool) {
  const path = `/api/v1/tools/${encodeURIComponent(tool.tool_id)}/verify`, latest = tool.verifications[0]?.needs || {};
  if (tool.permission.answer === "run" || tool.permission.standing_approval) { await post(path); toast("The test was queued."); return; }
  const consents = latest.consents || [], agree = h("input", { type: "checkbox" }), message = h("div");
  const start = h("button", { class: "button primary", type: "button", onclick: async () => {
    if (!agree.checked) { fill(message, h("p", { class: "notice warn" }, "Tick the box first.")); return; }
    try { await post(path, { approve: true, consents }); toast("The test was queued."); closeDrawer(); }
    catch (error) { fill(message, h("p", { class: "notice bad", role: "alert" }, error.message)); }
  } }, "Run the test once");
  openDrawer("Test " + tool.name, h("p", {}, tool.permission.text), h("p", { class: "muted" }, tool.verification_external ? "The test contacts an outside service." : "The test uses built-in sample data on this machine."),
    consents.length ? h("p", {}, "It sends data to: " + consents.join(", ") + ".") : null, tool.permission.answer === "consent" && !consents.length ? h("p", { class: "muted" }, "If a recipient needs consent, the test is skipped and names it. Start it again to consent.") : null,
    h("label", { class: "check" }, agree, h("span", {}, consents.length ? "I approve this one test and consent to these recipients." : "I approve this one test.")), message, start);
}
const badgeText = (text, tone) => h("span", { class: "badge " + tone }, text);

export function settingsPage(page) {
  const main = region(() => get("/api/v1/settings"), (data) => {
    const missing = data.environment.filter((item) => item.required && !item.present);
    return [h("p", { class: "muted" }, "These settings are read from the server's command line and environment when it starts. They can't be changed here, and secret values are never sent to the browser."),
      h("div", { class: "columns" },
        panel("Assessments", "", facts([["Starting assessments", data.runtime.assessments_enabled ? "Allowed" : "Read-only"], ["Tool time limits", data.runtime.time_limits_enforced ? "Enforced" : "Not enforced"], ["Store tool output as evidence", data.runtime.evidence_capture ? "Yes" : "No"],
          ["Evidence directory", data.runtime.evidence_directory ? h("code", {}, data.runtime.evidence_directory) : "Not configured (--evidence-directory)"], ["Report directory", data.runtime.report_directory ? h("code", {}, data.runtime.report_directory) : "Not configured"], ["Tests that contact external services", data.runtime.external_verification ? "Allowed" : "Not allowed"]])),
        panel("Event log", "", facts([["Stored events", data.events.count.toLocaleString()], ["Keep for", count(data.events.retention_days, "day")], ["Keep at most", data.events.maximum_events.toLocaleString() + " events"]])),
        panel("Planner", "", facts([["Provider", data.planner.provider === "none" ? "None (rule-based)" : data.planner.provider], ["Model", data.planner.model || "—"], ["Problem", data.planner.error || "None"]]))),
      data.policy.rules ? h("section", { class: "stack" }, h("div", {}, h("h2", {}, "Rules"), h("p", { class: "muted" }, "Every tool is offered. What an operation does decides whether it runs by itself, asks, or needs consent. Entries in advance are set when the server starts.")),
        h("div", { class: "columns" }, panel("Allowed in advance", "", facts([["Approvals", data.policy.rules.standing_approvals.join(", ") || "None"], ["Consents", data.policy.rules.standing_consents.join(", ") || "None"], ["Own services", data.policy.rules.own_services.join(", ") || "None"]])),
          panel("Audit records", "Tamper-evident, not tamper-proof.", facts([["Records", data.policy.rules.audit_records ?? "Not available"], ["Checkpoint file", data.policy.rules.checkpoint_file ? h("code", {}, data.policy.rules.checkpoint_file) : "Off (TREATMIND_AUDIT_CHECKPOINT_FILE)"]]),
            data.policy.rules.checkpoint_file && h("p", { class: "muted small" }, "TreatMind uploads nothing. If this file is in a synchronized or network folder, your system may send it on.")))) :
      h("section", { class: "stack" }, h("div", {}, h("h2", {}, "Execution policy"), h("p", { class: "muted" }, "Only allowed operations can run in an assessment. To allow one more, restart with --enable-operation tool.operation.")),
        h("div", { class: "columns" }, panel(`Allowed (${data.policy.enabled_operations.length})`, "", operations(data.policy.enabled_operations)), panel(`Off (${data.policy.disabled_operations.length})`, "", operations(data.policy.disabled_operations)))),
      h("section", { class: "stack" }, h("div", {}, h("h2", {}, "Tool settings"), h("p", { class: "muted" }, `${missing.length} required settings are missing. Tools that need them stay off until they are set. Credentials shorter than 8 characters are not recognized in outgoing requests.`)),
        table([{ label: "Variable", value: (item) => h("code", {}, item.name) }, { label: "Kind", value: (item) => sentence(item.kind) }, { label: "Needed by", value: (item) => item.tools.join(", ") }, { label: "Required", value: (item) => item.required ? "Yes" : "No" },
          { label: "State", value: (item) => item.present ? badgeText("Set", "good") : item.required ? badgeText("Missing", "warn") : badgeText("Default in use", "") }], data.environment, "Tool settings"))];
  });
  page.root.append(main.node);
  return main.refresh();
}
const operations = (items) => h("p", { class: "small" }, items.map((item, index) => [index ? ", " : "", toolLink(item.tool_id, `${item.tool_id}.${item.operation_id}`)]));
