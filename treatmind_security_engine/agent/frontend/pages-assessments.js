// Assessment list, the form that starts one, and assessment details.
import { action, append, badge, bytes, count, download, duration, empty, facts, fill, get, h, panel, pager, post, problem, query, region, search, select, sentence, severity, shortId, table, targetType, tile, time, toast, toolLink } from "./core.js";
import { severityBars } from "./charts.js";
import { assessmentTable } from "./pages-overview.js";
import { openFinding, openEvidence } from "./pages-results.js";
import { previewView } from "./preview.js";

/** Settings that make some tools do more than usual. All of them lead to a question in the preview. */
function optionFields(type) {
  const checkbox = (label, note) => { const input = h("input", { type: "checkbox" }); return [h("label", { class: "check" }, input, h("span", {}, label, note && h("small", { class: "muted", style: { display: "block" } }, note))), input]; };
  if (type === "web") {
    const [redirects, follow] = checkbox("Follow redirects", "Up to 5, only to the same scheme, host and port.");
    const [isolated, environment] = checkbox("The target is an isolated test environment", "Needed before a page's code may change data.");
    let code = "off";
    const pageCode = select("Page code in the browser check", [["off", "Off"], ["read", "On, only GET and HEAD to the same address"], ["change", "On, also POST, PUT, PATCH and DELETE"]], (value) => { code = value; }, code);
    return { node: [redirects, pageCode.node, isolated], values: () => (follow.checked || code !== "off" ? { web: { follow_redirects: follow.checked, page_code: code, isolated_test_environment: environment.checked } } : null) };
  }
  if (["network", "ip", "linux", "windows"].includes(type)) {
    let profile = "";
    const field = select("Nmap scan", [["", "Default"], ["discovery", "Find hosts only"], ["connect", "Common ports, without version detection"], ["safe", "Common ports with version detection"], ["full_safe", "All ports with version detection"]], (value) => { profile = value; }, "");
    return { node: [field.node], values: () => (profile ? { nmap: { profile } } : null) };
  }
  return null;
}

export function assessmentsPage(page) {
  const filters = { state: "", target_type: "", search: "", offset: 0, ...page.query };
  const main = region(() => get("/api/v1/assessments" + query({ ...filters, limit: 25 })), (data) => data.items.length
    ? [assessmentTable(data.items), pager(data, (offset) => { filters.offset = offset; main.refresh(); })]
    : filters.state || filters.target_type || filters.search ? empty("No assessments match", "Change or clear the filters.")
      : empty("No assessments yet", "Choose a target you are authorized to assess.", h("a", { class: "button primary", href: "#/assessments/new" }, "New assessment")));
  const set = (name) => (value) => { filters[name] = value; filters.offset = 0; main.refresh(); };
  const controls = h("div", { class: "filters" }, search("Search", "Target or assessment ID", set("search"), filters.search).node,
    select("State", [["", "All"], ...["RUNNING", "COMPLETED", "FAILED", "CANCELLED", "READY"].map((item) => [item, sentence(item)])], set("state"), filters.state).node);
  get("/api/v1/target-types").then((data) => controls.append(select("Target type", [["", "All"], ...data.items.map((item) => [item.target_type, item.label])], set("target_type"), filters.target_type).node)).catch(() => {});
  page.actions(h("a", { class: "button primary", href: "#/assessments/new" }, "New assessment"));
  page.root.append(controls, main.node);
  page.live((event) => (!event || /^(assessment|tool|finding)\./.test(event.event_type)) && main.refresh(), 1500);
  return main.refresh();
}

export async function newAssessmentPage(page) {
  let types, files;
  try { [types, files] = await Promise.all([get("/api/v1/target-types"), get("/api/v1/evidence-files")]); }
  catch (error) { page.root.append(problem(error)); return; }
  const available = types.items.filter((item) => item.available), blocked = types.items.filter((item) => !item.available);
  if (!available.length) { page.root.append(empty("Assessments can't be started here", blocked[0]?.reason || "")); return; }
  const start = available.find((item) => item.target_type === page.query.type) || available[0];
  const dynamic = h("div", { class: "form" }), message = h("div");
  let current, identifier, scope, options;
  const type = select("Target type", available.map((item) => [item.target_type, item.label]), (value) => draw(available.find((item) => item.target_type === value)), start.target_type);
  function draw(item) {
    current = item;
    if (item.evidence_file) {
      const choices = files.items.filter((file) => file.directory === (item.target_type === "directory") && (item.target_type !== "pcap" || /\.(pcap|pcapng|cap)$/i.test(file.path)));
      identifier = h("select", { id: "identifier", required: true }, choices.map((file) => h("option", { value: file.path }, file.path + (file.size === null ? "" : ` (${bytes(file.size)})`))));
      fill(dynamic, h("div", { class: "field" }, h("label", { for: "identifier" }, item.target_type === "directory" ? "Directory" : "File"), identifier,
        h("small", {}, choices.length ? "From the server's evidence directory. The file is read and never executed." : "The evidence directory holds nothing of this type.", files.truncated ? " Only the first 500 entries are listed." : "")));
      scope = null;
    } else {
      identifier = h("input", { type: "text", id: "identifier", required: true, maxlength: "2048", placeholder: item.identifier_example, autocomplete: "off", spellcheck: "false" });
      scope = h("textarea", { id: "scope", required: true, placeholder: item.scope_example, spellcheck: "false" });
      if (item.target_type === "host") { identifier.value = "localhost"; scope.value = "localhost"; }
      fill(dynamic, h("div", { class: "field" }, h("label", { for: "identifier" }, "Target"), identifier), h("div", { class: "field" }, h("label", { for: "scope" }, "Authorized scope"), scope, h("small", {}, "One entry per line. A target outside this scope is refused.")));
    }
    options = types.preview_available ? optionFields(item.target_type) : null;
    if (options) append(dynamic, h("details", { class: "table-view" }, h("summary", {}, "Options"), h("div", { class: "stack" }, options.node)));
    append(dynamic, h("p", { class: "muted small" }, `Ready tools for this target: ${item.ready_tools.join(", ")}.`));
  }
  draw(start);
  const objective = h("textarea", { id: "objective", required: true, maxlength: "2000", placeholder: "For example: check this sign-in log for attacks" });
  const confirm = h("input", { type: "checkbox", id: "confirm", required: true }), submit = h("button", { class: "button primary", type: "submit" }, types.preview_available ? "Show what will run" : "Start assessment");
  const shown = h("div", { class: "form preview" });
  const begin = (result) => { location.hash = "#/assessments/" + encodeURIComponent(result.assessment_id); };
  // A changed form empties the preview, because its answers belong to exactly what was shown.
  async function showPreview(request) {
    const view = previewView(await post("/api/v1/assessments/preview", request)), failure = h("div");
    const start = h("button", { class: "button primary", type: "button", onclick: async () => {
      start.disabled = true;
      fill(failure);
      try { begin(await post("/api/v1/assessments", { ...request, ...view.answers() })); }
      catch (error) { fill(failure, problem(error)); start.disabled = false; }
    } }, "Start assessment");
    fill(shown, view.node, failure, h("div", { class: "row" }, start));
    shown.scrollIntoView({ block: "start" });
  }
  page.root.append(h("form", { class: "form", onsubmit: async (event) => {
    event.preventDefault();
    submit.disabled = true;
    fill(message);
    try {
      const target = identifier.value.trim();
      const request = { target_type: current.target_type, identifier: target, objective: objective.value.trim(),
        authorized_scope: scope ? scope.value.split("\n").map((line) => line.trim()).filter(Boolean) : [target] };
      const chosen = options?.values();
      if (chosen) request.options = chosen;
      if (types.preview_available) { await showPreview(request); submit.disabled = false; return; }
      begin(await post("/api/v1/assessments", request));
    } catch (error) { fill(message, problem(error)); submit.disabled = false; }
  }, oninput: () => shown.childElementCount && fill(shown) }, type.node, dynamic, h("div", { class: "field" }, h("label", { for: "objective" }, "Objective"), objective),
  h("label", { class: "check" }, confirm, h("span", {}, "I am authorized to assess this target.")), message, h("div", { class: "row" }, submit, h("a", { class: "button quiet", href: "#/assessments" }, "Cancel"))),
  shown,
  blocked.length ? h("details", { class: "table-view" }, h("summary", {}, `Target types that are not available (${blocked.length})`), h("table", {}, h("tbody", {}, blocked.map((item) => h("tr", {}, h("th", { scope: "row" }, item.label), h("td", {}, item.reason)))))) : "");
}

export function assessmentPage(page, id, renderTimeline) {
  const encoded = encodeURIComponent(id), path = "/api/v1/assessments/" + encoded;
  const main = region(() => Promise.all([get(path), get("/api/v1/findings?limit=100&assessment_id=" + encoded), get("/api/v1/evidence?limit=100&assessment_id=" + encoded)]), ([data, findings, evidence]) => {
    page.title(data.target_label || "Assessment " + shortId(id));
    const report = (format) => action(format.toUpperCase(), async () => {
      const made = await post(path + "/reports", { format });
      toast("Report created: " + made.file_name);
      await download(path + "/reports/" + format);
    }, { disabled: !data.can_report || format in data.unavailable_formats, title: data.unavailable_formats[format], "aria-label": `Create ${format.toUpperCase()} report` });
    page.actions(data.can_cancel && action("Cancel assessment", async () => { await post(path + "/cancel"); toast("Cancellation requested. The tool that is running now finishes first."); }));
    const unanswered = data.decisions.filter((item) => ["approval_required", "consent_required", "acknowledgement_required", "audit_missing"].includes(item.reason_code));
    const missed = (data.coverage?.items || []).filter((item) => item.status !== "PLANNED" || (item.execution && item.execution !== "COMPLETED"));
    return [
      data.failure_message && h("div", { class: "notice bad" }, h("strong", {}, "The assessment failed. "), data.failure_message, " The steps below show where it stopped."),
      h("div", { class: "tiles" }, tile("State", badge(data.state)), tile("Steps", data.steps_total ? [data.steps_finished, h("small", {}, ` of ${data.steps_total}`)] : "—"), tile("Findings", data.finding_count), tile("Highest risk", data.risk_score === null ? "No data" : [Math.round(data.risk_score), h("small", {}, " of 100")]), tile("Evidence", count(data.evidence_count, "record")),
        tile("Duration", data.started_at ? duration((new Date(data.ended_at || Date.now()) - new Date(data.started_at)) / 1000) : "—")),
      unanswered.length > 0 && h("div", { class: "notice warn" }, `${count(unanswered.length, "tool")} left out, because nobody approved or consented: ${unanswered.map((item) => item.tool_id).join(", ")}. This assessment does not cover them.`),
      data.state === "CANCELLING" && h("div", { class: "notice warn" }, "Cancelling. The tool that is running now finishes first, then the assessment stops."),
      data.state === "RUNNING" && h("progress", { max: data.steps_total || 1, value: data.steps_finished, "aria-label": "Assessment progress" }),
      h("div", { class: "columns" },
        panel("Request", "", facts([["Target", data.target_label || "Not recorded"], ["Type", targetType(data.target_type)], ["Authorized scope", data.scope ? data.scope.join(", ") : "Not recorded"], ["Objective", data.objective || "Not recorded"], ["Planned by", data.planning ? (data.planning.provider_assisted ? "AI provider" : "Rules") : "—"], ["Created", time(data.created_at)], ["Finished", time(data.ended_at)], ["Identifier", h("code", {}, data.assessment_id)]])),
        panel("Findings by severity", "", data.finding_count ? severityBars(data.severity_counts) : h("p", { class: "muted" }, data.state === "COMPLETED" ? "The tools that ran reported no findings." : "No findings so far.")),
        panel("Report", data.can_report ? "Create a report and download it." : data.report_reason, h("div", { class: "row" }, ["json", "html", "csv", "pdf"].map(report)), Object.values(data.unavailable_formats).map((text) => h("p", { class: "muted small", style: { marginTop: ".5rem" } }, text)))),
      h("section", { class: "stack" }, h("h2", {}, "Steps"), data.steps.length ? table([{ label: "Tool", value: (item) => [toolLink(item.tool_id), h("span", { class: "sub" }, sentence(item.operation_id))] }, { label: "Result", value: (item) => badge(item.status || (["COMPLETED", "FAILED", "CANCELLED"].includes(data.state) ? "NOT_RUN" : "PENDING")) },
        { label: "Findings", value: (item) => item.finding_count ?? "—", class: "number" }, { label: "Took", value: (item) => item.timed_out ? "Time limit reached" : duration(item.duration_seconds), class: "number" }, { label: "Finished", value: (item) => time(item.finished_at), class: "nowrap" }], data.steps, "Steps") : empty("No steps", "The planner found no tool that is ready, allowed and suitable for this target.")),
      h("section", { class: "stack" }, h("h2", {}, "Findings"), findings.items.length ? table([{ label: "Finding", value: (item) => h("button", { class: "link-button", type: "button", onclick: () => openFinding(item) }, item.title) }, { label: "Severity", value: (item) => severity(item.severity) }, { label: "Tool", value: (item) => toolLink(item.tool_id) }], findings.items, "Findings")
        : data.finding_count ? empty("Details were not stored", "These findings come from an earlier version, which kept only their number and severity.") : empty("No findings", "")),
      h("section", { class: "stack" }, h("h2", {}, "Evidence"), evidence.items.length ? table([{ label: "Record", value: (item) => h("button", { class: "link-button", type: "button", onclick: () => openEvidence(item.evidence_id) }, "Output of " + item.tool_id) }, { label: "Size", value: (item) => bytes(item.byte_size), class: "number" }, { label: "SHA-256", value: (item) => h("code", { title: item.sha256 }, item.sha256.slice(7, 23) + "…") }, { label: "Stored", value: (item) => time(item.created_at), class: "nowrap" }], evidence.items, "Evidence") : empty("No evidence stored", "")),
      h("details", { class: "table-view" }, h("summary", {}, `Planner decisions (${data.decisions.length})`), table([{ label: "Tool", value: (item) => toolLink(item.tool_id) }, { label: "Decision", value: (item) => item.selected ? "Included" : "Left out" }, { label: "Reason", value: (item) => sentence(item.reason_code) }], data.decisions, "Planner decisions")),
      missed.length ? h("details", { class: "table-view" }, h("summary", {}, `Not covered (${missed.length})`), table([{ label: "Tool", value: (item) => toolLink(item.tool_id) }, { label: "Reason", value: (item) => item.execution && item.execution !== "COMPLETED" ? sentence(item.execution) : sentence(item.reason_code) }, { label: "Substitute", value: (item) => item.replaced_by_tool_id || "—" }], missed, "Not covered")) : null];
  });
  const timeline = region(() => renderTimeline(id), (node) => node);
  page.root.append(main.node, timeline.node);
  page.live((event) => (!event || event.assessment_id === id) && Promise.all([main.refresh(), timeline.refresh()]), 600);
  return Promise.all([main.refresh(), timeline.refresh()]);
}
