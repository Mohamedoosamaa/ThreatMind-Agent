// Assessment list, the form that starts one, and assessment details.
import { action, badge, bytes, count, duration, elapsed, empty, facts, fill, get, h, panel, pager, post, problem, query, region, search, select, sentence, severity, shortId, table, targetType, tile, time, toast, toolLink } from "./core.js";
import { severityBars } from "./charts.js";
import { assessmentTable } from "./pages-overview.js";
import { confidence, openFinding, openEvidence } from "./pages-results.js";
import { consoleView } from "./console.js";
import { completeness, coverageBadges, groupLink, groupTable, reportButtons } from "./pages-groups.js";
import { targetList } from "./target-form.js";
import { previewView } from "./preview.js";

export function assessmentsPage(page) {
  const filters = { state: "", target_type: "", search: "", offset: 0, ...page.query };
  const main = region(() => get("/api/v1/assessments" + query({ ...filters, limit: 25 })), (data) => data.items.length
    ? [assessmentTable(data.items), pager(data, (offset) => { filters.offset = offset; main.refresh(); })]
    : filters.state || filters.target_type || filters.search ? empty("No assessments match", "Change or clear the filters.")
      : empty("No assessments yet", "Choose a target you are authorized to assess.", h("a", { class: "button primary", href: "#/assessments/new" }, "New assessment")));
  const set = (name) => (value) => { filters[name] = value; filters.offset = 0; main.refresh(); groups.refresh(); };
  const controls = h("div", { class: "filters" }, search("Search", "Target or assessment ID", set("search"), filters.search).node,
    select("State", [["", "All"], ...["RUNNING", "COMPLETED", "FAILED", "CANCELLED", "READY"].map((item) => [item, sentence(item)])], set("state"), filters.state).node);
  get("/api/v1/target-types").then((data) => controls.append(select("Target type", [["", "All"], ...data.items.map((item) => [item.target_type, item.label])], set("target_type"), filters.target_type).node)).catch(() => {});
  page.actions(h("a", { class: "button primary", href: "#/assessments/new" }, "New assessment"));
  const groups = region(() => get("/api/v1/assessment-groups" + query({ search: filters.search, limit: 10 })), (data) => data.items.length && !filters.state && !filters.target_type
    ? [h("h2", {}, "Several targets"), groupTable(data.items), h("h2", {}, "Every target")] : []);
  page.root.append(controls, groups.node, main.node);
  page.live((event) => (!event || /^(assessment|tool|finding|group)\./.test(event.event_type)) && Promise.all([main.refresh(), groups.refresh()]), 1500);
  return Promise.all([groups.refresh(), main.refresh()]);
}

export async function newAssessmentPage(page) {
  let types, files;
  try { [types, files] = await Promise.all([get("/api/v1/target-types"), get("/api/v1/evidence-files")]); }
  catch (error) { page.root.append(problem(error)); return; }
  const available = types.items.filter((item) => item.available), blocked = types.items.filter((item) => !item.available);
  if (!available.length) { page.root.append(empty("Assessments can't be started here", blocked[0]?.reason || "")); return; }
  const start = available.find((item) => item.target_type === page.query.type) || available[0];
  const confirm = h("input", { type: "checkbox", id: "confirm", required: true }), message = h("div"), shown = h("div", { class: "form preview" });
  const name = h("input", { type: "text", id: "name", maxlength: "120", placeholder: "For example: office network, December" });
  const together = h("select", { id: "concurrency" }, [1, 2, 3, 4].map((value) => h("option", { value: String(value) }, value === 1 ? "One after the other (recommended)" : `Up to ${value} at the same time`)));
  const common = h("div", { class: "pair", hidden: true }, h("label", { class: "field" }, h("span", {}, "Name (optional)"), name), h("label", { class: "field" }, h("span", {}, "How many targets at once"), together));
  const authorized = h("span");
  const list = targetList(start.target_type, types.items, files, types.preview_available, (number) => {
    common.hidden = number < 2;
    authorized.textContent = number < 2 ? "I am authorized to assess this target." : `I am authorized to assess all ${number} targets.`;
    confirm.checked = false;
    fill(shown);
  });
  const objective = h("textarea", { id: "objective", required: true, maxlength: "2000", placeholder: "For example: check this sign-in log for attacks" });
  const submit = h("button", { class: "button primary", type: "submit" }, types.preview_available ? "Show what will run" : "Start assessment");
  const begin = (result) => { location.hash = "#/assessments/" + encodeURIComponent(result.group_id || result.assessment_id); };

  // A changed form empties the preview, because its answers belong to exactly what was shown.
  async function showPreview(request) {
    const data = await post("/api/v1/assessments/preview", request), failure = h("div"), summary = h("p", { class: "muted", role: "status" });
    const several = Boolean(request.targets), shownTargets = several ? data.targets : [{ position: 1, valid: true, preview: data }];
    let views = [];
    const update = () => { if (several && views.length) summary.textContent = `${count(views.reduce((sum, view) => sum + view.chosen().length, 0), "tool")} will run against ${count(views.length, "target")}, ${data.concurrency === 1 ? "one target after the other" : `up to ${data.concurrency} targets at the same time`}.`; };
    views = shownTargets.filter((item) => item.valid).map((item) => previewView(item.preview, several ? `Preview of target ${item.position}` : "Preview", update));
    const wrong = shownTargets.filter((item) => !item.valid);
    const start = h("button", { class: "button primary", type: "button", disabled: wrong.length > 0, onclick: async () => {
      start.disabled = true;
      fill(failure);
      try {
        begin(await post("/api/v1/assessments", several ? { ...request, targets: request.targets.map((item, index) => ({ ...item, ...views[index].answers() })) } : { ...request, ...views[0].answers() }));
      } catch (error) { fill(failure, problem(error)); start.disabled = false; }
    } }, "Start assessment");
    let next = 0;
    fill(shown, h("h2", {}, "What will run"), several ? shownTargets.map((item) => h("article", { class: "target-card" }, h("div", {}, h("h3", {}, `${item.position}. ${item.identifier}`), h("p", { class: "muted small" }, targetType(item.target_type), item.valid ? `, scope ${item.preview.target.authorized_scope.join(", ")}` : "")),
      item.valid ? views[next++].node : h("div", { class: "notice bad" }, `This target can't be used: ${item.error}`))) : views[0].node,
    several && views.some((view) => view.asks) && h("p", { class: "muted small" }, "Approvals end after 15 minutes. A target that is still waiting then does not start, and the result says so."), summary, wrong.length ? h("p", {}, "Correct or remove the marked targets first.") : null, failure, h("div", { class: "row" }, start));
    update();
    shown.scrollIntoView({ block: "start" });
  }
  page.root.append(h("form", { class: "form", onsubmit: async (event) => {
    event.preventDefault();
    submit.disabled = true;
    fill(message);
    try {
      const targets = list.read(), goal = objective.value.trim();
      const request = targets.length === 1 ? { ...targets[0], objective: goal } : { ...(name.value.trim() ? { name: name.value.trim() } : {}), objective: goal, concurrency: Number(together.value), targets };
      if (types.preview_available) { await showPreview(request); submit.disabled = false; return; }
      begin(await post("/api/v1/assessments", request));
    } catch (error) { fill(message, problem(error)); submit.disabled = false; }
  }, oninput: () => shown.childElementCount && fill(shown) }, list.node, common, h("div", { class: "field" }, h("label", { for: "objective" }, "Objective"), objective),
  h("label", { class: "check" }, confirm, authorized), message, h("div", { class: "row" }, submit, h("a", { class: "button quiet", href: "#/assessments" }, "Cancel"))),
  shown,
  blocked.length ? h("details", { class: "table-view" }, h("summary", {}, `Target types that are not available (${blocked.length})`), h("table", {}, h("tbody", {}, blocked.map((item) => h("tr", {}, h("th", { scope: "row" }, item.label), h("td", {}, item.reason)))))) : "");
}

export function assessmentPage(page, id, renderTimeline) {
  const encoded = encodeURIComponent(id), path = "/api/v1/assessments/" + encoded;
  const head = h("div", { class: "stack" }), log = consoleView(page, path, id);
  const main = region(() => Promise.all([get(path), get("/api/v1/findings?limit=100&assessment_id=" + encoded), get("/api/v1/evidence?limit=100&assessment_id=" + encoded)]), ([data, findings, evidence]) => {
    page.title(data.target_label || "Assessment " + shortId(id));
    page.actions(data.can_cancel && action("Cancel assessment", async () => { await post(path + "/cancel"); toast("Cancellation requested. The running tool is being stopped."); }));
    const unanswered = data.decisions.filter((item) => ["approval_required", "consent_required", "acknowledgement_required", "audit_missing"].includes(item.reason_code));
    const summary = data.coverage?.summary, ended = !["CREATED", "VALIDATING", "PLANNING", "READY", "RUNNING", "CANCELLING"].includes(data.state);
    const order = ["failed", "partial", "cancelled", "not_approved", "skipped", "unavailable", "refused", "successful"];
    const covered = [...(data.coverage?.items || [])].sort((a, b) => order.indexOf(a.category) - order.indexOf(b.category));
    log.update({ ended, running: data.steps.filter((item) => item.status === "RUNNING" && !ended).map((item) => ({ tool: item.tool_id, since: item.started_at, step: item.step_id })) });
    fill(head,
      data.group && h("p", { class: "muted" }, `Target ${data.group.position} of `, groupLink(data.group)),
      data.failure_message && h("div", { class: "notice bad" }, h("strong", {}, "The assessment failed. "), data.failure_message, summary?.successful ? " What the other tools found is kept." : ""),
      h("div", { class: "tiles" }, tile("State", badge(data.state)), tile("Steps", data.steps_total ? [data.steps_finished, h("small", {}, ` of ${data.steps_total}`)] : "—"), tile("Findings", data.finding_count), tile("Highest risk", data.risk_score === null ? "No data" : [Math.round(data.risk_score), h("small", {}, " of 100")]), tile("Evidence", count(data.evidence_count, "record")),
        tile("Duration", data.started_at ? elapsed(data.started_at, data.ended_at) : "—")),
      unanswered.length > 0 && h("div", { class: "notice warn" }, `${count(unanswered.length, "tool")} left out, because nobody approved or consented: ${unanswered.map((item) => item.tool_id).join(", ")}. This assessment does not cover them.`),
      data.state === "CANCELLING" && h("div", { class: "notice warn" }, "Cancelling. The running tool and its programs are being stopped."),
      data.state === "RUNNING" && h("progress", { max: data.steps_total || 1, value: data.steps_finished, "aria-label": "Assessment progress" }));
    return [
      h("div", { class: "columns two" },
        panel("How complete is this?", "", completeness({ ended, state: data.state, summary })),
        panel("Request", "", facts([["Target", data.target_label || "Not recorded"], ["Type", targetType(data.target_type)], ["Authorized scope", data.scope ? data.scope.join(", ") : "Not recorded"], ["Objective", data.objective || "Not recorded"], ["Planned by", data.planning ? (data.planning.provider_assisted ? "AI provider" : "Rules") : "—"], ["Created", time(data.created_at)], ["Finished", time(data.ended_at)], ["Identifier", h("code", {}, data.assessment_id)]])),
        panel("Findings by severity", "", data.finding_count ? severityBars(data.severity_counts) : h("p", { class: "muted" }, data.state === "COMPLETED" ? "The tools that ran reported no findings." : "No findings so far.")),
        panel("Report", data.can_report ? "Create a report and download it." : data.report_reason, reportButtons(data, path), Object.values(data.unavailable_formats).map((text) => h("p", { class: "muted small", style: { marginTop: ".5rem" } }, text)))),
      h("section", { class: "stack" }, h("h2", {}, "Steps"), data.steps.length ? table([{ label: "Tool", value: (item) => [toolLink(item.tool_id), h("span", { class: "sub" }, sentence(item.operation_id))] }, { label: "Result", value: (item) => [badge(item.incomplete ? "partial" : item.status || (ended ? "NOT_RUN" : "PENDING")), (item.limit_text || item.message) && h("span", { class: "sub" }, [item.message, item.limit_text].filter(Boolean).join(" "))] },
        { label: "Findings", value: (item) => item.finding_count ?? "—", class: "number" }, { label: "Took", value: (item) => duration(item.duration_seconds), class: "number" }, { label: "Finished", value: (item) => time(item.finished_at), class: "nowrap" }], data.steps, "Steps") : empty("No steps", "The planner found no tool that is ready, allowed and suitable for this target.")),
      h("section", { class: "stack" }, h("h2", {}, "Findings"), findings.items.length ? table([{ label: "Finding", value: (item) => h("button", { class: "link-button", type: "button", onclick: () => openFinding(item) }, item.title) }, { label: "Severity", value: (item) => severity(item.severity) }, { label: "Kind", value: (item) => item.kind ? badge(item.kind) : "—" }, { label: "CVE", value: (item) => item.cve || "—", class: "nowrap" }, { label: "Confidence", value: (item) => confidence(item), class: "number" }, { label: "Tool", value: (item) => toolLink(item.tool_id) }], findings.items, "Findings")
        : data.finding_count ? empty("Details were not stored", "These findings come from an earlier version, which kept only their number and severity.") : empty("No findings", "")),
      covered.length ? h("section", { class: "stack" }, h("h2", {}, "Coverage"), summary && coverageBadges(summary), table([{ label: "Tool", value: (item) => [toolLink(item.tool_id), h("span", { class: "sub" }, sentence(item.operation_id))] }, { label: "Coverage", value: (item) => item.category ? badge(item.category) : "Not ended" },
        { label: "Reason", value: (item) => [item.explanation || (item.category === "successful" ? "It ran and did everything it was meant to." : sentence(item.reason_code)), item.replaced_by_tool_id && h("span", { class: "sub" }, `${item.replaced_by_tool_id} ran in its place.`)] }], covered, "Coverage")) : null,
      h("section", { class: "stack" }, h("h2", {}, "Evidence"), evidence.items.length ? table([{ label: "Record", value: (item) => h("button", { class: "link-button", type: "button", onclick: () => openEvidence(item.evidence_id) }, "Output of " + item.tool_id) }, { label: "Size", value: (item) => bytes(item.byte_size), class: "number" }, { label: "SHA-256", value: (item) => h("code", { title: item.sha256 }, item.sha256.slice(7, 23) + "…") }, { label: "Stored", value: (item) => time(item.created_at), class: "nowrap" }], evidence.items, "Evidence") : empty("No evidence stored", "")),
      h("details", { class: "table-view" }, h("summary", {}, `Planner decisions (${data.decisions.length})`), table([{ label: "Tool", value: (item) => toolLink(item.tool_id) }, { label: "Decision", value: (item) => item.selected ? "Included" : "Left out" }, { label: "Reason", value: (item) => sentence(item.reason_code) }], data.decisions, "Planner decisions"))];
  });
  const timeline = region(() => renderTimeline(id), (node) => node);
  page.root.append(head, log.node, main.node, timeline.node);
  page.live((event) => (!event || event.assessment_id === id) && Promise.all([main.refresh(), timeline.refresh()]), 600);
  return Promise.all([main.refresh(), log.read(), timeline.refresh()]);
}
