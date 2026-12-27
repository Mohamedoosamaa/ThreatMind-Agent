// One assessment of several targets: its targets, its log and its common results.
import { action, assessmentLink, badge, count, download, elapsed, facts, fill, get, h, panel, post, region, sentence, statusText, table, targetType, tile, time, toast } from "./core.js";
import { severityBars } from "./charts.js";
import { consoleView } from "./console.js";

/** Report buttons. ``path`` is the assessment or the group. */
export function reportButtons(data, path) {
  return h("div", { class: "row" }, ["json", "html", "csv", "pdf"].map((format) => action(format.toUpperCase(), async () => {
    const made = await post(path + "/reports", { format });
    toast("Report created: " + made.file_name);
    await download(path + "/reports/" + format);
  }, { disabled: !data.can_report || format in data.unavailable_formats, title: data.unavailable_formats[format], "aria-label": `Create ${format.toUpperCase()} report` })));
}

const COUNTED = [["successful", "successful", "good"], ["partial", "partly", "warn"], ["failed", "failed", "bad"], ["cancelled", "cancelled", ""], ["skipped", "skipped", "warn"], ["not_approved", "not approved", "warn"], ["unavailable", "not available", ""], ["refused", "not allowed", ""]];
/** "4 of 6 tools" and what happened to the others. */
export const coverageText = (summary) => !summary ? "—" : [`${summary.successful} of ${count(summary.requested, "tool")}`, h("span", { class: "sub" }, COUNTED.slice(1).filter(([name]) => summary[name]).map(([name, word]) => `${summary[name]} ${word}`).join(", ") || (summary.complete ? "Complete" : ""))];
export const coverageBadges = (summary) => h("div", { class: "row" }, COUNTED.filter(([name]) => summary[name]).map(([name, word, tone]) => h("span", { class: "badge " + tone }, `${summary[name]} ${word}`)));

/** Three questions with three answers. They are often mixed up, so each has its own line. */
export function completeness(data) {
  const summary = data.summary, ran = summary ? summary.executed : 0;
  const line = (question, answer, tone, note) => h("li", {}, h("span", { class: "badge " + tone }, answer), h("span", {}, h("strong", {}, question), h("span", { class: "sub muted" }, note)));
  const unfinished = summary ? summary.partial + summary.failed + summary.cancelled : 0;
  return h("ul", { class: "completeness" },
    line("Assessment completed", data.ended ? (data.state === "COMPLETED" ? "Yes" : "No") : "Not yet", data.ended ? (data.state === "COMPLETED" ? "good" : "bad") : "", data.ended ? `It ended as: ${statusText(data.state).toLowerCase()}.` : "It has not ended."),
    line("All tools that ran finished", !data.ended ? "Not yet" : ran && !unfinished ? "Yes" : "No", !data.ended ? "" : ran && !unfinished ? "good" : "bad", ran ? `${count(ran, "tool")} started, ${unfinished ? `and ${unfinished} of them did not finish everything` : ran === 1 ? "and it finished" : "and all of them finished"}.` : "No tool ran."),
    line("Coverage complete", !data.ended ? "Not yet" : summary?.complete ? "Yes" : "No", !data.ended ? "" : summary?.complete ? "good" : "warn",
      !summary ? "Not recorded." : summary.complete ? "Every suitable tool ran and succeeded." : `${summary.successful} of ${count(summary.requested, "suitable tool")} gave a complete result. What is missing is no sign of security.`));
}

export function groupPage(page, id) {
  const path = "/api/v1/assessment-groups/" + encodeURIComponent(id);
  let names = {};
  const console = consoleView(page, path, id, () => names), head = h("div", { class: "stack" });
  const main = region(() => get(path), (data) => {
    page.title(data.name);
    page.actions(data.can_cancel && action("Cancel all targets", async () => { await post(path + "/cancel"); toast("Cancellation requested. Running tools are stopped, waiting targets do not start."); }));
    const ended = data.state !== "RUNNING", done = data.targets.filter((item) => !["WAITING", "RUNNING"].includes(item.state)).length;
    names = Object.fromEntries(data.targets.filter((item) => item.assessment_id).map((item) => [item.assessment_id, `${item.position}. ${item.identifier}`]));
    console.add(Object.keys(names));
    console.update({ ended, running: data.targets.filter((item) => item.running_tool).map((item) => ({ tool: item.running_tool, since: item.running_since, step: item.running_step, label: item.identifier })) });
    fill(head, h("div", { class: "tiles" }, tile("State", badge(data.state)), tile("Targets ended", [done, h("small", {}, ` of ${data.targets.length}`)]), tile("Tools run", data.totals.tools_executed), tile("Findings", data.totals.findings),
      tile("Highest risk", data.highest_risk === null ? "No data" : [Math.round(data.highest_risk), h("small", {}, " of 100")]), tile("Duration", elapsed(data.created_at, data.ended_at))),
      !ended && h("progress", { max: data.targets.length, value: done, "aria-label": "Targets that have ended" }));
    const worst = (counts) => counts ? Object.entries(counts).filter(([, value]) => value).map(([name, value]) => h("span", { class: "severity " + name }, `${value} ${sentence(name).toLowerCase()} `)) : [];
    return [h("section", { class: "stack" }, h("h2", {}, "Targets"), table([
      { label: "Target", value: (item) => [item.assessment_id ? assessmentLink(item.assessment_id, `${item.position}. ${item.identifier}`) : `${item.position}. ${item.identifier}`, h("span", { class: "sub" }, targetType(item.target_type), ", scope ", item.scope.join(", ")), item.reason && h("span", { class: "sub" }, item.reason)] },
      { label: "Result", value: (item) => badge(item.state) }, { label: "Tools", value: (item) => item.steps_total ? `${item.steps_finished} of ${item.steps_total}` : "—", class: "nowrap" },
      { label: "Findings", value: (item) => item.assessment_id ? [item.findings, h("span", { class: "sub" }, worst(item.severity_counts))] : "—" }, { label: "Risk", value: (item) => item.risk_score === null ? "—" : Math.round(item.risk_score), class: "number" },
      { label: "Coverage", value: (item) => coverageText(item.coverage) }], data.targets, "Targets")),
      h("div", { class: "columns" },
        panel("How complete is this?", "", completeness({ ended, state: data.state, summary: data.coverage })),
        panel("Findings of all targets", "", data.totals.findings ? severityBars(data.severity_counts) : h("p", { class: "muted" }, ended ? "The tools that ran reported no findings." : "No findings so far.")),
        panel("Report on all targets", data.can_report ? "It contains the summary and every target in full. A report on one target alone is on its own page." : data.report_reason, reportButtons(data, path), Object.values(data.unavailable_formats).map((text) => h("p", { class: "muted small", style: { marginTop: ".5rem" } }, text)))),
      panel("Request", "", facts([["Objective", data.objective], ["At the same time", count(data.concurrency, "target")], ["Started", time(data.created_at)], ["Ended", time(data.ended_at)], ["Evidence", count(data.totals.evidence, "record")], ["Identifier", h("code", {}, data.group_id)]]))];
  });
  page.root.append(head, console.node, main.node);
  page.live((event) => (!event || (event.assessment_id && event.assessment_id in names) || event.event_type.startsWith("group.") || event.event_type === "assessment.created") && main.refresh(), 800);
  return Promise.all([main.refresh(), console.read()]);
}

export const groupLink = (item) => h("a", { href: "#/assessments/" + encodeURIComponent(item.group_id) }, item.name);
export function groupTable(items) {
  return table([{ label: "Assessment", value: (item) => [groupLink(item), h("span", { class: "sub" }, item.targets.slice(0, 4).map((target) => target.identifier).join(", ") + (item.targets.length > 4 ? ` and ${item.targets.length - 4} more` : ""))] },
    { label: "State", value: (item) => badge(item.state) }, { label: "Targets", value: (item) => item.targets.length, class: "number" }, { label: "Findings", value: (item) => item.totals.findings, class: "number" },
    { label: "Highest risk", value: (item) => item.highest_risk === null ? "—" : Math.round(item.highest_risk), class: "number" }, { label: "Started", value: (item) => time(item.created_at), class: "nowrap" }], items, "Assessments of several targets");
}
