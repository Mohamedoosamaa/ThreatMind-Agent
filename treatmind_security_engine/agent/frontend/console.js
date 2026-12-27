// The execution log of an assessment or of a group: real commands and real output, as the server recorded them.
// It only shows lines. There is no field for commands, and the server has no endpoint that would accept one.
import { action, append, count, download, duration, fill, get, h, select, toast } from "./core.js";
import { onConsole } from "./live.js";

const KINDS = { info: "INFO", success: "SUCCESS", warning: "WARNING", error: "ERROR", command: "COMMAND", output: "OUTPUT" };
const SHOWN = { all: Object.keys(KINDS), steps: ["info", "success", "warning", "error", "command"], problems: ["warning", "error"], commands: ["command", "output"] };
const MAXIMUM_ROWS = 4000, PROGRESS = /About (\d+(?:\.\d+)?)% done/;

/**
 * path: "/api/v1/assessments/<id>" or "/api/v1/assessment-groups/<id>". ``names`` gives the label of each assessment of a group.
 * ``update(state)``: {running: [{tool, since, limit, label}], ended} from the assessment itself, so progress never comes from a guess.
 */
export function consoleView(page, path, id, names = () => ({})) {
  let after = 0, reading = false, again = false, follow = true, unseen = 0, filter = "all", block = null, state = { running: [], ended: false };
  const ids = new Set([id]), labeled = new Set(), progress = new Map();
  const lines = h("ol", { class: "console-lines" }), view = h("div", { class: "console-view", tabindex: "0", role: "log", "aria-live": "off", "aria-label": "Execution log" }, lines);
  const several = path.includes("/assessment-groups/");
  const status = h("p", { class: "console-status", role: "status" }), now = h("div", { class: "console-now" });
  const pause = h("button", { class: "button", type: "button", onclick: () => setFollow(!follow) });
  const larger = h("button", { class: "button", type: "button", "aria-pressed": "false", onclick: () => {
    const on = node.classList.toggle("large");
    larger.setAttribute("aria-pressed", String(on));
    larger.textContent = on ? "Smaller" : "Larger";
    toEnd();
  } }, "Larger");
  const toEnd = () => { if (follow) view.scrollTop = view.scrollHeight; };

  function setFollow(value) {
    follow = value;
    if (follow) unseen = 0;
    pause.textContent = follow ? "Pause scrolling" : unseen ? `Resume (${count(unseen, "new line")})` : "Resume scrolling";
    toEnd();
  }
  // Scrolling up by hand pauses, returning to the end resumes.
  view.addEventListener("scroll", () => {
    const atEnd = view.scrollHeight - view.scrollTop - view.clientHeight < 24;
    if (atEnd !== follow) setFollow(atEnd);
  });

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast("Command copied."); } catch { toast("The browser did not allow copying. Select the text instead.", "bad"); }
  }
  const where = (item) => [item.tool_id, names()[item.assessment_id]].filter(Boolean).join(" · ");

  function row(item) {
    const text = h("span", { class: "console-text" }, item.kind === "command" ? "$ " + item.text : item.text);
    const node = h("li", { class: "console-line " + item.kind, "data-kind": item.kind, "data-assessment": item.assessment_id }, h("time", { datetime: item.timestamp, title: new Date(item.timestamp).toLocaleString() }, new Date(item.timestamp).toLocaleTimeString([], { hour12: false })),
      h("span", { class: "console-kind" }, KINDS[item.kind] || item.kind), h("span", { class: "console-where", title: item.tool_id || "" }, where(item)), text);
    if (item.kind === "command") {
      block = { step: item.step_id, output: 0, rows: [] };
      const own = block, toggle = h("button", { class: "link-button", type: "button", hidden: true, "aria-expanded": "true", onclick: () => {
        const open = toggle.getAttribute("aria-expanded") !== "true";
        toggle.setAttribute("aria-expanded", String(open));
        own.closed = !open;
        own.rows.forEach((entry) => { entry.classList.toggle("folded", !open); });
        own.label();
      } });
      own.label = () => { toggle.hidden = !own.output; toggle.textContent = own.closed ? `Show ${count(own.output, "line")} of output` : "Hide output"; };
      text.append(h("span", { class: "console-actions" }, h("button", { class: "link-button", type: "button", onclick: () => copy(item.text) }, "Copy command"), toggle));
    } else if (item.kind === "output" && block?.step === item.step_id) {
      block.rows.push(node);
      block.output++;
      if (block.closed) node.classList.add("folded");
      block.label();
    }
    node.hidden = !SHOWN[filter].includes(item.kind);
    return node;
  }

  async function read() {
    if (reading) { again = true; return; }
    reading = true;
    try {
      do {
        again = false;
        const data = await get(`${path}/console?after=${after}&limit=1000`);
        after = data.next_after;
        for (const item of data.items) {
          ids.add(item.assessment_id);
          const found = item.kind === "output" && item.text.match(PROGRESS);
          if (found) progress.set(item.step_id, found[1]);
        }
        const added = data.items.map(row);
        lines.append(...added);
        while (lines.childElementCount > MAXIMUM_ROWS) lines.firstElementChild.remove();
        if (added.length) { view.classList.toggle("shortened", lines.childElementCount === MAXIMUM_ROWS); if (follow) toEnd(); else { unseen += added.length; setFollow(false); } }
        again ||= data.more;
      } while (again);
      fill(status);
    } catch (error) { fill(status, "The log could not be updated: " + error.message); } finally { reading = false; }
    drawNow();
  }

  function drawNow() {
    fill(now, state.running.length ? state.running.map((item) => {
      const seconds = item.since ? Math.max(0, (Date.now() - new Date(item.since)) / 1000) : null, percent = progress.get(item.step);
      return h("p", {}, h("span", { class: "pulse", "aria-hidden": "true" }), h("strong", {}, item.label ? `${item.label}: ${item.tool}` : item.tool), " is running",
        seconds === null ? "" : `, ${duration(seconds)} so far`, percent ? `, ${Math.round(percent)} % of this phase according to the tool` : "");
    }) : h("p", { class: "muted" }, state.ended ? "No tool is running. This is the complete log." : "No tool is running at the moment."));
  }
  const clock = setInterval(() => state.running.length && drawNow(), 1000);
  page.onLeave(() => clearInterval(clock));
  page.onLeave(onConsole((grown) => { if (!grown || Object.keys(grown).some((name) => ids.has(name))) read(); }));

  const node = h("section", { class: "panel console" + (several ? " several" : ""), "aria-label": "Execution log" }, h("div", { class: "console-head" }, h("h2", {}, "Execution log"),
    h("div", { class: "row" }, select("Show", [["all", "Everything"], ["steps", "Without tool output"], ["commands", "Commands and output"], ["problems", "Warnings and errors"]], (value) => {
      filter = value;
      lines.querySelectorAll(".console-line").forEach((line) => { line.hidden = !SHOWN[filter].includes(line.dataset.kind); });
      toEnd();
    }, filter).node, pause, larger, action("Download log", () => download(path + "/console/log")))), now, view, status);
  setFollow(true);
  /** The assessments of a group become known while it runs. Lines that came before their name get it now. */
  function add(assessments) {
    const fresh = assessments.filter((item) => !ids.has(item) || !labeled.has(item));
    if (!fresh.length) return;
    fresh.forEach((item) => { ids.add(item); labeled.add(item); });
    for (const line of lines.children) if (fresh.includes(line.dataset.assessment)) {
      const cell = line.querySelector(".console-where");
      cell.textContent = where({ assessment_id: line.dataset.assessment, tool_id: cell.title });
    }
    read();
  }
  return { node, read, add, update(value) { state = value; drawNow(); } };
}
