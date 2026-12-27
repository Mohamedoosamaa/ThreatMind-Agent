// Entry point: navigation, page lifecycle, the live connection, and the basic view for
// dashboards that run without the platform service.
import { append, badge, closeDrawer, count, empty, fill, get, h, icon, loading, problem, sentence, setCsrfToken, table, targetType, tile, time } from "./core.js";
import { connect, connection, onConnection, onEvent } from "./live.js";
import { forgetPageKey, signInAgain } from "./page-key.js";
import { agentPage, healthPage, overview, teamPage } from "./pages-overview.js";
import { settingsPage, toolPage, toolsPage } from "./pages-tools.js";
import { assessmentPage, assessmentsPage, newAssessmentPage } from "./pages-assessments.js";
import { groupPage } from "./pages-groups.js";
import { evidencePage, findingsPage, reportsPage } from "./pages-results.js";
import { eventLabel, eventsPage, eventText, livePage } from "./pages-events.js";

const NAVIGATION = [
  ["Monitor", [["overview", "Overview", "overview"], ["live", "Live operations", "live"], ["events", "Event logs", "events"], ["health", "System health", "health"]]],
  ["Operate", [["assessments", "Assessments", "assessments"], ["red-team", "Red Team", "red"], ["blue-team", "Blue Team", "blue"], ["tools", "Tool registry", "tools"], ["agent", "AI agent", "agent"]]],
  ["Results", [["findings", "Findings", "findings"], ["evidence", "Evidence", "evidence"], ["reports", "Reports", "reports"]]],
  ["Configuration", [["settings", "Settings", "settings"]]]];
const PAGES = { overview: ["Overview", overview], live: ["Live operations", livePage], events: ["Event logs", eventsPage], health: ["System health", healthPage], assessments: ["Assessments", assessmentsPage],
  "red-team": ["Red Team", teamPage("red")], "blue-team": ["Blue Team", teamPage("blue")], tools: ["Tool registry", toolsPage], agent: ["AI agent", agentPage], findings: ["Findings", findingsPage], evidence: ["Evidence", evidencePage], reports: ["Reports", reportsPage], settings: ["Settings", settingsPage] };

const content = document.querySelector("#content"), heading = document.querySelector("#page-title"), actions = document.querySelector("#page-actions");
const sidebar = document.querySelector("#sidebar"), scrim = document.querySelector("#scrim"), menu = document.querySelector("#menu-button");
let leave = [], session = null, firstPage = true;

/** The permanent record of one assessment, in order. */
function renderEventTimeline(events, truncated) {
  return h("details", { class: "panel record" }, h("summary", {}, h("h2", {}, `Execution timeline (${count(events.length, "event")})`), h("span", { class: "muted small" }, "The permanent record of this assessment. It is kept even after the live event log is cleaned up.")),
    events.length ? h("ol", { class: "event-timeline" }, events.map((event) => {
      const level = event.severity || (event.event_type.endsWith(".failed") ? "ERROR" : "INFO"), text = eventText({ ...event, severity: level });
      return h("li", { class: "event-card " + level }, h("div", {}, eventLabel(event.event_type), event.tool_id && [": ", h("strong", {}, event.tool_id)]),
        h("div", { class: "event-details" }, time(event.timestamp), h("span", {}, "#" + event.sequence), text && h("span", {}, text),
          event.event_type === "fallback.tool_selected" && h("span", {}, "Substitute: " + (event.payload.selected_tool_id || "not recorded"))));
    })) : h("p", { class: "muted" }, "No events were recorded."), truncated && h("p", { class: "muted small" }, "Only the first 1,000 events are shown."));
}
async function loadTimeline(id) {
  const events = [];
  // Routine planner and tool checks are listed under "Planner decisions", so they are left out here.
  for (let from = 0; events.length < 1000;) {
    const batch = await get(`/api/assessments/${encodeURIComponent(id)}/events?limit=25&from=${from}`);
    events.push(...batch);
    if (batch.length < 25) return renderEventTimeline(events.filter((event) => !["agent.decision", "capability.unavailable", "capability.misconfigured", "tool.selected"].includes(event.event_type)), false);
    from = batch[batch.length - 1].sequence + 1;
  }
  return renderEventTimeline(events, true);
}

/** What a page may use: its root, its query, the header, and live updates that end when it is left. */
function pageContext(query) {
  const root = h("div", { class: "stack" });
  const register = (callback) => leave.push(callback);
  return { root, query, onLeave: register, actions: (...items) => append(fill(actions), items), title: (text) => { heading.textContent = text; document.title = text + " · TreatMind"; },
    onEvent: (callback) => register(onEvent(callback)),
    /** Refresh at most once per interval while events arrive, and always once after the last one. */
    live(callback, interval) {
      let timer = null, wanted = [];
      register(onEvent((event) => {
        wanted.push(event);
        timer ??= setTimeout(() => {
          const batch = wanted;
          wanted = [];
          timer = null;
          for (const item of batch) if (callback(item)) break;
        }, interval);
      }));
      register(() => clearTimeout(timer));
    } };
}

function route() {
  const [path, search = ""] = location.hash.replace(/^#\/?/, "").split("?");
  let parts;
  try { parts = path.split("/").filter(Boolean).map(decodeURIComponent); } catch { parts = ["-"]; }
  return { parts: parts.length ? parts : ["overview"], query: Object.fromEntries(new URLSearchParams(search)) };
}

async function show() {
  leave.forEach((callback) => callback());
  leave = [];
  closeDrawer();
  toggleMenu(false);
  const { parts: [name, id], query } = route(), page = pageContext(query);
  fill(actions);
  document.querySelectorAll("#navigation a").forEach((link) => { if (link.dataset.page === name) link.setAttribute("aria-current", id ? "true" : "page"); else link.removeAttribute("aria-current"); });
  const [title, render] = PAGES[name] || ["Page not found", null];
  page.title(name === "assessments" && id === "new" ? "New assessment" : title);
  fill(content, page.root);
  scrollTo(0, 0);
  if (!firstPage) heading.focus({ preventScroll: true });
  firstPage = false;
  try {
    if (!render) page.root.append(empty("Page not found", "", h("a", { href: "#/overview" }, "Go to the overview")));
    else if (name === "tools" && id) await toolPage(page, id);
    else if (name === "assessments" && id === "new") await newAssessmentPage(page);
    else if (name === "assessments" && id?.startsWith("group-")) await groupPage(page, id);
    else if (name === "assessments" && id) await assessmentPage(page, id, loadTimeline);
    else await render(page);
  } catch (error) { page.root.append(problem(error, show)); }
}

function toggleMenu(open) {
  sidebar.classList.toggle("open", open);
  scrim.hidden = !open;
  menu.setAttribute("aria-expanded", String(open));
  menu.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  if (open) document.querySelector("#navigation a").focus();
}

/** Without the platform service only the original read-only data is available. */
async function basicView() {
  heading.textContent = "Overview";
  document.querySelector("#live-status").hidden = true;
  const root = fill(content, loading());
  const [page, tools] = await Promise.all([get("/api/assessments?limit=40"), get("/api/capabilities").catch(() => null)]);
  fill(root, h("div", { class: "notice" }, "This dashboard runs without the platform service, so only stored assessments and tool checks are shown."),
    tools && h("div", { class: "tiles" }, tile("Registered tools", tools.overview.total), tile("Self-tested", tools.overview.available), tile("Not verified", tools.overview.unverified), tile("Need configuration", tools.overview.misconfigured), tile("Unavailable", tools.overview.unavailable)),
    page.items.length ? table([{ label: "Assessment", value: (item) => h("a", { href: "/assessment/" + encodeURIComponent(item.assessment_id) }, item.assessment_id) }, { label: "State", value: (item) => badge(item.state) }, { label: "Target type", value: (item) => targetType(item.target_type) }, { label: "Updated", value: (item) => time(item.updated_at) }], page.items, "Assessments") : empty("No assessments yet", ""));
}

/** Every indicator of the live connection: the one in the header and any that a page contains. */
function showConnection() {
  document.querySelectorAll("#live-status, [data-live]").forEach((indicator) => {
    if (indicator.dataset.state === connection.state) return;
    indicator.dataset.state = connection.state;
    indicator.textContent = { live: "Live", connecting: "Connecting", reconnecting: "Reconnecting", offline: "Offline" }[connection.state];
  });
}
new MutationObserver(showConnection).observe(content, { childList: true, subtree: true });

async function start() {
  try { session = await get("/api/v1/session"); } catch (error) { fill(content, problem(error, start)); return; }
  setCsrfToken(session.csrf_token);
  if (!session.platform) { await basicView().catch((error) => fill(content, problem(error, start))); return; }
  append(document.querySelector("#navigation"), NAVIGATION.map(([title, links]) => [h("h2", {}, title), links.map(([name, label, glyph]) => h("a", { href: "#/" + name, "data-page": name }, icon(glyph), label))]));
  onConnection((state) => {
    showConnection();
    const stale = document.querySelector("#stale");
    stale.hidden = !["reconnecting", "offline"].includes(state.state);
    stale.textContent = "Live updates are interrupted. " + (state.lastMessage ? `The page may be out of date since ${state.lastMessage.toLocaleTimeString()}. ` : "") + "Reconnecting automatically.";
  });
  addEventListener("hashchange", show);
  connect();
  await show();
}

menu.addEventListener("click", () => toggleMenu(!sidebar.classList.contains("open")));
scrim.addEventListener("click", () => { toggleMenu(false); menu.focus(); });
addEventListener("keydown", (event) => { if (event.key === "Escape" && sidebar.classList.contains("open")) { toggleMenu(false); menu.focus(); } });
document.querySelector("#logout-button").addEventListener("click", () => {
  if (!session?.csrf_token) { signInAgain(); return; }
  const form = h("form", { method: "post", action: "/logout" }, h("input", { type: "hidden", name: "csrf_token", value: session.csrf_token }));
  document.body.append(form);
  forgetPageKey();
  form.submit();
});
start();
