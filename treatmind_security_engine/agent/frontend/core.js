// Shared building blocks: DOM, API access, formatting, tables, drawer and messages.
// Server values are only ever inserted as text, never as HTML.

import { pageHeaders, signInAgain } from "./page-key.js";

export function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (name === "class") node.className = value;
    else if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "style") Object.assign(node.style, value);
    else if (name in node && typeof value !== "string") node[name] = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  append(node, children);
  return node;
}

export function append(node, children) {
  for (const child of [children].flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

export function fill(node, ...children) {
  node.replaceChildren();
  return append(node, children);
}

const ICONS = {
  overview: "M3 3h6v6H3zM11 3h6v4h-6zM11 9h6v8h-6zM3 11h6v6H3z",
  live: "M2 10h4l2-6 4 12 2-6h4",
  events: "M4 5h12M4 10h12M4 15h8",
  health: "M10 17S3 12.500 3 7.500A3.500 3.500 0 0 1 10 6a3.500 3.500 0 0 1 7 1.500C17 12.500 10 17 10 17Z",
  assessments: "M6 4H4v13h12V4h-2M7 2.500h6V6H7zM7 11l2 2 4-4",
  red: "M10 3v3M10 14v3M3 10h3M14 10h3M10 5.500a4.500 4.500 0 1 0 0 9 4.500 4.500 0 0 0 0-9Z",
  blue: "M10 2.500 16.500 5v5c0 3.800-2.700 6.300-6.500 7.500C6.200 16.300 3.500 13.800 3.500 10V5Z",
  tools: "M12 3.500a4 4 0 0 0-4.800 5.200L3 13l4 4 4.300-4.200A4 4 0 0 0 16.500 8L14 10.500 9.500 6Z",
  agent: "M5 7h10v8H5zM10 7V4M8 10.500h.01M12 10.500h.01M3 10v3M17 10v3",
  findings: "M10 3 18 17H2ZM10 8.500v3.500M10 14.500h.01",
  evidence: "M3 5h5l2 2h7v9H3z",
  reports: "M5 2.500h7l3 3v12H5zM12 2.500V6h3M8 10h4M8 13h4",
  settings: "M3 6h8M15 6h2M13 4v4M3 14h2M9 14h8M7 12v4",
};

export function icon(name) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}

// ---- API
let csrfToken = null;
export const setCsrfToken = (value) => { csrfToken = value; };

export class RequestError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

async function answer(path, options = {}) {
  let response;
  try {
    response = await fetch(path, { credentials: "same-origin", cache: "no-store", ...options, headers: { ...options.headers, ...pageHeaders() } });
  } catch {
    throw new RequestError(0, "The dashboard server cannot be reached.");
  }
  if (response.status === 401) {
    signInAgain();
    throw new RequestError(401, "Your session has ended.");
  }
  return response;
}

async function request(path, options) {
  const response = await answer(path, options);
  let data = null;
  try { data = await response.json(); } catch { /* an empty or non-JSON error body has no message to show */ }
  if (!response.ok) throw new RequestError(response.status, data?.error || `The request failed (HTTP ${response.status}).`);
  return data;
}

export const get = (path) => request(path);
export const post = (path, body = {}) => request(path, {
  method: "POST", body: JSON.stringify(body),
  headers: { "Content-Type": "application/json", ...(csrfToken ? { "X-CSRF-Token": csrfToken } : {}) },
});
/** Save a file. A plain link cannot send the headers of the console. */
export async function download(path) {
  const response = await answer(path);
  if (!response.ok) throw new RequestError(response.status, (await response.json().catch(() => null))?.error || `The download failed (HTTP ${response.status}).`);
  const link = h("a", { href: URL.createObjectURL(await response.blob()), download: response.headers.get("Content-Disposition")?.match(/filename="([^"]+)"/)?.[1] || "report" });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}
export function query(values) {
  const parameters = new URLSearchParams();
  for (const [name, value] of Object.entries(values)) if (value !== "" && value !== null && value !== undefined) parameters.set(name, value);
  const text = parameters.toString();
  return text ? "?" + text : "";
}

// ---- formatting
const STATUS = {
  OPERATIONAL: ["Operational", "good"], READY: ["Ready", "info"], RUNNING: ["Running", "info"], COMPLETED: ["Completed", "good"],
  FAILED: ["Failed", "bad"], DISABLED: ["Off by policy", ""], NOT_INSTALLED: ["Not installed", ""], NOT_SUPPORTED: ["Not supported", ""],
  NOT_RUN: ["Not run", ""],
  REQUIRES_CONFIGURATION: ["Needs configuration", ""], UNAVAILABLE: ["Unavailable", "warn"], NOT_VERIFIED: ["Not verified", "warn"],
  NEVER_TESTED: ["Never tested", ""], INSTALLED: ["Installed", "good"], REGISTERED: ["Registered", "good"], CONFIGURED: ["Configured", "good"],
  NOT_REQUIRED: ["Not required", ""], ENABLED: ["Allowed", "good"], IDLE: ["Idle", ""], SKIPPED: ["Skipped", "warn"], VERIFIED: ["Passed", "good"],
  CREATED: ["Created", ""], VALIDATING: ["Checking target", "info"], PLANNING: ["Planning", "info"], CANCELLING: ["Cancelling", "warn"],
  CANCELLED: ["Cancelled", ""], INTERRUPTED: ["Interrupted", "bad"], HEALTHY: ["Healthy", "good"], DEGRADED: ["Degraded", "warn"],
  NOT_CONFIGURED: ["Not configured", ""], QUEUED: ["Queued", "info"], ALLOWED: ["Allowed", "good"], BLOCKED: ["Blocked", "warn"],
  WAITING: ["Waiting", ""], PARTIALLY_COMPLETED: ["Partly completed", "warn"],
  // Whether a tool can run here, and what a target got from it.
  ready: ["Ready", "good"], needs_approval: ["Needs approval", "info"], needs_configuration: ["Needs configuration", "warn"], not_installed: ["Not installed", ""], unsupported: ["Not for this system", ""], unavailable: ["Not available", "warn"],
  successful: ["Successful", "good"], partial: ["Partly", "warn"], not_approved: ["Not approved", "warn"], refused: ["Not allowed", ""], failed: ["Failed", "bad"], cancelled: ["Cancelled", ""], skipped: ["Skipped", "warn"],
  observation: ["Observation", ""], potential_vulnerability: ["Potential", "warn"], strong_indication: ["Strong indication", "warn"], confirmed_vulnerability: ["Confirmed", "bad"],
  STARTED: ["Started", "info"], STOPPED: ["Stopped", ""], ACCEPTED: ["Accepted", "good"], REJECTED: ["Rejected", "warn"], PENDING: ["Waiting", ""],
};
export const statusText = (value) => (STATUS[value] || [sentence(value)])[0];
export const badge = (value) => value ? h("span", { class: "badge " + (STATUS[value]?.[1] || "") }, statusText(value)) : "—";
export const TEAMS = { red: "Red Team", blue: "Blue Team", shared: "Both teams" };
const TARGET_TYPES = { ip: "IP address", pcap: "Packet capture", api: "Web API", auth: "Authentication settings", binary: "Executable file", artifact: "Suspicious file", log: "Log file", config: "Configuration file",
  manifest: "Dependency list", certificate: "X.509 certificate", memory: "Memory image", directory: "Folder", host: "This machine", docker: "Container", web: "Web application", domain: "Domain name", interface: "Network interface", hostname: "Host name" };
export const targetType = (value) => TARGET_TYPES[value] || sentence(value);
export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
export const severity = (value) => h("span", { class: "severity " + value }, sentence(value));

export function sentence(value) {
  const text = String(value ?? "").replaceAll("_", " ").replaceAll(".", " ").toLowerCase();
  return text ? text[0].toUpperCase() + text.slice(1) : "—";
}
export function time(value, { withDate = true } = {}) {
  if (!value) return "—";
  const moment = new Date(value);
  if (Number.isNaN(moment.getTime())) return String(value);
  const today = moment.toDateString() === new Date().toDateString();
  const clock = moment.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  return h("time", { datetime: value, title: moment.toLocaleString() },
    today || !withDate ? clock : moment.toLocaleDateString([], { month: "short", day: "numeric" }) + ", " + clock);
}
export function duration(seconds) {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 1) return Math.max(1, Math.round(seconds * 1000)) + " ms";
  if (seconds < 60) return seconds.toFixed(1) + " s";
  if (seconds < 3600) return Math.floor(seconds / 60) + " min " + Math.round(seconds % 60) + " s";
  return Math.floor(seconds / 3600) + " h " + Math.floor((seconds % 3600) / 60) + " min";
}
/** The time from ``since`` to ``until``. Without an end it counts on every second. */
export function elapsed(since, until) {
  const text = () => duration(Math.max(0, (new Date(until || Date.now()) - new Date(since)) / 1000)), node = h("span", {}, text());
  if (!until) {
    const clock = setInterval(() => { if (node.isConnected) node.textContent = text(); else clearInterval(clock); }, 1000);
  }
  return node;
}
export function bytes(value) {
  if (value === null || value === undefined) return "—";
  if (value < 1024) return value + " B";
  return value < 1048576 ? (value / 1024).toFixed(1) + " KB" : (value / 1048576).toFixed(1) + " MB";
}
export const count = (value, one, many = one + "s") => `${value} ${value === 1 ? one : many}`;
export const shortId = (value) => String(value).replace(/^assessment-/, "").slice(0, 8);
export const assessmentLink = (id, label) => h("a", { href: "#/assessments/" + encodeURIComponent(id), title: id }, label || "Assessment " + shortId(id));
export const toolLink = (id, label) => h("a", { href: "#/tools/" + encodeURIComponent(id) }, label || id);

// ---- components
export function panel(title, description, ...children) {
  return h("section", { class: "panel" }, h("div", { class: "panel-head" }, h("h2", {}, title), description && h("p", {}, description)), children);
}
export const empty = (title, detail, action) => h("div", { class: "empty" }, h("strong", {}, title), detail, action && h("p", { style: { marginTop: ".75rem" } }, action));
export const loading = (text = "Loading…") => h("p", { class: "loading" }, text);
export const problem = (error, retry) => h("div", { class: "notice bad", role: "alert" }, h("div", { class: "spread" }, h("span", {}, error.message),
  retry && h("button", { class: "button", type: "button", onclick: retry }, "Try again")));
export const facts = (rows) => h("dl", { class: "facts" }, rows.filter(Boolean).map(([name, value]) => [h("dt", {}, name), h("dd", {}, value ?? "—")]));
export const json = (value) => h("pre", { tabindex: "0" }, JSON.stringify(value, null, 2));
export const tile = (label, value, note, href) => h(href ? "a" : "div", { class: "tile", href },
  h("span", { class: "label" }, label), h("span", { class: "value" }, value), note && h("span", { class: "note" }, note));

/** columns: [{label, value(row), class}] */
export function table(columns, rows, caption) {
  return h("div", { class: "table-wrap" }, h("table", { class: "cards" }, caption && h("caption", { class: "visually-hidden" }, caption),
    h("thead", {}, h("tr", {}, columns.map((column) => h("th", { scope: "col", class: column.class }, column.label)))),
    h("tbody", {}, rows.map((row) => h("tr", {}, columns.map((column) => h("td", { class: column.class, "data-label": column.label },
      h("div", {}, column.value(row) ?? "—"))))))));
}

export function pager({ offset, limit, total }, go) {
  if (total <= limit) return h("p", { class: "muted small" }, count(total, "record"));
  return h("div", { class: "pager" }, h("span", {}, `${offset + 1}–${Math.min(offset + limit, total)} of ${total}`), h("div", { class: "row" },
    h("button", { class: "button", type: "button", disabled: offset === 0, onclick: () => go(Math.max(0, offset - limit)) }, "Previous"),
    h("button", { class: "button", type: "button", disabled: offset + limit >= total, onclick: () => go(offset + limit) }, "Next")));
}

export function select(label, options, onchange, value = "") {
  const control = h("select", { onchange: () => onchange(control.value) }, options.map(([key, text]) => h("option", { value: key, selected: key === value }, text)));
  return { node: h("label", { class: "field" }, h("span", {}, label), control), control };
}
export function search(label, placeholder, onchange, value = "") {
  let timer;
  const control = h("input", { type: "search", placeholder, value, maxlength: "100", oninput: () => { clearTimeout(timer); timer = setTimeout(() => onchange(control.value.trim()), 250); } });
  return { node: h("label", { class: "field grow" }, h("span", {}, label), control), control };
}

/** Run an action from a button: block repeats while it runs and report the outcome. */
export function action(label, run, props = {}) {
  const button = h("button", { class: "button", type: "button", ...props, onclick: async () => {
    button.disabled = true;
    try { await run(); } catch (error) { toast(error.message, "bad"); } finally { button.disabled = props.disabled || false; }
  } }, label);
  return button;
}

export function toast(message, tone = "") {
  const node = h("div", { class: "notice " + tone }, message);
  document.querySelector("#toasts").append(node);
  setTimeout(() => node.remove(), tone === "bad" ? 9000 : 5000);
}

const drawer = document.querySelector("#drawer");
drawer.addEventListener("click", (event) => { if (event.target === drawer) drawer.close(); });
export function openDrawer(title, ...children) {
  fill(drawer, h("div", { class: "drawer-head" }, h("h2", { id: "drawer-title" }, title),
    h("button", { class: "button", type: "button", onclick: () => drawer.close() }, "Close")), h("div", { class: "drawer-body" }, children));
  if (!drawer.open) drawer.showModal();
  drawer.scrollTop = 0;
}
export const closeDrawer = () => drawer.open && drawer.close();

/** A container that loads its own data, shows errors in place, and keeps the last good content when a refresh fails. */
export function region(load, build) {
  const node = h("div", { class: "stack" }, loading());
  let loaded = false, latest = 0;
  async function refresh() {
    const turn = ++latest;
    try {
      const data = await load();
      if (turn !== latest) return;
      const open = [...node.querySelectorAll("details")].map((item) => item.open);
      fill(node, build(data));
      node.querySelectorAll("details").forEach((item, index) => { if (open[index]) item.open = true; });
      loaded = true;
    } catch (error) {
      if (turn !== latest) return;
      if (!loaded) fill(node, problem(error, refresh));
      else if (!node.querySelector(".notice.bad")) node.prepend(problem(new Error("This could not be updated: " + error.message), refresh));
    }
  }
  return { node, refresh };
}
