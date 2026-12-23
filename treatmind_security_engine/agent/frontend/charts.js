// Small charts drawn from API data. Each has a legend or labels, a tooltip and a table view.
import { h, sentence } from "./core.js";

const SVG = "http://www.w3.org/2000/svg";
const tooltip = document.querySelector("#tooltip");

function hint(node, text) {
  const show = (event) => {
    tooltip.textContent = text;
    tooltip.hidden = false;
    const box = node.getBoundingClientRect(), size = tooltip.getBoundingClientRect();
    const x = event.clientX || box.left + box.width / 2, y = event.clientY || box.top;
    tooltip.style.left = Math.max(8, Math.min(x + 12, innerWidth - size.width - 8)) + "px";
    tooltip.style.top = Math.max(8, y - size.height - 12) + "px";
  };
  const hide = () => { tooltip.hidden = true; };
  for (const name of ["pointerenter", "pointermove", "focus"]) node.addEventListener(name, show);
  for (const name of ["pointerleave", "blur"]) node.addEventListener(name, hide);
  return node;
}
addEventListener("hashchange", () => { tooltip.hidden = true; });

const tableView = (headers, rows) => h("details", { class: "table-view" }, h("summary", {}, "Show as table"),
  h("table", {}, h("thead", {}, h("tr", {}, headers.map((item) => h("th", { scope: "col" }, item)))),
    h("tbody", {}, rows.map((row) => h("tr", {}, row.map((cell) => h("td", {}, cell)))))));

/** One whole split into parts. parts: [{label, value, color}] */
export function segments(parts, unit) {
  const total = parts.reduce((sum, part) => sum + part.value, 0);
  if (!total) return h("p", { class: "muted" }, "No data yet.");
  const share = (value) => Math.round((value / total) * 100) + "%";
  return h("div", {},
    h("div", { class: "segments", role: "img", "aria-label": parts.map((part) => `${part.label}: ${part.value}`).join(", ") },
      parts.filter((part) => part.value).map((part) => hint(h("span", { style: { flex: `${part.value} 1 0`, background: part.color } }),
        `${part.label}\n${part.value} of ${total} ${unit} (${share(part.value)})`))),
    h("div", { class: "legend", style: { marginBottom: "0" } }, parts.map((part) => h("span", {}, h("i", { style: { background: part.color } }), part.label, h("b", {}, part.value)))),
    tableView(["Status", "Count", "Share"], parts.map((part) => [part.label, part.value, share(part.value)])));
}

/** Ranked or ordered horizontal bars. rows: [{label, value, color, note, node}] */
export function bars(rows, { maximum, format = String, headers = ["Name", "Value"] } = {}) {
  const top = maximum || Math.max(...rows.map((row) => row.value), 1);
  return h("div", {},
    h("div", { class: "bars" }, rows.map((row) => [h("span", { class: "name", title: row.label }, row.node || row.label),
      hint(h("span", { class: "track" }, row.value > 0 && h("span", { class: "fill", style: { width: (row.value / top) * 100 + "%", background: row.color || "var(--series-1)" } })),
        `${row.label}\n${format(row.value)}${row.note ? "\n" + row.note : ""}`),
      h("span", { class: "amount" }, format(row.value))])),
    tableView(headers, rows.map((row) => [row.label, format(row.value)])));
}

const EVENT_SERIES = [["Information", ["INFO", "DEBUG"], "var(--series-1)"], ["Warning", ["WARNING"], "var(--mark-warning)"], ["Error", ["ERROR", "CRITICAL"], "var(--mark-critical)"]];

/** Events per hour, stacked by severity. */
export function eventColumns(buckets) {
  const data = buckets.map((bucket) => ({ hour: new Date(bucket.hour), values: EVENT_SERIES.map(([, names]) => names.reduce((sum, name) => sum + (bucket.counts[name] || 0), 0)) }));
  const largest = Math.max(...data.map((item) => item.values.reduce((a, b) => a + b, 0)));
  if (!largest) return h("p", { class: "muted" }, "No events were recorded in this period.");
  const step = niceStep(largest), top = Math.ceil(largest / step) * step;
  const height = 200, left = 40, bottom = 22, plot = height - bottom - 8;
  const svg = shape("svg", { class: "chart", height, role: "group", "aria-label": "Events per hour by severity" });
  // Drawn at the real width, so text keeps its size on every screen.
  function draw(width) {
    svg.replaceChildren();
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    for (let value = 0; value <= top; value += step) {
      const y = 8 + plot - (value / top) * plot;
      svg.append(shape("line", { class: "grid", x1: left, x2: width, y1: y, y2: y }), shape("text", { x: left - 8, y: y + 4, "text-anchor": "end" }, value.toLocaleString()));
    }
    const band = (width - left) / data.length, thickness = Math.min(24, band - 3), label = (date) => date.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
    data.forEach((item, index) => {
      const x = left + band * index + (band - thickness) / 2;
      let y = 8 + plot;
      const drawn = item.values.map((value, series) => [value, series]).filter(([value]) => value);
      drawn.forEach(([value, series], position) => {
        const size = Math.max(2, (value / top) * plot), last = position === drawn.length - 1, gap = last ? 0 : 2;
        y -= size;
        const radius = last ? Math.min(4, size, thickness / 2) : 0, inner = Math.max(1, size - gap), start = y + gap;
        const path = `M${x} ${start + inner}V${start + radius}q0 ${-radius} ${radius} ${-radius}H${x + thickness - radius}q${radius} 0 ${radius} ${radius}V${start + inner}Z`;
        svg.append(shape("path", { d: path, style: `fill:${EVENT_SERIES[series][2]}` }));
      });
      const text = `${item.hour.toLocaleDateString([], { month: "short", day: "numeric" })}, ${label(item.hour)}\n` + EVENT_SERIES.map(([name], series) => `${name}: ${item.values[series]}`).join("\n");
      svg.append(hint(shape("rect", { class: "hit", x: left + band * index, y: 0, width: band, height: height - bottom, tabindex: index === data.length - 1 ? "0" : "-1", "aria-label": text.replaceAll("\n", ", ") }), text));
      if (index % Math.ceil(data.length / Math.min(8, Math.max(2, width / 110))) === 0) svg.append(shape("text", { x: left + band * index + band / 2, y: height - 5, "text-anchor": "middle" }, label(item.hour)));
    });
  }
  new ResizeObserver(([entry]) => entry.contentRect.width && draw(Math.round(entry.contentRect.width))).observe(svg);
  // Arrow keys move between hours, so the chart needs only one tab stop.
  svg.addEventListener("keydown", (event) => {
    const direction = { ArrowLeft: "previous", ArrowRight: "next" }[event.key];
    if (!direction) return;
    const marks = [...svg.querySelectorAll(".hit")], next = marks[marks.indexOf(document.activeElement) + (direction === "next" ? 1 : -1)];
    if (next) { event.preventDefault(); next.focus(); }
  });
  return h("div", {}, h("div", { class: "legend" }, EVENT_SERIES.map(([name, , color], series) => h("span", {}, h("i", { style: { background: color } }), name,
    h("b", {}, data.reduce((sum, item) => sum + item.values[series], 0))))), svg,
  tableView(["Hour", ...EVENT_SERIES.map(([name]) => name)], data.filter((item) => item.values.some(Boolean)).map((item) => [item.hour.toLocaleString([], { dateStyle: "short", timeStyle: "short" }), ...item.values])));
}

function niceStep(largest) {
  const rough = largest / 4, power = 10 ** Math.floor(Math.log10(Math.max(rough, 1)));
  return Math.max(1, [1, 2, 5, 10].map((item) => item * power).find((item) => item >= rough));
}
function shape(tag, attributes, text) {
  const node = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

export const SEVERITY_COLORS = { CRITICAL: "var(--mark-critical)", HIGH: "var(--mark-serious)", MEDIUM: "var(--mark-warning)", LOW: "var(--series-1)", INFORMATIONAL: "var(--series-idle)" };
export const severityBars = (counts) => bars(Object.keys(SEVERITY_COLORS).map((name) => ({ label: sentence(name), value: counts[name] || 0, color: SEVERITY_COLORS[name] })), { headers: ["Severity", "Findings"] });
