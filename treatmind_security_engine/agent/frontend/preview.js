// What an assessment would run, and the answers a person gives before it starts.
import { append, count, fill, h, sentence } from "./core.js";

const LIMITS = { kernel: "No network, enforced by the kernel", library: "Requests checked by TreatMind", browser: "Browser without network, content fetched by TreatMind",
  arguments: "Limited only by its arguments", program: "Not limited by TreatMind" };
const unique = (values) => [...new Set(values)];
const box = (label, onchange, ...details) => {
  const input = h("input", { type: "checkbox", onchange: () => onchange(input.checked) });
  return h("div", { class: "answer" }, h("label", { class: "check" }, input, h("span", {}, h("strong", {}, label))), h("div", { class: "answer-details" }, details));
};

/** Draws the preview into a node. ``answers()`` returns the boxes a person ticked; nothing is ticked at the start. */
export function previewView(data) {
  const approved = new Set(), consented = new Set(), acknowledged = new Set();
  const possible = data.operations.filter((item) => item.status !== "not_possible" && item.preview), refused = data.operations.filter((item) => item.status === "not_possible");
  const asks = possible.filter((item) => item.status === "ask"), alone = possible.filter((item) => item.status === "run");
  const runs = (item) => (item.reason_code !== "approval_required" || approved.has(item.operation))
    && item.preview.missing_consents.every((name) => consented.has(name)) && (!item.preview.acknowledge || item.status === "run" || acknowledged.has(item.preview.acknowledge));
  const result = h("p", { role: "status" });
  const update = () => {
    const chosen = possible.filter(runs), left = asks.filter((item) => !runs(item));
    fill(result, h("strong", {}, `${count(chosen.length, "tool")} will run`), chosen.length ? ": " + chosen.map((item) => item.name).join(", ") + "." : ".",
      left.length ? ` Left out without your answer: ${left.map((item) => item.name).join(", ")}.` : "");
  };
  const toggle = (set, value) => (checked) => { checked ? set.add(value) : set.delete(value); update(); };
  const requests = (items) => h("ul", {}, items.map((item) => h("li", {}, h("code", {}, `${item.method} ${item.address}`), item.count > 1 ? ` (${item.count} times)` : "")));
  const risk = () => h("p", { class: "notice warn" }, data.risk_text);

  const addresses = unique(asks.map((item) => item.preview.acknowledge).filter(Boolean)).map((address) => {
    const tools = asks.filter((item) => item.preview.acknowledge === address);
    return box(`Send these requests to ${address}`, toggle(acknowledged, address),
      tools.map((item) => [h("p", {}, item.name), requests(item.preview.requests)]), risk());
  });
  const everything = [...asks.map((item) => item.preview), data.ai_provider].filter(Boolean);
  const recipients = unique(everything.flatMap((item) => item.missing_consents)).map((name) => {
    const uses = everything.flatMap((item) => item.recipients.filter((entry) => entry.name === name).map((entry) => [item === data.ai_provider ? "AI planner" : possible.find((tool) => tool.preview === item).name, entry]));
    return box(`Send data to ${name}`, toggle(consented, name), h("p", { class: "muted" }, unique(uses.flatMap(([, entry]) => entry.description.split(/(?<=\.) /))).join(" ")),
      h("ul", {}, uses.map(([tool, entry]) => h("li", {}, `${tool}: `, entry.data.join(", ")))));
  });
  const approvals = asks.filter((item) => item.reason_code === "approval_required").map((item) => box(`Run ${item.name} once`, toggle(approved, item.operation),
    h("ul", {}, item.preview.approval_reasons.map((reason) => h("li", {}, reason))),
    item.preview.requests.length ? [requests(item.preview.requests), risk()] : null,
    item.preview.program && h("p", { class: "muted small" }, "Program: ", h("code", {}, item.preview.program.path), `, version ${item.preview.program.version || "not reported"}`),
    h("p", { class: "muted small" }, item.preview.limit_text)));

  const node = h("section", { class: "stack", "aria-label": "Preview" });
  const group = (title, note, items) => items.length ? h("div", { class: "stack" }, h("h2", {}, title), h("p", { class: "muted" }, note), items) : null;
  append(node, [
    !data.audit_available && h("div", { class: "notice bad" }, "No audit records can be written, so tools that need your answer can't run."),
    group("Requests to the target", "Each box is for one address and this assessment only.", addresses),
    group("Data for others", "A saved key is not consent. Without your consent, tools that need the recipient are left out.", recipients),
    group("Approvals", `Each one is valid once, for exactly these settings, and for ${Math.round(data.expires_in_seconds / 60)} minutes.`, approvals),
    alone.length ? h("details", { class: "table-view" }, h("summary", {}, `Runs without a question (${alone.length})`), h("ul", { class: "list" }, alone.map((item) => h("li", { class: "spread" }, h("span", {}, item.name), h("span", { class: "muted small" }, LIMITS[item.preview.limit]))))) : null,
    refused.length ? h("details", { class: "table-view" }, h("summary", {}, `Can't run here (${refused.length})`), h("ul", { class: "list" }, refused.map((item) => h("li", {}, h("strong", {}, item.name), h("p", { class: "muted small" }, item.reason || sentence(item.reason_code)))))) : null,
    result]);
  update();
  return { node, answers: () => ({ preview_id: data.preview_id, approvals: [...approved], consents: [...consented], acknowledged: [...acknowledged] }) };
}
