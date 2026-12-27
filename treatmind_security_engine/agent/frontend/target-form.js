// One target of a new assessment: its fields and options. A target is open for editing or folded to one line.
import { append, bytes, fill, h, select, targetType } from "./core.js";

const NMAP = [["", "Default (common ports with version detection)"], ["discovery", "Find hosts only"], ["connect", "Common ports, without version detection"], ["safe", "Common ports with version detection"],
  ["full_safe", "All ports with version detection (long)"], ["custom", "Chosen ports with version detection"], ["vulnerability", "Check for vulnerabilities with reviewed, safe checks"]];
const NMAP_NOTES = { vulnerability: "First it looks for open ports, then it detects versions and runs a fixed list of checks that Nmap itself files as safe. It never exploits, guesses passwords or disturbs a service. It asks for your approval.",
  full_safe: "65,535 ports can take up to 25 minutes for each host.", custom: "Version detection sends requests to the open ports." };

const checkbox = (label, note, checked) => { const input = h("input", { type: "checkbox", checked: Boolean(checked) }); return [h("label", { class: "check" }, input, h("span", {}, label, note && h("small", { class: "muted", style: { display: "block" } }, note))), input]; };
const field = (label, control, note) => h("label", { class: "field" }, h("span", {}, label), control, note && h("small", {}, note));

/** Settings that make some tools do more than usual. All of them lead to a question in the preview. ``saved`` is what ``values()`` returned before. */
function optionFields(type, saved) {
  if (type === "web") {
    const web = saved?.web || {};
    const [redirects, follow] = checkbox("Follow redirects", "Up to 5, only to the same scheme, host and port.", web.follow_redirects);
    const [isolated, environment] = checkbox("The target is an isolated test environment", "Needed before a page's code may change data.", web.isolated_test_environment);
    let code = web.page_code || "off";
    const pageCode = select("Page code in the browser check", [["off", "Off"], ["read", "On, only GET and HEAD to the same address"], ["change", "On, also POST, PUT, PATCH and DELETE"]], (value) => { code = value; }, code);
    return { node: [redirects, pageCode.node, isolated], values: () => (follow.checked || code !== "off" ? { web: { follow_redirects: follow.checked, page_code: code, isolated_test_environment: environment.checked } } : null) };
  }
  if (["network", "ip", "linux", "windows"].includes(type)) {
    const nmap = saved?.nmap || {}, note = h("small", { class: "muted" });
    const ports = h("input", { type: "text", maxlength: "500", placeholder: "22,80,443,8000-8100", value: nmap.ports || "", spellcheck: "false" });
    const number = (value) => h("input", { type: "number", min: "1", max: "1800", value: value || "", placeholder: "Default" });
    const whole = number(nmap.timeout), host = number(nmap.host_timeout), portField = field("Ports", ports, "Numbers and ranges, separated by commas.");
    let profile = nmap.profile || "";
    const show = () => { portField.hidden = !["custom", "vulnerability"].includes(profile); ports.required = profile === "custom"; note.textContent = NMAP_NOTES[profile] || ""; };
    const scan = select("Nmap scan", NMAP, (value) => { profile = value; show(); }, profile);
    scan.node.append(note);
    const [smb, offersSmb] = checkbox("This target offers SMB, and I am authorized to check it", "Impacket then asks the server which SMB versions it accepts. It does not sign in.", saved?.services?.smb);
    show();
    return { node: [scan.node, portField, h("div", { class: "pair" }, field("Longest time for the whole scan (seconds)", whole), field("Longest time for one host (seconds)", host)), smb], values: () => {
      const scanOptions = { ...(profile ? { profile } : {}), ...(!portField.hidden && ports.value.trim() ? { ports: ports.value.trim() } : {}), ...(whole.value ? { timeout: Number(whole.value) } : {}), ...(host.value ? { host_timeout: Number(host.value) } : {}) };
      const chosen = { ...(Object.keys(scanOptions).length ? { nmap: scanOptions } : {}), ...(offersSmb.checked ? { services: { smb: true } } : {}) };
      return Object.keys(chosen).length ? chosen : null;
    } };
  }
  return null;
}

/** What a person chose, in a few words. */
export function optionText(options) {
  if (!options) return "";
  const { nmap = {}, web, services } = options;
  return [nmap.profile && "Nmap: " + NMAP.find(([key]) => key === nmap.profile)[1].replace(/ \(.*/, "").toLowerCase(), nmap.ports && "ports " + nmap.ports, nmap.timeout && `scan limit ${nmap.timeout} s`, nmap.host_timeout && `host limit ${nmap.host_timeout} s`,
    services?.smb && "offers SMB", web?.follow_redirects && "follows redirects", web && web.page_code !== "off" && "page code on"].filter(Boolean).join(", ");
}

/** ``entry``: {target_type, identifier, authorized_scope, objective, options}. ``read()`` writes the fields back into it. */
export function targetEditor(entry, types, files, withOptions, own) {
  const available = types.filter((item) => item.available), dynamic = h("div", { class: "form" });
  let identifier, scope, options, current;
  const type = select("Target type", available.map((item) => [item.target_type, item.label]), (value) => { entry = { ...entry, target_type: value, identifier: "", authorized_scope: [], options: null }; draw(); }, entry.target_type);
  const objective = h("textarea", { maxlength: "2000", placeholder: "Leave empty to use the common objective" }, entry.objective || "");
  function draw() {
    current = available.find((item) => item.target_type === entry.target_type) || available[0];
    if (current.evidence_file) {
      const choices = files.items.filter((file) => file.directory === (current.target_type === "directory") && (current.target_type !== "pcap" || /\.(pcap|pcapng|cap)$/i.test(file.path)));
      identifier = h("select", { id: "identifier", required: true }, choices.map((file) => h("option", { value: file.path, selected: file.path === entry.identifier }, file.path + (file.size === null ? "" : ` (${bytes(file.size)})`))));
      fill(dynamic, h("div", { class: "field" }, h("label", { for: "identifier" }, current.target_type === "directory" ? "Directory" : "File"), identifier,
        h("small", {}, choices.length ? "From the server's evidence directory. The file is read and never executed." : "The evidence directory holds nothing of this type.", files.truncated ? " Only the first 500 entries are listed." : "")));
      scope = null;
    } else {
      identifier = h("input", { type: "text", id: "identifier", required: true, maxlength: "2048", placeholder: current.identifier_example, autocomplete: "off", spellcheck: "false", value: entry.identifier || "" });
      scope = h("textarea", { id: "scope", required: true, placeholder: current.scope_example, spellcheck: "false" }, (entry.authorized_scope || []).join("\n"));
      if (current.target_type === "host" && !entry.identifier) { identifier.value = "localhost"; scope.value = "localhost"; }
      fill(dynamic, h("div", { class: "field" }, h("label", { for: "identifier" }, "Target"), identifier), h("div", { class: "field" }, h("label", { for: "scope" }, "Authorized scope"), scope, h("small", {}, "One entry per line. A target outside this scope is refused.")));
    }
    options = withOptions ? optionFields(current.target_type, entry.options) : null;
    if (options) append(dynamic, h("details", { class: "table-view", open: Boolean(entry.options) }, h("summary", {}, "Options"), h("div", { class: "stack options" }, options.node)));
    if (own) append(dynamic, h("details", { class: "table-view", open: Boolean(entry.objective) }, h("summary", {}, "Own objective"), h("div", { class: "options" }, field("Objective for this target only", objective))));
    append(dynamic, h("p", { class: "muted small" }, `Ready tools for this target: ${current.ready_tools.join(", ")}.`));
  }
  draw();
  return { node: [type.node, dynamic], valid: () => [...dynamic.querySelectorAll("input, select, textarea")].every((item) => item.reportValidity()), read() {
    const name = identifier.value.trim();
    return { target_type: current.target_type, identifier: name, authorized_scope: scope ? scope.value.split("\n").map((line) => line.trim()).filter(Boolean) : [name],
      ...(own && objective.value.trim() ? { objective: objective.value.trim() } : {}), ...(options?.values() ? { options: options.values() } : {}) };
  } };
}

/** All targets of the form. Exactly one is open at a time; ``changed`` is called after every change of the list. */
export function targetList(first, types, files, withOptions, changed) {
  let entries = [{ target_type: first }], open = 0, editor;
  const node = h("div", { class: "stack" });
  const keep = () => { entries[open] = editor.read(); };
  const go = (index) => { if (!editor.valid()) return; keep(); open = index; draw(); };
  function draw() {
    const many = entries.length > 1;
    editor = targetEditor(entries[open], types, files, withOptions, many);
    const remove = (index) => h("button", { class: "button quiet", type: "button", "aria-label": `Remove target ${index + 1}`, onclick: () => {
      if (index !== open) keep();
      entries.splice(index, 1);
      open = index === open ? Math.max(0, Math.min(open, entries.length - 1)) : open - (index < open ? 1 : 0);
      draw();
    } }, "Remove");
    fill(node, entries.map((entry, index) => index === open
      ? h("section", { class: many ? "target-card open" : "form", "aria-label": `Target ${index + 1}` }, many && h("div", { class: "spread" }, h("h3", {}, `Target ${index + 1}`), remove(index)), editor.node)
      : h("section", { class: "target-card", "aria-label": `Target ${index + 1}` }, h("div", { class: "spread" }, h("div", {}, h("h3", {}, `${index + 1}. ${entry.identifier || "New target"}`),
        h("p", { class: "muted small" }, [targetType(entry.target_type), entry.authorized_scope && "scope " + entry.authorized_scope.join(", "), optionText(entry.options), entry.objective && "own objective"].filter(Boolean).join(" · "))),
      h("div", { class: "row" }, h("button", { class: "button quiet", type: "button", "aria-label": `Edit target ${index + 1}`, onclick: () => go(index) }, "Edit"), remove(index))))),
    h("div", { class: "row" }, h("button", { class: "button", type: "button", disabled: entries.length >= 32, onclick: () => {
      if (!editor.valid()) return;
      keep();
      entries.push({ target_type: entries[open].target_type });
      open = entries.length - 1;
      draw();
      node.querySelector("#identifier")?.focus();
    } }, "Add another target"), many && h("span", { class: "muted small" }, `${entries.length} of at most 32`)));
    changed(entries.length);
  }
  draw();
  return { node, read: () => { keep(); return structuredClone(entries); } };
}
