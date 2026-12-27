import { forgetPageKey, pageHeaders, signInAgain } from "./page-key.js";

// Shows a server-rendered page. The browser cannot send the second secret when it opens an address, so this program fetches the page.
async function show() {
  let response;
  try {
    response = await fetch(location.pathname + location.search, { credentials: "same-origin", cache: "no-store", headers: pageHeaders() });
  } catch {
    document.body.textContent = "The dashboard server cannot be reached.";
    return;
  }
  if (response.status === 401 || response.redirected) { signInAgain(); return; }
  const text = await response.text();
  if (!(response.headers.get("Content-Type") || "").startsWith("text/html")) {
    let message = "";
    try { message = JSON.parse(text).error; } catch { /* no message */ }
    document.body.textContent = message || `The request failed (HTTP ${response.status}).`;
    return;
  }
  const page = new DOMParser().parseFromString(text, "text/html"); // scripts in it do not run
  document.title = page.title;
  document.head.append(...page.head.querySelectorAll("style, meta[name=csrf-token]"));
  document.body.replaceChildren(...page.body.childNodes);
  document.querySelector("form[action='/logout']")?.addEventListener("submit", forgetPageKey);
}
show();
