import { get } from "./core.js";
import { pageHeaders, signInAgain } from "./page-key.js";

// One shared connection to the event stream. It is read with fetch, because EventSource cannot send the headers of the console.
const listeners = new Set(), watchers = new Set(), readers = new Set();
const BUFFER = 500, SILENCE_MS = 45000;
let source = null, position = null, retry = 0, retryTimer, silenceTimer;
export const recent = [];
export const connection = { state: "connecting", since: null, lastMessage: null, missed: null };

export const onEvent = (callback) => { listeners.add(callback); return () => listeners.delete(callback); };
/** Execution logs that have grown: {assessment or group ID: number of the newest line}, or null after an interruption. */
export const onConsole = (callback) => { readers.add(callback); return () => readers.delete(callback); };
export const onConnection = (callback) => { watchers.add(callback); callback(connection); return () => watchers.delete(callback); };

function setState(state) {
  if (connection.state === state) return;
  connection.state = state;
  connection.since = new Date();
  watchers.forEach((callback) => callback(connection));
}
function heard() {
  connection.lastMessage = new Date();
  clearTimeout(silenceTimer);
  // The server sends something at least every 15 seconds, so a long silence means a dead connection.
  silenceTimer = setTimeout(() => { setState("reconnecting"); reopen(); }, SILENCE_MS);
}
function reopen() {
  source?.abort();
  clearTimeout(retryTimer);
  retryTimer = setTimeout(connect, Math.min(30000, 1000 * 2 ** retry++));
}

const HANDLERS = {
  ready(data) {
    const returning = connection.state !== "connecting";
    position ??= String(data.position);
    retry = 0;
    heard();
    setState("live");
    if (returning) { listeners.forEach((callback) => callback(null)); readers.forEach((callback) => callback(null)); } // refresh what may have changed meanwhile
  },
  heartbeat(data) { position = String(data.position); heard(); },
  console(data) { heard(); readers.forEach((callback) => callback(data.assessments)); },
  gap(data) { connection.missed = data; watchers.forEach((callback) => callback(connection)); },
  closing(data) { if (data.reason === "session_ended") signInAgain(); else setState("reconnecting"); },
  message(event) {
    heard();
    recent.unshift(event);
    recent.length = Math.min(recent.length, BUFFER);
    listeners.forEach((callback) => callback(event));
  },
};

/** One message of the stream: lines such as "event: ready", "id: 12" and "data: {...}". */
function receive(text) {
  const fields = {};
  for (const line of text.split("\n")) {
    const [, name, value] = line.match(/^([a-z]+): ?(.*)$/) || [];
    if (name) fields[name] = value;
  }
  if (fields.id) position = fields.id;
  try {
    if (fields.data) HANDLERS[fields.event || "message"]?.(JSON.parse(fields.data));
  } catch (error) { reportError(error); } // an error of one page is no reason to close the connection
}

export async function connect() {
  source?.abort();
  const own = source = new AbortController();
  let refused = false;
  try {
    const response = await fetch("/api/v1/events/stream" + (position === null ? "" : "?after=" + encodeURIComponent(position)),
      { credentials: "same-origin", cache: "no-store", headers: { Accept: "text/event-stream", ...pageHeaders() }, signal: own.signal });
    refused = !response.ok;
    const reader = refused ? null : response.body.pipeThrough(new TextDecoderStream()).getReader();
    for (let waiting = ""; reader;) {
      const { done, value } = await reader.read();
      if (done || own.signal.aborted) break;
      const messages = (waiting + value).split("\n\n");
      waiting = messages.pop();
      messages.forEach(receive);
    }
  } catch { /* the connection failed or was closed */ }
  if (own.signal.aborted) return; // a newer connection has taken over
  setState(navigator.onLine === false ? "offline" : "reconnecting");
  reopen();
  // A refusal may mean that the session has ended; any request then leads to the sign-in page.
  if (refused) get("/api/v1/session").catch(() => {});
}
addEventListener("online", () => { retry = 0; reopen(); });
