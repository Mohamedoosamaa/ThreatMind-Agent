import { get } from "./core.js";

// One shared connection to the event stream. The browser resumes from the last event it received.
const listeners = new Set(), watchers = new Set();
const BUFFER = 500, SILENCE_MS = 45000;
let source = null, position = null, retry = 0, retryTimer, silenceTimer;
export const recent = [];
export const connection = { state: "connecting", since: null, lastMessage: null, missed: null };

export const onEvent = (callback) => { listeners.add(callback); return () => listeners.delete(callback); };
export const onConnection = (callback) => { watchers.add(callback); callback(connection); return () => watchers.delete(callback); };

function setState(state) {
  if (connection.state === state) return;
  connection.state = state;
  connection.since = new Date();
  watchers.forEach((callback) => callback(connection));
}
function heard(event) {
  connection.lastMessage = new Date();
  if (event?.lastEventId) position = event.lastEventId;
  clearTimeout(silenceTimer);
  // The server sends something at least every 15 seconds, so a long silence means a dead connection.
  silenceTimer = setTimeout(() => { setState("reconnecting"); reopen(); }, SILENCE_MS);
}
function reopen() {
  source?.close();
  clearTimeout(retryTimer);
  retryTimer = setTimeout(connect, Math.min(30000, 1000 * 2 ** retry++));
}

export function connect() {
  source?.close();
  source = new EventSource("/api/v1/events/stream" + (position === null ? "" : "?after=" + encodeURIComponent(position)));
  source.addEventListener("ready", (event) => {
    const returning = connection.state !== "connecting";
    position ??= String(JSON.parse(event.data).position);
    retry = 0;
    heard(event);
    setState("live");
    if (returning) listeners.forEach((callback) => callback(null)); // refresh what may have changed meanwhile
  });
  source.addEventListener("heartbeat", (event) => { position = String(JSON.parse(event.data).position); heard(event); });
  source.addEventListener("gap", (event) => { connection.missed = JSON.parse(event.data); watchers.forEach((callback) => callback(connection)); });
  source.addEventListener("closing", (event) => {
    if (JSON.parse(event.data).reason === "session_ended") location.assign("/login");
    else setState("reconnecting");
  });
  source.onmessage = (message) => {
    heard(message);
    const event = JSON.parse(message.data);
    recent.unshift(event);
    recent.length = Math.min(recent.length, BUFFER);
    listeners.forEach((callback) => callback(event));
  };
  source.onerror = () => {
    setState(navigator.onLine === false ? "offline" : "reconnecting");
    // The browser retries by itself unless the server refused the connection. A refusal may mean
    // that the session has ended; any request then leads to the login page.
    if (source.readyState === EventSource.CLOSED) { reopen(); get("/api/v1/session").catch(() => {}); }
  };
}
addEventListener("online", () => { retry = 0; reopen(); });
