// The second secret of a session. The browser sends the session cookie to every port of this machine, but it keeps the
// storage of each port separate. So a local program that receives the cookie still cannot use the session.
const NAME = "treatmind-page-key", HEADER = "X-TreatMind-Page";
let key = null;

const given = location.hash.match(/^#page-key=([A-Za-z0-9_-]{43})$/);
if (given) {
  key = given[1];
  try { localStorage.setItem(NAME, key); } catch { /* without storage, the session ends with this page */ }
  history.replaceState(null, "", location.pathname + location.search);
}

/** The header for every request. Another tab may have signed in again, so the stored value comes first. */
export function pageHeaders() {
  let stored = null;
  try { stored = localStorage.getItem(NAME); } catch { /* no storage */ }
  return { [HEADER]: stored || key || "" };
}

export function forgetPageKey() {
  key = null;
  try { localStorage.removeItem(NAME); } catch { /* no storage */ }
}

export function signInAgain() {
  forgetPageKey();
  location.assign("/login");
}
