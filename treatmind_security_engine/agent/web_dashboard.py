"""Loopback-only, read-only HTTP dashboard for persisted agent state."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from html import escape, parser
import hmac
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import sys
from datetime import datetime
from http.cookies import CookieError, SimpleCookie
from threading import BoundedSemaphore, RLock, Thread, current_thread, main_thread
import time
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

from ..events.models import AgentEvent, EventSeverity, EventType
from ..policy.engine import ExecutionPolicyConfig
from ..registry.capabilities import CapabilityService
from .sign_in import SignInGuard, mistyped, new_token, validate_token
from .dashboard_control import RuntimeDashboardController
from .evidence import EvidenceRecord, EvidenceReference
from .runtime import (SCHEMA_VERSION, AssessmentHistoryCursor, AssessmentPage, AssessmentRecord, AssessmentState,
                      TERMINAL_STATES,
                      _filesystem_kind, _record)
from .schemas import thaw_json, validate_identifier


# ``main`` attaches the platform service only to this controller; a substituted one gets the basic dashboard.
_PLATFORM_CONTROLLER = RuntimeDashboardController


def _action_name(path: str) -> str:
    """The kind of a state-changing request, without its identifiers: ``assessments.cancel``."""
    parts = path[len("/api/v1/"):].strip("/").split("/")
    return ".".join((parts[0], parts[-1])) if len(parts) > 1 else parts[0] + ".start"


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON fields are not permitted")
        result[key] = value
    return result


def _parse_query(raw: str) -> dict[str, list[str]]:
    """Strictly parse a query string, treating an absent query as no parameters.

    ``parse_qs("", strict_parsing=True)`` raises ``ValueError`` on Python 3.10 but
    returns ``{}`` on 3.11+, so every request without a query was answered 400 on
    3.10. Malformed, non-empty queries are still rejected on every version.
    """
    return parse_qs(raw, strict_parsing=True) if raw else {}


class SQLiteAssessmentReader:
    """Read-only SQLite view; opening it does not acquire runtime ownership."""

    def __init__(self, database: str | Path, *, timeout_seconds: float = 5.0,
                 local_filesystem_confirmed: bool = False):
        path = Path(database).resolve(strict=True)
        if not path.is_file():
            raise ValueError("assessment database must be an existing file")
        if not isinstance(local_filesystem_confirmed, bool):
            raise TypeError("local_filesystem_confirmed must be a boolean")
        storage_kind = _filesystem_kind(path)
        if storage_kind == "remote" or (storage_kind is None and not local_filesystem_confirmed):
            raise ValueError("dashboard database requires a verified local filesystem")
        self.database = path
        self._lock = RLock()
        uri = path.as_uri() + "?mode=ro"
        self._connection = sqlite3.connect(uri, uri=True, timeout=timeout_seconds,
                                           check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._connection.execute("PRAGMA query_only=ON")
        tables = {row[0] for row in self._connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        self._has_evidence = "evidence" in tables
        if not {"assessments", "events"}.issubset(tables):
            self._connection.close()
            raise ValueError("database does not contain TreatMind assessment tables")
        # Read-only: never migrates. Older schemas stay readable; newer ones are refused.
        self.schema_version = int(self._connection.execute("PRAGMA user_version").fetchone()[0])
        if self.schema_version > SCHEMA_VERSION:
            self._connection.close()
            raise ValueError("database schema is newer than this dashboard supports")

    def list_assessments(self) -> tuple[AssessmentRecord, ...]:
        """Legacy helper: at most the 500 OLDEST assessments, oldest first.

        Kept for backward compatibility. Use :meth:`list_assessments_page` (newest
        first, cursor-paginated, 1-100 per page) to see every assessment.
        """
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM assessments ORDER BY created_at,assessment_id LIMIT 500").fetchall()
            return tuple(_record(row) for row in rows)

    def list_assessments_page(self, *, limit: int = 100,
                              before: AssessmentHistoryCursor | None = None,
                              state: AssessmentState | None = None) -> AssessmentPage:
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer between 1 and 100")
        if before is not None and not isinstance(before, AssessmentHistoryCursor):
            raise TypeError("before must be an AssessmentHistoryCursor")
        if state is not None and not isinstance(state, AssessmentState):
            raise TypeError("state must be an AssessmentState or None")
        clauses, values = [], []
        if before is not None:
            clauses.append("(created_at < ? OR (created_at = ? AND assessment_id < ?))")
            timestamp = before.created_at.isoformat()
            values.extend((timestamp, timestamp, before.assessment_id))
        if state is not None:
            clauses.append("state=?")
            values.append(state.value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM assessments" + where +
                " ORDER BY created_at DESC,assessment_id DESC LIMIT ?", (*values, limit + 1)).fetchall()
            has_more = len(rows) > limit
            records = tuple(_record(row) for row in rows[:limit])
            cursor = (AssessmentHistoryCursor(records[-1].created_at, records[-1].assessment_id)
                      if has_more and records else None)
            return AssessmentPage(records, cursor)

    def get_assessment(self, assessment_id: str) -> AssessmentRecord:
        validate_identifier(assessment_id, "assessment_id")
        with self._lock:
            row = self._connection.execute("SELECT * FROM assessments WHERE assessment_id=?",
                                           (assessment_id,)).fetchone()
            if row is None:
                raise KeyError(assessment_id)
            return _record(row)

    def events(self, assessment_id: str, from_sequence: int = 0,
               limit: int = 25) -> tuple[AgentEvent, ...]:
        validate_identifier(assessment_id, "assessment_id")
        if isinstance(from_sequence, bool) or not isinstance(from_sequence, int) or from_sequence < 0:
            raise ValueError("from_sequence must be a nonnegative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 25:
            raise ValueError("limit must be an integer between 1 and 25")
        with self._lock:
            rows = self._connection.execute(
                "SELECT event_json FROM events WHERE assessment_id=? AND sequence>=? "
                "ORDER BY sequence LIMIT ?", (assessment_id, from_sequence, limit)).fetchall()
            return tuple(AgentEvent.from_dict(json.loads(row["event_json"])) for row in rows)

    def events_of_types(self, assessment_id: str, event_types: tuple[EventType, ...],
                        limit: int = 200) -> tuple[AgentEvent, ...]:
        """Return persisted events of the given types in sequence order (bounded)."""
        validate_identifier(assessment_id, "assessment_id")
        if not event_types or any(not isinstance(item, EventType) for item in event_types):
            raise TypeError("event_types must be a nonempty tuple of EventType values")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
            raise ValueError("limit must be an integer between 1 and 500")
        self.get_assessment(assessment_id)
        placeholders = ",".join("?" for _ in event_types)
        with self._lock:
            rows = self._connection.execute(
                "SELECT event_json FROM events WHERE assessment_id=? AND event_type IN (" + placeholders + ") "
                "ORDER BY sequence LIMIT ?",
                (assessment_id, *(item.value for item in event_types), limit)).fetchall()
            return tuple(AgentEvent.from_dict(json.loads(row["event_json"])) for row in rows)

    def plan_summary(self, assessment_id: str) -> dict[str, Any] | None:
        """Persisted planning mode and step identities, or None when no plan exists."""
        validate_identifier(assessment_id, "assessment_id")
        self.get_assessment(assessment_id)
        with self._lock:
            tables = {row[0] for row in self._connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "plans" not in tables:
                return None
            row = self._connection.execute("SELECT plan_json FROM plans WHERE assessment_id=?",
                                           (assessment_id,)).fetchone()
        if row is None:
            return None
        plan = json.loads(row["plan_json"])
        return {"plan_id": plan["plan_id"], "planning_mode": plan["planning_mode"],
                "step_count": len(plan["steps"]),
                "steps": [{"step_id": step["step_id"], "tool_id": step["tool_id"],
                           "operation_id": step["operation_id"]} for step in plan["steps"]]}

    def evidence_references(self, assessment_id: str, limit: int = 25) -> tuple[EvidenceReference, ...]:
        validate_identifier(assessment_id, "assessment_id")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 25:
            raise ValueError("limit must be an integer between 1 and 25")
        self.get_assessment(assessment_id)
        if not self._has_evidence:
            return ()
        with self._lock:
            rows = self._connection.execute(
                "SELECT evidence_id,assessment_id,tool_id,sha256,byte_size,created_at,payload_json "
                "FROM evidence WHERE assessment_id=? ORDER BY created_at,evidence_id LIMIT ?",
                (assessment_id, limit)).fetchall()
            references = []
            for row in rows:
                reference = EvidenceReference(row["evidence_id"], row["assessment_id"], row["tool_id"],
                                              row["sha256"], row["byte_size"],
                                              datetime.fromisoformat(row["created_at"]))
                EvidenceRecord(reference, json.loads(row["payload_json"]))
                references.append(reference)
            return tuple(references)

    def close(self) -> None:
        with self._lock:
            self._connection.close()


_FRONTEND_ASSETS = {
    "index.html": ("text/html; charset=utf-8", "index.html"),
    "styles.css": ("text/css; charset=utf-8", "styles.css"),
    "icon.svg": ("image/svg+xml", "icon.svg"),
    **{name: ("text/javascript; charset=utf-8", name) for name in (
        "app.js", "core.js", "charts.js", "live.js", "pages-overview.js", "pages-tools.js", "pages-assessments.js",
        "pages-results.js", "pages-events.js", "preview.js", "page-key.js", "basic.js", "console.js", "pages-groups.js", "target-form.js")},
}

# Browsers send a cookie to every port of this machine, so another local program can receive the session cookie. No setting
# of a cookie prevents that. The storage of a page is separate for each port. So the console keeps a second secret there and
# sends it in this header, and the cookie alone opens nothing but the files of the console, which contain no data.
PAGE_KEY_HEADER = "X-TreatMind-Page"
# What a server-rendered page gives to a browser that did not send the header: no data, only the program that fetches the page.
_PAGE_WITHOUT_DATA = (b"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">"
                      b"<title>TreatMind</title><script type=module src=\"/app/basic.js\"></script></head><body><p>Loading\xe2\x80\xa6</p>"
                      b"<noscript>This page needs JavaScript. Programs can use the API with the dashboard token.</noscript></body></html>")


# Sent with every answer, also with errors and live streams. No HSTS: the dashboard is plain HTTP on this machine.
SECURITY_HEADERS = (
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
                                "img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"),  # the same as "frame-ancestors", for programs that do not know it
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


_REPORT_TYPES = {"json": "application/json", "html": "text/html", "csv": "text/csv", "pdf": "application/pdf"}


def _same(supplied: str, expected: str) -> bool:
    """Constant-time comparison. ``compare_digest`` refuses text with non-ASCII characters, so compare bytes."""
    return hmac.compare_digest(supplied.encode("utf-8", "surrogateescape"), expected.encode("utf-8"))


def _length(text: str, maximum: int) -> int | None:
    """The value of a Content-Length header, or None. ``isdigit`` alone also accepts characters such as a superscript two."""
    if not text.isascii() or not text.isdigit() or len(text) > 9 or int(text) > maximum:
        return None
    return int(text)


def _json_object(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except RecursionError:
        raise ValueError("the JSON is nested too deeply") from None


class _DashboardHTTPServer(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True
    request_queue_size = 128  # with a short queue, a burst of connections makes the next one wait for seconds
    session_lifetime_seconds = 8 * 60 * 60
    maximum_sessions = 256
    request_seconds = 10.0           # for a complete request, headers and body
    maximum_unfinished_requests = 64
    maximum_event_streams = 16

    def __init__(self, address, handler, reader: SQLiteAssessmentReader,
                 controller: RuntimeDashboardController | None = None,
                 capability_service: CapabilityService | None = None, platform=None):
        self.reader = reader
        self.platform = platform
        self.api = None
        if platform is not None:
            from .platform_api import PlatformAPI
            self.api = PlatformAPI(platform)
        self.event_stream_slots = BoundedSemaphore(self.maximum_event_streams)
        self.live_streams = 0
        self.open_connections = set()
        self.unfinished: dict[Any, float] = {}  # connections whose request is not complete yet, oldest first
        self.accepted_connections = 0
        self.last_loop = time.monotonic()       # the loop that accepts connections sets it about twice a second
        self.guard: SignInGuard | None = None
        self.stream_slots = BoundedSemaphore(8)
        self.controller = controller
        self.capability_service = capability_service
        self.auth_lock = RLock()
        self.sessions: dict[str, dict[str, Any]] = {}
        super().__init__(address, handler)
        if platform is not None:
            platform.attach_server(self)

    def process_request(self, request, client_address):
        with self.auth_lock:
            if len(self.unfinished) >= self.maximum_unfinished_requests:
                self._drop(next(iter(self.unfinished)))
            self.accepted_connections += 1
            self.open_connections.add(request)
            self.unfinished[request] = time.monotonic()
        super().process_request(request, client_address)

    def request_complete(self, request) -> None:
        with self.auth_lock:
            self.unfinished.pop(request, None)

    def service_actions(self):
        """Called about twice a second. A client that sends its request too slowly loses its connection."""
        super().service_actions()
        self.last_loop = time.monotonic()
        with self.auth_lock:
            limit = time.monotonic() - self.request_seconds
            for request in [item for item, started in self.unfinished.items() if started <= limit]:
                self._drop(request)

    def _drop(self, request) -> None:
        self.unfinished.pop(request, None)
        try:
            if os.name == "nt":  # there, a thread that waits for data notices only that its connection is closed
                socket.close(request.detach())
            else:
                request.shutdown(socket.SHUT_RDWR)  # its thread notices and ends
        except OSError:
            pass  # closed in the meantime

    def handle_error(self, request, client_address):
        """A connection that ended early is no error of the dashboard. Everything else is reported by ``_guarded``."""
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)

    def shutdown_request(self, request):
        with self.auth_lock:
            self.open_connections.discard(request)
            self.unfinished.pop(request, None)
        super().shutdown_request(request)

    def server_close(self):
        try:
            if self.platform is not None:
                self.platform.stop_streams()  # connection threads are joined below, so open streams must end first
            # A client that has sent nothing yet would keep its thread waiting for ever. Answers in progress continue.
            with self.auth_lock:
                for request in tuple(self.unfinished):
                    self._drop(request)
                waiting = tuple(self.open_connections)
            for connection in waiting:
                try:
                    connection.shutdown(socket.SHUT_RD)
                except OSError:
                    pass  # closed in the meantime
            super().server_close()
        finally:
            try:
                if self.platform is not None and self.platform.groups is not None:
                    self.platform.groups.stop()
                if self.controller is not None:
                    self.controller.close()
            finally:
                try:
                    if self.platform is not None:
                        self.platform.close()
                finally:
                    self.reader.close()


_STYLE = ("*{box-sizing:border-box}body{margin:0;background:#07111f;color:#e7eef8;font:14px/1.5 Segoe UI,system-ui,sans-serif}"
          ".layout{min-height:100vh;display:grid;grid-template-columns:238px minmax(0,1fr)}"
          ".sidebar{background:#0a1728;border-right:1px solid #1d3047;padding:1.35rem 1rem;display:flex;flex-direction:column;gap:1.5rem}"
          ".brand{display:flex;gap:.75rem;align-items:center;padding:.35rem .5rem;color:#f5f9ff;text-decoration:none;font-size:1.05rem;font-weight:750}"
          ".brand-mark{display:grid;place-items:center;width:2rem;height:2rem;border-radius:.65rem;background:#0f7ba7;color:#dcfbff;font-weight:800}"
          ".side-label{color:#7790aa;text-transform:uppercase;letter-spacing:.12em;font-size:.68rem;padding:0 .65rem}"
          ".side-nav{display:grid;gap:.3rem}.side-nav a{color:#a9bbce;text-decoration:none;padding:.62rem .7rem;border-radius:.55rem}"
          ".side-nav a:hover,.side-nav a:focus{background:#12263c;color:#fff;outline:none}"
          ".main{min-width:0;padding:1.3rem clamp(1rem,3vw,2.5rem) 3rem}.topbar{display:flex;align-items:center;justify-content:space-between;gap:1rem;border-bottom:1px solid #1c2d42;padding:.25rem 0 1.1rem;margin-bottom:1.4rem}"
          ".topbar h1{font-size:1.3rem;margin:0;color:#f3f8ff}.muted,.empty{color:#8ca2ba}.empty{font-style:italic}"
          "h1,h2,h3{line-height:1.25}h2{font-size:1rem;color:#dce9f7;margin:1.5rem 0 .8rem}"
          "table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem;background:#0b192a;border:1px solid #1d3047;border-radius:.7rem;overflow:hidden}"
          "th,td{border-bottom:1px solid #1a2a3d;padding:.7rem .8rem;text-align:left;vertical-align:top;font-size:.88rem}"
          "th{background:#101f32;color:#9db5cd;font-size:.75rem;text-transform:uppercase;letter-spacing:.06em}"
          "a{color:#58c5ef}.badge{display:inline-block;padding:.13rem .55rem;border-radius:999px;border:1px solid #29415b;background:#13263b;color:#c6d9ed;font-size:.75rem;font-weight:650}"
          ".AVAILABLE,.SELECTED,.PLANNED,.COMPLETED{background:#10372f;border-color:#1d6b56;color:#8ee3c2}"
          ".UNVERIFIED,.REPLACED_BY_FALLBACK{background:#102e43;border-color:#176184;color:#8cddfa}"
          ".MISCONFIGURED,.NO_ALTERNATIVE,.DISABLED{background:#392b14;border-color:#78561d;color:#f4cf7c}"
          ".UNAVAILABLE,.NOT_COVERED,.FAILED,.HARD_STOP,.NOT_EXECUTED{background:#3b2028;border-color:#793441;color:#ffabb5}"
          ".UNKNOWN{background:#252b35;color:#c4ccd7}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.75rem;margin:.6rem 0 1rem}"
          ".card{background:#0b192a;border:1px solid #1d3047;border-radius:.75rem;padding:.85rem 1rem;min-width:0}"
          ".card b{display:block;font-size:1.45rem;color:#f2f7ff}.card span{color:#8ca2ba;font-size:.8rem}"
          ".error{color:#ffabb5;font-weight:650}.sidebar form{margin-top:auto}.sidebar button,.main button,.login-card button{font:inherit;color:#dce9f7;background:#11243a;border:1px solid #29415b;border-radius:.5rem;padding:.5rem .75rem;cursor:pointer}"
          ".sidebar button:hover,.main button:hover,.login-card button:hover{border-color:#37b9e8}.login-card{max-width:28rem;margin:10vh auto;background:#0b192a;border:1px solid #1d3047;border-radius:1rem;padding:1.5rem}"
          ".login-card input{display:block;width:100%;margin:.4rem 0 1rem;background:#07111f;color:#fff;border:1px solid #29415b;border-radius:.5rem;padding:.7rem}"
          "@media(max-width:760px){.layout{grid-template-columns:1fr}.sidebar{position:static;border-right:0;border-bottom:1px solid #1d3047;padding:.8rem}.side-nav{display:flex;overflow:auto}.side-label{display:none}.sidebar form{margin:0 0 0 auto}.main{padding:1rem}.topbar{margin-bottom:1rem}table{display:block;overflow:auto;white-space:nowrap}}")


def _page(title: str, content: str, *, csrf_token: str | None = None) -> str:
    csrf_meta = ("<meta name=csrf-token content=\"" + escape(csrf_token, quote=True) + "\">"
                 if csrf_token is not None else "")
    logout = ("<form method=post action=\"/logout\"><input type=hidden name=csrf_token value=\"" +
              escape(csrf_token, quote=True) + "\"><button type=submit>Log out</button></form>"
              if csrf_token is not None else "")
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content=\"width=device-width,initial-scale=1\">" + csrf_meta +
            "<title>" + escape(title) + " · TreatMind</title><style>" + _STYLE + "</style></head><body>"
            "<div class=layout><aside class=sidebar><a class=brand href=\"/app/\"><span class=brand-mark>TM</span>"
            "<span>TreatMind<br><small class=muted>Security operations</small></span></a>"
            "<span class=side-label>Workspace</span><nav class=side-nav>"
            "<a href=\"/app/#/overview\">Overview</a><a href=\"/\">Assessments</a>"
            "<a href=\"/capabilities\">Capabilities</a><a href=\"/app/#/settings\">Settings</a></nav>" +
            logout + "</aside><main class=main><header class=topbar><h1>" + escape(title) +
            "</h1><span class=muted>Local dashboard</span></header>" + content + "</main></div></body></html>")


def _login_page(csrf_token: str, *, invalid: bool = False, wait: int = 0) -> str:
    error = "<p class=error role=alert>Login failed. Check the token and try again.</p>" if invalid else ""
    if wait:
        error = ("<p class=error role=alert>Too many wrong sign-ins. Try again in " + str(wait) + " seconds. "
                 "Browsers that signed in here before have a limit of their own.</p>")
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
            "<title>TreatMind Dashboard Login</title><style>" + _STYLE + "</style></head><body>"
            "<main class=login-card><span class=brand-mark>TM</span><h1>TreatMind Dashboard</h1>" + error +
            "<form method=post action=\"/login\" autocomplete=off>"
            "<input type=hidden name=csrf_token value=\"" + escape(csrf_token, quote=True) + "\">"
            "<label for=dashboard-token>Dashboard token</label>"
            "<input id=dashboard-token name=token type=password required autocomplete=new-password>"
            "<button type=submit>Log in</button></form></main></body></html>")


def _badge(value: Any) -> str:
    text = "—" if value is None else str(value)
    return "<span class=\"badge " + escape(text, quote=True) + "\">" + escape(text) + "</span>"


def _names(values) -> str:
    return escape(", ".join(values)) if values else "—"


def _capability_payload(records, planning_settings) -> dict[str, Any]:
    return {"overview": CapabilityService.overview(records), "fallback_settings": planning_settings,
            "items": [record.to_dict() for record in records]}


INDEX_PAGE_SIZE = 100
DETAIL_EVENT_LIMIT = 25
DETAIL_EVIDENCE_LIMIT = 25


def _truncation_notice(shown: int, limit: int, noun: str, more_href: str) -> str:
    """State plainly when a page shows only the first ``limit`` items."""
    if shown < limit:
        return ""
    text = "Showing the first " + str(limit) + " " + noun + "; more may exist."
    if more_href:
        text += " Continue with <code>" + escape(more_href) + "</code> (JSON API)."
    return "<p class=empty>" + text + "</p>"


def _capabilities_html(payload: dict[str, Any], tools: list[dict[str, Any]] | None = None) -> str:
    """``tools`` comes from the tool registry of the console, so that both pages give the same answer."""
    if tools is None:
        overview = payload["overview"]
        labels = (("total", "Registered"), ("available", "Available (verified)"), ("unverified", "Unverified"),
                  ("misconfigured", "Misconfigured"), ("unavailable", "Unavailable"), ("unknown", "Unknown"))
        explanation = ("<em>Available</em> requires a passed offline operation self-test; tools whose "
                       "prerequisites are present but untested are <em>Unverified</em>.")
    else:
        from .tool_catalog import ToolCatalog
        overview = ToolCatalog.summary(tools)
        labels = (("total", "Registered"), ("ready", "Ready"), ("operational", "Proven to work"),
                  ("verification_failed", "Failed their test"), ("stale_verification", "Test out of date"),
                  ("never_tested", "Never tested"))
        explanation = ("<em>Ready</em> means that everything the tool needs is present. <em>Proven to work</em> means that the real "
                       "tool gave the expected result in a controlled run on this system. The groups overlap.")
    known = {item["tool_id"]: item for item in tools or ()}
    cards = "".join("<div class=card><b>" + str(overview[key]) + "</b>" + escape(label) + "</div>" for key, label in labels)
    settings = payload["fallback_settings"]
    if settings is None:
        settings_html = "<p class=empty>Planner fallback settings are not known to this read-only dashboard.</p>"
    else:
        settings_html = ("<p>Tool capability fallback: " + _badge("enabled" if settings["tool_fallback_enabled"] else "disabled") +
                         " · Provider configured: " + _badge("yes" if settings["provider_configured"] else "no") +
                         " · Provider: " + _badge(settings.get("provider") or "none") +
                         (" · Model: <code>" + escape(settings["provider_model"]) + "</code>"
                          if settings.get("provider_model") else "") +
                         (" · Configuration error: " + _badge(settings["provider_configuration_error"])
                          if settings.get("provider_configuration_error") else "") +
                         " · Provider fallback to deterministic planning: " +
                         _badge({True: "enabled", False: "disabled", None: "not applicable"}[settings["provider_fallback_enabled"]]) + "</p>")
    rows = "".join(
        "<tr><td><b>" + escape(item["display_name"]) + "</b><br><code>" + escape(item["tool_id"]) + "</code></td><td>" +
        (_badge(known[item["tool_id"]]["readiness_status"]) + "</td><td>" + _badge(known[item["tool_id"]]["operational_status"])
         if item["tool_id"] in known else
         _badge(item["status"]) + "<br><small>" + escape(item["reason_code"]) + "</small></td><td>" +
         _badge(item["operational_readiness"]) + "<br><small>" + escape(item["verification"]) + "</small>") + "</td><td>" +
        _names(item["missing_dependencies"]) + "</td><td>" + _names(item["missing_executables"]) + "</td><td>" +
        _names(item["missing_configuration"]) + "</td><td>" +
        ("not required" if item["auth_items_required"] == 0 else
         ("configured" if item["auth_configured"] else str(item["auth_items_missing"]) + " missing")) + "</td><td>" +
        escape(item["permission_status"]) + "</td><td>" + _names(item["supported_target_types"]) + "</td><td>" +
        _names(item["supported_operations"]) + "</td><td>" + escape(item["safety_classification"]) + "</td><td>" +
        escape(item["inspected_at"] or "—") + "</td><td>" +
        escape(known[item["tool_id"]]["operational_reason"]
               if known.get(item["tool_id"], {}).get("readiness_status") == "READY" else item["reason"]) + "</td></tr>"
        for item in payload["items"])
    table = ("<table><thead><tr><th>Tool</th>" + ("<th>Status</th><th>Readiness</th>" if tools is None else
                                                     "<th>Readiness</th><th>Controlled test</th>") + "<th>Missing dependencies</th>"
             "<th>Missing executables</th><th>Missing configuration</th><th>Authentication</th><th>Permissions</th>"
             "<th>Targets</th><th>Operations</th><th>Safety</th><th>Last inspected</th><th>Reason</th></tr></thead><tbody>" +
             rows + "</tbody></table>") if payload["items"] else "<p class=empty>No capabilities are registered.</p>"
    return ("<h1>Capabilities</h1><p>Live inspection of this process's environment. Inspection never runs a scanner "
            "or contacts a target. " + explanation + "</p><div class=cards>" + cards +
            "</div><h2>Fallback settings</h2>" + settings_html + "<h2>Capability details</h2>" + table)


def _planning_payload(reader: "SQLiteAssessmentReader", assessment_id: str) -> dict[str, Any]:
    plan = reader.plan_summary(assessment_id)
    source = reader.events_of_types(assessment_id, (EventType.PLANNING_SOURCE,))
    provider = reader.events_of_types(assessment_id, (EventType.AI_PLANNER_UNAVAILABLE,))
    recorded = thaw_json(source[-1].payload) if source else None
    return {"assessment_id": assessment_id,
            "planning_source": plan["planning_mode"] if plan else None,
            "plan": plan, "recorded_source": recorded,
            "provider_fallback_events": [{"sequence": item.sequence, "timestamp": item.timestamp.isoformat(),
                                          **thaw_json(item.payload)} for item in provider]}


def _fallback_payload(reader: "SQLiteAssessmentReader", assessment_id: str) -> dict[str, Any]:
    tool = reader.events_of_types(assessment_id, (EventType.TOOL_FALLBACK_SELECTED, EventType.TOOL_FALLBACK_REJECTED))
    provider = reader.events_of_types(assessment_id, (EventType.AI_PLANNER_UNAVAILABLE,))
    return {"assessment_id": assessment_id,
            "tool_fallbacks": [{"sequence": item.sequence, "event_type": item.event_type.value,
                                **thaw_json(item.payload)} for item in tool],
            "provider_fallbacks": [{"sequence": item.sequence, "timestamp": item.timestamp.isoformat(),
                                    **thaw_json(item.payload)} for item in provider]}


def _coverage_payload(reader: "SQLiteAssessmentReader", assessment_id: str) -> dict[str, Any]:
    events = reader.events_of_types(assessment_id, (EventType.COVERAGE_REPORTED,))
    latest = {}
    for item in events:
        latest[item.payload.get("phase", "planned")] = thaw_json(item.payload)
    return {"assessment_id": assessment_id, "recorded": bool(latest),
            "planned": latest.get("planned"), "executed": latest.get("executed")}


def _assessment_capability_html(reader: "SQLiteAssessmentReader", assessment_id: str) -> str:
    planning = _planning_payload(reader, assessment_id)
    source = planning["planning_source"]
    label = {"llm": "Provider-assisted planning", "deterministic": "Deterministic planning"}.get(source, "Not planned")
    html = "<h2>Planning source</h2><p>" + _badge(label) + "</p>"
    for item in planning["provider_fallback_events"]:
        html += ("<p>Provider planning was not used (" + escape(str(item.get("reason_code"))) + "); " +
                 ("the deterministic plan was used instead." if item.get("fallback_used") else
                  "deterministic fallback was disabled, so planning failed.") + "</p>")
    fallbacks = _fallback_payload(reader, assessment_id)["tool_fallbacks"]
    html += "<h2>Tool fallback decisions</h2>"
    if not fallbacks:
        html += "<p class=empty>No tool fallback decisions were recorded.</p>"
    else:
        html += ("<table><thead><tr><th>Unavailable capability</th><th>Reason</th><th>Outcome</th><th>Selected</th>"
                 "<th>Policy</th><th>Coverage</th><th>Rejected alternatives</th></tr></thead><tbody>" + "".join(
                     "<tr><td>" + escape(item["original_tool_id"] + "." + item["original_operation_id"]) + "</td><td>" +
                     escape(item["failure_reason_code"]) + "</td><td>" + _badge(item["outcome"]) + "</td><td>" +
                     escape((item["selected_tool_id"] or "—") + ("." + item["selected_operation_id"]
                                                                 if item["selected_operation_id"] else "")) +
                     "</td><td>" + escape(item["policy_result"] or "—") + "</td><td>" + escape(item["coverage"]) +
                     (" (does not cover: " + _names(item["does_not_cover"]) + ")" if item["does_not_cover"] else "") +
                     "</td><td>" + (escape("; ".join(r["tool_id"] + ": " + r["reason_code"] for r in item["rejected"]))
                                    or "—") + "</td></tr>" for item in fallbacks) + "</tbody></table>")
    coverage = _coverage_payload(reader, assessment_id)
    html += "<h2>Assessment coverage</h2>"
    report = coverage["executed"] or coverage["planned"]
    if report is None:
        return html + "<p class=empty>Coverage was not recorded for this assessment.</p>"
    percent = report["fully_covered_percent"]
    html += ("<p>Phase: " + escape(report["phase"]) + " · Requested capabilities: " + str(report["requested_count"]) +
             " · Fully covered: " + str(report["fully_covered_count"]) +
             (" (" + str(percent) + "%)" if percent is not None else "") +
             " · Partially covered: " + str(report["partially_covered_count"]) +
             " · Not covered: " + str(report["not_covered_count"]) +
             (" · Executed successfully: " + str(report["executed_completed_count"]) if report["phase"] == "executed" else "") +
             "</p>" + ("<p class=error>Coverage is reduced.</p>" if report["reduced"] else ""))
    if not report["items"]:
        return html + "<p class=empty>No registered capability applies to this target type.</p>"
    return html + ("<table><thead><tr><th>Capability</th><th>Status</th><th>Reason</th><th>Capability state</th>"
                   "<th>Replaced by</th><th>Execution</th></tr></thead><tbody>" + "".join(
                       "<tr><td>" + escape(item["tool_id"] + "." + item["operation_id"]) + "</td><td>" +
                       _badge(item["status"]) + "</td><td>" + escape(item["reason_code"]) + "</td><td>" +
                       escape(item["capability_status"] or "—") + "</td><td>" +
                       escape(item["replaced_by_tool_id"] or "—") +
                       (" (" + escape(item["replacement_coverage"]) + ")" if item["replacement_coverage"] else "") +
                       "</td><td>" + (_badge(item["execution"]) if item["execution"] else "—") + "</td></tr>"
                       for item in report["items"]) + "</tbody></table>")


def create_dashboard_server(database: str | Path, *, host: str = "127.0.0.1", port: int = 8765,
                            access_token: str | None = None,
                            local_filesystem_confirmed: bool = False,
                            control_service: RuntimeDashboardController | None = None,
                            capability_service: CapabilityService | None = None, platform=None):
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("web dashboard may bind only to loopback")
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("port must be an integer between 0 and 65535")
    validate_token(access_token)
    if control_service is not None and not isinstance(control_service, RuntimeDashboardController):
        raise TypeError("control_service must be a RuntimeDashboardController or None")
    if capability_service is not None and not isinstance(capability_service, CapabilityService):
        raise TypeError("capability_service must be a CapabilityService or None")
    if platform is not None:
        from .platform_service import PlatformService
        if not isinstance(platform, PlatformService):
            raise TypeError("platform must be a PlatformService or None")
    reader = SQLiteAssessmentReader(database, local_filesystem_confirmed=local_filesystem_confirmed)
    if platform is not None and platform.database != reader.database:
        reader.close()
        raise ValueError("dashboard reader and platform service must use the same database")
    if (control_service is not None and
            Path(control_service.runtime.repository.database).resolve() != reader.database):
        reader.close()
        raise ValueError("dashboard reader and controller must use the same database")

    class Handler(BaseHTTPRequestHandler):
        server_version = "TreatMindLocalDashboard/1"
        _answer_started = _body_read = False
        command = None
        timeout = _DashboardHTTPServer.request_seconds  # for each single read or write

        def parse_request(self) -> bool:
            complete = super().parse_request()
            if self.command != "POST":
                self.server.request_complete(self.connection)
            return complete

        def finish(self) -> None:
            """Read what a refused request still sends. Otherwise the connection is aborted, and the client may lose the answer, above all on Windows."""
            if self.command == "POST" and not self._body_read:
                length = _length(self.headers.get("Content-Length", ""), 65536) if getattr(self, "headers", None) is not None else None
                try:
                    if length:
                        self.connection.settimeout(2.0)  # it still counts as unfinished, so the limits for those apply
                        self.rfile.read(length)
                except (OSError, ValueError):
                    pass
            super().finish()

        def _body(self, length: int) -> bytes:
            self._body_read = True
            body = self.rfile.read(length)
            self.server.request_complete(self.connection)
            return body

        def version_string(self) -> str:
            return self.server_version  # without the Python version

        def end_headers(self) -> None:
            for name, value in SECURITY_HEADERS:
                self.send_header(name, value)
            super().end_headers()

        def send_response(self, code, message=None) -> None:
            self._answer_started = True
            super().send_response(code, message)

        def send_error(self, code, message=None, explain=None) -> None:
            if self.command is None:  # a broken first line: Python before 3.13 would answer without status and headers
                self.request_version = "HTTP/1.0"
            super().send_error(code, message, explain)

        def _guarded(self, action) -> None:
            """Last safety net: an unforeseen error is answered and shown in system health, without data from the request."""
            self._answer_started = False
            try:
                urlsplit(self.path)
            except ValueError:
                self._json(400, {"error": "invalid address"})
                return
            try:
                action()
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                self.close_connection = True
            except Exception as exc:
                self.close_connection = True
                self._report("api.request_failed", "FAILED", EventSeverity.ERROR, error_type=type(exc).__name__)
                if not self._answer_started:
                    self._json(500, {"error": "The dashboard could not complete this request."})

        def _send(self, status: int, body: bytes, content_type: str,
                  extra_headers: tuple[tuple[str, str], ...] = ()) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for name, value in extra_headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, value: Any) -> None:
            self._send(status, json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"),
                       "application/json; charset=utf-8")

        def _cookie(self, name: str) -> str | None:
            parsed = SimpleCookie()
            try:
                parsed.load(self.headers.get("Cookie", ""))
            except CookieError:
                return None
            morsel = parsed.get(name)
            return morsel.value if morsel is not None else None

        def _host_origin_valid(
                self, *, require_origin: bool = False, allow_null_origin: bool = False
            ) -> bool:            
            try:
                host_parts = urlsplit("//" + self.headers.get("Host", ""))
                host_name, host_port = host_parts.hostname, host_parts.port
            except ValueError:
                self._json(400, {"error": "invalid host"})
                return False
            if host_name not in {"127.0.0.1", "::1", "localhost"} or host_port != self.server.server_port:
                self._json(400, {"error": "invalid host"})
                return False
            origin = self.headers.get("Origin")
            if origin == "null" and allow_null_origin:
                origin = None
            if require_origin and not origin:
                self._json(403, {"error": "origin rejected"})
                return False
            if origin:
                try:
                    origin_parts = urlsplit(origin)
                    origin_name, origin_port = origin_parts.hostname, origin_parts.port
                except ValueError:
                    self._json(403, {"error": "origin rejected"})
                    return False
                if (origin_parts.scheme != "http" or origin_name != host_name or origin_port != host_port or
                        origin_parts.username is not None or origin_parts.password is not None or
                        origin_parts.path not in {"", "/"} or origin_parts.query or origin_parts.fragment):
                    self._json(403, {"error": "origin rejected"})
                    return False
            return True

        def _unauthorized(self, *, redirect: bool = True) -> None:
            path = urlsplit(self.path).path
            if redirect and self.command == "GET" and not path.startswith("/api/") and path != "/login":
                self._send(303, b"", "text/plain; charset=utf-8", (("Location", "/login"),))
                return
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer realm="TreatMind Local"')
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _authorized(self) -> bool:
            self._auth_kind = None
            self._auth_session = None
            sign_out = self.command == "POST" and urlsplit(self.path).path == "/logout"
            if not self._host_origin_valid(allow_null_origin=sign_out):  # ``_logout`` looks at "null" more closely
                return False
            supplied = self.headers.get("Authorization", "")
            if supplied:
                accepted, wait = self.server.guard.program(supplied[len("Bearer "):] if supplied.startswith("Bearer ") else "")
                if wait:
                    self._refused_for(wait)
                    self._send(429, b'{"error":"Too many wrong sign-ins. Try again later."}', "application/json; charset=utf-8",
                               (("Retry-After", str(wait)),))
                    return False
                if not accepted:
                    self._unauthorized()
                    return False
                self._auth_kind = "bearer"
                return True
            session_id = self._cookie("treatmind_session")
            if session_id:
                with self.server.auth_lock:
                    session = self.server.sessions.get(session_id)
                    if session is not None and session["expires_at"] <= time.monotonic():
                        self.server.sessions.pop(session_id, None)
                        session = None
                if session is not None and self._from_the_console(session):
                    self._auth_kind = "session"
                    self._auth_session = session
                    return True
                if session is not None:
                    return False  # answered already
            self._unauthorized()
            return False

        def _from_the_console(self, session: dict[str, Any]) -> bool:
            """Whether the request may use the session. The cookie alone is not enough: other local programs can have it too."""
            path, supplied = urlsplit(self.path).path, self.headers.get(PAGE_KEY_HEADER)
            if supplied is not None:
                if _same(supplied, session["page_key"]):
                    return True
            elif self.command == "GET" and (path == "/app" or path.startswith("/app/")) or self.command == "POST" and path == "/logout":
                return True  # files without data, and a form that needs the CSRF value, which the cookie alone cannot read
            elif self.command == "GET" and (path in {"/", "/capabilities"} or path.startswith("/assessment/")):
                self._send(200, _PAGE_WITHOUT_DATA, "text/html; charset=utf-8")
                return False
            self._unauthorized(redirect=False)
            return False

        def _refused_for(self, wait: int) -> None:
            count = self.server.guard.report()
            if count:
                self._report("auth.login_limited", "REJECTED", EventSeverity.WARNING, refused_attempts=count, wait_seconds=wait)

        def _login_form(self, status: int = 200, *, wait: int = 0) -> None:
            nonce, csrf = self.server.guard.form_ticket()
            cookie = f"treatmind_login={nonce}; HttpOnly; SameSite=Lax; Path=/; Max-Age={self.server.guard.FORM_SECONDS}"
            self._send(status, _login_page(csrf, invalid=status == 401, wait=wait).encode("utf-8"), "text/html; charset=utf-8",
                       (("Set-Cookie", cookie), *((("Retry-After", str(wait)),) if wait else ())))

        def _sent_by_a_form(self, sites: set[str]) -> bool:
            """Because of "Referrer-Policy: no-referrer", browsers send forms with the origin "null". Then other headers, which no page can set, must show the way."""
            if self.headers.get("Origin") in (None, "null") and (
                    self.headers.get("Sec-Fetch-Mode") != "navigate"
                    or self.headers.get("Sec-Fetch-Dest") != "document"
                    or self.headers.get("Sec-Fetch-User") != "?1"
                    or self.headers.get("Sec-Fetch-Site") not in sites):
                self._json(403, {"error": "origin rejected"})
                return False
            return True

        def _login(self) -> None:
            if not self._host_origin_valid(allow_null_origin=True):
                return
            if not self._sent_by_a_form({"none", "same-origin"}):
                return
            length = _length(self.headers.get("Content-Length", ""), 4096)
            if length is None:
                self._json(413, {"error": "login request is too large or invalid"})
                return
            if self.headers.get_content_type().casefold() != "application/x-www-form-urlencoded":
                self._json(415, {"error": "form submission is required"})
                return
            try:
                form = parse_qs(self._body(length).decode("utf-8"),
                                keep_blank_values=True, strict_parsing=True, max_num_fields=2)
            except (UnicodeDecodeError, ValueError):
                self._json(400, {"error": "login request rejected"})
                return
            nonce = self._cookie("treatmind_login")
            supplied_csrf = form.get("csrf_token", [""])[0] if set(form) == {"csrf_token", "token"} else ""
            if (len(form.get("csrf_token", [])) != 1 or len(form.get("token", [])) != 1 or
                    not self.server.guard.form_valid(nonce, supplied_csrf)):
                self._json(403, {"error": "login request rejected"})
                return
            browser = self._cookie("treatmind_browser")
            accepted, wait = self.server.guard.browser(form["token"][0], browser)
            if wait:
                self._refused_for(wait)
                self._login_form(429, wait=wait)
                return
            if not accepted:
                self._report("auth.login_failed", "REJECTED", EventSeverity.WARNING)
                self._login_form(401)
                return
            now = time.monotonic()
            session_id = secrets.token_urlsafe(32)
            session_csrf = secrets.token_urlsafe(32)
            page_key = secrets.token_urlsafe(32)
            with self.server.auth_lock:
                self.server.sessions = {
                    key: value for key, value in self.server.sessions.items()
                    if value["expires_at"] > now
                }
                if len(self.server.sessions) >= self.server.maximum_sessions:
                    self._json(503, {"error": "session capacity reached"})
                    return
                self.server.sessions[session_id] = {
                    "csrf_token": session_csrf,
                    "page_key": page_key,
                    "expires_at": now + self.server.session_lifetime_seconds,
                }
            session_cookie = (f"treatmind_session={session_id}; HttpOnly; SameSite=Strict; Path=/; "
                              f"Max-Age={self.server.session_lifetime_seconds}")
            # Opens nothing. It only gives this browser its own counter for wrong attempts. No "Secure": this is plain local HTTP.
            browser_cookie = (f"treatmind_browser={self.server.guard.remember(browser)}; HttpOnly; SameSite=Strict; Path=/login; "
                              f"Max-Age={self.server.guard.KNOWN_SECONDS}")
            clear_login_cookie = "treatmind_login=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            self._report("auth.login_succeeded", "ACCEPTED")
            # The console needs the platform service; without it the basic pages remain the entry point.
            landing = "/app/" if self.server.platform is not None else "/"
            self._send(303, b"", "text/plain; charset=utf-8",
                       # Browsers keep the part behind "#" for themselves: it is sent to no server. The page removes it at once.
                       (("Location", f"{landing}#page-key={page_key}"), ("Set-Cookie", session_cookie), ("Set-Cookie", browser_cookie),
                        ("Set-Cookie", clear_login_cookie)))

        def _logout(self) -> None:
            if self._auth_kind != "session" or self._auth_session is None:
                self._unauthorized()
                return
            if not self._sent_by_a_form({"same-origin"}):
                return
            length = _length(self.headers.get("Content-Length", ""), 2048)
            if (length is None or
                    self.headers.get_content_type().casefold() != "application/x-www-form-urlencoded"):
                self._json(400, {"error": "logout request rejected"})
                return
            try:
                form = parse_qs(self._body(length).decode("utf-8"),
                                keep_blank_values=True, strict_parsing=True, max_num_fields=1)
            except (UnicodeDecodeError, ValueError):
                self._json(400, {"error": "logout request rejected"})
                return
            supplied_csrf = form.get("csrf_token", [""])[0]
            if set(form) != {"csrf_token"} or len(form["csrf_token"]) != 1 or not _same(
                    supplied_csrf, self._auth_session["csrf_token"]):
                self._json(403, {"error": "logout request rejected"})
                return
            session_id = self._cookie("treatmind_session")
            with self.server.auth_lock:
                if session_id:
                    self.server.sessions.pop(session_id, None)
            self._report("auth.logout", "ACCEPTED")
            clear_cookie = "treatmind_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            self._send(303, b"", "text/plain; charset=utf-8",
                       (("Location", "/login"), ("Set-Cookie", clear_cookie)))

        def _report(self, event_type: str, status: str, severity: EventSeverity = EventSeverity.INFO, **payload) -> None:
            if self.server.platform is not None:
                if event_type == "api.request_failed":
                    self.server.platform.request_failures.append(time.monotonic())
                self.server.platform.publish_limited(event_type, "dashboard.server", status=status, severity=severity,
                                                     payload=payload)

        def _session_valid(self) -> bool:
            """Whether the session that opened a long-lived response still exists."""
            if self._auth_kind == "bearer":
                return True
            with self.server.auth_lock:
                session = self.server.sessions.get(self._cookie("treatmind_session") or "")
                return session is self._auth_session and session["expires_at"] > time.monotonic()

        def _platform_get(self, parsed) -> None:
            from .platform_api import ApiError, PREFIX, stream_events
            api = self.server.api
            if parsed.path == PREFIX + "session":
                self._json(200, {"csrf_token": self._auth_session["csrf_token"] if self._auth_kind == "session" else None,
                                 "platform": api is not None,
                                 "expires_in_seconds": (max(0, round(self._auth_session["expires_at"] - time.monotonic()))
                                                        if self._auth_kind == "session" else None)})
                return
            if api is None:
                self._json(503, {"error": "The platform service is not configured for this dashboard."})
                return
            try:
                values = _parse_query(parsed.query)
                if parsed.path == PREFIX + "events/stream":
                    if not self.server.event_stream_slots.acquire(blocking=False):
                        raise ApiError(503, "Too many live connections are open. Close another dashboard tab.")
                    try:
                        with self.server.auth_lock:
                            self.server.live_streams += 1
                        stream_events(self, api, values, self._session_valid)
                    finally:
                        with self.server.auth_lock:
                            self.server.live_streams -= 1
                        self.server.event_stream_slots.release()
                    return
                report = parsed.path[len(PREFIX):].split("/")
                if len(report) == 4 and report[0] == "assessments" and report[2] == "reports":
                    self._download_report(report[1], report[3])
                    return
                if len(report) == 4 and report[0] == "assessment-groups" and report[2] == "reports":
                    self._download_group_report(report[1], report[3])
                    return
                if len(report) == 4 and report[0] in ("assessments", "assessment-groups") and report[2:] == ["console", "log"]:
                    self._download_log(api, report[0], report[1])
                    return
                self._json(200, api.get(parsed.path, values))
            except ApiError as exc:
                self._json(exc.status, {"error": exc.message})
            except ValueError:
                self._json(400, {"error": "The request is not valid."})
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception as exc:
                self._report("api.request_failed", "FAILED", EventSeverity.ERROR, error_type=type(exc).__name__,
                             endpoint=parsed.path[:120])
                self._json(500, {"error": "The dashboard could not complete this request."})

        def _download_report(self, assessment_id: str, report_format: str) -> None:
            from .platform_api import ApiError
            if self.server.controller is None:
                raise ApiError(503, "Reports are not available on a read-only dashboard.")
            validate_identifier(assessment_id, "assessment_id")
            if report_format not in ("json", "html", "csv", "pdf"):
                raise ApiError(404, "There is no such report format.")
            try:
                content_type, content = self.server.controller.report_bytes(assessment_id, report_format)
            except KeyError:
                raise ApiError(404, "This report has not been generated, or its file was removed.") from None
            except RuntimeError:
                raise ApiError(409, "The report file no longer matches its recorded hash, so it was not sent.") from None
            self._send(200, content, content_type,
                       (("Content-Disposition", f'attachment; filename="{assessment_id}.{report_format}"'),))

        def _download_group_report(self, group_id: str, report_format: str) -> None:
            from .platform_api import ApiError
            platform = self.server.platform
            if platform.groups is None:
                raise ApiError(503, "Reports are not available on a read-only dashboard.")
            validate_identifier(group_id, "group_id")
            if report_format not in _REPORT_TYPES:
                raise ApiError(404, "There is no such report format.")
            try:
                _, content = platform.group_report_bytes(group_id, report_format)
            except (KeyError, OSError):
                raise ApiError(404, "This report has not been generated, or its file was removed.") from None
            except RuntimeError:
                raise ApiError(409, "The report file no longer matches its recorded hash, so it was not sent.") from None
            self._send(200, content, _REPORT_TYPES[report_format], (("Content-Disposition", f'attachment; filename="{group_id}.{report_format}"'),))

        def _download_log(self, api, kind: str, identifier: str) -> None:
            from .platform_api import ApiError
            validate_identifier(identifier, "identifier")
            try:
                text = api.console_text(kind, identifier)
            except KeyError:
                raise ApiError(404, "The requested record does not exist.") from None
            self._send(200, text.encode("utf-8"), "text/plain; charset=utf-8", (("Content-Disposition", f'attachment; filename="{identifier}.log"'),))

        def _platform_post(self, parsed) -> None:
            from .platform_api import ApiError
            try:
                if self.server.api is None:
                    raise ApiError(503, "The platform service is not configured for this dashboard.")
                length = _length(self.headers.get("Content-Length", "0"), 32768)
                if length is None:
                    raise ApiError(413, "The request is too large.")
                if parsed.query:
                    raise ApiError(400, "Unsupported query parameter.")
                if self.headers.get_content_type().casefold() != "application/json":
                    raise ApiError(415, "The request must be JSON.")
                raw = self._body(length)
                try:
                    body = _json_object(raw) if raw else {}
                except ValueError:
                    raise ApiError(400, "The request is not valid JSON.") from None
                status, value = self.server.api.post(parsed.path, body)
                assessment_id = value.get("assessment_id") if isinstance(value, dict) else None
                self.server.platform.publish("api.action_accepted", "dashboard.server", status="ACCEPTED", assessment_id=assessment_id,
                                             payload={"action": _action_name(parsed.path), "http_status": status})
                self._json(status, value)
            except ApiError as exc:
                self._report("api.request_rejected", "REJECTED", EventSeverity.WARNING, endpoint=parsed.path[:120],
                             http_status=exc.status, reason=exc.message[:300])
                self._json(exc.status, {"error": exc.message})
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception as exc:
                self._report("api.request_failed", "FAILED", EventSeverity.ERROR, error_type=type(exc).__name__,
                             endpoint=parsed.path[:120])
                self._json(500, {"error": "The dashboard could not complete this request."})

        def _planning_settings(self) -> dict[str, Any] | None:
            controller = self.server.controller
            if controller is None:
                return None
            planner = controller.runtime.planner
            settings = {"tool_fallback_enabled": planner.fallback_selector.enabled,
                        "provider_configured": getattr(planner, "provider_configured", False),
                        "provider_fallback_enabled": getattr(planner, "fallback_enabled", None),
                        "provider": "none", "provider_model": None, "provider_configuration_error": None}
            status = getattr(planner, "provider_status", None)
            if callable(status):
                details = status()
                settings.update({key: details[key] for key in ("provider", "provider_model",
                                                               "provider_configuration_error")})
            return settings

        def do_GET(self):
            self._guarded(self._get)

        def do_POST(self):
            self._guarded(self._post)

        def do_PUT(self):
            self._guarded(self._unsupported)

        def do_DELETE(self):
            self._guarded(self._unsupported)

        def _get(self) -> None:
            request_path = urlsplit(self.path).path

            if request_path == "/favicon.ico":
                self._send(204, b"", "image/x-icon")
                return

            if request_path == "/login":
                if not self._host_origin_valid():
                    return
                self._login_form()
                return

            if not self._authorized():
                return
            parsed = urlsplit(self.path)
            if parsed.path.startswith("/api/v1/"):
                self._platform_get(parsed)
                return
            try:
                if parsed.path == "/app":
                    self._send(303, b"", "text/plain; charset=utf-8", (("Location", "/app/"),))
                    return
                if parsed.path.startswith("/app/"):
                    asset_name = unquote(parsed.path[len("/app/"):]) or "index.html"
                    assets = _FRONTEND_ASSETS
                    if asset_name not in assets or parsed.query:
                        self._json(404, {"error": "not found"})
                        return
                    content_type, file_name = assets[asset_name]
                    asset_path = Path(__file__).with_name("frontend") / file_name
                    try:
                        body = asset_path.read_bytes()
                    except OSError:
                        self._json(404, {"error": "frontend asset not found"})
                        return
                    self._send(200, body, content_type)
                    return
                if parsed.path == "/api/assessments":
                    query = _parse_query(parsed.query)
                    allowed = {"limit", "before_created_at", "before_assessment_id", "state"}
                    if set(query) - allowed:
                        self._json(400, {"error": "unsupported query parameter"})
                        return
                    cursor_created = query.get("before_created_at", [None])[0]
                    cursor_id = query.get("before_assessment_id", [None])[0]
                    if (cursor_created is None) != (cursor_id is None):
                        self._json(400, {"error": "cursor fields must be supplied together"})
                        return
                    before = (AssessmentHistoryCursor(datetime.fromisoformat(cursor_created), cursor_id)
                              if cursor_created is not None else None)
                    state = AssessmentState(query["state"][0]) if "state" in query else None
                    page = reader.list_assessments_page(
                        limit=int(query.get("limit", ["100"])[0]), before=before, state=state)
                    records = page.records
                    self._json(200, {"items": [{"assessment_id": item.assessment_id,
                                     "state": item.state.value,
                                     "target_id": item.target_id,
                                     "target_type": item.target_type,
                                     "plan_id": item.plan_id,
                                     "updated_at": item.updated_at.isoformat()} for item in records],
                               "next_cursor": ({"created_at": page.next_cursor.created_at.isoformat(),
                                                "assessment_id": page.next_cursor.assessment_id}
                                               if page.next_cursor else None)})
                    return
                if parsed.path == "/api/session":
                    if parsed.query:
                        self._json(400, {"error": "unsupported query parameter"})
                        return
                    self._json(200, {"csrf_token": (self._auth_session["csrf_token"]
                                                     if self._auth_kind == "session" else None)})
                    return
                if parsed.path == "/api/capabilities" or parsed.path.startswith("/api/capabilities/"):
                    if parsed.query:
                        self._json(400, {"error": "unsupported query parameter"})
                        return
                    service = self.server.capability_service
                    if service is None:
                        self._json(503, {"error": "capability inspection is not configured"})
                        return
                    if parsed.path == "/api/capabilities":
                        self._json(200, _capability_payload(service.inspect_all(), self._planning_settings()))
                        return
                    tool_id = validate_identifier(parsed.path[len("/api/capabilities/"):].strip("/"), "tool_id")
                    try:
                        record = service.inspect(tool_id)
                    except KeyError:
                        self._json(404, {"error": "capability not found"})
                        return
                    self._json(200, record.to_dict())
                    return
                for suffix, builder in (("/planning", _planning_payload), ("/fallbacks", _fallback_payload),
                                        ("/coverage", _coverage_payload)):
                    if parsed.path.startswith("/api/assessments/") and parsed.path.endswith(suffix):
                        if parsed.query:
                            self._json(400, {"error": "unsupported query parameter"})
                            return
                        assessment_id = parsed.path[len("/api/assessments/"):-len(suffix)].strip("/")
                        self._json(200, builder(reader, assessment_id))
                        return
                if parsed.path.startswith("/api/assessments/") and parsed.path.endswith("/events"):
                    assessment_id = parsed.path[len("/api/assessments/"):-len("/events")].strip("/")
                    query = _parse_query(parsed.query)
                    if set(query) - {"from", "limit"}:
                        self._json(400, {"error": "unsupported query parameter"})
                        return
                    cursor = int(query.get("from", ["0"])[0])
                    limit = int(query.get("limit", ["25"])[0])
                    reader.get_assessment(assessment_id)  # unknown assessment -> KeyError -> 404, not an empty list
                    events = reader.events(assessment_id, cursor, limit)
                    self._json(200, [item.to_dict() for item in events])
                    return
                if parsed.path.startswith("/api/assessments/") and parsed.path.endswith("/evidence"):
                    assessment_id = parsed.path[len("/api/assessments/"):-len("/evidence")].strip("/")
                    reader.get_assessment(assessment_id)  # unknown assessment -> 404
                    references = reader.evidence_references(assessment_id)
                    self._json(200, [item.to_dict() for item in references])
                    return
                if parsed.path.startswith("/api/assessments/") and parsed.path.endswith("/report"):
                    assessment_id = parsed.path[len("/api/assessments/"):-len("/report")].strip("/")
                    query = _parse_query(parsed.query)
                    if set(query) - {"format"}:
                        self._json(400, {"error": "unsupported query parameter"})
                        return
                    report_format = query.get("format", ["json"])[0]
                    content_type, content = self.server.controller.report_bytes(assessment_id, report_format) if self.server.controller else (None, None)
                    if content is None:
                        self._json(503, {"error": "report access is not configured"})
                        return
                    self._send(200, content, content_type,
                               (("Content-Disposition", f'attachment; filename="{assessment_id}.{report_format}"'),))
                    return
                if parsed.path.startswith("/api/assessments/") and parsed.path.endswith("/stream"):
                    assessment_id = parsed.path[len("/api/assessments/"):-len("/stream")].strip("/")
                    reader.get_assessment(assessment_id)
                    last_event_id = self.headers.get("Last-Event-ID")
                    cursor = int(last_event_id) + 1 if last_event_id is not None else int(
                        _parse_query(parsed.query).get("from", ["0"])[0])
                    if cursor < 0:
                        raise ValueError("event cursor must not be negative")
                    if not self.server.stream_slots.acquire(blocking=False):
                        self._json(503, {"error": "stream capacity reached"})
                        return
                    try:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                        self.send_header("X-Accel-Buffering", "no")
                        self.end_headers()
                        for _ in range(120):
                            record = reader.get_assessment(assessment_id)
                            events = reader.events(assessment_id, cursor, 25)
                            for event in events:
                                message = (f"id: {event.sequence}\nevent: {event.event_type.value}\ndata: " +
                                           json.dumps(event.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n\n")
                                self.wfile.write(message.encode("utf-8"))
                                self.wfile.flush()
                                cursor = event.sequence + 1
                            if record.state in TERMINAL_STATES and len(events) < 25:
                                return
                            if not events:
                                self.wfile.write(b": keep-alive\n\n")
                                self.wfile.flush()
                            time.sleep(0.5)
                    except (BrokenPipeError, ConnectionResetError):
                        return
                    finally:
                        self.server.stream_slots.release()
                    return
                if parsed.path == "/":
                    query = _parse_query(parsed.query)
                    if set(query) - {"before_created_at", "before_assessment_id"}:
                        self._json(400, {"error": "unsupported query parameter"})
                        return
                    cursor_created = query.get("before_created_at", [None])[0]
                    cursor_id = query.get("before_assessment_id", [None])[0]
                    if (cursor_created is None) != (cursor_id is None):
                        self._json(400, {"error": "cursor fields must be supplied together"})
                        return
                    before = (AssessmentHistoryCursor(datetime.fromisoformat(cursor_created), cursor_id)
                              if cursor_created is not None else None)
                    page = reader.list_assessments_page(limit=INDEX_PAGE_SIZE, before=before)
                    records = page.records
                    rows = "".join(
                        "<tr><td><a href=\"/assessment/" + escape(item.assessment_id, quote=True) + "\">" +
                        escape(item.assessment_id) + "</a></td><td>" + escape(item.state.value) +
                        "</td><td>" + escape(item.target_type + ": " + item.target_id) + "</td></tr>"
                        for item in records)
                    table = ("<table><thead><tr><th>ID</th><th>State</th><th>Target</th></tr></thead>"
                             "<tbody>" + rows + "</tbody></table>") if records else (
                        "<p class=empty>" + ("No older assessments." if before is not None
                                             else "No assessments are stored yet.") + "</p>")
                    notice = ("<p>Newest first, " + str(INDEX_PAGE_SIZE) + " per page.</p>")
                    if page.next_cursor is not None:
                        notice += ("<p><a href=\"/?" + escape(urlencode({
                            "before_created_at": page.next_cursor.created_at.isoformat(),
                            "before_assessment_id": page.next_cursor.assessment_id}), quote=True) +
                            "\">Older assessments</a></p>")
                    body = _page("TreatMind", "<h1>Assessments</h1>" + notice + table,
                                 csrf_token=(self._auth_session["csrf_token"]
                                             if self._auth_kind == "session" else None)).encode("utf-8")
                    self._send(200, body, "text/html; charset=utf-8")
                    return
                if parsed.path == "/capabilities":
                    service = self.server.capability_service
                    if service is None:
                        content = ("<h1>Capabilities</h1><p class=error>Capability inspection is not configured "
                                   "for this dashboard process.</p>")
                    else:
                        try:
                            content = _capabilities_html(
                                _capability_payload(service.inspect_all(), self._planning_settings()),
                                self.server.platform.catalog.tools() if self.server.platform is not None else None)
                        except Exception as exc:
                            content = ("<h1>Capabilities</h1><p class=error>Capability inspection failed (" +
                                       escape(type(exc).__name__) + ").</p>")
                    self._send(200, _page("TreatMind capabilities", content,
                                          csrf_token=(self._auth_session["csrf_token"]
                                                      if self._auth_kind == "session" else None)).encode("utf-8"),
                               "text/html; charset=utf-8")
                    return
                if parsed.path.startswith("/assessment/"):
                    assessment_id = parsed.path[len("/assessment/"):].strip("/")
                    record = reader.get_assessment(assessment_id)
                    events = reader.events(assessment_id, 0, DETAIL_EVENT_LIMIT)
                    rows = "".join("<li>" + str(event.sequence) + " " +
                                   escape(event.event_type.value) + " " +
                                   escape(json.dumps(thaw_json(event.payload), ensure_ascii=False)) + "</li>"
                                   for event in events)
                    evidence = reader.evidence_references(assessment_id, DETAIL_EVIDENCE_LIMIT)
                    evidence_rows = "".join("<li>" + escape(item.evidence_id) + " (" +
                                             escape(item.tool_id) + ", " + escape(item.sha256) +
                                             ", " + str(item.byte_size) + " bytes)</li>" for item in evidence)
                    body = _page("Assessment " + record.assessment_id,
                                 "<h1>Assessment " + escape(record.assessment_id) + "</h1><p>State: " +
                                 escape(record.state.value) + "</p>" +
                                 _assessment_capability_html(reader, assessment_id) +
                                 "<h2>Persisted events</h2>" + _truncation_notice(
                                     len(events), DETAIL_EVENT_LIMIT, "events",
                                     "/api/assessments/" + record.assessment_id + "/events?from=" +
                                     str(events[-1].sequence + 1) if events else "") +
                                 "<ol>" + rows +
                                 "</ol><h2>Evidence references</h2>" + _truncation_notice(
                                     len(evidence), DETAIL_EVIDENCE_LIMIT, "evidence references", "") +
                                 "<ul>" + evidence_rows + "</ul>",
                                 csrf_token=(self._auth_session["csrf_token"]
                                             if self._auth_kind == "session" else None)).encode("utf-8")
                    self._send(200, body, "text/html; charset=utf-8")
                    return
                self._json(404, {"error": "not found"})
            except KeyError:
                self._json(404, {"error": "assessment not found"})
            except (TypeError, ValueError, sqlite3.Error):
                self._json(400, {"error": "invalid dashboard request"})

        def _post(self) -> None:
            if urlsplit(self.path).path == "/login":
                self._login()
                return
            if not self._authorized():
                return
            if urlsplit(self.path).path == "/logout":
                self._logout()
                return
            if self._auth_kind == "session":
                if not self._host_origin_valid(require_origin=True):
                    return
                supplied_csrf = self.headers.get("X-CSRF-Token", "")
                if not _same(supplied_csrf, self._auth_session["csrf_token"]):
                    self._json(403, {"error": "state-changing request rejected"})
                    return
            if urlsplit(self.path).path.startswith("/api/v1/"):
                self._platform_post(urlsplit(self.path))
                return
            if urlsplit(self.path).path == "/api/capabilities/refresh":
                self._refresh_capabilities()
                return
            if self.server.controller is None:
                self._json(503, {"error": "assessment controls are not configured"})
                return
            try:
                length = _length(self.headers.get("Content-Length", "0"), 8192)
                if length is None:
                    self._json(413, {"error": "request body is too large or invalid"})
                    return
                parsed = urlsplit(self.path)
                prefix = "/api/assessments/"
                cancel_suffix = "/cancel"
                if parsed.path.startswith(prefix) and parsed.path.endswith(cancel_suffix) and not parsed.query:
                    if length != 0:
                        self._json(400, {"error": "cancellation request does not accept a body"})
                        return
                    assessment_id = parsed.path[len(prefix):-len(cancel_suffix)].strip("/")
                    accepted = self.server.controller.cancel(assessment_id)
                    self._json(202 if accepted else 409, {"assessment_id": assessment_id,
                                                         "cancellation_requested": accepted})
                    return
                if self.headers.get_content_type().casefold() != "application/json":
                    self._json(415, {"error": "application/json is required"})
                    return
                body = self._body(length)
                if self.path == "/api/assessments":
                    request = _json_object(body)
                    assessment_id = self.server.controller.start(request)
                    self._json(202, {"assessment_id": assessment_id, "state": "READY", "execution": "scheduled"})
                    return
                report_suffix = "/report"
                if parsed.path.startswith(prefix) and parsed.path.endswith(report_suffix) and not parsed.query:
                    assessment_id = parsed.path[len(prefix):-len(report_suffix)].strip("/")
                    request = _json_object(body)
                    if not isinstance(request, dict) or set(request) != {"format"}:
                        self._json(400, {"error": "report request fields do not match the supported schema"})
                        return
                    path = self.server.controller.generate_report(assessment_id, request["format"])
                    self._json(201, {"assessment_id": assessment_id, "format": request["format"],
                                     "file_name": path.name, "download": f"/api/assessments/{assessment_id}/report?format={request['format']}"})
                    return
                self._json(404, {"error": "not found"})
            except (KeyError, TypeError, ValueError, RuntimeError):
                self._json(400, {"error": "assessment control request rejected"})

        def _refresh_capabilities(self):
            service = self.server.capability_service
            if service is None:
                self._json(503, {"error": "capability inspection is not configured"})
                return
            try:
                length = _length(self.headers.get("Content-Length", "0"), 1024)
                if length is None:
                    self._json(413, {"error": "request body is too large or invalid"})
                    return
                if urlsplit(self.path).query:
                    self._json(400, {"error": "unsupported query parameter"})
                    return
                if self.headers.get_content_type().casefold() != "application/json":
                    self._json(415, {"error": "application/json is required"})
                    return
                body = self._body(length) if length else b"{}"
                request = _json_object(body)
                if not isinstance(request, dict) or set(request) - {"verify"} or not isinstance(
                        request.get("verify", False), bool):
                    self._json(400, {"error": "refresh request fields do not match the supported schema"})
                    return
                # Offline self-tests only; inspection never runs a scanner or contacts a target.
                records = service.refresh(verify=request.get("verify", False))
                self._json(200, _capability_payload(records, self._planning_settings()))
            except (TypeError, ValueError, UnicodeDecodeError):
                self._json(400, {"error": "capability refresh request rejected"})

        def _unsupported(self) -> None:
            if self._authorized():
                self._json(405, {"error": "unsupported method"})

        def log_message(self, format, *args):
            return

    try:
        server = _DashboardHTTPServer((host, port), Handler, reader, control_service, capability_service, platform)
        server.guard = SignInGuard(access_token)
        return server
    except Exception:
        reader.close()
        raise


def build_planner_from_environment(registry, environ=None, *,
                                   execution_policy: ExecutionPolicyConfig | None = None):
    """Select the planner from ``TREATMIND_PLANNER_*`` settings (opt-in AI provider).

    * No provider requested: ``DeterministicPlanner``.
    * Provider requested and usable: ``LLMPlanner`` with a bounded deadline and
      concurrency and the configured fallback.
    * Provider requested but misconfigured: with fallback enabled, an
      ``LLMPlanner`` without a provider, so every plan is honestly labelled as a
      deterministic fallback; with fallback disabled, a ``ValueError`` so the
      entry point refuses to start instead of silently planning without the AI.
    """
    from .ai_providers import planner_provider_from_environment
    from .planner import DeterministicPlanner
    from .provider_planner import LLMPlanner

    if execution_policy is not None and not isinstance(execution_policy, ExecutionPolicyConfig):
        raise TypeError("execution_policy must be an ExecutionPolicyConfig")

    provider, settings = planner_provider_from_environment(environ)
    if settings.provider == "none" and settings.configuration_error is None:
        return DeterministicPlanner(registry, execution_policy=execution_policy)
    if provider is None and not settings.fallback_enabled:
        raise ValueError(f"planner provider configuration error: {settings.configuration_error}")
    return LLMPlanner(registry, provider, fallback_enabled=settings.fallback_enabled,
                      execution_policy=execution_policy,
                      provider_timeout_seconds=settings.timeout_seconds,
                      max_concurrent_provider_calls=settings.max_concurrency,
                      provider_configuration_error=settings.configuration_error)


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Authenticated loopback TreatMind dashboard")
    parser.add_argument("--database", help="local SQLite runtime database; created when it does not exist")
    parser.add_argument("--host", default="127.0.0.1", choices=("127.0.0.1", "::1", "localhost"))
    parser.add_argument("--port", default=8765, type=int)
    parser.add_argument("--report-directory", default="./reports",
                    help="base directory for generated report files")

    parser.add_argument("--confirm-local-filesystem", action="store_true",
                    help="confirm a local filesystem when the host cannot identify it")

    parser.add_argument("--enable-nmap", action="store_true",
                    help="standing approval for Nmap scans; the same as --enable-operation nmap.scan_network")
    parser.add_argument("--enable-operation", action="append", default=[], metavar="TOOL.OPERATION",
                    help="standing approval for one operation, for example nmap.scan_network; it runs without a question "
                         "in every assessment. It replaces no consent and no acknowledged request; repeat for more")
    parser.add_argument("--standing-consent", action="append", default=[], metavar="RECIPIENT",
                    help="consent in advance to send data to one recipient, for example api.shodan.io; repeat for more")
    parser.add_argument("--own-service", action="append", default=[], metavar="HOST",
                    help="mark a service, DNS server or proxy as your own; it is still shown and recorded; repeat for more")
    parser.add_argument("--maximum-active-assessments", type=int, default=2, choices=range(1, 9), metavar="1-8",
                    help="how many targets may be assessed at the same time in total (default 2); more wait")
    parser.add_argument("--evidence-directory",
                    help="directory whose files may be assessed (logs, captures, binaries, configuration)")
    parser.add_argument("--allow-external-verification", action="store_true",
                    help="allow tool tests that contact an external service")
    parser.add_argument("--event-retention-days", type=int, default=30, help="days to keep the live event log (default 30)")
    parser.add_argument("--maximum-events", type=int, default=100_000, help="events to keep in the live event log (default 100000)")
    parser.add_argument("--new-token", action="store_true", help="print a new strong token for TREATMIND_DASHBOARD_TOKEN and stop")
    args = parser.parse_args(argv)
    if args.new_token:
        print(new_token())
        return 0
    if not args.database:
        parser.error("the following arguments are required: --database")
    token = os.environ.get("TREATMIND_DASHBOARD_TOKEN")
    try:
        validate_token(token, "TREATMIND_DASHBOARD_TOKEN")
    except ValueError as exc:
        print(f"Dashboard configuration error: {exc}", file=sys.stderr)
        return 2
    from ..core import tool_environment
    if tool_environment.notice():
        print(tool_environment.notice(), file=sys.stderr)
    repository = controller = server = platform = audit = None
    try:
        from .dashboard_control import RuntimeDashboardController
        from .engine_adapter import EngineAdapter
        from .runtime import AgentRuntime, AssessmentLifecycleManager, EventBus, SQLiteAssessmentRepository
        from ..engine import SecurityEngine
        from ..registry.availability import ToolAvailabilityInspector
        from ..cli import own_services
        from ..core.credentials import protect_logs
        from ..policy.approvals import Authorization
        from ..policy.audit import CHECKPOINT_ENV, AuditError, AuditLog
        from ..policy.operation_risk import OperationRules
        from ..registry.platform_catalog import build_platform_tool_registry, platform_probes
        from .platform_service import PlatformService

        protect_logs()
        repository = SQLiteAssessmentRepository(args.database,
                                                local_filesystem_confirmed=args.confirm_local_filesystem)
        event_bus = EventBus(repository)
        lifecycle = AssessmentLifecycleManager(event_bus)
        registry = build_platform_tool_registry(ToolAvailabilityInspector(platform_probes(), cache_ttl_seconds=30.0))
        # Every tool is offered. The rules decide by what an operation does; the named ones have a standing approval.
        requested = [tuple(item.partition(".")[::2]) for item in args.enable_operation]
        if args.enable_nmap:
            requested.append(("nmap", "scan_network"))
        requested = tuple(dict.fromkeys(requested))
        try:
            audit = AuditLog(args.database, checkpoint_file=os.environ.get(CHECKPOINT_ENV) or None)
        except AuditError as exc:
            print(f"No audit records: {exc} Operations that need approval or consent are not offered.", file=sys.stderr)
        rules = OperationRules(audit, Authorization(actor="dashboard operator", standing=[".".join(item) for item in requested],
                                                    standing_consents=args.standing_consent, own_services=own_services(args.own_service)),
                               entry_point="dashboard")
        execution_policy = ExecutionPolicyConfig(enabled_operations=requested, operation_rules=rules)

        planner = build_planner_from_environment(registry, execution_policy=execution_policy)
        adapter = EngineAdapter(registry, SecurityEngine(), execution_policy=execution_policy)
        runtime = AgentRuntime(lifecycle, planner, adapter)
        controller = RuntimeDashboardController(runtime, report_output_dir=args.report_directory, maximum_active_assessments=args.maximum_active_assessments)
        if isinstance(controller, _PLATFORM_CONTROLLER):
            controller.enable_platform_targets(args.evidence_directory)
            platform = PlatformService(args.database, registry, execution_policy, controller=controller,
                                       maximum_events=args.maximum_events, retention_days=args.event_retention_days,
                                       allow_external_verification=args.allow_external_verification)
            controller.target_recorder = platform.store.record_target
            platform.start()
        server = create_dashboard_server(args.database, host=args.host, port=args.port,
                                         access_token=token,
                                         local_filesystem_confirmed=args.confirm_local_filesystem,
                                         control_service=controller,
                                         capability_service=CapabilityService(registry), platform=platform)
    except (OSError, RuntimeError, sqlite3.Error, TypeError, ValueError) as exc:
        print(f"Dashboard configuration error: {exc}", file=sys.stderr)
        if controller is not None:
            controller.close()
        if platform is not None:
            platform.close()
        if audit is not None:
            audit.close()
        if repository is not None:
            repository.close()
        return 2
    def stop(_signal, _frame):
        # An exception here could interrupt the server while it starts a connection thread. ``shutdown``
        # ends the loop between two requests; it must run in another thread because it waits for the loop.
        Thread(target=server.shutdown, daemon=True).start()

    # A service manager stops the process with SIGTERM, a person with Ctrl+C. Both end streams and tools cleanly.
    previous_handlers = {}
    if current_thread() is main_thread():
        previous_handlers[signal.SIGTERM] = signal.signal(signal.SIGTERM, stop)
        # Background processes often ignore Ctrl+C on purpose, so only Python's own handler is replaced.
        if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
            previous_handlers[signal.SIGINT] = signal.signal(signal.SIGINT, stop)
    try:
        print(f"TreatMind dashboard listening at http://{args.host}:{server.server_port}/")
        if mistyped(token):
            print("Note: this dashboard token looks like one of TreatMind with a typing error. It works as you typed it.", file=sys.stderr)
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        # Restored before closing, so that further signals have their usual effect during the shutdown.
        for number, handler in previous_handlers.items():
            if handler is not None:
                signal.signal(number, handler)
        if server is not None:
            server.server_close()
        elif controller is not None:
            controller.close()
        if audit is not None:
            audit.close()
        if repository is not None:
            repository.close()


if __name__ == "__main__":
    raise SystemExit(main())
