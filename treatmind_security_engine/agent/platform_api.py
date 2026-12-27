"""Versioned JSON API and live event stream for the dashboard.

``web_dashboard`` authenticates every request, checks host, origin and the CSRF
token, and then hands ``/api/v1/`` requests to this module. Assessments are started
only through the existing controller, so scope and policy checks apply unchanged.
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from importlib.util import find_spec
from pathlib import Path
from time import monotonic
from typing import Any, Mapping

from ..events.models import EventSeverity
from ..registry.platform_catalog import tool_profile
from .dashboard_control import EVIDENCE_TARGETS
from .evidence import redact_secrets
from .platform_service import PlatformService
from .platform_store import SEVERITIES
from .runtime import AssessmentState
from .schemas import validate_identifier

PREFIX = "/api/v1/"
HEARTBEAT_SECONDS = 15.0
STREAM_WRITE_TIMEOUT_SECONDS = 20.0
MAXIMUM_LISTED_FILES = 500
EVENT_FILTERS = ("severity", "component", "assessment_id", "tool_id", "status", "correlation_id", "event_type", "since", "until")
TARGET_HELP = {
    "network": ("Network or host range", "192.0.2.0/24", "192.0.2.0/24"),
    "web": ("Web application", "https://app.example.test/", "app.example.test"),
    "domain": ("Domain name", "example.test", "example.test"),
    "ip": ("Single IP address", "192.0.2.10", "192.0.2.0/24"),
    "host": ("This machine", "localhost", "localhost"),
    "docker": ("Local container", "container-name", "container-name"),
    "interface": ("Local network interface", "eth0", "eth0"),
    "auth": ("Authentication settings", "auth-check", "auth-check"),
    "artifact": ("Suspicious file", "sample.bin", "."),
    "log": ("Log file", "auth.log", "."),
    "config": ("Configuration file", "sshd_config", "."),
    "manifest": ("Dependency list", "requirements.txt", "."),
    "certificate": ("X.509 certificate", "server.pem", "."),
    "memory": ("Memory image", "memory.raw", "."),
    "directory": ("Directory", "etc", "."),
    "pcap": ("Packet capture", "traffic.pcap", "traffic.pcap"),
    "binary": ("Executable file", "program.exe", "program.exe"),
}


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


class Query:
    """Strict access to query parameters: unknown, repeated or malformed ones are errors."""

    def __init__(self, values: Mapping[str, list[str]], allowed: tuple[str, ...]):
        unknown = sorted(set(values) - set(allowed))
        if unknown:
            raise ApiError(400, "Unsupported query parameter: " + unknown[0][:64])
        self.values = values

    def text(self, name: str, maximum: int = 128) -> str | None:
        items = self.values.get(name)
        if not items or items == [""]:
            return None
        if len(items) != 1 or len(items[0]) > maximum:
            raise ApiError(400, f"Query parameter {name} is invalid.")
        return items[0]

    def many(self, name: str) -> tuple[str, ...] | None:
        items = tuple(part for item in self.values.get(name, ()) for part in item.split(",") if part)
        return items or None

    def number(self, name: str, default: int | None, minimum: int, maximum: int) -> int | None:
        raw = self.text(name, 20)
        if raw is None:
            return default
        if not raw.isascii() or not raw.isdigit() or not minimum <= int(raw) <= maximum:
            raise ApiError(400, f"{name} must be a whole number from {minimum} to {maximum}.")
        return int(raw)

    def choice(self, name: str, options) -> str | None:
        value = self.text(name)
        if value is not None and value not in options:
            raise ApiError(400, f"{name} must be one of: {', '.join(options)}.")
        return value


class PlatformAPI:
    def __init__(self, platform: PlatformService):
        self.platform = platform
        self.store, self.events, self.catalog = platform.store, platform.events, platform.catalog

    # ---- dispatch
    def get(self, path: str, values: Mapping[str, list[str]]) -> Any:
        parts = path[len(PREFIX):].strip("/").split("/")
        head, rest = parts[0], parts[1:]
        try:
            handler = getattr(self, "_get_" + head.replace("-", "_"), None) if head.replace("-", "").isalpha() else None
            if handler is None:
                raise ApiError(404, "There is no such endpoint.")
            return handler(rest, values)
        except KeyError:
            raise ApiError(404, "The requested record does not exist.") from None
        except (TypeError, ValueError) as exc:
            raise ApiError(400, _message(exc)) from exc
        except sqlite3.Error as exc:
            raise ApiError(503, "The database could not answer this request.") from exc

    def post(self, path: str, body: Any) -> tuple[int, Any]:
        parts = path[len(PREFIX):].strip("/").split("/")
        if not isinstance(body, dict):
            raise ApiError(400, "The request body must be a JSON object.")
        try:
            match parts:
                case ["tools", "refresh"]:
                    _fields(body, ())
                    self.platform.registry_refresh()
                    return 200, self._get_tools([], {})
                case ["tools", "verify"]:
                    _fields(body, ("tool_ids",))
                    names = body.get("tool_ids")
                    if not isinstance(names, list) or not 1 <= len(names) <= 128 or any(not isinstance(item, str) for item in names):
                        raise ApiError(400, "tool_ids must be a list of 1 to 128 tool ids.")
                    return 202, self.platform.verify(names)
                case ["tools", tool_id, "verify"]:
                    _fields(body, ("approve", "consents"))
                    consents = body.get("consents", [])
                    if not isinstance(body.get("approve", False), bool) or not isinstance(consents, list) or len(consents) > 16 or any(
                            not isinstance(item, str) or not 0 < len(item) <= 300 for item in consents):
                        raise ApiError(400, "approve must be true or false, and consents a list of recipients.")
                    result = self.platform.verify([validate_identifier(tool_id, "tool_id")], approve=body.get("approve", False), consents=consents)
                    if result["refused"]:
                        raise ApiError(409, result["refused"][0]["reason"])
                    return 202, result
                case ["assessments", "preview"]:
                    return 200, self._groups().preview(body) if "targets" in body else self._controller().preview(body)
                case ["assessments"]:
                    if "targets" in body:
                        return 202, {"group_id": self._groups().start(body), "state": "RUNNING"}
                    return 202, {"assessment_id": self._controller().start(body), "state": "READY"}
                case ["assessment-groups", group_id, "cancel"]:
                    _fields(body, ())
                    if not self._groups().cancel(validate_identifier(group_id, "group_id")):
                        raise ApiError(409, "This assessment can no longer be cancelled.")
                    return 202, {"group_id": group_id, "cancellation_requested": True}
                case ["assessment-groups", group_id, "reports"]:
                    _fields(body, ("format",))
                    if body.get("format") not in ("json", "html", "csv", "pdf"):
                        raise ApiError(400, "format must be json, html, csv or pdf.")
                    return 201, self.platform.group_report(validate_identifier(group_id, "group_id"), body["format"])
                case ["assessments", assessment_id, "cancel"]:
                    _fields(body, ())
                    accepted = self._controller().cancel(validate_identifier(assessment_id, "assessment_id"))
                    if not accepted:
                        raise ApiError(409, "This assessment can no longer be cancelled.")
                    return 202, {"assessment_id": assessment_id, "cancellation_requested": True}
                case ["assessments", assessment_id, "reports"]:
                    _fields(body, ("format",))
                    if body.get("format") not in ("json", "html", "csv", "pdf"):
                        raise ApiError(400, "format must be json, html, csv or pdf.")
                    validate_identifier(assessment_id, "assessment_id")
                    if not self._controller().can_report(assessment_id):
                        raise ApiError(409, self._report_reason(self.store.assessment(assessment_id)))
                    path = self._controller().generate_report(assessment_id, body["format"])
                    return 201, {"assessment_id": assessment_id, "format": body["format"], "file_name": path.name}
            raise ApiError(404, "There is no such action.")
        except KeyError:
            raise ApiError(404, "The requested record does not exist.") from None
        except (TypeError, ValueError) as exc:
            raise ApiError(400, _message(exc)) from exc
        except RuntimeError as exc:
            raise ApiError(409, _message(exc)) from exc
        except sqlite3.Error as exc:
            raise ApiError(503, "The database could not answer this request.") from exc

    def _groups(self):
        self._controller()
        return self.platform.groups

    def _controller(self):
        if self.platform.controller is None:
            raise ApiError(503, "This dashboard is read-only; assessments cannot be started.")
        return self.platform.controller

    # ---- overview and health
    def _get_overview(self, rest, values):
        _end(rest), Query(values, ())
        tools = self.catalog.tools()
        states = self.store.assessment_states()
        by_tool = self.store.findings_by_tool()
        teams = {}
        for team in ("red", "blue", "shared"):
            members = [item for item in tools if item["team"] == team]
            teams[team] = {"tools": len(members), "ready": sum(item["readiness_status"] == "READY" for item in members),
                           "operational": sum(item["operational_status"] == "OPERATIONAL" for item in members),
                           "requires_configuration": sum(item["readiness_status"] == "REQUIRES_CONFIGURATION" for item in members),
                           "test_failed": sum(item["operational_status"] == "FAILED" for item in members),
                           "runs": sum(item["run_counts"]["started"] for item in members),
                           "findings": sum(by_tool.get(item["tool_id"], 0) for item in members)}
        return {"generated_at": datetime.now(timezone.utc).isoformat(), "tools": self.catalog.summary(tools), "teams": teams,
                "assessments": {"total": sum(states.values()), "states": states,
                                "active": sum(states.get(item, 0) for item in ("CREATED", "VALIDATING", "PLANNING", "READY", "RUNNING", "CANCELLING"))},
                "recent_assessments": self.store.assessments(limit=6)["items"],
                "findings": {"by_severity": self.store.severity_counts(), "recent": self.store.findings(limit=6, recent=True)["items"],
                             "critical": self.store.findings(limit=6, severity="CRITICAL")["items"]},
                "risk": self.store.risk_by_assessment(), "risk_distribution": self.store.risk_distribution(),
                "recent_events": self.events.query(limit=8), "environment": self.platform.environment(),
                "health": self.platform.health(), "events": self.events.position(),
                "verifying": self.platform.verifying(), "read_only": self.platform.controller is None}

    def _get_health(self, rest, values):
        _end(rest), Query(values, ())
        return {**self.platform.health(), "environment": self.platform.environment()}

    # ---- tools
    def _get_tools(self, rest, values):
        Query(values, ())
        if rest:
            _end(rest[1:])
            value = self.catalog.tool(validate_identifier(rest[0], "tool_id"))
            value["verifying"] = self.platform.verifying().get(rest[0])
            value["verification_permitted"] = not value["verification_external"] or self.platform.allow_external_verification
            return value
        items = self.catalog.tools()
        verifying = self.platform.verifying()
        for item in items:
            item["verifying"] = verifying.get(item["tool_id"])
            item["verification_permitted"] = not item["verification_external"] or self.platform.allow_external_verification
        return {"items": items, "summary": self.catalog.summary(items)}

    # ---- assessments
    def _get_assessments(self, rest, values):
        if not rest:
            query = Query(values, ("limit", "offset", "state", "target_type", "search"))
            return self.store.assessments(limit=query.number("limit", 25, 1, 100), offset=query.number("offset", 0, 0, 10**9),
                                          state=query.choice("state", [item.value for item in AssessmentState]),
                                          target_type=query.text("target_type"), search=query.text("search"))
        assessment_id = validate_identifier(rest[0], "assessment_id")
        if rest[1:] == ["console"]:
            return self._console(self.store.console, assessment_id, values)
        _end(rest[1:]), Query(values, ())
        value = self.store.assessment(assessment_id)
        controller = self.platform.controller
        value["can_cancel"] = controller is not None and value["state"] in ("READY", "RUNNING", "PLANNING", "VALIDATING", "CREATED")
        value["can_report"] = controller is not None and controller.can_report(assessment_id)
        value["unavailable_formats"] = {} if find_spec("reportlab") else {"pdf": "PDF reports need the ReportLab package (pip install \"treatmind-security-engine[reporting]\")."}
        value["report_reason"] = None if value["can_report"] else self._report_reason(value)
        return value

    def _console(self, read, identifier: str, values):
        """Lines of an execution log after a number. A page asks again with ``next_after`` until ``more`` is false."""
        query = Query(values, ("after", "limit"))
        self.platform.console.flush()
        return read(identifier, after=query.number("after", 0, 0, 2**62), limit=query.number("limit", 1000, 1, 2000))

    def _get_assessment_groups(self, rest, values):
        if not rest:
            query = Query(values, ("limit", "offset", "search"))
            return self.store.groups(limit=query.number("limit", 25, 1, 100), offset=query.number("offset", 0, 0, 10**9), search=query.text("search"))
        group_id = validate_identifier(rest[0], "group_id")
        if rest[1:] == ["console"]:
            return self._console(self.store.group_console, group_id, values)
        _end(rest[1:]), Query(values, ())
        value = self.store.group(group_id)
        controller = self.platform.controller
        value["can_cancel"] = controller is not None and value["state"] == "RUNNING"
        value["can_report"] = controller is not None and controller.report_output_dir is not None and value["state"] != "RUNNING"
        value["unavailable_formats"] = {} if find_spec("reportlab") else {"pdf": "PDF reports need the ReportLab package (pip install \"treatmind-security-engine[reporting]\")."}
        value["report_reason"] = None if value["can_report"] else "Reports are made when every target has ended." if value["state"] == "RUNNING" else "No report directory is configured."
        return value

    def console_text(self, kind: str, identifier: str) -> str:
        """The complete execution log as text, for a download."""
        read = self.store.group_console if kind == "assessment-groups" else self.store.console
        self.platform.console.flush()
        lines, after = [f"TreatMind execution log of {identifier}", "Times are UTC. Secrets were removed before the lines were stored.", ""], 0
        names = {item["assessment_id"]: f"target {item['position']}" for item in self.store.group(identifier)["targets"]} if kind == "assessment-groups" else {}
        while True:
            page = read(identifier, after=after, limit=2000)
            for item in page["items"]:
                where = " ".join(filter(None, (names.get(item["assessment_id"]), item["tool_id"])))
                sign = "$ " if item["kind"] == "command" else ""
                lines.append(f"[{item['timestamp'][:23].replace('T', ' ')}] {item['kind'].upper():7} {('[' + where + '] ') if where else ''}{sign}{item['text']}")
            after = page["next_after"]
            if not page["more"]:
                return "\n".join(lines) + "\n"

    def _report_reason(self, value) -> str:
        controller = self.platform.controller
        if controller is None:
            return "This dashboard is read-only."
        if controller.report_output_dir is None:
            return "No report directory is configured."
        if value["state"] in ("CREATED", "VALIDATING", "PLANNING", "READY", "RUNNING", "CANCELLING"):
            return "A report can be made when the assessment has ended."
        return "There is no result to report: the assessment ended before anything ran, or it comes from a version that did not keep results."

    def _get_target_types(self, rest, values):
        _end(rest), Query(values, ())
        controller = self.platform.controller
        accepted = controller.target_types if controller else ()
        tools = self.catalog.tools()
        items = []
        for name, (label, identifier, scope) in TARGET_HELP.items():
            supporting = [item for item in tools if name in item["target_types"]]
            ready = [item["tool_id"] for item in supporting if item["readiness_status"] == "READY"]
            needs_file = name in EVIDENCE_TARGETS
            reason = None
            if controller is None:
                reason = "This dashboard is read-only."
            elif name not in accepted:
                reason = "Start the dashboard with --evidence-directory to assess files." if needs_file else "Not enabled."
            elif not ready:
                reason = "No tool for this target is ready."
            items.append({"target_type": name, "label": label, "identifier_example": identifier, "scope_example": scope,
                          "evidence_file": needs_file, "available": reason is None, "reason": reason, "ready_tools": ready,
                          "total_tools": len(supporting)})
        return {"items": items, "evidence_directory_configured": bool(controller and controller.evidence_root),
                "preview_available": controller is not None and self.platform.rules is not None}

    def _get_evidence_files(self, rest, values):
        _end(rest), Query(values, ())
        root = self.platform.controller.evidence_root if self.platform.controller else None
        if root is None:
            return {"configured": False, "items": [], "truncated": False}
        items, truncated = [], False
        for folder, folders, files in os.walk(root, followlinks=False):
            folders.sort()
            if len(Path(folder).relative_to(root).parts) >= 6:
                folders.clear()
            for name, directory in [*((item, True) for item in folders), *((item, False) for item in sorted(files))]:
                if len(items) >= MAXIMUM_LISTED_FILES:
                    truncated = True
                    break
                path = Path(folder) / name
                if path.is_symlink() or not (directory or path.is_file()):
                    continue
                items.append({"path": path.relative_to(root).as_posix(), "directory": directory,
                              "size": None if directory else path.stat().st_size})
            if truncated:
                break
        return {"configured": True, "items": items, "truncated": truncated}

    # ---- findings, evidence, reports
    def _get_findings(self, rest, values):
        if rest:
            Query(values, ())
            if len(rest) != 2:
                raise ApiError(404, "There is no such finding.")
            return self.store.finding(validate_identifier(rest[0], "assessment_id"), validate_identifier(rest[1], "finding_id"))
        query = Query(values, ("limit", "offset", "severity", "tool_id", "team", "assessment_id", "search"))
        value = self.store.findings(limit=query.number("limit", 50, 1, 200), offset=query.number("offset", 0, 0, 10**9),
                                    severity=query.choice("severity", SEVERITIES), tool_id=query.text("tool_id"),
                                    tool_ids=self._team(query), assessment_id=query.text("assessment_id"), search=query.text("search"))
        value["by_severity"] = self.store.severity_counts()
        return value

    def _team(self, query) -> tuple[str, ...] | None:
        """Tool ids of a team, including the tools both teams share."""
        team = query.choice("team", ("red", "blue"))
        if team is None:
            return None
        return tuple(item.tool_id for item in self.platform.registry.definitions()
                     if (profile := tool_profile(item.tool_id)) is not None and profile.team.value in (team, "shared"))

    def _get_evidence(self, rest, values):
        if rest:
            _end(rest[1:]), Query(values, ())
            return self.store.evidence_item(validate_identifier(rest[0], "evidence_id"))
        query = Query(values, ("limit", "offset", "assessment_id", "tool_id"))
        return self.store.evidence(limit=query.number("limit", 50, 1, 200), offset=query.number("offset", 0, 0, 10**9),
                                   assessment_id=query.text("assessment_id"), tool_id=query.text("tool_id"))

    def _get_reports(self, rest, values):
        _end(rest)
        query = Query(values, ("limit", "offset"))
        return self.store.reports(limit=query.number("limit", 50, 1, 200), offset=query.number("offset", 0, 0, 10**9))

    # ---- events
    def event_filters(self, query: Query) -> dict[str, Any]:
        filters = {name: query.many(name) for name in EVENT_FILTERS if name not in ("since", "until")}
        filters.update(since=query.text("since"), until=query.text("until"))
        team = self._team(query)
        if team is not None:
            chosen = filters["tool_id"]
            filters["tool_id"] = tuple(item for item in team if chosen is None or item in chosen) or ("-",)
        return filters

    def _get_events(self, rest, values):
        if rest == ["stats"]:
            return self.events.stats(hours=Query(values, ("hours",)).number("hours", 24, 1, 744))
        if rest:
            _end(rest[1:]), Query(values, ())
            return self.events.get(rest[0])
        query = Query(values, (*EVENT_FILTERS, "team", "limit", "before", "after"))
        items = self.events.query(limit=query.number("limit", 50, 1, 200), before=query.number("before", None, 0, 2**62),
                                  after=query.number("after", None, 0, 2**62), **self.event_filters(query))
        return {"items": items, "position": self.events.position(), "next_before": items[-1]["log_id"] if items else None}

    # ---- agent and settings
    def _get_agent(self, rest, values):
        _end(rest), Query(values, ())
        return {"planner": self.platform.planner_status(), "recent_plans": self.store.planning_activity(),
                "decision_policy": "The planner only proposes steps. The policy engine and scope check decide on each one again before it runs."}

    def _get_settings(self, rest, values):
        _end(rest), Query(values, ())
        controller, runtime = self.platform.controller, self.platform.runtime
        settings: dict[str, dict[str, Any]] = {}
        for tool in self.catalog.tools():
            for item in tool["requirements"]:
                if item["kind"] in ("setting", "credential"):
                    entry = settings.setdefault(item["name"], {"name": item["name"], "kind": item["kind"], "present": item["present"],
                                                               "required": True, "tools": []})
                    entry["tools"].append(tool["name"])
            for item in tool["optional_settings"]:
                entry = settings.setdefault(item["name"], {"name": item["name"], "kind": "setting", "present": item["present"],
                                                           "required": False, "tools": []})
                entry["tools"].append(tool["name"])
        return {
            "policy": {**self.platform.policy.to_dict(), "rules": self.platform.rules_status(),
                       "disabled_operations": [] if self.platform.rules is not None else [
                                               {"tool_id": item.tool_id, "operation_id": operation} for item in self.platform.registry.definitions()
                                               for operation in item.supported_operation_ids
                                               if not self.platform.policy.permits(item.tool_id, operation)]},
            "planner": self.platform.planner_status(),
            "runtime": {"assessments_enabled": controller is not None,
                        "time_limits_enforced": runtime.adapter.timeouts_enforced if runtime else None,
                        "evidence_capture": runtime.capture_evidence if runtime else None,
                        "evidence_directory": str(controller.evidence_root) if controller and controller.evidence_root else None,
                        "report_directory": str(controller.report_output_dir) if controller and controller.report_output_dir else None,
                        "external_verification": self.platform.allow_external_verification},
            "events": {"retention_days": self.events.retention_days, "maximum_events": self.events.maximum_events, **self.events.position()},
            "environment": sorted(settings.values(), key=lambda item: item["name"])}


def _fields(body: dict, allowed: tuple[str, ...]) -> None:
    if set(body) - set(allowed):
        raise ApiError(400, "The request contains an unsupported field.")


def _end(rest) -> None:
    if rest:
        raise ApiError(404, "There is no such endpoint.")


def _message(exc: BaseException) -> str:
    """Validation messages are written for people; anything secret-like is still removed."""
    text = str(redact_secrets(str(exc))).strip()[:300] or "The request was rejected."
    return text[0].upper() + text[1:] + ("" if text.endswith((".", "!", "?")) else ".")


def stream_events(handler, api: PlatformAPI, values: Mapping[str, list[str]], session_valid) -> None:
    """Serve one live event stream until the client leaves, its session ends or the server stops.

    The position in the log is the event id, so a client that reconnects with
    ``Last-Event-ID`` receives everything it missed. If retention already removed part
    of that, a ``gap`` message says so.
    """
    query = Query(values, (*EVENT_FILTERS, "team", "after"))
    try:
        filters = api.event_filters(query)
        api.events.query(limit=1, **filters)  # reject a bad filter while a normal error response is still possible
        position = api.events.position()
        resume = handler.headers.get("Last-Event-ID") or query.text("after", 20)
        if resume is not None and (not resume.isascii() or not resume.isdigit() or len(resume) > 18):
            raise ValueError("the event position is invalid")
    except (TypeError, ValueError) as exc:
        raise ApiError(400, _message(exc)) from exc
    # A position beyond the end belongs to another database, so start from now.
    cursor = position["last"] if resume is None or int(resume) > position["last"] else int(resume)

    def send(text: str) -> None:
        handler.wfile.write(text.encode("utf-8"))
        handler.wfile.flush()

    def control(name: str, data: dict[str, Any]) -> None:
        send(f"event: {name}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n")

    # A client that stops reading is disconnected instead of holding a thread.
    handler.connection.settimeout(STREAM_WRITE_TIMEOUT_SECONDS)
    handler.close_connection = True
    handler.send_response(200)
    for name, value in (("Content-Type", "text/event-stream; charset=utf-8"),
                        ("X-Accel-Buffering", "no"), ("Connection", "close")):
        handler.send_header(name, value)
    handler.end_headers()
    try:
        send("retry: 3000\n\n")
        if cursor < position["pruned_through"]:
            control("gap", {"missed_from": cursor + 1, "missed_through": position["pruned_through"]})
            cursor = position["pruned_through"]
        control("ready", {"position": cursor})
        last_write = monotonic()
        signal_version, told = api.events.signals()
        while True:
            if api.platform.stopping:
                control("closing", {"reason": "server_stopping"})
                return
            if not session_valid():
                control("closing", {"reason": "session_ended"})
                return
            newest = api.events.position()["last"]
            events = api.events.query(after=cursor, limit=100, newest_first=False, **filters)
            for event in events:
                send(f"id: {event['log_id']}\ndata: {json.dumps(event, ensure_ascii=False, separators=(',', ':'))}\n\n")
                cursor = event["log_id"]
                last_write = monotonic()
            # New lines in the log of an assessment. The page then reads them by number, so none is lost or doubled.
            signal_version, latest = api.events.signals()
            grown = {name: value for name, value in latest.items() if told.get(name) != value}
            if grown:
                told = latest
                control("console", {"assessments": grown})
                last_write = monotonic()
            if len(events) == 100:
                continue
            if newest > cursor:
                cursor = newest
                # Move the client's position past events its filter excluded.
                send(f"id: {cursor}\n\n")
                last_write = monotonic()
            remaining = HEARTBEAT_SECONDS - (monotonic() - last_write)
            if remaining <= 0:
                send(f": heartbeat\nevent: heartbeat\ndata: {{\"position\":{cursor}}}\n\n")
                last_write = monotonic()
                remaining = HEARTBEAT_SECONDS
            if not api.platform.stopping:
                api.events.wait(cursor, remaining, signal_version)
    except (OSError, RuntimeError, sqlite3.Error):
        return  # the client left or stopped reading, or the log closed during shutdown
