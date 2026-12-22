"""Read-only terminal views over persisted assessment records and events."""
from __future__ import annotations

import argparse
import sys
import time
from typing import TextIO

from .runtime import TERMINAL_STATES, AssessmentRepository, AssessmentState


class TerminalDashboard:
    """Render truthful lifecycle and event state without starting an assessment."""

    def __init__(self, repository: AssessmentRepository):
        self.repository = repository

    def render(self, assessment_id: str | None = None) -> str:
        records = self.repository.list_assessments()
        if assessment_id is not None:
            records = tuple(record for record in records if record.assessment_id == assessment_id)
            if not records:
                raise KeyError(f"unknown assessment_id: {assessment_id}")
        lines = ["TreatMind assessment dashboard", ""]
        if not records:
            return "\n".join(lines + ["No assessments are stored."])
        for record in records:
            lines.extend((f"Assessment: {record.assessment_id}",
                          f"State: {record.state.value}",
                          f"Target: {record.target_type} ({record.target_id})",
                          f"Plan: {record.plan_id or 'not planned'}"))
            events = self.repository.events(record.assessment_id)
            if events:
                lines.append("Recent events:")
                for event in events[-12:]:
                    detail = ", ".join(f"{key}={value}" for key, value in event.payload.items())
                    suffix = f" — {detail}" if detail else ""
                    lines.append(f"  [{event.sequence}] {event.event_type.value}{suffix}")
            else:
                lines.append("Recent events: none")
            lines.append("")
        return "\n".join(lines).rstrip()

    def follow(self, assessment_id: str, output: TextIO, *, interval_seconds: float = 1.0,
               stop_event=None) -> None:
        """Poll persisted event sequence and stop on a terminal lifecycle state."""
        if not 0.1 <= interval_seconds <= 60:
            raise ValueError("interval_seconds must be between 0.1 and 60")
        cursor = 0
        while stop_event is None or not stop_event.is_set():
            record = self.repository.get_assessment(assessment_id)
            events = self.repository.events(assessment_id, cursor)
            for event in events:
                output.write(f"[{event.sequence}] {event.event_type.value}\n")
                output.flush()
                cursor = event.sequence + 1
            if record.state in TERMINAL_STATES:
                return
            if stop_event is None:
                time.sleep(interval_seconds)
            elif stop_event.wait(interval_seconds):
                return


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only TreatMind assessment dashboard")
    parser.add_argument("--database", required=True, help="existing local SQLite runtime database")
    parser.add_argument("--assessment-id", help="show one assessment")
    parser.add_argument("--follow", action="store_true", help="poll persisted events until terminal state")
    parser.add_argument("--confirm-local-filesystem", action="store_true",
                        help="confirm a local filesystem when the host cannot identify it")
    args = parser.parse_args(argv)
    repository = None
    try:
        from .web_dashboard import SQLiteAssessmentReader
        repository = SQLiteAssessmentReader(args.database, local_filesystem_confirmed=args.confirm_local_filesystem)
        dashboard = TerminalDashboard(repository)
        if args.follow:
            if not args.assessment_id:
                parser.error("--follow requires --assessment-id")
            dashboard.follow(args.assessment_id, sys.stdout)
        else:
            print(dashboard.render(args.assessment_id))
        return 0
    except (KeyError, OSError, RuntimeError, ValueError) as exc:
        print(f"Dashboard could not read assessment state: {type(exc).__name__}", file=sys.stderr)
        return 2
    finally:
        if repository is not None:
            repository.close()


if __name__ == "__main__":
    raise SystemExit(main())
