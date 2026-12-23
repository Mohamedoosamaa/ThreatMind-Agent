"""Command line: ``python -m treatmind_security_engine.verification``."""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ..cli import add_authorization_options, authorization_from, open_audit, own_services
from .runner import CASES, FAILED, verify_in_subprocess, verify_tool


def _ask(item) -> bool:
    print(f"\n{item.tool_id}: {item.reason}\nThe test uses sample data on this machine unless a recipient is named.", file=sys.stderr)
    print("Allow this one test? Type yes or no: ", end="", file=sys.stderr, flush=True)
    return sys.stdin.readline().strip().casefold() in ("yes", "y")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run real tools against synthetic, loopback-only cases and record the outcome.")
    parser.add_argument("--tool", action="append", help="tool id; repeat for several (default: every tool)")
    parser.add_argument("--allow-external", action="store_true",
                        help="also run cases that contact a public or configured external service")
    parser.add_argument("--workers", type=int, default=2, help="cases to run at the same time (1-8, default 2)")
    parser.add_argument("--database", help="existing runtime database in which to record the results")
    parser.add_argument("--output", help="write the results to this JSON file")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    parser.add_argument("--in-process", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--sample-dns", action="store_true",
                        help="test the DNS tool against a sample server on this machine; nothing outside is contacted")
    parser.add_argument("--no-audit", action="store_true", help=argparse.SUPPRESS)
    add_authorization_options(parser)
    args = parser.parse_args(argv)
    tools = args.tool or sorted(CASES)
    unknown = sorted(set(tools) - set(CASES))
    if unknown:
        parser.error("unknown tool: " + ", ".join(unknown))
    if not 1 <= args.workers <= 8:
        parser.error("--workers must be between 1 and 8")
    if args.in_process:
        from ..policy.audit import AuditLog
        audit = None if args.no_audit else AuditLog(args.audit_database)
        try:
            results = [verify_tool(tool, allow_external=args.allow_external, sample_dns=args.sample_dns, authorization=authorization_from(args), audit=audit) for tool in tools]
        finally:
            if audit is not None:
                audit.close()
    else:
        audit = open_audit(args.audit_database or args.database)
        path = None if audit is None else str(audit.database)
        if audit is not None:
            audit.close()

        def run(tool, approvals=tuple(args.approve), consents=tuple(args.consent)):
            return verify_in_subprocess(tool, allow_external=args.allow_external, sample_dns=args.sample_dns, approvals=approvals, consents=consents,
                                        own_services=own_services(args.own_service), audit_database=path)
        with ThreadPoolExecutor(args.workers) as pool:
            results = list(pool.map(run, tools))
        if path is not None and not args.no_questions and not args.json and sys.stdin is not None and sys.stdin.isatty():
            for index, item in enumerate(results):
                if item.needs and _ask(item):
                    results[index] = run(item.tool_id, (*args.approve, item.needs["operation"]), (*args.consent, *item.needs["consents"]))
    document = {"results": [item.to_dict() for item in results]}
    if args.database:
        from ..agent.platform_store import PlatformStore
        with PlatformStore(args.database) as store:
            for item in results:
                store.record_verification(item)
    if args.output:
        Path(args.output).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(document))
    else:
        for item in results:
            print(f"{item.outcome:<9} {item.tool_id:<16} {item.duration_seconds:>7.2f}s  {item.reason}")
        print("\n" + ", ".join(f"{name}: {sum(item.outcome == name for item in results)}" for name in ("VERIFIED", "FAILED", "SKIPPED")))
    return 1 if any(item.outcome == FAILED for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())
