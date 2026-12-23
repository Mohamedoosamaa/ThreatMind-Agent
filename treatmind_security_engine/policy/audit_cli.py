"""Command line: ``treatmind-audit``. Checks the audit records and makes checkpoints and backups on this machine."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .audit import DATABASE_ENV, DEFAULT_DATABASE, MATCHES, AuditError, AuditLog


def _key(path: str | None) -> bytes | None:
    if path is None:
        return None
    key = Path(path).expanduser().read_bytes().strip()
    if len(key) < 16:
        raise ValueError("the key file must contain at least 16 bytes")
    return key


def _checkpoint(path: str) -> dict:
    """The newest checkpoint in a file with one or more lines."""
    lines = [line for line in Path(path).expanduser().read_text(encoding="utf-8").splitlines() if line.strip()]
    if not lines:
        raise ValueError("the checkpoint file is empty")
    return json.loads(lines[-1])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="treatmind-audit",
        description="Check TreatMind's audit records. They are tamper-evident, not tamper-proof: only a checkpoint or backup that is "
                    "kept somewhere else shows that the whole database was replaced. Nothing is uploaded.")
    parser.add_argument("--database", default=os.environ.get(DATABASE_ENV) or DEFAULT_DATABASE,
                        help=f"audit or runtime database (default: ${DATABASE_ENV} or {DEFAULT_DATABASE})")
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("checkpoint", help="write a small file that later shows a replacement")
    make.add_argument("--output", required=True, help="new line is added to this file; keep it on another machine or medium")
    make.add_argument("--key-file", help="add a check code made with this key; keep the key away from the database")
    copy = commands.add_parser("backup", help="write a complete, checked copy of the records")
    copy.add_argument("--output", required=True)
    check = commands.add_parser("verify", help="check the chain, and compare with a checkpoint or backup")
    group = check.add_mutually_exclusive_group()
    group.add_argument("--checkpoint")
    group.add_argument("--backup")
    check.add_argument("--key-file")
    show = commands.add_parser("list", help="print the newest records as JSON lines")
    show.add_argument("--limit", type=int, default=20)
    args = parser.parse_args(argv)
    if not Path(args.database).expanduser().is_file():
        print(f"There is no audit database at {args.database}.", file=sys.stderr)
        return 2
    try:
        with AuditLog(args.database) as log:
            if args.command == "checkpoint":
                content = log.checkpoint(_key(args.key_file))
                with open(Path(args.output).expanduser(), "a", encoding="utf-8") as stream:
                    stream.write(json.dumps(content, sort_keys=True) + "\n")
                print(f"Checkpoint of {content['records']} records written to {args.output}. Keep it somewhere else.")
                return 0
            if args.command == "backup":
                print(f"{log.backup(args.output)} records copied to {args.output}. The copy contains targets; keep it accordingly.")
                return 0
            if args.command == "list":
                for record in log.recent(max(1, min(args.limit, 1000))):
                    print(json.dumps(record, ensure_ascii=False))
                return 0
            answer = (log.verify_checkpoint(_checkpoint(args.checkpoint), _key(args.key_file)) if args.checkpoint
                      else log.verify_backup(args.backup) if args.backup else log.check_chain())
            print(f"{answer} ({log.position()[0]} records)")
            if answer == MATCHES and not (args.checkpoint or args.backup):
                print("The chain is valid in itself. Without a checkpoint or backup, records cut off at the end or a replaced "
                      "database are not noticed.")
            return 0 if answer == MATCHES else 1
    except (AuditError, OSError, ValueError, KeyError) as exc:
        print(f"treatmind-audit: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
