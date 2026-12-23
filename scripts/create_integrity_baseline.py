#!/usr/bin/env python3
"""Record the approved state of a directory for the file-integrity tool."""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from treatmind_security_engine.scanners.blue_team.forensics import build_manifest  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", help="directory to record")
    parser.add_argument("output", help="new baseline file; keep it outside the directory and write-protected")
    args = parser.parse_args(argv)
    root = Path(args.directory).resolve()
    output = Path(args.output).resolve()
    if not root.is_dir():
        parser.error("directory must exist")
    if output.is_relative_to(root):
        parser.error("write the baseline outside the directory it describes")
    files, truncated = build_manifest(root)
    if truncated:
        parser.error("the directory holds too many files for one baseline")
    try:
        with output.open("x", encoding="utf-8") as stream:
            json.dump({"root": str(root), "created_at": datetime.now(timezone.utc).isoformat(), "files": files}, stream, indent=2)
    except FileExistsError:
        parser.error("output already exists; choose a new name or remove it yourself")
    print(f"Recorded {len(files)} file(s) in {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
