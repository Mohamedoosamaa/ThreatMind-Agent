"""Runs the controlled tests inside an environment that the installer made."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .environment import python_in, run

PROOFS = "treatmind-proofs.json"


def read_proofs(environment: str | Path) -> dict[str, dict[str, Any]]:
    try:
        value = json.loads(Path(environment, PROOFS).read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def prove(root: str | Path, environment: str | Path, *, tools=(), approvals=(), consents=(), own_services=(), audit_database: str | Path | None = None,
          workers: int = 2, timeout: float = 3600) -> dict[str, dict[str, Any]]:
    """Run the real tools on sample data. Whatever needs an answer that is not given here is skipped and stays unproven."""
    arguments = [str(python_in(environment)), "-m", "treatmind_security_engine.verification", "--json", "--no-questions", "--sample-dns", "--workers", str(workers)]
    for option, values in (("--tool", tools), ("--approve", approvals), ("--consent", consents), ("--own-service", own_services)):
        for value in values:
            arguments += [option, str(value)]
    if consents:
        arguments.append("--allow-external")
    if audit_database is not None:
        arguments += ["--audit-database", str(audit_database)]
    done = run(arguments, timeout=timeout, cwd=root, treatmind=True)
    try:
        answer = json.loads(done.stdout)
    except ValueError:
        raise RuntimeError("The controlled tests did not run: " + (done.stderr.strip().splitlines() or ["no output"])[-1][:300]) from None
    results = answer if isinstance(answer, list) else answer["results"]
    proofs = read_proofs(environment)
    for item in results:
        if item["outcome"] != "SKIPPED" or item["tool_id"] not in proofs:
            proofs[item["tool_id"]] = item
    Path(environment, PROOFS).write_text(json.dumps(proofs, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return proofs
