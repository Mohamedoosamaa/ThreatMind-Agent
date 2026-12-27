# Post Phase 24 — Practical Operational Verification

## Final status: PARTIAL

Synthetic lifecycle and dashboard operations were exercised through the
implemented runtime and local HTTP server. Relevant regression tests passed.
The normal scanner CLI was inspected and its help path was run, but no scanner
assessment was launched. The declared console-script executables were not
present in `.venv-verify`, and a production database/service deployment was
not used. These boundaries prevent claiming a complete installed deployment
verification.

No files under the protected legacy project were accessed. No dependencies
were installed, no external provider was configured, and no real scanner or
network reconnaissance operation was run.

## Working-tree inspection

Command:

```powershell
git status --short --branch
```

Result: Git reported `fatal: not a git repository (or any of the parent
directories): .git`. The workspace has no Git metadata, so clean/dirty status
and a Git diff could not be established. Files were preserved in place; no
reset or revert was run.

Read before verification:

```powershell
Get-Content -Raw -Encoding utf8 docs/PHASE24_FINAL_AUDIT.md
Get-Content -Raw -Encoding utf8 docs/PHASE_PROGRESS.md
```

Both were read. The phase tracker records 163 passed and 4 deselected in the
previous broad safe suite and notes the local NTFS abrupt-process evidence and
its power-loss limitation.

## CLI entry points

`pyproject.toml` declares:

| Command | Entry point | Supported purpose |
| --- | --- | --- |
| `treatmind-recon` | `treatmind_security_engine.cli:main` | Authorized scanner assessment; can perform real scanner/network operations depending on target and options. Not launched beyond help. |
| `treatmind-dashboard` | `treatmind_security_engine.agent.dashboard:main` | Read-only terminal view/replay of an existing local SQLite database. |
| `treatmind-web-dashboard` | `treatmind_security_engine.agent.web_dashboard:main` | Authenticated loopback dashboard; optional assessment controls use the configured runtime. |

Help-only commands, each exited 0:

```powershell
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.cli --help
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --help
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.web_dashboard --help
```

The output exposed the expected target/scope and scanner options for the
recon CLI, and database/bind/token-environment configuration for dashboards.
Help parsing did not create an assessment. Inspection of
`.venv-verify\Scripts\treatmind*` found no installed console-script wrappers;
the module entry points were exercised, but installed wrapper behavior remains
unverified.

## Components exercised

### Terminal dashboard

An inline Python harness used the existing verification interpreter to create
an isolated temporary SQLite database, persist a synthetic `network` target
and `VALIDATING` lifecycle event, then call the terminal dashboard `main()`
with that database and assessment ID. It exited 0 and rendered the persisted
assessment ID, `VALIDATING` state, target, and event sequence. It did not
construct an adapter or invoke scanners. A Unicode event separator appeared
as a replacement glyph in captured PowerShell output; lifecycle text and
sequence remained readable. This is treated as console encoding behavior, not
as a state-integrity failure.

### Local web dashboard and security checks

The existing HTTP tests started the real dashboard handler bound to an
ephemeral `127.0.0.1` port using temporary SQLite data. A separate inline
synthetic probe used a `RecordingEngine` blocked during execution. Observed
responses:

| Check | Result |
| --- | --- |
| Missing/wrong bearer token | HTTP 401 |
| Invalid Host | HTTP 400 |
| Foreign Origin | HTTP 403 |
| POST body of 8,193 bytes | HTTP 413 |
| Authenticated read-only assessment API | HTTP 200 in the test suite |
| Attempted write against read-only route | HTTP 503 in the test suite |
| Invalid non-loopback bind request | Rejected before serving |
| Weak/non-ASCII token configuration | Rejected before serving |

The authenticated requests used loopback only. No external host was contacted.
The token values were synthetic and were not written to output or logs.

### Lifecycle, event replay, evidence, and report integrity

- The synthetic dashboard-control regression used `RecordingEngine` and
  observed the assessment transition to `COMPLETED`; the cancellation test
  held a synchronous synthetic operation, accepted cancellation, released it,
  and observed `CANCELLED` with a single engine call.
- The terminal and web tests exercised persisted event replay and SSE cursor
  resume against temporary databases.
- A direct synthetic HTTP integration stored one evidence record through the
  runtime event bus. The evidence endpoint returned one assessment-bound
  reference without its payload. A report was generated through the
  controller, downloaded through the authenticated endpoint, and checked to
  contain the same assessment ID and evidence reference. Existing report
  tampering coverage rewrites the synthetic report file and verifies that
  controller download integrity validation rejects it.
- Workflow and provider-planner tests use deterministic definitions and
  synthetic provider doubles. No external provider or scanner was invoked.

## Findings and fixes

No confirmed implementation defect was found in the exercised paths, so no
source or test change was retained. A state-reporting concern was investigated:
the create response reports `READY`, then the queued worker can advance the
persisted assessment to `RUNNING`. A first probe read the database only after
the worker had entered the RecordingEngine, so it did not establish that the
response was false when emitted. A follow-up synchronization test showed the
handler can return while the worker is still queued and the persisted state is
`READY`; requiring `RUNNING` in the response was race-dependent and failed.
The state should therefore be read as a response-time snapshot, with persisted
assessment endpoints authoritative for current state. No stale-state
vulnerability was confirmed.

## Regression and dependency commands

Relevant safe regression command:

```powershell
.\.venv-verify\Scripts\python.exe -m pytest tests\test_agent_dashboard_control.py tests\test_agent_web_dashboard.py tests\test_agent_dashboard.py tests\test_agent_end_to_end.py tests\test_agent_evidence.py tests\test_agent_evidence_report.py tests\test_agent_workflows.py tests\test_provider_planner.py -q -p no:cacheprovider
```

The first run with a temporary, speculative assertion reported 32 passed. A
second run with that assertion expecting `RUNNING` reported 31 passed and 1
failed: the HTTP response had been sent while the worker was still queued, so
the observed persisted state at response time was `READY`. This timing evidence
did not confirm a defect. The speculative test and source change were removed.
The final run of the command above reported **31 passed in 5.74s** (exit 0).
After pytest, Python printed an ignored `pyreadline3.Console.__del__`
`OSError: [WinError -1073741816] Windows Error 0xc0000008` during interpreter
teardown. This environment warning remains visible and is not counted as a
pytest failure.

Dependency command:

```powershell
.\.venv-verify\Scripts\python.exe -m pip check
```

Result: **No broken requirements found.**

Compilation command:

```powershell
.\.venv-verify\Scripts\python.exe -m py_compile treatmind_security_engine\agent\web_dashboard.py tests\test_agent_dashboard_control.py
```

Result: exit 0, no output.

After inspecting the response-time race, the speculative source and test edits
were removed. The focused suite, `pip check`, and `py_compile` were run again on
the existing code; final results are **31 passed**, no broken requirements,
and exit 0 with no compile output, respectively.

## Arbitrary execution and network activity check

The selected tests use `RecordingEngine` subclasses and `urllib` only for
requests to the server's ephemeral loopback address. The provider/workflow
test files inspected contain no subprocess, shell, or external socket calls.
The legacy recon CLI help path was run only with `--help`; its assessment path
was deliberately not invoked. No scanner execution, external provider
connection, or reconnaissance traffic occurred during this verification.

## Remaining unverified areas

- Installed `treatmind-*` console-script launchers could not be exercised
  because no wrappers were present in the existing verification environment.
- The production `treatmind-web-dashboard` CLI was not run against an operator
  database or long-running service. Its module help and the underlying
  authenticated server were exercised with temporary synthetic data.
- No real scanner, target, external provider, or non-loopback deployment was
  exercised, by design.
- Existing SQLite host limits remain: supported deployment is a single host
  with verified local filesystem. Cross-host/network filesystem behavior,
  Python 3.12/Linux behavior, and power-loss durability remain unverified.
- The `pyreadline3` teardown warning remains an environment concern even though
  the test process returned exit code 0.

## Conclusion

**PARTIAL** — core dashboard, synthetic lifecycle, event replay, evidence,
report integrity, workflow, and provider-fallback paths were exercised safely;
the regression suite and `pip check` passed. The installed console wrappers and
production-service deployment were not verified, and the interpreter teardown
warning remains. No claim is made about real scanner behavior or external
provider connectivity.
