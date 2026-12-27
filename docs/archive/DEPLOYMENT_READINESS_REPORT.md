# Deployment Readiness Report

## Final status: PARTIAL

The dashboard modules can be exercised from this source checkout with the
existing `.venv-verify` interpreter, without installing packages. Synthetic
startup, authenticated loopback reads, and graceful web-server shutdown were
verified. The installed console wrappers are absent, checked-in generated
package metadata is stale, and no production database or installed artifact
was exercised. Do not treat this as production-readiness approval.

No files under `E:\Programing\Grad\` were accessed. No dependencies were
installed or changed, no scanner was invoked, and no external provider or
target was contacted.

## Initial inspection

Read-only commands:

```powershell
Get-Content -Raw -Encoding utf8 docs/PHASE24_FINAL_AUDIT.md
Get-Content -Raw -Encoding utf8 docs/PHASE_PROGRESS.md
Get-Content -Raw -Encoding utf8 docs/POST_PHASE24_OPERATIONAL_VERIFICATION.md
git status --short --branch
```

The three reports were read. `git status` failed with `fatal: not a git
repository (or any of the parent directories): .git`. This workspace has no
Git metadata, so its clean/dirty state and a diff cannot be established. No
reset, revert, or overwrite was used.

## Packaging and missing console wrappers

The source manifest [pyproject.toml](../../pyproject.toml) declares these scripts:

| Command | Source entry point |
| --- | --- |
| `treatmind-recon` | `treatmind_security_engine.cli:main` |
| `treatmind-dashboard` | `treatmind_security_engine.agent.dashboard:main` |
| `treatmind-web-dashboard` | `treatmind_security_engine.agent.web_dashboard:main` |

Evidence:

```powershell
Get-Content -Encoding utf8 pyproject.toml | Select-Object -Skip 48 -First 12
Get-ChildItem -Name .venv-verify\Scripts\treatmind* -ErrorAction SilentlyContinue
.\.venv-verify\Scripts\python.exe -m pip show -f treatmind-security-engine
```

The first command lists all three source entry points. The second returned no
files. The third exited 1 with `Package(s) not found`. The project distribution
is not installed in `.venv-verify`, so pip has not generated console wrappers
there. Imports work when the current directory is the project root because
Python finds `treatmind_security_engine` directly in the source tree; that is
not evidence of an installed distribution.

The checked-in generated metadata is also stale:

- `treatmind_security_engine.egg-info/entry_points.txt` contains only
  `treatmind-recon`; it omits the two dashboard scripts in `pyproject.toml`.
- `treatmind_security_engine.egg-info/SOURCES.txt` has no `agent/` source
  entries, despite those modules being present in the project. Treat it as
  stale generated metadata, not an authoritative source manifest.
- `PKG-INFO` and `requires.txt` do include the declared optional
  `interface-inventory` extra and `netifaces>=0.11`; no mismatch was observed
  for that extra.

No metadata was regenerated or edited. Before distributing an artifact that
must provide console scripts or include all current modules, the owner should
run the project’s normal setuptools build/install workflow in a deployment
environment and inspect the resulting wheel/source artifact. That step was
outside this verification because package installation/build output was not
authorized here.

### Supported source-module execution

These commands were run from the project root and each help command exited 0:

```powershell
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.cli --help
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --help
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.web_dashboard --help
```

The terminal dashboard module was also run against an isolated temporary
SQLite database containing one synthetic `network` assessment in
`VALIDATING`; it exited 0 and rendered the persisted ID/state/event. The web
module’s `main()` was exercised with a temporary database and synthetic record:
it started on `127.0.0.1`, returned 401 without a token, served the synthetic
row with the configured token, and shut down and cleaned up normally. Its
normal `main()` return value after orderly `serve_forever()` shutdown is
`None`, which `SystemExit(None)` maps to process exit code 0.

The temporary smoke harnesses were passed as PowerShell here-strings to
`.\.venv-verify\Scripts\python.exe -`. They were not saved as project files;
the output and behavior are recorded here. The repeatable pytest command is
listed below.

## Dashboard security and operational behavior

Observed using temporary databases and loopback only:

| Check | Result |
| --- | --- |
| Server bind address | `127.0.0.1` |
| Missing or incorrect bearer token | HTTP 401 |
| Foreign Host | HTTP 400 |
| Foreign Origin | HTTP 403 |
| Request body of 8,193 bytes | HTTP 413 |
| Authenticated synthetic assessment read | HTTP 200 |
| Read-only server shutdown | `server.shutdown()`, `server_close()`, and thread join completed |
| Non-loopback bind request | Rejected before serving |

The web module CLI requires `TREATMIND_DASHBOARD_TOKEN` to contain 32–256
ASCII characters. It constructs `RuntimeDashboardController` and injects it
into the server. Therefore, the CLI is authenticated but **not read-only**:
the token holder can POST a bounded assessment request that is scheduled
through the runtime, planner, policy, and adapter. No such POST was made in
this deployment check. Treat the token as a privileged assessment-control
credential and expose it only to trusted operators. If deployment requires a
read-only web service, the current CLI has no switch to disable controls; the
library server can be constructed without a control service, but that is not
the CLI default.

No token values were printed or included in reports. The server suppresses
request logging, and observed output contained only the local listening URL.

## `pyreadline3` teardown warning

Observed warning after successful pytest runs:

```text
Exception ignored while calling deallocator <function Console.__del__ ...>:
OSError: [WinError -1073741816] Windows Error 0xc0000008
```

Origin evidence:

- `pip show pyreadline3` reports version 3.6.1 in `.venv-verify`; pip metadata
  lists `impacket` as requiring it.
- Import tracing during `pytest.main()` showed pytest’s
  `_pytest.capture.pytest_load_initial_conftests()` calling
  `_readline_workaround()` in `.venv-verify/Lib/site-packages/_pytest/capture.py`,
  which imports `readline`.
- On this interpreter, `readline` resolves to
  `.venv-verify/Lib/site-packages/readline.py`, which instantiates
  `pyreadline3.rlmain.Readline` and the Windows console implementation.
- `pyreadline3/console/console.py::Console.__del__` calls Windows console
  handle APIs (`SetConsoleTextAttribute`, `SetConsoleMode`, `FreeConsole`). At
  interpreter teardown one handle is already invalid, producing Windows error
  `0xc0000008`.
- The relevant pytest command returned exit code 0 and reported all tests
  passed before the ignored deallocator warning. Dashboard module help and
  dashboard startup/shutdown completed without that warning.

This is an environment/test-capture teardown warning, not an observed
TreatMind dashboard or assessment failure. It does not invalidate the reported
pytest result, but it is noisy and should remain visible. No package was
removed, upgraded, or modified.

## Commands and test results

Dashboard regression command:

```powershell
.\.venv-verify\Scripts\python.exe -m pytest tests\test_agent_dashboard.py tests\test_agent_web_dashboard.py tests\test_agent_dashboard_control.py -q -p no:cacheprovider
```

Result: **13 passed in 4.68s**, exit 0. The `pyreadline3` teardown warning
above followed test completion.

Dependency check:

```powershell
.\.venv-verify\Scripts\python.exe -m pip check
```

Result: **No broken requirements found**, exit 0.

Additional read-only probes:

```powershell
.\.venv-verify\Scripts\python.exe -m pip show -f treatmind-security-engine
.\.venv-verify\Scripts\python.exe -m pip show -f pyreadline3
```

The first reported the TreatMind distribution is not installed. The second
reported `pyreadline3` 3.6.1 and `Required-by: impacket`.

## Operator launch steps

Run module commands from `E:\Programing\TreatMind-Agent`; this source
checkout is importable without installing it into `.venv-verify`. Use an
existing database path on the supported single-host local filesystem. Do not
point the dashboard at a network/shared filesystem. The local filesystem
confirmation flag is for cases where the host cannot positively classify a
known local filesystem; it is not a way to approve a remote filesystem.

### Terminal dashboard

Show all persisted assessments:

```powershell
Set-Location E:\Programing\TreatMind-Agent
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --database .\data\treatmind.db
```

Show one assessment or follow its persisted events:

```powershell
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --database .\data\treatmind.db --assessment-id assessment-id-here
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --database .\data\treatmind.db --assessment-id assessment-id-here --follow
```

Add `--confirm-local-filesystem` only when the path is in fact on a local
filesystem and automatic identification is unavailable. The terminal reader
opens SQLite read-only. Stop a follow operation with Ctrl+C.

### Authenticated loopback web dashboard

Generate a fresh 32-byte random token without printing it, then start the
server on loopback:

```powershell
Set-Location E:\Programing\TreatMind-Agent
$env:TREATMIND_DASHBOARD_TOKEN = (& .\.venv-verify\Scripts\python.exe -c "import secrets; print(secrets.token_hex(32))").Trim()
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.web_dashboard --database .\data\treatmind.db --host 127.0.0.1 --port 8765 --report-directory .\reports
```

The database should already exist and be on a verified local filesystem. Add
`--confirm-local-filesystem` only when required for an actually local path.
Keep the token in the current process environment; do not paste it into logs,
reports, command output, or shared shell history. The CLI enables authenticated
assessment controls, so anyone holding the token can submit a request for the
runtime to validate and execute. Do not expose the service beyond loopback.
Stop the server with Ctrl+C; the module’s `finally` path closes the server,
controller, and repository.

The commands `treatmind-dashboard` and `treatmind-web-dashboard` are not
available as executables in the current verification environment because the
project distribution is not installed there. The `python -m` commands above
are the verified source-checkout route. Do not use `treatmind-recon` for
dashboard operation; it is the scanner CLI.

## Blockers and remaining verification

**Artifact/deployment blocker:** the current `.venv-verify` cannot run the
console-script names, and checked-in `egg-info` does not match the source
manifest. Before shipping an installed artifact, regenerate metadata through
the normal build process and install/verify the resulting artifact in a
deployment environment. This report intentionally did not perform that step.

**Conditional deployment constraint:** if the required web deployment must be
read-only, the current web CLI does not meet that requirement because it
injects assessment controls. For the intended authenticated control mode,
loopback binding and token protection were exercised, but the bearer token
must be handled as an assessment-control credential.

**Not blockers for module use, but unverified:** the production operator
database, installed wheel/console wrappers, real scanner execution, external
provider integration, Linux/Python 3.12, shared filesystems, and power-loss
durability were not tested. No claim is made for them. Git cleanliness is also
unverifiable because the workspace has no `.git` repository.

**Environment warning:** pytest’s `pyreadline3` teardown warning is non-fatal
in observed runs, but remains noisy. No dependency change was made.

## Conclusion

**PARTIAL** — source module execution and synthetic dashboard startup/read/
shutdown succeeded, dashboard security checks and focused tests passed, and
dependency consistency passed. The installed package/wrappers and generated
metadata require normal packaging work before an installed deployment can be
declared ready. Production deployment remains unverified.
