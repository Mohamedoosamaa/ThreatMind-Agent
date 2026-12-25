# Installed Runtime Integration Verification

## Final status: PASS (synthetic installed-runtime scope)

The TreatMind wheel was built from a clean temporary source staging copy,
installed into a new temporary venv, and exercised from a working directory
outside the source checkout. Runtime dependencies were seeded into that venv
from the already-installed local package artifacts in `.venv-verify`; no
package index or network was used. Synthetic assessment runtime, terminal
entry point, authenticated loopback web operations, evidence, JSON report
download, and graceful cleanup passed.

This is a PASS for the requested installed-runtime integration checks only.
It is not production approval: no real scanner or external target was run,
the generated Windows `.exe` launchers remain blocked by Application Control,
and no full operator deployment was exercised.

No source, scanner, SecurityEngine, policy, `pyproject.toml`, or generated
project metadata files were changed. The only project file created for this
mission is this report. `.venv-verify` was used read-only and was not installed
into or upgraded. The protected legacy path was not accessed.

## Artifact and build method

Installed artifact:

```text
treatmind_security_engine-0.1.0-py3-none-any.whl
```

The wheel was built from a temporary source copy containing `pyproject.toml`,
`README.md`, and the current package `.py` files. The staging copy omitted the
stale checked-in `egg-info`. This caused setuptools to generate fresh metadata
in the temporary build tree without overwriting project metadata.

The build command form was:

```powershell
.\.venv-verify\Scripts\python.exe -m build --no-isolation --outdir <temporary-dist> <temporary-source-copy>
```

Result: wheel and source distribution built successfully. `--no-isolation`
used the already available setuptools 84.2.1/build 1.6.1/wheel 0.48.0 tools,
so no build dependency download was attempted.

The wheel’s `.dist-info/entry_points.txt` contained all three declared
entries:

```text
treatmind-recon = treatmind_security_engine.cli:main
treatmind-dashboard = treatmind_security_engine.agent.dashboard:main
treatmind-web-dashboard = treatmind_security_engine.agent.web_dashboard:main
```

The earlier static package inspection found all 46 current package Python
modules in the wheel and source distribution, including the full `agent`
package. The source configuration requires no manifest correction. The stale
project `egg-info` was not used as the source of metadata and was not edited.

There are older artifacts under the project’s existing `dist` directory, but
reading those files returned `PermissionError`; they were not bypassed or
used. The tested wheel was freshly built from the source staging copy above.

## Dependency audit and isolated installation

The default project runtime dependency set contains 38 direct dependencies.
All 38 were installed in `.venv-verify` at versions satisfying the manifest.
`pip cache list` reported `No locally built wheels cached`, so there was no
dependency wheelhouse to install from. The already-installed dependency
artifacts were available locally, so they were copied read-only into the new
temporary venv’s `site-packages`. The wheel itself was then installed with:

```powershell
<temporary-venv>\Scripts\python.exe -m pip install --no-index --no-deps --disable-pip-version-check <temporary-wheel>
```

Result: exit 0. No index was configured or contacted. The temporary venv was
removed after testing. Its `pip check` returned **No broken requirements
found**.

Direct dependency versions exercised in that isolated runtime environment:

| Dependency | Version | Dependency | Version |
| --- | ---: | --- | ---: |
| dnspython | 2.9.2 | python-whois | 0.9.6 |
| ipwhois | 1.3.0 | tldextract | 5.4.0 |
| shodan | 1.31.0 | censys | 2.3.0 |
| python-nmap | 0.7.1 | scapy | 2.8.0 |
| pyshark | 0.6 | dpkt | 1.9.8 |
| netaddr | 1.3.0 | requests | 2.34.2 |
| httpx | 0.29.0 | aiohttp | 3.14.5 |
| beautifulsoup4 | 4.15.0 | selenium | 4.55.0 |
| playwright | 1.66.1 | wafw00f | 2.4.2 |
| mitmproxy | 12.3.2 | schemathesis | 4.36.4 |
| impacket | 0.13.1 | ldap3 | 2.9.1 |
| passlib | 1.9.6 | bcrypt | 5.0.0 |
| argon2-cffi | 25.1.0 | PyJWT | 2.15.1 |
| python-jose | 3.5.0 | pefile | 2024.8.26 |
| lief | 1.0.0 | capstone | 5.0.9 |
| keystone-engine | 0.9.2 | pwntools | 4.15.1 |
| angr | 10.0.9 | frida | 17.32.1 |
| unicorn | 2.1.4 | construct | 2.10.70 |
| psutil | 7.2.2 | reportlab | 5.1.3 |

`ropper` was excluded by its declared `python_version < '3.14'` marker on
Python 3.14.5. `netifaces` was absent, but is only the optional
`interface-inventory` extra and was not needed for these dashboard tests or
the synthetic RecordingEngine. No interface scanner was executed. The `dev`
extra is not a runtime requirement.

## Installed module and entry-point checks

From a working directory outside the source checkout, these installed module
commands exited 0 and displayed usage:

```powershell
<temporary-venv>\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --help
<temporary-venv>\Scripts\python.exe -m treatmind_security_engine.agent.web_dashboard --help
```

The installed `treatmind-dashboard` entry-point callable was run against the
synthetic persisted assessment and rendered its completed state. The installed
`treatmind-web-dashboard` callable was loaded from distribution metadata and
its argparse `--help` path exited 0. The `treatmind-recon` entry-point
metadata was present; its scanner CLI was not invoked.

Windows generated launcher files were present in the earlier isolated wheel
installation, but attempting direct wrapper execution was blocked by Windows
Application Control (`WinError 4551`). No policy bypass was attempted. The
entry-point callables and Python module commands were used instead. Direct
`.exe` execution remains unverified on this host.

## Installed-runtime integration exercised

The installed runtime harness ran from a temporary working directory, so its
imports resolved to the installed wheel rather than the source checkout. It
used a temporary SQLite database and a `RecordingEngine` whose
`run_assessment()` override performed no scanner work.

Verified outcomes:

1. `AgentRuntime`, the deterministic planner, trusted registry, adapter,
   lifecycle manager, and SQLite repository initialized from the installed
   package.
2. A synthetic `network` assessment for documentation-only address space was
   prepared and executed through `AgentRuntime` using the RecordingEngine.
3. The assessment reached `COMPLETED`; persisted event sequences were
   contiguous, and `assessment.started` and `evidence.collected` events were
   present.
4. The installed terminal dashboard entry point read and rendered the
   persisted assessment.
5. The installed web dashboard server bound to `127.0.0.1`. An anonymous
   request received 401; an authenticated GET returned the synthetic
   assessment.
6. The authenticated evidence endpoint returned one assessment-bound evidence
   reference and omitted the evidence payload.
7. The controller generated a JSON report. The authenticated download
   succeeded after the controller checked the persisted report digest and
   byte size; the report carried the same assessment and evidence reference.
8. `server.shutdown()`, `server.server_close()`, and thread join completed.
   The repository closed and reopened; the completed assessment and event
   records remained readable.

All test target values were synthetic documentation-only IP addresses. No
scanner, provider, external socket, or shell command was invoked by the
RecordingEngine. The only HTTP requests were to the server’s ephemeral
loopback port.

## Commands and results

Safe existing dashboard regression suite:

```powershell
.\.venv-verify\Scripts\python.exe -m pytest tests\test_agent_dashboard.py tests\test_agent_web_dashboard.py tests\test_agent_dashboard_control.py -q -p no:cacheprovider
```

Result: **13 passed in 4.22s**. The suite uses synthetic data and local
loopback HTTP tests; no scanner is invoked.

Baseline dependency check:

```powershell
.\.venv-verify\Scripts\python.exe -m pip check
```

Result: **No broken requirements found.**

The temporary installed runtime also ran its own `<temporary-venv>\Scripts\python.exe -m pip check`; result: **No broken requirements found**.

The temporary build/install/integration harness was supplied to the existing
interpreter through a PowerShell here-string (`@' ... '@ | .\.venv-verify\Scripts\python.exe -`). It built in temporary staging, copied local installed dependency artifacts to a new venv, installed the wheel with `--no-index --no-deps`, then launched a child using the temporary venv’s `python.exe` from outside the source tree. Temporary database, report, wheel, sdist, and venv paths were removed at harness exit.

One initial harness assertion expected an `assessment.running` event. The
actual public event name is `assessment.started`; after correcting the
assertion, the complete installed-runtime harness exited 0 with all outcomes
above. This was a harness expectation correction, not an application failure.

## Remaining limitations

- The temporary venv dependency set was populated by copying the existing
  `.venv-verify` installed artifacts; it was not reconstructed from a wheel
  cache. No dependency index was contacted.
- The copied dependency set and project wheel passed `pip check`, but optional
  `netifaces` was not installed; interface inventory was not part of this
  synthetic test.
- The installed web server was exercised through the installed
  `create_dashboard_server` module API. The web console-entry-point callable
  help path was tested; the actual generated `.exe` wrapper was blocked by
  Application Control.
- No real scanner behavior, external provider, production database, or
  non-local deployment was tested.
- Existing root `dist` artifacts could not be read due a file permission
  error. Fresh artifacts were built from the current source in temporary paths
  instead.
- The old `.venv-verify` remains without the TreatMind distribution and
  wrappers; it was not modified. This mission verified a separate installed
  environment only.

## Conclusion

**PASS** for installed-wheel synthetic runtime integration: the required
default dependencies were available as local installed artifacts, the wheel
was installed into a fresh temporary venv, `pip check` passed, and the
installed runtime, dashboard entry point, authenticated web reads, evidence,
report download, and graceful cleanup were exercised. Direct launcher `.exe`
execution and production operation remain outside the verified scope.
