# Changelog

## Assessment platform (not released yet)

`docs/ASSESSMENT_PLATFORM.md` explains the design, `docs/ASSESSMENT_AUDIT.md` the errors, their causes and the proof of each correction.

### Added

- **Assessments of several targets** of the same or different types, with their own scope, options, approvals, results and failures, and one common report.
- **An execution log** in the page of the assessment: real commands and output while a tool runs, with pause, filter, copy and download.
- **Nmap profile `vulnerability`** with 14 reviewed checks. Findings are observations, potential, strongly indicated or confirmed.
- Nmap settings, the limits for a scan and the permission for SMB in the form of the dashboard.
- Option `--maximum-active-assessments` of the dashboard, 2 by default as before.
- The CI runs the real Nmap on Windows against services with known weaknesses.

### Changed

- **A tool that fails no longer ends the assessment.** Each planned tool runs once. The assessment then ends as failed, with everything that was found, and a report is possible.
- **An assessment in which no tool ran is a failure.** Before, it was completed.
- `coverage_complete` in reports now means that every suitable tool was successful. The earlier meaning is in `executed_scanners_complete`.
- Findings have a higher confidence than before in many cases, because the origin of a result is no longer unknown for built-in tools.
- Nmap: higher limits after measurements; `full_safe` uses `-T3`. `connect` and `safe` send the same as before.
- *Cancel* stops the running tool at once.

### Fixed

- A scan that Nmap gave up, or a target that did not answer, looked like a clean result.
- Nmap and every other network tool could not be planned for a network such as `192.0.2.0/24` in the dashboard.
- Impacket never ran from the dashboard, because there was no way to say that the target offers SMB.
- Reports were impossible after a restart of the dashboard and for failed assessments.
- One missed test connection made the state of the platform *Failed*, without its kind.
- Messages about missing settings, packages and approvals now name the next step.

## Version 7.1: release for Windows

### Added

- `install_windows.ps1`, `verify_installation.ps1`, `run_dashboard.bat`, `run_treatmind.bat` and `tools/start.py`, which reads `.env`. See `INSTALLATION_GUIDE_WINDOWS.md`.
- `scripts/build_release.py` builds and checks the release archive. The CI installs from it on Windows and runs the complete tests there.
- `X-Frame-Options: DENY` with every answer of the dashboard, in addition to `frame-ancestors 'none'`, with tests in a real browser.

### Changed

- `TREATMIND_LDAP_URL` in `.env.example` is only a comment. Before, a copy of the file configured a server that does not exist.
- The performance tests of the token check use the median of five runs, and test every regular expression alone.

### Fixed

- `tools/setup_windows.ps1` announced missing programs when none was missing.
- On Windows without `psutil`, a second start of TreatMind recorded a running operation as "outcome unknown".
- On Windows, connections with an unfinished request kept their threads for up to 10 seconds, so the limit of 64 did not protect the dashboard. Stopping it could take as long.
- The dashboard closed the connection of a refused request before all of it had arrived. The client could lose the answer, above all on Windows.
- The event log waits up to 15 seconds for other writers. On a slow disk, 5 seconds were not always enough.
- `bitstring` 5 removed a class that `ropper` needs. The installer now chooses an older one where no lock file exists. `angr` still cannot be installed with Python 3.10 and 3.11 on Windows.
- A second installation without a lock file reported that Checkov was "newer" and could not be installed.

## Keys, sign-in and supply chain

### Breaking changes

- **A dashboard token that can be guessed is refused,** by the command and by `create_dashboard_server()` in Python: words and sentences, names, dates, frequent passwords,
  sequences and repetitions. The same content in hexadecimal, base32, base58, base64 or base85 is refused too. It needs an estimated
  128 bits of entropy; `SECURITY.md` has the exact criteria. A UUID of any version has at most 122, with any time. It is recognized in each of these encodings if a sign or a known
  word separates it from the rest; unknown letters that are directly attached can hide it. About 1 in 5
  tokens of only 16 random bytes look like one and are refused too: use 32 bytes. Control characters such as a
  line break are refused. Make a new one with
  `treatmind-web-dashboard --new-token`. Strong random tokens go on working.
- **The session cookie alone opens no data any more.** Browsers send it to every port of this machine. The console therefore sends a second secret in the header `X-TreatMind-Page`. A program of
  your own that signs in like a browser must send it too (it is behind `#page-key=` in the answer to the sign-in), or better use the dashboard token. The pages `/`, `/capabilities` and
  `/assessment/…` now need JavaScript.
- **A scanner of your own no longer sees variables that look like a secret.** Name the ones it needs in the class attribute `needed_environment`.

### Added

- `treatmind-web-dashboard --new-token` makes a token with 256 random bits. Its form helps to notice typing errors and proves nothing about its origin.
- Wrong attempts are limited for every dashboard token, also for generated ones, with separate counters for new browsers, each known browser and programs. A large number of them appears in the events and in
  system health.
- Addresses of the internal service of cloud computers always need an approval. A name that leads to one is stopped before anything is sent.
- `SECURITY.md`, a workflow that looks for weaknesses in packages, risky code and secrets, own Semgrep rules, and `requirements/known-advisories.json`.

### Changed

- A tool and the programs it starts no longer inherit the credentials of other services, the dashboard token or unknown variables. Before, Nmap, for example,
  received every key. `TREATMIND_TOOL_ENVIRONMENT` names further harmless settings; secrets are refused.
- On the command line, Nmap, Docker, Frida, Lynis, mitmproxy, pip-audit, Selenium and WAFW00F also run in their own process. Their own time limits still apply.
- The package installer and version checks start their programs with a fixed list of variables and without keys.
- A request to the dashboard must be complete within 10 seconds, and at most 64 may be incomplete at the same time. Live streams are not affected.
- GitHub actions and the Kali image are fixed by checksum. All settings are in `.env.example`.
- Outdated reports moved to `docs/archive/`, the older presentation to `presentation/archive/`. Unused copies and old check scripts were removed.

### Fixed

- About a thousand requests for the sign-in page locked everybody out for five minutes.
- *Log out* did nothing in Chromium: the dashboard refused the form with status 403, and the session stayed open.

## Private files and error handling

### Changed

- The databases with their side files, reports, audit copies and new files from `--output` are readable for their owner only, from the first moment on. New
  folders for them too. Folders that exist, and an existing file named with `--output`, keep their rights. On Windows, files keep the rights of their folder.
- `oletools` skips a file that is no Office document. Before, it reported a failure, and the dashboard ended the assessment before the YARA checks. A damaged
  Office document is still a failure.
- With the console, the page `/capabilities` shows the state of the tool registry. `/api/capabilities` is unchanged.
- Every answer of the dashboard carries the protective headers, also errors and live streams. `Server` no longer names the Python version.

### Fixed

- Characters outside ASCII in a form or header, and a `Content-Length` that is no plain number, ended a request without an answer.
- Deeply nested JSON was reported as an internal error.
- Reports cut off the beginning of `http://` and `https://` addresses in descriptions.
- On Python 3.14, the installer chose `python-nmap` 0.8, which TreatMind cannot import because its module has another name. Versions below
  0.8 are used. A newer one that is already installed is reported with the way out and is never downgraded.

## Rules, approvals, audit and installer

Built from `docs/DEPENDENCY_MANAGEMENT_PLAN.md`, revision 4.3.

### Breaking changes

- **`treatmind-recon` no longer runs everything at once.** Operations that need an approval, consent or an acknowledged request are left out unless you
  answer in the terminal or name them with `--approve`, `--consent` or `--acknowledge-request-risk`. The exit code then reports incomplete coverage. Before,
  the command had no policy at all.
- **`SecurityEngine` and `SecurityOrchestrator` apply the same rules.** Pass `authorization=` and `audit=`. A scanner of your own needs the class attribute
  `declared_behavior`; without it, it is refused.
- **A scope entry without a port covers only the port of the entered address.**
- **Web tools follow no redirects** and Playwright runs no page code unless you ask for it and approve it.
- `treatmind-verify` skips tests that need an answer and says how to allow them.
- `mitmproxy` is no longer part of the extras on Python 3.10 and 3.11, where it made `.[all]` impossible to install.

### Added

- One set of rules for the dashboard, command line, library and controlled tests, with three controls that test themselves: kernel limit, library gate, browser gate.
- A preview before each assessment in the dashboard: what runs, what asks, every planned request, who receives what.
- `treatmind-audit`, `create_runtime()`, `Authorization`, `AuditLog`, `DeclaredBehavior`.
- `tools/install_dependencies.py`, `tools/setup_kali.sh`, `tools/setup_windows.ps1`, groups for both teams, and lock files with hashes for Python 3.13.
- A list of where each credential may go. A request with a credential anywhere else is stopped.
- `scripts/measure_operations.py` and `docs/OPERATION_BEHAVIOR.md`.

### Changed

- A controlled run stays valid within a kernel series and a release of the operating system. The exact build is recorded.
- A tool without its browser or without the Docker service is no longer shown as ready.

### Fixed

- Reading the version of Checkov contacted `pypi.org`.
- `requests` and `httpx` sent back cookies that a page had set.
- A failed audit write was ignored, and the tool ran anyway.
- SovereignEG received the headers with OpenAI account identifiers.
- Lynis refreshed package lists and `pwntools` asked for updates.

## Platform work: brief phases 0 to 8 and 15

Phases 9 to 14 of the brief were not received; see `docs/REQUIREMENTS_STATUS.md`. Details: `docs/archive/AUDIT_AND_ROADMAP.md`, `docs/PLATFORM_ARCHITECTURE.md`, `docs/TOOL_STATUS_REPORT.md`.

### Added

- 23 Blue Team tools and the `blue` dependency group. The platform catalog now holds 62 unique tools.
- `treatmind-verify`: runs real tools on sample data and records whether each one works on this machine.
- Central event log with filtering, correlation and retention, and the live stream `/api/v1/events/stream`.
- `/api/v1` interface and a rebuilt dashboard at `/app/`.
- Dashboard options `--evidence-directory`, `--enable-operation`, `--allow-external-verification`,
  `--event-retention-days` and `--maximum-events`.
- System health with required and optional parts. An AI provider that is not set up does not lower the status and is named.
- Events for the start of the database, engine and agent, for tool discovery, and for accepted requests.
- Browser tests for the dashboard.
- Optional collection of cleaned tool output as evidence. The dashboard turns it on.

### Changed

- A tool that does not support a target now gives `tool.skipped` instead of failing the assessment. If every tool declines,
  the assessment still fails.
- `--enable-nmap` now adds Nmap to the allowed operations instead of replacing them.
- After sign-in the dashboard opens `/app/`. The basic pages stay at `/`.
- The dashboard stops cleanly on SIGTERM.

### Fixed

- Dashboard requests without a query string were rejected on Python 3.10.
- **Scope:** the Selenium check could reach hosts outside the authorized scope when the system had a proxy configured, and the
  Playwright check followed a redirect to such a host before it stopped. Both browsers now connect directly and cannot
  reach any host outside the scope. A target that is reachable only through a proxy no longer works with these two checks.
- The Selenium check no longer looks for driver downloads or sends usage statistics.
- The test suite could start a real Nmap scan of a documentation address range when Nmap was installed. The network guard now
  refuses this.
- The LDAP check without credentials always reported a failure.
- angr and unicorn deadlines, Frida process lookup, PyShark packet loss, a WAFW00F result without a match, and PCAPNG files
  in dpkt.

## Phase 26 — remediation (2026-12-20)

Remediates the Phase 26 audit findings. Details and evidence: `docs/PHASE26_REMEDIATION_REPORT.md`.

### Breaking changes

- **Crash recovery uses `INTERRUPTED`, not `FAILED`** (P1-04). Assessments left active by a crashed process
  become `AssessmentState.INTERRUPTED` and emit `assessment.interrupted`; each step that started but did not
  finish gets `tool.interrupted` with `outcome_certainty: "uncertain"` and `automatic_retry: false`. Code that
  matched recovered assessments on `FAILED` / `assessment.failed` must also accept the new values.
- **No mandatory dependencies** (P1-02). `pip install treatmind-security-engine` no longer pulls in scanner
  libraries; install the extras you use (`recon`, `network`, `web`, `api`, `infrastructure`, `auth`,
  `binary`, `reporting`, `ai`, or `all`). Missing libraries were already reported as `NOT_INSTALLED`.
- **Provider failure reason codes are more specific** (P2-04). `provider_error` remains for unclassified
  errors; connection, timeout, auth, rate-limit, refusal and busy cases now have their own codes.
- **Unknown assessments return 404** from `/api/assessments/{id}/events` and `/evidence` (previously 200 with
  an empty list).

### Added

- Optional Claude planner provider `ClaudePlannerProvider` (`ai` extra), opt-in through
  `TREATMIND_PLANNER_PROVIDER=claude`. Structured output is constrained to policy-approved candidate IDs.
  Server-side refusal fallback is enabled by default. Calls are bounded by deadline and concurrency.
- Enforced scanner timeouts: `core/isolation.py` runs a scanner in its own process group and kills it at the
  deadline. `EngineAdapter` enables this automatically where supported and reports it truthfully to the
  policy engine. `treatmind-recon --scanner-timeout` is the opt-in for the standalone CLI.
- Schema versioning: `PRAGMA user_version` + `schema_migrations`, transactional migrations, refusal of
  newer schemas by the runtime and the dashboards.
- Offline operation self-tests for `requests`, `httpx`, `beautifulsoup4` (loopback HTTP fixture) and `dns`
  (loopback UDP responder), so these tools can reach `VERIFIED`. The capability cache key includes `sys.path`.
- In-process test network guard (`tests/_network_guard.py`, `tests/conftest.py`).
- `scripts/verify_package.py` (reproducible build plus clean-install verification) and
  `scripts/provider_smoke.py` (opt-in billed check, requires `--confirm-paid-call`).
- `.github/workflows/ci.yml`, `.gitignore`, `MANIFEST.in`.
- `treatmind-recon --exit-codes distinct`: incomplete coverage exits 3 instead of 2.
- Dashboard: paginated assessment index (newest first, 100 per page, "Older assessments" link), truncation
  notices on the detail page, and provider/model/configuration-error status on `/capabilities`.

### Fixed

- Committed build output, egg-info, runtime database and lock files removed from version control (P1-01, P3-03).
- Hypothesis no longer writes `.hypothesis/` to the working tree (P2-07).
- Ropper/Frida test no longer depends on the environment (P2-01).
- Packaging metadata includes the README, classifiers and `Requires-Python`; the build needs
  `setuptools>=70.1`, which avoids the Debian setuptools 68 failure (P3-02, P3-06). The sdist excludes tests (P3-07).
- Tests that exercise a real optional library skip cleanly when it is absent, so the suite passes without
  optional dependencies.

### Unchanged by design

- Human approval is still not implemented; `AuthorizationReference.is_verified_human_approval` is always
  `False` and a reference can never enable an operation (P3-05).
