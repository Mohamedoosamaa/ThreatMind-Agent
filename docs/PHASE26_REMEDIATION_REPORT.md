# Phase 26 — remediation technical report

Date: 2026-12-20. Base: commit `c33d475` (Phase 25 state). The findings come from the Phase 26 audit, recorded
in `archive/PHASE26_PRE_IMPLEMENTATION_AUDIT.md`. Every result below comes from a command run in the Phase 26
environment: Linux container; CPython 3.11.x, 3.12.x and 3.13.x; no CI runner; no Anthropic credentials used.

## 1. Finding status

| ID | Status | What changed | Evidence |
|---|---|---|---|
| P1-01 stale dist/egg-info | **RESOLVED** | `dist/` and `*.egg-info` removed from version control and disk; `.gitignore` blocks build output; artifacts are rebuilt reproducibly by `scripts/verify_package.py`. | `git rm --cached`; verify_package "wheel build is reproducible (identical SHA-256)". |
| P1-02 41 mandatory deps | **RESOLVED** | `dependencies = []`; feature extras `recon`, `network`, `interface-inventory`, `web`, `api`, `infrastructure`, `auth`, `binary`, `reporting`, `ai`, `all`, `dev`. | verify_package: "no unconditional Requires-Dist"; clean `--no-deps` install imports every module and runs all 3 CLIs on 3.11/3.12/3.13; full suite with no optional deps: 373 passed, 48 skipped, 0 failed (3.11 and 3.12). |
| P1-03 no real AI provider | **RESOLVED** (live call not executed) | `agent/ai_providers.py`: `ClaudePlannerProvider` on the official `anthropic` SDK, opt-in by environment, structured output constrained to policy-approved candidate IDs, server-side refusal fallback on by default, secret-free errors. `build_planner_from_environment` wires it into `treatmind-web-dashboard`. | `tests/test_ai_provider.py` (37 tests, mocked client, all 10 required scenarios). No paid call was made; `scripts/provider_smoke.py --confirm-paid-call` exists for an operator to run. |
| P1-04 recovery marks FAILED | **RESOLVED** (breaking) | New terminal `INTERRUPTED` state; `assessment.interrupted` and per-step `tool.interrupted` events with `outcome_certainty: "uncertain"`, `automatic_retry: false`; nothing re-executes. | `tests/test_persistence_recovery.py`, updated `test_agent_runtime*.py`. |
| P1-05 timeouts not enforced | **RESOLVED** (POSIX) | `core/isolation.py` runs each scanner in its own process group and kills it (SIGTERM, then SIGKILL) at the registry deadline. `EngineAdapter` enables this automatically when the engine accepts deadlines and isolation is available, and tells `PolicyEngine` truthfully (`timeout_enforcement`). `treatmind-recon --scanner-timeout` is the opt-in for the standalone CLI. | `tests/test_scanner_timeouts.py` (9 tests: a hung scanner and its helper subprocess are killed; timeout recorded and never retried; legacy engine reports `timeout_enforced=False` and is denied when enforcement is required). |
| P1-06 no network guard | **RESOLVED** | `tests/_network_guard.py` + `tests/conftest.py` patch socket connect/send and the resolver functions; non-loopback access raises and fails the test unless it is marked `expects_blocked_network`. No plugin needed. | `tests/test_network_guard.py` (9 tests, including inheritance by a forked child). |
| P2-01 Ropper test env-dependent | **RESOLVED** | Availability is simulated in both directions; the Frida assertion no longer depends on the host. | `test_binary.py` passes with ropper absent (dev venv) and with ropper 1.13.x really installed (7 passed, 5 skipped for other absent libraries). |
| P2-02 no installed-package check | **PARTIALLY RESOLVED** | `scripts/verify_package.py` (51 checks) and `.github/workflows/ci.yml`. | Script: 51/51 on 3.11, 3.12 and 3.13. The CI workflow has **not** been executed. |
| P2-03 unbounded provider threads | **RESOLVED** | `LLMPlanner(max_concurrent_provider_calls=2)` bounds the number of in-flight provider calls, including abandoned ones. Extra calls fail fast as `provider_busy`. Late results are counted and discarded. | `test_ai_provider.py` concurrency and late-response tests. Python threads cannot be killed: an abandoned call ends when the SDK's own timeout ends it (≤ timeout × (retries + 1)). |
| P2-04 generic provider errors | **RESOLVED** | `ProviderError` hierarchy plus `classify_provider_exception`: `provider_auth_failed`, `provider_connection_failed`, `provider_timeout`, `provider_rate_limited`, `provider_refused`, `invalid_provider_proposal`, `provider_busy`, `provider_unavailable`, `provider_error`. Messages are fixed strings. | `test_ai_provider.py`, `test_controlled_fallback.py`. |
| P2-05 HTTP/DNS never VERIFIED etc. | **RESOLVED** | Offline self-tests: loopback HTTP for requests/httpx/bs4, loopback UDP DNS responder for dnspython. Missing prerequisites give `SKIPPED_PREREQUISITES` (readiness stays UNKNOWN). Capability cache key includes PATH, credential presence and `sys.path`. | `tests/test_capability_verification.py` (11 tests): VERIFIED, unverified-on-missing-prerequisite, failed self-test → policy DENY, cache invalidation, end-to-end httpx fallback through `EngineAdapter` and the runtime against a loopback server (requests never runs), policy denial stays a hard stop, RESTRICTED never enabled implicitly. The HTTP self-test does not exercise TLS. |
| P2-06 no schema versioning | **RESOLVED** | `SCHEMA_VERSION = 2`, `schema_migrations` table, migrations in `BEGIN IMMEDIATE` transactions; newer schemas refused by the runtime (`PersistenceError`) and the dashboards (`ValueError`). | `test_persistence_recovery.py`: legacy upgrade preserves data; idempotent; interrupted migration rolls back and is reapplied; newer schema refused. |
| P2-07 `.hypothesis` in cwd | **RESOLVED** | `HYPOTHESIS_STORAGE_DIRECTORY` → temporary directory, removed at session end; `.hypothesis/` gitignored. | No `.hypothesis/` after the full suite and after 40 per-file runs. |
| P3-01 exit code 2 ambiguous | **PARTIALLY RESOLVED** | `treatmind-recon --exit-codes distinct` returns 3 for incomplete coverage, so 2 means only a usage error. The default (`legacy`) keeps the old, ambiguous meaning for backward compatibility. Both schemes are documented. | `test_phase10.py` exit-code test. |
| P3-02 metadata incomplete | **PARTIALLY RESOLVED** | README long description, keywords, classifiers, `Requires-Python >=3.10`. **No license is declared**, because the repository has no LICENSE file. Choosing a license is the owner's decision. | verify_package metadata checks. |
| P3-03 runtime DB/locks in repo | **RESOLVED** | `data/` contents untracked; `*.db*`, `*.owner-*.lock`, `data/` and `reports/` gitignored; excluded from the sdist and the project archive. | `git status`; sdist content check. |
| P3-04 dashboard limits undocumented | **RESOLVED** | Index paginated newest-first (100/page, cursor links) instead of the silent 500-oldest cap. The detail page says when it shows only the first 25 events or evidence references. Limits are in the README. Unknown assessments return 404 on events/evidence. | `tests/test_dashboard_consistency.py` (6 tests: API/HTML agreement, pagination, truthful empty states, provider status accuracy, no secrets, refresh endpoint auth/strictness). |
| P3-05 human approval never verified | **NOT RESOLVED** (by design) | Not implemented. A real mechanism needs a trusted issuer and key management design, and a fake one would weaken security. Current guarantee, now tested: a fully bound `AuthorizationReference` never enables an operation; a mismatched one is denied; `is_verified_human_approval` is `False`. | `tests/test_human_approval_limits.py` (3 tests). |
| P3-06 Debian setuptools 68 quirk | **RESOLVED** | Build requirement `setuptools>=70.1`; isolated builds fetch it. `--no-isolation` with an older system setuptools is rejected by the build front end instead of producing a broken build. | Built with setuptools 84.2.1; verify_package 51/51. |
| P3-07 sdist includes tests | **RESOLVED** | `MANIFEST.in` prunes tests, docs, data, scripts, CI; `include-package-data = false`. | verify_package "sdist excludes tests, docs, runtime data and build output". |

Summary: 15 RESOLVED, 3 PARTIALLY RESOLVED (P2-02, P3-01, P3-02), 1 NOT RESOLVED (P3-05), 0 NOT APPLICABLE.

## 2. Workstream notes

- **WS1 packaging.** Wheel and sdist are reproducible with `SOURCE_DATE_EPOCH`. A wheel rebuilt from the sdist
  has the same files. Python 3.10 was not available here, so it is declared but unverified.
- **WS2 provider.** Default model `claude-opus-5-5`, effort `low`, 30 s request timeout, 1 retry; the planner
  deadline is `min(600, timeout × (retries + 1) + 5)`. Proposals pass `PlanProposal.from_dict`, the existing plan
  validation and `PolicyEngine`, exactly like any other provider. The AI cannot add tools, operations,
  parameters, targets, scope or timeouts. Without `TREATMIND_PLANNER_PROVIDER=claude` no provider object is
  created and no SDK is imported. A misconfigured provider with fallback on is reported on
  `/capabilities` as a configuration error and planning stays deterministic. With fallback off, the dashboard
  refuses to start.
- **WS3 isolation.** The default start method is `fork` (scanner objects need not be picklable). Python 3.12+
  warns when forking a multi-threaded process; a child that deadlocks for that reason is still killed at its
  deadline. The network guard is in-process: it covers Python code in the test process and forked children,
  not external binaries started with `exec` (the suite never starts real scanner binaries).
- **WS4 persistence.** Migration 1 creates the base schema and adds `owner_id` to legacy databases. Migration 2
  adds the `(state, created_at)` index. Read-only dashboards never migrate.
- **WS6 dashboard.** `SQLiteAssessmentReader.list_assessments()` keeps its old contract (500 oldest) for
  compatibility and is documented as legacy.

## 3. Tests executed

| Run | Result |
|---|---|
| Full suite, Python 3.13, all optional deps except ropper | 428 passed, 1 skipped (IPv6 unsupported in this container), 0 failed |
| Full suite, Python 3.12, no optional deps | 373 passed, 48 skipped, 0 failed |
| Full suite, Python 3.11, no optional deps | 373 passed, 48 skipped, 0 failed |
| Each of the 40 test files alone (3.13) | 40/40 green |
| `test_binary.py` with ropper installed (3.12) | 7 passed, 5 skipped |
| `scripts/verify_package.py` with 3.11, 3.12, 3.13 | 51/51 checks |
| Installed `treatmind-web-dashboard` (wheel, 3.12) with a synthetic DB and token | 401 without/with wrong token, 400 bad Host, 403 foreign Origin, 200 with token; index matches API; provider misconfiguration reported; refresh 200; synthetic API key and token never appear in any response; unknown assessment 404 |
| Regression after every workstream | WS1 351 → WS2 389 → WS3 389 (+timeout tests) → WS4 407 → WS5 418 → WS6 424 → WS7/8 428 passed |

The 48 skips in the minimal environment are tests that exercise a specific optional library (for example
`schemathesis`, `impacket`, `lief`). Each skips only when that library is absent and runs wherever it is
installed. All of them ran and passed in the full environment.

## 4. Release-readiness assessment

| Acceptance criterion | Met? |
|---|---|
| All P1 findings resolved | Yes (P1-03 without a live call; P1-05 on POSIX) |
| Packaging works in a clean environment | Yes, Linux, Python 3.11–3.13 |
| Provider adapter implemented and safely integrated | Yes; verified with mocks only |
| Timeouts genuinely enforced | Yes on POSIX via process-group kill; reported as not enforced elsewhere |
| Network isolation without external plugins | Yes (test suite) |
| Interrupted operations recovered safely | Yes |
| Security regression tests pass | Yes |
| No secrets leaked | Yes: dashboards, errors and reports tested with sentinels; diff scanned (only synthetic sentinels) |
| All relevant regression tests pass | Yes |

**Verdict: READY WITH DOCUMENTED LIMITATIONS** for controlled deployment on Linux with Python 3.11–3.13.

It is not verified, and should not be described as verified:

- live Claude API behaviour (no paid call made);
- Windows and macOS;
- Python 3.10;
- execution of the CI workflow;
- human approval (not implemented);
- TLS in the HTTP self-tests;
- power-loss durability and network filesystems (unchanged from earlier phases).

## 5. Files changed

- **Modified source:**
  - `agent/dashboard.py`, `engine_adapter.py`, `planner.py`, `provider_planner.py`, `providers.py`, `runtime.py`, `web_dashboard.py`;
  - `cli.py`, `core/orchestrator.py`, `engine.py`, `events/models.py`, `policy/engine.py`, `registry/availability.py`.
- **New source:** `agent/ai_providers.py`, `core/isolation.py`.
- **New tests:**
  - `_network_guard.py`, `conftest.py`;
  - `test_ai_provider.py`, `test_capability_verification.py`, `test_dashboard_consistency.py`, `test_human_approval_limits.py`, `test_network_guard.py`, `test_persistence_recovery.py`, `test_scanner_timeouts.py`.
- **Modified tests:**
  - `test_agent_runtime.py` and `test_agent_runtime_crash_consistency.py` (INTERRUPTED);
  - `test_controlled_fallback.py` (new reason codes);
  - `test_binary.py` (P2-01, optional guards);
  - `test_phase10.py` (exit codes, PDF only with ReportLab);
  - `test_api.py`, `test_authentication.py`, `test_infrastructure.py`, `test_network.py`, `test_reconnaissance.py`, `test_web.py` (skip only when their library is absent).
- **Packaging, docs and CI:**
  - `pyproject.toml`, `requirements.txt`, `.gitignore`, `MANIFEST.in`, `.github/workflows/ci.yml`;
  - `scripts/verify_package.py`, `scripts/provider_smoke.py`;
  - `README.md`, `CHANGELOG.md`;
  - this report, `archive/PHASE26_PRE_IMPLEMENTATION_AUDIT.md`, `archive/PHASE_PROGRESS.md`.
- **Removed from version control:** `dist/`, `treatmind_security_engine.egg-info/`, `data/*`, `phase25-changes.patch`.
