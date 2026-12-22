# Phase 25: Capability Awareness, Controlled Fallback, and Coverage Reporting

Status legend: **Implemented and tested** · **Implemented, not verified against a real service** · **Not implemented**.

## 1. Audit summary (before changes)

### Architecture
- `targets/` holds validated target models with scope matching. `scanners/` + `core/` (PluginManager, SecurityOrchestrator) make up the scanner engine. `engine.py` is the `SecurityEngine` facade.
- `registry/`: `ToolDefinition`, `ToolRegistry` (an allowlist of 9 scanner bindings), `ToolAvailabilityInspector` with `DEFAULT_PROBES`, and an immutable trusted catalog in `defaults.py`.
- `policy/`: a fail-closed `PolicyEngine` that checks scope, the authorization binding, the trusted catalog, the user `ExecutionPolicyConfig`, and availability.
- `agent/`: `DeterministicPlanner` and `LLMPlanner` (provider selects from policy-approved candidates), `EngineAdapter` (re-checks policy and snapshots the target), `AgentRuntime` with SQLite event store, lifecycle and EventBus, `WorkflowService`, `RuntimeDashboardController`, and the loopback-only, bearer-token web dashboard. The dashboard is server-rendered HTML; its CSP allows no scripts, and there is no JS frontend.
- Flow: `AgentRuntime.prepare` (validate, plan, persist plan and decisions, READY), then `execute` (policy re-check in the adapter, `SecurityEngine`, events, COMPLETED/FAILED).

### Gaps found
| Area | Finding |
|---|---|
| Capability | Availability had no permission checks (always `UNKNOWN`), no health or readiness verification (`VERIFIED` was unreachable), no caching, and no target/operation view. Nothing exposed it to the planner, events or dashboard. |
| Tool fallback | None. No two registered tools shared an operation, so a fallback could never be valid. Workflows silently listed missing operations as `omitted_operations`. |
| Provider fallback | Existed (`LLMPlanner.fallback_enabled`) but had no provider timeout. |
| Coverage | Not computed or reported anywhere. |
| Events | No capability, fallback or coverage events, and no planning-source event for successful plans. |
| Bug | Circular import: importing `treatmind_security_engine.registry` (or `events`, `policy`) first failed. Five test files errored when run on their own. |
| Bug | `web_dashboard.main` used `sys` without importing it (NameError on a bad token). |
| Test hygiene | `test_plugin_registration_and_configuration_status` made a real RDAP/whois lookup for 8.8.8.8. |
| Env-dependent test | `test_ropper_and_frida_fail_closed...` assumes `ropper` is **not** installed. It fails on Python < 3.14 when `ropper` is installed (the requirements install it there). Unchanged. |

## 2. What was implemented

### Capability awareness (implemented and tested)
Extended the existing `ToolAvailabilityInspector`, `AvailabilityProbe`, `DEFAULT_PROBES` and models. No new inspector or registry was added.
- Checks Python packages, executables (`shutil.which`), configuration presence, credential presence (booleans only), and privileges (`root`, `cap_net_raw`). The privilege check reads `geteuid` and `/proc/self/status` and never attempts a privileged operation.
- New `ToolAvailabilityState.REQUIRES_PERMISSION`, `PermissionStatus.NOT_REQUIRED`, `OperationalReadiness.VERIFICATION_FAILED`, and `VerificationStatus`.
- **Readiness is never inferred from package presence.** `VERIFIED` is only possible after an opt-in (`verify=True`), offline self-test that exercises the operation's library path. The model rejects `VERIFIED` otherwise.
  - Operation self-tests: `netaddr`, `dpkt`, `passlib`.
  - Library-only self-tests: `dns`, `requests`, `httpx`, `beautifulsoup4`, `netifaces`, `pefile`. These stay UNVERIFIED because their operation needs a live target.
  - None for `domain`, because tldextract may download its suffix list.
- Failed self-test: the policy denies with `operational_readiness_failed`.
- Cache: opt-in TTL (default 0, so behaviour is unchanged) with an injectable clock and `invalidate()`. The cache key includes the definition content, PATH, and env-var *presence*, so a configuration change invalidates it immediately. Only booleans and names are cached.
- `registry/capabilities.py`: `CapabilityService` and `CapabilityRecord` with statuses `AVAILABLE` (verified), `UNVERIFIED`, `MISCONFIGURED`, `UNAVAILABLE`, `UNKNOWN`, plus reason codes (`missing_python_dependency`, `missing_executable`, `missing_configuration`, `missing_credentials`, `insufficient_permissions`, `self_test_failed`, `health_not_verified`, `inspection_failed`, …) and target/operation compatibility. Credential names and values are never exposed, only counts.

### Provider planning fallback (implemented and tested; no real provider exists)
- Still lives in `LLMPlanner`. Added `provider_timeout_seconds`, which yields reason `provider_timeout`; a late result is discarded.
- The fallback plan is the unchanged deterministic baseline, labelled `deterministic`. `PlanningResult` now rejects a fallback reason on an `llm` plan.
- **No provider implementation ships with the project.** Provider-assisted planning works only with an injected `PlannerProvider` and has **not been verified against a real AI service**.

### Tool capability fallback (implemented and tested)
- `agent/fallback.py`: `ToolFallbackSelector`. Only `tool_unavailable`, `operational_readiness_unknown`, `operational_readiness_failed` and `target_incompatible` can be recovered. Every other denial (authorization, scope, invalid target, `operation_not_enabled`, prohibited, integrity, timeout policy) is a `HARD_STOP`, and the policy engine is not even consulted.
- Alternatives come only from the immutable reviewed map in `registry/defaults.py`. Each must be registered, declare the same operation, support the target type, be ready, and receive `ALLOW` from the same `PolicyEngine` with the same `AssessmentContext`. Target and scope digest are re-checked.
- Reviewed substitution: `requests.inspect_http` → `httpx.inspect_http` (EQUIVALENT), and the reverse (REDUCED: no HTTP version). `httpx` was added to the trusted catalog as **RESTRICTED**, so it is never used unless the user policy enables it explicitly.
- Every decision is a `ToolFallbackDecision`: original tool and operation, target, scope digest, failure reason, candidates, rejected alternatives with reasons, selection, policy result and decision ID, coverage notes, planning source, and timestamp.
- Planner: evaluates fallback for applicable unavailable tools and never widens the plan. Workflows: a requested operation can be substituted by an approved fallback (`WorkflowPlanResult.substitutions`).
- Execution: no fallback or retry after execution starts. `tool.failed` now records `outcome_certainty` (`uncertain` or `not_started`), `automatic_retry: false`, and `recovery: operator_review_required`.

### Coverage (implemented and tested)
`agent/coverage.py`. "Requested" means every registered operation applicable to the target type. Each item is PLANNED, REPLACED_BY_FALLBACK or NOT_COVERED (with a reason), and after execution COMPLETED, FAILED or NOT_EXECUTED. Percentages appear only when the requested count is above 0. REDUCED replacements count as partial, never as full coverage.

### Events (implemented and tested)
New `EventType`s: `plan.source`, `capability.inspected`, `capability.unavailable`, `capability.misconfigured`, `fallback.tool_selected`, `fallback.tool_rejected`, `coverage.reported` (planned and executed), and `coverage.reduced`. Provider fallback keeps the existing `agent.planner_unavailable` event, whose payload is unchanged. All planning-time events are committed before `assessment.ready`, and the executed coverage is committed before `assessment.completed`. The existing ordering contract (`plan.created` first after `assessment.planning`) is preserved. Payloads go through the existing secret-key and secret-text validation.

### API and dashboard (implemented and tested)
These live in the existing authenticated loopback server:
- `GET /api/capabilities`, `GET /api/capabilities/<tool_id>`, `POST /api/capabilities/refresh` (`{"verify": bool}`; offline self-tests only).
- `GET /api/assessments/<id>/planning`, `GET /api/assessments/<id>/fallbacks`, `GET /api/assessments/<id>/coverage`.
- HTML: `/capabilities` (overview cards, fallback settings, a details table) and new Planning source, Tool fallback decisions and Coverage sections on `/assessment/<id>`, with empty and error states.
- Without a capability service the endpoints return 503. Pages are server-rendered from backend data; no JavaScript is needed, so there are no client-side loading states.

## 3. Testing
Run with all optional packages except `ropper`, with a socket guard plugin that refuses every non-loopback connection:
- Baseline before changes: **285 passed**. There was 1 real outbound whois/RDAP attempt (refused), and 5 files errored when run on their own.
- After changes: **343 passed, 0 failed, 0 skipped**, 0 network attempts, and every test file also passes on its own.
- New tests: `tests/test_capability_awareness.py` (13), `tests/test_controlled_fallback.py` (39), `tests/test_capability_integration.py` (6).
- Changed existing tests: `test_tool_registry.py`, where the expected registry is now an exact 10-ID set plus an `httpx`-is-RESTRICTED check, and `test_reconnaissance.py`, where `ipwhois` is stubbed offline with assertions unchanged.

## 4. Remaining limitations
- No network operation (HTTP, DNS) can be verified without contacting a target, so those tools stay UNVERIFIED. This is intentional.
- External-executable, credential and permission probes are exercised with synthetic probes; none of the 10 registered tools currently needs them.
- The provider timeout cannot stop a hung provider thread; it only discards the late result.
- The dashboard's "fallback settings" are only known when a controller (runtime) is attached; the read-only mode says so.
- `ropper` test environment dependency (see audit) is unchanged.
