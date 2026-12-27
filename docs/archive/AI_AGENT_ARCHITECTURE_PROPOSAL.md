# TreatMind AI Agent Architecture Proposal

**Phase:** 1 — repository audit and design only  
**Status:** proposal; implementation requires review and approval  
**Scope:** add an agent layer around the existing TreatMind Security Engine. This document proposes no source or configuration changes.

## 1. Repository audit summary

The repository is a Python package named `treatmind-security-engine`, targeting Python 3.10 or newer. The existing engine is synchronous and in-process. It has target dataclasses, a scanner plugin registry, a central orchestrator, finding normalization and risk assessment, four report formats, a Python facade, and a CLI. It does not currently contain an AI planner, tool registry metadata beyond scanner classes, central policy layer, event bus, persistent assessment store, terminal dashboard, or web dashboard.

Ten delivered phases are represented in source and tests:

| Phase | Existing implementation | Integration status |
|---|---|---|
| 1. Core architecture | `BaseScanner`, `PluginManager`, `SecurityOrchestrator`, `ScopeManager`, `ToolExecution`, target models | Mature synchronous lifecycle; direct orchestration is the first adapter boundary. |
| 2. Reconnaissance | DNS, WHOIS, RDAP, domain parsing, Shodan, Censys | Implemented; external network/API and credentials are environment-dependent. |
| 3. Network | Nmap, Scapy, PyShark, dpkt, netaddr, optional netifaces | Implemented; external binaries, capture privileges, and optional dependency may be needed. Scapy live capture requires explicitly selected interface. |
| 4. Web | requests, HTTPX, aiohttp, HTML, Selenium, Playwright, WAFW00F, mitmproxy | Implemented or partial as inventoried; browser/system services and platform configuration vary. |
| 5. API | Schemathesis/OpenAPI | Implemented with bounded cases and isolated opt-in for state-changing methods. |
| 6. Infrastructure | SMB negotiation, LDAP Root DSE, Docker inspection | Implemented with explicit authorization/configuration and external service requirements. |
| 7. Authentication and cryptography | Passlib, bcrypt, Argon2, JWT/Jose | Local analysis and configured token workflows; no remote login brute force. |
| 8. Binary analysis | PE/LIEF/Capstone/Keystone/Ropper/pwntools/angr/Frida/Unicorn/Construct | Static or bounded synthetic analysis; some adapters intentionally partial or environment-sensitive. |
| 9. Orchestration and risk | `core/assessment.py` | Finding normalization, deduplication, evidence-aware correlation, confidence, risk, and coverage. |
| 10. Reporting and integration | `ReportGenerator`, `SecurityEngine`, CLI | JSON/HTML/CSV/PDF, stable synchronous facade, default registration. |

`TOOL_INVENTORY.md` documents each current scanner, test evidence, configuration, and limitations. A listed integration is not necessarily operational on a given host: for example Nmap/TShark binaries, cloud or API credentials, browser runtimes, capture permissions, and SIEM-like services must be checked independently. Existing tests are predominantly unit, mock, and local fixture tests; they are not proof of external service availability. The current verified test baseline from this workspace is 153 passing tests on Windows/Python 3.14.5. Linux/Kali has not been verified for this revision.

### Existing interfaces to preserve

- `SecurityEngine.run_assessment(target, scope=None, scanners=None)` in `engine.py` provides scoped synchronous assessment execution and optional scanner selection.
- `build_default_plugin_manager()` builds the engine's seven scanner-family registrations.
- `PluginManager` registers scanner classes and selects compatible scanner instances. `BaseScanner.is_compatible(target)` now permits target-specific compatibility while preserving the target-type default.
- `SecurityOrchestrator.assess(target)` validates scope, checks availability/configuration, executes compatible scanners independently, and returns `AssessmentResult`.
- `AssessmentResult`, `ToolExecution`, and `Finding` in `core/result.py` are the existing output models. Consolidated findings, confidence, risk, correlation, and coverage are provided by `core/assessment.py`.
- `ReportGenerator.generate(assessment, format, output_dir)` writes JSON, HTML, CSV, or PDF and performs redaction/path protections.
- The current CLI is synchronous and exits with error or incomplete-coverage codes. Keep it working as a compatibility surface; add separate agent commands rather than changing its semantics.

## 2. Proposed architecture

Add an additive application layer that depends on the engine. The agent owns assessment lifecycle, plans, policies, events, and persistence. Existing scanner adapters remain the execution system. Initially, execute one plan sequentially through `SecurityEngine` or a narrow engine integration facade so scope validation, plugin behavior, normalization, risk scoring, and reporting remain authoritative.

```mermaid
flowchart LR
  User[CLI or Local Web UI] --> App[Agent Application Service]
  App --> Planner[Planner: LLM or deterministic]
  Planner --> Validator[Plan Schema and Registry Validation]
  Validator --> Policy[Policy Engine]
  Policy --> Orchestrator[Agent Orchestrator]
  Orchestrator --> Registry[Tool Registry]
  Registry --> Engine[Existing SecurityEngine]
  Engine --> Plugins[Existing PluginManager and Scanners]
  Plugins --> Results[AssessmentResult and Consolidated Risk]
  Results --> Evidence[Evidence Manager]
  Results --> Reports[Existing ReportGenerator]
  App --> Events[Persistent Event Bus]
  Orchestrator --> Events
  Evidence --> Events
  Results --> Events
  Events --> Store[(SQLite Assessment Store)]
  Events --> Terminal[Rich or Textual Dashboard]
  Events --> Web[FastAPI and WebSocket Dashboard]
```

### Components and responsibilities

| Component | Responsibility and boundary |
|---|---|
| Agent Application Service | Accept objective, typed target, explicit authorized scope, mode, and optional selected team; create an assessment record and start lifecycle. No shell interface. |
| Planner | Convert objectives into a structured plan. LLM provider is optional. Deterministic fallback creates known safe plans and labels decisions as deterministic. Planner output is an untrusted proposal. |
| Plan validator | Validate schema, assessment ID, selected team, target references, tool IDs, allowed parameters, dependencies, timeouts, and bounded sequence. Reject unknown tools and scope changes. |
| Tool Registry | Stable metadata around existing scanners: ID, team/category, target types, operation IDs, required configuration/dependencies, safety class, timeout, and adapter. Initial `red_team` entries map to existing scanners. Future `blue_team`, `analysis`, and `shared` categories are empty until integrations are supplied and verified. |
| Policy Engine | Enforce authorization scope and operation policy independently of the planner. Approve safe read-only tasks automatically; require explicit authorization for restricted operations; deny prohibited/disruptive operations. Policy decisions are recorded as events. |
| Agent Orchestrator | Run validated plan steps, dependency checks, bounded failure handling, cancellation checkpoints, and lifecycle events. It calls allowlisted adapters only; it never evaluates LLM-generated shell text. |
| Engine adapter | Calls existing `SecurityEngine.run_assessment` with the already validated typed target/scope and selected scanner IDs. Preserves existing scanner lifecycle and error statuses. |
| Assessment State Manager | Persist assessment state, plan, sequence cursor, timestamps, cancellation state, and terminal outcome. Resume only at safe step boundaries; never replay an operation whose completion is uncertain. |
| Event Bus | Publish ordered, typed events and persist them before acknowledging. Provide cursor-based replay and bounded subscriber queues. One stream is shared by both dashboards. |
| Evidence Manager | Store evidence metadata and references to engine output; use content hashes and immutable files for larger artifacts. Keep original user-provided artifacts untouched and analyze copies when needed. Avoid copying secrets into event payloads. |
| Risk and report integration | Use existing consolidated result/risk data and `ReportGenerator`; emit risk and report lifecycle events. No parallel risk score implementation in the agent. |
| LLM Provider Interface | Provider-neutral async/sync interface that returns schema-validated data only. Provider has no tool credentials and no direct access to execution, filesystem, target mutation, or network clients. |
| Terminal dashboard | Rich first for a low-complexity live view; evaluate Textual only if interactive panes and cancellation UX justify it. Subscribe to persisted event stream; render status and elapsed time, never invented percentages. |
| Web dashboard | FastAPI local service, server-rendered/static UI, authenticated control endpoints, and WebSocket event subscription. Read APIs and control APIs have separate authorization. Bind to loopback by default. |

## 3. Tool selection and policy workflow

1. Receive objective with an explicit existing target model and authorized scope. Validate scope using the engine's existing scope rules before planning.
2. Resolve the target's type and current registry capabilities. Do not expose arbitrary Python paths, shell commands, or raw adapter names to the LLM.
3. Ask the configured provider for a structured proposal, or use deterministic planning when the provider is not configured/available. Include planner mode in the plan and audit events.
4. Validate the proposal against a strict schema and server-owned registry. Reject target or scope changes, unknown tools, unsupported operations, excess timeouts, and invalid dependencies.
5. Apply policy per step. Safe, read-only in-scope steps can proceed automatically. Restricted actions require an explicit authorization token/decision tied to the assessment and operation. Prohibited actions never execute.
6. Run the existing engine through the adapter. Scanner-level dependency/configuration checks remain the source of truth for operational availability.
7. Normalize results through existing Phase 9 logic; persist result and evidence metadata; publish findings, coverage, and risk events.
8. Evaluate bounded follow-up decisions against the same scope, registry, and policy. No autonomous scope expansion. Generate requested reports through `ReportGenerator` and finish or mark incomplete/failed explicitly.

Use statuses that preserve existing execution states and add agent lifecycle states separately: `PENDING`, `PLANNING`, `POLICY_BLOCKED`, `RUNNING`, `COMPLETED`, `FAILED`, `CANCEL_REQUESTED`, `CANCELLED`, `INTERRUPTED`, and `AI_PLANNER_UNAVAILABLE`. Do not overload `ToolExecution.status` with orchestration states.

## 4. Assessment lifecycle

```mermaid
stateDiagram-v2
  [*] --> Created
  Created --> ScopeValidated
  ScopeValidated --> Planning
  ScopeValidated --> Failed: invalid scope
  Planning --> PlanValidated: structured plan accepted
  Planning --> DeterministicPlan: provider unavailable and fallback enabled
  Planning --> Failed: no usable plan
  DeterministicPlan --> PlanValidated
  PlanValidated --> PolicyCheck
  PolicyCheck --> Blocked: prohibited or authorization missing
  PolicyCheck --> Executing: permitted
  Executing --> PersistingResults
  PersistingResults --> FollowUpDecision
  FollowUpDecision --> PolicyCheck: bounded next step
  FollowUpDecision --> Reporting: no further step
  Reporting --> Completed
  Executing --> CancelRequested
  CancelRequested --> Cancelled: safe stopping point
  Executing --> Failed: unrecoverable execution error
  Blocked --> [*]
  Completed --> [*]
  Cancelled --> [*]
  Failed --> [*]
```

Cancellation is cooperative. Check between steps and use the current scanner timeout/cancellation capabilities where exposed. The first implementation should not claim immediate cancellation of a synchronous blocking scanner; emit `cancel_requested`, wait for its bounded operation to return, then stop at the next safe boundary.

## 5. Event Bus and persistence

### Event envelope

Each event has `event_id`, `assessment_id`, monotonic per-assessment `sequence`, UTC timestamp, `event_type`, `source_component`, optional `tool_id`, optional severity, schema version, and structured payload. Persist raw scanner messages only after redaction and size limits. Event payloads refer to evidence IDs rather than embedding large artifacts.

Initial event types include `assessment.created`, `assessment.started`, `assessment.completed`, `assessment.failed`, `assessment.cancel_requested`, `assessment.cancelled`, `target.validated`, `dependencies.checked`, `plan.created`, `agent.decision`, `policy.allowed`, `policy.blocked`, `tool.selected`, `tool.started`, `tool.output`, `tool.completed`, `tool.failed`, `evidence.collected`, `finding.created`, `risk.updated`, and `report.generated`. Emit `tool.progress` only if the underlying adapter provides actual progress; otherwise send state and elapsed time.

### SQLite design

Use SQLite with explicit schema version/migrations. Initial tables: `assessments`, `plans`, `events`, `tool_executions`, `findings`, `evidence`, `risk_snapshots`, `reports`, and `audit_records`. Store event sequence under a transaction and index `(assessment_id, sequence)` and timestamps. Use WAL mode only after validating Windows file-lock/recovery behavior. Keep database, reports, evidence, and temporary files under a configured new-project data root with restrictive permissions. Secrets remain outside SQLite in environment/OS secret store.

At startup, load unfinished assessments and mark uncertain in-flight steps `INTERRUPTED` for user review rather than blindly rerunning them. Replay persisted events into dashboards by sequence cursor. A dashboard reconnect receives missed events followed by live events from the same bus.

```mermaid
sequenceDiagram
  participant O as Agent Orchestrator
  participant P as Policy Engine
  participant E as Existing Engine
  participant B as Persistent Event Bus
  participant D as SQLite
  participant T as Terminal UI
  participant W as WebSocket UI
  O->>B: plan.created / tool.selected
  B->>D: append with assessment sequence
  B-->>T: publish committed event
  B-->>W: publish committed event
  O->>P: authorize step and scope
  P-->>O: allow or block
  O->>B: policy decision and tool.started
  O->>E: run scoped scanner selection
  E-->>O: AssessmentResult and executions
  O->>B: tool/finding/risk/report events
  B->>D: persist and assign sequence
  B-->>T: same ordered event
  B-->>W: same ordered event
```

## 6. Dashboard architecture

### Terminal

Start with Rich Live (or a small Textual app if interaction is required). Keep the view as a subscriber, not a second state store. Render current assessment ID, objective summary, selected tools, stage, per-tool actual statuses, recent redacted messages, evidence/finding counts, risk summary, failures, policy blocks, and cancellation state. Use a bounded log window and explicit disconnected/replay state. Exit cleanly on Ctrl+C by requesting cancellation through the application service.

### Web

FastAPI exposes read-only assessment/history/report metadata endpoints and a WebSocket event stream. Control endpoints (start/cancel/approve a restricted operation) require a local authenticated session and CSRF/origin defenses; bind `127.0.0.1` by default. Validate exact WebSocket Origin against configured local origins, cap message size/rate, and do not accept tool names/commands directly from the browser. Use opaque report IDs resolved server-side; never accept arbitrary report paths. Apply the same redaction as reports before sending messages. Remote binding must remain an explicit deployment decision with a separately reviewed authentication/TLS design.

Both dashboards consume the same event store/bus, use sequence cursors for reconnect, and show identical assessment state. UI disconnect must not cancel assessment execution.

## 7. LLM and deterministic fallback

Define a provider protocol such as `plan(request) -> PlanProposal` and optional `explain(result) -> SummaryProposal`. Validate every response against typed schemas, cap token/response sizes, and treat all prose as untrusted. The LLM may recommend registered tool IDs and parameters from allowed schemas only. The application independently validates scope, registry membership, policy, configuration, and evidence references. The LLM cannot write files, invoke shell, select arbitrary Python modules, access credentials, or call scanners directly.

When unavailable, emit `AI_PLANNER_UNAVAILABLE` and use a deterministic objective-to-registered-safe-workflow map only when configured. Label each plan and decision source `deterministic`; never present fallback output as model-generated. If no safe deterministic mapping exists, stop before execution with an explicit unavailable/planning status.

## 8. Security boundaries

- Scope is represented by existing target objects and checked before planning and again by engine/scanner validation. Plans cannot broaden or rewrite it.
- Policy decisions are server-side and operation-specific. Every execution goes through the policy engine and the registered adapter.
- LLM/provider isolation: no shell, raw network capability, credentials, arbitrary imports, or direct state mutation.
- Use allowlisted scanner IDs and typed per-tool inputs; no HTTP parameter can map to arbitrary Python execution.
- Redact secrets from logs, event payloads, reports, and dashboard messages. Avoid persisting raw request/response bodies or keys.
- Evidence paths are generated/contained under an evidence root. Validate IDs and resolve paths before reads; preserve source evidence and record hash/size/timestamp.
- Reports are addressed by IDs and checked against the configured report root; preserve `ReportGenerator`'s sanitization and containment behavior.
- Local WebSocket origin/session checks, localhost bind, resource limits, and audit trail are required before exposing controls.
- Restricted operations remain non-automatic without explicit authorization. Prohibited disruptive/destructive behaviors remain blocked.

## 9. Proposed incremental directory structure

Add only after approval; retain current package paths:

```text
treatmind_security_engine/
  agent/
    application.py
    planner.py
    schemas.py
    orchestrator.py
    lifecycle.py
    providers/base.py
    providers/<provider>.py
  registry/
    models.py
    existing_engine.py
    blue_team.py          # future empty/registration seam, no invented integrations
  policy/
    engine.py
    rules.py
  events/
    models.py
    bus.py
    store.py
  persistence/
    database.py
    migrations/
    repositories.py
  evidence/
    manager.py
  dashboards/
    terminal/
    web/
  reporting/              # keep existing generator; add agent report composition only if needed
```

Keep `core`, `scanners`, `targets`, `engine.py`, and current CLI compatible. Add a distinct `treatmind-agent` entry point only after command behavior and permissions are specified.

## 10. Testing strategy

1. Preserve and run all current scanner, scope, CLI, risk, and reporting tests before and after each integration step.
2. Add unit tests for plan schema, unknown-tool rejection, invalid scope mutation, deterministic fallback labeling, provider timeout/error, and exact policy allow/block outcomes.
3. Test adapter mapping against fake scanner classes and existing local fixture scanners; verify real engine statuses and findings pass through unchanged.
4. Test event ordering, persistence, replay after process restart, duplicate/idempotency handling, bounded subscriber behavior, and failure between DB commit and broadcast.
5. Test SQLite migration/version recovery and interruption handling, without rerunning uncertain tool operations.
6. Test dashboard subscriber parity, reconnect by cursor, cancellation behavior, local bind defaults, origin rejection, authentication, path traversal, report ID authorization, and secret redaction.
7. Test provider-unavailable fallback separately from provider responses. Never label mocked provider or external-service tests as live integration tests.
8. End-to-end tests use safe local fixtures and explicitly identify fixture/demo evidence. No external target scan is needed for agent lifecycle validation.

## 11. Risks and dependencies

- The current synchronous orchestrator can block a dashboard/control loop. Run assessments in a managed worker thread/process with explicit lifecycle and cancellation limits; do not call scanners from an async WebSocket handler.
- Scanner results are returned after execution, so current APIs do not supply uniform live output/progress. Early dashboards can provide lifecycle events and final tool results; do not promise per-packet or per-scan live logs unless an adapter genuinely exposes them.
- A service-backed SQLite event store requires careful transaction/replay semantics. Write events before notifying subscribers and test restart behavior.
- SQLite concurrent write access and local evidence/report permissions need Windows and Linux validation.
- LLM use adds provider credentials, data handling, latency, and availability concerns. Keep it optional and send only minimized assessment context.
- Tool inventory availability is host-specific. Distinguish installed Python package, executable, credentials/configuration, permissions, input, and successful health check.
- There are no implemented Blue Team integrations yet. Do not claim detection, SIEM correlation, or defensive visibility until concrete integrations and evidence are provided and verified.
- Packaging metadata under checked-in `treatmind_security_engine.egg-info` was previously identified as stale for the optional netifaces extra; regenerate through a normal build environment before distribution. This is separate from agent architecture.
- Current test evidence is Windows/Python 3.14.5 only for the latest reviewed code; Kali/Linux and real external service integrations remain unverified.

## 12. Recommended implementation roadmap

1. **Approve boundaries and contracts:** agree on initial safe objectives, registry metadata, authorization workflow, and whether restricted actions are excluded from the first release.
2. **Agent data contracts:** define plan, policy decision, assessment lifecycle, event envelope, registry metadata, and persistence schema; add schema-only tests.
3. **Tool registry and engine adapter:** register existing scanner capabilities accurately, preserve `SecurityEngine` and CLI, and test availability/status reporting.
4. **Policy and deterministic planner:** implement scope-bound safe planning first; add policy checks and fallback before any LLM integration.
5. **Agent lifecycle and event persistence:** sequential orchestration, cancellation checkpoints, SQLite migrations, replay, and recovery for uncertain steps.
6. **Optional LLM provider:** structured proposal interface behind plan validation and policy; test offline/unavailable fallback.
7. **Terminal dashboard:** consume persisted bus and show actual lifecycle/results.
8. **Local Web dashboard:** read-only overview/history first, then authenticated control after origin/path/security tests.
9. **Evidence/report integration:** connect evidence references and existing risk/reporting output; avoid duplicating scoring.
10. **Hardening and host validation:** full tests, package metadata refresh in an approved build environment, Windows validation, then separate Kali/Linux verification.
11. **Future Blue Team integrations:** only after actual tool names, services, credentials/configuration, and input formats are supplied; register under `blue_team` without mixing with offensive operations.

## 13. Phase 1 disposition

This proposal identifies reusable engine integration points and an incremental architecture. No source code, test, configuration, dependency, virtual environment, generated metadata, or legacy project file was changed for this phase. Proceed to implementation only after this architecture and its policy boundaries are reviewed and approved.
