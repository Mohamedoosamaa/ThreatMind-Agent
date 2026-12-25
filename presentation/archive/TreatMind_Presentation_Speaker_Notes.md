# TreatMind-Agent Presentation Speaker Notes

Detailed notes for every slide. Test results are repository-recorded historical results, not a test run performed while authoring these files.

## Slide 1: TreatMind-Agent

Introduce the project as a Python security assessment engine with a policy-constrained agent layer. The network motif is an original conceptual illustration, not a screenshot or telemetry visualization. Explain that the presentation separates implementation facts from host-specific verification.

Repository evidence: README.md, pyproject.toml, docs/PHASE_PROGRESS.md.

## Slide 2: Project overview

TreatMind is an assessment platform, not a complete IDS or SIEM. Event streaming does not mean network traffic monitoring.

Repository evidence: README.md, docs/PHASE16_LIVE_MONITORING.md, docs/PHASE26_REMEDIATION_REPORT.md.

## Slide 3: System architecture

The agent ToolRegistry and scanner PluginManager have distinct roles. EngineAdapter maps reviewed tool bindings to scanner IDs. The runtime persists lifecycle data; the dashboard reads it through authenticated APIs.

Repository evidence: treatmind_security_engine/agent/planner.py, treatmind_security_engine/agent/engine_adapter.py, treatmind_security_engine/registry/defaults.py, treatmind_security_engine/core/plugin_manager.py, treatmind_security_engine/core/orchestrator.py, treatmind_security_engine/agent/runtime.py, treatmind_security_engine/agent/web_dashboard.py.

## Slide 4: Core components

Package presence or executable discovery does not prove operational readiness. UNKNOWN is not VERIFIED.

Repository evidence: treatmind_security_engine/registry/models.py, treatmind_security_engine/registry/availability.py, treatmind_security_engine/registry/capabilities.py, treatmind_security_engine/core/plugin_manager.py, treatmind_security_engine/core/orchestrator.py.

## Slide 5: Assessment workflow

Crash recovery marks active assessments INTERRUPTED and never automatically reruns scanner work. Cancellation is cooperative around synchronous operations.

Repository evidence: treatmind_security_engine/agent/runtime.py, treatmind_security_engine/agent/models.py, treatmind_security_engine/events/models.py, tests/test_agent_runtime.py.

## Slide 6: Scope integrity

Nested parameters cannot redefine scope. SecurityEngine validation remains authoritative. The operator must still enter accurate authorized scope.

Repository evidence: treatmind_security_engine/targets/base_target.py, treatmind_security_engine/core/scope_manager.py, treatmind_security_engine/agent/runtime.py, treatmind_security_engine/agent/engine_adapter.py, treatmind_security_engine/policy/engine.py.

## Slide 7: Provider-assisted planning

Claude and SovereignEG adapters exist behind optional extras and explicit selection. The deterministic planner remains the default. Provider output cannot add tools, operations, parameters, targets, scope, or timeouts. Mocks cover adapter tests.

Repository evidence: treatmind_security_engine/agent/providers.py, treatmind_security_engine/agent/provider_planner.py, treatmind_security_engine/agent/ai_providers.py, treatmind_security_engine/agent/sovereigneg_provider.py, pyproject.toml, tests/test_sovereigneg_provider.py, tests/test_ai_provider.py.

## Slide 8: Policy and execution gates

AuthorizationReference is unsigned binding metadata. It does not prove human approval or enable restricted work by itself.

Repository evidence: treatmind_security_engine/policy/engine.py, treatmind_security_engine/policy/models.py, treatmind_security_engine/registry/defaults.py, treatmind_security_engine/agent/engine_adapter.py, tests/test_policy_engine.py, tests/test_human_approval_limits.py.

## Slide 9: Runtime and SQLite persistence

Phase 5 history records nine local NTFS process-termination cases with integrity/checkpoint results. That is process-crash evidence, not power-loss testing.

Repository evidence: treatmind_security_engine/agent/runtime.py, treatmind_security_engine/events/models.py, docs/PHASE_PROGRESS.md, docs/PHASE26_REMEDIATION_REPORT.md.

## Slide 10: Evidence, findings, and reports

Evidence collection is explicit. Report sanitization handles common secret fields/text and paths. Typed evidence references do not embed unrestricted stored payloads.

Repository evidence: treatmind_security_engine/core/assessment.py, treatmind_security_engine/agent/evidence.py, treatmind_security_engine/reporting/generator.py, treatmind_security_engine/agent/web_dashboard.py.

## Slide 11: Dashboard walkthrough

The SPA avoids assessment control routes. Empty findings or risk events are described as unrecorded. Browser sessions remain server-side and state changes require CSRF protection.

Repository evidence: treatmind_security_engine/agent/web_dashboard.py, treatmind_security_engine/agent/frontend/index.html, treatmind_security_engine/agent/frontend/app.js, treatmind_security_engine/agent/frontend/styles.css, docs/PHASE11_WEB_DASHBOARD.md, docs/PHASE12_DASHBOARD_SECURITY.md.

## Slide 12: Technology stack

Python 3.10–3.13 is declared. Phase 26 documented Linux verification on 3.11–3.13. It said Windows was not re-verified and Python 3.10 was unavailable.

Repository evidence: pyproject.toml, README.md, docs/PHASE26_REMEDIATION_REPORT.md.

## Slide 13: Development milestones

Phase numbers describe development tasks, not a claim that every host, provider, scanner, or deployment filesystem was verified.

Repository evidence: docs/PHASE_PROGRESS.md, docs/PHASE24_FINAL_AUDIT.md, docs/PHASE25_CAPABILITY_AWARENESS_FALLBACK.md, docs/PHASE26_REMEDIATION_REPORT.md.

## Slide 14: Testing and validation

Recorded Phase 24 safe suite: 163 passed, 4 deselected. Recorded Phase 26 Linux/Python 3.13 full suite: 428 passed, 1 skipped. These are repository-reported results; this presentation task did not rerun them.

Repository evidence: docs/PHASE24_FINAL_AUDIT.md, docs/PHASE26_REMEDIATION_REPORT.md, tests/test_agent_end_to_end.py, tests/test_agent_runtime.py, tests/test_engine_adapter.py, tests/test_agent_web_dashboard.py, tests/test_agent_evidence_report.py.

## Slide 15: Security considerations

Standalone web startup attaches runtime control APIs, so a read-only walkthrough must avoid those routes. The project is not a formal security certification.

Repository evidence: treatmind_security_engine/agent/engine_adapter.py, treatmind_security_engine/policy/engine.py, treatmind_security_engine/agent/schemas.py, treatmind_security_engine/reporting/generator.py, treatmind_security_engine/agent/web_dashboard.py, docs/PHASE26_REMEDIATION_REPORT.md.

## Slide 16: Install and run on Windows

The run guide supplies the secure token prompt. The database filename is new and distinct from data/treatmind.db. The web server validates a 32–256 character ASCII token and binds to 127.0.0.1.

Repository evidence: README.md, pyproject.toml, treatmind_security_engine/agent/web_dashboard.py, treatmind_security_engine/agent/runtime.py, docs/PHASE26_REMEDIATION_REPORT.md.

## Slide 17: Safe classroom demo

Do not call create/cancel control routes. Stop with Ctrl+C and preserve the database and sidecar/owner-lock files. No synthetic assessment result is required for this walkthrough.

Repository evidence: docs/PHASE11_WEB_DASHBOARD.md, docs/PHASE12_DASHBOARD_SECURITY.md, treatmind_security_engine/agent/web_dashboard.py, treatmind_security_engine/agent/frontend/app.js.

## Slide 18: Current status and future work

Use this as a controlled assessment platform with documented limits, not a certified production security product. Future work should focus on qualified host testing and approved product needs rather than implying missing guarantees.

Repository evidence: docs/PHASE_PROGRESS.md, docs/PHASE24_FINAL_AUDIT.md, docs/PHASE26_REMEDIATION_REPORT.md.

## Slide 19: Conclusion

Summarize the engineering contribution: scope validation, deterministic and optional provider-assisted planning, independent policy enforcement, persisted lifecycle, bounded evidence references, reports, and authenticated dashboards. Invite questions about registry/plugin separation, provider trust boundaries, and host limits.

Repository evidence: README.md, docs/PHASE_PROGRESS.md, docs/PHASE26_REMEDIATION_REPORT.md.
