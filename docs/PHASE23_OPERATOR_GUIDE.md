# Phase 23: Operator Guide

## Safe local setup

Use the existing supported Windows 11 local NTFS deployment. Keep the runtime
SQLite file and owner lock files on that same local filesystem. Shared/network
filesystems are unsupported. Do not claim power-loss durability from the
process-crash tests.

## Policy-controlled execution

Create a validated `ExecutionPolicyConfig` and pass it to the planner and
EngineAdapter at construction. The default enables reviewed safe operations;
registered restricted operations require an explicit validated configuration.
The LLM provider and workflow definitions cannot change the active policy.

## Evidence, history, and reports

Call `EventBus.collect_evidence()` explicitly while an assessment is running.
Evidence is bound to a tool in the persisted plan, checked for secret-bearing
fields and size, and committed with its event. Reports may include typed
assessment-bound evidence references without copying stored payloads.

## Dashboards

The terminal dashboard is read-only. The web dashboard requires
`TREATMIND_DASHBOARD_TOKEN` with at least 32 ASCII characters and binds to
loopback. Use a host secret manager for the token. Do not expose the HTTP
service through a proxy or non-loopback interface. The standalone dashboard
command enables create/cancel controls through the regular runtime and
conservative default policy. An embedding application may supply a
`RuntimeDashboardController` with a separately validated execution policy.
After an assessment completes, clients can request a JSON, HTML, CSV, or PDF
report and download it through the authenticated report endpoint.

## Verification boundaries

Routine tests use synthetic targets and recording engines. Four real-scanner
integration/crash cases remain deselected from the safe regression run. The
independent local NTFS crash experiment is separate evidence; do not infer
power-loss guarantees from it.
