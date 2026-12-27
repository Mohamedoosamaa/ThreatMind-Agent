# Phase 22: Security and Dependency Review

> The review below describes the state at that time. Since then the dashboard no longer uses a default list of operations: every tool passes the operation
> rules, approval, the audit log and a control. See [Platform architecture](../PLATFORM_ARCHITECTURE.md) and [What each operation does](../OPERATION_BEHAVIOR.md).

## Reviewed boundaries

- Provider proposals can select only IDs emitted by the deterministic planner;
  provider code has no adapter or scanner reference.
- Workflow definitions narrow planner-approved steps. Registry metadata,
  trusted safety classification, scope, and adapter policy remain authoritative.
- `ExecutionPolicyConfig.from_dict()` rejects unknown operations and extra
  fields, and preserves registered restricted classifications.
- Evidence payloads are bounded JSON, reject secret-bearing fields, and are
  committed with their reference event in one SQLite transaction. Retrieval
  verifies canonical byte size and SHA-256.
- Dashboard database access uses a read-only connection. HTTP binds to
  loopback, requires an explicit token, validates Host/Origin, and bounds pages
  and streams. Assessment create/cancel routes delegate to an injected
  `RuntimeDashboardController`; the standalone CLI injects one built from the
  default conservative policy.
- Report evidence links require typed references bound to the report's
  assessment and include no stored evidence payload through that API.

## Findings

The Phase 10 terminal dashboard originally opened the normal runtime
repository, which also acquired an owner lease and ran a heartbeat. This was a
confirmed read-only contract mismatch. It now uses `SQLiteAssessmentReader`
with `mode=ro` and `PRAGMA query_only=ON`. Dashboard readers enforce the same
local-filesystem support rule as the runtime.

No new third-party dependencies were added. `pip check` reports no broken
requirements. All added HTTP tests use loopback and temporary databases; the
recording engine tests never invoke a scanner.

## Remaining limits

The dashboard token is a bearer secret held in process memory. Keep it in a
host secret store and keep the dashboard loopback-only. Same-process malicious
Python execution is outside this boundary. Python 3.12 and Linux are not
verified here, and local process-crash evidence does not establish power-loss
durability. Report hashes describe byte integrity, not finding validity.
