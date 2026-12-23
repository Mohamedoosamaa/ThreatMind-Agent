# Phase 6: Optional Provider-Assisted Planning

> **What a provider receives, and when.** A request needs consent for the provider's address in this assessment, and an audit record before it is sent. The
> preview shows the real address, also when `ANTHROPIC_BASE_URL` changes it. The provider receives fixed instructions, the assessment ID, the objective, the authorized
> scope, the target type and internal ID, the names of the candidate tools, and the vendor library's own headers (operating system, processor type, library version).
> Each finished request is checked: only this address, no redirect, and no credential outside its own sign-in field. An objective or scope that looks like it contains a
> secret is not sent. The headers with OpenAI account identifiers are removed for SovereignEG. A secret in an unknown format can still pass the filter.
> New reason codes: `provider_consent_required`, `provider_audit_failed`, `provider_secret_blocked`.

## Status

Implemented as an optional provider contract and constrained planner adapter,
with optional Claude and SovereignEG adapters. The deterministic planner remains
the default. No live provider call was made or verified by the implementation
tests.

## Trust boundary

`LLMPlanner` first runs the existing deterministic planner and supplies the
provider only the assessment ID, objective, target reference, authorized scope,
and IDs for candidate steps already approved by the active policy. It does not
send a mutable target object, credentials, scanner configuration, or raw
assessment data.

The provider returns selected candidate step IDs and short rationales. It cannot
add tools or operations, parameters, targets, scope values, or timeout settings.
The planner rejects unknown or duplicate IDs, validates provider output, and
rechecks policy before building an `LLM`-mode plan. The persisted plan and
`EngineAdapter` still enforce their existing validation and policy boundaries.

Provider output is untrusted. Rationale text passes the shared secret and size
checks before entering a plan. Provider exceptions and malformed responses are
recorded with fixed reason codes; exception messages are not persisted.

## Fallback behavior

`LLMPlanner` accepts `fallback_enabled`. When enabled, an absent, failing, or
invalid provider falls back to the deterministic plan and records
`agent.planner_unavailable` with `fallback_used=true`. The plan remains labeled
`deterministic`; it is not presented as model-generated. When fallback is
disabled, planning raises `PlannerUnavailableError`, records the same event with
`fallback_used=false`, and the assessment fails before execution.

The existing `DeterministicPlanner` behavior is unchanged. Integrators must
explicitly construct and provide `LLMPlanner` to opt into provider-assisted
planning.

## SovereignEG configuration

Install only the SovereignEG client extra when using this provider:

```powershell
python -m pip install 'treatmind-security-engine[sovereigneg]'
```

At process startup, set `SOVEREIGNEG_API_KEY` using the host's secret manager or
another protected environment injection mechanism. Do not put the key in source
control, command-line arguments, logs, reports, or dashboard status. Provider
calls are opt-in and require `TREATMIND_PLANNER_PROVIDER=sovereigneg`; having the
key alone leaves planning deterministic. `TREATMIND_PLANNER_MODEL` selects a
model and defaults to `SovereignEG/Qwen3.8-27B-FP8`. The API base URL is fixed in
the adapter as `https://backend.sovereigneg.com/v1`.

The adapter sends the assessment ID, objective, target reference, authorized
scope reference, and policy-approved candidate step IDs/tool/operation IDs to
SovereignEG. It does not send the mutable target object, scanner configuration,
credentials, or raw assessment output. This is still external disclosure of
assessment planning metadata; enable the provider only when that disclosure is
acceptable.

The adapter uses the OpenAI-compatible chat-completions interface and asks for
plain JSON. It does not request JSON Schema mode or expose tools/function calls.
Returned text is locally parsed against the strict `PlanProposal` model. Actual
SovereignEG endpoint, model, and response compatibility remain unverified until
an explicitly authorized live smoke call.

Token prices supplied for planning (EGP per 1M tokens):

| Model | Input | Output |
|---|---:|---:|
| `SovereignEG/Qwen3.8-27B-FP8` | 5.00 | 10.00 |
| `SovereignEG/Qwen4-35B-A3B` | 2.90 | 17.40 |
| `deepseek-v4.1-flash-1214` | 5.8503 | 17.5509 |

These are operator-provided figures and have not been independently verified.
Use the smallest suitable model, monitor provider-side usage, and test with
synthetic requests. The adapter caps generated output tokens and client retries,
but does not impose a monetary budget or guarantee a particular invoice total.

Set `TREATMIND_PLANNER_TIMEOUT_SECONDS`, `TREATMIND_PLANNER_MAX_RETRIES`,
`TREATMIND_PLANNER_MAX_CONCURRENCY`, and `TREATMIND_PLANNER_FALLBACK` as needed.
Fallback defaults to enabled and returns the unchanged deterministic baseline
with a safe reason code. Set `TREATMIND_PLANNER_FALLBACK=0` to fail closed when a
provider is absent or fails. The enclosing planner deadline and concurrency
controls remain active; a timed-out Python worker thread cannot be forcibly
terminated, but its late result is discarded and its slot remains occupied until
the SDK request ends.

The provider can select only candidate IDs already produced by the deterministic
planner and checked by `PolicyEngine`. It cannot add a tool, operation,
parameters, target, scope, or timeout. `LLMPlanner`, persisted plan validation,
and `EngineAdapter` retain their existing policy and scope checks.

## Future live smoke test

The following command makes one potentially billable request using a synthetic
documentation-range target and candidate list. Run it only after explicit
authorization and after setting the provider environment variables securely:

```powershell
.\.venv-verify\Scripts\python.exe scripts\sovereigneg_provider_smoke.py --confirm-paid-call
```

It never invokes scanner implementations or assesses a real target. The test
suite does not run this command.

Focused safe verification:

```powershell
.\.venv-verify\Scripts\python.exe -m pytest tests\test_provider_planner.py tests\test_deterministic_planner.py tests\test_agent_runtime.py tests\test_agent_models.py tests\test_event_models.py -q -p no:cacheprovider
```

