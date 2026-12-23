# Phase 14: User-Selected Execution Policy

> **Now an internal part.** Programs use `SecurityEngine` or `create_runtime()`, which apply the operation rules to all tools (see
> [Platform architecture](PLATFORM_ARCHITECTURE.md)). Passed to `create_runtime()`, a list of operations is a standing approval by the program's
> author. It is recorded, replaces no consent, and hides no other tool. Only parts that are built by hand treat it as the complete list of what
> may run. Without any policy they allow a short built-in list and give a warning.

`ExecutionPolicyConfig` is the validated user configuration for the automatic
capability set. `to_dict()` and strict `from_dict()` support JSON-compatible
configuration without accepting scope, target, timeout, or classification
overrides. Every tool/operation pair is checked against the private trusted
execution catalog, prohibited operations are rejected, and registered
restricted operations retain their original classification while being
explicitly enabled for automatic execution.

Example:

```python
from treatmind_security_engine.policy.engine import ExecutionPolicyConfig

config = ExecutionPolicyConfig.from_dict({
    "mode": "AUTOMATIC",
    "enabled_operations": [
        {"tool_id": "requests", "operation_id": "inspect_http"}
    ],
})
```

Applications pass this immutable value when constructing their planner and
adapter policy. Workflow and provider inputs cannot modify it. This is a
configuration API; it does not add a web-based policy mutation endpoint.
