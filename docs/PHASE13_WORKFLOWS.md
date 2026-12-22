# Phase 13: Deterministic Workflows

`WorkflowDefinition` and `WorkflowCatalog` describe reusable ordered sets of
registered tool operations and supported target types. `WorkflowService` asks
the existing `DeterministicPlanner` for policy-approved steps, then narrows
that plan to the workflow's declared operations. It cannot add parameters,
targets, scope, timeouts, or tool operations. A workflow that would omit a
required dependency fails closed. The returned `AgentPlan` continues through
the existing persistence and `EngineAdapter` checks.

The built-in `safe-network-inventory` workflow contains only
`netaddr.analyze_range`. Applications may construct additional immutable
workflow definitions, but the trusted registry and active policy remain the
authority for whether their operations can be planned or executed.

Verification uses a synthetic `NetworkTarget` and the existing registry; no
scanner is invoked. Run `python -m pytest tests/test_agent_workflows.py -q`.
