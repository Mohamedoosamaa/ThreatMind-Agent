# Phase 12: Dashboard Access Protection

> **Outdated in part.** The dashboard has browser sessions, limits wrong tokens and refuses guessable ones. [Security](../SECURITY.md) describes the
> present state.

The web dashboard requires `TREATMIND_DASHBOARD_TOKEN`, with at least 32
characters. Send it as `Authorization: Bearer <token>` for every request. The
comparison is constant-time, missing or incorrect tokens receive HTTP 401, and
the token is not included in logs or responses. Requests with an `Origin`
header must match the loopback host and port. The server rejects non-loopback
bind addresses, disables caching and framing, and exposes no mutation route.

The service is stateless and does not issue browser sessions or cookies. The
default dashboard remains read-only. An embedding application may explicitly
inject `RuntimeDashboardController` to enable two authenticated JSON POST
operations: create and schedule an assessment, or request cooperative
cancellation. Creation accepts only a target type from the network/web/domain/IP
allowlist, identifier, explicit scope list, and objective. It calls
`AgentRuntime.prepare()` and `AgentRuntime.execute()`; it cannot specify a tool,
scanner, operation, parameters, policy, target override, or timeout. The
existing trusted registry, policy, persisted plan, scope snapshot, and adapter
checks remain authoritative. Restricted operations remain controlled by the
validated application policy. Controls are disabled when no controller is
injected. The standalone `treatmind-web-dashboard` command assembles the
existing default registry, planner, EngineAdapter, and AgentRuntime, then
injects the controller; it uses the conservative default execution policy.
Applications that need explicitly enabled restricted operations must construct
and inject their validated policy.

`POST /api/assessments/{id}/report` accepts `{"format":"json"}` (or `html`,
`csv`, `pdf`) after a completed assessment. It generates a sanitized report
under the configured report directory and returns a download URL. The matching
authenticated `GET /api/assessments/{id}/report?format=json` returns that file.
Downloads are bounded to 10 MiB. A persisted report event records its format,
basename, size, and SHA-256, which are checked before download. Request data
cannot choose a filesystem path.

The service is stateless and does not issue browser sessions or cookies. Because
it serves sensitive assessment data, it remains loopback-only and is not
intended to be placed behind a reverse proxy. Do not put the token in a URL or
shell history; configure it in the process environment using the host's secret
management facility. A bearer token is an access credential and does not
cryptographically prove human authorization.
