# Phase 15: Assessment History and Replay

SQLite assessment history now exposes a bounded `list_assessments_page()` API
with stable keyset cursors ordered by creation time and assessment ID. Optional
state filtering is parameterized. The read-only web dashboard exposes bounded
history pages through `GET /api/assessments?limit=...` and event replay through
`GET /api/assessments/{id}/events?from=...&limit=...`. Event cursors are
per-assessment sequence numbers and do not rely on a fabricated progress value.

The existing unpaged `list_assessments()` API remains available for backward
compatibility. Query parameters and identifiers are validated and SQL values
remain parameterized. Phase 15 tests use temporary SQLite databases.
