# Phase 16: Live Monitoring and Reconnect Cursors

The authenticated loopback dashboard exposes Server-Sent Events at
`/api/assessments/{assessment_id}/stream`. It emits persisted events in
assessment sequence order and accepts the standard `Last-Event-ID` header to
resume after reconnect. Streams use bounded 25-event reads, have a 60-second
maximum lifetime, and allow at most eight concurrent connections. They close
when the assessment reaches a terminal state or the client disconnects.

This is polling over SQLite's durable event log, not an in-memory execution
channel. Events remain authoritative and replayable through the existing
repository API. The stream is read-only and cannot start or modify an
assessment.
