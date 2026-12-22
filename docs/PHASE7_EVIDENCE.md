# Phase 7: Evidence Records

The runtime now offers explicit evidence storage through `EventBus.collect_evidence`.
It accepts a JSON object from a planned tool, rejects secret-bearing fields and
unbounded/non-JSON content, and stores a canonical payload in SQLite. A SHA-256
reference and `evidence.collected` event are committed in the same transaction;
subscribers see only the evidence identifier, digest, and byte count.

Evidence is accepted only while its assessment is running, and the `tool_id`
must appear in that assessment's authoritative persisted plan. The returned
`EvidenceRecord` is immutable, and reads verify the canonical payload size and
digest before returning it. This API does not run scanners or capture tool
output automatically. It does not write files or accept filesystem paths.

Verification uses synthetic payloads and a temporary SQLite database:

```powershell
.\.venv-verify\Scripts\python.exe -m pytest tests\test_agent_evidence.py -q
```
