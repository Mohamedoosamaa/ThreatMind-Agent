# Phase 21: Safe Integration Verification

The synthetic end-to-end test exercises workflow selection, persisted plan
creation, policy-controlled EngineAdapter execution, runtime lifecycle and
events, atomic evidence storage, and assessment-bound report references. Its
engine is a `RecordingEngine` subclass that returns a synthetic result and
collects only synthetic evidence. No scanner implementation or external
network is used.

Run the focused path with:

```powershell
.\.venv-verify\Scripts\python.exe -m pytest tests\test_agent_end_to_end.py -q
```
