# Phase 10: Terminal Dashboard

Run the read-only terminal view against an existing local runtime database:

```powershell
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --database .\treatmind-agent.sqlite3
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --database .\treatmind-agent.sqlite3 --assessment-id ASSESSMENT_ID
.\.venv-verify\Scripts\python.exe -m treatmind_security_engine.agent.dashboard --database .\treatmind-agent.sqlite3 --assessment-id ASSESSMENT_ID --follow
```

The dashboard opens the runtime database read-only and reads persisted records
and events only. Use `--confirm-local-filesystem` only if the host cannot
identify a filesystem that the operator has verified as local. It cannot create or run
an assessment, invoke a scanner, alter scope, or change policy. Follow mode
replays the persisted event sequence and exits when the assessment reaches a
terminal lifecycle state. It displays truthful states and event metadata; it
does not invent progress percentages. The tool is intended for the documented
single-host local SQLite deployment.
