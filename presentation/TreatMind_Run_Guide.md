# TreatMind-Agent Run Guide

This guide launches the authenticated local dashboard for a safe classroom walkthrough. It does not start an assessment or scanner. It uses a new database filename so existing runtime data stays untouched.

## Source-verified behavior

- Source module entry point: python -m treatmind_security_engine.agent.web_dashboard. The console script treatmind-web-dashboard is declared in pyproject.toml.
- Server permits loopback binds only. This guide uses 127.0.0.1.
- TREATMIND_DASHBOARD_TOKEN must contain 32–256 ASCII characters and is validated before startup.
- SQLite runtime applies supported migrations and requires a verified local filesystem. Use one host, not a network share.
- Browser routes include /login, /, /capabilities, /assessment/{id}, /app/, and /logout.
- Python 3.10–3.13 is declared. Phase 26 recorded Linux verification on 3.11–3.13 and says Windows was not re-verified.

## Prerequisites

1. Windows PowerShell and Python 3.12 available through the Python Launcher. Check with py -3.12 --version.
2. A local NTFS project directory.
3. Source checkout at E:\Programing\TreatMind-Agent.
4. No scanner package, Nmap, provider SDK, API key, or external service is needed to show dashboard and capability pages.

## Create an environment and install core

~~~powershell
Set-Location 'E:\Programing\TreatMind-Agent'
py -3.12 -m venv .venv-presentation
If that directory already exists, preserve it and choose a new environment name instead of replacing it.
.\.venv-presentation\Scripts\Activate.ps1
python -m pip install -e .
~~~

The core declares no mandatory third-party runtime dependencies. The optional dev extra adds test tools. If running the pytest command below, install the dev extra with python -m pip install -e ".[dev]". Scanner and provider extras should be installed only when explicitly needed.

## Start the web dashboard

Keep the process in this PowerShell window. Choose a private random ASCII token of 32–256 characters. The secure prompt does not echo it and the literal does not appear in shell history.

~~~powershell
Set-Location 'E:\Programing\TreatMind-Agent'
$secure = Read-Host 'Enter a private 32–256 character ASCII dashboard token' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $env:TREATMIND_DASHBOARD_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    $secure.Dispose()
}
$db = Join-Path (Get-Location) 'data\treatmind-presentation-demo.sqlite3'
if (Test-Path -LiteralPath $db) { throw 'Demo DB already exists. Choose another new filename and preserve the existing DB.' }
try {
    & .\.venv-presentation\Scripts\python.exe -u -B -m treatmind_security_engine.agent.web_dashboard --database $db --host 127.0.0.1 --port 8765 --report-directory '.\reports\presentation-demo'
}
finally {
    Remove-Item Env:TREATMIND_DASHBOARD_TOKEN -ErrorAction SilentlyContinue
}
~~~

The DB filename is distinct from data\treatmind.db. Runtime startup initializes the new database. Keep the DB and its WAL/SHM and owner-lock files while the process runs. Do not use a network share.

Open http://127.0.0.1:8765/ for the server-rendered interface, or http://127.0.0.1:8765/app/ for the SPA.
The browser login form asks for the same token in a password field. Do not put it in a URL, browser storage, screenshot, report, or command argument. Server-side sessions expire and restart invalidates them.


## Optional provider planning

The deterministic planner is the default. The application does not activate an AI provider unless TREATMIND_PLANNER_PROVIDER explicitly selects one. Source supports anthropic or claude for the Claude adapter and sovereigneg for the SovereignEG adapter.

For Claude, install the optional extra with python -m pip install -e ".[ai]" and use TREATMIND_PLANNER_PROVIDER=anthropic (or claude). The official provider may use ANTHROPIC_API_KEY or the SDK profile login documented in README.md.

For SovereignEG, install the optional extra with python -m pip install -e ".[sovereigneg]", select TREATMIND_PLANNER_PROVIDER=sovereigneg, and provide SOVEREIGNEG_API_KEY through local secret management. Optional model selection uses TREATMIND_PLANNER_MODEL. Source default: SovereignEG/Qwen3.8-27B-FP8. Never print or persist an API key. This guide does not configure or invoke either provider.

Provider planning sends the bounded request containing objective, target and authorized-scope references, and candidate step IDs to the configured provider. The provider only selects candidate IDs. A live provider sends this planning context to an external service and may incur cost. Do not enable it for the read-only walkthrough.
## Terminal dashboard

After the web process initializes the demo DB, open a second PowerShell window:

~~~powershell
Set-Location 'E:\Programing\TreatMind-Agent'
& .\.venv-presentation\Scripts\python.exe -u -B -m treatmind_security_engine.agent.dashboard --database '.\data\treatmind-presentation-demo.sqlite3'
~~~

The terminal dashboard reads stored records and events only. Omit --follow for a one-time view.

## Safe focused tests

For development, add test dependencies in a development environment with python -m pip install -e ".[dev]". The following dashboard and synthetic end-to-end tests use local fixtures and a RecordingEngine:

~~~powershell
& .\.venv-presentation\Scripts\python.exe -m pytest tests\test_agent_web_dashboard.py tests\test_dashboard_consistency.py tests\test_agent_end_to_end.py -q -p no:cacheprovider --basetemp='.test-tmp\presentation-verification'
~~~

A test result applies only to the current host and environment. This command does not verify real scanner behavior.

## Stop safely

1. Return to the dashboard window and press Ctrl+C once.
2. Wait for exit. Shutdown closes the server, controller, and repository; the outer finally removes the token from that PowerShell process.
3. Do not delete database sidecars or owner-lock files while the process is active. Preserve runtime data you need.

## Troubleshooting

| Symptom | Safe response |
|---|---|
| Token validation error | Re-enter a private token; do not print the environment variable. |
| Port 8765 in use | Identify the owner or choose another unused port; keep host 127.0.0.1. |
| DB/filesystem refused | Use a local NTFS path. Do not bypass a filesystem check without understanding storage. |
| Browser login | Enter the token through the password field. Sessions expire and restart invalidates them. |
| Empty dashboard | Verify the DB path. Empty means no saved assessments, not zero risk. |
| Capability unavailable/unverified | Inspect details; package presence alone does not prove operational readiness. |
| Activation blocked | Use the venv interpreter by its full path; do not change global execution policy. |

## Limitations

This guide does not claim a manual browser session, Windows test pass, scanner run, external target connectivity, or provider connectivity. Phase 26 reports Linux/Python verification and says Windows was not re-verified. Standalone dashboard startup attaches RuntimeDashboardController and exposes authenticated control APIs. Avoid those routes in a read-only walkthrough. Human approval is not implemented. Power-loss durability and shared/network filesystem safety are not claimed.


