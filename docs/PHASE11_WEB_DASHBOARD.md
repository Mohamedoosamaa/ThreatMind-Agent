# TreatMind Web Dashboards

> **Update:** `/app/` has been rebuilt on the `/api/v1` interface. It can start and cancel assessments, run controlled tool tests
> and follow all platform events live. [Platform architecture](PLATFORM_ARCHITECTURE.md) describes the current design. Where the
> text below says that the frontend only reads data, it describes the earlier version. The security notes still apply.

The loopback Python server provides two same-origin interfaces:

- **Existing server-rendered dashboard:** `/`, `/capabilities`, and
  `/assessment/<assessment-id>`.
- **Modern frontend application:** `/app/`, implemented as a dependency-free
  HTML/CSS/JavaScript SPA served by the same authenticated Python backend.

The frontend calls the existing APIs for assessments, capabilities, events,
planning, coverage, evidence references, and persisted report downloads. It
does not create synthetic results or duplicate scanner or policy behavior.
Finding severity counts and risk visualization use persisted
`finding.created` and `risk.updated` events where present. The event API is
bounded to 25 events per request, so the interface labels missing data as
unrecorded rather than implying that no findings were found.

## Start both interfaces

Make a token first with `treatmind-web-dashboard --new-token`. A strong random token of your own works too; see `SECURITY.md` for the criteria.
Run from the project root in PowerShell. Enter a 32–256 character ASCII token
at the secure prompt. The token is held in the process environment and is not
placed in shell history or a command-line argument. Enter the same token once
in the browser login form.

```powershell
Set-Location 'E:\Programing\TreatMind-Agent'
$secure = Read-Host 'Enter a 32–256 character ASCII dashboard token' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try {
    $env:TREATMIND_DASHBOARD_TOKEN = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
    $secure.Dispose()
}

$db = (Resolve-Path '.\data\treatmind.db').Path
try {
    & .\.venv-verify\Scripts\python.exe -u -B -m treatmind_security_engine.agent.web_dashboard `
        --database $db --host 127.0.0.1 --port 8765
}
finally {
    Remove-Item Env:TREATMIND_DASHBOARD_TOKEN -ErrorAction SilentlyContinue
}
```

Open `http://127.0.0.1:8765/` for the existing interface or
`http://127.0.0.1:8765/app/` for the modern frontend. The frontend is served
from the same origin so its session cookie and same-origin API requests work
without CORS. The dashboard token is never in browser storage; a second secret
of the session is, see [Security](../SECURITY.md). Both interfaces need JavaScript.
Stop the server with Ctrl+C.

## Security and data notes

The server binds to loopback by default and refuses non-loopback hosts. Both
interfaces require the same server-side browser session or an existing Bearer
token client. Sessions are held in memory, expire after eight hours, and are
invalidated on restart. Cookie-authenticated state-changing POST requests
require same-origin `Origin` and CSRF validation. The logout action is a POST.
The cookie is `HttpOnly`, `SameSite=Strict`, and `Path=/`; it does not use the
`Secure` attribute because this server uses local HTTP, not TLS. None of these
separates ports, so the cookie alone opens no data.

Dashboard reads use the authenticated APIs and do not execute scanners. The
standalone server also exposes the existing authenticated assessment-control
API, which can schedule a normal runtime assessment when explicitly called.
The frontend described here does not call that API. Capability inspection
reads local tool metadata and availability; it does not scan a target.

Use a verified local SQLite database. The reader opens it read-only; the
runtime repository may apply its supported transactional schema migrations and
maintains lease metadata during startup. Do not expose this HTTP service through
a non-loopback bind or an unreviewed proxy.
