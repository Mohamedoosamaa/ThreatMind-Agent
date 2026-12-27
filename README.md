# TreatMind Security Engine

TreatMind assesses systems and files that you are authorized to assess. It has 62 registered tools, and one set of rules decides what may run. It offers a
command line, a local dashboard with its own API, and a Python interface. In the dashboard, a rule-based agent plans each assessment; the command line runs
the tools that fit the target.

| Part | State |
|---|---|
| 62 tools: 20 Red Team, 23 Blue Team, 19 used by both | In the code. 53 passed a controlled run on Linux; see the [tool status report](docs/TOOL_STATUS_REPORT.md) |
| Built-in planner, rules, approvals, audit log, dashboard, reports | Working, tested on Linux |
| Planning with an AI provider (Anthropic, SovereignEG) | In the code, optional, never tried with a real account |
| Links between findings of different tools | Working for Nmap and Impacket when host and port are the same. Three other kinds are in the code, but have no test and never appeared in a real run |
| Reusable workflows (`WorkflowService`) | In the code, not used by any command or page |
| Automatic response, such as blocking or quarantine | Not implemented. Findings contain advice only |

## Quick start

You need Python 3.10 to 3.13; 3.13 is recommended, because lock files with exact versions exist only for it. Everything is installed
into a virtual environment inside this folder.

```bash
python3 tools/install_dependencies.py --dry-run --groups all   # show the plan, change nothing
python3 tools/install_dependencies.py --groups all             # show the plan, ask, install
```

On Kali, `tools/setup_kali.sh` also shows the exact `apt-get` command for missing programs and asks before it runs it. Kali now ships Python 3.14, which
has no lock file yet. Without an installed Python 3.13, use `tools/setup_kali.sh --python 3.14 --without-lock`.

### Windows 10 and 11

Install Python 3.13, 64 bit, extract the archive into your user folder, open PowerShell in the extracted folder, and run these commands one after the other. They need no
administrator rights:

```powershell
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1
```

```powershell
powershell -ExecutionPolicy Bypass -File .\verify_installation.ps1
```

```powershell
.\run_dashboard.bat
```

| File | What it does |
|---|---|
| `install_windows.ps1` | Finds Python, shows its plan, asks, installs into this folder, and makes `.env` with a new dashboard token. It never changes an existing `.env`, can be run again, and starts no scan |
| `verify_installation.ps1` | Checks files, packages, commands, settings and the dashboard, and lists missing optional tools |
| `run_dashboard.bat` | Starts the dashboard at `http://127.0.0.1:8765/`. `run_dashboard.bat copy-token` copies the sign-in token. `Ctrl+C` stops it |
| `run_treatmind.bat` | One assessment on the command line; without options, it shows the help |

Windows blocks scripts by default. `-ExecutionPolicy Bypass` allows this one start and changes no setting. Missing programs, such as Nmap, are listed and never installed.
Everything else, also what to do about errors, is in the [installation guide for Windows](INSTALLATION_GUIDE_WINDOWS.md).

### Linux and macOS

Start the dashboard:

```bash
mkdir -p data evidence
export TREATMIND_DASHBOARD_TOKEN="$(.venv/bin/treatmind-web-dashboard --new-token)"
echo "$TREATMIND_DASHBOARD_TOKEN"
.venv/bin/treatmind-web-dashboard --database data/treatmind.db --evidence-directory evidence
```

Open `http://127.0.0.1:8765/` and sign in with the token. Files to analyze go in `evidence/`. A strong random token of your own still works;
words, names, dates and UUIDs are refused, also when they are encoded. Wrong attempts are limited for every token. See [Security](SECURITY.md) for the token, its limits and
how to change it.

More: [Security](SECURITY.md), [Requirements status](docs/REQUIREMENTS_STATUS.md) (what is still open), [Tool status report](docs/TOOL_STATUS_REPORT.md),
[What each operation does](docs/OPERATION_BEHAVIOR.md), [Platform architecture](docs/PLATFORM_ARCHITECTURE.md).

## What runs, what asks

All 62 tools are offered. What an operation will do this time decides whether it runs, asks, or needs consent, never its name.

| The operation | Answer |
|---|---|
| Works on local data or stays with the described target, and a control that was tested on this system keeps it there | Runs |
| Requests one page of the target | Accept the risk once for this address. At most 3 requests |
| Sends data to an outside service, DNS server, proxy or AI provider | Consent for each recipient and assessment. A saved key is not consent |
| Can do more than TreatMind can prevent, signs in, sends attack strings, or reads more of this machine | Approval, valid once and for 15 minutes |

Addresses of the internal service of cloud computers, such as `169.254.169.254`, always need an approval, because they can hand out access keys. A name that
leads to one is stopped before anything is sent. Behind a system proxy, only the proxy sees where a name leads.

> A web server can change data on any request, including `GET` and `HEAD`. TreatMind can control which requests it sends. It cannot
> know or prove what the server does with them.

| You use | How you answer |
|---|---|
| Dashboard | A new assessment first shows what will run. Tick what you allow |
| Command line | A question in the terminal, or `--approve nmap.scan_network`, `--consent api.shodan.io`, `--acknowledge-request-risk https://host/` |
| Python | `Authorization(approvals=[...], consents=[...], acknowledged=[...])` |

What gets no answer is left out and named in the result. `--enable-operation TOOL.OPERATION` and `--standing-consent RECIPIENT` allow
something in advance when the dashboard starts. The controls were tested on Linux only, so on Windows and macOS nearly everything asks.

**Audit records.** Everything that needs an answer is recorded before it runs. No record, no run. The dashboard writes to its database,
the command line to `data/treatmind-audit.db` or `--audit-database`. The log is tamper-evident, not tamper-proof: a person with full access
to the file can replace it. A checkpoint that you keep elsewhere shows that:

```bash
treatmind-audit --database data/treatmind.db checkpoint --output checkpoint.txt
treatmind-audit --database data/treatmind.db verify --checkpoint checkpoint.txt
```

From Python:

```python
from treatmind_security_engine import AuditLog, Authorization, SecurityEngine
from treatmind_security_engine.targets import NetworkTarget

with AuditLog("data/audit.db") as audit:
    result = SecurityEngine().run_assessment(NetworkTarget("192.0.2.10", "network", ["192.0.2.10"]), scanners=["nmap"],
                                             authorization=Authorization(approvals=["nmap.scan_network"]), audit=audit)
```

`create_runtime()` gives a program the agent under the same rules. A scanner that a program brings along must declare what it does with
the class attribute `declared_behavior = DeclaredBehavior(network=False)` or `network=True`; otherwise it is refused.

## Install

`tools/install_dependencies.py` needs only Python. It installs exact versions with hashes from `requirements/locks/`, group by group, and
continues after an interruption. It never installs globally, installs no system programs, downgrades nothing, and never changes an environment that
it did not create. Checkov gets its own environment beside the main one, because its versions conflict with `pysigma`.

| Option | Effect |
|---|---|
| `--list-groups` | Show every group |
| `--groups red_team blue_team_siem` | Choose groups |
| `--verify` | Run the controlled tests afterwards |
| `--status` | Write `docs/INSTALLATION_REPORT.md` and `reports/dependency_status.json` for an existing environment |
| `--python 3.12 --without-lock` | Use a version without a lock file. pip chooses the versions and checks no hashes |

The groups are also extras for pip, for example `pip install ".[red-team]"`:

| Group | Contents |
|---|---|
| `recon`, `network`, `web`, `api`, `infrastructure`, `auth`, `binary` | One area of the Red Team each; together `red-team` |
| `blue-team-malware`, `-threat-intelligence`, `-network`, `-siem`, `-forensics`, `-cloud`, `-assessment`, `-cryptography` | One area of the Blue Team each; together `blue-team` (earlier name: `blue`) |
| `reporting` or `dashboard` | PDF reports |
| `ai`, `sovereigneg` | Optional AI providers for planning |
| `all` | Everything above |
| `interface-inventory` | `netifaces`; needs a C compiler, so it is not part of `all` |
| `testing` (earlier name: `dev`), `development` | For work on TreatMind itself |

The core, the rules, the agent, both dashboards and the JSON, HTML and CSV reports need no package at all. A tool whose package is
missing reports `NOT_INSTALLED`. `mitmproxy` is offered from Python 3.12 and `ropper` up to 3.13. All packages and versions are in
`treatmind_security_engine/registry/dependency_manifest.py`.

**Systems.** The complete test suite runs on Linux with Python 3.10 to 3.13. The installer also runs in CI on Windows Server and in a Kali
container. That is not proof for Windows 11 or a Kali machine: run `--verify` there. On Windows none of the controls is used, so nearly everything asks.

## Recon architecture

Each reconnaissance adapter extends `BaseScanner`. `PluginManager` registers six scanner classes; `SecurityOrchestrator` validates the supplied target and authorized scope, selects plugins compatible with the target type, checks dependencies/configuration, runs them, and aggregates their findings. Target support is explicit: DNS and WHOIS take domain targets; IPWhois, Shodan, and Censys take IP targets; domain extraction accepts domain and URL targets.

DNS performs bounded queries for A, AAAA, MX, NS, TXT, and CNAME. WHOIS reads registration metadata. IPWhois performs an RDAP lookup. DomainScanner normalizes and extracts hostname parts using tldextract's cached suffix data without fetching a list at runtime. Shodan and Censys query their authenticated host intelligence APIs for public IPs only. Their returned service data is informational intelligence, not a confirmed vulnerability.

## Configuration

On Windows, `install_windows.ps1` makes `.env`, and the two `run_*.bat` files read it. Elsewhere, `python tools/start.py prepare` makes it, and
`.venv/bin/python tools/start.py dashboard` or `… treatmind` reads it. You can also supply these values through the process environment or a secrets manager:

```text
SHODAN_API_KEY=
CENSYS_API_ID=
CENSYS_API_SECRET=
```

Other tools have settings too. The dashboard shows them on the page of each tool, and `treatmind_security_engine/registry/dependency_manifest.py` lists all of
them, and so does `.env.example`.

The `treatmind-*` commands and the Python interface do not load `.env`. They read environment variables directly and never include credential values in results. Missing package dependencies result in `NOT_INSTALLED`; missing API credentials result in `REQUIRES_CONFIGURATION`.

## Run

Every run requires explicit authorization scope. Repeat `--scope` to allow multiple entries:

```powershell
python -m treatmind_security_engine.cli --target example.org --type domain --scope example.org
python -m treatmind_security_engine.cli --target https://example.org --type web --scope example.org
python -m treatmind_security_engine.cli --target 203.0.113.8 --type ip --scope 203.0.113.8
```

The same command is installed as `treatmind-recon`. API intelligence requests are made only when configured and only for globally routable IP targets. To invoke from Python:

Network examples (the supplied scope must contain the complete target range):

```powershell
# Conservative top 100 TCP ports, maximum 256 addresses by default
python -m treatmind_security_engine.cli --target 192.0.2.0/24 --type network --scope 192.0.2.0/24
# Host discovery only, with no service detection
python -m treatmind_security_engine.cli --target 192.0.2.10 --type network --scope 192.0.2.10 --nmap-profile discovery
# Explicit opt-in all TCP ports; this can take substantially longer
python -m treatmind_security_engine.cli --target 192.0.2.10 --type network --scope 192.0.2.10 --nmap-profile full_safe
# Custom TCP ports and ranges
python -m treatmind_security_engine.cli --target 192.0.2.10 --type network --scope 192.0.2.10 --nmap-profile custom --ports 22,80,443,8000-8100
# Reviewed, safe checks for known weaknesses on the open ports; asks before it runs
python -m treatmind_security_engine.cli --target 192.0.2.10 --type network --scope 192.0.2.10 --nmap-profile vulnerability
# Offline capture analysis; authorize the exact local capture file path
python -m treatmind_security_engine.cli --target .\captures\lab.pcap --type pcap --scope .\captures\lab.pcap
# Local interface inventory (requires netifaces); explicitly select an interface
python -m treatmind_security_engine.cli --target Ethernet --type interface --scope Ethernet
```

Nmap profiles are `discovery` (host discovery only), `safe` (TCP connect scan, service/version detection, top 100 TCP ports, timing template 2), `connect` (like `safe`, but without version detection), opt-in `full_safe` (TCP connect scan, service/version detection, ports 1–65535, timing template 3, because template 2 would need more than 7 hours), `custom` (TCP connect scan, service/version detection, validated TCP ports/ranges supplied with `--ports`), and `vulnerability` (open ports first, then version detection and 14 reviewed checks, see [How an assessment works](docs/ASSESSMENT_PLATFORM.md)). Examples include `--nmap-profile custom --ports 22,80,443` and `--nmap-profile custom --ports 1-1000,8080,8443`. The default profile is `safe`; full and custom scans require explicit selection. Invalid or empty port expressions are rejected and never fall back to another profile. The CLI options are `--nmap-profile`, `--ports`, `--nmap-timeout`, and `--nmap-host-timeout`; they apply only to `--type network`. Environment alternatives are `TREATMIND_NMAP_PROFILE`, `TREATMIND_NMAP_PORTS`, `TREATMIND_NMAP_TIMEOUT`, and `TREATMIND_NMAP_HOST_TIMEOUT`.

TreatMind starts Nmap itself and stops it when the limit for the whole run is reached. Nmap `--host-timeout` bounds an individual host; Nmap then drops what it found there, which TreatMind reports as a failure or as incomplete. The two limits are reported separately; both are capped at 1800 seconds, and the host limit may not exceed the process limit. Unset defaults scale by profile and custom port count. `TREATMIND_NMAP_MAX_HOSTS` defaults to 256 and caps network size. Reports carry profile, selected port range, timeout settings, Nmap timestamps, and scanner coverage details. Open services are observations; service/version banners alone do not confirm vulnerabilities or CVE applicability. Only the profile `vulnerability` runs scripts, from a fixed list. No exploit, password guessing, spoofing, or denial-of-service probe is used. python-nmap reads the XML of Nmap; PortScanner-like objects still work. Returned hosts are checked against both the requested target and its authorized scope before evidence is accepted. Live Scapy capture is available through the Python API only and requires an explicitly selected authorized interface; it is bounded to at most 10 seconds and 2,000 packets. Packet summaries omit payload contents. Captures may contain sensitive metadata; handle reports accordingly.

For the Python API, set validated Nmap values on a target before calling `SecurityEngine.run_assessment`, for example `target.scanner_options["nmap"] = {"profile": "custom", "ports": "22,80,443", "timeout": 180, "host_timeout": 120}`. The scanner revalidates these settings and target scope immediately before execution.

On Windows, installing the optional `netifaces` extra from source can fail without Microsoft C++ Build Tools; this is an upstream native-extension build requirement. Without the `interface-inventory` extra, interface enumeration reports `NOT_INSTALLED`. A standalone C++ toolchain is not bundled with this project.

Windows raw packet capture may require Npcap and elevated privileges. Linux live packet capture may require root or `CAP_NET_RAW`; Nmap connect scans generally avoid raw socket privileges. PCAP analysis runs offline and does not need capture privileges. Nmap/TShark scans and interface enumeration are platform-dependent; mocked tests do not establish that the local system executable or capture driver is installed.

```python
from treatmind_security_engine.core import PluginManager, SecurityOrchestrator
from treatmind_security_engine.scanners.reconnaissance import register_reconnaissance_plugins
from treatmind_security_engine.targets import DomainTarget

plugins = register_reconnaissance_plugins(PluginManager())
result = SecurityOrchestrator(plugins).assess(
    DomainTarget("example.org", "domain", ["example.org"])
)
print(result.to_dict())
```

Example result shape (values shown illustrate the schema, not a scan claim):

```json
{
  "target_id": "target-uuid",
  "scope": ["example.org"],
  "executions": [{"tool": "dns", "status": "COMPLETED", "message": "", "findings": []}],
  "completed_at": "UTC timestamp"
}
```

## Testing

```powershell
python -m pytest -v
```

`tests/test_phase1.py` contains Phase 1 unit/regression tests. `tests/test_reconnaissance.py` contains unit and mocked integration tests using deterministic DNS and API fixtures. These mocked API tests verify parsing and orchestration only; they do not prove authenticated connectivity to Shodan or Censys. No real external integration test is run by default. To test real connectivity, configure credentials and run an explicitly authorized assessment through the CLI.

The test suite installs an **in-process network guard** (`tests/conftest.py`, `tests/_network_guard.py`; no
plugin needed). Any connection, UDP send, or DNS resolution to a non-loopback address raises and fails the test,
unless the test is explicitly marked `expects_blocked_network`. Hypothesis stores its database in a temporary
directory, not the working tree. `scripts/verify_package.py --python python3.12` builds the sdist and wheel from a
pristine copy, checks their contents, and smoke-tests a clean install.

`tests/test_network.py` tests generated PCAPs with Scapy and dpkt, mocked Nmap output and PyShark summaries, network range calculations, and mocked interface enumeration. These tests do not run live Nmap scans, use a live capture interface, or prove Nmap/TShark availability.

## Web security assessment

The web adapters are registered with the same `PluginManager` and run through `SecurityOrchestrator`. Requests, HTTPX, aiohttp, and HTML inspection use GET/HEAD with certificate verification enabled, bounded timeouts, and manual redirects. No redirect is followed unless you ask for it and approve it, and then only to the same scheme, host and port. The Playwright check loads one document without its images, frames and code unless you approve more. Selenium runs the page's code, so it always asks. A scope entry without a port covers only the port of the entered address. Only WAFW00F sends attack strings, and it always asks. Cookie values and response bodies are omitted from report metadata.

Web target URLs must not contain userinfo or credential/token query parameters. Benign query parameters remain supported. CSV exports prefix spreadsheet formula-like text in untrusted cells to prevent scanner-controlled findings from being evaluated as formulas by spreadsheet software.

Install Chromium for Playwright with `python -m playwright install chromium`. Selenium requires Chrome/Chromium/Edge plus a matching ChromeDriver on PATH. WAFW00F requires its `wafw00f` command. Mitmproxy integration is currently supported on Linux/macOS only and requires `TREATMIND_MITMPROXY_URL` to point to a locally running proxy such as `http://127.0.0.1:8080`; Windows reports it as `NOT_SUPPORTED`. Mitmproxy TLS verification remains enabled.

Examples:

```powershell
python -m treatmind_security_engine.cli --target https://lab.example.test --type web --scope lab.example.test
python -m playwright install chromium
```

Browser-based scanners may require a local browser installation and driver. WAF fingerprinting uses WAFW00F's JSON output mode and disables its redirect following so it does not probe a different host. Missing browsers, commands, proxy configuration, or Python modules are reported as explicit dependency/configuration statuses.

Phase 4 tests use a local HTTP test server for real Requests, HTTPX, aiohttp, and HTML adapter behavior, including an out-of-scope redirect. `tests/test_web.py` also runs Selenium and Playwright in a real browser when one is installed. No test sends WAFW00F to an outside service.

## API security assessment

`SchemathesisScanner` loads local OpenAPI JSON/YAML with `schemathesis.openapi.from_path`, or downloads a specification URL only when its host is explicitly authorized. It rejects unsupported versions, malformed documents, oversized specs, and external `$ref` resolution. It extracts paths, methods, operation IDs, parameters, request/response definitions, and declared security requirements. An explicit `--api-base-url` overrides any server declared by the schema; otherwise a declared server (or the specification origin) is used only after its host passes the same scope check. Schema server declarations do not grant authorization.

Testing uses Schemathesis-generated positive and negative cases, response validation, and a bounded case count. By default only GET, HEAD, and OPTIONS are exercised. POST/PUT/PATCH/DELETE require both `--allow-state-changing` and `--isolated-test-environment`, and the API host must be loopback or private. Generation is deterministic and concurrency defaults to one. Auth is supplied by an environment variable name (`--auth-env`); the token is never included in results. Configure test credentials only for systems you are authorized to assess.

Examples:

```powershell
# Local spec with explicit API origin and scope
python -m treatmind_security_engine.cli --target .\openapi.yaml --type api --api-base-url http://127.0.0.1:8000 --scope 127.0.0.1 --max-cases 5
# Remote spec URL; spec host and API server must be in scope
python -m treatmind_security_engine.cli --target https://api.example.test/openapi.json --type api --scope api.example.test
# Bearer token from environment, never from command-line arguments
$env:TEST_API_TOKEN = "..."
python -m treatmind_security_engine.cli --target .\openapi.json --type api --api-base-url http://127.0.0.1:8000 --scope 127.0.0.1 --auth-env TEST_API_TOKEN
# State-changing methods only in a private/loopback isolated lab
python -m treatmind_security_engine.cli --target .\openapi.json --type api --api-base-url http://127.0.0.1:8000 --scope 127.0.0.1 --allow-state-changing --isolated-test-environment
```

Optional CLI settings: `--timeout` accepts 1–60 seconds, `--max-cases` accepts 1–50, `--concurrency` accepts 1–4, and `--output` writes standardized assessment JSON. Schemathesis validation failures are classified as contract violations or potential behavior risks; they do not automatically establish an exploitable vulnerability. The scanner relies on Schemathesis' public OpenAPI loaders and generated cases (`case.call` plus operation response validation) [documented in its Python API](https://schemathesis.readthedocs.io/en/stable/reference/python/).

The test has two steps. A specification at an address is one document and needs the acknowledged risk. Then the paths are known, and the test asks for approval of exactly these methods and paths.

Example result fragment (illustrative shape; values are not scan results):

```json
{
  "tool": "schemathesis",
  "status": "COMPLETED",
  "message": "Schemathesis-generated cases executed",
  "findings": [],
  "duration_seconds": 0.42
}
```

Local API tests run a controlled HTTP server and execute real Schemathesis-generated requests against it. They verify JSON/YAML parsing, scope checks, generated GET cases, response validation, auth redaction, and 5xx reporting. No external API was tested. If the spec is remote but the API is local, provide `--api-base-url` explicitly. For unsupported specs, invalid documents, absent credentials, or invalid scope, the scanner returns a failure instead of presenting fabricated results.

## Infrastructure security assessment

`ImpacketScanner` negotiates SMB dialect and signing metadata against an explicitly scoped single host without logging in, accessing shares, running commands, or collecting credentials. SMB negotiation is skipped unless `--enable-smb` or `target.available_services` explicitly authorizes `smb`; target scope validation still runs before the scanner. `LDAPScanner` connects only to the explicitly configured `TREATMIND_LDAP_URL`; without it, the scanner reports `REQUIRES_CONFIGURATION`. A connection or protocol error after configuration remains `FAILED`. LDAPS uses certificate verification. It reads only Root DSE attributes when credentials are configured or `TREATMIND_LDAP_ALLOW_ANONYMOUS=1` explicitly authorizes an anonymous bind. Cleartext LDAP is reported as a configuration concern. Credentials are read from `TREATMIND_LDAP_USERNAME` and `TREATMIND_LDAP_PASSWORD` and are never placed in results.

`DockerScanner` requires the Docker CLI and a reachable daemon. It uses read-only `docker info`, `inspect`, `image inspect`, and `image history` calls; it never changes, stops, restarts, deletes, or execs inside containers. Container environment variables and host mount sources are omitted. Sensitive mount destinations, privileges, root user defaults, added capabilities, host networking, and all-interface published ports are assessed. Remote Docker hosts must be explicitly listed in the target scope. For `DockerTarget`, include the container name/ID in `--scope`; add the remote daemon host as another scope entry when intentionally assessing a remote daemon.

Required infrastructure dependencies are `impacket`, `ldap3`, and the Docker CLI (Docker Desktop on Windows or Docker Engine on Linux). Example commands:

```powershell
python -m treatmind_security_engine.cli --target 192.0.2.20 --type windows --scope 192.0.2.0/24 --enable-smb
$env:TREATMIND_LDAP_URL = "ldaps://192.0.2.20:636"
python -m treatmind_security_engine.cli --target 192.0.2.20 --type windows --scope 192.0.2.0/24
python -m treatmind_security_engine.cli --target lab-container --type docker --scope lab-container
```

If LDAP credentials are needed, set them in the environment before running the CLI; do not pass secrets as command-line arguments. Anonymous Root DSE inspection remains disabled unless `TREATMIND_LDAP_ALLOW_ANONYMOUS=1` is set. Docker connection failures and missing daemons are returned as failed executions; missing CLI or package dependencies are reported explicitly.

Infrastructure tests use mocked Impacket/LDAP responses and Docker CLI output. They verify parsing, scope checks, certificate verification configuration, anonymous-bind gating, sensitive-value redaction, and configuration findings. They do not establish live SMB, LDAP, or Docker daemon connectivity on this machine.

## Authentication and cryptography assessment

Phase 7 registers Passlib, bcrypt, Argon2, PyJWT, and python-jose scanners for an explicitly scoped `AuthenticationTarget`. Password hash scanners inspect a supplied hash only when `TREATMIND_PASSWORD_HASH` and `TREATMIND_TEST_PASSWORD` are set; otherwise they run bounded checks against an internally generated synthetic password. They never crack hashes or return encoded hashes or password values. Argon2 and bcrypt runtime parameters have upper bounds to keep checks controlled.

JWT scanners require a token and trusted verification key from environment variables. The token header is treated as untrusted metadata until verification succeeds against a server-configured algorithm allowlist. `none` and mixed symmetric/asymmetric allowlists are rejected. Expiration, not-before, issued-at, issuer, and audience validation are delegated to the respective JWT library; expiration is required by default. The scanners do not fetch remote JWKS keys. Token, key, and claim values are not included in results. Use only locally generated test values for authorized systems.

Example local test configuration (set values in the current PowerShell session; do not pass tokens or keys as CLI arguments):

```powershell
$env:TREATMIND_JWT_KEY = "<trusted local test signing key>"
$env:TREATMIND_JWT_TOKEN = "<locally generated test token>"
python -m treatmind_security_engine.cli --target local-auth --type auth --scope local-auth
```

The five scanners run together for an `auth` target. Missing JWT token or key configuration is reported as `REQUIRES_CONFIGURATION`; password hash checks can still run independently. `tests/test_authentication.py` covers synthetic hash generation and verification, weak parameter reporting, JWT policy and signature behavior, redaction, configuration handling, and plugin orchestration using local values only. It does not make requests to external services or use real credentials.

## Binary analysis and reverse engineering

Phase 8 adds a `BinaryTarget` and ten adapters registered through `PluginManager`: pefile (PE), LIEF (PE/ELF/Mach-O), Capstone (bounded disassembly), Keystone (approved benign instruction encoding), Ropper (static gadget inventory), pwntools (offline ELF metadata), angr (bounded CFG in a disposable worker), Frida (explicit process identification only), Unicorn (synthetic code in a disposable emulator worker), and Construct (fixed-size header parsing). The pipeline uses the normal `SecurityOrchestrator`; format-incompatible adapters report `SKIPPED`, missing packages report `NOT_INSTALLED`, and tools requiring opt-in inputs report `REQUIRES_CONFIGURATION`.

Install the project with these libraries with `python -m pip install -e ".[binary]"`. The versions are declared in `registry/dependency_manifest.py` and `pyproject.toml`; Ropper is conditionally installed only on Python before 3.14 due to its current `filebytes` build incompatibility.

The target validates readability, explicit scope, file-size cap, format signature, and supported header structure before analysis. It calculates SHA-256 incrementally and records file name, extension, size, detected format, architecture when available, and modification time. PE/ELF/Mach-O parsers inspect the supplied file as data; no adapter executes it. Findings include the file identity and hash. PE hardening observations (for example, writable/executable sections or missing ASLR/DEP metadata) are not asserted to be exploitable vulnerabilities.

The default limits are 100 MiB per file, 64 KiB and 5,000 instructions for disassembly, 100 Ropper gadgets from files up to 2 MiB, 16 MiB for angr input with a 30-second timeout and 1 GiB monitored worker memory ceiling, 1 KiB of explicitly supplied Unicorn machine code mapped into 4 KiB with 100 steps and a 100 ms emulation budget, and 128 characters of approved Keystone assembly. Set `TREATMIND_MAX_BINARY_BYTES`, `TREATMIND_DISASSEMBLY_BYTES`, `TREATMIND_DISASSEMBLY_INSTRUCTIONS`, `TREATMIND_MAX_GADGETS`, `TREATMIND_ROPPER_MAX_BYTES`, `TREATMIND_ANGR_TIMEOUT_SECONDS`, `TREATMIND_ANGR_MAX_FILE_BYTES`, `TREATMIND_ANGR_MEMORY_LIMIT_MB`, `TREATMIND_UNICORN_CODE_HEX`, `TREATMIND_UNICORN_INSTRUCTION_LIMIT`, `TREATMIND_UNICORN_TIMEOUT_US`, and `TREATMIND_ASSEMBLY` to adjust supported limits or supply synthetic snippets. The scanner caps the configurable maxima in code. Angr and Unicorn workers are terminated on timeout. The source file is never passed to Unicorn; only `TREATMIND_UNICORN_CODE_HEX` or constructor-supplied bytes are emulated.

Examples (the scope entry must exactly identify the local file path):

```powershell
python -m treatmind_security_engine.cli --target .\samples\authorized.elf --type binary --scope .\samples\authorized.elf
# For a raw binary, supply architecture explicitly for disassembly:
python -m treatmind_security_engine.cli --target .\samples\code.bin --type binary --scope .\samples\code.bin --architecture x86_64
# Controlled benign utilities use explicit synthetic inputs from the environment:
$env:TREATMIND_ASSEMBLY = "nop; ret"
$env:TREATMIND_UNICORN_CODE_HEX = "90"
```

Example result shape (illustrative only; not a scan result):

```json
{
  "tool": "pefile",
  "status": "COMPLETED",
  "message": "Static analysis completed; the input binary was not executed.",
  "details": {"file_name": "authorized.exe", "sha256": "<sha256>", "architecture": "x86_64", "sections": []},
  "findings": []
}
```

Platform notes: Windows PEfile, LIEF, Capstone, Keystone, pwntools ELF reading, angr, Unicorn, and Construct wheels installed and were exercised under this Windows 11/Python 3.14.5 environment. The Frida package imported successfully; process enumeration was tested with a mocked device only. Ropper could not be installed here: its `filebytes` build dependency fails with `AttributeError: module 'ast' has no attribute 'Str'` on Python 3.14. The project marks Ropper unavailable on Python 3.14; use an older supported Python environment where its dependency can build. Frida is installed, but no authorized application process was attached or instrumented; by design, this adapter only enumerates an exact process name when `TREATMIND_FRIDA_ISOLATED=1` and otherwise requires configuration. That describes the first tests on Windows. Since then, all ten passed a controlled run on Linux with Python 3.13. Some native tools may need platform-specific compilers, libraries, or supported wheels.

Troubleshooting: if an adapter reports `NOT_INSTALLED`, install the Phase 8 requirements for the active interpreter. If a format adapter is `SKIPPED`, the detected format is incompatible. A malformed header fails validation or that parser's execution. Ropper reports `NOT_INSTALLED` on Python 3.14 unless separately made available in a compatible environment. Frida will not attach to a process; set the isolated-test opt-in and exact process name only for an authorized lab app. Check `details` and individual execution statuses rather than treating skipped tools as completed.

`tests/test_binary.py` uses generated minimal PE/ELF and raw fixtures. The real tests exercise PE parsing, LIEF ELF parsing, Capstone disassembly, Keystone encoding, pwntools metadata, angr CFG, Unicorn emulation of synthetic bytes, and Construct parsing. Ropper is dependency-unavailable on this interpreter; Frida dynamic instrumentation is unverified and intentionally not performed. No unknown program was run, no external service was contacted, and the tests do not cover every supported binary architecture.

## Blue Team analysis

23 tools examine evidence and this machine. They run from the dashboard, or on the command line with the target types `artifact`, `log`, `config`, `manifest`,
`certificate`, `memory`, `directory` and `host`. `--blue-team` adds the tools that also support an IP address, domain, capture or executable file.

| Area | Tools |
|---|---|
| Malware | `yara`, `yara-x`, `file-triage`, `oletools` |
| Threat intelligence | `ioc-match`, `virustotal`, `abuseipdb`, `misp` |
| Detection, logs, network | `sigma`, `log-analysis`, `suricata`, `capture-anomaly` |
| SIEM | `elasticsearch`, `splunk` |
| Forensics and monitoring | `volatility3`, `file-integrity`, `host-monitor` |
| Cloud | `cloudtrail`, `checkov` |
| Hardening and dependencies | `config-audit`, `lynis`, `x509-audit`, `pip-audit` |

`virustotal`, `abuseipdb`, `misp`, `elasticsearch` and `splunk` need an account or a server and were never tried with the real service.

```bash
treatmind-recon --target auth.log --type log --scope auth.log --summary
```

## Unified findings and risk assessment

Phase 9 extends the existing `AssessmentResult` with a typed `consolidated` assessment. The original executions and the legacy `.findings` property remain available; the consolidated result carries normalized source findings, deduplicated findings, correlations, risk, confidence, scanner coverage, warnings, and evidence references.

```mermaid
flowchart LR
  S[Scanners] --> O[SecurityOrchestrator]
  O --> N[FindingNormalizer]
  N --> D[FindingDeduplicator]
  D --> C[FindingCorrelator]
  C --> R[RiskAssessmentEngine]
  R --> A[Consolidated Assessment]
```

The normalizer retains each original finding and evidence dictionary, source tool/scanner, source status, timestamps, references, remediation, classification, and technical metadata. Severity names are normalized to `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`, or `UNKNOWN`; unknown values remain unknown. Provenance comes from scanner execution details (`evidence_mode` can be `live`, `tool_output`, `static`, `local`, `external`, `mocked`, or `unverified`). If a built-in tool does not state it, the reviewed catalog decides: `live` for tools that ask the target, `local` for local data, `external` for outside services. A scanner of your own that states nothing stays `unknown`.

Deduplication is deterministic and deliberately conservative. Findings must have the same target and affected asset, plus either a matching CVE (with compatible endpoint) or matching technical evidence with a shared explicit issue identifier. The `Finding` model checks CVE identifier syntax only; it does not verify that a CVE exists or applies to the affected asset. Otherwise the descriptions must be near-identical, the endpoint compatible, and the classification or CWE aligned. Similar titles, broad categories, and shared hostnames alone do not merge findings. Canonical IDs hash normalized issue content; merged results preserve all source IDs, source scanners, original records, evidence records, references, and the reason for merging. Independent scanner support raises confidence but leaves one canonical risk item.

Correlation rules only link distinct findings when successful, non-mocked scanners provide matching technical evidence. Current relationships include exposed service plus infrastructure configuration, web plus TLS configuration, related authentication configuration, and a binary artifact tied to infrastructure evidence. A correlation stores the relationship type, scanner names, matching evidence, and a confidence score. It is explicitly a relationship between observations, not proof of exploitability. Nmap and Impacket findings are linked when both recorded the same host and the same TCP port, also a custom one. The other relationships have no test and did not appear in a real run so far. No machine-learning or MITRE ATT&CK mapping dependency was added; ATT&CK mappings remain omitted unless a future finding can support a verified mapping.

Risk scoring uses a 0–100 scale. For each source finding, confidence is `reported_confidence × (0.4 + 0.6 × evidence_quality) × provenance_factor × execution_factor`. Evidence quality is zero when evidence is empty; otherwise it is `min(0.95, 0.35 + 0.15 × min(populated_evidence_fields, 4))`. Provenance factors are live/tool output 1.0, static/local/external 0.9, unknown 0.75, unverified 0.6, and mocked 0.0. Completed execution has factor 1.0, failed 0.2, and other non-completed states 0.15. Confidence is capped and combined across independent scanners with `1 − ∏(1 − confidenceᵢ)`, using one best observation per scanner.

Finding risk is `severity_base × combined_confidence × evidence_quality × exposure_factor`, capped at 100. Severity bases are Critical 100, High 80, Medium 60, Low 35, Informational 15, and Unknown 0. Exposure factor is 1.15 only for explicitly evidenced `public`/`internet`/`external`, 0.9 for explicitly evidenced `internal`/`private`/`loopback`, and 1.0 otherwise. Asset risk is the highest finding score plus 15% of other unique finding scores; target risk is the highest asset score plus 10% of other asset scores. These aggregation rules operate after deduplication.

Risk bands are 0–9 Informational, 10–29 Low, 30–49 Medium, 50–74 High, and 75–100 Critical. A result with no findings is `UNKNOWN` risk and includes a warning that no findings do not prove the target is secure. Empty evidence contributes zero finding risk. Failed, skipped, unsupported, unavailable, and configuration-required scanners appear in coverage counts and warnings; none is treated as a clean check. Confidence labels distinguish `Confirmed evidence`, `Strong indication`, `Weak indication`, and `Unverified result` separately from severity.

The JSON report includes the consolidated object by default. Use `--summary` for a concise terminal view of overall risk, severity counts, top findings, scanner statuses, correlations, and warnings:

```powershell
python -m treatmind_security_engine.cli --target example.org --type domain --scope example.org --summary
```

To save the full report while displaying a short summary:

```powershell
python -m treatmind_security_engine.cli --target example.org --type domain --scope example.org --summary --output .\assessment.json
```

Example consolidated output shape (illustrative only):

```json
{
  "overall_risk_score": 37.8,
  "overall_risk_level": "MEDIUM",
  "total_findings": 1,
  "findings_by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "INFORMATIONAL": 0, "UNKNOWN": 0},
  "successful_scanner_count": 3,
  "failed_scanner_count": 0,
  "skipped_scanner_count": 1,
  "unavailable_scanner_count": 2,
  "configuration_required_scanner_count": 1,
  "assessment_warnings": ["Scanner optional-tool did not complete (NOT_INSTALLED); this is incomplete coverage, not a clean result."],
  "correlated_finding_groups": []
}
```

`tests/test_phase9.py` uses synthetic findings and scanner stubs for normalization, duplicate prevention, risk math, correlations, partial coverage, and CLI output. The Phase 8 Ropper and Frida verification limitations above remain unchanged: a mocked Ropper service path is covered, but Ropper is not installed on Python 3.14; Frida metadata enumeration is mocked and no process instrumentation has been performed.

## Phase 10: reports and integration API

The public package API is `SecurityEngine`, `EngineConfig`, and `ReportGenerator`. It calls the existing `SecurityOrchestrator` and returns the existing `AssessmentResult`; it does not create a second assessment or finding model. `EngineConfig` can accept a project `PluginManager` and `ScopeManager`. With no config, the engine creates the same default plugin registry as the CLI. Optional scanner selection accepts registered plugin names. Every assessment still passes through `ScopeManager` and target validation.

```python
from treatmind_security_engine import EngineConfig, SecurityEngine
from treatmind_security_engine.targets import DomainTarget

engine = SecurityEngine(config=EngineConfig())
target = DomainTarget("example.org", "domain", ["example.org"])
assessment = engine.run_assessment(
    target=target,
    scope=["example.org"],  # must match the target's existing scope, or supplies scope on a copy
)
report_path = engine.generate_report(
    assessment=assessment,
    format="html",  # json, html, csv, or pdf
    output_dir="./reports",
)
print(report_path)
```

`run_assessment` accepts an existing target model. A passed `scope` cannot override a nonempty, different `authorized_scope`; if the target has no scope, a copy receives the supplied scope and the original target is left unchanged. You can pass `scanners=["plugin-name"]` to select only registered plugins. Unknown names raise `ValueError`. Target validation errors also raise `ValueError`; report format errors raise `ValueError`; output or rendering failures raise `ReportGenerationError`. The returned assessment retains its normal `executions`, legacy `.findings`, and Phase 9 `.consolidated` fields.

All report formats are generated from a shared view of the existing consolidated assessment. JSON reports use schema version `1.0` and include assessment metadata, target, risk and confidence, canonical deduplicated findings, correlations, scanner execution status and details, warnings, evidence references, asset risks, and methodology. CSV includes finding evidence and remediation plus a sanitized assessment-context JSON column; it emits an assessment summary row when there are no findings. HTML escapes scanner-provided text and has no external assets. PDF uses ReportLab with wrapping, repeatable table headers, and page numbers. Reports retain assessment evidence but redact values under sensitive credential keys, common bearer/JWT/private-key forms, and raw request/response body fields. Absolute paths copied into evidence, affected endpoints, or target metadata are reduced to their basename. Redaction cannot identify every application-specific secret embedded in otherwise ordinary prose; review sensitive reports before sharing them.

Generated names are derived from a sanitized target label and assessment ID. Report files are resolved and written below the configured output directory. The generator never opens a report. The output directory may be created if absent. JSON is deterministic in key ordering; assessment timestamps and generated assessment identifiers remain those from the assessment.

JSON, HTML and CSV need no package. For PDF, install ReportLab:

```powershell
python -m pip install -e ".[reporting]"
```

The dashboard has a local HTTP interface under `/api/v1/`; see [Platform architecture](docs/PLATFORM_ARCHITECTURE.md). It serves this machine only and needs the dashboard token.

CLI reporting is opt-in and preserves the existing JSON behavior when `--report-format` is omitted. Examples:

```powershell
python -m treatmind_security_engine.cli --target example.org --type domain --scope example.org --report-format html --output-dir .\reports
python -m treatmind_security_engine.cli --target example.org --type domain --scope example.org --report-format pdf --output-dir .\reports --summary
python -m treatmind_security_engine.cli --target example.org --type domain --scope example.org --output .\assessment.json
```

`--output` continues to write the legacy full assessment JSON to the exact path supplied. For formatted reports, use `--report-format` with `--output-dir`; these options cannot be combined. The CLI prints the generated report path and can still print `--summary`. No CLI mode removes or bypasses the existing required `--scope` check. The default `./reports` directory is created when needed.

CLI exit codes: `0` means scanner coverage is complete, `1` means at least one scanner failed, and `2` means the assessment ran but coverage is incomplete (for example, an optional scanner is unavailable, needs configuration, is skipped, or evidence is mocked). A successful process exit is not returned for incomplete coverage.

System flow:

```mermaid
flowchart LR
  T[Validated target and authorized scope] --> P[PluginManager selects compatible scanners]
  P --> O[SecurityOrchestrator]
  O --> X[Scanner executions and source findings]
  X --> N[Normalize and preserve evidence]
  N --> D[Deduplicate canonical findings]
  D --> C[Correlate supported observations]
  C --> R[Confidence and risk assessment]
  R --> A[Existing AssessmentResult and consolidated assessment]
  A --> G[Shared sanitized report data]
  G --> J[JSON]
  G --> H[HTML]
  G --> V[CSV]
  G --> F[PDF]
  I[Python SecurityEngine API] --> O
  L[CLI] --> O
```

TreatMind components can integrate by constructing the appropriate existing target class with an explicit scope, calling the synchronous `SecurityEngine.run_assessment`, then consuming the returned `AssessmentResult` or writing a supported report. Scanner statuses (`COMPLETED`, `FAILED`, `SKIPPED`, `NOT_INSTALLED`, `NOT_SUPPORTED`, `REQUIRES_CONFIGURATION`, and `NOT_TESTED`) stay attached to executions and consolidated coverage. A missing or incomplete scanner is not represented as a clean check. The engine remains independently usable; no companion TreatMind service or REST server is assumed.

Phase 10 tests use synthetic findings and a stub scanner; the CLI test stubs orchestration, so no external targets are contacted. Focused validation covers all four formats, empty and large reports, long/Unicode text, HTML escaping, secret and path redaction, generated filenames, output directory errors, scoped Python API behavior, scanner selection, and legacy CLI JSON. These checks do not alter the Phase 8 limits: Ropper remains unavailable on Python 3.14 because its `filebytes` dependency fails to build, and Frida process instrumentation remains unverified.

## Optional agent planning provider

The deterministic planner remains the default. Integrators can explicitly supply `LLMPlanner` with a `PlannerProvider` that returns only selected IDs from deterministic, policy-approved candidates. Provider output cannot add operations, parameters, targets, scope, or timeouts; the normal persisted-plan validation and engine policy checks still apply. If a provider is unavailable or returns invalid output, configured deterministic fallback is explicitly recorded in the event stream. Since Phase 26 an optional Claude provider (`ClaudePlannerProvider`, `ai` extra) is included; it is used only when explicitly configured (see "Phase 26 operations" below). See [Phase 6 provider planning](docs/PHASE6_PROVIDER_PLANNING.md) for the trust boundary and verification details.

Agent evidence can be stored explicitly with `EventBus.collect_evidence`. The
runtime validates a bounded, secret-rejecting JSON payload, binds it to a tool
in the persisted plan, and atomically commits its SQLite record and reference
event. In the dashboard, the output of each tool is cleaned, shortened and stored
as evidence automatically. File paths are not accepted. See [Phase 7 evidence records](docs/PHASE7_EVIDENCE.md).

The read-only terminal dashboard displays persisted assessment state and events
without executing tools. Use `python -m treatmind_security_engine.agent.dashboard
--database .\treatmind-agent.sqlite3` and add `--assessment-id ID --follow` for
live event replay. See [Phase 10 terminal dashboard](docs/PHASE10_TERMINAL_DASHBOARD.md).

For the local web dashboards, run
`python -m treatmind_security_engine.agent.web_dashboard --database <local-runtime-database>`. The database is created when it does not exist.
The server binds to loopback, requires the configured Bearer token, and also
supports a browser login with short-lived server-side sessions. Wrong tokens are
limited, see [Security](SECURITY.md). Open `/app/` for
the main interface or `/` for the basic server-rendered pages. Cookie-based
state-changing requests require same-origin CSRF validation. The standalone
command offers every tool and applies the rules above.
See [Web dashboards](docs/PHASE11_WEB_DASHBOARD.md) and
[Phase 12 access protection](docs/PHASE12_DASHBOARD_SECURITY.md).
An embedding application can inject `RuntimeDashboardController` with its
validated policy; control requests accept no arbitrary scanner or operation
selection.

Reusable deterministic workflows are available through `WorkflowCatalog` and
`WorkflowService`. The built-in `safe-network-inventory` template selects only
the registered `netaddr.analyze_range` operation, and all plans still pass
through the normal policy, persistence, and adapter checks. See
[Phase 13 workflows](docs/PHASE13_WORKFLOWS.md).

User-selected automatic capabilities use immutable `ExecutionPolicyConfig`.
Strict `from_dict()` rejects unknown tools, operations, and unrelated fields;
the LLM and workflow definitions cannot mutate active policy. See
[Phase 14 execution policy](docs/PHASE14_EXECUTION_POLICY.md).

Assessment history supports bounded keyset pages and state filtering, while
event replay uses stable per-assessment sequence cursors. The web API limits
history and event pages. See
[Phase 15 history and replay](docs/PHASE15_HISTORY_REPLAY.md).

The web dashboard also provides authenticated Server-Sent Events with
`Last-Event-ID` reconnect support, bounded connection lifetime, and persisted
sequence ordering. See [Phase 16 live monitoring](docs/PHASE16_LIVE_MONITORING.md).

Reports can include typed, assessment-bound evidence references without
embedding stored evidence payloads. See
[Phase 18 evidence provenance](docs/PHASE18_EVIDENCE_PROVENANCE.md).

The safe end-to-end integration test connects workflow planning, policy,
runtime, stored synthetic evidence, event replay, and reporting using a
recording engine. It never invokes scanner code. See
[Phase 21 safe integration](docs/PHASE21_SAFE_INTEGRATION.md).

| Command | Purpose |
|---|---|
| `treatmind-recon` | Assess one target from the command line |
| `treatmind-web-dashboard` | Local web dashboard and its API |
| `treatmind-dashboard` | Read-only terminal view of stored assessments |
| `treatmind-verify` | Controlled test of each tool with sample data |
| `treatmind-audit` | List, check, back up and checkpoint the audit log |

The files `docs/PHASE*.md` describe earlier states of the project. Where they differ from this page, this page is right. Outdated reports are in
`docs/archive/`.

## Known limits

- The dashboard offers no API target, so `schemathesis` runs only from the command line.
- The vulnerability checks of Nmap cover a small, well-known set of weaknesses. They do not replace a scanner with a large database.
- Several targets run one after the other by default. If a target waits longer than 15 minutes, its approvals end and it does not start.
- The controls work on Linux only. On Windows and macOS nearly every operation asks.
- One shared token, no user accounts, plain HTTP on this machine only. Other local programs whose pages you open can receive the session cookie,
  which opens no data alone, see [Security](SECURITY.md).
- More: [Requirements status](docs/REQUIREMENTS_STATUS.md).

## Capability awareness and controlled fallback

The planner inspects every registered tool before planning, using `CapabilityService` over the existing
`ToolRegistry` and `ToolAvailabilityInspector`. A tool is only reported `AVAILABLE` after an offline self-test
of its operation path has passed; when its prerequisites are present but untested it is `UNVERIFIED`. Tool fallback uses only
reviewed, registered, policy-approved alternatives (currently `requests.inspect_http` and `httpx.inspect_http`,
both need an acknowledged address). Policy, authorization, and scope denials are never recovered, and nothing is retried
after execution starts. The dashboard exposes `/capabilities`, `/api/capabilities`, and per-assessment
`/planning`, `/fallbacks`, and `/coverage` endpoints. See `docs/PHASE25_CAPABILITY_AWARENESS_FALLBACK.md`.

## Phase 26 operations

**Optional Claude planner provider.** Off unless `TREATMIND_PLANNER_PROVIDER=claude` is set for
`treatmind-web-dashboard` (or an integrator constructs `ClaudePlannerProvider` explicitly). Requires the `ai`
extra and Anthropic credentials resolved by the official SDK (`ANTHROPIC_API_KEY`, or a profile created with
`ant auth login`); TreatMind never reads, logs, or displays the key. Settings:

| Variable | Default | Meaning |
|---|---|---|
| `TREATMIND_PLANNER_PROVIDER` | unset (`none`) | `claude` or `sovereigneg` enables that provider. SovereignEG reads its key from `SOVEREIGNEG_API_KEY` |
| `TREATMIND_PLANNER_MODEL` | `claude-opus-5-5` | model ID |
| `TREATMIND_PLANNER_TIMEOUT_SECONDS` | `30` | per-request SDK timeout (0–600 seconds, exclusive of 0) |
| `TREATMIND_PLANNER_MAX_RETRIES` | `1` | SDK retries (0–5); the planner deadline bounds the total |
| `TREATMIND_PLANNER_EFFORT` | `low` | `low`/`medium`/`high`/`xhigh`/`max` |
| `TREATMIND_PLANNER_FALLBACK` | `true` | fall back to deterministic planning on provider failure (recorded) |
| `TREATMIND_PLANNER_MAX_CONCURRENCY` | `2` | concurrent provider calls (1–16); extra calls fail fast as `provider_busy` |

Requests use structured output whose schema only allows candidate IDs that policy has already approved, and the
API's server-side refusal fallback (`fallbacks: "default"`, beta `server-side-fallback-2026-07-01`) is **enabled by
default**; disable it with `ClaudePlannerConfig(server_side_fallback=False)`. The provider can only pick from
those candidates; the result still passes the existing plan validation and `PolicyEngine`. Failures map to fixed
reason codes (`provider_auth_failed`, `provider_timeout`, `provider_rate_limited`, `provider_refused`,
`provider_connection_failed`, `invalid_provider_proposal`, `provider_busy`, ...) without the provider's message.
Automated tests use mocks only. `scripts/provider_smoke.py --confirm-paid-call` performs one **billed** call and
is never run automatically.

**Consent for the provider.** A configured provider is contacted only after consent for its address in the assessment, or with
`--standing-consent`. It receives the objective, the authorized scope, the target type and internal ID, and the names of the candidate tools.
Without consent the plan is made by the built-in rules.

**Timeouts.** When the bound engine accepts deadlines and POSIX process isolation is available, `EngineAdapter`
runs every scanner in its own process group and kills the group (SIGTERM, then SIGKILL after a grace period) at
the registry timeout. The step is recorded `FAILED` with `timed_out`, `timeout_enforced` and
`outcome_certainty: "uncertain"`, and is **never retried automatically**. Set `TREATMIND_SCANNER_START_METHOD`
(`fork`, `forkserver`, `spawn`) to change the start method. In the standalone `treatmind-recon` command, every reviewed tool
also runs in its own process. Tools behind the kernel limit, library gate or browser gate get the registry timeout. The others keep
their own timeouts and are stopped only as a last resort, at the longest registry timeout or 30 seconds after their own limit.
`--scanner-timeout SECONDS` (1–3600) applies one deadline to every scanner. Python 3.12+ warns when forking a multi-threaded
process; a child that deadlocks is still killed at its deadline.

**Environment variables of a tool.** The process of a reviewed tool, and each program it starts, gets a fixed list of system
variables, TreatMind settings without secrets, and the credentials of this tool only. Nmap, for example, does not inherit the key for
Shodan. Unknown variables are left out. Proxy settings, which can contain a sign-in, reach only tools that may use the network.

- `TREATMIND_TOOL_ENVIRONMENT` names further harmless settings, separated by commas. Names or values that look like a secret are
  refused, with a message at the start.
- The package installer runs pip with a fixed list of system, network, pip and compiler variables. A package that is built from
  source could read these, including a sign-in in a proxy or package index address.
- A scanner of your own keeps its variables, except those that look like a secret. Name the ones it needs in `needed_environment`.

What this does **not** do: it recognizes secrets by names and known formats, so a secret with a harmless name can reach a scanner of
your own. It does not hide files such as `~/.aws` or `~/.docker`. And it is no protection from a hostile program: under the same user
account, it can read the variables of the main process. Where process isolation is not available, a tool runs in the main process.
TreatMind still chooses the variables of the programs that it starts itself, but Nmap, TShark and browsers are started by their Python
libraries and then inherit everything.

**Interrupted operations.** On startup, assessments left active by a crashed process become `INTERRUPTED` (not
`FAILED`), and each step that had started but not finished gets a `tool.interrupted` event marked
`outcome_certainty: "uncertain"`, `automatic_retry: false`, `recovery: "operator_review_required"`. INTERRUPTED is
terminal; nothing is re-executed. *Breaking change:* integrations that matched recovered assessments on `FAILED`
should also accept `INTERRUPTED`.

**Schema migrations.** The runtime database is versioned with `PRAGMA user_version` (current: 2) and a
`schema_migrations` table. Each migration runs in one `BEGIN IMMEDIATE` transaction, so an interrupted migration
rolls back and is reapplied. Unversioned (pre-Phase 26) databases are upgraded in place without data loss. A
database from a newer release is refused by both the runtime and the dashboards.

**Dashboard limits.** `/` and `/api/assessments` list assessments newest first, 100 per page (API: `limit`
1–100), with keyset cursors (`before_created_at` + `before_assessment_id`). The assessment detail page shows the
first 25 events and 25 evidence references and says so when more exist; `/api/assessments/{id}/events?from=N&limit=1..25`
pages through the rest. `SQLiteAssessmentReader.list_assessments()` is a legacy helper that returns at most the
500 oldest assessments. Event-stream connections are bounded (about 60 s, then reconnect with `Last-Event-ID`).

**Exit codes (`treatmind-recon`).** Default (`--exit-codes legacy`, unchanged): `0` complete coverage, `1` at
least one scanner failed, `2` incomplete coverage *or* a usage error. `--exit-codes distinct`: `0` complete, `1`
scanner failed, `2` usage error only, `3` incomplete coverage. Dashboards: `0` normal exit, `2` configuration or
read error (including usage errors).

**What an approval proves.** A person approves an operation in the dashboard, in the terminal, with `--approve`, or through `Authorization` in Python. The
audit log records the answer. TreatMind has one shared token and no user accounts, so it cannot prove who that person was. The older
`AuthorizationReference` of the agent is something else: unsigned metadata that enables nothing.

See `docs/PHASE26_REMEDIATION_REPORT.md` and `CHANGELOG.md`.
