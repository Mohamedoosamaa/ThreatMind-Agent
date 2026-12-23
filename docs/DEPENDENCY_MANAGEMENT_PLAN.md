# Dependency management: audit and revised plan

Revision 2, 23 December 2026. **Status: waiting for approval. Nothing is implemented, installed or changed on any system.**

What changed since revision 1:

- The list of nine "sensitive tools" is gone. Approval now depends on what an operation will do, not on the name of the tool.
- Sending data to outside services is a separate question with its own consent. Appendix A lists every recipient and what it receives.
- Compatibility is split into four levels of evidence, separately for Windows 11 and Kali Linux.
- Corrections to revision 1: `ropper` was called incompatible with Python 3.14 without proof; three disclosures were missing (Lynis,
  Nmap, system proxies); and the newest Checkov that fits next to our other packages was not identified.

Contents: 1 Audit · 2 Execution policy · 3 External disclosure · 4 Compatibility · 5 Design · 6 Files · 7 Installer · 8 Tool status ·
9 System changes · 10 Verification · 11 Limits and risks · 12 Order of work · 13 Decisions · Appendix A, B

# 1 Audit

| Area | Today | Gap |
|---|---|---|
| Dependency definitions | `pyproject.toml` (14 groups), `requirements.txt`, `requirements-interface-inventory.txt`, and import names, programs and settings in the tool catalog | Kept by hand in several places. Nothing maps a tool to its packages |
| Tool Registry | `registry/platform_catalog.py` and `registry/defaults.py`: 62 tools | No version limits, install method, input files or recipients |
| Capability Manager | `registry/capabilities.py`, `registry/availability.py`, `agent/tool_catalog.py`: seven separate status fields | Some checks are too shallow, see below |
| Controlled tests | `treatmind-verify` runs each real tool on sample data | Reused as it is |
| Installation scripts | None | All of them |
| Virtual environment | None in the repository. Older reports mention `.venv` (Python 3.14.5) and `.venv-verify` on the Windows machine | Must be recognized and left alone |
| Windows, Kali | Windows instructions in the README are old. Tests ran on Ubuntu only | Both scripts and their checks |

**Test baseline**

| Environment | Passed | Skipped | Failed |
|---|---|---|---|
| Python 3.13, all packages and programs | 661 | 5 | 0 |
| Python 3.10, no optional packages | 560 | 90 | 0 |
| Python 3.13, no optional packages | 560 | 90 | 0 |

**Checks that are too shallow today**

- `selenium` and `playwright` count as ready without a browser.
- `docker` counts as ready when the command exists, even if the Docker service does not run.
- Six tools read their input from a setting, for example a token or a rule feed. They show "needs configuration" instead of "needs input".
- Nothing checks whether a configured service answers.
- `dns` is proven only against the internet, although an offline test for it already exists.

# 2 Execution policy

## Today

The policy holds a list of allowed operations. 27 tools are not on it and are refused, whatever they would do. There is no approval step:
the result `REQUIRE_AUTHORIZATION` is defined but never used.

## Proposal

1. **Every registered tool is available when its requirements are met.** There is no list of blocked or sensitive tools.
2. For each step, the policy engine looks at what the operation would do **this time**: the target, the scope and the settings that the
   tool will really use.
3. It answers **run**, **ask for approval**, or **refuse**, and records the reason.

One tool can therefore get different answers. A small Nmap scan runs by itself; a scan of all 65,535 ports asks first.

### What is evaluated

| Question | Possible answers |
|---|---|
| Scope | Inside or outside the authorized scope |
| Contact | None (local) · the target · the owner's own service · an outside service |
| Effect | Reads local data · ordinary request · light probing · attack-like input · signs in · may change data |
| Load | Estimated number of addresses, port checks or requests |
| Data sent | Nothing, or the items in Appendix A |

The facts come from reviewed code and from the settings in use. The planner, an AI provider and the assessment text cannot supply or change
them. An operation without reviewed facts is refused.

### Rules, in this order

| # | Rule | Answer |
|---|---|---|
| 1 | The target is outside the scope, the operation is unknown or prohibited, or a requirement is missing | Refuse |
| 2 | It may change data on the target | Ask. The existing opt-in for an isolated test environment is needed as well |
| 3 | It signs in to the target, or tries an anonymous sign-in | Ask |
| 4 | It sends attack-like input | Ask |
| 5 | Its load is above the limit: more than **16 addresses**, **1,600 port checks**, or **5 generated API requests**, or it sends requests in parallel | Ask |
| 6 | It sends data to an outside service | Needs disclosure consent, see section 3 |
| 7 | Everything else inside the scope | Run |

### Examples: automatic

| Operation | Why |
|---|---|
| All local analyses: files, logs, captures, binaries, certificates, rules | Nothing leaves the machine |
| Control-flow analysis (`angr`), code emulation (`unicorn`) | Local, in a separate process with limits. The analyzed file is not run |
| Container inspection, host audit (Lynis), process lookup (`frida`) | Only reads. Frida does not attach to a process |
| HTTP check of one page: `requests`, `httpx`, `aiohttp`, `beautifulsoup4`, `mitmproxy` | One or a few ordinary requests |
| Page load in a browser: `selenium`, `playwright` | One visit. No typing, clicking or signing in. Other hosts are unreachable |
| Nmap host discovery, or the 100 most common ports, on up to 16 addresses | Low speed, no scripts, at most 1,600 port checks |
| Nmap on 20 chosen ports of one host | 20 port checks |
| SMB negotiation | One connection, no sign-in |
| LDAP reachability check | One connection, no sign-in |
| API test with up to 5 generated `GET`, `HEAD` or `OPTIONS` requests, without a token | Small, uses reading methods only |
| Search in the owner's MISP, Elasticsearch or Splunk | Goes to a service that the owner configured. Shown as a disclosure |

### Examples: approval required

| Operation | Rule |
|---|---|
| Nmap on all ports of one host | 5: 65,535 port checks |
| Nmap on the 100 most common ports of a /24 network | 5: 256 addresses |
| WAFW00F | 4: it sends script injection, SQL injection and path traversal strings. It has no milder mode |
| API test with a token | 3: it acts as a signed-in user |
| API test with 50 requests, or with parallel requests | 5 |
| API test with `POST`, `PUT`, `PATCH` or `DELETE` | 2 |
| LDAP with a user name, or with the anonymous sign-in enabled | 3 |

WAFW00F is the only tool that asks every time, because its single operation always sends attack strings.

### Examples: refused

A target outside the scope · a redirect to a host outside the scope · an operation that nobody reviewed · a missing requirement · a network
above the existing cap of 256 addresses.

## How approval works

1. Before the start, the dashboard shows which operations will run, which need approval and why, and what would be sent where.
2. The signed-in person approves operations one by one. The rest of the assessment runs without the ones that are not approved, and the
   result names what was left out.
3. The server creates the approval. It is bound to the assessment, target, scope, operation **and the exact settings**. If a setting
   changes, the approval is void. It expires after 15 minutes if unused and works once.
4. Every request, approval, refusal and use is recorded as an event.

The planner and an AI provider cannot create or change an approval. `--enable-operation` remains as a standing approval by the person who
starts the server, for that operation only, and it never overrides rule 1.

## What stays as it is

Scope checks before each step, time limits, evidence, events, the 11-tool default registry and its default policy for programs that embed
TreatMind, and all existing tests. The current behavior of that library default is defined by those tests; only the dashboard and its
platform registry get the new rules.

# 3 External disclosure

An operation that sends data out is never labeled local or safe. It gets one of four labels, shown in the tool registry, in the preview
before an assessment, in the event log and in the reports:

| Label | Meaning | Default |
|---|---|---|
| Local | Nothing leaves the machine | Runs |
| Target | Traffic goes to the authorized target | Rules of section 2 |
| Own service | Goes to a server whose address the owner configured (MISP, Elasticsearch, Splunk) | Runs, and is shown and recorded |
| **Outside service** | Goes to a third party | **Runs only with consent for this assessment** |

Seven tools use an outside service: `whois`, `ipwhois`, `shodan`, `censys`, `virustotal`, `abuseipdb`, `pip-audit`. The form lists each recipient
and the exact data, for example "Shodan will receive 203.0.113.8". Consent is given per recipient and recorded. A saved API key does not count
as consent. The owner can give standing consent for a recipient when starting the server.

An **AI provider** is an outside service too. It receives the objective and the authorized scope, which can contain names, addresses and file
paths. Without consent for the assessment, the built-in rules make the plan.

**Three disclosures that are easy to miss**

- **Name lookups.** Any check of a host by name asks the DNS server of this machine, and Nmap also looks up the names of the addresses it finds.
  This is shown as "DNS server of this machine" and needs no consent, because no such check works without it.
- **System proxy.** `requests`, `httpx`, `beautifulsoup4`, WAFW00F, the API test and the service lookups use a proxy that is set on the machine. Its
  operator can see the host names and, without TLS, the contents. The preview names the proxy when one is set.
- **Lynis** asks its vendor's DNS for the newest version. It sends no host data. The plan turns this check off, so that the audit is local.

# 4 Compatibility

## Four levels of evidence

A missing ready-made package does not make something incompatible. Each level is recorded separately:

| Level | Question |
|---|---|
| W: ready-made package | Does the package index offer one for this Python and system, including everything it depends on? |
| S: source build | If not, can it be built? Is it plain Python, or does it need a C compiler? |
| I: installed | Was it installed on this system? |
| V: verified | Did the tool pass a controlled run on this system? |

`INCOMPATIBLE` is used only when the publisher excludes the version or a build was tried and failed, and the report names the evidence.
Everything else is `NOT_VERIFIED`.

## Baseline: Python 3.13

All 53 requirements were looked up for Python 3.10 to 3.14 on x86-64 Windows and Linux. Python 3.13 stays the proposal:

- Every requirement except the Checkov conflict below resolves together on 3.13, for Windows and for Linux.
- It is the only version on which the full set was installed and its tools were run, on Ubuntu 24.04.
- **To be confirmed** on Windows 11 and Kali. If Kali's own Python is a different version, the script reports that and asks; it does not
  replace the system Python.

## Packages without a ready-made package

| Package | W | S: source build | I and V on Ubuntu, 3.13 | Conclusion |
|---|---|---|---|---|
| `python-nmap`, `shodan` | No, on any version | Plain Python | Installed. Nmap passed. Shodan needs an account | Not incompatible |
| `mulpyplexer` (needed by `angr`) | No | Plain Python | Installed. `angr` passed | Not incompatible |
| `filebytes` (needed by `ropper`) | No | Plain Python | Installed. `ropper` passed | Not incompatible on 3.13 |
| `win-unicode-console` (needed by `oletools`, Windows only) | No | Source from 2016, not tried | Not needed on Linux | Windows: `NOT_VERIFIED` |
| `netifaces` | No | **Needs a C compiler** | Built, installed and passed | Not incompatible. Windows: needs the Microsoft C++ Build Tools, `NOT_VERIFIED` |
| `yara-python` on Python 3.14 | No. Yes on 3.13 | Source exists, needs a C compiler, not tried | Passed on 3.13 | 3.14: `NOT_VERIFIED`. `yara-x` has a ready-made package |
| `ropper` on Python 3.14 | The package itself, yes. `filebytes`, no | Not tried here. An older project note says that the build failed on Windows with 3.14.5, without a log | Passed on 3.13 | 3.14: `NOT_VERIFIED`. Our own limit excludes it today; the limit stays until a test decides |

## Real version conflicts

**`mitmproxy` with `pysigma`, `anthropic` and others on Python 3.10 and 3.11.** `mitmproxy` 11.1 and later requires Python 3.12. The older versions need
older helper packages than our other tools allow. Without `mitmproxy`, the other packages resolve on both; the source-only ones were left out of
that check, because reading them would have meant building them. Therefore `mitmproxy` is offered from
Python 3.12. This also repairs `pip install ".[all]"` on 3.10 and 3.11, which cannot work today.

**Checkov with `pysigma`, on every version.** Checkov 3.4.15 (13 December 2026) requires `packaging` below 24. `pysigma` 2.5.0 requires 26.4 or later.
Two versions of one package cannot be in the same environment.

| Option | Result of the investigation |
|---|---|
| Keep both current in one environment | Impossible |
| Older `pysigma` | The newest one that fits is 0.11.8 from June 2024, below the 1.0 that our Sigma tool is written for |
| Older Checkov | The newest one that the resolver found next to `pysigma` is 3.1.47 from December 2023, and next to the full set 3.0.34 from November 2023. About three years of policy updates would be missing |
| Ignore the declared limit | Installs a combination that the publisher excludes. Rejected |
| Current Checkov without `pysigma` | Resolves with all other packages, on Windows and Linux. So `pysigma` is the only conflict |
| **Checkov in its own environment** | **Proposed.** TreatMind already starts Checkov as a separate program, so no tool code changes |

Isolation is needed only while this conflict exists. The installer checks it each time and uses one environment as soon as both fit.

## Windows 11

| Topic | Finding | Evidence |
|---|---|---|
| Python packages, 3.13 | 45 of 53 have ready-made packages for 3.10 to 3.14. On 3.13, 6 lack one for themselves or a dependency: `angr`, `netifaces`, `oletools`, `python-nmap`, `ropper`, `shodan` | W only |
| Installed or run | Nothing | None. Every tool is `NOT_VERIFIED` on Windows 11 |
| Not offered on Windows by TreatMind | Suricata, Lynis, `mitmproxy`, `pwntools`. This is a limit in TreatMind's own code, not a statement about the programs | Catalog |
| Separate programs | Nmap, Wireshark (TShark), Chrome with ChromeDriver, Docker Desktop | Not checked |
| Tool time limits | TreatMind cannot enforce them on Windows yet | Code |
| Earlier use | Older project reports describe Windows 11 with Python 3.14.5, before most current tools existed | Reports, not repeated |

## Kali Linux

| Topic | Finding | Evidence |
|---|---|---|
| Python packages, 3.13 | 45 of 53 have ready-made packages for 3.10 to 3.14. On 3.13, 5 lack one: `angr` (through a dependency), `netifaces`, `python-nmap`, `ropper`, `shodan` | W only, for general Linux |
| Installed or run | Nothing on Kali. On Ubuntu 24.04, all were installed and 52 of 62 tools passed | Ubuntu results do **not** count for Kali. Every tool is `NOT_VERIFIED` there |
| Separate programs | Nmap, TShark, Suricata, Lynis, Docker, Chromium with its driver, C compiler. Expected in Kali's package source | Not checked |
| System Python | Its version, and whether `venv` is present, must be read on the machine | Not checked |

Appendix B lists every package.

# 5 Design

```
registry/platform_catalog.py    Tool Registry: tools, teams, operations  (stays the owner)
registry/defaults.py            the 11 default tools                      (stays)
        |  refers to entries in
registry/dependency_manifest.py the one place for packages, versions, programs, services, credentials, input files
        |
dependencies/                   discover, check, plan, install, verify, report
        |
registry/availability.py        Capability Manager: reads the manifest and the installer's results
agent/tool_catalog.py
        |
policy/engine.py  <- policy/operation_risk.py, policy/approvals.py        dashboard
```

- **One manifest.** Import names, programs, settings and credentials **move** from the catalog into the manifest, and the catalog refers to them.
  They are not copied. A test proves that the resulting tool definitions are identical to today's, because the policy engine compares them.
- **No second registry.** The installer asks the existing registry which tools exist.
- **`pyproject.toml`** must contain version limits, because `pip` reads them there. That part is written from the manifest, and a test fails if it differs.
- **`requirements*.txt`** contain no versions. Each holds one line that points to a group in `pyproject.toml`.
- **What a recipient receives** is part of the reviewed operation facts in the catalog, next to the operation it describes.

## Groups

| Group | Contents |
|---|---|
| `core` | No packages |
| `red_team` | The existing groups `recon`, `network`, `web`, `api`, `infrastructure`, `auth`, `binary`. Tools that both teams use live here |
| `blue_team_malware` | YARA, YARA-X, oletools, file triage |
| `blue_team_threat_intelligence` | VirusTotal, AbuseIPDB, MISP, indicator matching |
| `blue_team_network` | Suricata, capture anomaly detection |
| `blue_team_siem` | Elasticsearch, Splunk, Sigma, log analysis |
| `blue_team_forensics` | Volatility 3, file integrity, host monitor |
| `blue_team_cloud` | CloudTrail review, Checkov |
| `blue_team_assessment` | Configuration audit, Lynis, pip-audit |
| `blue_team_cryptography` | Certificate audit |
| `dashboard` | ReportLab for PDF reports |
| `development`, `testing` | Build tools; pytest, hypothesis |

The existing group names keep working. A TAXII client, PyMISP, the Splunk SDK, the Elasticsearch client and cloud SDKs are not added: no registered tool uses
them. MISP, Splunk and Elasticsearch are called over HTTPS.

# 6 Files

**Create**

| File | Purpose |
|---|---|
| `treatmind_security_engine/registry/dependency_manifest.py` | The manifest and its validation |
| `treatmind_security_engine/dependencies/__init__.py` | |
| `treatmind_security_engine/dependencies/environment.py` | Discovery of system, Python, disk, memory, programs, packages |
| `treatmind_security_engine/dependencies/compatibility.py` | The four levels, version checks, conflicts |
| `treatmind_security_engine/dependencies/planner.py` | Installation plan and dry run |
| `treatmind_security_engine/dependencies/installer.py` | Installation by group, state, retry, resume |
| `treatmind_security_engine/dependencies/verification.py` | Checks of programs, services, credentials and input files |
| `treatmind_security_engine/dependencies/report.py` | Both reports, without secrets |
| `treatmind_security_engine/policy/operation_risk.py` | The rules of section 2 |
| `treatmind_security_engine/policy/approvals.py` | Approvals and disclosure consents |
| `tools/install_dependencies.py` | Command line, starts the package above |
| `tools/setup_kali.sh`, `tools/setup_windows.ps1` | Platform scripts |
| `requirements-core.txt`, `requirements-red-team.txt`, `requirements-blue-team.txt`, `requirements-dashboard.txt`, `requirements-dev.txt` | One line each, no versions |
| `requirements/locks/linux-py313.txt`, `windows-py313.txt`, `checkov-linux-py313.txt`, `checkov-windows-py313.txt` | Exact versions with hashes, generated |
| `docs/INSTALLATION_REPORT.md` | Generated |
| `reports/dependency_status.json` | Generated on each machine; `reports/` is not kept in git |
| `tests/test_dependency_manifest.py`, `test_dependency_environment.py`, `test_dependency_compatibility.py`, `test_dependency_installer.py`, `test_dependency_report.py`, `test_setup_scripts.py`, `test_operation_risk.py`, `test_approvals.py`, `test_external_disclosure.py` | New tests |

**Modify**

| File | Change |
|---|---|
| `treatmind_security_engine/registry/platform_catalog.py`, `registry/defaults.py` | Refer to the manifest; add the reviewed operation facts |
| `treatmind_security_engine/registry/availability.py` | Browser, Docker service, input and service checks |
| `treatmind_security_engine/registry/__init__.py` | Exports |
| `treatmind_security_engine/policy/engine.py`, `policy/models.py`, `policy/__init__.py` | Use the rules; return `REQUIRE_AUTHORIZATION`; accept approvals made by the server |
| `treatmind_security_engine/agent/engine_adapter.py`, `agent/planner.py`, `agent/fallback.py`, `agent/provider_planner.py` | Handle "ask"; compare settings before the run; consent before an AI provider is used |
| `treatmind_security_engine/agent/runtime.py`, `events/models.py` | Events for approval, consent and disclosure |
| `treatmind_security_engine/agent/dashboard_control.py`, `agent/platform_api.py`, `agent/platform_service.py`, `agent/platform_store.py`, `agent/web_dashboard.py` | Preview before the start, approvals, new status fields, platform policy |
| `treatmind_security_engine/agent/tool_catalog.py` | Status summary and disclosure label |
| `treatmind_security_engine/agent/frontend/pages-assessments.js`, `pages-tools.js`, `pages-events.js`, `pages-overview.js`, `core.js`, `styles.css` | Preview, approval, disclosure, status |
| `treatmind_security_engine/scanners/blue_team/posture.py` | Turn off the Lynis version lookup; find Checkov in its own environment |
| `treatmind_security_engine/scanners/blue_team/base.py` | Program lookup in the project's environments |
| `treatmind_security_engine/verification/runner.py` | Use the offline DNS test; record the system |
| `pyproject.toml`, `requirements.txt`, `requirements-interface-inventory.txt` | Written from, or pointing to, the one definition |
| `scripts/verify_package.py`, `.github/workflows/ci.yml`, `.env.example` | New modules, installation jobs, settings |
| `tests/test_platform_catalog.py`, `tests/test_platform_api.py`, `tests/test_frontend_browser.py` | Added cases. One existing check changes on purpose, see below |
| `README.md`, `CHANGELOG.md`, `docs/PLATFORM_ARCHITECTURE.md`, `docs/TOOL_STATUS_REPORT.md`, `docs/REQUIREMENTS_STATUS.md` | Documentation |

**One existing test changes on purpose.** `test_tools_that_reach_a_target_or_service_are_never_automatic`, written earlier in this branch, demands the blanket rule that
you asked to remove. It becomes a set of stricter checks: each such operation must have reviewed facts, and each rule of section 2 is tested. No
other existing test changes, and none is deleted.

**Not touched:** the legacy TreatMind project, `main`, existing virtual environments, the default registry's behavior, the scanners' scope checks.

# 7 Installer

1. Look at the system, Python, disk, memory, package manager, programs and installed packages.
2. Use only a virtual environment inside this project. An environment that the installer did not create is reused only if its Python version
   fits; otherwise a new `.venv-…` is created beside it. Nothing is deleted or downgraded.
3. Let `pip` resolve the chosen groups without installing. Conflicts are reported with the affected tools, versions, alternatives and a
   recommendation.
4. Show the plan. `--dry-run` ends here.
5. Install group by group from the lock file with hashes. Then run `pip check` and the import checks of the group.
6. Save the state after each group. A second run skips what is already right. An interrupted run continues.
7. Retry only network errors, at most twice. Other groups continue when one fails.
8. Write the reports.

**Source builds.** A source build runs the package's own setup code. It is allowed only for packages named in the manifest. When a C compiler is needed
and missing, the package is `NOT_INSTALLED` with the reason "needs a C compiler", not `INCOMPATIBLE`. A build that was tried and failed is
`INSTALLATION_FAILED`.

The installer itself contacts the Python package index, which sees the names and versions of the requested packages.

# 8 Tool status

Seven answers stay separate: package, program, configuration, service, input, proof, and permission. One summary is derived, first match wins:

`INCOMPATIBLE` · `INSTALLATION_FAILED` · `NOT_INSTALLED` · `REQUIRES_CREDENTIALS` · `REQUIRES_EXTERNAL_SERVICE` · `REQUIRES_INPUT` · `INSTALLED_BUT_NOT_CONFIGURED` ·
`NOT_VERIFIED` · `INSTALLED_AND_VERIFIED`

- `INSTALLED_AND_VERIFIED` needs a passed controlled run in the same environment.
- **Permission never changes the summary.** A tool stays available even when one of its operations needs approval.
- Reports use the ten labels from the task, separately for each system.

# 9 System changes

**None are made by this plan.** After approval, only the person running the script can make them:

| System | Proposed programs | How |
|---|---|---|
| Kali | `nmap`, `tshark`, `suricata`, `lynis`, `docker.io`, `chromium`, `chromium-driver`, `python3-venv`; for `netifaces`: a C compiler and Python headers | The script shows the exact `apt-get` command and asks. Without a yes, it continues without them |
| Windows | Nmap, Wireshark, Chrome, Docker Desktop; for `netifaces`: Microsoft C++ Build Tools | The script only lists them. It installs none |

No firewall, network or service setting is changed. No script is downloaded and run.

# 10 Verification

| Step | Where | Label it can earn |
|---|---|---|
| Unit tests for the 23 subjects of the task; `pip`, services and platforms are simulated and marked as such | Any | `IMPLEMENTED`, `TESTED` |
| Dry run, installation, second run without changes, interrupted run | CI: Ubuntu, Windows Server, Kali container | `TESTED` for exactly that system |
| `treatmind-verify` after the installation | Same | `OPERATIONALLY_VERIFIED` for exactly that system |
| Both scripts on real machines | **The owner's Windows 11 and Kali machines** | The only way to verify these two |
| Every rule and example of section 2, and every recipient in Appendix A | Tests with local stand-ins | `TESTED` |
| Complete existing test suite | Python 3.10 to 3.13 | |

# 11 Limits and risks

| Limit or risk | Handling |
|---|---|
| All compatibility data for Windows and Kali is package information. Nothing was installed there | Labeled `NOT_VERIFIED` |
| Package information was read on 23 December 2026 and changes | Lock files; the installer checks again |
| Only 64-bit Intel and AMD processors were looked up | ARM is `NOT_VERIFIED` |
| A CI runner with Windows Server is not Windows 11, and a container is not a full Kali system | Reported separately |
| More operations run by themselves than today | Rules with limits, a preview, tests for each example |
| Load is an estimate made before the run | Based on the largest possible number of addresses and ports |
| A page that is opened in a browser can run its own code against the authorized host | Shown in the preview. Other hosts stay unreachable |
| A badly built API can change data on a `GET` request | At most 5 requests without approval |
| All users share one access token | An approval names "dashboard operator", not a person |
| Tool time limits are not enforced on Windows | Shown in the preview and in the reports |
| The full set needs about 1.4 GB, plus 0.2 GB for Checkov and 0.4 GB for a browser | Checked before the installation |

# 12 Order of work after approval

1. Manifest, moved definitions, `pyproject.toml`, and the repair for Python 3.10 and 3.11.
2. Discovery, compatibility, conflicts, plan, dry run.
3. Installer, resume, reports.
4. Operation facts, rules, disclosure, approvals, dashboard.
5. Windows and Kali scripts with CI jobs.
6. Deeper availability checks and status.
7. Installation in CI, controlled tests, full test suite, final reports.

# 13 Decisions

The plan uses the proposals below unless you change them.

| # | Question | Proposal |
|---|---|---|
| 1 | From which load does a scan ask first? | More than 16 addresses or 1,600 port checks |
| 2 | May a small API test (up to 5 reading requests, no token) run by itself? | Yes |
| 3 | Consent for outside services: per assessment, or once for all? | Per assessment and recipient; standing consent is possible |
| 4 | Do searches in your own MISP, Elasticsearch and Splunk need consent? | No, but they are shown and recorded |
| 5 | Do programs that use TreatMind as a library, without the dashboard, also get the new rules by default? | No. Existing tests define their stricter default. They can switch the new rules on |

# Appendix A: What is sent to whom

| Operation | Recipient | Data sent |
|---|---|---|
| `whois.lookup_registration` | The WHOIS server for the domain ending, and servers it refers to | Domain name |
| `ipwhois.lookup_address` | Team Cymru (through DNS, else WHOIS or HTTP), then the regional address registry: ARIN, RIPE, APNIC, LACNIC or AFRINIC | IP address |
| `shodan.lookup_host` | `api.shodan.io` | IP address, your API key |
| `censys.lookup_host` | `search.censys.io` | IP address, your API ID and secret |
| `virustotal.lookup_hash` | `www.virustotal.com` | SHA-256 of the file, your API key. The file is never uploaded |
| `abuseipdb.lookup_reputation` | `api.abuseipdb.com` | IP address, your API key |
| `pip-audit.audit_dependencies` | `pypi.org` | Name and version of each listed package |
| `misp.search_attributes` | Your MISP server | IP address or domain, your API key |
| `elasticsearch.search_alerts` | Your Elasticsearch server | IP address or domain, time range, your API key |
| `splunk.search_alerts` | Your Splunk server | IP address or domain, time range, your token |
| `dns.lookup_records` | DNS server of this machine, which asks others | Host name |
| `nmap.scan_network` | The target; DNS server of this machine | Probes; addresses that answered |
| `lynis.audit_host` | Vendor DNS, `lynis-latest-version.cisofy.com` | A version query, no host data. Will be turned off |
| `docker.inspect_container` | Docker service, local by default. A remote one must be in the scope | Container name |
| AI provider, when configured | `api.anthropic.com`, or `backend.sovereigneg.com` | Objective, authorized scope (names, addresses, evidence file paths), type of target, candidate tools, internal IDs, your API key |
| The other operations on web, API, SMB and LDAP targets | The target; DNS server of this machine for names; a system proxy if set (not `aiohttp`, the browsers or `mitmproxy`) | The requests |
| All remaining operations | Nobody | Nothing |

Every service that is contacted also sees the network address of this machine.

# Appendix B: Every package

"yes" means that the package and everything it depends on can be downloaded ready-made for 64-bit Intel and AMD processors. It does not mean
that it was installed or that it works there. The last three columns come from Ubuntu 24.04 with Python 3.13 and do not count for Kali or Windows 11.
"Not asked" means that our own limit excludes that version today.

| Package | Limit | Win 3.13 | Win 3.14 | Linux 3.13 | Linux 3.14 | Installed on Ubuntu, 3.13 | Tools | Controlled run on Ubuntu |
|---|---|---|---|---|---|---|---|---|
| `aiohttp` | >=3.9 | yes | yes | yes | yes | 3.14.5 | aiohttp | all pass |
| `angr` | >=9.2 | no | no | no | no | 10.0.9 | angr | all pass |
| `anthropic` | >=2.23 | yes | yes | yes | yes | 2.25.0 | — | — |
| `argon2-cffi` | >=23.1 | yes | yes | yes | yes | 25.1.0 | argon2-cffi | all pass |
| `bcrypt` | >=4.1 | yes | yes | yes | yes | 5.0.0 | bcrypt | all pass |
| `beautifulsoup4` | >=4.12 | yes | yes | yes | yes | 4.15.0 | beautifulsoup4 | all pass |
| `capstone` | >=5.0 | yes | yes | yes | yes | 5.0.9 | capstone | all pass |
| `censys` | >=2.2 | yes | yes | yes | yes | 2.3.0 | censys | not tested: censys |
| `checkov` | >=3.0 | yes | yes | yes | yes | 3.4.15 | checkov | all pass |
| `construct` | >=2.10.68 | yes | yes | yes | yes | 2.10.70 | construct | all pass |
| `cryptography` | >=42.0 | yes | yes | yes | yes | 50.0.2 | x509-audit | all pass |
| `dnspython` | >=2.6 | yes | yes | yes | yes | 2.9.2 | dns | failed: dns |
| `dpkt` | >=1.9.8 | yes | yes | yes | yes | 1.9.8 | dpkt, capture-anomaly | all pass |
| `frida` | >=16.0 | yes | yes | yes | yes | 17.32.1 | frida | all pass |
| `httpx` | >=0.27 | yes | yes | yes | yes | 0.29.0 | httpx | all pass |
| `hypothesis` | >=6 | yes | yes | yes | yes | 6.177.3 | — | — |
| `impacket` | >=0.12 | yes | yes | yes | yes | 0.13.1 | impacket | all pass |
| `ipwhois` | >=1.3 | yes | yes | yes | yes | 1.3.0 | ipwhois | failed: ipwhois |
| `keystone-engine` | >=0.9.2 | yes | yes | yes | yes | 0.9.2 | keystone | all pass |
| `ldap3` | >=2.9 | yes | yes | yes | yes | 2.9.1 | ldap3 | all pass |
| `lief` | >=0.14 | yes | yes | yes | yes | 1.0.0 | lief | all pass |
| `mitmproxy` | >=10.2 | yes | yes | yes | yes | 12.3.2 | mitmproxy | all pass |
| `netaddr` | >=1.2 | yes | yes | yes | yes | 1.3.0 | netaddr | all pass |
| `netifaces` | >=0.11 | no | no | no | no | 0.11.0 | netifaces | all pass |
| `oletools` | >=0.60.2 | no | no | yes | yes | 0.60.2 | oletools | all pass |
| `openai` | >=1.0 | yes | yes | yes | yes | 3.75.0 | — | — |
| `passlib` | >=1.7.4 | yes | yes | yes | yes | 1.9.6 | passlib | all pass |
| `pefile` | >=2023.2.7 | yes | yes | yes | yes | 2024.8.26 | pefile | all pass |
| `pip-audit` | >=2.7 | yes | yes | yes | yes | 2.10.1 | pip-audit | all pass |
| `playwright` | >=1.42 | yes | yes | yes | yes | 1.66.1 | playwright | all pass |
| `psutil` | >=5.9 | yes | yes | yes | yes | 7.2.2 | host-monitor | all pass |
| `pwntools` | >=4.11 | yes | yes | yes | yes | 4.15.1 | pwntools | all pass |
| `pyjwt` | >=2.8 | yes | yes | yes | yes | 2.15.1 | pyjwt | all pass |
| `pyshark` | >=0.6 | yes | yes | yes | yes | 0.6 | pyshark | all pass |
| `pysigma` | >=1.0 | yes | yes | yes | yes | 2.5.0 | sigma | all pass |
| `pytest` | >=7 | yes | yes | yes | yes | 9.2.0 | — | — |
| `python-jose` | >=3.3 | yes | yes | yes | yes | 3.5.0 | python-jose | all pass |
| `python-nmap` | >=0.7.1 | no | no | no | no | 0.7.1 | nmap | all pass |
| `python-whois` | >=0.9 | yes | yes | yes | yes | 0.9.6 | whois | failed: whois |
| `pyyaml` | >=6.0 | yes | yes | yes | yes | 6.0.5 | sigma, schemathesis | all pass |
| `reportlab` | >=4.4.9 | yes | yes | yes | yes | 5.2.0 | — | — |
| `requests` | >=2.31 | yes | yes | yes | yes | 2.34.2 | requests, virustotal, abuseipdb, misp, elasticsearch, splunk | not tested: virustotal, abuseipdb, misp, elasticsearch, splunk (others pass) |
| `ropper` | >=1.13.13 | no | not asked | no | not asked | 1.13.13 | ropper | all pass |
| `scapy` | >=2.5 | yes | yes | yes | yes | 2.8.0 | scapy | all pass |
| `schemathesis` | >=4.0 | yes | yes | yes | yes | 4.36.5 | schemathesis | all pass |
| `selenium` | >=4.18 | yes | yes | yes | yes | 4.55.0 | selenium | all pass |
| `shodan` | >=1.31 | no | no | no | no | 1.31.0 | shodan | not tested: shodan |
| `tldextract` | >=5.1 | yes | yes | yes | yes | 5.4.0 | domain | all pass |
| `unicorn` | >=2.0 | yes | yes | yes | yes | 2.1.4 | unicorn | all pass |
| `volatility3` | >=2.8 | yes | yes | yes | yes | 2.28.2 | volatility3 | all pass |
| `wafw00f` | >=2.2 | yes | yes | yes | yes | 2.4.2 | wafw00f | all pass |
| `yara-python` | >=4.5 | yes | no | yes | no | 4.5.4 | yara | all pass |
| `yara-x` | >=1.0 | yes | yes | yes | yes | 1.25.0 | yara-x | all pass |
