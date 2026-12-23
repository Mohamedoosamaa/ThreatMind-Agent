# Dependency management: audit and revised plan

Revision 3, 23 December 2026. **Status: waiting for approval. Nothing is implemented. No package was installed and no setting was changed.**

Revision 2 judged operations by reading their code. For this revision, **61 of the 62 tools were run and observed** in a closed test network with no way
out. Every contact, started program and written file was recorded (section 2, Appendix C). Several statements in revision 2 turned out to be wrong:

| Revision 2 said | Measured |
|---|---|
| A page load in a browser is safe to run by itself | **Wrong.** A page's own code sent `POST`, `PUT` and `DELETE` requests, opened a WebSocket and reached another port of the same host |
| An HTTP check is one or a few ordinary requests | **Incomplete.** Three tools followed redirects to `/logout` and to `/admin/delete` on another port |
| A small API test with reading methods is safe | **Wrong.** It called `GET /users/75/delete`, because the specification lists it |
| Nmap's normal profile is light probing | **Wrong.** Version detection sent 8 web requests to one port, including a `POST` |
| Lynis only reads | **Wrong.** It ran `apt-get update` on the host |
| Frida only reads a process list | **Incomplete.** It also leaves an identity file, unpacks a helper and tries system services |
| Checkov and `pwntools` are local | **Wrong.** Both ask `pypi.org` for newer versions |
| Existing checks protect all entry points | **Wrong.** The command line and direct library use have no execution policy, only the scope check |

What held: in every test, **no host outside the authorized scope was reached** by redirects, page code, frames or WebSockets.

Contents: 1 Audit · 2 Measurements · 3 One policy for every entry point · 4 Decision rules · 5 HTTP and browsers · 6 DNS · 7 Outside services ·
8 Local tools · 9 Approval and audit · 10 Compatibility · 11 Design · 12 Files · 13 Installer and status · 14 System changes · 15 Verification ·
16 Limits · 17 Order of work · 18 Decisions · Appendix A to C

# 1 Audit

| Area | Today | Gap |
|---|---|---|
| Dependency definitions | `pyproject.toml` (14 groups), two requirement files, and import names, programs and settings in the tool catalog | Kept by hand in several places. Nothing maps a tool to its packages |
| Tool Registry | `registry/platform_catalog.py`, `registry/defaults.py`: 62 tools | No version limits, install method, input files or recipients |
| Capability Manager | `registry/capabilities.py`, `registry/availability.py`, `agent/tool_catalog.py`: seven separate status fields | Browsers, the Docker service, input files and services are not checked |
| Installation scripts, project environment | None | All of them |
| Execution policy | Applies to the dashboard and the agent only | See the next table |

**Where the policy applies today**

| Entry point | Scope check | Execution policy | Audit log |
|---|---|---|---|
| Dashboard and agent (`EngineAdapter`) | Yes | Yes, as a list: 27 tools are refused whatever they do | Yes |
| Command line (`treatmind-recon`) | Yes | **None.** `--type web` starts every web tool, both browsers and the attack-string test included | **None** |
| Library (`SecurityEngine`, `SecurityOrchestrator`) | Yes | **None** | **None** |
| Controlled tests (`treatmind-verify`, the "Test" button) | Yes | One operation at a time. **The Lynis test runs the real audit, including `apt-get update`** | Yes, with a database |

Until this plan is carried out: do not point `treatmind-recon --type web` at an application where a page's own code, or a link, can change data, and do not run the
Lynis test as administrator on a machine where package lists must not change.

**Test baseline:** 661 passed and 5 skipped on Python 3.13 with everything installed; 560 passed and 90 skipped without optional packages on 3.10 and 3.13; none failed.

# 2 Measurements

**Method.** Each tool ran its controlled test inside a private network that had only the machine itself. A stand-in DNS server answered every name and wrote it down.
System calls were recorded: connections, started programs, written files. A second test pointed each web tool at a hostile page that tries redirects, page code, forms, frames,
WebSockets and beacons.

**What this proves and what it does not.** It shows what these versions did with these inputs, on Ubuntu, as administrator. Another version, input or system can behave
differently. That is why section 5 and section 8 enforce the limits while a tool runs, instead of trusting the measurement.

**Web tools on the hostile page**

| Tool | In-scope redirect to `/logout` | Redirect to another port | Requests made by the page's code | Host outside the scope |
|---|---|---|---|---|
| `requests`, `httpx`, `aiohttp` | **Followed** | **Followed** | None, no code is run | Not reached |
| `beautifulsoup4` | Not followed | Not followed | None | Not reached |
| Selenium | **Followed** | **Followed** | **`GET`, `POST`, `PUT`, `DELETE`, WebSocket, another port** | Not reached |
| Playwright | **Followed** | **Followed** | **The same** | Not reached |
| WAFW00F | Not followed | Not tested | None; the tool itself sends attack strings | Not reached |
| Schemathesis | Not tested | Not tested | None; the tool calls every listed path | Not reached |
| Playwright with a trial request gate, document only | **Blocked** | **Blocked** | **All blocked: exactly one `GET` was sent** | Not reached |
| Playwright with the gate, page code allowed | Blocked | Blocked | Reading requests to the same address were sent, all others blocked | Not reached |

The scope check compares host names only. **Another port on the same host counts as in scope today**, which the authorization may not have meant.

# 3 One policy for every entry point

The policy moves from the agent's adapter into the engine, so that the dashboard, the agent, the command line and the library all pass the same check.

```
Dashboard ─┐
Agent ─────┤
CLI ───────┼─> SecurityEngine / SecurityOrchestrator ─> operation policy ─> run-time guard ─> tool
Library ───┤                                              |                     |
Verify ────┘                                              └──── audit log <─────┘
```

| Entry point | How a person approves | Without an answer |
|---|---|---|
| Dashboard | Preview page, then approval for each operation | The operation is left out and named in the result |
| CLI | Shows the same preview and asks in the terminal. For scripts: `--approve OPERATION` and `--consent RECIPIENT`, each naming one thing. There is no "approve all" | Left out; the exit code reports incomplete coverage |
| Library | The program passes approvals, or a function that is asked | Left out and reported in the result |
| Agent, AI provider | Cannot approve anything | Left out |
| `treatmind-verify` | The same rules for its own test targets | Skipped with the reason |

**No blanket restrictions in library mode.** The supported library entry points, `SecurityEngine` and a new `create_runtime()`, use the operation rules, and all 62 tools are available.

One stricter default stays on purpose: a program that assembles `PolicyEngine`, `DeterministicPlanner` or `EngineAdapter` by hand and names no policy still gets the present short list of
read-only operations. Five existing tests define this. It blocks nobody, because naming the new policy takes one argument.

A program that runs TreatMind inside its own process can always bypass a library. The plan protects every supported entry point; it cannot protect against the host program.

# 4 Decision rules

For each step the policy looks at what the operation will do this time: target, scope, settings in use, and contacts. The answer is **run**, **ask** or **refuse**. A tool's
name is never the reason.

**The principle:** an operation runs by itself only if its complete behavior can be written down beforehand **and** TreatMind can enforce that description while it runs.
Being "local", "read-only" or "only a `GET`" is not enough.

| # | Rule | Answer |
|---|---|---|
| 1 | Target outside the scope, unknown or prohibited operation, or a requirement is missing | Refuse |
| 2 | May change data on the target | Ask, and the existing opt-in for an isolated test environment is needed too |
| 3 | Signs in to the target, or uses a token | Ask |
| 4 | Sends attack-like input | Ask |
| 5 | Runs code from the target, follows addresses that the target chooses, or calls paths that the person did not enter | Ask |
| 6 | Changes this machine, needs administrator rights, reads more of this machine than the chosen target, or listens to network traffic | Ask |
| 7 | More than 16 addresses or 1,600 port checks | Ask |
| 8 | Sends data to an outside service or an outside DNS server | Consent for that recipient |
| 9 | The behavior was not measured, or cannot be enforced on this system | Ask |
| 10 | Everything else | Run, inside the guard |

With default settings: 45 tools have an operation that can run by itself, 11 need consent because they send data out, and 6 always ask because of what they do
(Selenium, WAFW00F, Schemathesis, Frida, Lynis, Docker). On Windows more operations ask at first, because of rule 9.

**The run-time guard.** Before the start, the policy writes down the allowed behavior: addresses, ports, methods, number of requests, page code yes or no, contacts, programs. The
guard enforces it. If a tool tries anything else, the attempt is blocked, the step fails with "left its authorized behavior", and the event is recorded. An approval widens
the description only for the named point.

# 5 HTTP and browsers

**A `GET` is not assumed to be harmless.** A server can change data on any request, and nobody can prove from outside that it does not. What can be proven is *which* requests are
sent. So the rule is about that.

**Runs by itself: "one document".** All of these must hold, and the guard enforces them:

- The exact address that the person entered: same scheme, host, port and path. It was shown in the preview, with the number of requests.
- `HEAD` and `GET` only, at most two requests for each tool.
- No query string in the address, no sign-in, no token, no cookies.
- **No redirect is followed**, not even inside the scope. The destination is reported as a finding.
- No page code, no images, frames, forms or other files of the page.

**Everything else asks**, and the approval names it:

| Request | What the approval says |
|---|---|
| Address with a query string | "The address contains parameters: …" |
| Follow redirects | "Up to 5 redirects, only to `https://app.example.test:443`". Never to another host or port |
| Page with its own code, in Playwright | "The page's code will run. Only reading requests to the same address are let through. `POST`, `PUT`, `PATCH`, `DELETE`, WebSockets and other ports stay blocked." |
| The same with changing requests | A second, separate approval. It needs the isolated test environment as well |
| Selenium | Asks always. No gate was proven for it yet. If a gate passes the same hostile page test, it follows Playwright's rules |
| API test (Schemathesis) | Two steps: read the specification (one document), then approve **the exact list of methods and paths**. A path such as `/users/{id}/delete` is shown even for `GET` |
| WAFW00F | "Sends script, SQL and path traversal strings" |

**Scope gets stricter.** An entry without a port covers the port of the entered address only. Another port must be listed, for example `app.example.test:8443`. If an existing test
depends on the wider meaning, the work stops at that point and you decide.

**Name changes during a run.** A host name is looked up once, and the guard keeps that address for the whole step, so that a name cannot point elsewhere halfway.

# 6 DNS

A DNS query tells its server which host someone is interested in. It is treated as a possible disclosure, not as a local step.

**Who receives it.** Before the start, TreatMind reads the DNS settings of the machine and shows the servers:

| Resolver found | Treated as |
|---|---|
| Address on this machine, with a known forwarder (for example `systemd-resolved`) | The forwarder is shown and judged |
| Public address | **Outside service**: consent needed |
| Private address, such as a router | Unknown forwarder, therefore **outside service** unless the owner marks it as their own |
| Marked by the owner as their own | Runs, is shown and recorded |
| Cannot be read | Consent needed |

**What the preview shows:** "DNS server 203.0.113.53 will receive: `app.example.test`". The list contains names of targets, names of services such as `api.shodan.io`, and addresses that are sent
as names.

**Fewer queries**

- No lookup when the target is an address, `localhost`, or in the machine's hosts file.
- One lookup for each name and assessment. All tools share the result.
- **Reverse lookups are off.** Nmap gets `-n`; the measurement showed that this stops them. Turning them on is a setting that needs consent and lists the addresses.
- The browsers' own encrypted DNS is switched off, so that they cannot use another server silently. This still has to be tested.
- `ipwhois` puts the address into a DNS name for Team Cymru, so the DNS server sees it as well. The preview says so.

If consent is refused, operations that need the name are left out. The person can enter the address instead.

TreatMind cannot see where a DNS server forwards a query. The preview says this.

# 7 Outside services

| Label | Meaning | Default |
|---|---|---|
| No network | Started without network access | Runs |
| This machine | Reads information about this machine | Section 8 |
| Target | Traffic to the authorized target | Sections 4 and 5 |
| Own service | A server that the owner has **marked as their own** | Runs, is shown and recorded |
| Outside service | Everything else | **Consent for each recipient and assessment** |

Two changes from revision 2: DNS servers follow these rules, and **MISP, Elasticsearch and Splunk count as outside services until the owner marks them as their own**, because such an address
can belong to a cloud provider. A saved API key is not consent. Standing consent for one recipient is possible.

A **system proxy** is a recipient too. `requests`, `httpx`, `beautifulsoup4`, WAFW00F, the API test and the service lookups use one if it is set. The preview names it, and it needs consent
unless it is marked as the owner's own.

An **AI provider** receives the objective and the authorized scope, including names, addresses and file paths. Without consent, the built-in rules make the plan.

Appendix A lists every recipient and what it receives.

# 8 Local tools

"Local" is not a safety class. The measurement splits these tools into three groups.

**Work on one given file: 34 tools run by themselves, without network**

They read the file that the person chose. No contact was seen, and nothing lasting was written except small caches. On Linux the guard starts them **without any network access**, in a separate
process with a time limit. A trial showed that this works for a normal user without administrator rights. Two of them need a change first:

| Tool | Finding | Change |
|---|---|---|
| `pwntools` | Asks `pypi.org` once a week | Set its own switch to "never". Measured: no contact afterwards |
| Checkov | Asks `pypi.org` at the start | Start without network. If it then fails or stays silent about errors, it needs consent instead |

These tools read files that may be hostile. The separate process and the time limit are therefore part of the rule: **where they are not available, as on Windows today, these operations ask.**

A memory image can contain passwords. Volatility runs only on the file that the person chose, and its output is cleaned before it is stored, as today.

**Read this machine**

| Tool | Reads | Answer |
|---|---|---|
| Host monitor, interface inventory | Processes, open ports, network addresses | Runs when the chosen target **is** this machine or interface |
| Docker inspection | Container settings and service details through the Docker service, which has wide rights | Asks. It could not be measured, because the test network had no Docker service |
| **Frida** | **All** processes, although its target is a single file. Leaves an identity file in the home folder, unpacks a helper, tries the message bus and the USB service | Asks |
| Packet capture with Scapy on a live interface | Traffic of other people and programs | Asks |

**Change this machine**

| Tool | Finding | Answer |
|---|---|---|
| **Lynis** | As administrator it ran `apt-get update`, contacted the package servers, took the package database lock, and wrote to `/var/lib/apt`, `/var/run` and `/var/log`. The recording slowed it down so much that it was stopped after 170 seconds, so there may be more | Asks. The plan switches off the package test and the version check. A trial without them made no outside contact, but it ran into the time limit of the measurement and has to be repeated in full. The approval says that the audit starts thousands of small programs with the rights of the current user |

The comment in the code, "Nothing on the host is changed", is wrong and will be corrected.

# 9 Approval and audit

1. The preview lists what will run, what asks and why, which requests will be sent, and who receives what.
2. The person approves single operations and recipients. The rest runs without the others.
3. An approval is made by the server or the program that the person uses. It is bound to the assessment, target, scope, operation **and exact settings**, expires after 15 minutes if unused, and works
   once. If anything changes, it is void.
4. The planner, an AI provider and text from a target cannot create, change or answer one.
5. Every preview, approval, refusal, consent, blocked attempt and run is recorded.

| Entry point | Audit log |
|---|---|
| Dashboard | The existing event log |
| CLI | The same kind of event log in `data/treatmind-audit.db`; another place with `--audit-database`. If it cannot be written, operations that need approval do not run |
| Library | The program names a log. Without one, the decisions are in the result object and in Python's standard logging |

`--enable-operation` stays as a standing approval by the person who starts the server. It covers one operation, is recorded, and never overrides rule 1.

# 10 Compatibility

**Five levels, never mixed**

| Level | Question |
|---|---|
| R: resolution | Does the package index offer a version, with everything it needs, for this system and Python? |
| B: source build | Where no ready-made package exists: was it built here, and did it need a compiler? |
| I: installation | Was it installed on this system? |
| V: verification | Did the tool pass a controlled run on this system? |
| M: measured behavior | Was its behavior recorded on this system? |

**What exists for each system**

| System | R | B | I | V | M |
|---|---|---|---|---|---|
| Ubuntu 24.04, Python 3.13 | Yes | Yes, for the five packages that need it | Yes | 51 tools | 60 tools |
| Ubuntu 24.04, Python 3.12, Checkov only | Yes | Not needed | Yes | Checkov | Checkov |
| Ubuntu on GitHub, 3.13 | Yes | Yes | Yes | Test suite only | No |
| Ubuntu, 3.10 to 3.12, full set | Yes (3.12); see conflict below | No | No | `NOT_VERIFIED` | No |
| **Windows 11** | Index only | **No** | **No** | **`NOT_VERIFIED`, every tool** | **No** |
| **Kali Linux** | Index only, general Linux | **No** | **No** | **`NOT_VERIFIED`, every tool** | **No** |

A result counts only for the system and Python version where it was made. Ubuntu results say nothing certain about Kali, and results from Windows Server will say nothing certain about Windows 11.

**A correction:** earlier reports said that all 52 proven tools ran on Python 3.13. Checkov ran in its own environment on Python **3.12**. So 51 are proven on 3.13. Checkov on 3.13 is resolved, but
neither installed nor verified.

## Python 3.13 stays the proposed baseline

Everything except the Checkov conflict resolves together on 3.13, for Windows and Linux, and 51 tools passed there on Ubuntu. It becomes the baseline of a system only after the installation and
the controlled runs passed on that system.

## Packages without a ready-made package

| Package | R | B on Ubuntu, 3.13 | Conclusion |
|---|---|---|---|
| `python-nmap`, `shodan`, `mulpyplexer` (for `angr`), `filebytes` (for `ropper`) | Source only, on every version | Built, plain Python | Not incompatible. Windows and Kali: `NOT_VERIFIED` |
| `netifaces` | Source only | Built **with a C compiler** | Not incompatible. Needs a compiler everywhere. Windows and Kali: `NOT_VERIFIED` |
| `win-unicode-console` (for `oletools`, Windows only) | Source from 2016 | Not needed on Linux, not tried | Windows: `NOT_VERIFIED` |
| `yara-python` on 3.14 | Ready-made up to 3.13; source for 3.14 | Not tried on 3.14 | 3.14: `NOT_VERIFIED`. `yara-x` is ready-made |
| `ropper` on 3.14 | Our own limit excludes it | Not tried on 3.14. An older note reports a failed build on Windows with 3.14.5, without a log | 3.14: `NOT_VERIFIED`. The limit stays until a test decides |

`INCOMPATIBLE` is used only when the publisher excludes a version, or when a build was tried and failed and its log exists.

## Version conflicts

**`mitmproxy` on Python 3.10 and 3.11.** Version 11.1 and later requires Python 3.12, and older versions clash with `pysigma` and `anthropic`. Without `mitmproxy` the other packages resolve; the source-only ones
were left out of that check. It will be offered from Python 3.12. This also repairs `pip install ".[all]"`, which cannot work on 3.10 and 3.11 today.

**Checkov with `pysigma`.** Checkov 3.4.15 needs `packaging` below 24, and `pysigma` 2.5.0 needs 26.4 or later. One environment holds only one version.

| Option | Result |
|---|---|
| Both current, together | Impossible |
| Older `pysigma` | Newest that fits: 0.11.8 from June 2024, below the 1.0 that our Sigma tool is written for |
| Older Checkov | Newest that the resolver found: 3.1.47 from December 2023 next to `pysigma`, 3.0.34 from November 2023 next to the full set |
| Ignore the limit | Rejected. The publisher excludes it |
| **Checkov in its own environment** | **Proposed.** Checkov is already started as a separate program, and this is how it was verified. `pysigma` is its only conflict |

The installer checks each time whether the conflict still exists and uses one environment when it does not.

## Windows 11

| Topic | State |
|---|---|
| R | 47 of 53 packages are ready-made for 3.13. Source only, themselves or a dependency: `angr`, `netifaces`, `oletools`, `python-nmap`, `ropper`, `shodan` |
| B, I, V, M | Nothing was done. `NOT_VERIFIED` |
| Programs | Nmap, Wireshark, Chrome with ChromeDriver, Docker Desktop: not checked |
| Not offered by TreatMind on Windows | Suricata, Lynis, `mitmproxy`, `pwntools`. This is a limit in our own code |
| Separate process with time limit, start without network | Not available. By rule 9 and section 8, file tools ask on Windows until this exists |
| Earlier project reports | Mention Python 3.14.5, before most current tools existed. Not used as evidence |

## Kali Linux

| Topic | State |
|---|---|
| R | 48 of 53 packages are ready-made for 3.13 on general Linux. Source only: `angr` (dependency), `netifaces`, `python-nmap`, `ropper` (dependency), `shodan` |
| B, I, V, M | Nothing was done on Kali. `NOT_VERIFIED` |
| Programs | Nmap, TShark, Suricata, Lynis, Docker, Chromium: expected in its package source, not checked |
| System Python, `venv`, start without network as a normal user | Must be read on the machine |

# 11 Design

```
registry/platform_catalog.py, defaults.py     Tool Registry: tools, teams, operations, reviewed behavior   (stays the owner)
        |  refers to
registry/dependency_manifest.py               the one place for packages, versions, programs, services, credentials, input files
        |
dependencies/                                 discover, check, plan, install, verify, report
registry/availability.py, agent/tool_catalog.py     Capability Manager: reads the manifest and the results
policy/operation_risk.py, approvals.py, audit.py    rules, approvals, record
core/run_guard.py, name_resolution.py               enforcement while a tool runs
```

- **One manifest.** Import names, programs, settings and credentials move out of the catalog into the manifest. They are not copied. A test proves that the tool definitions stay identical.
- **No second registry.** The installer and the policy ask the existing one.
- **`pyproject.toml`** needs version limits, because `pip` reads them there. That part is written from the manifest, and a test fails if it differs.
- **`requirements*.txt`** hold one line each, pointing to a group. No versions.

| Group | Contents |
|---|---|
| `core` | No packages |
| `red_team` | Existing groups `recon`, `network`, `web`, `api`, `infrastructure`, `auth`, `binary`; also the tools that both teams use |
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

The existing group names keep working. A TAXII client, PyMISP, the Splunk and Elasticsearch clients and cloud SDKs are not added, because no registered tool uses them.

# 12 Files

Paths that begin with `registry/`, `policy/`, `core/`, `agent/`, `scanners/`, `targets/`, `events/`, `verification/`, `dependencies/`, `engine.py`, `cli.py` or `__init__.py` are inside
`treatmind_security_engine/`. All others are at the top of the repository.

**Create**

| File | Purpose |
|---|---|
| `registry/dependency_manifest.py` | Manifest and its validation |
| `dependencies/__init__.py`, `environment.py`, `compatibility.py`, `planner.py`, `installer.py`, `verification.py`, `report.py` | The installer's parts |
| `policy/operation_risk.py` | Rules of section 4 |
| `policy/approvals.py` | Approvals and consents |
| `policy/audit.py` | One interface for the audit log of each entry point |
| `core/run_guard.py` | Allowed behavior and its enforcement: requests, redirects, page code, start without network |
| `core/name_resolution.py` | Finds the DNS server, one lookup per name, fixed address |
| `tools/install_dependencies.py`, `tools/setup_kali.sh`, `tools/setup_windows.ps1` | Command line and platform scripts |
| `requirements-core.txt`, `requirements-red-team.txt`, `requirements-blue-team.txt`, `requirements-dashboard.txt`, `requirements-dev.txt` | One line each |
| `requirements/locks/linux-py313.txt`, `windows-py313.txt`, `checkov-linux-py313.txt`, `checkov-windows-py313.txt` | Exact versions with hashes, generated |
| `scripts/measure_operations.py` | Repeats the measurement of section 2 on Linux |
| `docs/OPERATION_BEHAVIOR.md` | Results of the measurement, generated |
| `docs/INSTALLATION_REPORT.md`, `reports/dependency_status.json` | Generated; `reports/` is not kept in git |
| `tests/test_dependency_manifest.py`, `test_dependency_environment.py`, `test_dependency_compatibility.py`, `test_dependency_installer.py`, `test_dependency_report.py`, `test_setup_scripts.py` | Installation |
| `tests/test_operation_risk.py`, `test_approvals.py`, `test_external_disclosure.py`, `test_name_resolution.py`, `test_policy_entry_points.py`, `test_run_guard.py`, `test_hostile_page.py` | Policy. The last one is the hostile page of section 2, in a real browser |

**Modify**

| File | Change |
|---|---|
| `core/orchestrator.py`, `engine.py`, `core/isolation.py` | Policy and guard for every entry point; start without network |
| `cli.py` | Preview, questions, `--approve`, `--consent`, `--audit-database` |
| `__init__.py`, `core/__init__.py`, `registry/__init__.py`, `policy/__init__.py` | `create_runtime()` and exports |
| `policy/engine.py`, `policy/models.py` | Use the rules; return `REQUIRE_AUTHORIZATION`; accept approvals. The explicit list keeps working |
| `registry/platform_catalog.py`, `registry/defaults.py` | Refer to the manifest; add the reviewed behavior of each operation |
| `registry/availability.py`, `agent/tool_catalog.py` | Checks for browser, Docker service, input, services; status summary; label |
| `targets/base_target.py` | Port as part of the scope for web and API targets |
| `scanners/web.py` | "One document", no automatic redirects, request gate for Playwright |
| `scanners/api.py` | List methods and paths first, then only the approved ones |
| `scanners/network.py` | Nmap with `-n`; a profile without version detection for automatic runs |
| `scanners/binary.py` | Switch off the update check of `pwntools` |
| `scanners/blue_team/posture.py`, `scanners/blue_team/base.py` | Lynis without package test and version check, corrected comment; Checkov without network and from its own environment |
| `scanners/reconnaissance.py` | Name lookups through the shared lookup |
| `agent/engine_adapter.py`, `planner.py`, `fallback.py`, `provider_planner.py`, `runtime.py` | "Ask" as an answer; consent before an AI provider is used |
| `agent/dashboard_control.py`, `platform_api.py`, `platform_service.py`, `platform_store.py`, `web_dashboard.py` | Preview, approvals, status |
| `agent/frontend/pages-assessments.js`, `pages-tools.js`, `pages-events.js`, `pages-overview.js`, `core.js`, `styles.css` | The same for the pages |
| `events/models.py` | Events for approval, consent, disclosure and blocked attempts |
| `verification/runner.py`, `verification/__main__.py` | Same rules; offline DNS test; system in the record |
| `pyproject.toml`, `requirements.txt`, `requirements-interface-inventory.txt` | From the one definition |
| `scripts/verify_package.py`, `.github/workflows/ci.yml`, `.env.example` | New modules, installation jobs, settings |
| `README.md`, `CHANGELOG.md`, `docs/PLATFORM_ARCHITECTURE.md`, `docs/TOOL_STATUS_REPORT.md`, `docs/REQUIREMENTS_STATUS.md` | Documentation |

**Existing tests.** None is deleted, and no expected result is changed. The test that revision 2 wanted to change stays as it is.

A trial in a scratch copy recorded which tests reach a real tool that would ask or need consent. With the policy in the engine there are three, and all call `SecurityOrchestrator` directly:
`test_api.py::test_local_openapi_json_execution_through_orchestrator`, `test_reconnaissance.py::test_dns_real_adapter_call_and_orchestrator` and `test_web.py::test_plugin_registration_and_orchestration`. Their **preparation** would get an
explicit approval; what they check stays the same. Six more tests use scanners made up for the test. They must be declared in their preparation, because unknown operations are refused. See decision 5.

**Not touched:** the legacy TreatMind project, `main`, existing virtual environments, the three outdated files, the license question.

# 13 Installer and status

1. Look at the system, Python, disk, memory, package manager, programs and installed packages.
2. Use only a virtual environment inside this project. One that the installer did not create is reused only if its Python version fits; otherwise a new `.venv-…` is made beside it. Nothing is deleted or downgraded.
3. Resolve all chosen groups without installing. Report conflicts with affected tools, versions, alternatives and a recommendation.
4. Show the plan. `--dry-run` ends here.
5. Install group by group from the lock file with hashes. Then check the group.
6. Save the state after each group. A second run skips what is right; an interrupted run continues.
7. Retry only network errors, at most twice. Other groups go on when one fails.
8. Write the reports.

A source build runs the package's own setup code. It is allowed only for packages named in the manifest. Without a needed compiler the package is `NOT_INSTALLED`, reason "needs a C compiler". A failed build is
`INSTALLATION_FAILED` and its log is kept.

Seven answers stay separate for each tool: package, program, configuration, service, input, proof, permission. One summary is derived, first match wins:
`INCOMPATIBLE` · `INSTALLATION_FAILED` · `NOT_INSTALLED` · `REQUIRES_CREDENTIALS` · `REQUIRES_EXTERNAL_SERVICE` · `REQUIRES_INPUT` · `INSTALLED_BUT_NOT_CONFIGURED` · `NOT_VERIFIED` · `INSTALLED_AND_VERIFIED`. Permission never
changes the summary. Reports use the ten labels of the task, separately for each system.

# 14 System changes

**None are made by this plan.** After approval, only the person who runs a script can make them.

| System | Proposed programs | How |
|---|---|---|
| Kali | `nmap`, `tshark`, `suricata`, `lynis`, `docker.io`, `chromium`, `chromium-driver`, `python3-venv`; for `netifaces` a C compiler and Python headers | The script shows the exact command and asks. Without a yes it continues without them |
| Windows | Nmap, Wireshark, Chrome, Docker Desktop; for `netifaces` the Microsoft C++ Build Tools | The script only lists them |

No firewall, network, DNS or service setting is changed. No script is downloaded and run.

# 15 Verification

| Step | Where | Label it can earn |
|---|---|---|
| Unit tests for the 23 subjects of the task and for every rule; simulated parts are marked | Any | `IMPLEMENTED`, `TESTED` |
| Hostile page test for every web tool, with the guard on and off | Real browser, this machine only | `TESTED` |
| The same request through dashboard, CLI and library gets the same answer | Any | `TESTED` |
| Measurement of all operations, repeated after every version change in the lock file. An operation with a new contact, program or lasting file asks until it is reviewed | Linux in CI | Behavior recorded for that system |
| Dry run, installation, second run, interrupted run | CI: Ubuntu, Windows Server, Kali container | `TESTED` for exactly that system |
| `treatmind-verify` | Same | `OPERATIONALLY_VERIFIED` for exactly that system |
| Both scripts and `treatmind-verify` on real machines | **Your Windows 11 and Kali machines** | The only way out of `NOT_VERIFIED` for these two |
| Complete existing test suite | Python 3.10 to 3.13 | |

# 16 Limits

- A server can change data on any request, even on the one document that the person entered. The preview shows the request; the effect cannot be proven.
- The measurement covers the versions, inputs and rights that were used. The guard and the repeated measurement reduce this gap but do not close it.
- The guard controls Python libraries, Playwright and programs started without network. A program that needs the network, such as Nmap, is limited by its arguments, not by a gate.
- Where a DNS server forwards queries cannot be seen.
- Everything about Windows 11 and Kali is package information. Only 64-bit Intel and AMD processors were looked up.
- Windows has no separate process with a time limit and no start without network yet. More operations ask there.
- The CLI will behave differently: scripts that start network or web tools need `--approve` or `--consent`. This is a breaking change and will be in the changelog.
- One shared access token means that an approval names "dashboard operator", not a person.
- The full set needs about 1.4 GB, plus 0.2 GB for Checkov and 0.4 GB for a browser.

# 17 Order of work after approval

1. Policy in the engine, rules, approvals, audit log, one answer for all entry points.
2. Guard: one document, redirects, page code, start without network. Hostile page test.
3. DNS, outside services, consent. Lynis, Checkov and `pwntools` fixes.
4. Manifest, moved definitions, `pyproject.toml`, repair for Python 3.10 and 3.11.
5. Discovery, conflicts, dry run, installer, resume, reports.
6. Windows and Kali scripts with CI jobs.
7. Dashboard pages, deeper availability checks, status.
8. Installation in CI, measurement, controlled tests, full test suite, final reports.

The safety work comes first, because the CLI has the largest gap today.

# 18 Decisions

| # | Question | Proposal |
|---|---|---|
| 1 | May "one document" requests run by themselves, or should every request to a target ask? | Run, within the strict limits of section 5 |
| 2 | From which size does a port scan ask? | More than 16 addresses or 1,600 port checks. Version detection asks always |
| 3 | Is a DNS server on a private address, such as a router, an outside service? | Yes, until you mark it as your own |
| 4 | May file tools run by themselves on Windows before a separate process with a time limit exists there? | No, they ask |
| 5 | Should `SecurityOrchestrator`, the lowest entry point, enforce the policy too? Three tests then get an approval in their preparation, and six declare their made-up scanners. All checks stay the same | Yes. Otherwise a way around the policy remains |
| 6 | Should `PolicyEngine` and its companions, when assembled by hand without a policy, keep the short list that five tests define? | Yes |

# Appendix A: What is sent to whom

Every lookup by name also sends that name to the DNS server of this machine (section 6). Every contacted service sees the network address of this machine.

| Operation | Recipient | Data sent |
|---|---|---|
| `whois.lookup_registration` | First `whois.iana.org`, then the server for the domain ending, unencrypted | Domain name |
| `ipwhois.lookup_address` | Team Cymru through DNS and `whois.cymru.com`, `whois.arin.net`, then the regional registry: ARIN, RIPE, APNIC, LACNIC or AFRINIC | IP address |
| `shodan.lookup_host` | `api.shodan.io` | IP address, your API key |
| `censys.lookup_host` | `search.censys.io` | IP address, your API ID and secret |
| `virustotal.lookup_hash` | `www.virustotal.com` | SHA-256 of the file, your API key. The file is never uploaded |
| `abuseipdb.lookup_reputation` | `api.abuseipdb.com` | IP address, your API key |
| `pip-audit.audit_dependencies` | `pypi.org` | Name and version of each listed package |
| `misp.search_attributes` | The configured MISP server | IP address or domain, your API key |
| `elasticsearch.search_alerts` | The configured Elasticsearch server | IP address or domain, time range, your API key |
| `splunk.search_alerts` | The configured Splunk server | IP address or domain, time range, your token |
| `dns.lookup_records` | DNS server of this machine | Host name, 6 queries |
| `nmap.scan_network` | The target; today also the DNS server | Probes; addresses for reverse lookups. The lookups will be off |
| `checkov.scan_configuration` | `pypi.org` | A version query. Will be cut off |
| `pwntools.review_hardening` | `pypi.org`, weekly | A version query. Will be switched off |
| `lynis.audit_host` | Package servers of the system; vendor DNS `lynis-latest-version.cisofy.com` when a DNS tool is installed | Requests for package lists; a version query. Both will be switched off |
| `docker.inspect_container` | Docker service, local by default. A remote one must be in the scope | Container name |
| AI provider, when configured | `api.anthropic.com` or `backend.sovereigneg.com` | Objective, authorized scope (names, addresses, file paths), type of target, candidate tools, internal IDs, your API key |
| Web, API, SMB and LDAP operations | The target; a system proxy if set | The requests |
| Installer | `pypi.org` and its file server | Names and versions of the packages |
| All other operations | Nobody | Nothing |

# Appendix B: Every package

R: "yes" means that the package and everything it needs are offered ready-made for 64-bit Intel and AMD processors. "Not asked" means that our own limit excludes that version. B, I and V are from Ubuntu 24.04 with
Python 3.13 unless noted. **For Windows 11 and Kali, B, I and V are `NOT_VERIFIED` for every package.**

| Package | Limit | R: Windows 3.13 | R: Windows 3.14 | R: Linux 3.13 | R: Linux 3.14 | B: built on Ubuntu | I: installed on Ubuntu | Tools | V: run on Ubuntu |
|---|---|---|---|---|---|---|---|---|---|
| `aiohttp` | >=3.9 | yes | yes | yes | yes | not needed | 3.14.5 | aiohttp | all pass |
| `angr` | >=9.2 | no | no | no | no | its helper, plain Python | 10.0.9 | angr | all pass |
| `anthropic` | >=2.23 | yes | yes | yes | yes | not needed | 2.25.0 | — | — |
| `argon2-cffi` | >=23.1 | yes | yes | yes | yes | not needed | 25.1.0 | argon2-cffi | all pass |
| `bcrypt` | >=4.1 | yes | yes | yes | yes | not needed | 5.0.0 | bcrypt | all pass |
| `beautifulsoup4` | >=4.12 | yes | yes | yes | yes | not needed | 4.15.0 | beautifulsoup4 | all pass |
| `capstone` | >=5.0 | yes | yes | yes | yes | not needed | 5.0.9 | capstone | all pass |
| `censys` | >=2.2 | yes | yes | yes | yes | not needed | 2.3.0 | censys | not tested: censys |
| `checkov` | >=3.0 | yes | yes | yes | yes | not needed | 3.4.15 (Python 3.12) | checkov | all pass |
| `construct` | >=2.10.68 | yes | yes | yes | yes | not needed | 2.10.70 | construct | all pass |
| `cryptography` | >=42.0 | yes | yes | yes | yes | not needed | 50.0.2 | x509-audit | all pass |
| `dnspython` | >=2.6 | yes | yes | yes | yes | not needed | 2.9.2 | dns | failed: dns |
| `dpkt` | >=1.9.8 | yes | yes | yes | yes | not needed | 1.9.8 | dpkt, capture-anomaly | all pass |
| `frida` | >=16.0 | yes | yes | yes | yes | not needed | 17.32.1 | frida | all pass |
| `httpx` | >=0.27 | yes | yes | yes | yes | not needed | 0.29.0 | httpx | all pass |
| `hypothesis` | >=6 | yes | yes | yes | yes | not needed | 6.177.3 | — | — |
| `impacket` | >=0.12 | yes | yes | yes | yes | not needed | 0.13.1 | impacket | all pass |
| `ipwhois` | >=1.3 | yes | yes | yes | yes | not needed | 1.3.0 | ipwhois | failed: ipwhois |
| `keystone-engine` | >=0.9.2 | yes | yes | yes | yes | not needed | 0.9.2 | keystone | all pass |
| `ldap3` | >=2.9 | yes | yes | yes | yes | not needed | 2.9.1 | ldap3 | all pass |
| `lief` | >=0.14 | yes | yes | yes | yes | not needed | 1.0.0 | lief | all pass |
| `mitmproxy` | >=10.2 | yes | yes | yes | yes | not needed | 12.3.2 | mitmproxy | all pass |
| `netaddr` | >=1.2 | yes | yes | yes | yes | not needed | 1.3.0 | netaddr | all pass |
| `netifaces` | >=0.11 | no | no | no | no | yes, with a C compiler | 0.11.0 | netifaces | all pass |
| `oletools` | >=0.60.2 | no | no | yes | yes | not needed | 0.60.2 | oletools | all pass |
| `openai` | >=1.0 | yes | yes | yes | yes | not needed | 3.75.0 | — | — |
| `passlib` | >=1.7.4 | yes | yes | yes | yes | not needed | 1.9.6 | passlib | all pass |
| `pefile` | >=2023.2.7 | yes | yes | yes | yes | not needed | 2024.8.26 | pefile | all pass |
| `pip-audit` | >=2.7 | yes | yes | yes | yes | not needed | 2.10.1 | pip-audit | all pass |
| `playwright` | >=1.42 | yes | yes | yes | yes | not needed | 1.66.1 | playwright | all pass |
| `psutil` | >=5.9 | yes | yes | yes | yes | not needed | 7.2.2 | host-monitor | all pass |
| `pwntools` | >=4.11 | yes | yes | yes | yes | not needed | 4.15.1 | pwntools | all pass |
| `pyjwt` | >=2.8 | yes | yes | yes | yes | not needed | 2.15.1 | pyjwt | all pass |
| `pyshark` | >=0.6 | yes | yes | yes | yes | not needed | 0.6 | pyshark | all pass |
| `pysigma` | >=1.0 | yes | yes | yes | yes | not needed | 2.5.0 | sigma | all pass |
| `pytest` | >=7 | yes | yes | yes | yes | not needed | 9.2.0 | — | — |
| `python-jose` | >=3.3 | yes | yes | yes | yes | not needed | 3.5.0 | python-jose | all pass |
| `python-nmap` | >=0.7.1 | no | no | no | no | yes, plain Python | 0.7.1 | nmap | all pass |
| `python-whois` | >=0.9 | yes | yes | yes | yes | not needed | 0.9.6 | whois | failed: whois |
| `pyyaml` | >=6.0 | yes | yes | yes | yes | not needed | 6.0.5 | sigma, schemathesis | all pass |
| `reportlab` | >=4.4.9 | yes | yes | yes | yes | not needed | 5.2.0 | — | — |
| `requests` | >=2.31 | yes | yes | yes | yes | not needed | 2.34.2 | requests, virustotal, abuseipdb, misp, elasticsearch, splunk | not tested: virustotal, abuseipdb, misp, elasticsearch, splunk (others pass) |
| `ropper` | >=1.13.13 | no | not asked | no | not asked | its helper, plain Python | 1.13.13 | ropper | all pass |
| `scapy` | >=2.5 | yes | yes | yes | yes | not needed | 2.8.0 | scapy | all pass |
| `schemathesis` | >=4.0 | yes | yes | yes | yes | not needed | 4.36.5 | schemathesis | all pass |
| `selenium` | >=4.18 | yes | yes | yes | yes | not needed | 4.55.0 | selenium | all pass |
| `shodan` | >=1.31 | no | no | no | no | yes, plain Python | 1.31.0 | shodan | not tested: shodan |
| `tldextract` | >=5.1 | yes | yes | yes | yes | not needed | 5.4.0 | domain | all pass |
| `unicorn` | >=2.0 | yes | yes | yes | yes | not needed | 2.1.4 | unicorn | all pass |
| `volatility3` | >=2.8 | yes | yes | yes | yes | not needed | 2.28.2 | volatility3 | all pass |
| `wafw00f` | >=2.2 | yes | yes | yes | yes | not needed | 2.4.2 | wafw00f | all pass |
| `yara-python` | >=4.5 | yes | no | yes | no | not needed | 4.5.4 | yara | all pass |
| `yara-x` | >=1.0 | yes | yes | yes | yes | not needed | 1.25.0 | yara-x | all pass |

# Appendix C: Every operation

"Decision" is the proposal for Linux with default settings and an authorized target. The other columns were measured on Ubuntu 24.04. Python itself and system helpers are not listed as programs.
Tools whose lookup failed in the closed network, such as Shodan, may contact more servers when they succeed.

| Operation | Decision | Outside names looked up | Programs started | Observed |
|---|---|---|---|---|
| `aiohttp.inspect_http` | Runs as one document; else asks | none | none | 2 requests; follows redirects within the host, also to another port, with both |
| `angr.analyze_control_flow` | Runs | none | none | No contact, no lasting change |
| `argon2-cffi.analyze_hash` | Runs | none | none | No contact, no lasting change |
| `bcrypt.analyze_hash` | Runs | none | none | No contact, no lasting change |
| `beautifulsoup4.inspect_html` | Runs as one document; else asks | none | none | 1 request; no redirect followed |
| `capstone.disassemble` | Runs | none | none | No contact, no lasting change |
| `capture-anomaly.detect_anomalies` | Runs | none | none | No contact, no lasting change |
| `checkov.scan_configuration` | Runs | `pypi.org` | `checkov`, `git` | Asks `pypi.org` for a newer version; writes a cache; looks for `git` |
| `cloudtrail.review_cloud_activity` | Runs | none | none | No contact, no lasting change |
| `config-audit.audit_configuration` | Runs | none | none | No contact, no lasting change |
| `construct.parse_header` | Runs | none | none | No contact, no lasting change |
| `domain.normalize_domain` | Runs | none | none | Writes a cache in the home folder |
| `dpkt.analyze_capture` | Runs | none | none | No contact, no lasting change |
| `file-integrity.check_integrity` | Runs | none | none | No contact, no lasting change |
| `file-triage.triage_file` | Runs | none | none | No contact, no lasting change |
| `host-monitor.snapshot_host` | Runs | none | none | Reads the processes and open ports of this machine |
| `httpx.inspect_http` | Runs as one document; else asks | none | none | 2 requests; follows redirects within the host, also to another port |
| `impacket.negotiate_smb` | Runs | none | none | One connection, no sign-in |
| `ioc-match.match_indicators` | Runs | none | none | No contact, no lasting change |
| `keystone.assemble` | Runs | none | none | No contact, no lasting change |
| `ldap3.inspect_directory` | Runs; sign-in asks | none | none | One connection, no sign-in |
| `lief.analyze_format` | Runs | none | none | No contact, no lasting change |
| `log-analysis.analyze_log` | Runs | none | none | No contact, no lasting change |
| `mitmproxy.inspect_proxied` | Runs as one document; else asks | none | `mitmdump` | 1 request through the local proxy; no redirect followed (from code) |
| `netaddr.analyze_range` | Runs | none | none | No contact, no lasting change |
| `netifaces.inventory_interfaces` | Runs | none | none | Reads the network addresses of this machine |
| `nmap.scan_network` | Runs when small and without version detection; else asks | none | `nmap` | With version detection: 8 web requests to one port, one of them `POST`, and name lookups of the address. Without it and with `-n`: neither |
| `oletools.analyze_macros` | Runs | none | none | No contact, no lasting change |
| `passlib.analyze_hash` | Runs | none | none | No contact, no lasting change |
| `pefile.analyze_pe` | Runs | none | none | No contact, no lasting change |
| `playwright.inspect_browser` | Runs as "document only"; else asks | none | `node`, `chrome-headless-shell` | As Selenium. With the tested request gate: exactly 1 request |
| `pwntools.review_hardening` | Runs | `pypi.org`, weekly | `file` | Asks `pypi.org` for a newer version once a week; none when switched off |
| `pyjwt.validate_jwt` | Runs | none | none | No contact, no lasting change |
| `pyshark.dissect_capture` | Runs | none | `tshark` | No contact, no lasting change |
| `python-jose.validate_jwt` | Runs | none | none | No contact, no lasting change |
| `requests.inspect_http` | Runs as one document; else asks | none | none | 2 requests; follows redirects within the host, also to another port |
| `ropper.list_gadgets` | Runs | none | none | No contact, no lasting change |
| `scapy.inspect_packets` | Runs on a file; live capture asks | none | none | Writes a cache in the home folder. Live capture was not measured |
| `sigma.evaluate_rules` | Runs | none | none | No contact, no lasting change |
| `suricata.replay_capture` | Runs | none | `suricata` | No contact, no lasting change |
| `unicorn.emulate_snippet` | Runs | none | none | No contact, no lasting change |
| `volatility3.analyze_memory` | Runs | none | `vol` | Writes a cache in the home folder |
| `x509-audit.audit_certificate` | Runs | none | none | No contact, no lasting change |
| `yara.scan_rules` | Runs | none | none | No contact, no lasting change |
| `yara-x.scan_rules` | Runs | none | none | No contact, no lasting change |
| `abuseipdb.lookup_reputation` | Consent | `api.abuseipdb.com` | none | No contact, no lasting change |
| `censys.lookup_host` | Consent | `search.censys.io` | none | No contact, no lasting change |
| `dns.lookup_records` | Consent | the target (6 queries) | none | No contact, no lasting change |
| `elasticsearch.search_alerts` | Consent | `elastic.lab.test` | none | No contact, no lasting change |
| `ipwhois.lookup_address` | Consent | `…origin.asn.cymru.com` with the address in the name, `whois.cymru.com`, `whois.arin.net` | none | No contact, no lasting change |
| `misp.search_attributes` | Consent | `misp.lab.test` | none | No contact, no lasting change |
| `pip-audit.audit_dependencies` | Consent | `pypi.org` | `pip-audit` | No contact, no lasting change |
| `shodan.lookup_host` | Consent | `api.shodan.io` | none | No contact, no lasting change |
| `splunk.search_alerts` | Consent | `splunk.lab.test` | none | No contact, no lasting change |
| `virustotal.lookup_hash` | Consent | `www.virustotal.com` | none | No contact, no lasting change |
| `whois.lookup_registration` | Consent | `whois.iana.org` | none | No contact, no lasting change |
| `docker.inspect_container` | Asks | — | `docker` | **Not measured**: no Docker service in the test network |
| `frida.inspect_process` | Asks | none | none | Reads the list of all processes, stores a lasting identity file in the home folder, tries the system message bus and the USB service, unpacks a helper to `/tmp` |
| `lynis.audit_host` | Asks | package servers: `archive.ubuntu.com`, `security.ubuntu.com`, `download.docker.com` | many | Runs `apt-get update` on the host, writes to `/var/lib/apt`, `/var/run` and `/var/log`; starts more than 13,000 short helper programs |
| `schemathesis.test_schema` | Asks | none | `git` | Called `GET /users/75/delete` because the specification lists it |
| `selenium.inspect_browser` | Asks | none | `chromedriver`, `node`, `chrome` | Page code sent `POST`, `PUT`, `DELETE`, a WebSocket and a request to another port |
| `wafw00f.fingerprint_waf` | Asks | none | `wafw00f` | 5 to 7 requests, 3 of them with attack strings |
