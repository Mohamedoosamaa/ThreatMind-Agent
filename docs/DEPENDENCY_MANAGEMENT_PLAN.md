# Dependency management: audit and revised plan

Revision 4.3, 23 December 2026. **Status: approved with all seven decisions of section 21, and implemented on the same day.** The text below is the approved plan. "Today" and
"trial" in it mean the time before the work. The present state is in [Tool status report](TOOL_STATUS_REPORT.md), [What each operation does](OPERATION_BEHAVIOR.md) and
[Platform architecture](PLATFORM_ARCHITECTURE.md).

**Where the result differs from the plan**

| Topic | Result |
|---|---|
| Offline DNS test (section 15) | Available as `treatmind-verify --sample-dns`, not as the default. An existing test requires that the plain DNS test is skipped without permission |
| Packages without a ready-made file (section 13) | One more was found: `arpy`, a helper of `angr`, plain Python. It is named in the manifest |
| Python on Kali (section 13) | Kali ships 3.14. There is no lock file for it, so it needs `--python 3.14 --without-lock`. `yara-python` is built from source there, and PyShark 0.6 does not work |
| `events/models.py`, `events/service.py` | No change was needed. The audit records are in a table of their own, which the cleanup never touches |
| Reverse DNS lookups (section 8) | Off, and no option turns them on |
| Found while building | Reading Checkov's version contacted `pypi.org`; `requests` and `httpx` returned cookies; the gate did not see cookies that `aiohttp` adds; a scanner with the name of a reviewed tool was taken for it; the proxy was missing in the preview of `ipwhois`. All are fixed and have tests |

"Measured" means observed in a closed test network. "Trial" means a throwaway script outside the repository that showed whether a control can work. **A trial is not an
implementation.** Until a control exists in TreatMind and passes its tests on a system, it counts as not verified there.

**Revision 4.3** clarifies three points: who receives DNS queries (section 8, Appendices A and C), when a proof ends (section 13, decision 7), and how Checkov is kept off the network (section 10). It also corrects 11 rows of Appendix C that said "no contact"
for tools that contact a service, and the number of programs that Lynis starts.

**Revision 4.2** reconciles the figures for controlled runs and measurements (sections 2 and 13) and changes nothing else.

**Revision 4.1** adds two clarifications to revision 4 and changes nothing else: which credential may go where, with Shodan's key in the address (section 9), and what the audit chain can and cannot show, with an optional
checkpoint outside the database (section 12).

**What changed between revisions 3 and 4**

| Topic | Change |
|---|---|
| One document | A `GET` or `HEAD` is no longer called reading or safe anywhere. The risk must be acknowledged for each address. Exact conditions and a limit of 3 requests |
| Guard | Every operation now states what really limits it. **Nmap and seven others are limited by their arguments only. They always ask or need consent** |
| AI provider | Requests were captured. Keys travel only in the authentication header. Appendix A was wrong and is corrected. Three weaknesses found |
| Audit | Today, a tool runs even if the audit write fails. That becomes impossible for everything that needs approval or consent |
| Library | A list of supported entry points, one policy for all. The strict default can no longer act silently |
| Numbers | 52 operationally verified = 51 on Python 3.13 + 1 on Python 3.12. The same in `TOOL_STATUS_REPORT.md` |

Contents: 1 Audit · 2 Measurements · 3 Entry points · 4 Decision rules · 5 One document · 6 Other web requests · 7 What really limits each tool · 8 DNS ·
9 Outside services, AI provider, credentials · 10 Local tools · 11 Approval · 12 Mandatory audit · 13 Compatibility and proof · 14 Design · 15 Files · 16 Installer and status ·
17 System changes · 18 Verification · **19 Remaining risks and unverified behavior** · 20 Order of work · 21 Decisions · Appendix A to C

# 1 Audit

| Area | Today | Gap |
|---|---|---|
| Dependency definitions | `pyproject.toml` (14 groups), two requirement files, and import names, programs and settings in the tool catalog | Kept by hand in several places. Nothing maps a tool to its packages |
| Tool Registry | `registry/platform_catalog.py`, `registry/defaults.py`: 62 tools | No version limits, install method, input files or recipients |
| Capability Manager | `registry/capabilities.py`, `registry/availability.py`, `agent/tool_catalog.py`: seven separate status fields | Browsers, the Docker service, input files and services are not checked |
| Installation scripts, project environment | None | All of them |

| Entry point | Scope check | Execution policy | Audit |
|---|---|---|---|
| Dashboard and agent | Yes | A list: 27 tools are refused whatever they do | Yes, but a failed write is ignored |
| Command line `treatmind-recon` | Yes | **None** | **None** |
| Library: `SecurityEngine`, `SecurityOrchestrator` | Yes | **None** | **None** |
| `treatmind-verify` and the "Test" button | Yes | One operation at a time | With a database |

Until this plan is carried out: do not point `treatmind-recon --type web` at an application where page code or a link can change data, and do not run the Lynis test as administrator where package
lists must not change.

**Test baseline:** 661 passed and 5 skipped on Python 3.13 with everything installed; 560 passed and 90 skipped without optional packages on 3.10 and 3.13; none failed.

# 2 Measurements

The **behavior** of 61 of the 62 tools was measured: 50 completely and 11 in part. This is not the number of working tools; section 13 explains both. The tools ran in a private network that had only the machine itself. A stand-in DNS server wrote down every name; system calls were recorded. A second test pointed the web
tools at a hostile page. Docker is the one tool without a measurement.

| Tool | Redirect to `/logout` | Redirect to another port | Requests by page code | Host outside the scope |
|---|---|---|---|---|
| `requests`, `httpx`, `aiohttp` | **Followed** | **Followed** | None | Not reached |
| `beautifulsoup4` | Not followed | Not followed | None | Not reached |
| Selenium, Playwright | **Followed** | **Followed** | **`GET`, `POST`, `PUT`, `DELETE`, WebSocket, another port** | Not reached |
| WAFW00F | Not followed | Not tested | None. The tool sends attack strings | Not reached |
| Schemathesis | Not tested | Not tested | None. It called `GET /users/75/delete` from the specification | Not reached |

Other results: Nmap's version detection sent 8 web requests to one port, one of them a `POST`. Lynis ran `apt-get update`. Frida read all processes and left an identity file. Checkov and
`pwntools` asked `pypi.org` for new versions.

The scope check compares host names only, so another port of the same host counts as in scope today.

The measurement shows what these versions did with these inputs, on Ubuntu, as administrator. It is not a proof for other versions, inputs or systems.

# 3 Entry points

## One policy

The policy moves into the engine. Every supported way to start a tool goes through the same steps: rules, approval, audit record, limits, tool.

**Officially supported entry points that can run a tool**

| Entry point | For |
|---|---|
| `treatmind-web-dashboard` and its API | People |
| `treatmind-recon` | People and scripts |
| `treatmind-verify`, `verification.verify_tool`, `verification.verify_in_subprocess` | Controlled tests |
| `treatmind_security_engine.SecurityEngine` | Programs |
| `treatmind_security_engine.SecurityOrchestrator` | Programs with their own scanners |
| `treatmind_security_engine.create_runtime()` (new) | Programs that use the agent |
| `agent.RuntimeDashboardController`, `agent.WorkflowService` | Programs, with a runtime from `create_runtime()` |

All of them use the operation rules of section 4 by default and offer all 62 tools. None has another default.

**Internal parts, not supported as entry points:** scanner classes and their `run_scan()`, `EngineAdapter`, `PolicyEngine`, `DeterministicPlanner`, `LLMPlanner`, `core.isolation`. The documentation will say so, and
`PolicyEngine` and `ExecutionPolicyConfig` get this note in their own description, because the `policy` package exports them today.

## The strict default can no longer act silently

Five existing tests define that `PolicyEngine`, `DeterministicPlanner` and `EngineAdapter`, when built by hand without a policy, allow only a short list. These tests stay unchanged. So that this never looks like
a blanket restriction of the library:

1. No supported entry point builds these parts without naming the operation rules.
2. Building them without a policy gives a Python warning: "No policy was named. This internal part allows only its built-in list. Use `create_runtime()` or `SecurityEngine`."
3. A new test goes through every supported entry point and all 62 operations. With all requirements met, none may answer "operation not enabled".
4. A new test compares the public names of the package with the list above. A new public name that can run a tool fails the test until it is added and covered.

**An explicit list** (`ExecutionPolicyConfig` with named operations) stays possible. At a supported entry point it means "standing approval by the program's author for these operations". It is recorded, does not replace
consent for outside services, and does not hide the other tools.

A program that runs TreatMind inside its own process can always call internal parts. No library can prevent that.

# 4 Decision rules

The policy looks at what an operation will do this time: target, scope, settings, contacts, and **what really limits it**. The answer is run, ask, or refuse.

**An operation runs by itself only if its complete behavior can be written down beforehand and an implemented, tested control keeps it there on this system.** Local, read-only or "only a `GET`" is not enough.

| # | Rule | Answer |
|---|---|---|
| 1 | Target outside the scope, unknown or prohibited operation, or a requirement is missing | Refuse |
| 2 | Needs approval or consent, but the audit record cannot be written | Do not run |
| 3 | Is meant to change data on the target | Ask, and the existing opt-in for an isolated test environment is needed too |
| 4 | Signs in to the target, or uses a token | Ask |
| 5 | Sends attack-like input | Ask |
| 6 | Runs code from the target, follows addresses that the target chooses, or calls paths that the person did not enter | Ask |
| 7 | Changes this machine, needs administrator rights, reads more of this machine than the chosen target, or listens to network traffic | Ask |
| 8 | Is limited only by arguments or settings, or its control was not tested on this system | Ask |
| 9 | Sends data to an outside service or an outside DNS server | Consent for that recipient |
| 10 | Sends a web request to the target | Section 5 |
| 11 | Everything else | Run |

With default settings on Linux, after everything is built and tested: 43 tools have an operation that can run by itself, 11 need consent, and 8 always ask: Nmap, `mitmproxy`, Selenium, WAFW00F, Schemathesis, Frida, Lynis and
Docker.

# 5 One document

**The risk**

> A web server can change data on any request, including `GET` and `HEAD`. TreatMind can control which requests it sends. It cannot know or prove what the server does with them.

This text is part of the decision. It is shown in the dashboard and the CLI, returned to library programs, and stored with its version in the audit record. No text in TreatMind may call `GET` or `HEAD` read-only, safe or harmless. The present
description "read-only" in the web tools and their user-agent text will be corrected.

**Exactly when a request is sent without a further question.** All ten conditions must hold:

1. A person entered this exact address: scheme, host, port and path. An address from a page, redirect, specification, plan or AI provider never qualifies.
2. That person saw the list of requests, with method, address and number, and **acknowledged the risk text for this address in this assessment**. The box is empty at the start.
3. The method is `GET` or `HEAD`.
4. The address has no parameters (`?…`) and no user name or password.
5. No cookie, token or other sign-in is sent.
6. No redirect is followed, not even to the same host. The destination is reported.
7. No code, image, frame, form or other file of the page is loaded.
8. **At most 3 requests go to this address in the whole assessment, counted over all tools.** Further web tools ask. Today, five tools would send 8 requests for the same page.
9. The control of section 7 is implemented and passed its tests on this system.
10. The audit record was written before the first request.

If one condition fails, the operation asks or is left out. An address whose path contains a word such as `logout`, `delete`, `remove`, `disable`, `reset` or `confirm` asks separately. This word list can only lead to a question. A path
without such a word is not taken as harmless.

| Entry point | How the risk is acknowledged |
|---|---|
| Dashboard | A box next to the list of requests |
| CLI | A question in the terminal, or `--acknowledge-request-risk ADDRESS`, once for each address |
| Library | The program passes the acknowledged addresses |
| Agent, AI provider | Cannot acknowledge |

What remains: the server may still change data. The person decides that with the text in front of them. This plan does not remove that risk.

# 6 Other web requests

| Request | Answer | What the approval says |
|---|---|---|
| Address with parameters | Ask | The parameters, and the risk text |
| Follow redirects | Ask | "Up to 5, only to the same scheme, host and port", and the risk text |
| Playwright with page code | Ask | "The page's code will run and choose its own requests. Only `GET` and `HEAD` to the same address are let through, **and the server may change data on those too**." |
| The same with `POST`, `PUT`, `PATCH`, `DELETE` | A separate question, and the isolated test environment | Each method |
| Selenium | Always asks | "TreatMind cannot block requests that the page's code sends to the authorized host" |
| `mitmproxy` | Always asks | "The request is sent by your proxy program. TreatMind limits only what it sends to the proxy" |
| API test | Two steps: read the specification under section 5, then approve the exact list | Every method and path, and the risk text |
| WAFW00F | Always asks | The attack strings by type |

**Scope.** An entry without a port covers only the port of the entered address. Another port must be listed. If an existing test depends on the wider meaning, the work stops there and you decide.

**Fixed address.** A name is looked up once, and the same address is used for the whole step.

# 7 What really limits each tool

Four kinds of limits exist. They are **not equal**, and the dashboard, the approval and the audit record always name the one that applies.

| Limit | How it works | What gets around it | State |
|---|---|---|---|
| **Kernel** | The Linux kernel refuses network sockets to the tool **and every program it starts**. Works for a normal user | Known gap in the trial: the newer `io_uring` interface must be blocked as well. Other open points: other processors, already open connections | Trial only: all 36 tools of this group still passed their controlled run |
| **Library gate** | TreatMind checks each request inside the Python library before it is sent | **Child programs and native code.** The trial showed both walking past it | Trial only: the unmodified `requests`, `httpx` and `aiohttp` were stopped at both redirects; LDAP and SMB connections that were not on the list were blocked |
| **Browser gate** | Playwright asks TreatMind before each request | The browser's own background traffic, only partly tested | Trial only: exactly one request left the hostile page. Tested with a separate script, not through the tool itself |
| **Arguments only** | TreatMind chooses the arguments. Nothing watches the program | **Anything the program does by itself** | In use today |

| Limit | Tools | Consequence |
|---|---|---|
| Kernel | 34 file tools, host monitor, interface inventory | Can run by themselves on Linux once built and tested |
| Library gate | `requests`, `httpx`, `aiohttp`, `beautifulsoup4` (section 5), SMB negotiation, LDAP reachability | Can run by themselves once built and tested. Measured: they start no other network program |
| Browser gate | Playwright, one document | The same |
| Arguments only | **Nmap, WAFW00F, Selenium, `mitmproxy`, Docker, Lynis, Frida, `pip-audit`** | **Always ask** (`pip-audit`: consent) |
| None yet | Schemathesis, DNS, and the nine service lookups | Ask or consent. A library gate for the named recipient is planned |

## Nmap and other outside programs

**TreatMind cannot block out-of-scope traffic of Nmap today, and this plan does not claim that it will.** What exists:

| Measure | Kind | Checked |
|---|---|---|
| The target must be a valid address or range inside the scope, at most 256 addresses | Check before the start | Existing tests |
| Fixed arguments from TreatMind's code. No scripts, no decoys, no free text | Arguments | Existing tests |
| Started without a shell, with a list of arguments | Start method | Read in the code of `python-nmap` |
| `-n` against name lookups (planned) | Arguments | Measured: no lookup afterwards |
| Contacts of three scan types | Observation, not prevention | Measured: only the target. As administrator Nmap also opens a raw socket |

If Nmap had a defect, were replaced by another program, or behaved differently in a new version, nothing would stop a connection to another host. Therefore **every Nmap run asks**, whatever its size, and the approval says:

> Nmap is limited only by its arguments: `-n -sT -T2 --top-ports 100 192.0.2.10`. TreatMind cannot block other traffic from this program.

The path, version and file hash of the program go into the audit record. Version detection, more than 16 addresses, or more than 1,600 port checks are named separately in the approval.

A real control for such programs would need a separate network with a relay that lets only the approved addresses through, or a firewall rule set by the owner. Neither was tried. If one is built and passes its tests, small scans could run by themselves. That would be a new
decision for you.

**Windows:** none of the three controls was tried there. Every operation that needs one asks.

# 8 DNS

A DNS query tells its server which host someone is interested in. It is a possible disclosure.

| DNS server found in the settings | Treated as |
|---|---|
| On this machine, with a known forwarder | The forwarder is shown and judged |
| Public address | **Outside service**: consent |
| Private address, such as a router | Unknown forwarder, therefore **outside service** until the owner marks it as their own |
| Marked by the owner | Runs, is shown and recorded |
| Cannot be read | Consent |

## Recipient and content of a DNS query

These are two different things, and earlier text mixed them up:

| | Answer |
|---|---|
| **Recipient** | **The DNS servers configured on this machine.** That does not mean that they are on this machine: they are often run by the internet provider, the company or a public service. The first one is asked; the next ones receive the same query if it does not answer. They usually pass it on to further servers |
| **Content** | The name that is looked up. For `dns.lookup_records` this is the target's name, in 6 queries |
| **Not a recipient** | The target itself. TreatMind does not contact it for a DNS lookup. If the target's owner runs the DNS server for that name, the query can still arrive there through the other servers |

All configured servers are judged by the table above, and the strictest answer counts. `dns.lookup_records` therefore needs consent, unless every configured server is marked as the owner's own.

The same holds for every other operation that uses a name. In the measurement, web, SMB and LDAP targets were entered as addresses, so Appendix C shows no lookup for them. With a name, each of them also sends that name to the configured DNS servers.

## Rules

- The preview names the configured servers and every name they would receive, including service names such as `api.shodan.io` and addresses that are sent as names (`ipwhois`).
- No lookup for addresses, `localhost`, or names in the hosts file. One lookup for each name and assessment.
- Reverse lookups are off. Turning them on needs consent and lists the addresses.
- The browsers' own encrypted DNS will be switched off. **Not tested yet.**
- Refused consent: operations that need the name are left out. The person can enter the address instead.
- Where a server forwards a query cannot be seen. The preview says so.

# 9 Outside services, AI provider, credentials

| Label | Meaning | Default |
|---|---|---|
| No network | The kernel refuses network access | Runs |
| Target | Traffic to the authorized target | Sections 4 to 7 |
| Own service | A server that the owner has **marked as their own** | Runs, is shown and recorded |
| Outside service | Everything else, a system proxy included | **Consent for each recipient and assessment** |

MISP, Elasticsearch and Splunk count as outside services until they are marked. A saved API key is not consent. Standing consent for one recipient is possible and is recorded.

## AI provider: what is really sent

The real provider code ran against a stand-in server on this machine, with marked fake keys, for a successful answer and for a refused key that the server repeated in its error text. The debug logging of the provider libraries was on.

| Question | Anthropic | SovereignEG |
|---|---|---|
| Where is the key? | Only in the header `Authorization: Bearer …`. Captured with `ANTHROPIC_API_KEY`; the other sign-in methods of the vendor's library were not captured | Only in the header `Authorization: Bearer …` |
| Is it in the prompt, objective, scope or any other part of the body? | **No** | **No** |
| Is it in the database, events, reports (JSON, HTML, CSV) or debug log? | **No**, also when the server repeated it in an error | **No**, the same |
| What is in the body? | Fixed instructions, assessment ID, objective, authorized scope, target type and internal ID, candidate tools, model settings | The same |
| What else is in the headers? | Operating system, processor type, Python and library version | The same, **and the values of `OPENAI_ORG_ID` and `OPENAI_PROJECT_ID` if they are set** |

**Three weaknesses found**

| Weakness | Evidence | Fix in this plan |
|---|---|---|
| The filter for secrets in the objective misses common keys | `sk-ant-…`, GitHub and AWS keys and "my secret is …" were accepted; `password: …`, `Bearer …` and private keys were refused | Known key formats are refused. In addition, the values of all configured credentials are searched for in every outgoing request, event, report and log line. A match **outside the credential's own sign-in field** stops it, see below |
| The scope is not filtered at all before it goes to the provider | `https://user:password@host` and a token as a scope entry were accepted | The same filter for scope, target and file names |
| SovereignEG receives OpenAI account identifiers | Captured | These headers are removed |

One more fact: the vendor library sends the key to the address in `ANTHROPIC_BASE_URL` if that is set. The preview will show the real address, and an address other than the vendor's needs its own consent.

## Credentials: where each one may go

**Rule:** a credential may appear only in the sign-in field of the service it belongs to. Everywhere else it is forbidden: other addresses, other fields, prompts, objectives, scope, plans, evidence, events, audit records, reports, exceptions, logs and
diagnostic output.

| Credential | Only recipient | Only field |
|---|---|---|
| `SHODAN_API_KEY` | `api.shodan.io` | Address parameter `key`. **The only credential allowed in an address**, because Shodan requires it |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | `search.censys.io` | Basic sign-in in the header `Authorization` |
| `TREATMIND_VIRUSTOTAL_API_KEY` | `www.virustotal.com` | Header `x-apikey` |
| `TREATMIND_ABUSEIPDB_API_KEY` | `api.abuseipdb.com` | Header `Key` |
| `TREATMIND_MISP_API_KEY` | The host in `TREATMIND_MISP_URL` | Header `Authorization` |
| `TREATMIND_ELASTIC_API_KEY` | The host in `TREATMIND_ELASTIC_URL` | Header `Authorization: ApiKey` |
| `TREATMIND_SPLUNK_API_KEY` | The host in `TREATMIND_SPLUNK_URL` | Header `Authorization: Bearer` |
| Anthropic credentials | `api.anthropic.com`; another address in `ANTHROPIC_BASE_URL` needs its own consent | Header `Authorization` or `x-api-key`, as the vendor's library sets it |
| `SOVEREIGNEG_API_KEY` | `backend.sovereigneg.com` | Header `Authorization: Bearer` |
| Token for an API test | The approved scheme, host and port | Header `Authorization: Bearer` |
| `TREATMIND_LDAP_USERNAME`, `TREATMIND_LDAP_PASSWORD` | The host in `TREATMIND_LDAP_URL` | The LDAP sign-in |
| Dashboard token | This machine | Header `Authorization: Bearer`, or the login form |
| Test tokens and keys for the JWT, JOSE and password-hash tools | **Nobody** | None. They stay in the process |

A credential that is not in this table is not sent. A new service needs a reviewed row first.

**Detection does not block a proper sign-in.** The check looks at the finished request, just before it is sent, and asks two questions for each configured credential:

1. Is it in the field of its own row, going to the recipient of the same row, over an encrypted connection (or on this machine)? **Allowed.**
2. Is it anywhere else, in plain, address-encoded or Base64 form? **The request is stopped**, and the audit record names the credential's variable, never its value.

So the VirusTotal key in `x-apikey` to `www.virustotal.com` passes. The same key in a prompt, in Shodan's address or in a header to another host does not. A redirect that would carry a credential to another host is not followed. Because the connection must be encrypted, an LDAP sign-in needs `ldaps://`, and a token for an API test needs
`https://`, unless the server is on this machine. Credentials shorter than 8 characters are not compared, because they would match ordinary text; the settings page says so.

The search for *unknown* secrets, which works with patterns, applies to text from people: objective, scope, target and file names. It never looks at sign-in fields.

## Shodan: a key in the address

Shodan accepts its key only as an address parameter in the library that TreatMind uses. Addresses are easily logged, so this was tested with a marked key and a stand-in server:

| Place | Today | Protection in this plan |
|---|---|---|
| Connection to Shodan | Encrypted. The address is not visible on the way | Only `https://api.shodan.io`. The library also obeys `SHODAN_API_URL`; if it is set to something else, the operation does not run |
| Proxy log | A normal proxy sees only the host name. **A proxy that opens encrypted connections sees and may log the key** | The preview names the proxy and says this. It needs its own consent. TreatMind does not accept a proxy certificate that the system does not already trust |
| Application log | **Leaks.** At debug level the HTTP library writes the full address with the key | A filter on the loggers of the HTTP and provider libraries replaces every configured credential before a line is written. It is active in dashboard, CLI and library use |
| Error message | **Leaks.** If the service repeats the key in an error, it ends up in TreatMind's result, and from there in reports | The operation returns a fixed text and a reason code, never the service's own text |
| Exceptions and tracebacks | **Leaks in the traceback** of the library when the connection fails or the service repeats the key. TreatMind's message for a failed connection is clean | The original exception is dropped inside the tool's own process, and only the reason code leaves it |
| Redirect | The library follows redirects | Not followed |
| Evidence, events, audit, reports | The address is not stored. The error text above can be | Addresses are stored without parameters. The credential check runs before each write |
| Diagnostic output | Not looked at today | The check covers health, settings, `--output` files and the measurement script. System call recordings of this tool are deleted after evaluation |
| Crash dump, or a person who can read the process memory | Not protected | **Not protected.** Stated as a risk |

Anyone who needs a stronger guarantee should not use Shodan through a proxy that opens encrypted connections, and should use a separate key that can be replaced.

A new test runs every provider and service with marked credentials and searches all places of this section, with debug logging on, with errors that repeat the key, and with failed connections. A secret in an unknown format that a person types into free text can still
pass; the form will say "Do not enter passwords or keys here".

# 10 Local tools

**File tools: 34.** They read one file that the person chose. No outside contact was measured except the version queries of Checkov and `pwntools`, and nothing lasting was written except small caches. They run under the kernel limit, in a separate process with a time limit. In the
trial all 34 passed under it, Checkov included. `pwntools` also gets its own switch set to "never".

They read files that may be hostile. Where the kernel limit or the separate process is missing, as on Windows, they ask.

| Reads this machine | Reads | Answer |
|---|---|---|
| Host monitor, interface inventory | Processes, open ports, network addresses | Runs under the kernel limit when the chosen target is this machine or interface. Both passed in the trial |
| Docker inspection | Container settings through a service with wide rights | Asks. Not measured |
| **Frida** | All processes, although its target is one file. Leaves an identity file, unpacks a helper, tries the message bus and the USB service | Asks |
| Live packet capture with Scapy | Traffic of others | Asks. Not measured |

| Changes this machine | Finding | Answer |
|---|---|---|
| **Lynis** | As administrator: `apt-get update`, package database lock, files in `/var/lib/apt`, `/var/run`, `/var/log`. The recording was stopped after 170 seconds, so there may be more | Asks. The package test and the version check will be switched off. The comment "Nothing on the host is changed" is wrong and will be corrected |

## Checkov and the network

**Today Checkov is not isolated from the network.** Two things are easily mistaken for isolation:

| Measure | What it does | What it does not do |
|---|---|---|
| Own Python environment | Keeps its packages apart from the others | Nothing about the network |
| `--skip-download`, used today | Stops the download of policy data | Checkov still asks `pypi.org` for its newest version, at most once an hour. It sends no file contents, but `pypi.org` sees the address of this machine |

**Planned: the kernel limit of section 7.** TreatMind sets it before Checkov starts. Checkov and every program that it starts, such as `git`, inherit it and cannot remove it. The kernel then refuses to open network sockets (IPv4 and IPv6), sockets to local services, and raw sockets.

**Trial on the Ubuntu test machine,** both runs with an empty cache and one sample file:

| | Without the limit | With the limit |
|---|---|---|
| Name looked up | `pypi.org` | None |
| Network sockets opened | 2 | 0. The kernel refused 6 attempts, local ones included |
| Connections started | 1 | 0 |
| Findings | 3 | The same 3 |
| Error output, exit code | None, 1 (findings exist) | The same |

Its controlled run also passed under the limit. So Checkov does not fail and does not report an error when the version query is refused.

**Limits of this isolation**

- It is a trial and not part of TreatMind yet. Until it is built and tested on a system, Checkov asks before it runs there, and the approval names `pypi.org`. There is no silent run without the limit.
- It covers the network only. Checkov can still read and write files that the current user can reach.
- The `io_uring` interface and connections that were already open must be handled as well (section 7).
- Nothing was tried on Kali or Windows. Windows has no such limit, so Checkov asks there.

# 11 Approval

1. The preview lists what will run, what asks and why, every planned request, who receives what, and what really limits each operation.
2. The person approves single operations and recipients and acknowledges the request risk. The rest runs without the others and the result names what was left out.
3. An approval is bound to the assessment, target, scope, operation, **exact settings** and the text version that was shown. It expires after 15 minutes if unused and works once. Any change makes it void.
4. The planner, an AI provider and text from a target cannot create, change or answer one.

| Entry point | How | Without an answer |
|---|---|---|
| Dashboard | Preview page | Left out and named |
| CLI | Question in the terminal, or `--approve OPERATION`, `--consent RECIPIENT`, `--acknowledge-request-risk ADDRESS`, each naming one thing. There is no "approve all" | Left out; the exit code reports incomplete coverage |
| Library | The program passes approvals or a function that is asked | Left out and reported |

`--enable-operation` stays as a standing approval by the person who starts the server, for one operation. It never overrides rules 1 and 2, consent, or section 5.

# 12 Mandatory audit

**Today:** if the audit write fails, the error is ignored and the tool runs. Confirmed by a test: with a broken audit destination the operation still completed (`agent/engine_adapter.py`). The CLI and the library write nothing. The event log deletes entries after 30 days.

**Rule: no record, no run.** This covers every approval, consent, standing approval, risk acknowledgement and AI provider request.

| Step | Content | If it cannot be written |
|---|---|---|
| 1 Decision | Who or which program, entry point, time, operation, target, scope, exact settings, recipients and kinds of data, risk text version, limit that applies, program path, version and hash | **The operation does not run.** Result: "not run, audit record could not be written" |
| 2 Start | Written directly before the first contact | **The operation does not run** |
| 3 End | Result, blocked attempts, duration | The result is kept and marked "audit incomplete". **No further operation of this kind starts until writing works again** |

After a crash, a start without an end is closed as "outcome unknown" at the next start.

**Durable means:** the record is written to disk before the step continues (SQLite `synchronous=FULL`) and read back. It has its own table that the 30-day cleanup never touches. The database refuses changes and deletions of records through normal access.

## What the chain can and cannot show

Each record contains the hash of the one before. This makes the log **tamper-evident, not tamper-proof**:

| Event | Noticed? |
|---|---|
| One record is changed, removed or inserted | Yes, when the chain is checked |
| Records are cut off at the end | **Not by the chain alone.** A checkpoint shows it |
| **Someone with full access to the file replaces the whole database and calculates a new chain** | **Not by the chain alone.** The new chain is valid in itself. A checkpoint from before shows it |
| The same person also replaces the checkpoint | **No** |

TreatMind and its documents will never call the audit log tamper-proof, unchangeable or proof against an administrator.

## Optional checkpoint outside the database

Off by default. A checkpoint is a small text file with: a random ID of the database, the number of records, the hash of the last one, the time, and TreatMind's version. It contains no target, no finding and no credential.

| Way | How |
|---|---|
| By hand | `treatmind-audit checkpoint --output FILE`. The owner keeps the file elsewhere: another machine, a USB drive, a printout, a password manager |
| Automatic, on this machine | The owner names a file in `TREATMIND_AUDIT_CHECKPOINT_FILE`. A line is added after each assessment. It helps only if other people cannot change that place |
| Backup | `treatmind-audit backup --output FILE` makes a complete, checked copy. It contains the audit records, targets included, and should be kept accordingly |
| Check | `treatmind-audit verify --checkpoint FILE` or `--backup FILE`. The answer is one of: matches · records changed · records missing · **another database** · chain broken |

- A checkpoint can carry a check code made with a key file of the owner (`--key-file`). Someone who does not have the key cannot make a matching checkpoint. The key is never stored with the database.
- A checkpoint covers only what was written before it. Changes after the last one are not noticed until the next.
- If an automatic checkpoint cannot be written, system health shows "degraded". Operations are not stopped, because the audit record itself exists.
- **Nothing is uploaded.** TreatMind contacts no time stamp service, cloud storage or other server for this. If the owner names a file in a network folder or a synchronized folder, their system may send it on; the settings page says so. Any later upload function would be an outside
  service under section 9, with explicit configuration and consent, and a new decision for you.

| Entry point | Destination | If none is available |
|---|---|---|
| Dashboard | The runtime database | Operations of this kind are not offered; system health shows "failed" |
| CLI | `--audit-database`, else `TREATMIND_AUDIT_DATABASE`, else `data/treatmind-audit.db`. The path is shown before the start | They do not run; the reason is printed |
| Library | The program must pass `audit=`. There is no silent default | They do not run; the result says why |
| `treatmind-verify` | `--database`, else as CLI | The same |

Revision 3 accepted Python's logging as enough for library programs. **That is withdrawn**, because a log can be off or lost.

Operations that need no approval, consent or acknowledgement are recorded in the same place. If it is not available, they still run, and the result says "no audit record".

Audit records contain no credentials and no file contents. The filter of section 9 applies.

# 13 Compatibility and proof

**Five levels, never mixed:** R resolution · B source build · I installation · V controlled run passed · M behavior measured, completely or in part, whether the tool succeeded or not.

| System | R | B | I | V | M |
|---|---|---|---|---|---|
| Ubuntu 24.04, kernel 6.18.44 build 5705, Python 3.13.18 | Yes | The five packages that need it | Yes | **51 tools** | 60 tools: 49 completely, 11 in part |
| The same, Python 3.12.3, Checkov only | Yes | Not needed | Yes | **1 tool** | 1 tool, completely |
| Ubuntu on GitHub, 3.13 | Yes | Yes | Yes | Test suite only | No |
| Ubuntu, 3.10 to 3.12, full set | 3.12 yes; 3.10 and 3.11 not together | No | No | `NOT_VERIFIED` | No |
| **Windows 11** | Index only | No | No | **`NOT_VERIFIED`, every tool** | No |
| **Kali Linux** | Index only, general Linux | No | No | **`NOT_VERIFIED`, every tool** | No |

## Figures and definitions

The same text is in `TOOL_STATUS_REPORT.md`. All figures are for the first two rows above.

**Two different activities**

| Activity | Question | Where | What counts |
|---|---|---|---|
| **Controlled run** (`treatmind-verify`) | Does the tool work? | Normal network of the test machine | The expected result came back |
| **Behavior measurement** | What does the tool do on the machine and in the network? | Closed network without a way out, with system calls recorded | The tool was started and its actions were recorded, whether it succeeded or not |

A measurement is **never** proof that a tool works, and a controlled run is never proof that a tool is harmless.

**Every tool in exactly one row**

| Group | Tools | Number | Measured completely | Measured in part | Not measured |
|---|---|---|---|---|---|
| **A. Operationally verified** | 51 on Python 3.13, and Checkov on Python 3.12 | **52** | 49 | 2: Lynis, `pip-audit` | 1: Docker |
| **B. Controlled run failed** | `dns`, `whois`, `ipwhois` | **3** | 1: `dns`, with a stand-in server | 2: `whois`, `ipwhois` | 0 |
| **C. Untested: no controlled run** | Shodan, Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch, Splunk | **7** | 0 | 7 | 0 |
| **Total** | | **62** | **50** | **11** | **1** |

- **61 measured** = 50 completely + 11 in part. All 62 tools except Docker, for which the closed network had no service.
- **60 measured on Python 3.13** = 61 without Checkov, which runs on Python 3.12.
- **"In part"** means: Lynis was stopped after 170 seconds. The other ten could not reach their service, so only their first contacts are known.
- **Group C** was started in the measurement with placeholder keys. This showed whom the tools contact, not whether they work. Their controlled run was skipped, because no account or server was available.

**External integrations, a separate count:** 11 of the 62 tools need an outside service.

| | Tools | Number |
|---|---|---|
| Tested against the real service | `pip-audit`, with `pypi.org` (part of group A) | 1 |
| **Not successfully tested against the real service** | Groups B and C | **10** |

The two AI providers, Anthropic and SovereignEG, are not tools and are not in these numbers. They were not tested against the real service either.

A controlled run proves that a tool works. It does not prove that it is harmless or stays within limits.

**Python 3.13 stays the proposed baseline.** It becomes the baseline of a system only after installation and controlled runs passed on that system.

## When a proof ends

A controlled run is stored with a fingerprint of its surroundings. When the fingerprint no longer matches, the status becomes `NOT_VERIFIED`. The old record is kept, and only a new controlled run changes the status. This applies to passed and failed results. The seven untested tools have no result that could end.

| Change | Today | If decision 7 is approved |
|---|---|---|
| Python version or build; path of the environment | Ends | Ends |
| Version of the tool's own package; path, size or date of its program | Ends | Ends |
| TreatMind's source file for this tool | Ends | Ends |
| Other TreatMind code | Stays | Stays |
| Operating system type, processor type, C library | Ends | Ends |
| Release of the operating system, such as Ubuntu 24.04 to 26.04 | Only noticed through the kernel or C library | Ends |
| Kernel **series**, such as 6.18 to 6.19 | Ends | Ends |
| Kernel **build** within the same series, such as 6.18.44 build 4990 to 5705 | **Ends** | **Stays**, and the report says "system updated since" |
| Time | Stays. There is no expiry date | The same. The report shows the date of the run |
| Another machine or system | Never counts there | The same |

**Decision 7 is about one row: the kernel build.** It also adds the release of the operating system as its own point. **Until it is approved, the column "Today" applies**, and the 52 results are valid only for kernel build 5705.

**Changes that are not noticed today:** a new version of a package that the tool only depends on, a new browser revision for Playwright or Selenium, and, for Checkov, a change of Python or packages inside its own environment that leaves its start file as it is. After such a change, repeat the run by hand. Closing
these gaps is not part of decision 7 and would need its own approval.

**Two kinds of proof with different rules.** The rules above are for controlled runs: "the tool works". The tests of the controls in section 7 answer "the limit holds" and end with **every** kernel build, whatever is decided. Until they are repeated, the operations that depend on them ask.

What happened: the kernel of the test machine changed from build 4990 to 5705, and all 55 stored results (52 passed, 3 failed) ended at once. The runs were repeated with the same result.

## Packages without a ready-made package

| Package | R | B on Ubuntu, 3.13 | Conclusion |
|---|---|---|---|
| `python-nmap`, `shodan`, `mulpyplexer` (for `angr`), `filebytes` (for `ropper`) | Source only, on every version | Built, plain Python | Not incompatible. Windows and Kali: `NOT_VERIFIED` |
| `netifaces` | Source only | Built **with a C compiler** | Not incompatible. Windows and Kali: `NOT_VERIFIED` |
| `win-unicode-console` (for `oletools`, Windows only) | Source from 2016 | Not needed on Linux, not tried | Windows: `NOT_VERIFIED` |
| `yara-python` on 3.14 | Ready-made up to 3.13; source for 3.14 | Not tried on 3.14 | 3.14: `NOT_VERIFIED`. `yara-x` is ready-made |
| `ropper` on 3.14 | Our own limit excludes it | Not tried on 3.14. An older note reports a failed build on Windows with 3.14.5, without a log | 3.14: `NOT_VERIFIED`. The limit stays until a test decides |

`INCOMPATIBLE` is used only when the publisher excludes a version, or when a build was tried and failed and its log exists.

## Version conflicts

**`mitmproxy` on Python 3.10 and 3.11.** Version 11.1 and later requires Python 3.12, and older versions clash with `pysigma` and `anthropic`. Without `mitmproxy` the other packages resolve; the source-only ones were left out of that check. It will be offered from Python 3.12. This also
repairs `pip install ".[all]"`, which cannot work on 3.10 and 3.11 today.

**Checkov with `pysigma`.** Checkov 3.4.15 needs `packaging` below 24, and `pysigma` 2.5.0 needs 26.4 or later.

| Option | Result |
|---|---|
| Both current, together | Impossible |
| Older `pysigma` | Newest that fits: 0.11.8 from June 2024, below the 1.0 that our Sigma tool is written for |
| Older Checkov | Newest that the resolver found: 3.1.47 from December 2023 next to `pysigma`, 3.0.34 from November 2023 next to the full set |
| Ignore the limit | Rejected. The publisher excludes it |
| **Checkov in its own environment** | **Proposed.** It is already started as a separate program, and this is how it was verified, on Python 3.12 |

The installer checks each time whether the conflict still exists.

## Windows 11 and Kali

| Topic | Windows 11 | Kali Linux |
|---|---|---|
| R for 3.13 | 47 of 53 ready-made. Source only, themselves or a dependency: `angr`, `netifaces`, `oletools`, `python-nmap`, `ropper`, `shodan` | 48 of 53 ready-made on general Linux. Source only: `angr`, `netifaces`, `python-nmap`, `ropper`, `shodan` |
| B, I, V, M | Nothing was done. `NOT_VERIFIED` | Nothing was done. `NOT_VERIFIED` |
| Programs | Nmap, Wireshark, Chrome with ChromeDriver, Docker Desktop: not checked | Nmap, TShark, Suricata, Lynis, Docker, Chromium: expected in the package source, not checked |
| Not offered by TreatMind | Suricata, Lynis, `mitmproxy`, `pwntools`. A limit in our own code | — |
| Controls of section 7 | None tried. Operations that need one ask | None tried on Kali. The kernel limit must be tested there first |
| Python | Earlier reports mention 3.14.5. Not used as evidence | Its version and `venv` must be read on the machine |

# 14 Design

```
registry/platform_catalog.py, defaults.py       Tool Registry: tools, teams, operations, reviewed behavior, kind of limit   (stays the owner)
registry/dependency_manifest.py                 the one place for packages, versions, programs, services, credentials, input files
dependencies/                                   discover, check, plan, install, verify, report
registry/availability.py, agent/tool_catalog.py Capability Manager: reads the manifest and the results
policy/operation_risk.py, approvals.py          rules, approvals, consents, risk texts
policy/audit.py                                 mandatory record; no record, no run
core/run_guard.py, kernel_limit.py, name_resolution.py   controls while a tool runs
```

- **One manifest.** Import names, programs, settings and credential names move out of the catalog into the manifest. They are not copied. A test proves that the tool definitions stay identical.
- **No second registry.** Installer and policy ask the existing one.
- **`pyproject.toml`** needs version limits. That part is written from the manifest, and a test fails if it differs. **`requirements*.txt`** hold one line each, pointing to a group.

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

# 15 Files

Paths that begin with `registry/`, `policy/`, `core/`, `agent/`, `scanners/`, `targets/`, `events/`, `verification/`, `dependencies/`, `engine.py`, `cli.py` or `__init__.py` are inside `treatmind_security_engine/`. All others are at the
top of the repository.

**Create**

| File | Purpose |
|---|---|
| `registry/dependency_manifest.py` | Manifest and its validation |
| `dependencies/__init__.py`, `dependencies/environment.py`, `dependencies/compatibility.py`, `dependencies/planner.py`, `dependencies/installer.py`, `dependencies/verification.py`, `dependencies/report.py` | The installer's parts |
| `policy/operation_risk.py` | Rules of section 4 |
| `policy/approvals.py` | Approvals, consents, acknowledgements, risk texts |
| `policy/audit.py` | Mandatory audit of section 12, chain, checkpoint, backup |
| `policy/audit_cli.py` | The command `treatmind-audit` |
| `core/run_guard.py` | Library gate and browser gate, request budget |
| `core/kernel_limit.py` | Kernel limit for Linux |
| `core/name_resolution.py` | Finds the DNS server, one lookup per name, fixed address |
| `core/credentials.py` | List of section 9, check of finished requests and records, log filter |
| `tools/install_dependencies.py`, `tools/setup_kali.sh`, `tools/setup_windows.ps1` | Command line and platform scripts |
| `requirements-core.txt`, `requirements-red-team.txt`, `requirements-blue-team.txt`, `requirements-dashboard.txt`, `requirements-dev.txt` | One line each |
| `requirements/locks/linux-py313.txt`, `requirements/locks/windows-py313.txt`, `requirements/locks/checkov-linux-py313.txt`, `requirements/locks/checkov-windows-py313.txt` | Exact versions with hashes, generated |
| `scripts/measure_operations.py`, `docs/OPERATION_BEHAVIOR.md` | Repeats the measurement; its results |
| `docs/INSTALLATION_REPORT.md`, `reports/dependency_status.json` | Generated; `reports/` is not kept in git |
| `tests/test_dependency_manifest.py`, `tests/test_dependency_environment.py`, `tests/test_dependency_compatibility.py`, `tests/test_dependency_installer.py`, `tests/test_dependency_report.py`, `tests/test_setup_scripts.py` | Installation |
| `tests/test_operation_risk.py`, `tests/test_approvals.py`, `tests/test_external_disclosure.py`, `tests/test_name_resolution.py` | Rules |
| `tests/test_one_document.py`, `tests/test_hostile_page.py`, `tests/test_run_guard.py`, `tests/test_kernel_limit.py` | Controls, with the ways around them |
| `tests/test_mandatory_audit.py`, `tests/test_audit_checkpoint.py`, `tests/test_supported_entry_points.py`, `tests/test_credential_handling.py` | Audit, checkpoint, library, credentials |

**Modify: code**

| File | Change |
|---|---|
| `__init__.py`, `core/__init__.py`, `registry/__init__.py`, `policy/__init__.py`, `agent/__init__.py` | `create_runtime()`, exports, note on internal parts |
| `engine.py`, `core/orchestrator.py`, `core/isolation.py` | Policy, audit and controls for every entry point |
| `cli.py` | Preview, questions, the four new options |
| `policy/engine.py`, `policy/models.py` | Rules; `REQUIRE_AUTHORIZATION`; approvals; warning when no policy is named |
| `registry/platform_catalog.py`, `registry/defaults.py` | Refer to the manifest; reviewed behavior and kind of limit |
| `registry/availability.py`, `agent/tool_catalog.py` | Checks for browser, Docker service, input, services; status; Python version of a proof |
| `targets/base_target.py` | Port as part of the scope for web and API targets |
| `scanners/web.py` | One document, no automatic redirects, browser gate, no "read-only" wording |
| `scanners/api.py` | List methods and paths first, then only the approved ones |
| `scanners/network.py` | Nmap with `-n`, profile without version detection |
| `scanners/infrastructure.py`, `scanners/reconnaissance.py` | Use the gate and the shared name lookup; fixed error texts for Shodan and Censys |
| `scanners/binary.py` | Update check of `pwntools` off |
| `scanners/blue_team/base.py`, `scanners/blue_team/intelligence.py`, `scanners/blue_team/posture.py` | Gate for service lookups; Lynis and Checkov changes |
| `agent/engine_adapter.py` | A failed audit write stops the run instead of being ignored |
| `agent/planner.py`, `agent/fallback.py`, `agent/runtime.py` | "Ask" as an answer |
| `agent/provider_planner.py`, `agent/providers.py`, `agent/ai_providers.py`, `agent/sovereigneg_provider.py` | Consent and audit before a request; secret filter for objective and scope; account headers removed; real address shown |
| `agent/schemas.py` | More secret formats |
| `agent/dashboard_control.py`, `agent/platform_api.py`, `agent/platform_service.py`, `agent/platform_store.py`, `agent/web_dashboard.py` | Preview, approvals, status, health of the audit |
| `agent/frontend/pages-assessments.js`, `agent/frontend/pages-tools.js`, `agent/frontend/pages-events.js`, `agent/frontend/pages-overview.js`, `agent/frontend/core.js`, `agent/frontend/styles.css` | The same for the pages |
| `events/models.py`, `events/service.py` | New event types; audit table is left out of the cleanup |
| `verification/runner.py`, `verification/__main__.py` | Same rules; offline DNS test; real Python version of outside programs; decision 7 |

**Modify: project files and documents**

`pyproject.toml`, `requirements.txt`, `requirements-interface-inventory.txt`, `scripts/verify_package.py`, `.github/workflows/ci.yml`, `.env.example`, `README.md`, `CHANGELOG.md`, `docs/PLATFORM_ARCHITECTURE.md`, `docs/TOOL_STATUS_REPORT.md`, `docs/REQUIREMENTS_STATUS.md`,
`docs/PHASE6_PROVIDER_PLANNING.md`, `docs/PHASE14_EXECUTION_POLICY.md`, `docs/archive/PHASE22_SECURITY_REVIEW.md`

**Modify: existing tests, preparation only**

| File | Why |
|---|---|
| `tests/test_api.py`, `tests/test_reconnaissance.py`, `tests/test_web.py` | One test each calls `SecurityOrchestrator` with a tool that asks or needs consent. It gets an explicit approval and a temporary audit database |
| Up to six more tests with scanners made up for the test | These scanners must be declared, because unknown operations are refused. The exact files are listed before the change |

No existing test is deleted, skipped or weakened, and no expected result is changed. If a test turns out to need more than preparation, the work stops there and you decide.

**Not touched:** the legacy TreatMind project, `main`, existing virtual environments, the three outdated files, the license question.

# 16 Installer and status

1. Look at the system, Python, disk, memory, package manager, programs and installed packages.
2. Use only a virtual environment inside this project. One that the installer did not create is reused only if its Python version fits; otherwise a new `.venv-…` is made beside it. Nothing is deleted or downgraded.
3. Resolve all chosen groups without installing. Report conflicts with affected tools, versions, alternatives and a recommendation.
4. Show the plan. `--dry-run` ends here.
5. Install group by group from the lock file with hashes. Then check the group.
6. Save the state after each group. A second run skips what is right; an interrupted run continues.
7. Retry only network errors, at most twice. Other groups go on when one fails.
8. Write the reports.

A source build runs the package's own setup code. It is allowed only for packages named in the manifest. Without a needed compiler the package is `NOT_INSTALLED`, reason "needs a C compiler". A failed build is `INSTALLATION_FAILED` and its log is kept.

Seven answers stay separate for each tool: package, program, configuration, service, input, proof, permission. One summary is derived, first match wins: `INCOMPATIBLE` · `INSTALLATION_FAILED` · `NOT_INSTALLED` · `REQUIRES_CREDENTIALS` · `REQUIRES_EXTERNAL_SERVICE` · `REQUIRES_INPUT` ·
`INSTALLED_BUT_NOT_CONFIGURED` · `NOT_VERIFIED` · `INSTALLED_AND_VERIFIED`. Permission never changes the summary.

# 17 System changes

**None are made by this plan.** After approval, only the person who runs a script can make them.

| System | Proposed programs | How |
|---|---|---|
| Kali | `nmap`, `tshark`, `suricata`, `lynis`, `docker.io`, `chromium`, `chromium-driver`, `python3-venv`; for `netifaces` a C compiler and Python headers | The script shows the exact command and asks |
| Windows | Nmap, Wireshark, Chrome, Docker Desktop; for `netifaces` the Microsoft C++ Build Tools | The script only lists them |

No firewall, network, DNS or service setting is changed. No script is downloaded and run.

# 18 Verification

| Step | Where | What it earns |
|---|---|---|
| Unit tests for the 23 subjects of the task and every rule; simulated parts are marked | Any | `IMPLEMENTED`, `TESTED` |
| Each control with attempts to get around it: child program, native code, redirect, page code, another port, `io_uring` | Each system separately | The control counts on that system only |
| Broken audit destination, full disk, read-only file, crash between start and end, for all four entry points | Any | `TESTED` |
| The same request through every supported entry point gets the same answer | Any | `TESTED` |
| Marked credentials in all providers and services: the right field passes, every other place is stopped; search in requests, events, audit, evidence, reports, exceptions, debug logs | Any | `TESTED` |
| Audit: changed, missing and added records, cut end, complete replacement, with and without checkpoint | Any | `TESTED` |
| Measurement of all operations, repeated after every version change | Linux in CI | Behavior recorded for that system |
| Dry run, installation, second run, interrupted run | CI: Ubuntu, Windows Server, Kali container | `TESTED` for exactly that system |
| `treatmind-verify` | Same | `OPERATIONALLY_VERIFIED` for exactly that system |
| Both scripts and `treatmind-verify` | **Your Windows 11 and Kali machines** | The only way out of `NOT_VERIFIED` for these two |
| Complete existing test suite | Python 3.10 to 3.13 | |

# 19 Remaining risks and unverified behavior

**Risks that stay after the plan is carried out**

| # | Risk |
|---|---|
| 1 | A server can change data on any request, including the acknowledged `GET` or `HEAD`. The person accepts this; TreatMind cannot prevent it |
| 2 | Nmap, WAFW00F, Selenium, `mitmproxy`, Docker, Lynis, Frida and `pip-audit` are limited by arguments only. An approval permits the run; nothing blocks unexpected traffic |
| 3 | The library gate does not cover native code or child programs. It relies on the measurement that these six tools use neither for network access |
| 4 | With page code allowed, a page can choose `GET` requests to the authorized address, and the server may change data |
| 5 | Where a DNS server, proxy or outside service passes data on cannot be seen |
| 6 | A secret in an unknown format, typed into free text, can pass the filter and reach an AI provider that the person consented to |
| 7 | The audit log is tamper-evident, not tamper-proof. A person with full access can replace the whole database. Without a checkpoint kept elsewhere, this is not noticed. A program that contains TreatMind can call internal parts directly |
| 8 | One shared access token means that an approval names "dashboard operator", not a person |
| 9 | Shodan's key is part of the address. A proxy that opens encrypted connections can log it. A crash dump or access to the process memory shows any credential |
| 10 | File tools read hostile files. The kernel limit stops network access, not every effect of a defect: such a tool could still read or write files that the current user can reach |

**Not verified**

| # | What |
|---|---|
| 1 | Every control of section 7 is a trial, on one Ubuntu system with an Intel or AMD processor. None is implemented |
| 2 | The kernel limit against `io_uring`, on ARM, on Kali, and under a normal user with the complete set of tools. A normal user was tried with a small example only |
| 3 | The browser gate inside the real Playwright tool, and the browsers' own background traffic and encrypted DNS |
| 4 | WAFW00F and Schemathesis with redirects; `mitmproxy` on the hostile page |
| 5 | Docker's behavior; live capture with Scapy; the full length of Lynis, also with its package test off |
| 6 | The 10 tools of groups B and C against the real services: Shodan, Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch, Splunk, WHOIS, RDAP and DNS, including further servers that they contact after a success |
| 7 | Both AI providers with a real account; Anthropic's sign-in methods other than `ANTHROPIC_API_KEY`; keys in PDF reports |
| 8 | Behavior of all tools without administrator rights |
| 9 | Everything on Windows 11 and Kali; ARM processors |
| 10 | Python 3.14 for `yara-python` and `ropper`; the full set on 3.12; Checkov on 3.13 |

**Consequences for you**

- The CLI changes: scripts that start network or web tools need the new options. This is a breaking change and will be in the changelog.
- The full set needs about 1.4 GB, plus 0.2 GB for Checkov and 0.4 GB for a browser.

# 20 Order of work after approval

1. Mandatory audit and the policy in the engine, for all supported entry points. Until step 2 is done, everything that needs a control asks.
2. Controls: kernel limit, library gate, browser gate, each with tests that try to get around it.
3. One document, consent, DNS, AI provider and credential fixes. Lynis, Checkov and `pwntools` changes.
4. Manifest, moved definitions, `pyproject.toml`, repair for Python 3.10 and 3.11.
5. Discovery, conflicts, dry run, installer, resume, reports.
6. Windows and Kali scripts with CI jobs.
7. Dashboard pages, deeper availability checks, status.
8. Installation in CI, measurement, controlled runs, full test suite, final reports.

# 21 Decisions

| # | Question | Proposal |
|---|---|---|
| 1 | One document: acknowledge the risk once for each address, or ask for each single request? | Once for each address, with the conditions of section 5 and at most 3 requests |
| 2 | Should every Nmap run ask until a real control exists? | Yes |
| 3 | Is a DNS server on a private address an outside service? | Yes, until you mark it as your own |
| 4 | Should file tools ask on Windows until a control is tested there? | Yes |
| 5 | Should `SecurityOrchestrator` enforce the policy too? Existing tests then need the preparation in section 15 | Yes. Otherwise a supported way around the policy remains |
| 6 | Should the internal parts keep the strict list that five tests define, with a warning and marked as internal? | Yes. The alternative is to change five existing tests |
| 7 | Should the proof of a controlled run end with every kernel **build**, as today, or only with a new kernel **series**? All other reasons to end are in section 13 | Only with a new series. The exact build stays in the record, and the report shows "system updated since". The tests of the controls end with every build in both cases. Until you approve this, today's rule applies |

# Appendix A: What is sent to whom

"Configured DNS servers" are the servers in the settings of this machine; they are usually somewhere else (section 8). Every operation that uses a name also sends that name to them. Every contacted service sees the network address of this machine. **"Sign-in" names how a key is sent. Keys are never part of the data column.**

| Operation | Recipient | Data | Sign-in |
|---|---|---|---|
| `whois.lookup_registration` | First `whois.iana.org`, then the server for the domain ending, unencrypted | Domain name | None |
| `ipwhois.lookup_address` | Team Cymru through DNS and `whois.cymru.com`, `whois.arin.net`, then the regional registry | IP address | None |
| `shodan.lookup_host` | `api.shodan.io` | IP address | Address parameter `key` in the encrypted request; required by Shodan. See section 9 |
| `censys.lookup_host` | `search.censys.io` | IP address | ID and secret as basic sign-in in the header `Authorization` |
| `virustotal.lookup_hash` | `www.virustotal.com` | SHA-256 of the file. The file is never uploaded | Header `x-apikey` |
| `abuseipdb.lookup_reputation` | `api.abuseipdb.com` | IP address | Header `Key` |
| `pip-audit.audit_dependencies` | `pypi.org` | Name and version of each listed package | None |
| `misp.search_attributes` | The configured MISP server | IP address or domain | Header `Authorization` |
| `elasticsearch.search_alerts` | The configured Elasticsearch server | IP address or domain, time range | Header `Authorization: ApiKey` |
| `splunk.search_alerts` | The configured Splunk server | IP address or domain, time range | Header `Authorization: Bearer` |
| `dns.lookup_records` | The configured DNS servers, which usually ask others. Not the target itself | The target's name, 6 queries | None |
| `nmap.scan_network` | The target; today also the configured DNS servers | Probes; addresses for reverse lookups, which will be off | None |
| `checkov.scan_configuration` | `pypi.org` | Today a version query, at most once an hour. The planned kernel limit stops it (section 10) | None |
| `pwntools.review_hardening` | `pypi.org`, weekly | A version query, which will be switched off | None |
| `lynis.audit_host` | Package servers of the system; `lynis-latest-version.cisofy.com` when a DNS tool is installed | Requests for package lists; a version query. Both will be switched off | None |
| `docker.inspect_container` | Docker service, local by default. A remote one must be in the scope | Container name | Docker's own settings |
| AI provider Anthropic | `api.anthropic.com`, or the address in `ANTHROPIC_BASE_URL` | Fixed instructions, assessment ID, objective, authorized scope (names, addresses, file paths), target type and internal ID, candidate tools, model settings; in headers: system, processor type, Python and library version | Header `Authorization`, set by the vendor's library |
| AI provider SovereignEG | `backend.sovereigneg.com` | The same; today also `OPENAI_ORG_ID` and `OPENAI_PROJECT_ID`, which will be removed | Header `Authorization: Bearer` |
| Schemathesis with a token | The target | The generated requests | Header `Authorization: Bearer`, from the named variable |
| Other web, API, SMB and LDAP operations | The target; a system proxy if set | The requests | None, or the LDAP sign-in that was approved |
| Installer | `pypi.org` and its file server | Names and versions of the packages | None |
| All other operations | Nobody | Nothing | None |

The sign-in was captured for Shodan and the two AI providers, and read in the code for Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch, Splunk and Schemathesis.

# Appendix B: Every package

R: "yes" means that the package and everything it needs are offered ready-made for 64-bit Intel and AMD processors. "Not asked" means that our own limit excludes that version. B, I and V are from Ubuntu 24.04 with Python 3.13 unless noted. **For Windows 11 and Kali, B, I and V are
`NOT_VERIFIED` for every package.**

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

"Decision" is the proposal for Linux with default settings and an authorized target, **after the named limit is implemented and tested**. Until then, everything that depends on it asks. The last three columns were measured on Ubuntu 24.04. Python itself and system helpers are not listed as programs. Tools whose lookup failed in the closed network may contact more servers when they succeed.

| Operation | Decision | Limited by | Names looked up, sent to the configured DNS servers | Programs started | Observed |
|---|---|---|---|---|---|
| `aiohttp.inspect_http` | Runs as one document, within the budget and after the risk was acknowledged; else asks | Library gate | none | none | 2 requests; follows redirects within the host, also to another port, with both |
| `angr.analyze_control_flow` | Runs | Kernel | none | none | No contact, no lasting change |
| `argon2-cffi.analyze_hash` | Runs | Kernel | none | none | No contact, no lasting change |
| `bcrypt.analyze_hash` | Runs | Kernel | none | none | No contact, no lasting change |
| `beautifulsoup4.inspect_html` | Runs as one document, within the budget and after the risk was acknowledged; else asks | Library gate | none | none | 1 request; no redirect followed |
| `capstone.disassemble` | Runs | Kernel | none | none | No contact, no lasting change |
| `capture-anomaly.detect_anomalies` | Runs | Kernel | none | none | No contact, no lasting change |
| `checkov.scan_configuration` | Runs | Kernel | `pypi.org` | `checkov`, `git` | Asks `pypi.org` for a newer version; writes a cache; looks for `git` |
| `cloudtrail.review_cloud_activity` | Runs | Kernel | none | none | No contact, no lasting change |
| `config-audit.audit_configuration` | Runs | Kernel | none | none | No contact, no lasting change |
| `construct.parse_header` | Runs | Kernel | none | none | No contact, no lasting change |
| `domain.normalize_domain` | Runs | Kernel | none | none | Writes a cache in the home folder |
| `dpkt.analyze_capture` | Runs | Kernel | none | none | No contact, no lasting change |
| `file-integrity.check_integrity` | Runs | Kernel | none | none | No contact, no lasting change |
| `file-triage.triage_file` | Runs | Kernel | none | none | No contact, no lasting change |
| `host-monitor.snapshot_host` | Runs | Kernel | none | none | Reads the processes and open ports of this machine |
| `httpx.inspect_http` | Runs as one document, within the budget and after the risk was acknowledged; else asks | Library gate | none | none | 2 requests; follows redirects within the host, also to another port |
| `impacket.negotiate_smb` | Runs | Library gate | none | none | One connection, no sign-in |
| `ioc-match.match_indicators` | Runs | Kernel | none | none | No contact, no lasting change |
| `keystone.assemble` | Runs | Kernel | none | none | No contact, no lasting change |
| `ldap3.inspect_directory` | Runs; sign-in asks | Library gate | none | none | One connection, no sign-in |
| `lief.analyze_format` | Runs | Kernel | none | none | No contact, no lasting change |
| `log-analysis.analyze_log` | Runs | Kernel | none | none | No contact, no lasting change |
| `netaddr.analyze_range` | Runs | Kernel | none | none | No contact, no lasting change |
| `netifaces.inventory_interfaces` | Runs | Kernel | none | none | Reads the network addresses of this machine |
| `oletools.analyze_macros` | Runs | Kernel | none | none | No contact, no lasting change |
| `passlib.analyze_hash` | Runs | Kernel | none | none | No contact, no lasting change |
| `pefile.analyze_pe` | Runs | Kernel | none | none | No contact, no lasting change |
| `playwright.inspect_browser` | Runs as one document, within the budget and after the risk was acknowledged; else asks | Browser gate | none | `node`, `chrome-headless-shell` | As Selenium. With the tested request gate: exactly 1 request |
| `pwntools.review_hardening` | Runs | Kernel | `pypi.org`, weekly | `file` | Asks `pypi.org` for a newer version once a week; none when switched off |
| `pyjwt.validate_jwt` | Runs | Kernel | none | none | No contact, no lasting change |
| `pyshark.dissect_capture` | Runs | Kernel | none | `tshark` | No contact, no lasting change |
| `python-jose.validate_jwt` | Runs | Kernel | none | none | No contact, no lasting change |
| `requests.inspect_http` | Runs as one document, within the budget and after the risk was acknowledged; else asks | Library gate | none | none | 2 requests; follows redirects within the host, also to another port |
| `ropper.list_gadgets` | Runs | Kernel | none | none | No contact, no lasting change |
| `scapy.inspect_packets` | Runs on a file; live capture asks | Kernel | none | none | Writes a cache in the home folder. Live capture was not measured |
| `sigma.evaluate_rules` | Runs | Kernel | none | none | No contact, no lasting change |
| `suricata.replay_capture` | Runs | Kernel | none | `suricata` | No contact, no lasting change |
| `unicorn.emulate_snippet` | Runs | Kernel | none | none | No contact, no lasting change |
| `volatility3.analyze_memory` | Runs | Kernel | none | `vol` | Writes a cache in the home folder |
| `x509-audit.audit_certificate` | Runs | Kernel | none | none | No contact, no lasting change |
| `yara.scan_rules` | Runs | Kernel | none | none | No contact, no lasting change |
| `yara-x.scan_rules` | Runs | Kernel | none | none | No contact, no lasting change |
| `abuseipdb.lookup_reputation` | Consent | None yet | `api.abuseipdb.com` | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `censys.lookup_host` | Consent | None yet | `search.censys.io` | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `dns.lookup_records` | Consent, unless every configured DNS server is marked as the owner's own | None yet | the target's name (6 queries) | none | Contacted only the DNS server. No contact with the target |
| `elasticsearch.search_alerts` | Consent | None yet | the configured server | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `ipwhois.lookup_address` | Consent | None yet | `…origin.asn.cymru.com` with the address in the name, `whois.cymru.com`, `whois.arin.net` | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `misp.search_attributes` | Consent | None yet | the configured server | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `pip-audit.audit_dependencies` | Consent | Arguments only | `pypi.org` | `pip-audit` | Tried to contact its service; the closed network did not let it through. No lasting change |
| `shodan.lookup_host` | Consent | None yet | `api.shodan.io` | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `splunk.search_alerts` | Consent | None yet | the configured server | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `virustotal.lookup_hash` | Consent | None yet | `www.virustotal.com` | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `whois.lookup_registration` | Consent | None yet | `whois.iana.org` | none | Tried to contact its service; the closed network did not let it through. No lasting change |
| `docker.inspect_container` | Asks | Arguments only | — | `docker` | **Not measured**: no Docker service in the test network |
| `frida.inspect_process` | Asks | Arguments only | none | none | Reads the list of all processes, stores a lasting identity file in the home folder, tries the system message bus and the USB service, unpacks a helper to `/tmp` |
| `lynis.audit_host` | Asks | Arguments only | package servers: `archive.ubuntu.com`, `security.ubuntu.com`, `download.docker.com` | many | Runs `apt-get update` on the host, writes to `/var/lib/apt`, `/var/run` and `/var/log`; starts more than 13,000 short helper programs |
| `mitmproxy.inspect_proxied` | Asks | Arguments only | none | `mitmdump` | 1 request through the local proxy; no redirect followed (from code) |
| `nmap.scan_network` | Asks | Arguments only | none | `nmap` | With version detection: 8 web requests to one port, one of them `POST`, and name lookups of the address. Without it and with `-n`: neither |
| `schemathesis.test_schema` | Asks | None yet | none | `git` | Called `GET /users/75/delete` because the specification lists it |
| `selenium.inspect_browser` | Asks | Arguments only | none | `chromedriver`, `node`, `chrome` | Page code sent `POST`, `PUT`, `DELETE`, a WebSocket and a request to another port |
| `wafw00f.fingerprint_waf` | Asks | Arguments only | none | `wafw00f` | 5 to 7 requests, 3 of them with attack strings |
