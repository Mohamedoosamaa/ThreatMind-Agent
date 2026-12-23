# Tool status report

Controlled runs on 23 December 2026, 02:19 to 02:20 UTC, with `treatmind-verify --allow-external`. Code: commit `92cef32`; later commits changed
only documents and the way the dashboard stops (`agent/web_dashboard.py`). No tool code changed, and all stored results still match. Mocked unit tests do not count as proof here.

**These results are valid only for this system:** Ubuntu 24.04, Linux kernel 6.18.44 (build 5705), 64-bit Intel or AMD processor, run as
administrator. 61 tools use Python 3.13.18. Checkov uses its own environment with Python 3.12.3. **Windows 11 and Kali Linux: every tool is
`NOT_VERIFIED`.**

## Figures and definitions

The same text is in `DEPENDENCY_MANAGEMENT_PLAN.md`, section 13.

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

Use **52 of 62** for this system, and **51** when the question is about Python 3.13.

## History of the numbers

| Number | Where it appeared | Status |
|---|---|---|
| 51 | First dashboard screenshot. `netifaces` was not installed there | Was right at that time |
| 52 | First final report. It added `netifaces` from a separate Python 3.10 environment | Was wrong: another environment does not count |
| 52 | After `netifaces` was installed in the main environment | Right as a total, but wrongly described as "all on Python 3.13" |
| 51 | Revision 3 of the dependency plan: the part on Python 3.13 | Right, but unclear next to the total |
| **52 = 51 + 1** | This report and the plan since revision 4 | **Current** |
| 60 and 61 | Plan, sections 13 and 2 | Right, but about measured behavior, not about working tools |

## When a proof ends

The same text is in `DEPENDENCY_MANAGEMENT_PLAN.md`, section 13. "Section 7" and "decision 7" refer to that plan.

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

## Other counts

These counts overlap. Do not add them together.

| Count | Number |
|---|---|
| Red Team only / Blue Team only / both | 20 / 23 / 19 |
| Integrations in the code, installed, registered | 62 each |
| Ready with the default policy | 31 |
| Installed and configured, but off until an operator allows them | 17 |
| Need configuration | 14 |

## What the proof does not say

- **Not that a tool is harmless.** A measurement showed that Lynis runs `apt-get update` on the host, that browsers run the code of a page, and that Nmap's version
  detection sends web requests. See `DEPENDENCY_MANAGEMENT_PLAN.md`, sections 2 and 7.
- Not that it works with other inputs, without administrator rights, or on another system.
- Several tools were proven against stand-ins on the same machine: a local LDAP server, SMB server, web server, and an empty container.
- `playwright` used Chromium revision 1243 in place of the 1260 that Playwright 1.66 expects.
- `netifaces` was built from source with a C compiler.

## About the figure 67

The project brief gives 67 as a preliminary total and refers to a Master Documentation file. That file is not in this repository, so the figure could not be
checked. The code holds **62** unique tools. The 11 tools in the agent's default registry are part of these 62.

## What still needs action

- Run `treatmind-verify --tool dns --tool whois --tool ipwhois --allow-external` on a network that allows these protocols.
- Set the variables in `.env.example` for the seven services, then run `treatmind-verify --allow-external`.
- Run all tools on Windows 11 and on Kali.

## Shared dependencies

A library is counted once, as the tool it belongs to, or not at all when it is only a helper: `dpkt` (its own tool, and used by `capture-anomaly`), `requests` (its own
tool, and used by the threat intelligence and SIEM lookups), `psutil`, `PyYAML`.

## Every tool

| Tool | ID | Also known as | Team | Category | Type | Version | Installed | Registered | Readiness | Proven | Proven on | Evidence or reason |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| API schema testing | `schemathesis` | — | Red | API assessment | Python library | 4.36.5 | Yes | Yes | Off by policy | Yes | Python 3.13 | A schema-derived request to the loopback API succeeds. |
| Test process lookup | `frida` | — | Red | Binary analysis | Python library | 17.32.1 | Yes | Yes | Needs configuration | Yes | Python 3.13 | A test process started for this case is found. |
| Instruction encoding | `keystone` | `keystone-engine` | Red | Binary analysis | Python library | 0.9.2 | Yes | Yes | Needs configuration | Yes | Python 3.13 | 'nop' encodes to 90. |
| ELF hardening review | `pwntools` | — | Red | Binary analysis | Python library | 4.15.1 | Yes | Yes | Ready | Yes | Python 3.13 | The sample ELF's symbol is read. |
| Gadget inventory | `ropper` | — | Red | Binary analysis | Python library | 1.13.13 | Yes | Yes | Ready | Yes | Python 3.13 | Gadgets are found in the sample ELF. |
| SMB negotiation check | `impacket` | — | Red | Infrastructure | Python library | 0.13.1 | Yes | Yes | Off by policy | Yes | Python 3.13 | A loopback SMB server completes a negotiation. |
| LDAP inspection | `ldap3` | — | Red | Infrastructure | Python library | 2.9.1 | Yes | Yes | Off by policy | Yes | Python 3.13 | The configured directory server accepts a connection. |
| Nmap network scan | `nmap` | `python-nmap` | Red | Network assessment | External program | 7.94 | Yes | Yes | Off by policy | Yes | Python 3.13 | The loopback web server's port is reported open. |
| Censys host lookup | `censys` | — | Red | Reconnaissance | External service | 2.3.0 | Yes | Yes | Needs configuration | Not tested | — | Needs `CENSYS_API_ID`, `CENSYS_API_SECRET` |
| DNS lookup | `dns` | `dnspython` | Red | Reconnaissance | Python library | 2.9.2 | Yes | Yes | Ready | Failed | — | The test network blocks this protocol or host |
| IP registration lookup | `ipwhois` | — | Red | Reconnaissance | Python library | 1.3.0 | Yes | Yes | Off by policy | Failed | — | The test network blocks this protocol or host |
| Shodan host lookup | `shodan` | — | Red | Reconnaissance | External service | 1.31.0 | Yes | Yes | Needs configuration | Not tested | — | Needs `SHODAN_API_KEY` |
| WHOIS lookup | `whois` | `python-whois` | Red | Reconnaissance | Python library | 0.9.6 | Yes | Yes | Off by policy | Failed | — | The test network blocks this protocol or host |
| HTTP metadata inspection (aiohttp) | `aiohttp` | — | Red | Web assessment | Python library | 3.14.5 | Yes | Yes | Off by policy | Yes | Python 3.13 | The loopback page is retrieved and its missing security headers are reported. |
| HTTP metadata inspection (HTTPX) | `httpx` | — | Red | Web assessment | Python library | 0.29.0 | Yes | Yes | Off by policy | Yes | Python 3.13 | The loopback page is retrieved and its missing security headers are reported. |
| Local proxy inspection | `mitmproxy` | — | Red | Web assessment | Python library | 12.3.2 | Yes | Yes | Needs configuration | Yes | Python 3.13 | The loopback page is retrieved through a local mitmdump. |
| Browser check (Playwright) | `playwright` | — | Red | Web assessment | Python library | 1.66.1 | Yes | Yes | Off by policy | Yes | Python 3.13 | Headless Chromium loads the loopback page. |
| HTTP metadata inspection | `requests` | — | Red | Web assessment | Python library | 2.34.2 | Yes | Yes | Off by policy | Yes | Python 3.13 | The loopback page is retrieved and its missing security headers are reported. |
| Browser check (Selenium) | `selenium` | — | Red | Web assessment | Python library | 4.55.0 | Yes | Yes | Off by policy | Yes | Python 3.13 | Headless Chrome loads the loopback page. |
| WAF fingerprinting | `wafw00f` | — | Red | Web assessment | Python library | 2.4.2 | Yes | Yes | Off by policy | Yes | Python 3.13 | The loopback site is probed and no firewall is reported. |
| Infrastructure-as-code scan | `checkov` | — | Blue | Cloud security | External program | 3.4.15 | Yes | Yes | Ready | Yes | Python 3.12 | The unpinned base image is reported. |
| CloudTrail review | `cloudtrail` | — | Blue | Cloud security | Built in | 0.1.0 | Yes | Yes | Ready | Yes | Python 3.13 | The StopLogging call is detected. |
| Sigma detection | `sigma` | `pysigma` | Blue | Detection engineering | Python library | 2.5.0 | Yes | Yes | Ready | Yes | Python 3.13 | The encoded PowerShell and log-cleared events match. |
| File integrity check | `file-integrity` | — | Blue | Digital forensics | Built in | 0.1.0 | Yes | Yes | Ready | Yes | Python 3.13 | The changed file is reported. |
| Memory forensics | `volatility3` | `vol` | Blue | Digital forensics | Python library | 2.28.2 | Yes | Yes | Ready | Yes | Python 3.13 | The kernel banner is located in the synthetic image. |
| Configuration audit | `config-audit` | — | Blue | Hardening | Built in | 0.1.0 | Yes | Yes | Ready | Yes | Python 3.13 | Root SSH login is reported. |
| Host hardening audit | `lynis` | — | Blue | Hardening | External program | 3.0.9 | Yes | Yes | Off by policy | Yes | Python 3.13 | A hardening index is calculated for this host. |
| Certificate audit | `x509-audit` | `cryptography` | Blue | Hardening | Python library | 50.0.2 | Yes | Yes | Ready | Yes | Python 3.13 | The expired certificate is reported. |
| Log analysis | `log-analysis` | — | Blue | Log analysis | Built in | 0.1.0 | Yes | Yes | Ready | Yes | Python 3.13 | The brute-force login is detected. |
| File triage | `file-triage` | — | Blue | Malware analysis | Built in | 0.1.0 | Yes | Yes | Ready | Yes | Python 3.13 | An executable named like a document is flagged. |
| Office macro analysis | `oletools` | — | Blue | Malware analysis | Python library | 0.60.2 | Yes | Yes | Ready | Yes | Python 3.13 | An automatic macro is found in the sample source. |
| YARA scan | `yara` | `yara-python` | Blue | Malware analysis | Python library | 4.5.4 | Yes | Yes | Ready | Yes | Python 3.13 | The harmless EICAR test string is matched. |
| YARA-X scan | `yara-x` | — | Blue | Malware analysis | Python library | 1.25.0 | Yes | Yes | Ready | Yes | Python 3.13 | The harmless EICAR test string is matched. |
| Host snapshot | `host-monitor` | `psutil` | Blue | Monitoring | Python library | 7.2.2 | Yes | Yes | Ready | Yes | Python 3.13 | This host's processes are listed. |
| Capture anomaly detection | `capture-anomaly` | `dpkt` | Blue | Network detection | Python library | 1.9.8 | Yes | Yes | Ready | Yes | Python 3.13 | The port scan and the beacon are detected. |
| Suricata replay | `suricata` | — | Blue | Network detection | External program | 7.0.3 | Yes | Yes | Ready | Yes | Python 3.13 | The path-traversal request raises an alert. |
| Elasticsearch alert search | `elasticsearch` | — | Blue | SIEM | External service | — | Yes | Yes | Needs configuration | Not tested | — | Needs `TREATMIND_ELASTIC_URL`, `TREATMIND_ELASTIC_API_KEY` |
| Splunk alert search | `splunk` | — | Blue | SIEM | External service | — | Yes | Yes | Needs configuration | Not tested | — | Needs `TREATMIND_SPLUNK_URL`, `TREATMIND_SPLUNK_API_KEY` |
| AbuseIPDB lookup | `abuseipdb` | — | Blue | Threat intelligence | External service | — | Yes | Yes | Needs configuration | Not tested | — | Needs `TREATMIND_ABUSEIPDB_API_KEY` |
| Indicator matching | `ioc-match` | — | Blue | Threat intelligence | Built in | 0.1.0 | Yes | Yes | Needs configuration | Yes | Python 3.13 | The feed's address is found in the sample log. |
| MISP search | `misp` | — | Blue | Threat intelligence | External service | — | Yes | Yes | Needs configuration | Not tested | — | Needs `TREATMIND_MISP_URL`, `TREATMIND_MISP_API_KEY` |
| VirusTotal hash lookup | `virustotal` | — | Blue | Threat intelligence | External service | — | Yes | Yes | Needs configuration | Not tested | — | Needs `TREATMIND_VIRUSTOTAL_API_KEY` |
| Dependency audit | `pip-audit` | — | Blue | Vulnerability management | Python library | 2.10.1 | Yes | Yes | Off by policy | Yes | Python 3.13 | Advisories for jinja2 2.4.1 are found. |
| Argon2 parameter analysis | `argon2-cffi` | — | Both | Authentication | Python library | 25.1.0 | Yes | Yes | Ready | Yes | Python 3.13 | A synthetic Argon2id hash is analyzed. |
| bcrypt parameter analysis | `bcrypt` | — | Both | Authentication | Python library | 5.0.0 | Yes | Yes | Ready | Yes | Python 3.13 | A synthetic hash is generated and verified. |
| Password hash analysis | `passlib` | — | Both | Authentication | Python library | 1.9.6 | Yes | Yes | Ready | Yes | Python 3.13 | A synthetic hash is identified and verified. |
| JWT validation (PyJWT) | `pyjwt` | `PyJWT` | Both | Authentication | Python library | 2.15.1 | Yes | Yes | Needs configuration | Yes | Python 3.13 | A freshly signed token validates without findings. |
| JOSE validation | `python-jose` | — | Both | Authentication | Python library | 3.5.0 | Yes | Yes | Needs configuration | Yes | Python 3.13 | A freshly signed token validates without findings. |
| Control-flow analysis | `angr` | — | Both | Binary analysis | Python library | 10.0.9 | Yes | Yes | Off by policy | Yes | Python 3.13 | A control-flow graph is recovered from the sample ELF. |
| Disassembly | `capstone` | — | Both | Binary analysis | Python library | 5.0.9 | Yes | Yes | Ready | Yes | Python 3.13 | The sample's first instruction decodes as push. |
| Binary header parsing | `construct` | — | Both | Binary analysis | Python library | 2.10.70 | Yes | Yes | Ready | Yes | Python 3.13 | The sample ELF's header is parsed. |
| Executable format analysis | `lief` | — | Both | Binary analysis | Python library | 1.0.0 | Yes | Yes | Ready | Yes | Python 3.13 | The sample ELF's .text section is found. |
| PE static analysis | `pefile` | — | Both | Binary analysis | Python library | 2024.8.26 | Yes | Yes | Ready | Yes | Python 3.13 | The sample PE is identified as x86_64. |
| Snippet emulation | `unicorn` | — | Both | Binary analysis | Python library | 2.1.4 | Yes | Yes | Needs configuration | Yes | Python 3.13 | Emulating 'mov eax, 7' leaves 7 in the register. |
| Container inspection | `docker` | — | Both | Infrastructure | External program | 29.10.1 | Yes | Yes | Off by policy | Yes | Python 3.13 | The named test container is inspected. |
| PCAP analysis | `dpkt` | — | Both | Network analysis | Python library | 1.9.8 | Yes | Yes | Ready | Yes | Python 3.13 | All 36 packets are parsed as TCP. |
| Network range analysis | `netaddr` | — | Both | Network analysis | Python library | 1.3.0 | Yes | Yes | Ready | Yes | Python 3.13 | 192.0.2.0/24 is analyzed. |
| Interface inventory | `netifaces` | — | Both | Network analysis | Python library | 0.11.0 | Yes | Yes | Ready | Yes | Python 3.13 | A local interface is described. |
| TShark protocol analysis | `pyshark` | `tshark` | Both | Network analysis | External program | 4.2.2 | Yes | Yes | Ready | Yes | Python 3.13 | All 36 packets are dissected and HTTP is recognized. |
| Scapy packet inspection | `scapy` | — | Both | Network analysis | Python library | 2.8.0 | Yes | Yes | Ready | Yes | Python 3.13 | The SYN scan in the capture is flagged. |
| Domain normalization | `domain` | `tldextract` | Both | Reconnaissance | Python library | 5.4.0 | Yes | Yes | Ready | Yes | Python 3.13 | www.example.com is split into its registered domain and subdomain. |
| HTML structure inspection | `beautifulsoup4` | — | Both | Web assessment | Python library | 4.15.0 | Yes | Yes | Off by policy | Yes | Python 3.13 | The loopback page's title and form are parsed. |
