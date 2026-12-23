# Tool status report

Controlled runs on 23 December 2026, 05:08 UTC, with `treatmind-verify` in the environment that `tools/install_dependencies.py` built from the lock files. Mocked unit
tests do not count as proof here.

**These results are valid only for this system:** Ubuntu 24.04, Linux kernel 6.18, 64-bit Intel or AMD processor, Python 3.13.18, run as administrator. **Windows 11 and
Kali Linux: every tool is `NOT_VERIFIED`.** Results from other systems are listed separately below.

## Figures and definitions

| Activity | Question | Where | What counts |
|---|---|---|---|
| **Controlled run** (`treatmind-verify`) | Does the tool work? | Normal network of the test machine | The expected result came back |
| **Behavior measurement** (`scripts/measure_operations.py`) | What does the tool do on the machine and in the network? | Closed network without a way out, with system calls recorded | The tool was started and its actions were recorded, whether it succeeded or not |

A measurement is **never** proof that a tool works, and a controlled run is never proof that a tool is harmless.

| Group | Tools | Number | Measured completely | Measured in part | Not measured |
|---|---|---|---|---|---|
| **A. Operationally verified** | All tools except those below | **53** | 50 | 1: `pip-audit` | 2: `docker`, `ldap3` |
| **B. Controlled run failed** | `whois`, `ipwhois` | **2** | 0 | 2 | 0 |
| **C. Untested: no controlled run** | Shodan, Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch, Splunk | **7** | 0 | 7 | 0 |
| **Total** | | **62** | **50** | **10** | **2** |

- The earlier figure was 52. The difference is `dns`: it is now proven against a sample DNS server on the same machine (`--sample-dns`), so no outside server is needed.
- `whois` and `ipwhois` failed because the test network blocks these protocols.
- "In part" means that the service did not answer in the closed network, so only the first contacts are known. `docker` and `ldap3` had no server there.
- Several tools were proven against stand-ins on the same machine: a DNS server, LDAP server, SMB server, web server, and an empty container.
- 9 of the 62 tools depend on an outside service and are not proven against the real one: groups B and C. `pip-audit` is proven against the real `pypi.org`.
- The two AI providers, Anthropic and SovereignEG, are not tools and are not in these numbers. They were tested only against stand-in servers.

## Other systems

From the CI jobs that install everything and run each controlled test on sample data. No outside service was contacted there.

| System | Python | Proven | Not proven |
|---|---|---|---|
| Ubuntu 24.04, GitHub runner, normal user | 3.13 | 38 | Nmap, TShark, Suricata and Lynis were not installed; outside services |
| Kali Rolling, container, administrator | 3.14.11 | 38 | PyShark (does not work with Python 3.14); Nmap (its program did not start in the container, cause not confirmed); `ropper` and `netifaces` not installed; outside services |
| Windows Server, GitHub runner | 3.13 | 34 | **Checkov ends with status 2, cause unknown**; Suricata, Lynis, `mitmproxy` and `pwntools` are not offered on Windows; Nmap, TShark and `netifaces` were not installed; the sample DNS test does not exist there; outside services |

**Windows Server is not Windows 11, and a Kali container is not a Kali machine.** Run `tools/install_dependencies.py --verify` there.

## Controls

An operation runs by itself only when its control passed its own test on the running system. [What each operation does](OPERATION_BEHAVIOR.md) shows the measured behavior with
the controls in force: no tool with the kernel limit contacted anything.

| Permission on Linux | Tools |
|---|---|
| Runs by itself | 38 |
| Asks once for each address | 5: `requests`, `httpx`, `aiohttp`, `beautifulsoup4`, `playwright` |
| Needs consent for each recipient | 11 |
| Asks each time | 8: Nmap, `mitmproxy`, Selenium, WAFW00F, Schemathesis, Frida, Lynis, Docker |

On Windows and macOS no control was tested, so there every tool asks, except `pip-audit`, which needs consent.

## When a proof ends

A controlled run is stored with a fingerprint of its surroundings. When the fingerprint no longer matches, the status becomes `NOT_VERIFIED`. The old record is kept, and only a new controlled
run changes the status.

| Change | Effect |
|---|---|
| Python version or build; path of the environment | Ends |
| Version of the tool's own package; path, size or date of its program | Ends |
| TreatMind's source file for this tool | Ends |
| Other TreatMind code | Stays |
| Operating system type or release, processor type, C library | Ends |
| Kernel **series**, such as 6.18 to 6.19 | Ends |
| Kernel **build** within the same series | Stays, and the page says that the system was updated since |
| Time | Stays. The report shows the date of the run |
| Another machine or system | Never counts there |

**Not noticed:** a new version of a package that the tool only depends on, a new browser revision, and a change inside Checkov's own environment that leaves its start file as it is. Repeat
the run by hand after such a change.

The tests of the **controls** follow a stricter rule. They run again in every new process, so a new kernel build is always tested before anything relies on it.

## Other counts

These counts overlap. Do not add them together.

| Count | Number |
|---|---|
| Red Team only / Blue Team only / both | 20 / 23 / 19 |
| Integrations in the code, installed, registered | 62 each |
| Ready without further settings | 46 |
| Need a setting, credential or input | 15 |
| Need a running service: Docker | 1 |

## What the proof does not say

- **Not that a tool is harmless.** Lynis starts thousands of small programs, and browsers run code. See [What each operation does](OPERATION_BEHAVIOR.md).
- Not that it works with other inputs or on another system.
- `playwright` used Chromium revision 1243 in place of the 1260 that Playwright 1.66 expects.

## About the figure 67

The project brief gives 67 as a preliminary total and refers to a Master Documentation file. That file is not in this repository, so the figure could not be
checked. The code holds **62** unique tools. The 11 tools in the agent's default registry are part of these 62.

## What still needs action

- Run `treatmind-verify --tool whois --tool ipwhois --allow-external` on a network that allows these protocols. It names the recipients that need consent.
- Set the variables in `.env.example` for the seven services, then run `treatmind-verify --allow-external`.
- Run both setup scripts and `--verify` on Windows 11 and on Kali.

## Every tool

| Tool | ID | Team | Category | Version | Proven | Permission on Linux | Limit | Evidence or reason |
|---|---|---|---|---|---|---|---|---|
| API schema testing | `schemathesis` | Red | API assessment | 4.36.5 | Yes | Asks each time | Library gate | A schema-derived request to the loopback API succeeds. |
| Test process lookup | `frida` | Red | Binary analysis | 17.32.2 | Yes | Asks each time | Arguments only | A test process started for this case is found. |
| Instruction encoding | `keystone` | Red | Binary analysis | 0.9.2 | Yes | Runs | Kernel | 'nop' encodes to 90. |
| ELF hardening review | `pwntools` | Red | Binary analysis | 4.15.1 | Yes | Runs | Kernel | The sample ELF's symbol is read. |
| Gadget inventory | `ropper` | Red | Binary analysis | 1.13.13 | Yes | Runs | Kernel | Gadgets are found in the sample ELF. |
| SMB negotiation check | `impacket` | Red | Infrastructure | 0.13.1 | Yes | Runs | Library gate | A loopback SMB server completes a negotiation. |
| LDAP inspection | `ldap3` | Red | Infrastructure | 2.9.1 | Yes | Runs | Library gate | The configured directory server accepts a connection. |
| Nmap network scan | `nmap` | Red | Network assessment | 7.94 | Yes | Asks each time | Arguments only | The loopback web server's port is reported open. |
| Censys host lookup | `censys` | Red | Reconnaissance | 2.3.0 | Not tested | Needs consent | Library gate | Needs `CENSYS_API_ID`, `CENSYS_API_SECRET` |
| DNS lookup | `dns` | Red | Reconnaissance | 2.9.2 | Yes | Needs consent | Library gate | sample.example resolves through a sample DNS server on this machine. |
| IP registration lookup | `ipwhois` | Red | Reconnaissance | 1.3.0 | Failed | Needs consent | Library gate | The test network blocks this protocol or host |
| Shodan host lookup | `shodan` | Red | Reconnaissance | 1.31.0 | Not tested | Needs consent | Library gate | Needs `SHODAN_API_KEY` |
| WHOIS lookup | `whois` | Red | Reconnaissance | 0.9.6 | Failed | Needs consent | Library gate | The test network blocks this protocol or host |
| HTTP metadata inspection (aiohttp) | `aiohttp` | Red | Web assessment | 3.14.5 | Yes | Asks for each address | Library gate | The loopback page is retrieved and its missing security headers are reported. |
| HTTP metadata inspection (HTTPX) | `httpx` | Red | Web assessment | 0.29.0 | Yes | Asks for each address | Library gate | The loopback page is retrieved and its missing security headers are reported. |
| Local proxy inspection | `mitmproxy` | Red | Web assessment | 12.3.2 | Yes | Asks each time | Arguments only | The loopback page is retrieved through a local mitmdump. |
| Browser check (Playwright) | `playwright` | Red | Web assessment | 1.66.1 | Yes | Asks for each address | Browser gate | Headless Chromium loads the loopback page. |
| HTTP metadata inspection | `requests` | Red | Web assessment | 2.34.2 | Yes | Asks for each address | Library gate | The loopback page is retrieved and its missing security headers are reported. |
| Browser check (Selenium) | `selenium` | Red | Web assessment | 4.55.0 | Yes | Asks each time | Arguments only | Headless Chrome loads the loopback page. |
| WAF fingerprinting | `wafw00f` | Red | Web assessment | 2.4.2 | Yes | Asks each time | Arguments only | The loopback site is probed and no firewall is reported. |
| Infrastructure-as-code scan | `checkov` | Blue | Cloud security | 3.4.15 | Yes | Runs | Kernel | The unpinned base image is reported. |
| CloudTrail review | `cloudtrail` | Blue | Cloud security | 0.1.0 | Yes | Runs | Kernel | The StopLogging call is detected. |
| Sigma detection | `sigma` | Blue | Detection engineering | 2.5.0 | Yes | Runs | Kernel | The encoded PowerShell and log-cleared events match. |
| File integrity check | `file-integrity` | Blue | Digital forensics | 0.1.0 | Yes | Runs | Kernel | The changed file is reported. |
| Memory forensics | `volatility3` | Blue | Digital forensics | 2.28.2 | Yes | Runs | Kernel | The kernel banner is located in the synthetic image. |
| Configuration audit | `config-audit` | Blue | Hardening | 0.1.0 | Yes | Runs | Kernel | Root SSH login is reported. |
| Host hardening audit | `lynis` | Blue | Hardening | 3.0.9 | Yes | Asks each time | Arguments only | A hardening index is calculated for this host. |
| Certificate audit | `x509-audit` | Blue | Hardening | 50.0.2 | Yes | Runs | Kernel | The expired certificate is reported. |
| Log analysis | `log-analysis` | Blue | Log analysis | 0.1.0 | Yes | Runs | Kernel | The brute-force login is detected. |
| File triage | `file-triage` | Blue | Malware analysis | 0.1.0 | Yes | Runs | Kernel | An executable named like a document is flagged. |
| Office macro analysis | `oletools` | Blue | Malware analysis | 0.60.2 | Yes | Runs | Kernel | An automatic macro is found in the sample source. |
| YARA scan | `yara` | Blue | Malware analysis | 4.5.4 | Yes | Runs | Kernel | The harmless EICAR test string is matched. |
| YARA-X scan | `yara-x` | Blue | Malware analysis | 1.25.0 | Yes | Runs | Kernel | The harmless EICAR test string is matched. |
| Host snapshot | `host-monitor` | Blue | Monitoring | 7.2.2 | Yes | Runs | Kernel | This host's processes are listed. |
| Capture anomaly detection | `capture-anomaly` | Blue | Network detection | 1.9.8 | Yes | Runs | Kernel | The port scan and the beacon are detected. |
| Suricata replay | `suricata` | Blue | Network detection | 7.0.3 | Yes | Runs | Kernel | The path-traversal request raises an alert. |
| Elasticsearch alert search | `elasticsearch` | Blue | SIEM | — | Not tested | Needs consent | Library gate | Needs `TREATMIND_ELASTIC_URL`, `TREATMIND_ELASTIC_API_KEY` |
| Splunk alert search | `splunk` | Blue | SIEM | — | Not tested | Needs consent | Library gate | Needs `TREATMIND_SPLUNK_URL`, `TREATMIND_SPLUNK_API_KEY` |
| AbuseIPDB lookup | `abuseipdb` | Blue | Threat intelligence | — | Not tested | Needs consent | Library gate | Needs `TREATMIND_ABUSEIPDB_API_KEY` |
| Indicator matching | `ioc-match` | Blue | Threat intelligence | 0.1.0 | Yes | Runs | Kernel | The feed's address is found in the sample log. |
| MISP search | `misp` | Blue | Threat intelligence | — | Not tested | Needs consent | Library gate | Needs `TREATMIND_MISP_URL`, `TREATMIND_MISP_API_KEY` |
| VirusTotal hash lookup | `virustotal` | Blue | Threat intelligence | — | Not tested | Needs consent | Library gate | Needs `TREATMIND_VIRUSTOTAL_API_KEY` |
| Dependency audit | `pip-audit` | Blue | Vulnerability management | 2.10.1 | Yes | Needs consent | Arguments only | Advisories for jinja2 2.4.1 are found. |
| Argon2 parameter analysis | `argon2-cffi` | Both | Authentication | 25.1.0 | Yes | Runs | Kernel | A synthetic Argon2id hash is analyzed. |
| bcrypt parameter analysis | `bcrypt` | Both | Authentication | 5.0.0 | Yes | Runs | Kernel | A synthetic hash is generated and verified. |
| Password hash analysis | `passlib` | Both | Authentication | 1.9.6 | Yes | Runs | Kernel | A synthetic hash is identified and verified. |
| JWT validation (PyJWT) | `pyjwt` | Both | Authentication | 2.15.1 | Yes | Runs | Kernel | A freshly signed token validates without findings. |
| JOSE validation | `python-jose` | Both | Authentication | 3.5.0 | Yes | Runs | Kernel | A freshly signed token validates without findings. |
| Control-flow analysis | `angr` | Both | Binary analysis | 10.0.9 | Yes | Runs | Kernel | A control-flow graph is recovered from the sample ELF. |
| Disassembly | `capstone` | Both | Binary analysis | 5.0.9 | Yes | Runs | Kernel | The sample's first instruction decodes as push. |
| Binary header parsing | `construct` | Both | Binary analysis | 2.10.70 | Yes | Runs | Kernel | The sample ELF's header is parsed. |
| Executable format analysis | `lief` | Both | Binary analysis | 1.0.0 | Yes | Runs | Kernel | The sample ELF's .text section is found. |
| PE static analysis | `pefile` | Both | Binary analysis | 2024.8.26 | Yes | Runs | Kernel | The sample PE is identified as x86_64. |
| Snippet emulation | `unicorn` | Both | Binary analysis | 2.1.4 | Yes | Runs | Kernel | Emulating 'mov eax, 7' leaves 7 in the register. |
| Container inspection | `docker` | Both | Infrastructure | 29.10.1 | Yes | Asks each time | Arguments only | The named test container is inspected. |
| PCAP analysis | `dpkt` | Both | Network analysis | 1.9.8 | Yes | Runs | Kernel | All 36 packets are parsed as TCP. |
| Network range analysis | `netaddr` | Both | Network analysis | 1.3.0 | Yes | Runs | Kernel | 192.0.2.0/24 is analyzed. |
| Interface inventory | `netifaces` | Both | Network analysis | 0.11.0 | Yes | Runs | Kernel | A local interface is described. |
| TShark protocol analysis | `pyshark` | Both | Network analysis | 4.2.2 | Yes | Runs | Kernel | All 36 packets are dissected and HTTP is recognized. |
| Scapy packet inspection | `scapy` | Both | Network analysis | 2.8.0 | Yes | Runs | Kernel | The SYN scan in the capture is flagged. |
| Domain normalization | `domain` | Both | Reconnaissance | 5.4.0 | Yes | Runs | Kernel | www.example.com is split into its registered domain and subdomain. |
| HTML structure inspection | `beautifulsoup4` | Both | Web assessment | 4.15.0 | Yes | Asks for each address | Library gate | The loopback page's title and form are parsed. |
