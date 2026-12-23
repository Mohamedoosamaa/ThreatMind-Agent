# Tool status report

Measured on 23 December 2026 on Ubuntu 24.04 with Python 3.13.18, using `treatmind-verify --allow-external`. All 62 tools were
tried **in one run on the same machine**. 61 of them use the Python 3.13.18 environment. Checkov runs in its own environment with Python
**3.12.3**; earlier versions of this report wrongly counted it as proven on 3.13. Each tool was run for real against sample data or a service on the same machine.
Mocked unit tests do not count as proof here.

## Counts

These counts overlap. Do not add them together.

| Count | Number |
|---|---|
| Total unique tools | **62** |
| Red Team only | 20 |
| Blue Team only | 23 |
| Used by both teams | 19 |
| Implemented integrations | 62 |
| Installed | 62 |
| Registered in the platform catalog | 62 |
| Ready with the default policy | 31 |
| Installed and configured, but off until an operator allows them | 17 |
| Need configuration | 14 |
| **Operational: passed a controlled run** | **52** |
| Failed the controlled run | 3 |
| Never tested | 7 |
| Unavailable | 0 |
| Not supported on this platform | 0 |
| Incomplete: written, but never confirmed against the real service | 10 |

52 + 3 + 7 = 62. The 10 incomplete ones are the 3 that failed and the 7 that were never tested.

## Why earlier numbers said 51 and 52

The dashboard showed **51** and an earlier report said **52**. Both came from the same runs, counted differently:

- The dashboard counts only tools proven in the environment it runs in. `netifaces` was not installed there, so it showed 51.
- The report added a run of `netifaces` in a separate Python 3.10 environment. That was wrong, because a proof is valid only for
  the environment it was made in. The report also said that `netifaces` has no build for Python 3.13. That was wrong too: no
  ready-made package exists, but it builds from source with a C compiler.

`netifaces` is now installed and tested in the main environment, so the dashboard and this report agree on **52**.
The dashboard now names the Python version next to the number. Your number depends on what is installed and configured on
your machine.

## About the figure 67

The project brief gives 67 as a preliminary total and refers to a Master Documentation file. That file is not in this
repository, so the figure could not be checked. The code holds **62** unique tools. The 11 tools in the agent's default
registry are part of these 62, not extra ones.

## What still needs action

- **DNS, WHOIS and RDAP** (`dns`, `whois`, `ipwhois`) failed because the test network blocks them. Run
  `treatmind-verify --tool dns --tool whois --tool ipwhois --allow-external` on a normal network.
- **Seven services need an account**: Shodan, Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch and Splunk. Their code is
  tested against simulated responses only. Set the variables in `.env.example`, then run `treatmind-verify --allow-external`.

## Test setup used

- `docker`: a container made from an empty local image, named in `TREATMIND_VERIFY_CONTAINER`.
- `ldap3`: a local OpenLDAP server, named in `TREATMIND_LDAP_URL`.
- `playwright`: Chromium revision 1243 in place of the 1260 that Playwright 1.66 expects.
- `checkov`: in its own virtual environment with Python 3.12.3, because its dependencies conflict with other tools.
- `lynis`: ran as administrator. A later measurement showed that it also runs `apt-get update` on the host, so it is not read-only.
- `netifaces`: built from source.

## Shared dependencies

Several tools use the same library. The library is counted once, as the tool it belongs to, or not at all when it is only a
helper: `dpkt` (its own tool, and used by `capture-anomaly`), `requests` (its own tool, and used by the threat intelligence and
SIEM lookups), `psutil`, `PyYAML`.

## Every tool

"Proven" means that the real tool ran under control and returned the expected result.

| Tool | ID | Also known as | Team | Category | Type | Version | Installed | Registered | Readiness | Proven | Evidence or reason |
|---|---|---|---|---|---|---|---|---|---|---|---|
| API schema testing | `schemathesis` | — | Red | API assessment | Python library | 4.36.5 | Yes | Yes | Off by policy | Yes | A schema-derived request to the loopback API succeeds. |
| Test process lookup | `frida` | — | Red | Binary analysis | Python library | 17.32.1 | Yes | Yes | Needs configuration | Yes | A test process started for this case is found. |
| Instruction encoding | `keystone` | `keystone-engine` | Red | Binary analysis | Python library | 0.9.2 | Yes | Yes | Needs configuration | Yes | 'nop' encodes to 90. |
| ELF hardening review | `pwntools` | — | Red | Binary analysis | Python library | 4.15.1 | Yes | Yes | Ready | Yes | The sample ELF's symbol is read. |
| Gadget inventory | `ropper` | — | Red | Binary analysis | Python library | 1.13.13 | Yes | Yes | Ready | Yes | Gadgets are found in the sample ELF. |
| SMB negotiation check | `impacket` | — | Red | Infrastructure | Python library | 0.13.1 | Yes | Yes | Off by policy | Yes | A loopback SMB server completes a negotiation. |
| LDAP inspection | `ldap3` | — | Red | Infrastructure | Python library | 2.9.1 | Yes | Yes | Off by policy | Yes | The configured directory server accepts a connection. |
| Nmap network scan | `nmap` | `python-nmap` | Red | Network assessment | External program | 7.94 | Yes | Yes | Off by policy | Yes | The loopback web server's port is reported open. |
| Censys host lookup | `censys` | — | Red | Reconnaissance | External service | 2.3.0 | Yes | Yes | Needs configuration | Not tested | Needs `CENSYS_API_ID`, `CENSYS_API_SECRET` |
| DNS lookup | `dns` | `dnspython` | Red | Reconnaissance | Python library | 2.9.2 | Yes | Yes | Ready | Failed | The test network blocks this protocol or host |
| IP registration lookup | `ipwhois` | — | Red | Reconnaissance | Python library | 1.3.0 | Yes | Yes | Off by policy | Failed | The test network blocks this protocol or host |
| Shodan host lookup | `shodan` | — | Red | Reconnaissance | External service | 1.31.0 | Yes | Yes | Needs configuration | Not tested | Needs `SHODAN_API_KEY` |
| WHOIS lookup | `whois` | `python-whois` | Red | Reconnaissance | Python library | 0.9.6 | Yes | Yes | Off by policy | Failed | The test network blocks this protocol or host |
| HTTP metadata inspection (aiohttp) | `aiohttp` | — | Red | Web assessment | Python library | 3.14.5 | Yes | Yes | Off by policy | Yes | The loopback page is retrieved and its missing security headers are reported. |
| HTTP metadata inspection (HTTPX) | `httpx` | — | Red | Web assessment | Python library | 0.29.0 | Yes | Yes | Off by policy | Yes | The loopback page is retrieved and its missing security headers are reported. |
| Local proxy inspection | `mitmproxy` | — | Red | Web assessment | Python library | 12.3.2 | Yes | Yes | Needs configuration | Yes | The loopback page is retrieved through a local mitmdump. |
| Browser check (Playwright) | `playwright` | — | Red | Web assessment | Python library | 1.66.1 | Yes | Yes | Off by policy | Yes | Headless Chromium loads the loopback page. |
| HTTP metadata inspection | `requests` | — | Red | Web assessment | Python library | 2.34.2 | Yes | Yes | Off by policy | Yes | The loopback page is retrieved and its missing security headers are reported. |
| Browser check (Selenium) | `selenium` | — | Red | Web assessment | Python library | 4.55.0 | Yes | Yes | Off by policy | Yes | Headless Chrome loads the loopback page. |
| WAF fingerprinting | `wafw00f` | — | Red | Web assessment | Python library | 2.4.2 | Yes | Yes | Off by policy | Yes | The loopback site is probed and no firewall is reported. |
| Infrastructure-as-code scan | `checkov` | — | Blue | Cloud security | External program | 3.4.15 | Yes | Yes | Ready | Yes | The unpinned base image is reported. |
| CloudTrail review | `cloudtrail` | — | Blue | Cloud security | Built in | 0.1.0 | Yes | Yes | Ready | Yes | The StopLogging call is detected. |
| Sigma detection | `sigma` | `pysigma` | Blue | Detection engineering | Python library | 2.5.0 | Yes | Yes | Ready | Yes | The encoded PowerShell and log-cleared events match. |
| File integrity check | `file-integrity` | — | Blue | Digital forensics | Built in | 0.1.0 | Yes | Yes | Ready | Yes | The changed file is reported. |
| Memory forensics | `volatility3` | `vol` | Blue | Digital forensics | Python library | 2.28.2 | Yes | Yes | Ready | Yes | The kernel banner is located in the synthetic image. |
| Configuration audit | `config-audit` | — | Blue | Hardening | Built in | 0.1.0 | Yes | Yes | Ready | Yes | Root SSH login is reported. |
| Host hardening audit | `lynis` | — | Blue | Hardening | External program | 3.0.9 | Yes | Yes | Off by policy | Yes | A hardening index is calculated for this host. |
| Certificate audit | `x509-audit` | `cryptography` | Blue | Hardening | Python library | 50.0.2 | Yes | Yes | Ready | Yes | The expired certificate is reported. |
| Log analysis | `log-analysis` | — | Blue | Log analysis | Built in | 0.1.0 | Yes | Yes | Ready | Yes | The brute-force login is detected. |
| File triage | `file-triage` | — | Blue | Malware analysis | Built in | 0.1.0 | Yes | Yes | Ready | Yes | An executable named like a document is flagged. |
| Office macro analysis | `oletools` | — | Blue | Malware analysis | Python library | 0.60.2 | Yes | Yes | Ready | Yes | An automatic macro is found in the sample source. |
| YARA scan | `yara` | `yara-python` | Blue | Malware analysis | Python library | 4.5.4 | Yes | Yes | Ready | Yes | The harmless EICAR test string is matched. |
| YARA-X scan | `yara-x` | — | Blue | Malware analysis | Python library | 1.25.0 | Yes | Yes | Ready | Yes | The harmless EICAR test string is matched. |
| Host snapshot | `host-monitor` | `psutil` | Blue | Monitoring | Python library | 7.2.2 | Yes | Yes | Ready | Yes | This host's processes are listed. |
| Capture anomaly detection | `capture-anomaly` | `dpkt` | Blue | Network detection | Python library | 1.9.8 | Yes | Yes | Ready | Yes | The port scan and the beacon are detected. |
| Suricata replay | `suricata` | — | Blue | Network detection | External program | 7.0.3 | Yes | Yes | Ready | Yes | The path-traversal request raises an alert. |
| Elasticsearch alert search | `elasticsearch` | — | Blue | SIEM | External service | — | Yes | Yes | Needs configuration | Not tested | Needs `TREATMIND_ELASTIC_URL`, `TREATMIND_ELASTIC_API_KEY` |
| Splunk alert search | `splunk` | — | Blue | SIEM | External service | — | Yes | Yes | Needs configuration | Not tested | Needs `TREATMIND_SPLUNK_URL`, `TREATMIND_SPLUNK_API_KEY` |
| AbuseIPDB lookup | `abuseipdb` | — | Blue | Threat intelligence | External service | — | Yes | Yes | Needs configuration | Not tested | Needs `TREATMIND_ABUSEIPDB_API_KEY` |
| Indicator matching | `ioc-match` | — | Blue | Threat intelligence | Built in | 0.1.0 | Yes | Yes | Needs configuration | Yes | The feed's address is found in the sample log. |
| MISP search | `misp` | — | Blue | Threat intelligence | External service | — | Yes | Yes | Needs configuration | Not tested | Needs `TREATMIND_MISP_URL`, `TREATMIND_MISP_API_KEY` |
| VirusTotal hash lookup | `virustotal` | — | Blue | Threat intelligence | External service | — | Yes | Yes | Needs configuration | Not tested | Needs `TREATMIND_VIRUSTOTAL_API_KEY` |
| Dependency audit | `pip-audit` | — | Blue | Vulnerability management | Python library | 2.10.1 | Yes | Yes | Off by policy | Yes | Advisories for jinja2 2.4.1 are found. |
| Argon2 parameter analysis | `argon2-cffi` | — | Both | Authentication | Python library | 25.1.0 | Yes | Yes | Ready | Yes | A synthetic Argon2id hash is analyzed. |
| bcrypt parameter analysis | `bcrypt` | — | Both | Authentication | Python library | 5.0.0 | Yes | Yes | Ready | Yes | A synthetic hash is generated and verified. |
| Password hash analysis | `passlib` | — | Both | Authentication | Python library | 1.9.6 | Yes | Yes | Ready | Yes | A synthetic hash is identified and verified. |
| JWT validation (PyJWT) | `pyjwt` | `PyJWT` | Both | Authentication | Python library | 2.15.1 | Yes | Yes | Needs configuration | Yes | A freshly signed token validates without findings. |
| JOSE validation | `python-jose` | — | Both | Authentication | Python library | 3.5.0 | Yes | Yes | Needs configuration | Yes | A freshly signed token validates without findings. |
| Control-flow analysis | `angr` | — | Both | Binary analysis | Python library | 10.0.9 | Yes | Yes | Off by policy | Yes | A control-flow graph is recovered from the sample ELF. |
| Disassembly | `capstone` | — | Both | Binary analysis | Python library | 5.0.9 | Yes | Yes | Ready | Yes | The sample's first instruction decodes as push. |
| Binary header parsing | `construct` | — | Both | Binary analysis | Python library | 2.10.70 | Yes | Yes | Ready | Yes | The sample ELF's header is parsed. |
| Executable format analysis | `lief` | — | Both | Binary analysis | Python library | 1.0.0 | Yes | Yes | Ready | Yes | The sample ELF's .text section is found. |
| PE static analysis | `pefile` | — | Both | Binary analysis | Python library | 2024.8.26 | Yes | Yes | Ready | Yes | The sample PE is identified as x86_64. |
| Snippet emulation | `unicorn` | — | Both | Binary analysis | Python library | 2.1.4 | Yes | Yes | Needs configuration | Yes | Emulating 'mov eax, 7' leaves 7 in the register. |
| Container inspection | `docker` | — | Both | Infrastructure | External program | 29.10.1 | Yes | Yes | Off by policy | Yes | The named test container is inspected. |
| PCAP analysis | `dpkt` | — | Both | Network analysis | Python library | 1.9.8 | Yes | Yes | Ready | Yes | All 36 packets are parsed as TCP. |
| Network range analysis | `netaddr` | — | Both | Network analysis | Python library | 1.3.0 | Yes | Yes | Ready | Yes | 192.0.2.0/24 is analyzed. |
| Interface inventory | `netifaces` | — | Both | Network analysis | Python library | 0.11.0 | Yes | Yes | Ready | Yes | A local interface is described. |
| TShark protocol analysis | `pyshark` | `tshark` | Both | Network analysis | External program | 4.2.2 | Yes | Yes | Ready | Yes | All 36 packets are dissected and HTTP is recognized. |
| Scapy packet inspection | `scapy` | — | Both | Network analysis | Python library | 2.8.0 | Yes | Yes | Ready | Yes | The SYN scan in the capture is flagged. |
| Domain normalization | `domain` | `tldextract` | Both | Reconnaissance | Python library | 5.4.0 | Yes | Yes | Ready | Yes | www.example.com is split into its registered domain and subdomain. |
| HTML structure inspection | `beautifulsoup4` | — | Both | Web assessment | Python library | 4.15.0 | Yes | Yes | Off by policy | Yes | The loopback page's title and form are parsed. |
