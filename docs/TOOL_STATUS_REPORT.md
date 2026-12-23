# Tool status report

Measured on 23 December 2026 on Ubuntu 24.04 with Python 3.13, using `treatmind-verify --allow-external`. Each tool was run for real
against sample data or a service on the same machine. Mocked unit tests do not count as proof here.

## Counts

These counts overlap. Do not add them together.

| Count | Number |
|---|---|
| Unique integrated tools | **62** |
| Red Team only | 20 |
| Blue Team only | 23 |
| Used by both teams | 19 |
| Registered in the platform catalog | 62 |
| Installed on the test machine | 61 |
| Ready with the default policy | 30 |
| Installed, but off until an operator allows them | 17 |
| Missing configuration | 14 |
| Not installed (`netifaces`) | 1 |
| Proven to work: passed a controlled run on Python 3.13 | **51** |
| Proven to work on Python 3.10 only (`netifaces`) | 1 |
| Failed the controlled run | 3 |
| Never tested against the real service | 7 |
| Not supported on the platform | 0 |

Red Team has 39 tools available and Blue Team has 42, because 19 tools serve both.

## About the figure 67

The project brief gives 67 as a preliminary total and refers to a Master Documentation file. That file is not in this
repository, so the figure could not be checked. The code holds **62** unique tools. The 11 tools in the agent's default
registry are part of these 62, not extra ones.

## What still needs action

- **DNS, WHOIS and RDAP** (`dns`, `whois`, `ipwhois`) failed because the test network blocks them. Run
  `treatmind-verify --tool dns --tool whois --tool ipwhois --allow-external` on a normal network.
- **Seven services need an account**: Shodan, Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch and Splunk. Their code is
  tested against simulated responses only. Set the variables in `.env.example`, then run `treatmind-verify --allow-external`.
- **`netifaces`** has no build for Python 3.13. See `NETIFACES_COMPATIBILITY_REPORT.md`.

## Test setup used

- `docker`: a container made from an empty local image, named in `TREATMIND_VERIFY_CONTAINER`.
- `ldap3`: a local OpenLDAP server, named in `TREATMIND_LDAP_URL`. This run found and fixed a defect: the check without
  credentials always reported a failure.
- `playwright`: Chromium revision 1243 in place of the 1260 that Playwright 1.66 expects.
- `checkov`: in its own virtual environment, because its dependencies conflict with other tools.

## Every tool

"Proven" means that the real tool ran under control and returned the expected result.

| Tool | ID | Team | Category | Version | Readiness | Proven | Evidence or reason |
|---|---|---|---|---|---|---|---|
| API schema testing | `schemathesis` | Red | API assessment | 4.36.5 | Off by policy | Yes | A schema-derived request to the loopback API succeeds. |
| Test process lookup | `frida` | Red | Binary analysis | 17.32.1 | Needs configuration | Yes | A test process started for this case is found. |
| Instruction encoding | `keystone` | Red | Binary analysis | 0.9.2 | Needs configuration | Yes | 'nop' encodes to 90. |
| ELF hardening review | `pwntools` | Red | Binary analysis | 4.15.1 | Ready | Yes | The sample ELF's symbol is read. |
| Gadget inventory | `ropper` | Red | Binary analysis | 1.13.13 | Ready | Yes | Gadgets are found in the sample ELF. |
| SMB negotiation check | `impacket` | Red | Infrastructure | 0.13.1 | Off by policy | Yes | A loopback SMB server completes a negotiation. |
| LDAP inspection | `ldap3` | Red | Infrastructure | 2.9.1 | Off by policy | Yes | The configured directory server accepts a connection. |
| Nmap network scan | `nmap` | Red | Network assessment | 7.94 | Off by policy | Yes | The loopback web server's port is reported open. |
| Censys host lookup | `censys` | Red | Reconnaissance | 2.3.0 | Needs configuration | Not tested | Needs `CENSYS_API_ID`, `CENSYS_API_SECRET` |
| DNS lookup | `dns` | Red | Reconnaissance | 2.9.2 | Ready | Failed | The test network blocks this protocol or host |
| IP registration lookup | `ipwhois` | Red | Reconnaissance | 1.3.0 | Off by policy | Failed | The test network blocks this protocol or host |
| Shodan host lookup | `shodan` | Red | Reconnaissance | 1.31.0 | Needs configuration | Not tested | Needs `SHODAN_API_KEY` |
| WHOIS lookup | `whois` | Red | Reconnaissance | 0.9.6 | Off by policy | Failed | The test network blocks this protocol or host |
| HTTP metadata inspection (aiohttp) | `aiohttp` | Red | Web assessment | 3.14.5 | Off by policy | Yes | The loopback page is retrieved and its missing security headers are reported. |
| HTTP metadata inspection (HTTPX) | `httpx` | Red | Web assessment | 0.29.0 | Off by policy | Yes | The loopback page is retrieved and its missing security headers are reported. |
| Local proxy inspection | `mitmproxy` | Red | Web assessment | 12.3.2 | Needs configuration | Yes | The loopback page is retrieved through a local mitmdump. |
| Browser check (Playwright) | `playwright` | Red | Web assessment | 1.66.1 | Off by policy | Yes | Headless Chromium loads the loopback page. |
| HTTP metadata inspection | `requests` | Red | Web assessment | 2.34.2 | Off by policy | Yes | The loopback page is retrieved and its missing security headers are reported. |
| Browser check (Selenium) | `selenium` | Red | Web assessment | 4.55.0 | Off by policy | Yes | Headless Chrome loads the loopback page. |
| WAF fingerprinting | `wafw00f` | Red | Web assessment | 2.4.2 | Off by policy | Yes | The loopback site is probed and no firewall is reported. |
| Infrastructure-as-code scan | `checkov` | Blue | Cloud security | 3.4.15 | Ready | Yes | The unpinned base image is reported. |
| CloudTrail review | `cloudtrail` | Blue | Cloud security | 0.1.0 | Ready | Yes | The StopLogging call is detected. |
| Sigma detection | `sigma` | Blue | Detection engineering | 2.5.0 | Ready | Yes | The encoded PowerShell and log-cleared events match. |
| File integrity check | `file-integrity` | Blue | Digital forensics | 0.1.0 | Ready | Yes | The changed file is reported. |
| Memory forensics | `volatility3` | Blue | Digital forensics | 2.28.2 | Ready | Yes | The kernel banner is located in the synthetic image. |
| Configuration audit | `config-audit` | Blue | Hardening | 0.1.0 | Ready | Yes | Root SSH login is reported. |
| Host hardening audit | `lynis` | Blue | Hardening | 3.0.9 | Off by policy | Yes | A hardening index is calculated for this host. |
| Certificate audit | `x509-audit` | Blue | Hardening | 50.0.2 | Ready | Yes | The expired certificate is reported. |
| Log analysis | `log-analysis` | Blue | Log analysis | 0.1.0 | Ready | Yes | The brute-force login is detected. |
| File triage | `file-triage` | Blue | Malware analysis | 0.1.0 | Ready | Yes | An executable named like a document is flagged. |
| Office macro analysis | `oletools` | Blue | Malware analysis | 0.60.2 | Ready | Yes | An automatic macro is found in the sample source. |
| YARA scan | `yara` | Blue | Malware analysis | 4.5.4 | Ready | Yes | The harmless EICAR test string is matched. |
| YARA-X scan | `yara-x` | Blue | Malware analysis | 1.25.0 | Ready | Yes | The harmless EICAR test string is matched. |
| Host snapshot | `host-monitor` | Blue | Monitoring | 7.2.2 | Ready | Yes | This host's processes are listed. |
| Capture anomaly detection | `capture-anomaly` | Blue | Network detection | 1.9.8 | Ready | Yes | The port scan and the beacon are detected. |
| Suricata replay | `suricata` | Blue | Network detection | 7.0.3 | Ready | Yes | The path-traversal request raises an alert. |
| Elasticsearch alert search | `elasticsearch` | Blue | SIEM | — | Needs configuration | Not tested | Needs `TREATMIND_ELASTIC_URL`, `TREATMIND_ELASTIC_API_KEY` |
| Splunk alert search | `splunk` | Blue | SIEM | — | Needs configuration | Not tested | Needs `TREATMIND_SPLUNK_URL`, `TREATMIND_SPLUNK_API_KEY` |
| AbuseIPDB lookup | `abuseipdb` | Blue | Threat intelligence | — | Needs configuration | Not tested | Needs `TREATMIND_ABUSEIPDB_API_KEY` |
| Indicator matching | `ioc-match` | Blue | Threat intelligence | 0.1.0 | Needs configuration | Yes | The feed's address is found in the sample log. |
| MISP search | `misp` | Blue | Threat intelligence | — | Needs configuration | Not tested | Needs `TREATMIND_MISP_URL`, `TREATMIND_MISP_API_KEY` |
| VirusTotal hash lookup | `virustotal` | Blue | Threat intelligence | — | Needs configuration | Not tested | Needs `TREATMIND_VIRUSTOTAL_API_KEY` |
| Dependency audit | `pip-audit` | Blue | Vulnerability management | 2.10.1 | Off by policy | Yes | Advisories for jinja2 2.4.1 are found. |
| Argon2 parameter analysis | `argon2-cffi` | Both | Authentication | 25.1.0 | Ready | Yes | A synthetic Argon2id hash is analyzed. |
| bcrypt parameter analysis | `bcrypt` | Both | Authentication | 5.0.0 | Ready | Yes | A synthetic hash is generated and verified. |
| Password hash analysis | `passlib` | Both | Authentication | 1.9.6 | Ready | Yes | A synthetic hash is identified and verified. |
| JWT validation (PyJWT) | `pyjwt` | Both | Authentication | 2.15.1 | Needs configuration | Yes | A freshly signed token validates without findings. |
| JOSE validation | `python-jose` | Both | Authentication | 3.5.0 | Needs configuration | Yes | A freshly signed token validates without findings. |
| Control-flow analysis | `angr` | Both | Binary analysis | 10.0.9 | Off by policy | Yes | A control-flow graph is recovered from the sample ELF. |
| Disassembly | `capstone` | Both | Binary analysis | 5.0.9 | Ready | Yes | The sample's first instruction decodes as push. |
| Binary header parsing | `construct` | Both | Binary analysis | 2.10.70 | Ready | Yes | The sample ELF's header is parsed. |
| Executable format analysis | `lief` | Both | Binary analysis | 1.0.0 | Ready | Yes | The sample ELF's .text section is found. |
| PE static analysis | `pefile` | Both | Binary analysis | 2024.8.26 | Ready | Yes | The sample PE is identified as x86_64. |
| Snippet emulation | `unicorn` | Both | Binary analysis | 2.1.4 | Needs configuration | Yes | Emulating 'mov eax, 7' leaves 7 in the register. |
| Container inspection | `docker` | Both | Infrastructure | 29.10.1 | Off by policy | Yes | The named test container is inspected. |
| PCAP analysis | `dpkt` | Both | Network analysis | 1.9.8 | Ready | Yes | All 36 packets are parsed as TCP. |
| Network range analysis | `netaddr` | Both | Network analysis | 1.3.0 | Ready | Yes | 192.0.2.0/24 is analyzed. |
| Interface inventory | `netifaces` | Both | Network analysis | — | Not installed | Yes (3.10) | Passed on Python 3.10; no build for 3.13 |
| TShark protocol analysis | `pyshark` | Both | Network analysis | 4.2.2 | Ready | Yes | All 36 packets are dissected and HTTP is recognized. |
| Scapy packet inspection | `scapy` | Both | Network analysis | 2.8.0 | Ready | Yes | The SYN scan in the capture is flagged. |
| Domain normalization | `domain` | Both | Reconnaissance | 5.4.0 | Ready | Yes | www.example.com is split into its registered domain and subdomain. |
| HTML structure inspection | `beautifulsoup4` | Both | Web assessment | 4.15.0 | Off by policy | Yes | The loopback page's title and form are parsed. |
