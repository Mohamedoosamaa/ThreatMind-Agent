# What each operation really does

Written by `scripts/measure_operations.py` on 2026-12-23: Ubuntu 24.04.5 LTS, x86_64, Python 3.13.18, as administrator.

Each controlled run took place in a private network that contains only the machine itself, with the limits of TreatMind in force. A stand-in DNS server wrote down every name, and system calls were recorded. The table shows what these versions did with this input on this system. It is not a proof for other versions, inputs or systems.

**60 of 62 tools were measured: 50 completely and 10 in part.** In part means that a lookup had no real answer in the closed network, so the tool may contact more servers when it succeeds. This is not the number of working tools; [the tool status](TOOL_STATUS_REPORT.md) explains that.

Not measured: `docker` (Set TREATMIND_VERIFY_CONTAINER to the name of a local test container to verify this tool); `ldap3` (Set TREATMIND_LDAP_URL to a test directory server to verify this tool).

Python itself and small system helpers are not listed as programs. Some names belong to the start scripts of this machine's browser. "Refused" lists what a program tried and the limit stopped; many programs try to reach local system services such as the name service cache.

| Operation | Limit | Measured | Contacts | Names looked up | Programs started | Refused |
|---|---|---|---|---|---|---|
| `abuseipdb.lookup_reputation` | library | in part | DNS server, outside host, port 443 | `api.abuseipdb.com` | none | none |
| `aiohttp.inspect_http` | library | completely | sample service on this machine | none | none | none |
| `angr.analyze_control_flow` | kernel | completely | none | none | none | none |
| `argon2-cffi.analyze_hash` | kernel | completely | none | none | none | none |
| `bcrypt.analyze_hash` | kernel | completely | none | none | none | none |
| `beautifulsoup4.inspect_html` | library | completely | sample service on this machine | none | none | none |
| `capstone.disassemble` | kernel | completely | none | none | none | none |
| `capture-anomaly.detect_anomalies` | kernel | completely | none | none | none | none |
| `censys.lookup_host` | library | in part | DNS server, outside host, port 443 | `search.censys.io` | none | none |
| `checkov.scan_configuration` | kernel | completely | none | none | `checkov` | local socket, network socket |
| `cloudtrail.review_cloud_activity` | kernel | completely | none | none | none | none |
| `config-audit.audit_configuration` | kernel | completely | none | none | none | none |
| `construct.parse_header` | kernel | completely | none | none | none | none |
| `dns.lookup_records` | library | completely | DNS server | `example.com` | none | none |
| `docker.inspect_container` | arguments | no | none | none | `docker` | none |
| `domain.normalize_domain` | kernel | completely | none | none | none | network socket |
| `dpkt.analyze_capture` | kernel | completely | none | none | none | none |
| `elasticsearch.search_alerts` | library | in part | DNS server, outside host, port 443 | `elastic.measurement.example` | none | none |
| `file-integrity.check_integrity` | kernel | completely | none | none | none | none |
| `file-triage.triage_file` | kernel | completely | none | none | none | none |
| `frida.inspect_process` | arguments | completely | local service /tmp/idun-0/control, sample service on this machine | none | `idund`, `sleep` | none |
| `host-monitor.snapshot_host` | kernel | completely | none | none | none | none |
| `httpx.inspect_http` | library | completely | sample service on this machine | none | none | none |
| `impacket.negotiate_smb` | library | completely | sample service on this machine | none | none | none |
| `ioc-match.match_indicators` | kernel | completely | none | none | none | none |
| `ipwhois.lookup_address` | library | in part | DNS server, outside host, port 43, outside host, port 443 | `8.8.8.8.origin.asn.cymru.com`, `whois.arin.net`, `whois.cymru.com` | none | none |
| `keystone.assemble` | kernel | completely | none | none | none | none |
| `ldap3.inspect_directory` | library | no | none | none | none | none |
| `lief.analyze_format` | kernel | completely | none | none | none | none |
| `log-analysis.analyze_log` | kernel | completely | none | none | none | none |
| `lynis.audit_host` | arguments | completely | DNS server | `localhost` | `apt-get`, `awk`, `cat`, `chmod`, `curl`, `cut`, `date`, `dnsdomainname`, `docker`, `dpkg`, `dpkg-query`, `echo`, `egrep`, `expr`, `find`, `getent`, `getopt`, `grep`, `grpck`, `head`, `hostname`, `id`, `iptables`, `locale`, `ls`, `lsb_release`, `lsblk`, `lsof`, `lynis`, `mktemp`, `mount`, `openssl`, `passwd`, `perl`, `pgrep`, `php`, `ps`, `pwck`, `readlink`, `realpath`, `rm`, `runlevel`, `sed`, `shasum`, `sort`, `stat`, `sysctl`, `systemctl`, `systemd-analyze`, `systemd-detect-virt`, `tail`, `tr`, `uniq`, `wc`, `wget`, `which`, `xargs`, `zgrep` | local socket |
| `misp.search_attributes` | library | in part | DNS server, outside host, port 443 | `misp.measurement.example` | none | none |
| `mitmproxy.inspect_proxied` | arguments | completely | sample service on this machine | none | `mitmdump` | none |
| `netaddr.analyze_range` | kernel | completely | none | none | none | none |
| `netifaces.inventory_interfaces` | kernel | completely | none | none | none | none |
| `nmap.scan_network` | arguments | completely | sample service on this machine | none | `nmap` | none |
| `oletools.analyze_macros` | kernel | completely | none | none | none | none |
| `passlib.analyze_hash` | kernel | completely | none | none | none | none |
| `pefile.analyze_pe` | kernel | completely | none | none | none | none |
| `pip-audit.audit_dependencies` | arguments | in part | DNS server, outside host, port 443 | `pypi.org` | `pip-audit` | none |
| `playwright.inspect_browser` | browser | completely | sample service on this machine | none | `chrome-headless-shell`, `chrome-headless-shell.real`, `keep-sandbox-on`, `network-process-on-tmp.sh`, `node`, `perl`, `stat` | none |
| `pwntools.review_hardening` | kernel | completely | none | none | `file` | none |
| `pyjwt.validate_jwt` | kernel | completely | none | none | none | none |
| `pyshark.dissect_capture` | kernel | completely | none | none | `tshark` | local socket |
| `python-jose.validate_jwt` | kernel | completely | none | none | none | none |
| `requests.inspect_http` | library | completely | sample service on this machine | none | none | none |
| `ropper.list_gadgets` | kernel | completely | none | none | none | none |
| `scapy.inspect_packets` | kernel | completely | none | none | none | none |
| `schemathesis.test_schema` | library | completely | sample service on this machine | none | none | none |
| `selenium.inspect_browser` | arguments | completely | sample service on this machine | none | `chrome`, `chrome_crashpad_handler`, `chromedriver`, `chromium`, `id`, `keep-sandbox-on`, `network-process-on-tmp.sh`, `node`, `perl`, `stat` | none |
| `shodan.lookup_host` | library | in part | DNS server, outside host, port 443 | `api.shodan.io` | none | none |
| `sigma.evaluate_rules` | kernel | completely | none | none | none | none |
| `splunk.search_alerts` | library | in part | DNS server, outside host, port 443 | `splunk.measurement.example` | none | none |
| `suricata.replay_capture` | kernel | completely | none | none | `suricata` | none |
| `unicorn.emulate_snippet` | kernel | completely | none | none | none | none |
| `virustotal.lookup_hash` | library | in part | DNS server, outside host, port 443 | `www.virustotal.com` | none | none |
| `volatility3.analyze_memory` | kernel | completely | none | none | `vol` | none |
| `wafw00f.fingerprint_waf` | arguments | completely | sample service on this machine | none | `wafw00f` | none |
| `whois.lookup_registration` | library | in part | DNS server, outside host, port 43 | `whois.iana.org` | none | none |
| `x509-audit.audit_certificate` | kernel | completely | none | none | none | none |
| `yara.scan_rules` | kernel | completely | none | none | none | none |
| `yara-x.scan_rules` | kernel | completely | none | none | none | none |
