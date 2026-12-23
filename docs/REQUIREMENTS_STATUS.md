# Requirements status

Compared with the exact text of the project brief on 23 December 2026. **The project is not complete.** Phases 9 to 14 were
never received.

## Phases 9 to 14: text missing

The brief that arrived breaks off inside section 8.10 and continues with Phase 15:

> - Proper loading and erro PHASE 15 — GITHUB INTEGRATION AND DEVELOPMENT WORKFLOW

Everything between "erro" and "PHASE 15" is gone, including the end of section 8.10. The stored original message, the
repository, its history and the connected Google Drive were searched, and no copy was found. Nothing in this work was built for
these phases, because their content is unknown.

`PHASE_PROGRESS.md` and the files `PHASE10` to `PHASE14` in this folder also use the numbers 9 to 14. They belong to an earlier
plan with a different numbering and are **not** the missing phases.

| Phase | Status |
|---|---|
| 9, 10, 11, 12, 13, 14 | **Blocked.** The text is needed before the work can be planned, checked or called done |
| 8.10, last part | The visible part is done. Anything listed after "Proper loading and erro…" is unknown |

The opening of the brief names goals that these phases may cover: a reliable AI agent, accurate health reporting, comprehensive
testing, and documentation. The work already done in those areas may need changes once the text is known.

## Phases that were received

| Phase | Status | Still open |
|---|---|---|
| 0 Rules | Followed | None known |
| 1 Audit | Done | None. There is no Dockerfile, Compose file, `setup.py` or `package.json` in the repository to audit |
| 2 Dependencies | Done on Linux, with an installer | Windows 11 and Kali machines were not tested; Windows Server and a Kali container were |
| 3 Inventory | Partly done | The Master Documentation is missing, so the 67 entries could not be compared. 62 tools are in the code |
| 4 Tool activation | Partly done | 9 of 62 tools are not proven. Input and output formats are shared by all tools and are not described per tool (step 10) |
| 5 Unified registry | Done | None known |
| 6 Events | Done | None known |
| 7 Live stream | Done | None known |
| 8.1 to 8.9 Frontend | Done | None known |
| 8.10 Frontend quality | Visible part done | See above |
| 15 GitHub workflow | Done, except the merge | The merge waits for approval |

## Limitations

**Tools**

1. WHOIS and RDAP failed their controlled run, because the test network blocks them. DNS was proven against a sample server only.
2. Shodan, Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch and Splunk have never run against the real service.
3. The AI provider has never been tried with a real account. All its tests use simulated answers.
4. A target that is reachable only through a proxy cannot be checked with the two browser tools.

**Assessments**

5. An assessment stops at the first tool that fails.
6. Cancelling waits for the tool that is running to finish.
7. Reports can be created only until the dashboard restarts. Reports that already exist stay available.
8. At most two assessments run at the same time.

**Rules and audit**

9. Nmap, WAFW00F, Selenium, `mitmproxy`, Docker, Lynis, Frida and `pip-audit` are limited by their arguments only. An approval permits the run; nothing blocks unexpected traffic.
10. The library gate does not cover native code.
11. A server can change data on any request, including an acknowledged `GET` or `HEAD`.
12. The audit log is tamper-evident, not tamper-proof. Without a checkpoint kept elsewhere, a complete replacement is not noticed.
13. A secret in an unknown format, typed into free text, can pass the filter and reach an AI provider that the person consented to.

**Installation**

14. Lock files exist only for Python 3.13 on 64-bit Intel and AMD processors. Kali now ships Python 3.14, where pip chooses the versions without hashes, `ropper` is not offered, and PyShark 0.6 does not work. On Windows Server, Checkov installs but its controlled run fails with status 2; the cause is not known.

**Platform**

15. The dashboard and the complete test suite were tested on Linux only. The controls exist for Linux only, so on other systems nearly every operation asks.
16. The dashboard serves plain HTTP on the local machine only and has one shared access token. There are no user accounts or roles.
17. Signing in is needed again after a restart.
18. One dashboard process per database, on a local disk.

## Waiting for a decision by the owner

- The text of Phases 9 to 14, and the Master Documentation if it exists.
- Merging the pull request.
- Deleting three outdated files that nothing uses: `treatmind_security_engine/agent/frontend/app`,
  `treatmind_security_engine/agent/frontend/styles` and `tests/test_agent_web_dashboard` (none has a file extension).
- Adding a licence.
