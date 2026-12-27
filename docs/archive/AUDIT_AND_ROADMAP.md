# Audit and roadmap

State of each component at the start of this work (`main`), what changed, and how it was checked. What is still open is in
[Requirements status](../REQUIREMENTS_STATUS.md).

| Component | At the start | Problems | Change | Checked by |
|---|---|---|---|---|
| Test isolation | Python sockets were guarded | Nmap could still be started against an outside address | The guard refuses that too | `test_network_guard.py` |
| Continuous integration | Failing | Four tests failed on Python 3.10: its URL parser rejects an empty query | Handle the empty query before parsing | Full suite on 3.10 to 3.13 |
| Assessment engine | Working | A file that a tool does not support failed the whole assessment | Record the step as skipped | Runtime tests, live run |
| Scope and policy | Working, with two gaps | The two browser checks could contact hosts outside the scope: Selenium through a system proxy, Playwright through a redirect | Both gaps closed; policy decisions are now visible as events | Real-browser tests in `test_web.py`, existing policy tests |
| Red Team tools | 39 scanners, shared ones included | Only mocked for several. Defects in 6 (angr and unicorn deadline, Frida, PyShark, WAFW00F, dpkt) and in the LDAP check | Fixed; controlled test for each | `treatmind-verify` |
| Blue Team tools | Category existed, no tools | No integrations | 23 tools added | `treatmind-verify`, `test_blue_team.py` |
| Tool registry | 11 tools | 28 scanners were invisible to the dashboard | Platform catalog with all 62 | `test_platform_catalog.py` |
| Tool status | One combined value | Installed looked the same as working | Seven separate fields, proof kept with each run | `test_platform_api.py` |
| Event service | Per assessment only | No global order, filter or retention | Central event log | `test_event_service.py` |
| Live updates | One stream per assessment, short-lived | No platform-wide stream | `/api/v1/events/stream` | Stream tests, browser |
| Frontend | One basic page | Most data was not shown | Rebuilt; 13 sections, all on real data | `test_frontend_browser.py` in a real browser at four widths |
| Evidence | Had to be stored by hand | Nothing was collected from tools | Cleaned output stored with its hash | API tests |
| Reports | JSON, HTML, CSV, PDF | PDF failed without ReportLab, with no warning in advance | The page now says so | API tests |
| System health | No health check | - | Eleven checks; required and optional parts are weighed differently | Health tests in `test_platform_api.py` |
| Agent planner | Working, rules by default | An AI provider was never shown as unverified | Its real use is now tracked and shown | Health tests |
| Database | Working | Findings and targets were not stored | Added in new tables; the schema version is unchanged | Existing persistence tests, API tests |
| Docker setup | None in the repository | - | None made; not requested in the text received | - |
| Dependencies | Optional groups per family | No Blue Team group | `blue` group added | `scripts/verify_package.py` |

## Next steps

1. Recover the text of Phases 9 to 14 and review the work against it.
2. Test DNS, WHOIS and RDAP on an unrestricted network, and the seven account-based services with real accounts.
3. Store assessment results so that reports can be created after a restart.
4. Stop the running tool at once when an assessment is cancelled.
5. Let an assessment continue after one tool fails.
6. Check the platform on Windows and macOS. All results here are from Linux.

## Repository notes

- `treatmind_security_engine/agent/frontend/app`, `.../styles` and `tests/test_agent_web_dashboard` (no file extension) are
  outdated copies that nothing uses. They were left in place; delete them if you agree.
- There is no licence file.
- `SHA256SUMS` lists files of an earlier release.
