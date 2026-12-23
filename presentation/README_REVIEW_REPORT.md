# README review: ThreatMind-Agent

Reviewed: `main` at commit `ee5b496`, 23 December 2026, after the merge of pull requests 3 and 4. All 9 CI jobs passed on this commit. The report describes the README as it was at that commit. The corrections are in pull request 5; `README_PROPOSED_CHANGES.patch` shows them.

**What the merge changed for this review:** pull requests 3 and 4 did not touch the README, so all 13 statements below were still wrong at this commit. One claim is now true that was not true before: Nmap and Impacket findings are linked when host and port are the same.

**Result:** the first part of the README (quick start, rules, install) is accurate. The older parts below it were written phase by phase and were never brought together. They contain 13 outdated or wrong statements, and the README has no section on the 23 Blue Team tools or on known limits.

"Checked" means: read in the code, or run in a package built from `main`. Runs were made on Linux with Python 3.13 against sample data on the same machine.

## 1. Accurate claims

| Claim | How it was checked |
|---|---|
| 62 tools are offered; what an operation does decides whether it runs or asks | Registry counted: 20 Red, 23 Blue, 19 both. Seen in dashboard and terminal |
| Approval once and for 15 minutes; at most 3 requests for each address | `APPROVAL_SECONDS`, `MAXIMUM_REQUESTS_PER_ADDRESS` in `policy/approvals.py` |
| What gets no answer is left out and named | Terminal run with `--no-questions` |
| No audit record, no run; the log is tamper-evident | `core/orchestrator.py`; a changed copy was reported as "chain broken" |
| The Python example with `SecurityEngine`, `Authorization` and `AuditLog` | Run against 127.0.0.1: completed. Without an approval: skipped |
| Quick start command of the dashboard | Started and used |
| The core needs no package | `dependencies = []` in `pyproject.toml` |
| A target outside the scope is refused | Terminal run |
| "Exposed service plus infrastructure configuration" findings are linked | **New since the merge.** Real scan of the lab machine with an SMB server on port 4455: 1 link. When Nmap did not check that port: 0 links |
| Risk formula, levels and totals | Recalculated by hand for a real result: 62.20 + 15% of 42.24 = 68.54 |
| Reports as JSON, HTML, CSV and PDF | All four created from the dashboard |
| Exit codes, 100 assessments for each page, 25 events, database version 2 | Constants in the code |
| Only `requests` and `httpx` can replace each other | `_REVIEWED_FALLBACKS` in `registry/defaults.py` |
| Installer dry run changes nothing; Checkov gets its own environment | Dry run |

## 2. Wrong or outdated statements

| No. | README says | In fact |
|---|---|---|
| 1 | Introduction: describes Phases 1 to 3 only | There are 62 tools, Blue Team analysis, an agent and a dashboard |
| 2 | Binary analysis: install the libraries with `.[dev]` | `dev` contains only `pytest` and `hypothesis`. Correct: `.[binary]`. **A user who follows this gets no analysis tool** |
| 3 | Reports: install the PDF package with `.[dev]` | Correct: `.[reporting]`. **A user who follows this gets no PDF reports** |
| 4 | "The optional REST API was not added" | The dashboard has a local interface, `/api/v1/` |
| 5 | "No scanner output is collected automatically" | The dashboard cleans and stores the output of each tool as evidence |
| 6 | "The web API … remains read-only" | It starts and cancels assessments and creates reports |
| 7 | "Human approval is not implemented" | It is, since the rules were added. That text describes the older `AuthorizationReference`, which enables nothing |
| 8 | Linux compatibility "has not been established" (two places) | Linux is the best tested system |
| 9 | No test uses Selenium or Playwright in a real browser | `tests/test_web.py` does, when a browser is installed |
| 10 | The installed commands are three | There are five: `treatmind-verify` and `treatmind-audit` are missing |
| 11 | `treatmind-recon` uses only each scanner's own time limits | Tools behind a technical control also run in their own process with a time limit |
| 12 | `TREATMIND_PLANNER_PROVIDER` accepts `claude` | It also accepts `sovereigneg`, with its own key `SOVEREIGNEG_API_KEY` |
| 13 | Links to the operator guide as current (`docs/PHASE23_OPERATOR_GUIDE.md`) | That guide describes Windows only and the old rules |

## 3. Implemented, but missing in the README

- The 23 Blue Team tools and their target types: log, artifact, memory, directory and others.
- The 13 sections of the dashboard, the live event stream, system health and the interface `/api/v1/`.
- `treatmind-verify` as a command, and what "proven" means.
- The Nmap profile `connect`, without version detection.
- The settings of most tools. `.env.example` also lacks 20 variables, among them the dashboard token and all planner settings.

## 4. Incomplete or not integrated

| Feature | State |
|---|---|
| Links between findings | Four kinds are defined. One works for Nmap and Impacket, from the command line and Python. The three others have no test and never appeared in our real runs: web and TLS, two authentication tools, executable file and infrastructure |
| Workflows (`WorkflowService`) | Tested, but no command or page uses them. The README presents them as available |
| AI planning | In the code. Never tried with a real account, only with stand-ins |
| Schemathesis in the dashboard | No API target there. Works from the command line |
| Impacket in the dashboard | Always skipped, because the page has no field for the SMB permission. The new link can therefore not appear there |
| Automatic response | Not implemented. Findings contain advice as text |

### Three defects seen in the lab

1. **`oletools` fails on executable files.** It should decline files it cannot read. In the dashboard, the assessment of such a file as "suspicious file" therefore ends as failed, YARA never runs, and no report can be created. Seen with three sample files (two ELF, one PE).
2. **Web addresses are displayed wrongly**, as `htt[path redacted]/127.0.0.1:8081/`. The filter takes part of the address for a Windows path. Only the display is affected.
3. **Two pages disagree.** The older page `/capabilities` showed 47 tools as "Unverified" and none as available, while the tool registry showed 50 as proven. They use different checks.

None of these was changed.

## 5. Important limits and requirements

- Python 3.10 to 3.13. Lock files exist only for 3.13 on 64-bit Intel and AMD processors.
- The technical controls work on Linux only. On Windows and macOS nearly every tool asks.
- 53 of 62 tools are proven in the documented full Linux setup. That report is from before the merge. On the merged `main`, our own runs proved 52, with no failure: 50 in the main run, and `ldap3` and `docker` with local test servers. The missing one is `pip-audit`, which contacts pypi.org and was not run again; its code did not change.
- **Risk scores of SMB findings are higher since the merge**, because these findings now carry host and port. Example: "SMB signing not required" went from 14.17 to 28.51, and a server that offers SMB1 from LOW to MEDIUM. The README does not mention scores of single findings, so nothing there is wrong.
- 9 tools are not proven anywhere: `whois` and `ipwhois` (blocked in the test network), Shodan, Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch and Splunk (account or server needed).
- In the dashboard, an assessment stops at the first tool that fails. The command line continues.
- New reports can be created only until the dashboard restarts.
- One shared token, no user accounts, plain HTTP on the same machine only.
- Windows 11 and a real Kali machine were not tested. No license exists.

## 6. Recommended corrections, in order

1. Correct the two installation commands (numbers 2 and 3). They mislead users directly.
2. Replace the introduction with a short description and a table of what works, what is not proven and what does not exist.
3. Correct the statements on evidence, the web interface, approvals and Linux (numbers 4 to 9).
4. Add short sections: Blue Team analysis, all five commands, known limits.
5. Say clearly which links between findings work, and that workflows are not in practical use.
6. Later, and separately: complete `.env.example`, and move the old `docs/PHASE*.md` files to an archive.

`README_PROPOSED_CHANGES.patch` contains steps 1 to 5. It applies to the README at `ee5b496`. Pull request 5 already contains the result, so the patch must not be applied again there.

**About the name:** the repository is called ThreatMind-Agent, while the program, its package and all commands are called TreatMind. The README does not explain this. Which name is intended is the owner's decision, so the patch leaves it alone.
