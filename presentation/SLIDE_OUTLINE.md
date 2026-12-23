# Slide outline: purpose and evidence

The same text is in the speaker notes. All claims refer to `main`, commit `ee5b496`.

## 1. ThreatMind-Agent

- **Purpose:** introduce the project.
- **Content and evidence:** The repository is ThreatMind-Agent; the Python package, commands and dashboard use the name TreatMind. Everything in this deck was checked against main at commit ee5b496 on 23 December 2026. Pull requests 1 to 4 are merged and included. Evidence: screenshot of the real dashboard started from a package built from main.
- **Sources:** dashboard page Overview; main at ee5b496

## 2. Security tools are easy to start and hard to control

- **Purpose:** motivate the project.
- **Content and evidence:** The left side is a general problem statement, not a measured result. The right side is the objective and what the code does about it. Evidence: policy/operation_risk.py, policy/audit.py, registry/platform_catalog.py, core/assessment.py.
- **Sources:** problem statement by the authors of this deck; answers from README.md and docs/PLATFORM_ARCHITECTURE.md

## 3. What is really in place today

- **Purpose:** set honest expectations early.
- **Content and evidence:** The link between Nmap and Impacket findings is new since pull requests 3 and 4; it works on the command line and from Python. Green = implemented and verified; amber = in the code but limited or not proven; red = not implemented. Lines of code: 86 Python files with 20,980 lines in treatmind_security_engine. Tests: fresh run on main. Requirements: pyproject.toml has dependencies = [].
- **Sources:** docs/REQUIREMENTS_STATUS.md, docs/TOOL_STATUS_REPORT.md, code review of main ee5b496

## 4. Every way to start a tool passes the same rules

- **Purpose:** show the architecture.
- **Content and evidence:** The diagram was drawn from the import graph of the package. web_dashboard uses platform_api, platform_service and dashboard_control; the runtime uses the planner and EngineAdapter; EngineAdapter, the command line and Python programs reach SecurityOrchestrator, which asks OperationRules, writes AuditLog and starts the scanner. Internal classes can be called directly by a program; the documentation says that this goes around the rules.
- **Sources:** imports in agent/, core/, policy/, engine.py, cli.py; docs/PLATFORM_ARCHITECTURE.md

## 5. Ten packages with clear responsibilities

- **Purpose:** map responsibilities to real module names.
- **Content and evidence:** Every class in the third column was looked up in the code. All modules are used by a command or another module except agent/workflows.py.
- **Sources:** folder structure and class definitions in treatmind_security_engine/

## 6. 62 tools: Red Team, Blue Team, and both

- **Purpose:** show the complete tool list.
- **Content and evidence:** Names are the real tool IDs. Colour = team in the catalog: 20 Red only, 23 Blue only, 19 both. Outline only = not proven by a controlled run in the documented full setup: whois and ipwhois failed because the test network blocks them; the other seven need an account or server. Host monitor is listed under detection.
- **Sources:** registry/platform_catalog.py; docs/TOOL_STATUS_REPORT.md (controlled runs on Linux, 23 December 2026)

## 7. A tool that is installed is not yet a tool that works

- **Purpose:** explain registry, availability and fallback.
- **Content and evidence:** The screenshot shows the real page of Nmap. OPERATIONAL needs a recorded controlled run; the proof ends when the Python version, the tool version, its scanner file or the system release changes. Fallback: only requests and httpx can replace each other, and only before a run starts. Known inconsistency: the older page /capabilities showed all of these tools as Unverified while the catalog showed 50 as Operational, because the two use different checks.
- **Sources:** dashboard page of the tool nmap; agent/tool_catalog.py, registry/capabilities.py, registry/defaults.py (_REVIEWED_FALLBACKS)

## 8. The agent plans, but it cannot give itself permission

- **Purpose:** explain the decision-making honestly.
- **Content and evidence:** By default the agent is rule-based: DeterministicPlanner filters the registry by target type, policy and availability, at most 32 steps. An AI provider is optional. It gets the objective, the scope, the target type, an internal ID and the names of the candidate tools, and may return only IDs from the candidate list. Its answer passes the same checks. If it fails, the built-in rules plan instead. IMPORTANT: neither provider was ever tried with a real account; all tests use stand-ins.
- **Sources:** agent/planner.py, agent/provider_planner.py, agent/ai_providers.py, agent/sovereigneg_provider.py; dashboard page AI agent

## 9. From a request to a report in nine steps

- **Purpose:** show the real execution path of a dashboard assessment.
- **Content and evidence:** Function names are taken from the code: RuntimeDashboardController.preview and start, AgentRuntime.prepare and execute, EngineAdapter.run_assessment, SecurityEngine.run_assessment, AuditLog.decision/start/end. Steps 5 to 8 repeat for every tool. A failed tool ends the assessment in the dashboard; the command line continues with the next tool.
- **Sources:** agent/dashboard_control.py, agent/runtime.py, agent/engine_adapter.py, core/orchestrator.py, policy/audit.py, core/assessment.py

## 10. A person sees what will happen before it happens

- **Purpose:** explain consent and approval.
- **Content and evidence:** The screenshot is the real preview for a scan of the lab machine itself (127.0.0.1). The counts are the permissions on Linux from docs/TOOL_STATUS_REPORT.md and overlap with nothing: 38+5+11+8 = 62. An approval is bound to the exact settings and expires after 15 minutes (APPROVAL_SECONDS). MAXIMUM_REQUESTS_PER_ADDRESS is 3.
- **Sources:** screenshot of the preview page; README.md "What runs, what asks"; policy/operation_risk.py, policy/approvals.py

## 11. Three technical controls keep tools at the target

- **Purpose:** explain enforcement, and what is NOT enforced.
- **Content and evidence:** Each control tests itself on the running system; if that test fails, the operation asks instead. The controls exist for Linux only. Number of tools per control from the status report: kernel 36, library gate 17, browser gate 1, arguments only 8.
- **Sources:** core/kernel_limit.py, core/run_guard.py, policy/operation_risk.py; docs/PLATFORM_ARCHITECTURE.md, docs/TOOL_STATUS_REPORT.md

## 12. The audit log keeps every decision and reveals changes

- **Purpose:** demonstrate the audit log.
- **Content and evidence:** Top: tamper.py is a small script written for this demonstration. It makes two copies of the real log, then removes the database protection in the second and changes one stored word. The unchanged copy matches the checkpoint, the changed one is reported as a broken chain. Bottom: the real record of the Nmap approval made in the dashboard. Limits: the log is tamper-evident, not tamper-proof. Someone who replaces the whole file is noticed only with a checkpoint kept elsewhere. There is one shared token, so the log cannot prove which person answered.
- **Sources:** real terminal sessions with treatmind-audit; policy/audit.py, policy/audit_cli.py

## 13. The command line asks, runs and explains the gaps

- **Purpose:** show the CLI.
- **Content and evidence:** All output is real and unedited. The scan is limited to the lab machine and two ports. 198.51.100.7 and 192.0.2.0/24 are reserved documentation addresses; the program refuses before any packet is sent. Scanners that did not run are named; the program never reports them as a clean result. Exit codes: 0 complete, 1 a scanner failed, 2 incomplete coverage or wrong usage; --exit-codes distinct separates the last two.
- **Sources:** real terminal sessions with treatmind-recon; cli.py

## 14. One dashboard for operation, results and health

- **Purpose:** show the user interface.
- **Content and evidence:** Four real pages from the lab run. The dashboard has 13 sections: Overview, Live operations, Event logs, System health, Assessments, Red Team, Blue Team, Tool registry, AI agent, Findings, Evidence, Reports, Settings. It is plain JavaScript without a framework, served by the Python standard library, on this machine only, with one shared token. The older basic pages at / still exist.
- **Sources:** screenshots of the running dashboard; agent/web_dashboard.py, agent/frontend/

## 15. Example: an attack found in a sign-in log

- **Purpose:** walk through one complete, real run.
- **Content and evidence:** Input: auth.log, an invented sample log from the project; 203.0.113.50 is a documentation address. The planner chose three tools: cloudtrail, log-analysis and sigma. log-analysis found a successful login after six failures and a new account with user ID 0. Whole assessment: 134 ms. The advice is text; nothing was changed on any system.
- **Sources:** real assessment of the sample file auth.log from verification/fixtures.py; scanners/blue_team/detection.py

## 16. From tool output to one explained risk score

- **Purpose:** explain the scoring with a real example.
- **Content and evidence:** Finding 1: confidence = 0.9 x (0.4 + 0.6 x 0.95) x 0.75 = 0.655; risk = 100 x 0.655 x 0.95 = 62.2. Finding 2: 0.8 x (0.4 + 0.6 x 0.8) x 0.75 = 0.528; risk = 100 x 0.528 x 0.8 = 42.24. Total = 62.2 + 15% of 42.24 = 68.54, level HIGH. 0.75 is the factor for evidence of unknown origin mode. LINKS: the terminal shows a real supported run against the lab machine, with an SMB server on port 4455. Nmap reported the open port, Impacket reported that signing is not required, and the two findings are linked because host and port are the same. A second run in which Nmap did not check port 4455 gave no link. show_link.py is a small script that prints the saved result. This works since pull requests 3 and 4. SMB findings now also carry host and port, which raises their risk score: signing not required went from 14.17 to 28.51. Three other kinds of link are defined in FindingCorrelator, but the test suite does not cover them and none appeared in our runs.
- **Sources:** core/assessment.py (FindingNormalizer, FindingDeduplicator, FindingCorrelator, RiskAssessmentEngine); real runs on auth.log and 127.0.0.1

## 17. It supports an investigation; it does not respond by itself

- **Purpose:** answer the question about incident response honestly.
- **Content and evidence:** We searched the code for blocking, quarantine, notification and similar actions: there are none. The word quarantine appears only in the advice text of two scanners. What helps an investigator is detection, evidence with a hash, an ordered timeline and advice.
- **Sources:** search for response actions in the code; events/service.py, agent/evidence.py; timeline of the auth.log run

## 18. A local interface, and optional outside services

- **Purpose:** cover API and integrations with their true status.
- **Content and evidence:** The terminal shows a real request; the token comes from an environment variable and is not shown. pip-audit against pypi.org was proven in the documented run, not in our own runs. WHOIS and RDAP failed because the test network blocks those protocols. There is no integration with ticket systems, chat or cloud accounts.
- **Sources:** agent/platform_api.py; docs/PLATFORM_ARCHITECTURE.md, docs/TOOL_STATUS_REPORT.md; real terminal session

## 19. Reports in four formats, with secrets removed

- **Purpose:** show real reports.
- **Content and evidence:** Both images are the reports that the dashboard created for the log example. JSON uses schema version 1.0. CSV protects against formulas in cells. The filter cannot recognise every secret in free text. A known display fault: web addresses appear as htt[path redacted]/..., because the filter takes part of the address for a Windows path.
- **Sources:** reports created by the dashboard for auth.log; reporting/generator.py

## 20. 954 tests pass with every package installed

- **Purpose:** show verified test results.
- **Content and evidence:** Left top: complete suite run for this presentation. Below: status of the nine CI jobs for main, read from GitHub. The figures without optional packages and the coverage come from further runs of the same commit. Coverage counts lines, and some scanners run in processes that are not measured. Mocked tests check the parsing of results and are not proof that a tool works; that is the next slide.
- **Sources:** fresh run on main ee5b496; GitHub Actions for the same commit; .github/workflows/ci.yml; tests/_network_guard.py

## 21. Real proof: each tool tested on its own, on four systems

- **Purpose:** separate unit tests from proof that the real tool works.
- **Content and evidence:** The terminal shows a run without any approval: 38 of 62 proven, 24 left out. With every operation approved, the lab run on the merged main proved 50 with 0 failures; this is the number in the dashboard pictures. A second run with a local directory server and a test container added ldap3 and docker, so 52 are proven on this commit. The documented full setup also proved pip-audit against pypi.org and reached 53. That report is from before pull requests 3 and 4. The CI figures come from the same report; the CI jobs passed again on the merged main. Kali figures come from a container with Python 3.14 and Windows figures from Windows Server in CI: neither proves a real Kali machine or Windows 11. Bars show proven and not proven tools out of 62.
- **Sources:** real terminal session with treatmind-verify; docs/TOOL_STATUS_REPORT.md (23 December 2026)

## 22. Installation and first start

- **Purpose:** explain requirements and start.
- **Content and evidence:** The dry run is real and changes nothing. The installer uses only a virtual environment inside the project, exact versions with hashes for Python 3.13, and a second environment for Checkov because of the version conflict shown in the picture. The two start commands come from the README quick start and were used for this lab with other folder names.
- **Sources:** README.md "Quick start"; tools/install_dependencies.py; real terminal session (dry run)

## 23. Known limits, one of them seen in our own lab

- **Purpose:** be open about weaknesses.
- **Content and evidence:** The screenshot is a real failure from the lab. invoice.pdf is a harmless sample: a Linux program with a document name. file-triage found the disguise (HIGH). Then oletools failed, because the file is not an Office document, and the dashboard stopped, so YARA never ran and no report could be made. The same file on the command line finished, with risk 40.13, because the CLI continues after a failed tool. We saw the same oletools failure with two other executable files.
- **Sources:** real failed assessment of the sample invoice.pdf; docs/REQUIREMENTS_STATUS.md; code review

## 24. Next steps, and what the project shows

- **Purpose:** close with proposals and the main message.
- **Content and evidence:** The left side lists proposals, not promises. Pull requests 3 and 4 are merged, and all nine CI jobs passed on the result. The README corrections are in pull request 5, together with this deck. Phases 9 to 14 of the original brief were never received, so their content is unknown.
- **Sources:** docs/REQUIREMENTS_STATUS.md; README review of 23 December 2026; lab results
