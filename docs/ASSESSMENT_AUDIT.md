# Audit of the assessment platform, version 7.1

Date: 27 December 2026. Base: `main` at `17ce2d7`. No code was changed before this audit was complete.

**How it was checked:** the code was read along the whole path of an assessment, and each problem was reproduced where possible. The target was Metasploitable 2 as a container with the address
192.168.56.103, without internet access. It offers 16 of the 18 ports from the original report; DNS and NFS do not run in the container. "Windows" below means a simulation of its rules on Linux, unless a
result is marked as measured on Windows.

## Confirmed errors

| No. | Error | Root cause | Proof |
|---|---|---|---|
| A | Nmap finds no vulnerability | No profile runs a script, and `generate_findings()` knows only open ports | Code. Nmap's own safe checks find CVE-2014-3566, CVE-2015-4000 and CVE-2014-0224 on the same target |
| B1 | Scans end after 3 minutes | Three limits that do not know of each other: per host (120 s), Nmap process (120 s) and the registry (180 s). The profile *All ports* gives itself 900 s, but the registry stops it after 180 s, so it can never finish | `registry/defaults.py`, `scanners/network.py`, `agent/engine_adapter.py` |
| B2 | *Common ports with version detection* cannot finish on Windows for a host with many services | It needs 99 s on Linux. *Common ports* alone needs 41 s on Linux and 85 s on the Windows computer of the report, so the version detection goes beyond 120 s there | Measured |
| B3 | **A scan that was given up looks clean** | When the limit per host is reached, Nmap drops all results of the host and still reports success. TreatMind does not look at that mark | 10 s limit: `COMPLETED`, 0 findings, `coverage_complete: true` |
| B4 | The dashboard does not say which limit ended a scan | The reason is not in the event | Code |
| C | Dashboard and report disagree about coverage | The report is built only from the tools that ran. The planned coverage, with everything left out, is never handed to it. `coverage_complete` means "all tools that ran finished" | Reproduced: 3 of 4 tools missing, `coverage_complete: true`, no warning |
| D | 90 % become 0.4266, "Weak indication" | 0.9 × 0.79 (evidence) × **0.6** (origin). Nmap reports its origin as `tool_output`, which is missing in the table, so the value for "unverified" applies | Reproduced to the last digit |
| E1 | **Impacket never runs from the dashboard,** not even after an approval | It needs `smb` in the services of the target, and the dashboard cannot set that. The tool is then skipped | Reproduced |
| E2 | A skipped tool appears as "not executed" without a reason | The coverage knows only completed, failed and not executed | Reproduced |
| F | `ldap3` says only "prerequisites are unavailable" | The message contains a code, not the name of the setting or a way to set it | Reproduced |
| G1 | **An assessment in which no tool ran ends as `COMPLETED`** | Only "all tools declined" is an error, "no tool was planned" is not | Reproduced for localhost and for a network |
| G2 | "Ready" also stands for tools that ask before every run | One status for two questions | Code |

## Further errors found on the way

| No. | Error | Proof |
|---|---|---|
| N1 | **Nmap cannot scan a network.** A target such as `192.168.56.0/24` or `192.168.56.103/32` is looked up as a *name*, which fails | Reproduced |
| N2 | One failed tool ends the whole assessment. The remaining tools do not run, and no report can be made of what was found | Code |
| N3 | *Cancel* waits until the running tool has finished, up to several minutes | Code |
| N4 | A failed assessment says only "sensitive exception details were not persisted" | Reproduced |
| N5 | Reports are possible only until the dashboard restarts | Code |

## Not confirmed as errors

**H. "The check failed (TimeoutError)".** The check opens a connection to the dashboard and waits at most 2 seconds. On Linux, under heavy load (16 live streams, 40 idle connections, 6 programs that call the API without a
pause), 1,206 checks took at most 13 ms, and accepting a connection at most 11 ms. So neither the queue, nor the threads, nor the locks explain it. What is certain: the check cannot tell a refused connection
from a slow one, and one missed attempt counts as a complete failure. The behavior of Windows has to be measured there.

**I. Two Python processes.** On Windows, `.venv\Scripts\python.exe` is a small starter. It starts the installed Python as a second process and waits for it. TreatMind itself starts no second dashboard. This has to be
confirmed on Windows too.

## Limits of the design

- An assessment has exactly one target, one plan and one set of approvals.
- Events are stored one by one with at most 64 KB. The output of a tool is not shown while it runs, although the event type exists.
- The registry knows one operation for each tool. An approval is bound to a checksum of target, scope, settings and program.

## Changes and their order

1. **Coverage** first, because reports, console and several targets build on it.
2. **Time limits:** one place that calculates them. The tool's own limit must always end first, because only it can say what happened.
3. **Running a program** through one function that hands out its output line by line and can be cancelled. Console, cancelling and Nmap need it.
4. **Nmap stages** on top of that. The existing profiles stay as they are.
5. **Several targets** as a group of the existing assessments: each target keeps its own scope, plan, approvals, evidence and history. No second way to run a tool.
6. **Dashboard** last.

---

# Results

How it works now is in [How an assessment works](ASSESSMENT_PLATFORM.md). "Lab" is the same vulnerable system as above. "Windows" now means measured on GitHub's Windows Server with Python 3.12.10, not simulated.

| No. | Correction | Proof |
|---|---|---|
| A | Profile `vulnerability`: open ports first, then versions and 14 reviewed checks | Lab, 43 s: CVE-2014-3566 (two ports), CVE-2015-4000 and CVE-2014-0224 confirmed; CVE-2011-2523 only potential, because it comes from a banner. Windows and Linux: a service with a known weakness is found, a correct one gives no finding (`tests/test_nmap_real.py`) |
| B1, B2 | One calculation; host < process < TreatMind < registry. New values follow the measurements | `test_the_limits_of_every_layer_fit_into_each_other`. The lab scan of the report still has to be repeated on the author's Windows computer |
| B3 | A host that was given up is a failure or incomplete, never clean. The same for a target that does not answer, which was found during the tests | Real Nmap on Windows and Linux, `tests/test_nmap_assessment.py` |
| B4 | Event, log, page and report name the limit | The same tests |
| C | One coverage record for the page and all formats; three separate statements | `test_dashboard_and_all_reports_show_the_same_coverage`, `test_every_format_tells_the_same` |
| D | `tool_output` counts as a real answer: 0.9 becomes 0.87 for the finding of open ports in the lab. The same error in another form affected **61 more tools**: they stated no origin, so their findings lost a quarter as "unknown". The reviewed catalog now decides. All steps are in the page and the report | `test_every_built_in_tool_has_a_known_origin` and the tests around it |
| Reports | Found while reading the finished PDF: product identifiers such as `cpe:/a:vsftpd` were shortened as if they were a Windows path, and each finding of a script repeated the output about all others. Both are corrected | `tests/test_phase10.py`, `tests/test_nmap_assessment.py` |
| E1 | Field for SMB in the form | Lab: Impacket ran from the dashboard and reported two findings |
| E2, F, G2 | Six states, each with reason and next step, before and after the run | Tests in `tests/test_assessment_honesty.py` |
| G1 | No tool ran: the assessment fails with a reason | `test_an_assessment_without_any_tool_is_not_completed` |
| N1 | Networks are no longer looked up as names | `test_a_network_is_not_looked_up_as_a_name`, lab with `/32` as scope |
| N2 | The other tools go on; report with what was found | `tests/test_capability_integration.py`. Its expectation was changed on purpose: it demanded the stop. It still demands no second attempt and no substitute |
| N3 | Cancelling stops the tool and its programs | Real Nmap on Windows and Linux |
| N4 | The message names the kind of the internal error, without its content | `tests/test_agent_runtime.py` |
| N5 | Results are kept with a checksum | `test_lines_survive_a_restart` |

## The two open questions

**I. Two Python processes: expected, no error.** Measured on Windows: `.venv\Scripts\python.exe` started one child, the installed `python.exe`. Only the child listens, on `127.0.0.1:8765`. After the end, none was left. The way TreatMind
starts was not changed.

**H. TimeoutError of the health check: the check was unsuitable. What delays a connection is known, which load did it that day is not.** Measured on Windows:

| Situation | Result |
|---|---|
| Nobody listens, limit 1 s | `TimeoutError` |
| Nobody listens, limit 10 s | "Refused", but only after 2.0 s |
| 1 client, 300 connections one after the other | All accepted, the slowest after 31 ms |
| 8 clients at once, 800 connections | All accepted; 19 took longer than 0.4 s, the slowest 0.5 s |
| 60 clients at once, 6,000 connections | All accepted; 1,361 took longer than 0.4 s, the slowest 1.5 s |

Under a burst, connections wait in steps of about half a second, although the queue of the server holds 128. This fits the way Windows repeats an attempt that was turned away. The old check waited exactly 2 seconds. So it could not tell
"refused" from "slow", and one unlucky attempt was reported as a failure of the server. In these tests no attempt took longer than 2 seconds, so the single event of the report was not reproduced.

The new check waits longer, tries twice, looks at the loop of the server and names the kind of failure. If it happens again, the message will say more.
