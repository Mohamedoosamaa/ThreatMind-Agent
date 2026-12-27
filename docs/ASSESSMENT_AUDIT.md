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
