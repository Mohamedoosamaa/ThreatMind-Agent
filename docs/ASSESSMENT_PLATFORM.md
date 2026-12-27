# How an assessment works

What happens from the choice of targets to the report, and what the results mean. The errors that led to this design are in [the audit](ASSESSMENT_AUDIT.md).

## From targets to a result

1. **Targets.** An assessment has 1 to 32 targets of any type. Each has its own scope, options and, if you like, objective.
2. **Preview.** For each target: every suitable tool, the exact commands, what limits it, its time limit, what needs your answer, and what cannot run with the reason and the next step. Nothing is contacted.
3. **Your answers.** Each approval is for one operation, one target and exactly these settings. It works once and for 15 minutes. There is no "approve everything".
4. **Execution.** One target after the other. You can allow up to 4 at the same time; `--maximum-active-assessments` (default 2) limits the whole dashboard. If one target or tool fails, the others go on.
5. **Result.** For all targets together and for each one alone, as a page and as JSON, HTML, CSV or PDF.

If the approvals of a waiting target become older than 15 minutes, it does not start. It then appears as *Not started* with this reason. For long scans, start fewer targets at once or allow more at the same time.

## Three questions that are not the same

| Statement | It means | It does not mean |
|---|---|---|
| Assessment completed | It came to its end | That any tool found out everything |
| All tools that ran finished | None of the started tools failed, was stopped or gave up a part | That all suitable tools ran |
| Coverage complete | Every suitable tool ran and did everything it was meant to | That the target is secure |

The dashboard and every report format take these values from the same record. Each suitable operation counts under exactly one of these: successful, partly, failed, cancelled, skipped, not approved, not available, not allowed.

A target ends as *Completed*, *Partly completed* (it failed, but at least one tool gave a result), *Failed*, *Cancelled*, *Interrupted* (TreatMind stopped) or *Not started*. An assessment in which no tool ran is *Failed*.

## Kinds of findings

| Kind | When |
|---|---|
| Observation | A fact, such as an open port or a setting |
| Potential vulnerability | Something fits, but nothing was checked. A version in a banner is never more than this |
| Strong indication | An active check points to it, but other causes are possible |
| Confirmed vulnerability | An active check saw the weakness itself |

A CVE appears only if the check names it. All 15 CVEs that TreatMind knows have the rating of the National Vulnerability Database, read on 27 December 2026: version 3 of CVSS, or version 2 where NIST gives no other. The report names the version. For any other CVE that a check reports, the score is left out, not estimated.

**Confidence** says how sure a finding is, not how serious. The page and the report show every step:
`confidence of the tool x (0.4 + 0.6 x quality of the evidence) x origin x completion`. The origin is 1.0 for a real answer of the target, 0.9 for local data and for outside services, 0.75 if it is unknown and 0.6 if it is
unverified.

## Nmap

| Profile | What it does | Limit for one host / the whole run |
|---|---|---|
| `discovery` | Finds hosts | 30 / 60 s |
| `connect` | Top 100 ports, `-sT -T2` | 180 / 210 s |
| `safe` (default) | The same with version detection | 300 / 330 s |
| `full_safe` | All ports with version detection, `-T3` | 1500 / 1530 s |
| `custom` | Your ports with version detection | From the number of ports |
| `vulnerability` | Stage 1 looks for open ports. Stage 2 detects their versions and runs the reviewed checks | 600 / 900 s |

The limits are for one host; networks get more. You can set both, up to 1800 seconds. TreatMind's own limit is 30 seconds longer, so Nmap ends first and can say what happened. A failure names the limit that was reached.

- **A host that Nmap gives up** after its limit has no results. TreatMind reports this as a failure, or as *Partly* if other hosts were completed.
- **A target that does not answer** counts as *Partly*, not as clean.

### The vulnerability checks

14 scripts are allowed, named in `scanners/nmap_checks.py`. Each runs only if the installed Nmap files it as `safe` and under none of `exploit`, `brute`, `dos`, `intrusive`, `external`, `fuzzer` and `malware`. There is no field for other
scripts or arguments. This profile always asks first and is never the default.

**They cover a small, well-known part**: Heartbleed, CCS injection, POODLE, weak Diffie-Hellman groups, keys that are public, ROCA, MS17-010, MS15-034, an Apache and a JBoss weakness, HTTP TRACE, RealVNC, SSH 1 and SMB 1. It is no
replacement for a vulnerability scanner with a large database. No finding here does not mean that there is no weakness.

The commands, the versions, the answers of the scripts and Nmap's complete XML are stored as evidence with SHA-256. If a secret had to be removed from the XML, the record says so.

## The execution log

It shows stored events and what a program really printed, in the order in which it arrived. Progress comes only from finished steps and from the tool itself; otherwise the page shows the elapsed time.

- `COMMAND` lines are made from the list of arguments that is started. A command that is only planned appears in the preview, never in the log.
- Values that look like a secret are removed before a line leaves the process of the tool, and again before it is stored.
- The page only reads. There is no field and no address of the server that accepts a command.
- Up to 50,000 lines are kept for each assessment; beyond that, the oldest output lines go first. A tool shows at most 5,000 lines for each program. Its result is never shortened by this.
- Libraries that work inside Python, such as `netaddr`, print nothing. The log then shows their start, end and result.

**Cancelling** stops the running tool together with its programs, on Linux through its process group and on Windows through a job object. What was found before stays.

## Parts

| Part | File |
|---|---|
| Messages of a running tool, starting programs | `core/execution_monitor.py`, `core/isolation.py` |
| Coverage | `core/coverage.py` |
| Lines of the log | `agent/console.py` |
| Several targets: order, cancelling, summary | `agent/target_groups.py` |
| Result of one target, kept in the database | `agent/assessment_results.py` |
| Content of all report formats, common report | `reporting/content.py` |
| Whether a tool can run here, and what to do | `registry/readiness.py` |
| Test connections of the health check | `agent/connection_check.py` |

A group only decides when a target starts and sums up. Every target is an ordinary assessment with its own plan, answers, evidence and history, so there is still exactly one way to run a tool. A request for one target works as before.

## Connection check on Windows

Windows tries a refused connection to its own computer again for about two seconds, so a short limit makes "nobody listens" look like "no answer". The check therefore waits 3 seconds, tries a second time, names the kind of failure, and also
looks whether the server's loop is alive. *Failed* appears only if both attempts fail and the loop is silent. One missed attempt makes the state *Degraded*, with the reason.
