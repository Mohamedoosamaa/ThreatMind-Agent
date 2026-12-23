# Dependency management: audit and plan

Stage 1 (audit) and stage 2 (plan) of the automated installation work, 23 December 2026. **Nothing has been implemented or
installed yet.** Package availability was read from the package index only.

# Part 1: Audit

## What exists

| Area | Today | Gap |
|---|---|---|
| Dependency definitions | `pyproject.toml` (14 groups), `requirements.txt`, `requirements-interface-inventory.txt`, import names in the tool catalog | Three hand-kept lists that can drift apart. None maps a tool to its packages |
| Tool registry | `registry/platform_catalog.py`: all 62 tools with programs, settings, credentials and platforms | No version limits, Python limits, install method, input files or permissions |
| Capability manager | `registry/capabilities.py`, `registry/availability.py`, `agent/tool_catalog.py`: seven separate status fields | See "Checks that are missing" |
| Controlled tests | `treatmind-verify`: a real run of each tool on sample data | Reused as it is |
| Installation scripts | None. `docs/INSTALLATION_PLAN.md` is an early outline | Everything in this plan |
| Windows and Kali | Windows instructions in the README, not checked since. Ubuntu tested. Kali never tested | Both setup scripts and their checks |
| Virtual environment | None in the repository. `.venv` and `.venv-*` are ignored by git. Older reports mention `.venv` (Python 3.14.5) and `.venv-verify` on the Windows machine | Must be recognized and left alone |

## Test baseline

| Environment | Passed | Skipped | Failed |
|---|---|---|---|
| Python 3.13, all packages and programs | 661 | 5 | 0 |
| Python 3.10, no optional packages | 560 | 90 | 0 |
| Python 3.13, no optional packages | 560 | 90 | 0 |

## Compatibility findings

53 package requirements were checked for Python 3.10 to 3.14 on Windows and Linux (x86-64). 45 have ready-made packages for every
combination. This shows that a package can be downloaded, not that it works.

| Finding | Effect | Planned handling |
|---|---|---|
| **`mitmproxy` and `pysigma` conflict on Python 3.10 and 3.11.** Newer `mitmproxy` needs Python 3.12, and older ones clash with `pysigma` | `pip install ".[all]"` **fails on 3.10 and 3.11**. The `blue` group added earlier in this branch caused this, and the README is wrong about it | Offer `mitmproxy` only from Python 3.12; correct the README; add an install test for it |
| **`checkov` and `pysigma` conflict on every version** (`packaging` below 24 against 25 and above). Without a lower limit, the installer would silently choose an old `checkov` | Cannot share one environment | A second environment, `.venv-checkov`, inside the project |
| `yara-python` has no ready-made package for Python 3.14 | Needs a C compiler | `yara-x` covers YARA on 3.14 |
| `ropper` does not support Python 3.14 | Tool missing on 3.14 | Marked incompatible |
| `netifaces` is published as source only | Needs a C compiler everywhere | Installed only when a compiler is present |
| `python-nmap`, `shodan` and helpers of `angr`, `ropper` and, on Windows, `oletools` are published as source only | Python code without a compiler, but its setup script runs during installation | Allowed by name; every other source build is refused |

**Python 3.13 is the best version today.** All requirements except `checkov` resolve together on Windows and Linux with 3.12 and 3.13.
On 3.14, everything except `yara-python` and `ropper` resolves.

## Checks that are missing

- `selenium` and `playwright` count as ready when the Python package is present, even without a browser.
- `docker` counts as ready when the command exists, even when the Docker service does not run.
- Seven tools take their input from a setting (such as a token or a rule feed). They are shown as "needs configuration", not as "needs input".
- No check tells whether a configured service answers.
- `dns` is proven only against the internet, although an offline test for it already exists.

## Execution policy

The policy knows two answers: on the list, or refused. 27 tools are off the list and are refused whatever they do. There is **no
approval step**: the decision type `REQUIRE_AUTHORIZATION` exists but is never used, and an approval record cannot be verified. So
"keep the approval for sensitive operations" means building one first.

# Part 2: Plan

## Design

```
registry/platform_catalog.py      which tools exist (unchanged owner of tools, teams, settings)
        + registry/dependency_manifest.py    packages, programs, services, inputs, limits, groups
                    |
        dependencies/   discover -> check -> plan -> install -> verify -> report
                    |
        tools/install_dependencies.py    setup_kali.sh    setup_windows.ps1
                    |
        tool catalog -> dashboard and execution policy
```

The manifest is the only place where a version is written. `pyproject.toml` groups and `requirements*.txt` are generated from it, and
a test fails if they differ. The installer uses only the Python standard library, so it runs before anything is installed.

## Files

| Action | File |
|---|---|
| Create | `treatmind_security_engine/registry/dependency_manifest.py` |
| Create | `treatmind_security_engine/dependencies/`: `environment.py`, `compatibility.py`, `plan.py`, `installer.py`, `verify.py`, `report.py` |
| Create | `tools/install_dependencies.py`, `tools/setup_kali.sh`, `tools/setup_windows.ps1` |
| Create | `requirements-core.txt`, `-red-team.txt`, `-blue-team.txt`, `-dashboard.txt`, `-dev.txt` (generated) |
| Create | `requirements/locks/`: exact versions with hashes for Windows and Linux (generated) |
| Create | `docs/INSTALLATION_REPORT.md`, `reports/dependency_status.json` (generated; `reports/` is not kept in git) |
| Create | `policy/approvals.py` and tests for every new part |
| Change | `registry/platform_catalog.py`, `registry/availability.py`, `agent/tool_catalog.py`, `policy/engine.py`, `agent/platform_api.py`, dashboard pages, `verification/runner.py`, `pyproject.toml`, `requirements.txt`, `scripts/verify_package.py`, CI, README |
| Keep | The default registry with 11 tools, its default policy, and all existing tests |

## Groups

| Group | Contents |
|---|---|
| `core` | No packages. The engine needs only Python |
| `red_team` | Reconnaissance, network, web, API, infrastructure, authentication and binary tools |
| `blue_team_malware` | YARA, YARA-X, oletools, file triage |
| `blue_team_threat_intelligence` | VirusTotal, AbuseIPDB, MISP, indicator matching |
| `blue_team_network` | Suricata, capture anomaly detection |
| `blue_team_siem` | Elasticsearch, Splunk, Sigma, log analysis |
| `blue_team_forensics` | Volatility 3, file integrity, host monitor |
| `blue_team_cloud` | CloudTrail review, Checkov |
| `blue_team_assessment` | Configuration audit, Lynis, pip-audit |
| `blue_team_cryptography` | Certificate audit |
| `dashboard` | ReportLab for PDF reports. The dashboard itself needs nothing |
| `development`, `testing` | pytest, hypothesis, build tools |

A tool used by both teams belongs to one group and is installed once. The brief names a TAXII client, PyMISP, a Splunk SDK and cloud
SDKs. No registered tool uses them: MISP, Splunk and Elasticsearch are called over HTTPS directly. They are not added, because the task
covers registered tools only.

## Installer behavior

1. Look at the system, Python, disk, memory, package manager, programs and installed packages.
2. Refuse to go on without a virtual environment inside this project. An environment that the installer did not create is reused only
   when its Python version fits; otherwise a new `.venv-…` is created next to it. Nothing is deleted.
3. Let `pip` resolve all chosen groups without installing. Report conflicts before any change.
4. Show the plan. `--dry-run` stops here.
5. Install group by group from the lock file with hashes, then run `pip check` and the group's import checks.
6. Save the state after each group. A second run skips what is already right, and an interrupted run continues.
7. Retry only network errors, at most twice. A failed group is reported, and the independent groups go on.
8. Write the reports.

System programs are only listed, with the exact command. `setup_kali.sh` shows them and asks before it runs `apt-get`.
`setup_windows.ps1` never installs programs; it shows where to get them.

## Status of a tool

Seven separate answers stay separate: package, program, configuration, service, input, proof, and permission to run. One summary is
derived from them, in this order:

`INCOMPATIBLE`, `INSTALLATION_FAILED`, `NOT_INSTALLED`, `REQUIRES_CREDENTIALS`, `REQUIRES_EXTERNAL_SERVICE`, `REQUIRES_INPUT`,
`INSTALLED_BUT_NOT_CONFIGURED`, `INSTALLED_AND_VERIFIED`

`INSTALLED_AND_VERIFIED` needs a passed controlled run. A tool with everything in place but no such run is `NOT_VERIFIED`. Reports use
the ten labels from the task, and the current dashboard fields stay.

## Execution policy

All tools become available when their requirements are met. What an **operation** does decides whether it needs approval. The
operation classes are fixed in reviewed code, so neither the planner nor a setting can lower them.

| Class | Runs | Operations |
|---|---|---|
| Local (38) | Automatically | The 34 read-only analyses allowed today, plus container inspection, control-flow analysis, code emulation and the Lynis audit |
| Ordinary request to the target (5) | Automatically, within scope | DNS lookup; `requests`, `httpx`, `aiohttp`, `beautifulsoup4` |
| Lookup at an outside service (10) | Automatically, within scope | WHOIS, RDAP, Shodan, Censys, VirusTotal, AbuseIPDB, MISP, Elasticsearch, Splunk, pip-audit. The dashboard says that the target's name, address or file hash is sent to the service |
| **Sensitive (9)** | **Only after approval** | Nmap, WAFW00F, Schemathesis, SMB, LDAP, both browsers, mitmproxy, Frida |

**Approval:** when an assessment would use a sensitive operation, the signed-in person sees the list and approves it for that one
assessment. The server creates the approval; it is bound to the assessment, target, scope and operation, expires, works once, and is
recorded as an event. The planner cannot create one. Without approval, the operation is left out and the assessment runs with the rest.
`--enable-operation` stays as a standing approval by the person who starts the server.

Scope checks, time limits, evidence and event logging do not change. The default policy of the 11-tool registry does not change either.

## Risks

| Risk | Handling |
|---|---|
| More tools run by default than today (19 operations become automatic) | Fixed classes, tests for each operation, approval for the sensitive nine |
| No Windows 11 or Kali machine is available to this work | CI runs both scripts on a Windows Server runner and in a Kali container. This is labelled `TESTED` for those systems only. Windows 11 stays `NOT_VERIFIED` until the owner runs the script there |
| Windows cannot enforce tool time limits yet, because it lacks the process isolation used on Linux | Reported as a limitation, not hidden |
| The full set takes about 1.4 GB, plus 0.2 GB for Checkov and 0.4 GB for a browser | Checked before installation |
| Lock files grow old | Regenerated by a command; CI shows when they no longer match |
| One shared access token means that an approval names "dashboard operator", not a person | Reported as a limitation |

## System changes that need consent

None are made by this plan. On Kali the script will propose, and ask about, `nmap`, `tshark`, `suricata`, `lynis`, `docker.io`, `chromium`,
`chromium-driver`, `python3-venv` and, for `netifaces`, a C compiler. On Windows the script only lists Nmap, Wireshark, Chrome and Docker
Desktop. Suricata, Lynis, mitmproxy and pwntools are not supported by TreatMind on Windows.

## Verification

- Unit tests for the 23 subjects listed in the task, with `pip`, services and platforms simulated and marked as such.
- A real installation in CI on Ubuntu, Windows Server and a Kali container: dry run, install, second run that changes nothing, and a
  run that continues after an interruption.
- `treatmind-verify` after installation, for the proof of each tool.
- The complete existing test suite on Python 3.10 to 3.13.

## Order of work

1. Manifest, generated requirement files, and the fix for Python 3.10 and 3.11.
2. Discovery, compatibility, conflicts, plan and dry run.
3. Installer, recovery, reports.
4. Windows and Kali scripts with CI jobs.
5. Missing checks, status integration, operation classes, approval and dashboard.
6. Full installation, controlled tests, full test suite, final reports.
