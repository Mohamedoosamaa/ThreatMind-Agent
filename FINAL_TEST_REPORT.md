# Final test report, V7.1

The numbers in sections 1 to 3 come from the [CI run of commit `78562e9`](https://github.com/Mohamedoosamaa/ThreatMind-Agent/actions/runs/51845845152); all 18 jobs passed. After it, only this report changed. The checks in section 4 ran on the development machine with the
same files. GitHub runs everything again for the pull request.

**Result: no failed test.** The limits are in section 7.

## 1. Complete test suite

Command: `python -m pytest -p no:cacheprovider -q`

| System | Python | Packages | Passed | Failed | Skipped |
|---|---|---|---|---|---|
| Windows Server | 3.13 | all optional packages | 2,823 | 0 | 101 |
| Windows Server | 3.10 | no optional packages | 2,682 | 0 | 220 |
| Windows Server | 3.11 | no optional packages | 2,682 | 0 | 220 |
| Windows Server | 3.12 | no optional packages | 2,682 | 0 | 220 |
| Windows Server | 3.13 | no optional packages | 2,682 | 0 | 220 |
| Ubuntu | 3.13 | all optional packages | 2,918 | 0 | 6 |
| Ubuntu | 3.10 | no optional packages | 2,728 | 0 | 174 |
| Ubuntu | 3.11 | no optional packages | 2,728 | 0 | 174 |
| Ubuntu | 3.12 | no optional packages | 2,728 | 0 | 174 |
| Ubuntu | 3.13 | no optional packages | 2,728 | 0 | 174 |

The suite covers the token check, sign-in and sign-out, sessions, CSRF and origin, protection against embedding, API, live stream, console, performance, packaging and dependencies.

## 2. The release on Windows

The CI built the archive, extracted it into a folder with a space in its name, and used it as a person does, with Windows PowerShell 5.1.

| Python | Checks of `verify_installation.ps1` | Installed | Start, sign-in and stop with Ctrl+C | Second installation keeps `.env` |
|---|---|---|---|---|
| 3.10 | 18 of 18 | yes, without `angr` | yes | yes |
| 3.11 | 18 of 18 | yes, without `angr` | yes | yes |
| 3.12 | 18 of 18 | yes | yes | yes |
| 3.13 | 18 of 18 | yes | yes | yes |

Also checked there: a dry run changes nothing, only your account and the system can read `.env`, a wrong token is refused, a target outside its scope is refused, and the token appears in no output.

**Tools:** with Python 3.13, 34 of 62 tools passed a controlled run on Windows. The [guide](INSTALLATION_GUIDE_WINDOWS.md#tools-on-windows) names all others with the reason.

## 3. Installation on Linux and package

| Check | Result |
|---|---|
| Installer on Ubuntu 24.04, with an interruption and a second run | Passed, 38 tools verified |
| Installer in the Kali container | Passed, 38 tools verified |
| `python scripts/verify_package.py`: wheel and source distribution, installed into an empty environment | 48 of 48 checks passed |

## 4. Security

| Check | Result |
|---|---|
| `X-Frame-Options: DENY` and `frame-ancestors 'none'` with every answer, also errors | Passed |
| A page on another port, and one with the same origin, embed the dashboard in Chromium | Refused. Each of the two headers is enough alone. Without both, the page appears, so the test notices a missing protection |
| Semgrep with the rules of this project | 0 findings |
| Bandit, high severity | 0 findings |
| `python scripts/audit_dependencies.py` | 0 open, 7 explained in `requirements/known-advisories.json` |
| Gitleaks, complete history | 0 secrets |

## 5. Performance of the token check

- Each value is the **median of five runs** with fixed inputs, without the garbage collector and without a stored result.
- 31 kinds of input with 32, 64, 128, 192 and 256 characters must stay below 0.1, 0.2, 0.4, 0.7 and 1.0 seconds. All pass on Linux and Windows. The slowest took 0.33 s on the development machine.
- Every regular expression is tested alone for exponential time. The same test fails with the expression that had this error in an earlier version.
- How often the expensive steps run is counted too. That does not depend on the machine.

## 6. What failed on the way

The complete suite had never run on Windows before. Its first run had 49 failures of 2,682. All causes are fixed; no test was removed.

| Cause | Kind |
|---|---|
| A second start recorded a running operation as "outcome unknown" | Error in the program |
| Connections with an unfinished request kept their threads, so their limit did not work | Error in the program |
| The answer to a refused request could get lost | Error in the program |
| The event log gave up too early on a slow disk | Error in the program |
| `bitstring` 5 no longer fits `ropper` | Error in the list of packages |
| Tests expected that an operation runs without a question, or that a tool sees changes in the test process. Both are true on Linux only | The tests now expect what Windows does by design. 3 tests are left out there, because their stand-in does not reach a tool |
| Tests read files that Windows locks, or expected that Chrome is not installed | Tests |

## 7. Skipped tests and limits

Windows, all optional packages:

| Reason | Tests |
|---|---|
| The controls exist only for Linux (kernel limit, gates) | 65 |
| Rights of files, signals, shell scripts or process copies as on Linux | 34 |
| InC:// is written like the beginning of an address | 1 |
| Not installed: tshark. | 1 |

- **Windows 10 and 11 themselves were not tested,** only Windows Server on GitHub. macOS was not tested at all.
- Browser tests ran in Chromium and Chrome only.
- Tools for outside services were never tried with a real account.
- `checkov` fails its controlled run on Windows. `angr` cannot be installed there with Python 3.10 and 3.11.
- On Linux, 6 tests are skipped with all packages: they need Windows, or describe a system or a combination that does not occur there. Without the optional packages, 174 are skipped.
- The repository configures no type checker and no linter, so none ran as part of the release.
