# TreatMind-Agent, final release V7.1

Security assessment for systems and files that you are authorized to assess: 62 registered tools, one set of rules, a local dashboard and a command line.

**Install on Windows:** see [INSTALLATION_GUIDE_WINDOWS.md](INSTALLATION_GUIDE_WINDOWS.md). **Linux:** see [README.md](README.md). **Test results:** see [FINAL_TEST_REPORT.md](FINAL_TEST_REPORT.md).

"V7.1" is the name of this release. The version of the Python package is still 0.1.0.

## New since the last state of `main`

### Security

- **Tokens that can be guessed are refused,** also when they are encoded: words, names, dates, sequences and UUIDs of all versions. New: `treatmind-web-dashboard --new-token`.
- **Wrong sign-ins are limited** for every token, without locking out browsers that signed in before.
- **The session cookie alone opens no data any more,** because browsers send it to every port of the computer.
- **No page can show the dashboard inside itself** (`frame-ancestors 'none'` and `X-Frame-Options: DENY`).
- **Tools no longer see the keys of other services** or the dashboard token.
- Addresses of the internal service of cloud computers always need an approval.
- A workflow checks packages, risky code and secrets with every change.

### Windows

- `install_windows.ps1`, `verify_installation.ps1`, `run_dashboard.bat` and `run_treatmind.bat`. The settings come from `.env`.
- The CI runs the complete tests on Windows and installs from this archive.

### Fixed

- *Log out* did nothing in Chromium; the session stayed open.
- About a thousand requests for the sign-in page locked everybody out for five minutes.
- Certain configured tokens could have blocked the start for minutes or longer.

The complete list is in [CHANGELOG.md](CHANGELOG.md).

## Before you update

- **A weak dashboard token stops the start.** Make a new one with `treatmind-web-dashboard --new-token`.
- A program of your own that signs in like a browser must send the header `X-TreatMind-Page`. With the dashboard token, nothing changes.
- The pages `/`, `/capabilities` and `/assessment/…` need JavaScript.
- A scanner of your own must name the secret variables it needs in `needed_environment`.

## Known limits

- **On Windows, nearly every operation asks for permission.** The controls that make questions unnecessary were tested on Linux only.
- Some tools do not work on Windows or need a program that you install yourself. The guide names them.
- Tools for outside services need your own keys and were never tried with real accounts. The same applies to planning with an AI provider.
- UUIDs with unknown letters directly attached are not reliably recognized as a weak token.
- A hostile program under your own user account can read your browser and your files. TreatMind cannot prevent that.
- macOS was not tested. Browser tests ran in Chromium only.
- The project has no licence file. Without one, others may not use or distribute it.
