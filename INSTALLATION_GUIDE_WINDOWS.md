# Installation on Windows 10 and 11

You need no knowledge of Python. Everything is installed into the folder of the project; to remove TreatMind, delete that folder.

> Use TreatMind only for systems and files that belong to you or that you are allowed to assess in writing.

## 1. What you need

- Windows 10 or 11, 64 bit, with about 3 GB of free space for all tools (100 MB for the core only).
- **Python 3.13, 64 bit,** from [python.org](https://www.python.org/downloads/windows/). Choose *Windows installer (64-bit)* and tick *Add python.exe to PATH*.
  Python 3.10 to 3.12 also work, but without fixed versions and checksums. Python 3.14 is not supported.
- An internet connection during the installation.

## 2. Extract the archive

Open PowerShell (no administrator rights needed) in the folder with the download. The checksum must be the one in `SHA256SUMS.txt`:

```powershell
Get-FileHash .\TreatMind-Agent-Final-Release-V7.1.zip -Algorithm SHA256
```

```powershell
Unblock-File .\TreatMind-Agent-Final-Release-V7.1.zip
```

```powershell
Expand-Archive .\TreatMind-Agent-Final-Release-V7.1.zip -DestinationPath "$HOME\TreatMind"
```

```powershell
cd "$HOME\TreatMind\TreatMind-Agent-V7.1"
```

Keep the folder inside your user folder. Other users of the computer cannot read it there, and the paths stay short enough for Windows.

## 3. Install

```powershell
powershell -ExecutionPolicy Bypass -File .\install_windows.ps1
```

The script shows which packages it wants to install and asks. Type `yes`. With all tools, it takes some minutes.

| You want | Add |
|---|---|
| Only look at the plan | `-DryRun` |
| Only engine, dashboard and command line, in about a minute | `-Groups core` |
| No question | `-Yes` |
| A certain Python | `-Python 3.12` |

- It starts no scan, installs no program, and changes no setting of Windows. `-ExecutionPolicy Bypass` applies to this one start only.
- **You can run it again at any time.** It continues after an interruption, adds what is missing, and never lowers a version.
- It makes the file `.env` with a new dashboard token. If `.env` exists, it stays as it is.
- Programs such as Nmap, Docker or Wireshark are only listed when they are missing. Install the ones you need yourself, then start the dashboard again.

## 4. Check the installation

```powershell
powershell -ExecutionPolicy Bypass -File .\verify_installation.ps1
```

It checks the files, packages, commands and settings, and starts the dashboard for a moment with temporary data. At the end, it must say *All checks passed*. Below that, it lists
optional tools that are not available. Not every tool works on Windows; see the section *Tools on Windows* below.

## 5. Start the dashboard

```powershell
.\run_dashboard.bat
```

Then open <http://127.0.0.1:8765/> in your browser. It can be reached from this computer only.

**Sign in** with your dashboard token. Open a second PowerShell window in the same folder and copy it to the clipboard:

```powershell
.\run_dashboard.bat copy-token
```

You can also read it in `.env`, behind `TREATMIND_DASHBOARD_TOKEN=`.

- After too many wrong attempts, you have to wait. A session ends after 8 hours or with *Log out*.
- The start scans nothing. An assessment starts only when you create one, name the target and its scope, and allow what asks for your permission.
- Files to analyze go into the folder `evidence`. Results are in `data`, reports in `reports`.

**Stop it** with `Ctrl+C` in its window. If Windows asks *Terminate batch job (Y/N)?*, type `Y`.

## 6. Use the command line

```powershell
.\run_treatmind.bat --help
```

For example, a log file of your own, without any connection to a network:

```powershell
.\run_treatmind.bat --target evidence\server.log --type log --scope evidence\server.log --summary
```

Your own computer, with a question before anything that needs your permission:

```powershell
.\run_treatmind.bat --target 127.0.0.1 --type ip --scope 127.0.0.1 --summary
```

Without `--scope`, nothing starts, and a target outside the scope is refused. Exit code 0 means complete, 1 that a tool failed, 2 that not every suitable tool could run.

## 7. Settings

Open `.env` with Notepad. Each line has the form `NAME=value`; a line with `#` in front is only an explanation. All names are in `.env.example`. Restart the dashboard after a change.

```text
SHODAN_API_KEY=
TREATMIND_VIRUSTOTAL_API_KEY=
```

- Settings without a value are switched off. A variable that is already set in PowerShell wins over `.env`.
- **`.env` contains secrets.** The installer limits its rights to your account. Do not send it to anyone.
- A key alone allows nothing: before data goes to a service, TreatMind asks.
- For a new token, run `.\.venv\Scripts\treatmind-web-dashboard.exe --new-token`, put it into `.env`, and restart the dashboard.

## 8. If something does not work

| Message or problem | What to do |
|---|---|
| *running scripts is disabled on this system* | Start the script as shown, with `powershell -ExecutionPolicy Bypass -File …` |
| *No suitable Python was found* | Install Python 3.13, 64 bit, then open a **new** PowerShell window |
| `python` opens the Microsoft Store | Switch off the entries for Python in *Settings, Apps, Advanced app settings, App execution aliases* |
| Windows warns about an unknown publisher | The files are not signed. Compare the checksum (step 2), then choose *More info, Run anyway* |
| Some optional packages could not be installed | The rest works. Run the installer again. The reason is in `.venv\treatmind-logs` |
| *The package index could not be reached* | Check the connection or the proxy, then run the installer again |
| Error with a very long path | Extract to a shorter folder, such as `$HOME\TM` |
| *No dashboard token is set* | Run `install_windows.ps1` again, or enter a token in `.env` |
| *Too many wrong sign-ins* | Wait for the time that is shown, then use `copy-token` |
| The port is in use | `.\run_dashboard.bat --port 8800`, then open <http://127.0.0.1:8800/> |
| The page stays empty or asks for a sign-in again and again | Allow JavaScript and local storage for `127.0.0.1` |
| A tool says `NOT_INSTALLED` or `REQUIRES_CREDENTIALS` | It needs a program or a key. The dashboard names it on the page of the tool |

## 9. Update or remove

- **Update:** extract the new version into its own folder, copy `.env`, `data`, `evidence` and `reports` into it, and run the installer there.
- **Remove:** stop the dashboard, save `data` and `reports` if you need them, and delete the folder.

## Tools on Windows

Measured by the CI on Windows Server with Python 3.13 and all packages. 34 of the 62 tools passed a controlled run with sample data. The others:

| Tools | State on Windows |
|---|---|
| `lynis`, `mitmproxy`, `pwntools`, `suricata` | TreatMind does not offer them on Windows |
| `nmap`, `pyshark` | They need [Nmap](https://nmap.org/download.html) or [Wireshark](https://www.wireshark.org/download.html) with TShark. Install them yourself. **Not tested on Windows** |
| `netifaces` | It needs a C compiler, so it is left out |
| `checkov` | It is installed, but **its controlled run fails on Windows** (status 2) |
| `abuseipdb`, `censys`, `elasticsearch`, `misp`, `pyjwt`, `python-jose`, `shodan`, `splunk`, `virustotal` | They need your own key or token. Never tried with a real account |
| `docker`, `ldap3` | They need a running service. Not tested on Windows |
| `playwright` | It needs its own browser: `.\.venv\Scripts\playwright.exe install chromium` |
| `frida`, `ioc-match`, `keystone`, `unicorn` | They need an input from you, see `.env.example` |
| `dns`, `ipwhois`, `pip-audit`, `whois` | Installed, but not tested on Windows, because the tests contact no outside service |
| `angr` | Works with Python 3.12 and 3.13. **With Python 3.10 and 3.11, it cannot be installed;** the installer then ends with exit code 1 and names it. Everything else works |

`NOT_VERIFIED` in the list of the check means only that nobody ran the tool on **your** computer yet. You can do that on the page of each tool in the dashboard.

**More questions than on Linux:** the control that keeps a tool at its target exists only in the kernel of Linux. On Windows, TreatMind therefore asks for permission before nearly every operation.

