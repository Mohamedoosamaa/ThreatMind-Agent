#!/usr/bin/env python3
"""Start TreatMind with the settings in ".env". The files run_dashboard.bat and run_treatmind.bat use it.

    python tools/start.py prepare               # make .env with a new token, and the data folders; keeps what exists
    python tools/start.py dashboard [OPTIONS]   # start the dashboard; it scans nothing by itself
    python tools/start.py treatmind [OPTIONS]   # one assessment on the command line, see --help
    python tools/start.py copy-token            # Windows: put the dashboard token on the clipboard

A variable that is already set in the terminal wins over ".env". Nothing here prints a value from ".env".
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from treatmind_security_engine.core.tool_environment import for_installer  # noqa: E402

SETTINGS, EXAMPLE, TOKEN = ".env", ".env.example", "TREATMIND_DASHBOARD_TOKEN"
FOLDERS = ("data", "evidence", "reports")
DEFAULTS = {"--database": "data/treatmind.db", "--evidence-directory": "evidence", "--report-directory": "reports"}


def read_settings(path: Path) -> dict[str, str]:
    """NAME=value lines. Lines that start with "#" and names without a value are ignored. Values are taken literally."""
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return values
    except UnicodeDecodeError:
        raise ValueError(f"{path.name} is not saved as UTF-8. In Notepad: Save as, encoding UTF-8.") from None
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, equals, value = line.partition("=")
        name, value = name.strip(), value.strip()
        if not equals or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise ValueError(f"{path.name}, line {number}: expected NAME=value.")  # without the line, it may be a secret
        if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if value:
            values[name] = value
    return values


def load_settings(root: Path = ROOT) -> None:
    for name, value in read_settings(root / SETTINGS).items():
        if not os.environ.get(name):
            os.environ[name] = value


def only_for_me(path: Path) -> bool:
    """Files on Windows take over the rights of their folder. This one contains secrets, so only this account and the system may read it."""
    if os.name != "nt":
        path.chmod(0o600)
        return True
    account = "\\".join(filter(None, (os.environ.get("USERDOMAIN"), os.environ.get("USERNAME"))))
    try:
        done = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{account}:F", "*S-1-5-18:F"], capture_output=True, timeout=30, env=for_installer())
        return done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def prepare(root: Path = ROOT) -> int:
    from treatmind_security_engine.agent.sign_in import new_token
    from treatmind_security_engine.core.private_files import open_private, private_directory
    for name in FOLDERS:
        private_directory(root / name)
    path = root / SETTINGS
    if path.exists():
        print(f"{SETTINGS} exists and was not changed.")
        if not read_settings(path).get(TOKEN) and not os.environ.get(TOKEN):
            print(f"It has no {TOKEN}. Make a value with: treatmind-web-dashboard --new-token")
        return 0
    text = (root / EXAMPLE).read_text(encoding="utf-8")
    if text.count(f"\n{TOKEN}=\n") != 1:
        raise ValueError(f"{EXAMPLE} has no empty line {TOKEN}=. Nothing was written.")
    with open_private(path, "x", encoding="utf-8") as stream:  # "x": never over a file that somebody made meanwhile
        stream.write("# Your settings. This file contains secrets: do not share it and do not commit it.\n" + text.replace(f"\n{TOKEN}=\n", f"\n{TOKEN}={new_token()}\n"))
    print(f"{SETTINGS} was made, with a new dashboard token that is not shown here.")
    if not only_for_me(path):
        print(f"Warning: the rights of {SETTINGS} could not be limited to your account. Keep this folder where other users cannot read it.")
    return 0


def dashboard(arguments: list[str], root: Path = ROOT) -> int:
    from treatmind_security_engine.agent.web_dashboard import main
    sys.argv[0] = "run_dashboard"  # the name in messages about options
    given = {item.partition("=")[0] for item in arguments}
    if not given & {"-h", "--help", "--new-token"}:
        if not os.environ.get(TOKEN):
            print("No dashboard token is set. Run install_windows.ps1, or: python tools/start.py prepare", file=sys.stderr)
            return 2
        for name, value in DEFAULTS.items():
            if name not in given:
                arguments = [*arguments, name, str(root / value)]
        for name in FOLDERS:
            (root / name).mkdir(exist_ok=True)
        print(f"Sign in with the value of {TOKEN} in {SETTINGS}. To copy it: run_dashboard.bat copy-token\nTo stop: Ctrl+C in this window.", flush=True)
    return main(arguments)


def copy_token() -> int:
    token = os.environ.get(TOKEN)
    if not token:
        print(f"No {TOKEN} is set in {SETTINGS}.", file=sys.stderr)
        return 2
    if os.name != "nt":
        print(f"This works on Windows only. The token is in {SETTINGS}.", file=sys.stderr)
        return 2
    subprocess.run(["clip"], input=token.encode("ascii"), check=True, timeout=30, env=for_installer())
    print("The dashboard token is on the clipboard. Paste it into the sign-in page, then copy something else.")
    return 0


def main(argv: list[str] | None = None) -> int:
    command, *arguments = (sys.argv[1:] if argv is None else argv) or ["--help"]
    if command == "dashboard" and arguments[:1] == ["copy-token"]:
        command = "copy-token"
    try:
        if command == "prepare":
            return prepare()
        load_settings()
        if command == "dashboard":
            return dashboard(arguments)
        if command == "copy-token":
            return copy_token()
        if command == "treatmind":
            from treatmind_security_engine.cli import main as assess
            sys.argv[0] = "run_treatmind"
            return assess(arguments or ["--help"])
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        return 2
    print(__doc__)
    return 0 if command in ("-h", "--help") else 2


if __name__ == "__main__":
    raise SystemExit(main())
