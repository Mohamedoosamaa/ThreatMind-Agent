#!/usr/bin/env python3
"""Check an installation of TreatMind. It scans nothing, changes no setting and shows no secret.

Run it with the Python of the environment. verify_installation.ps1 does that. The check starts the dashboard on a free
port of this machine, with a temporary database and a temporary token, and stops it again.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from http.client import HTTPConnection, HTTPException
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from treatmind_security_engine.core.tool_environment import for_installer  # noqa: E402

LIST = "MANIFEST.sha256"
COMMANDS = ("treatmind-recon", "treatmind-dashboard", "treatmind-web-dashboard", "treatmind-verify", "treatmind-audit")


class Checks:
    def __init__(self) -> None:
        self.failed = 0

    def __call__(self, name: str, passed: bool, detail: str = "") -> bool:
        self.failed += not passed
        print(f"[{'PASS' if passed else 'FAIL'}] {name}" + (f": {detail}" if detail else ""), flush=True)
        return passed


def changed_files(root: Path) -> list[str] | None:
    """Files that differ from the list in the release, or None without a list."""
    if not (root / LIST).is_file():
        return None
    wrong = []
    for line in (root / LIST).read_text(encoding="utf-8").splitlines():
        expected, _, name = line.partition("  ")
        try:
            same = hashlib.sha256((root / name).read_bytes()).hexdigest() == expected
        except OSError:
            same = False
        if not same:
            wrong.append(name)
    return wrong


def run(arguments, timeout=120, *, env=None, cwd=None):
    """Only the check of TreatMind itself passes the settings on."""
    return subprocess.run([str(item) for item in arguments], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, stdin=subprocess.DEVNULL, cwd=cwd, env=for_installer() if env is None else env)


def request(port: int, method: str, path: str, headers=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request(method, path, headers=headers or {})
        answer = connection.getresponse()
        return answer.status, dict(answer.getheaders()), answer.read().decode("utf-8", "replace")
    finally:
        connection.close()


def check_dashboard(check: Checks) -> None:
    from treatmind_security_engine.agent.sign_in import new_token
    token = new_token()
    with tempfile.TemporaryDirectory(prefix="treatmind-check-", ignore_cleanup_errors=True) as folder:
        (Path(folder) / "evidence").mkdir()
        command = [sys.executable, "-m", "treatmind_security_engine.agent.web_dashboard", "--port", "0", "--database", str(Path(folder, "check.db")),
                   "--evidence-directory", str(Path(folder, "evidence")), "--report-directory", str(Path(folder, "reports"))]
        with open(Path(folder, "output.txt"), "w+", encoding="utf-8") as output:
            process = subprocess.Popen(command, cwd=folder, stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                       env={**os.environ, "TREATMIND_DASHBOARD_TOKEN": token, "PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1", "PYTHONUTF8": "1"})
            try:
                found, end = None, time.monotonic() + 90
                while found is None and process.poll() is None and time.monotonic() < end:
                    time.sleep(0.2)
                    found = re.search(r"listening at http://127\.0\.0\.1:(\d+)/", Path(folder, "output.txt").read_text(encoding="utf-8"))
                text = Path(folder, "output.txt").read_text(encoding="utf-8").replace(token, "[token]").strip()
                if not check("The dashboard starts on 127.0.0.1", found is not None, "" if found else (text[-600:] or "no output within 90 seconds")):
                    return
                port, key = int(found[1]), {"Authorization": "Bearer " + token}
                status, headers, body = request(port, "GET", "/login")
                check("The sign-in page opens", status == 200 and "password" in body, f"status {status}")
                check("It cannot be shown inside another page", headers.get("X-Frame-Options") == "DENY" and "frame-ancestors 'none'" in headers.get("Content-Security-Policy", ""))
                check("Without the token, there is no data", request(port, "GET", "/api/v1/overview")[0] == 401)
                status, _, body = request(port, "GET", "/api/v1/tools", key)
                check("With the token, the API answers", status == 200, f"status {status}")
                check("The page files are complete", all(request(port, "GET", "/app/" + path.name, key)[0] == 200
                                                         for path in (ROOT / "treatmind_security_engine/agent/frontend").iterdir() if path.suffix in (".js", ".css", ".svg")))
                status, _, body = request(port, "GET", "/api/v1/assessments", key)
                check("The start began no assessment", status == 200 and json.loads(body).get("assessments", json.loads(body).get("items")) == [], f"status {status}")
            except (OSError, HTTPException, ValueError) as exc:
                check("The dashboard answers", False, type(exc).__name__)
            finally:
                process.terminate()
                try:
                    process.wait(20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(20)
        check("The dashboard stopped", process.poll() is not None)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--without-tools", action="store_true", help="leave out the list of optional tools")
    options = parser.parse_args(argv)
    check, scripts = Checks(), Path(sys.executable).parent
    check("Python", (3, 10) <= sys.version_info[:2] <= (3, 13), sys.version.split()[0])
    check("It runs in an environment of its own", sys.prefix != sys.base_prefix, sys.prefix)
    wrong = changed_files(ROOT)
    if wrong is None:
        print(f"[INFO] {LIST} is only in the release archive, so the files were not compared.")
    else:
        check("The project files are those of the release", not wrong, ", ".join(wrong[:8]))
    done = run([sys.executable, "-m", "pip", "--disable-pip-version-check", "check"])
    check("The installed packages fit together", done.returncode == 0, "" if done.returncode == 0 else done.stdout.strip()[:600])
    environment = {name: value for name, value in os.environ.items() if name != "PYTHONPATH"} | {"PYTHONUTF8": "1"}
    for name in COMMANDS:
        program = scripts / (name + (".exe" if os.name == "nt" else ""))
        try:
            done = run([program, "--help"], env=environment, cwd=tempfile.gettempdir())
            check(name, done.returncode == 0 and "usage" in done.stdout.lower(), "" if done.returncode == 0 else done.stderr.strip()[-300:])
        except (OSError, subprocess.SubprocessError) as exc:
            check(name, False, type(exc).__name__)

    import start
    from treatmind_security_engine.agent.sign_in import validate_token
    try:
        validate_token(start.read_settings(ROOT / start.SETTINGS).get(start.TOKEN) or os.environ.get(start.TOKEN), start.TOKEN)
        check(".env has a strong dashboard token", True)
    except (OSError, ValueError) as exc:
        check(".env has a strong dashboard token", False, str(exc))
    check_dashboard(check)

    if not options.without_tools:
        done = run([sys.executable, ROOT / "tools/install_dependencies.py", "--status", "--no-reports", "--json", "--environment", os.path.relpath(sys.prefix, ROOT)], timeout=300, cwd=ROOT, env=environment)
        try:
            value = json.loads(done.stdout)
            print("\nOptional tools. Only INSTALLED_AND_VERIFIED means that the tool itself was tested on this computer:")
            for item in value["tools"]:
                if item["summary"] in ("INCOMPATIBLE", "INSTALLATION_FAILED", "NOT_INSTALLED"):
                    print(f"  {item['tool_id']}: {item['summary']}. {item['reason'].splitlines()[0][:200]}")
            print("\n".join(f"{count:4} {name}" for name, count in value["summary"].items() if count))
        except (ValueError, KeyError):
            check("The list of optional tools can be read", False, done.stderr.strip()[-300:])
    print(f"\n{check.failed} checks failed." if check.failed else "\nAll checks passed.")
    return 1 if check.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
