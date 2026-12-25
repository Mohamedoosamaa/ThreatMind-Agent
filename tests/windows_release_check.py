"""Used by the CI job for Windows, not by pytest: starts the installed release with its batch files, signs in, and stops it with Ctrl+C.

    python tests/windows_release_check.py install FOLDER_OF_THE_EXTRACTED_RELEASE PYTHON_VERSION [TOOL_THAT_CANNOT_BE_INSTALLED ...]
    python tests/windows_release_check.py start FOLDER_OF_THE_EXTRACTED_RELEASE
"""
import json
import re
import subprocess
import sys
import time
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode

PORT = 8799


def request(method, path, headers=None, body=None):
    connection = HTTPConnection("127.0.0.1", PORT, timeout=20)
    try:
        connection.request(method, path, body, headers or {})
        answer = connection.getresponse()
        return answer.status, answer.getheaders(), answer.read().decode("utf-8", "replace")
    finally:
        connection.close()


def press_ctrl_c(process):
    """As a person does in the window of the dashboard."""
    code = ("import ctypes,sys,time;k=ctypes.windll.kernel32;k.FreeConsole();ok=k.AttachConsole(int(sys.argv[1]));k.SetConsoleCtrlHandler(None,True);"
            "ok=ok and k.GenerateConsoleCtrlEvent(0,0);time.sleep(1);sys.exit(not ok)")
    subprocess.run([sys.executable, "-c", code, str(process.pid)], check=True, timeout=30)


def install(root, python, *expected):
    """The result must be exactly the expected one: complete, or without the named tools and with exit code 1."""
    before = (root / ".env").read_bytes() if (root / ".env").exists() else None
    done = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(root / "install_windows.ps1"), "-Yes", "-Python", python], cwd=root, stdin=subprocess.DEVNULL)
    tools = json.loads((root / "reports" / "dependency_status.json").read_text(encoding="utf-8"))["tools"]
    failed = sorted(item["tool_id"] for item in tools if item["summary"] == "INSTALLATION_FAILED")  # "INCOMPATIBLE" was never tried
    print("Exit code:", done.returncode, "| not installed:", failed, "| expected:", sorted(expected))
    assert failed == sorted(expected) and done.returncode == bool(expected)
    assert before in (None, (root / ".env").read_bytes()), "the settings were changed"


def start(root):
    token = re.search(r"(?m)^TREATMIND_DASHBOARD_TOKEN=(\S+)$", (root / ".env").read_text(encoding="utf-8"))[1]
    rights = subprocess.run(["icacls", str(root / ".env")], capture_output=True, text=True, check=True).stdout
    print(rights)
    assert "Everyone" not in rights and "BUILTIN\\Users" not in rights and "Authenticated Users" not in rights and "(I)" not in rights

    done = subprocess.run(["cmd", "/c", str(root / "run_treatmind.bat"), "--help"], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    assert done.returncode == 0 and "--scope" in done.stdout, done.stdout + done.stderr
    sample = root / "evidence" / "sample file.log"
    sample.write_text("Jan  1 00:00:01 host sshd[1]: Failed password for root from 192.0.2.1 port 22 ssh2\n" * 8, encoding="utf-8")
    done = subprocess.run(["cmd", "/c", "run_treatmind.bat", "--target", "evidence\\sample file.log", "--type", "log", "--scope", "evidence\\sample file.log", "--summary"],
                          cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300, stdin=subprocess.DEVNULL)
    print("run_treatmind.bat with a local log file: exit code", done.returncode, "\n", done.stdout[-1500:], done.stderr[-1500:])
    assert done.returncode in (0, 2) and "Traceback" not in done.stderr  # 2: not every tool could run
    refused = subprocess.run(["cmd", "/c", "run_treatmind.bat", "--target", "198.51.100.7", "--type", "ip", "--scope", "192.0.2.0/24"], cwd=root, capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=120, stdin=subprocess.DEVNULL)
    print("target outside the scope:", refused.returncode, (refused.stderr or refused.stdout)[-300:])
    assert refused.returncode != 0

    with open(root / "ci-output.txt", "w+", encoding="utf-8") as output:
        process = subprocess.Popen(["cmd", "/c", str(root / "run_dashboard.bat"), "--port", str(PORT)], stdout=output, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                   creationflags=subprocess.CREATE_NEW_CONSOLE)
        try:
            for _ in range(180):
                try:
                    if request("GET", "/login")[0] == 200:
                        break
                except OSError:
                    time.sleep(0.5)
            status, headers, body = request("GET", "/login")
            assert status == 200 and dict(headers)["X-Frame-Options"] == "DENY"
            form = {"token": token, "csrf_token": re.search(r'name=csrf_token value="([^"]+)"', body)[1]}
            origin = {"Cookie": dict(headers)["Set-Cookie"].split(";")[0], "Origin": f"http://127.0.0.1:{PORT}", "Content-Type": "application/x-www-form-urlencoded"}
            assert request("POST", "/login", origin, urlencode({**form, "token": "wrong-token"}))[0] == 401  # it also gives a new form
            status, headers, _ = request("POST", "/login", origin, urlencode(form))
            assert status == 303, status
            cookie = next(value.split(";")[0] for name, value in headers if name == "Set-Cookie" and value.startswith("treatmind_session="))
            key = dict(headers)["Location"].partition("#page-key=")[2]
            assert request("GET", "/api/v1/overview", {"Cookie": cookie})[0] == 401
            assert request("GET", "/api/v1/overview", {"Cookie": cookie, "X-TreatMind-Page": key})[0] == 200
            print("The dashboard started, refused a wrong token, and accepted the one in .env.")
            press_ctrl_c(process)
            process.wait(40)
            try:
                request("GET", "/login")
                raise AssertionError("still running")
            except OSError:
                print("Ctrl+C stopped it. Exit code of the batch file:", process.returncode)
        finally:
            if process.poll() is None:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True)
            text = (root / "ci-output.txt").read_text(encoding="utf-8", errors="replace")
            print(text.replace(token, "[token]"))
            assert token not in text


if __name__ == "__main__":
    {"install": install, "start": start}[sys.argv[1]](Path(sys.argv[2]).resolve(), *sys.argv[3:])
