"""Used by the CI job for Windows, not by pytest: how the dashboard behaves there as a program.

    python tests/windows_runtime_check.py DATA_FOLDER

It starts the dashboard from a virtual environment, as the start file does, and measures two questions of the audit:
which processes belong to it, and how long connections take, also when nobody listens or many clients connect at once.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from pathlib import Path

PORT = 8765


def connect(timeout, port=PORT):
    started = time.monotonic()
    try:
        socket.create_connection(("127.0.0.1", port), timeout=timeout).close()
        return "accepted", time.monotonic() - started
    except OSError as exc:
        return type(exc).__name__, time.monotonic() - started


def processes():
    """[process, parent, program, command] of every Python process."""
    shown = subprocess.run(["powershell", "-NoProfile", "-Command", "Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" | Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine | ConvertTo-Json"],
                           capture_output=True, text=True, timeout=60).stdout
    found = json.loads(shown) if shown.strip() else []
    return found if isinstance(found, list) else [found]


def listeners():
    shown = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=60).stdout
    return [line.split() for line in shown.splitlines() if f":{PORT} " in line and "LISTENING" in line]


def measure(name, number, timeout, port=PORT, clients=1):
    results, lock = [], threading.Lock()

    def ask():
        for _ in range(number // clients):
            item = connect(timeout, port)
            with lock:
                results.append(item)
    workers = [threading.Thread(target=ask) for _ in range(clients)]
    [worker.start() for worker in workers]
    [worker.join() for worker in workers]
    times = sorted(seconds for _, seconds in results)
    print(f"{name}: {dict(Counter(kind for kind, _ in results))}, middle {times[len(times) // 2] * 1000:.1f} ms, longest {times[-1] * 1000:.1f} ms, "
          f"longer than 0.4 s: {sum(item > 0.4 for item in times)}, longer than the earlier limit of 2 s: {sum(item > 2 for item in times)}", flush=True)
    return results


def main(folder):
    folder.mkdir(parents=True, exist_ok=True)
    print("Python", sys.version, "| base interpreter:", getattr(sys, "_base_executable", None))
    # Before the start: how a refused connection looks on this system.
    refused_short, refused_long = connect(1), connect(10)
    print("Nobody listens: with a limit of 1 s:", refused_short, "| with a limit of 10 s:", refused_long)
    subprocess.run([sys.executable, "-m", "venv", "--system-site-packages", str(folder / "venv")], check=True)
    python = folder / "venv" / "Scripts" / "python.exe"
    environment = {**os.environ, "TREATMIND_DASHBOARD_TOKEN": "check-" + os.urandom(24).hex()}
    before = {item["ProcessId"] for item in processes()}
    started = subprocess.Popen([str(python), "-m", "treatmind_security_engine.agent.web_dashboard", "--database", str(folder / "check.db"), "--report-directory", str(folder / "reports"),
                                "--port", str(PORT), "--confirm-local-filesystem"], env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        end = time.monotonic() + 60
        while connect(2)[0] != "accepted":
            assert started.poll() is None and time.monotonic() < end, started.communicate(timeout=5)[0]
        own = [item for item in processes() if item["ProcessId"] not in before]
        for item in own:
            print("process", item["ProcessId"], "parent", item["ParentProcessId"], item["ExecutablePath"])
        owners = {row[-1] for row in listeners()}
        print("listening:", [row[1] for row in listeners()], "process", owners)
        assert [row[1] for row in listeners()] == [f"127.0.0.1:{PORT}"], "it must listen on this computer only"
        launcher = [item for item in own if item["ProcessId"] == started.pid]
        server = [item for item in own if str(item["ProcessId"]) in owners]
        assert len(launcher) == 1 and len(server) == 1 and len(own) in (1, 2)
        if len(own) == 2:
            assert server[0]["ParentProcessId"] == started.pid and server[0]["ExecutablePath"] != launcher[0]["ExecutablePath"]
            print("Two processes: python.exe of the virtual environment is only a starter. It runs the base interpreter, which is the one server, and waits for it.")
        measure("one client", 300, 3)
        busy = measure("eight clients at once", 800, 3, clients=8)
        assert not [kind for kind, _ in busy if kind != "accepted"]
        crowd = measure("sixty clients at once", 6000, 15, clients=60)
        assert not [kind for kind, _ in crowd if kind != "accepted"]
    finally:
        started.kill() if len([item for item in processes() if item["ProcessId"] not in before]) < 2 else subprocess.run(["taskkill", "/F", "/T", "/PID", str(started.pid)], capture_output=True)
        started.wait(20)
    time.sleep(2)
    left = [item for item in processes() if item["ProcessId"] not in before]
    print("left after the end:", left)
    assert not left


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
