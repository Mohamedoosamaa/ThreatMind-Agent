"""A stand-in for pip. It installs nothing real: it writes package metadata, or fails as told. No network."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path


class FakePip:
    """Replaces ``installer.run``. ``broken`` packages fail; ``network_errors`` is the number of failures before the network works."""

    def __init__(self, python="3.13.0"):
        self.calls, self.broken, self.network_errors, self.python, self.crash_at = [], set(), 0, python, None

    def __call__(self, arguments, **_):
        arguments = [str(item) for item in arguments]
        done = lambda code=0, out="", err="": subprocess.CompletedProcess(arguments, code, out, err)
        if arguments[1:3] == ["-m", "venv"]:
            folder = Path(arguments[3])
            (folder / "bin").mkdir(parents=True)
            (folder / "pyvenv.cfg").write_text(f"version = {self.python}\n")
            return done()
        if "pip" in arguments and "check" in arguments:
            return done()
        if "-c" in arguments:
            return done(out="\n{}\n")
        self.calls.append(arguments)
        if "--editable" in arguments:
            return done()
        text = Path(arguments[arguments.index("-r") + 1]).read_text()
        names = dict(re.findall(r"(?m)^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?(?:==|>=)([^\s;,\\]+)", text))
        if self.crash_at in names:
            raise KeyboardInterrupt
        if self.network_errors:
            self.network_errors -= 1
            return done(1, err="ERROR: HTTPSConnectionPool: Max retries exceeded, https://user:word@index.example/simple")
        if self.broken & set(names):
            return done(1, err="error: subprocess-exited-with-error")
        environment = Path(arguments[0]).parents[1]
        store = environment / "fake-packages.json"
        present = json.loads(store.read_text()) if store.exists() else {}
        store.write_text(json.dumps({**present, **names}))
        return done()


def fake_installed(environment):
    store = Path(environment, "fake-packages.json")
    return json.loads(store.read_text()) if store.exists() else {}
