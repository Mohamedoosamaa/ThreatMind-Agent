"""Looks at this machine and at virtual environments. Nothing here changes anything."""
from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.tool_environment import for_installer
from ..registry.availability import locate_program
from ..registry.dependency_manifest import PROGRAMS

MARKER = "treatmind-environment.json"      # written by the installer into every environment that it creates


def run(arguments: list[str], *, timeout: float = 60, cwd: str | os.PathLike | None = None, env=None,
        treatmind: bool = False) -> subprocess.CompletedProcess:
    """Start a program with a list of arguments, never through a shell.

    ``treatmind``: TreatMind itself in another environment. It needs the settings and keys, and gives each tool its own.
    Everything else sees no key, because packages that are built from source run their own code.
    """
    return subprocess.run([str(item) for item in arguments], capture_output=True, text=True, timeout=timeout, cwd=cwd,
                          env=env if treatmind else for_installer(env),
                          stdin=subprocess.DEVNULL)


@dataclass(frozen=True)
class Interpreter:
    path: str
    version: tuple[int, int, int]
    has_venv: bool = True

    @property
    def series(self) -> tuple[int, int]:
        return self.version[:2]


_LOOK = ("import importlib.util as u,json,sys;print(json.dumps({'version':sys.version_info[:3],'prefix':sys.prefix,'base':sys.base_prefix,"
         "'venv':u.find_spec('venv') is not None and u.find_spec('ensurepip') is not None}))")


def inspect_python(path: str | os.PathLike) -> Interpreter | None:
    try:
        answer = json.loads(run([str(path), "-I", "-c", _LOOK], timeout=20).stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return Interpreter(str(path), tuple(answer["version"]), bool(answer["venv"]))


def find_pythons() -> tuple[Interpreter, ...]:
    """Every interpreter on PATH and the running one, newest first, each version once."""
    names = [f"python3.{minor}" for minor in range(10, 16)] + ["python3", "python"]
    paths = [getattr(sys, "_base_executable", None) or sys.executable, *filter(None, map(shutil.which, names))]
    if os.name == "nt" and shutil.which("py"):
        for line in run(["py", "-0p"], timeout=20).stdout.splitlines():
            path = line.rpartition("  ")[2].strip().lstrip("*").strip()
            if path.lower().endswith("python.exe"):
                paths.append(path)
    found: dict[tuple[int, int, int], Interpreter] = {}
    for path in dict.fromkeys(os.path.realpath(item) for item in paths):
        item = inspect_python(path)
        if item is not None:
            found.setdefault(item.version, item)
    return tuple(sorted(found.values(), key=lambda item: item.version, reverse=True))


@dataclass(frozen=True)
class Machine:
    system: str
    release: str
    architecture: str
    package_manager: str | None
    free_disk: int
    memory: int | None
    compiler: str | None
    pythons: tuple[Interpreter, ...] = ()
    programs: dict[str, str | None] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"system": self.system, "release": self.release, "architecture": self.architecture, "package_manager": self.package_manager,
                "free_disk_bytes": self.free_disk, "memory_bytes": self.memory, "compiler": self.compiler,
                "pythons": [{"path": item.path, "version": ".".join(map(str, item.version)), "venv": item.has_venv} for item in self.pythons],
                "programs": self.programs}


def _memory() -> int | None:
    try:
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, OSError, ValueError):
        return None


def find_compiler() -> str | None:
    """A C compiler, or None. The Microsoft tools are not on PATH, so their folder is checked as well."""
    found = next(filter(None, map(shutil.which, ("cc", "gcc", "clang", "cl"))), None)
    if found is None and os.name == "nt":
        root = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Microsoft Visual Studio")
        found = next((str(item) for item in root.glob("*/*/VC/Tools/MSVC/*/bin/Host*/x64/cl.exe")), None)
    return found


def find_chrome() -> str | None:
    """Chrome or Chromium. On Windows its folder is not on PATH."""
    found = next(filter(None, map(shutil.which, (*PROGRAMS["chrome"].alternatives, "chrome", "msedge"))), None)
    if found is None and os.name == "nt":
        places = (os.path.join(os.environ.get(root, ""), "Google", "Chrome", "Application", "chrome.exe") for root in ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData"))
        found = next(filter(os.path.isfile, places), None)
    return found


def find_programs() -> dict[str, str | None]:
    return {name: find_chrome() if name == "chrome" else locate_program(name) for name in PROGRAMS}


def release_name() -> str:
    try:
        return platform.freedesktop_os_release().get("PRETTY_NAME", platform.release())
    except (OSError, AttributeError):
        return f"{platform.system()} {platform.release()} ({platform.version()})"


def discover(folder: str | os.PathLike = ".") -> Machine:
    manager = next((name for name in ("apt-get", "winget", "dnf", "pacman", "brew") if shutil.which(name)), None)
    return Machine(platform.system(), release_name(), platform.machine(), manager, shutil.disk_usage(folder).free, _memory(), find_compiler(),
                   find_pythons(), find_programs())


# --------------------------------------------------------------------------- virtual environments
def python_in(environment: str | os.PathLike) -> Path:
    return Path(environment, "Scripts/python.exe") if os.name == "nt" else Path(environment, "bin/python")


@dataclass(frozen=True)
class Environment:
    path: Path
    exists: bool = False
    python: Interpreter | None = None
    ours: bool = False                     # created by this installer
    packages: dict[str, str] = field(default_factory=dict)   # normalized name: version
    problem: str = ""


def normalized(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def installed_packages(environment: str | os.PathLike) -> dict[str, str]:
    code = ("import importlib.metadata as m,json;print(json.dumps({d.metadata['Name']:d.version for d in m.distributions() if d.metadata['Name']}))")
    done = run([str(python_in(environment)), "-I", "-c", code], timeout=60)
    return {normalized(name): version for name, version in json.loads(done.stdout).items()} if done.returncode == 0 else {}


def inspect_environment(path: str | os.PathLike) -> Environment:
    path = Path(path)
    if not path.exists():
        return Environment(path)
    if not (path / "pyvenv.cfg").is_file():
        return Environment(path, True, problem="This folder is not a virtual environment.")
    python = inspect_python(python_in(path))
    if python is None:
        return Environment(path, True, ours=(path / MARKER).is_file(), problem="The Python program of this environment does not start.")
    return Environment(path, True, python, (path / MARKER).is_file(), installed_packages(path))
