"""Which packages fit this system, which lock file applies, and whether a selection has version conflicts."""
from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from ..registry.dependency_manifest import BUILD_PACKAGE, PACKAGES, SUPPORTED_PYTHON, Package, group_closure, group_packages, source_builds
from .environment import Interpreter, normalized, python_in, run


@dataclass(frozen=True)
class Locked:
    """One exact version from a lock file, with its hashes."""
    name: str
    version: str
    text: str                              # the complete entry, for pip
    groups: frozenset[str]


def marker_applies(marker: str, python: tuple[int, int]) -> bool:
    """Evaluates the only two kinds of condition that the manifest uses."""
    if not marker:
        return True
    match = re.fullmatch(r"python_version (<|>=) '(\d+)\.(\d+)'", marker)
    if match is None:
        raise ValueError(f"unsupported marker: {marker}")
    limit = (int(match[2]), int(match[3]))
    return python < limit if match[1] == "<" else python >= limit


def split_by_python(packages, python: tuple[int, int]) -> tuple[tuple[Package, ...], tuple[Package, ...]]:
    """(offered for this Python, not offered)."""
    fits = tuple(item for item in packages if marker_applies(item.marker, python))
    return fits, tuple(item for item in packages if item not in fits)


def python_is_tested(python: tuple[int, int]) -> bool:
    return SUPPORTED_PYTHON[0] <= python <= SUPPORTED_PYTHON[1]


# --------------------------------------------------------------------------- lock files
def lock_name(system: str, python: tuple[int, int], environment: str = "main") -> str:
    family = {"Windows": "windows", "Linux": "linux"}.get(system, system.lower())
    return ("" if environment == "main" else environment + "-") + f"{family}-py{python[0]}{python[1]}.txt"


def find_lock(root: Path, system: str, architecture: str, python: tuple[int, int], environment: str = "main") -> Path | None:
    """The lock file for exactly this system. The files are made for 64-bit Intel and AMD processors."""
    if architecture.lower() not in ("x86_64", "amd64"):
        return None
    path = Path(root, "requirements", "locks", lock_name(system, python, environment))
    return path if path.is_file() else None


def read_lock(path: Path) -> dict[str, Locked]:
    entries: dict[str, Locked] = {}
    text = Path(path).read_text(encoding="utf-8")
    for match in re.finditer(r"(?m)^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s;\\]+)[^\n]*\n(?:[ \t]+[^\n]*\n)*", text):
        groups = re.search(r"# groups: ([^\n]*)", match.group(0))
        body = re.sub(r"(?m)^[ \t]+#[^\n]*\n", "", match.group(0))
        if "--hash=sha256:" not in body:
            raise ValueError(f"{path}: {match[1]} has no hash")
        entries[normalized(match[1])] = Locked(normalized(match[1]), match[2], body, frozenset(groups[1].split()) if groups else frozenset())
    if not entries:
        raise ValueError(f"{path} contains no package")
    return entries


def locked_for(lock: dict[str, Locked], groups) -> tuple[Locked, ...]:
    names = {item.name for item in group_closure(groups)}
    return tuple(item for item in lock.values() if item.groups & names)


def source_build(name: str, python: tuple[int, int]) -> str:
    """What building this package needs: "" (offered ready-made) | python | compiler."""
    return source_builds(python).get(normalized(name), "")


# --------------------------------------------------------------------------- resolving
@dataclass(frozen=True)
class Resolution:
    possible: bool
    versions: dict[str, str]
    message: str = ""                      # pip's explanation of a conflict


_CONFLICT = re.compile(r"(?s)(The conflict is caused by:.*?)(?:\n\n|$)")
_NETWORK = re.compile(r"(?i)(connection (?:reset|aborted|refused|broken)|timed? ?out|temporary failure|name resolution|newconnectionerror|"
                      r"incompleteread|remotedisconnected|max retries exceeded|50[234] server error|proxyerror)")


def is_network_error(text: str) -> bool:
    return _NETWORK.search(text) is not None


def resolve(python: Interpreter, requirements, *, timeout: float = 600) -> Resolution:
    """Ask pip for versions that fit together, without installing. Nothing is built except the metadata of allowed packages."""
    import json
    requirements = [str(item) for item in requirements]
    if not requirements:
        return Resolution(True, {})
    allowed = ",".join(sorted(source_builds(python.series)))
    with tempfile.TemporaryDirectory(prefix="treatmind-resolve-") as folder:
        report, program = Path(folder, "report.json"), python.path
        if run([program, "-m", "pip", "--version"]).returncode:
            # Debian and Kali leave pip out of the system's Python. A temporary environment has its own.
            made = run([program, "-m", "venv", str(Path(folder, "pip"))], timeout=300)
            if made.returncode:
                raise RuntimeError("pip is not available: " + (made.stderr or made.stdout).strip()[-300:])
            program = str(python_in(Path(folder, "pip")))
        done = run([program, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--quiet", "--disable-pip-version-check", "--no-input",
                    "--only-binary", ":all:", "--no-binary", allowed, "--report", str(report), *requirements], timeout=timeout)
        if done.returncode == 0:
            items = json.loads(report.read_text(encoding="utf-8"))["install"]
            return Resolution(True, {normalized(item["metadata"]["name"]): item["metadata"]["version"] for item in items})
    text = done.stderr.strip()
    if is_network_error(text):
        raise ConnectionError("The package index could not be reached.")
    if "ResolutionImpossible" not in text and "conflicting dependencies" not in text:
        raise RuntimeError("pip could not check the versions: " + text[-600:])
    found = _CONFLICT.search(text)
    return Resolution(False, {}, (found[1] if found else text[-1500:]).strip())


def fit_together(python: Interpreter, versions: dict[str, str]) -> Resolution:
    """Whether exactly these versions can share an environment. Without exact versions pip would silently pick years-old ones."""
    return resolve(python, [f"{name}=={version}" for name, version in versions.items()], timeout=120)


# --------------------------------------------------------------------------- writing lock files (for maintainers, needs uv)
LOCK_TARGETS = (("Linux", (3, 13), "main", "x86_64-manylinux_2_28"), ("Windows", (3, 13), "main", "x86_64-pc-windows-msvc"),
                ("Linux", (3, 13), "checkov", "x86_64-manylinux_2_28"), ("Windows", (3, 13), "checkov", "x86_64-pc-windows-msvc"))
LOCKED_GROUPS = ("recon", "network", "interface-inventory", "web", "api", "infrastructure", "auth", "binary", "blue-team-malware",
                 "blue-team-threat-intelligence", "blue-team-network", "blue-team-siem", "blue-team-forensics", "blue-team-assessment",
                 "blue-team-cryptography", "reporting", "ai", "sovereigneg", "testing", "development")


def write_lock(root: Path, system: str, python: tuple[int, int], environment: str, target: str) -> Path:
    """Resolve everything together once, then note for each version which groups need it."""
    def compile_(requirements, *options) -> str:
        with tempfile.TemporaryDirectory(prefix="treatmind-lock-") as folder:
            source = Path(folder, "in.txt")
            source.write_text("\n".join(requirements) + "\n", encoding="utf-8")
            done = run(["uv", "pip", "compile", "--quiet", "--no-header", "--no-annotate", "--python-version", f"{python[0]}.{python[1]}",
                        "--python-platform", target, "--only-binary", ":all:",
                        # Every other package must be offered ready-made, or this fails and a person has to look at it.
                        *(part for name in source_builds(python) for part in ("--no-binary", name)), *options, str(source)], timeout=900)
            if done.returncode:
                raise RuntimeError(done.stderr.strip()[-2000:])
            return done.stdout
    if environment == "main":
        members = {"core": [BUILD_PACKAGE], **{name: split_by_python(group_packages([name]), python)[0] for name in LOCKED_GROUPS}}
    else:
        members = {"blue-team-cloud": [item for item in PACKAGES.values() if item.environment == environment]}
    everything = compile_(dict.fromkeys(item.requirement for items in members.values() for item in items), "--generate-hashes")
    pins = [f"{match[1]}=={match[2]}" for match in re.finditer(r"(?m)^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s;\\]+)", everything)]
    needed: dict[str, list[str]] = {}
    with tempfile.TemporaryDirectory(prefix="treatmind-pins-") as folder:
        constraint = Path(folder, "pins.txt")
        constraint.write_text("\n".join(pins) + "\n", encoding="utf-8")
        for group, items in members.items():
            for match in re.finditer(r"(?m)^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==", compile_([item.requirement for item in items], "--constraint", str(constraint))):
                needed.setdefault(normalized(match[1]), []).append(group)

    def annotate(match):
        return match.group(0) + f"    # groups: {' '.join(needed[normalized(match[1])])}\n"
    text = re.sub(r"(?m)^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==[^\n]*\n(?:[ \t]+--hash[^\n]*\n)*", annotate, everything)
    path = Path(root, "requirements", "locks", lock_name(system, python, environment))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"# Exact versions for {system}, Python {python[0]}.{python[1]}, 64-bit Intel and AMD processors.\n"
                    "# Written by: python tools/install_dependencies.py --update-locks\n" + text, encoding="utf-8")
    read_lock(path)
    return path
