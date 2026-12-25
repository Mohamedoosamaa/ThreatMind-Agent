#!/usr/bin/env python3
"""Build and verify TreatMind release artifacts without touching the source tree.

Steps (all output goes to a temporary or explicitly chosen directory):

1. Build a wheel and an sdist from the source tree. ``SOURCE_DATE_EPOCH`` is
   pinned for reproducible archive timestamps.
2. Inspect both artifacts: required subpackages, console scripts, metadata,
   optional extras, and that no tests, runtime databases or locks are shipped.
3. Rebuild a wheel from the sdist and compare its file list with the first wheel.
4. Create a clean virtual environment and install only the wheel, offline
   (``--no-index --no-deps``), so no optional scanner dependency is present.
5. Import every subpackage from outside the source tree, run the console
   scripts, and check that a scanner reports NOT_INSTALLED for its missing package.

The script makes no network requests. Building with ``--no-isolation`` uses the
setuptools of the running interpreter, which must satisfy pyproject's
``build-system.requires`` (setuptools>=70.1). Exit status 0 means every check passed.
"""
from __future__ import annotations

import argparse
import email.parser
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "treatmind_security_engine"
SUBPACKAGES = ("agent", "core", "events", "policy", "registry", "reporting", "scanners",
               "scanners/blue_team", "targets", "verification", "dependencies")
SCRIPTS = ("treatmind-recon", "treatmind-dashboard", "treatmind-web-dashboard", "treatmind-verify", "treatmind-audit")
EXTRAS = {"recon", "network", "interface-inventory", "web", "api", "infrastructure", "auth",
          "binary", "blue", "reporting", "ai", "all", "dev", "red-team", "blue-team", "dashboard", "testing", "development"}
FORBIDDEN_PARTS = ("tests/", "/data/", ".db", ".lock", "__pycache__", ".pyc", ".egg-info/PKG-INFO.bak")
DEFAULT_EPOCH = "1767225600"  # 2026-01-01T00:00:00Z


class Check:
    def __init__(self):
        self.results: list[dict] = []

    def __call__(self, name: str, ok: bool, detail: str = "") -> bool:
        self.results.append({"check": name, "ok": bool(ok), "detail": detail})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}{': ' + detail if detail else ''}", flush=True)
        return ok

    @property
    def ok(self) -> bool:
        return all(item["ok"] for item in self.results)


def run(cmd, *, cwd=None, env=None, check=True, timeout=600):
    result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode != 0:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(map(str, cmd))}\n"
                           f"{result.stdout[-2000:]}\n{result.stderr[-2000:]}")
    return result


def build(source: Path, out: Path, epoch: str) -> None:
    env = dict(os.environ, SOURCE_DATE_EPOCH=epoch, PYTHONDONTWRITEBYTECODE="1")
    staging = Path(tempfile.mkdtemp(prefix="treatmind-build-src-"))
    try:
        # Build from a pristine copy so the source tree never receives build/ or
        # *.egg-info output.
        copy = staging / "src"
        shutil.copytree(source, copy, ignore=shutil.ignore_patterns(
            ".git", "build", "dist", "*.egg-info", "__pycache__", "*.pyc", ".venv*", "data", ".hypothesis",
            ".pytest_cache", "*.zip"))
        run([sys.executable, "-m", "build", "--no-isolation", "--sdist", "--wheel", "--outdir", str(out), str(copy)],
            env=env)
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def wheel_metadata(wheel: Path):
    with zipfile.ZipFile(wheel) as archive:
        name = next(item for item in archive.namelist() if item.endswith(".dist-info/METADATA"))
        metadata = email.parser.Parser().parsestr(archive.read(name).decode("utf-8"))
        entry = next(item for item in archive.namelist() if item.endswith(".dist-info/entry_points.txt"))
        entry_points = archive.read(entry).decode("utf-8")
        return metadata, entry_points, archive.namelist()


def inspect_wheel(wheel: Path, check: Check) -> list[str]:
    metadata, entry_points, names = wheel_metadata(wheel)
    for sub in SUBPACKAGES:
        check(f"wheel contains {PACKAGE}.{sub}", f"{PACKAGE}/{sub}/__init__.py" in names)
    package_data = [f"{PACKAGE}/{item.relative_to(ROOT / PACKAGE).as_posix()}"
                    for folder in ("agent/frontend", "scanners/blue_team/content")
                    for item in (ROOT / PACKAGE / folder).rglob("*") if item.is_file() and item.suffix]
    absent = [item for item in package_data if item not in names]
    check("wheel ships every frontend asset and detection rule", not absent, ", ".join(absent[:5]))
    for script in SCRIPTS:
        check(f"wheel declares console script {script}", f"{script} =" in entry_points)
    leaked = [name for name in names if any(part in name for part in FORBIDDEN_PARTS)]
    check("wheel ships no tests, databases, locks or caches", not leaked, ", ".join(leaked[:5]))
    requires = metadata.get_all("Requires-Dist") or []
    unconditional = [item for item in requires if "extra ==" not in item]
    check("wheel has no mandatory third-party dependencies", not unconditional, ", ".join(unconditional[:5]))
    extras = set(metadata.get_all("Provides-Extra") or [])
    check("wheel declares every optional extra", EXTRAS <= extras, f"missing={sorted(EXTRAS - extras)}")
    ropper = [item for item in requires if item.lower().startswith("ropper")]
    check("ropper is limited to Python < 3.14", bool(ropper) and all("python_version < \"3.14\"" in item
                                                                     for item in ropper), "; ".join(ropper))
    check("metadata declares Requires-Python >=3.10", metadata.get("Requires-Python") == ">=3.10")
    check("metadata includes the README as long description",
          metadata.get("Description-Content-Type", "").startswith("text/markdown") and bool(metadata.get_payload()))
    return names


def inspect_sdist(sdist: Path, check: Check) -> None:
    with tarfile.open(sdist) as archive:
        names = archive.getnames()
    root = names[0].split("/", 1)[0]
    relative = [name[len(root) + 1:] for name in names if name.startswith(root + "/")]
    check("sdist contains pyproject.toml and README.md",
          "pyproject.toml" in relative and "README.md" in relative)
    for sub in SUBPACKAGES:
        check(f"sdist contains {PACKAGE}/{sub}", f"{PACKAGE}/{sub}/__init__.py" in relative)
    leaked = [name for name in relative if name.startswith(("tests/", "data/", "docs/", "dist/"))
              or name.endswith((".db", ".lock", ".pyc", ".zip", ".patch"))]
    check("sdist excludes tests, docs, runtime data and build output", not leaked, ", ".join(leaked[:5]))


def sdist_round_trip(sdist: Path, wheel_names: list[str], epoch: str, check: Check) -> None:
    work = Path(tempfile.mkdtemp(prefix="treatmind-sdist-"))
    try:
        with tarfile.open(sdist) as archive:
            if hasattr(tarfile, "data_filter"):
                archive.extractall(work, filter="data")
            else:  # an older patch release of Python; this script built the archive a moment ago
                archive.extractall(work)  # nosec B202
        source = next(path for path in work.iterdir() if path.is_dir())
        out = work / "out"
        run([sys.executable, "-m", "build", "--no-isolation", "--wheel", "--outdir", str(out), str(source)],
            env=dict(os.environ, SOURCE_DATE_EPOCH=epoch, PYTHONDONTWRITEBYTECODE="1"))
        rebuilt = next(out.glob("*.whl"))
        _, _, names = wheel_metadata(rebuilt)
        strip = lambda items: sorted(item for item in items if ".dist-info/" not in item)
        check("wheel rebuilt from sdist has identical package files", strip(names) == strip(wheel_names))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def clean_install(wheel: Path, check: Check, python: str) -> None:
    work = Path(tempfile.mkdtemp(prefix="treatmind-cleanvenv-"))
    try:
        env_dir = work / "venv"
        run([python, "-m", "venv", str(env_dir)])
        bin_dir = env_dir / ("Scripts" if os.name == "nt" else "bin")
        py = bin_dir / ("python.exe" if os.name == "nt" else "python")
        run([str(py), "-m", "pip", "install", "--no-index", "--no-deps", "--disable-pip-version-check", "-q",
             str(wheel)])
        freeze = run([str(py), "-m", "pip", "list", "--format=json", "--disable-pip-version-check"]).stdout
        third_party = sorted(item["name"] for item in json.loads(freeze)
                             if item["name"].lower() not in {"pip", "setuptools", "treatmind-security-engine",
                                                             "treatmind_security_engine"})
        check("clean environment contains no optional dependency", not third_party, ", ".join(third_party))
        env = {key: value for key, value in os.environ.items()
               if key not in {"PYTHONPATH", "PYTHONHOME", "TREATMIND_DASHBOARD_TOKEN"}}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        modules = [PACKAGE] + [f"{PACKAGE}.{sub.replace('/', '.')}" for sub in SUBPACKAGES] + [
            f"{PACKAGE}.cli", f"{PACKAGE}.engine", f"{PACKAGE}.agent.runtime", f"{PACKAGE}.agent.web_dashboard",
            f"{PACKAGE}.agent.dashboard", f"{PACKAGE}.agent.provider_planner", f"{PACKAGE}.agent.ai_providers",
            f"{PACKAGE}.core.isolation"]
        probe = ("import importlib, json, sys\n"
                 f"mods = {modules!r}\n"
                 "files = {m: importlib.import_module(m).__file__ for m in mods}\n"
                 "print(json.dumps(files))\n")
        result = run([str(py), "-I", "-c", probe], cwd=work, env=env, check=False)
        ok = result.returncode == 0
        files = json.loads(result.stdout) if ok else {}
        outside = ok and all("site-packages" in path and str(ROOT) not in path for path in files.values())
        check("all modules import from site-packages, outside the source tree", outside,
              result.stderr.strip()[-300:] if not ok else "")
        for script in SCRIPTS:
            exe = bin_dir / script
            result = run([str(exe), "--help"], cwd=work, env=env, check=False)
            check(f"console script {script} --help", result.returncode == 0 and "usage" in result.stdout.lower(),
                  f"exit={result.returncode}")
        result = run([str(bin_dir / "treatmind-web-dashboard"), "--database", str(work / "none.db"),
                      "--confirm-local-filesystem"], cwd=work, env=env, check=False)
        check("web dashboard refuses to start without a token",
              result.returncode == 2 and "TREATMIND_DASHBOARD_TOKEN" in result.stderr, f"exit={result.returncode}")
        probe = ("from treatmind_security_engine.scanners.network import DpktScanner as S\n"
                 "ok, message = S().check_dependencies()\n"
                 "print(ok, message)\n")
        result = run([str(py), "-I", "-c", probe], cwd=work, env=env, check=False)
        check("missing optional package is reported, not raised",
              result.returncode == 0 and result.stdout.startswith("False"), result.stdout.strip()[:120])
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--outdir", help="keep artifacts here (default: a temporary directory)")
    parser.add_argument("--python", action="append", default=None,
                        help="interpreter(s) for the clean install test (default: the running one)")
    parser.add_argument("--source-date-epoch", default=os.environ.get("SOURCE_DATE_EPOCH", DEFAULT_EPOCH))
    parser.add_argument("--report", help="write the JSON check results to this file")
    args = parser.parse_args(argv)
    check = Check()
    out = Path(args.outdir).resolve() if args.outdir else Path(tempfile.mkdtemp(prefix="treatmind-dist-"))
    if out == ROOT or ROOT in out.parents:
        parser.error("--outdir must be outside the source tree")
    out.mkdir(parents=True, exist_ok=True)
    for stale in list(out.glob("*.whl")) + list(out.glob("*.tar.gz")):
        stale.unlink()
    build(ROOT, out, args.source_date_epoch)
    wheel = next(out.glob("*.whl"))
    sdist = next(out.glob("*.tar.gz"))
    check("source tree was not modified by the build",
          not (ROOT / "build").exists() and not list(ROOT.glob("*.egg-info")))
    names = inspect_wheel(wheel, check)
    inspect_sdist(sdist, check)
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
    rebuild = Path(tempfile.mkdtemp(prefix="treatmind-repro-"))
    try:
        build(ROOT, rebuild, args.source_date_epoch)
        again = hashlib.sha256(next(rebuild.glob("*.whl")).read_bytes()).hexdigest()
        check("wheel build is reproducible (identical SHA-256)", digest == again, digest[:16])
    finally:
        shutil.rmtree(rebuild, ignore_errors=True)
    sdist_round_trip(sdist, names, args.source_date_epoch, check)
    for python in args.python or [sys.executable]:
        version = run([python, "-c", "import sys;print('%d.%d' % sys.version_info[:2])"]).stdout.strip()
        print(f"--- clean install with Python {version}", flush=True)
        clean_install(wheel, check, python)
    summary = {"ok": check.ok, "wheel": wheel.name, "wheel_sha256": digest, "sdist": sdist.name,
               "outdir": str(out), "checks": check.results}
    if args.report:
        Path(args.report).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"{'ALL CHECKS PASSED' if check.ok else 'CHECKS FAILED'} ({sum(r['ok'] for r in check.results)}"
          f"/{len(check.results)}); artifacts in {out}")
    return 0 if check.ok else 1


if __name__ == "__main__":
    sys.exit(main())
