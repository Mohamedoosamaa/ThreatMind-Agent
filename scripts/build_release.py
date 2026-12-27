#!/usr/bin/env python3
"""Build the release archive with the complete project, and check it.

    python scripts/build_release.py --version V7.1 --outdir ../out

The archive holds every file that belongs to the repository, below one folder. A file with a name of an environment, cache,
database, key or real settings file stops the build. MANIFEST.sha256 in the archive lists the checksum of every file. The
same files always give the same archive. With --packages, the wheel and the source distribution in that folder are
listed in SHA256SUMS.txt too. It needs Git and Python only, and makes no network request.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from treatmind_security_engine.core.tool_environment import for_installer  # noqa: E402

LIST = "MANIFEST.sha256"
WHEN = (2026, 1, 1, 0, 0, 0)
FORBIDDEN = re.compile(r"(?i)(^|/)(\.git|\.venv[^/]*|venv|__pycache__|\.pytest_cache|\.hypothesis|\.ruff_cache|build|dist|data|evidence|reports|release|\.pytest-tmp[^/]*|[^/]+\.egg-info)/"
                       r"|(^|/)\.env(\.(?!example$)[^/]*)?$|\.(py[cod]|db|db-shm|db-wal|sqlite3?|sqlite3-(shm|wal)|lock|log|pem|key|p12|pfx|zip|whl|bak|tmp)$|\.tar\.gz$")
REQUIRED = ("README.md", "INSTALLATION_GUIDE_WINDOWS.md", "RELEASE_NOTES.md", "FINAL_TEST_REPORT.md", "SECURITY.md", "CHANGELOG.md", "pyproject.toml", "requirements.txt", ".env.example",
            "install_windows.ps1", "verify_installation.ps1", "run_dashboard.bat", "run_treatmind.bat", "tools/start.py", "tools/install_dependencies.py",
            "requirements/locks/windows-py313.txt", "requirements/locks/linux-py313.txt", "treatmind_security_engine/agent/frontend/index.html", "tests/test_project_security.py")
CRLF = (".bat", "install_windows.ps1", "verify_installation.ps1")
CHANGES = {"docs/INSTALLATION_REPORT.md"}  # every installation writes it again, so its checksum says nothing


def project_files(root: Path) -> list[str]:
    done = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=root, capture_output=True, check=True, env=for_installer())
    names = sorted({name for name in done.stdout.decode("utf-8").split("\0") if name and (root / name).is_file()})
    bad = [name for name in names if FORBIDDEN.search(name)]
    if bad:
        raise ValueError("These files do not belong into a release: " + ", ".join(bad))
    missing = [name for name in REQUIRED if name not in names]
    if missing:
        raise ValueError("These files are missing: " + ", ".join(missing))
    return names


def content(root: Path, name: str) -> bytes:
    data = (root / name).read_bytes()
    if name.endswith(CRLF):  # Windows needs it, whatever the checkout did
        data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return data


def build(root: Path, outdir: Path, version: str) -> Path:
    files = {name: content(root, name) for name in project_files(root)}
    files[LIST] = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items() if name not in CHANGES).encode()
    outdir.mkdir(parents=True, exist_ok=True)
    folder, path = f"TreatMind-Agent-{version}", outdir / f"TreatMind-Agent-Final-Release-{version}.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(files.items()):
            entry = zipfile.ZipInfo(f"{folder}/{name}", WHEN)
            entry.compress_type, entry.create_system = zipfile.ZIP_DEFLATED, 3
            entry.external_attr = (0o755 if name.endswith(".sh") else 0o644) << 16
            archive.writestr(entry, data)
    return path


def check(path: Path) -> int:
    """Read the finished archive again. Returns the number of files."""
    with zipfile.ZipFile(path) as archive:
        broken = archive.testzip()
        names = archive.namelist()
        folder = names[0].split("/")[0] + "/"
        inside = {name[len(folder):]: name for name in names if name.startswith(folder)}
        listed = dict(reversed(line.split("  ", 1)) for line in archive.read(folder + LIST).decode().splitlines())
        wrong = [name for name, value in listed.items() if hashlib.sha256(archive.read(inside[name])).hexdigest() != value]
        bad = [name for name in inside if FORBIDDEN.search(name)] + [name for name in names if ".." in name or "\\" in name or name.startswith("/") or not name.startswith(folder)]
        if broken or wrong or bad or len(names) != len(set(names)) or set(inside) != set(listed) | {LIST} | (CHANGES & set(inside)) or not set(REQUIRED) <= set(inside):
            raise ValueError(f"The archive is not in order: {broken} {wrong} {bad}")
    return len(names)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", required=True)
    parser.add_argument("--outdir", required=True, type=Path)
    parser.add_argument("--packages", type=Path, help="folder with the wheel and the source distribution")
    options = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", options.version):
        parser.error("--version may contain letters, digits, dots, hyphens and underscores")
    try:
        path = build(ROOT, options.outdir.resolve(), options.version)
        count = check(path)
    except (OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        print(f"Stopped: {exc}", file=sys.stderr)
        return 1
    results = [path]
    if options.packages:
        results += sorted(item for item in options.packages.iterdir() if item.name.endswith((".whl", ".tar.gz")))
    sums = "".join(f"{hashlib.sha256(item.read_bytes()).hexdigest()}  {item.name}\n" for item in results)
    (options.outdir / "SHA256SUMS.txt").write_text(sums, encoding="utf-8", newline="\n")
    print(f"{path}: {count} files, {path.stat().st_size:,} bytes\n{sums}", end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
