"""The files for people who download the project: start scripts, settings, the check of an installation, and the archive."""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "scripts")]
import build_release  # noqa: E402
import start  # noqa: E402
import verify_installation  # noqa: E402

from treatmind_security_engine.agent.sign_in import validate_token  # noqa: E402

SCRIPTS = [ROOT / name for name in ("install_windows.ps1", "verify_installation.ps1", "run_dashboard.bat", "run_treatmind.bat")]
pytestmark = pytest.mark.skipif(not SCRIPTS[0].is_file(), reason="needs the project folder")


@pytest.fixture
def project(tmp_path):
    shutil.copy(ROOT / ".env.example", tmp_path)
    return tmp_path


# ---------------------------------------------------------------- settings
def test_prepare_makes_settings_with_a_strong_token_and_never_shows_it(project, capsys):
    assert start.prepare(project) == 0
    values = start.read_settings(project / ".env")
    assert validate_token(values[start.TOKEN]) and values[start.TOKEN] not in capsys.readouterr().out
    assert all((project / name).is_dir() for name in ("data", "evidence", "reports"))
    if os.name != "nt":
        assert (project / ".env").stat().st_mode & 0o077 == 0


def test_prepare_never_changes_existing_settings(project, capsys):
    (project / ".env").write_text("# mine\nSHODAN_API_KEY=my-own-key\n", encoding="utf-8")
    before = (project / ".env").read_bytes()
    for _ in range(2):
        assert start.prepare(project) == 0
    assert (project / ".env").read_bytes() == before
    output = capsys.readouterr().out
    assert "was not changed" in output and "my-own-key" not in output and "--new-token" in output


def test_a_second_token_is_not_made(project):
    start.prepare(project)
    first = (project / ".env").read_bytes()
    start.prepare(project)
    assert (project / ".env").read_bytes() == first


def test_the_example_configures_no_service():
    """A copy of the example must not lead a tool to an address that only serves as an example."""
    assert [value for value in start.read_settings(ROOT / ".env.example").values() if "://" in value or "." in value and "/" not in value and "*" not in value and "Banners" not in value] == []


def test_settings_are_read_literally(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_bytes('\ufeff# comment\r\nA=1\r\n B = two words \r\nEMPTY=\r\nC="quoted"\r\nD=a=b#c%PATH%$HOME\r\n'.encode())
    assert start.read_settings(path) == {"A": "1", "B": "two words", "C": "quoted", "D": "a=b#c%PATH%$HOME"}
    monkeypatch.setenv("A", "from the terminal")
    monkeypatch.setenv("C", "")
    monkeypatch.delenv("B", raising=False)
    monkeypatch.setattr(os, "environ", dict(os.environ))
    start.load_settings(tmp_path)
    assert os.environ["A"] == "from the terminal" and os.environ["B"] == "two words" and os.environ["C"] == "quoted" and "EMPTY" not in os.environ


@pytest.mark.parametrize("content", [b"A=1\nsecret-without-a-name\n", b"A=1\n1X=secret-value\n", "A=secret-value\n".encode("utf-16")])
def test_a_broken_settings_file_is_refused_without_showing_its_content(tmp_path, content):
    (tmp_path / ".env").write_bytes(content)
    with pytest.raises(ValueError) as error:
        start.read_settings(tmp_path / ".env")
    assert "secret" not in str(error.value) and ".env" in str(error.value)


def test_the_dashboard_gets_the_folders_of_the_project_and_own_options_win(tmp_path, monkeypatch):
    from treatmind_security_engine.agent import web_dashboard
    seen = []
    monkeypatch.setattr(web_dashboard, "main", lambda arguments: seen.append(arguments) or 0)
    monkeypatch.setenv(start.TOKEN, "x")
    assert start.dashboard(["--port", "8800", "--database=own.db"], tmp_path) == 0
    assert seen == [["--port", "8800", "--database=own.db", "--evidence-directory", str(tmp_path / "evidence"), "--report-directory", str(tmp_path / "reports")]]
    assert not any("enable" in item or "consent" in item for item in seen[0])  # nothing is approved in advance
    monkeypatch.delenv(start.TOKEN)
    assert start.dashboard([], tmp_path) == 2 and len(seen) == 1


# ---------------------------------------------------------------- scripts
def commands(path):
    text = re.sub(r"(?s)<#.*?#>", "", path.read_text(encoding="ascii"))  # Windows PowerShell 5.1 misreads other characters
    return "\n".join(line for line in text.splitlines() if not re.match(r"\s*(#|rem |echo |Write-Host )", line))


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda path: path.name)
def test_the_scripts_start_no_scan_and_change_nothing_outside(path):
    text = commands(path)
    assert re.findall(r"(?i)\b(Invoke-WebRequest|Invoke-Expression|iex|curl|Set-ExecutionPolicy|setx|reg|netsh|Remove-Item|del|rmdir|Start-Process|winget|choco|pip|--force|"
                      r"--enable-operation|--enable-nmap|--approve|--consent|--standing-consent|--target|--verify)\b", text) == []


def test_git_keeps_the_line_ends_that_windows_needs():
    text = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    assert "*.bat text eol=crlf" in text
    for path in SCRIPTS:
        assert path.name.endswith(".bat") or f"/{path.name} text eol=crlf" in text


@pytest.mark.skipif(shutil.which("pwsh") is None and shutil.which("powershell") is None, reason="needs PowerShell")
@pytest.mark.parametrize("path", [*SCRIPTS[:2], ROOT / "tools/setup_windows.ps1"], ids=lambda path: path.name)
def test_powershell_can_read_the_scripts(path):
    program = shutil.which("powershell") or shutil.which("pwsh")
    code = f"$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{path}', [ref]$null, [ref]$e); $e | ForEach-Object {{ $_.Message }}; exit $e.Count"
    done = subprocess.run([program, "-NoProfile", "-Command", code], capture_output=True, text=True, timeout=90)
    assert done.returncode == 0, done.stdout + done.stderr


# ---------------------------------------------------------------- the check of an installation
def test_changed_files_are_found(tmp_path):
    assert verify_installation.changed_files(tmp_path) is None
    (tmp_path / "a.txt").write_bytes(b"a")
    good = hashlib.sha256(b"a").hexdigest()
    (tmp_path / "MANIFEST.sha256").write_text(f"{good}  a.txt\n{good}  missing.txt\n")
    assert verify_installation.changed_files(tmp_path) == ["missing.txt"]
    (tmp_path / "a.txt").write_bytes(b"b")
    assert verify_installation.changed_files(tmp_path) == ["a.txt", "missing.txt"]


def test_the_dashboard_check_passes_and_leaves_no_program_behind(capsys):
    check = verify_installation.Checks()
    verify_installation.check_dashboard(check)
    output = capsys.readouterr().out
    assert check.failed == 0 and output.count("[PASS]") == 8 and "tmd1_" not in output, output


# ---------------------------------------------------------------- the archive
@pytest.mark.parametrize("name", [".env", ".env.local", "sub/.env", "data/x", "a/__pycache__/x.pyc", ".venv/x", ".venv-verify/x", "x.db", "x.db-wal", "key.pem", "reports/x.json", "a.egg-info/PKG-INFO", "x.zip", ".hypothesis/x"])
def test_private_and_temporary_files_stop_the_build(name):
    assert build_release.FORBIDDEN.search(name)


def test_the_example_settings_and_the_source_are_allowed():
    for name in (".env.example", "treatmind_security_engine/reporting/generator.py", "requirements/locks/windows-py313.txt", ".github/workflows/ci.yml", "tests/data_test.py"):
        assert not build_release.FORBIDDEN.search(name)


@pytest.mark.skipif(shutil.which("git") is None or not (ROOT / ".git").exists(), reason="needs the repository")
def test_the_archive_is_complete_repeatable_and_belongs_to_the_working_copy(tmp_path):
    first, second = (build_release.build(ROOT, tmp_path / folder, "test") for folder in "ab")
    assert first.read_bytes() == second.read_bytes() and first.name == "TreatMind-Agent-Final-Release-test.zip"
    assert build_release.check(first) == len(build_release.project_files(ROOT)) + 1
    with zipfile.ZipFile(first) as archive:
        archive.extractall(tmp_path / "x")
    folder = tmp_path / "x" / "TreatMind-Agent-test"
    assert verify_installation.changed_files(folder) == []
    for path in SCRIPTS:
        data = (folder / path.name).read_bytes()
        assert data.count(b"\n") == data.count(b"\r\n") > 10
