"""The platform scripts. The Kali script runs here with stand-ins for apt-get and sudo; the Windows script runs in CI."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KALI, WINDOWS = ROOT / "tools/setup_kali.sh", ROOT / "tools/setup_windows.ps1"
FORBIDDEN = re.compile(r"(?i)\b(curl|wget|iptables|nft|ufw|systemctl|service|netsh|Invoke-WebRequest|Invoke-Expression|iex|Set-ExecutionPolicy|"
                       r"Set-NetFirewall\w*|New-Service|Start-Service|rm|Remove-Item|--break-system-packages|pip install)\b")


def commands(path):
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"(?s)<#.*?#>", "", text)
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


@pytest.mark.parametrize("path", [KALI, WINDOWS])
def test_they_download_nothing_and_change_no_network_or_service_setting(path):
    text = re.sub(r"echo .*|Write-Host .*", "", commands(path))
    assert FORBIDDEN.findall(text) == []


def test_the_windows_script_only_lists_programs():
    text = commands(WINDOWS)
    assert "winget" not in text and "choco" not in text and "msiexec" not in text and "Install the ones you need yourself" in text


@pytest.fixture
def kali(tmp_path):
    """The script with a PATH of its own: Python, stand-ins for apt-get and sudo, and no security program."""
    if sys.platform != "linux" or shutil.which("bash") is None:
        pytest.skip("needs bash on Linux")
    folder = tmp_path / "bin"
    folder.mkdir()
    for name in ("bash", "sed", "dirname", "env"):
        (folder / name).symlink_to(shutil.which(name))
    (folder / "python3").write_text(f'#!/bin/bash\nexec "{sys.executable}" "$@"\n')
    for name in ("apt-get", "sudo"):
        (folder / name).write_text(f'#!/bin/bash\necho "{name} $*" >> "{tmp_path}/ran"\n')
    for path in folder.iterdir():
        if not path.is_symlink():
            path.chmod(0o755)

    def start(*arguments, answer=None):
        command = [str(folder / "bash"), str(KALI), *arguments]
        environment = {"PATH": str(folder), "HOME": str(tmp_path)}
        if answer is None:
            done = subprocess.run(command, env=environment, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
            output = done.stdout + done.stderr
        else:  # a terminal, so that the script asks
            import pty
            parent, child = pty.openpty()
            process = subprocess.Popen(command, env=environment, stdin=child, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            os.close(child)
            os.write(parent, (answer + "\n").encode() * 2)
            output = process.communicate(timeout=60)[0]
            os.close(parent)
        ran = tmp_path / "ran"
        return output, ran.read_text() if ran.exists() else ""
    return start


def test_a_dry_run_shows_the_exact_command_and_runs_nothing(kali):
    output, ran = kali("--dry-run", "--groups", "network", "blue_team_network", "--environment", ".venv-script-test")
    assert re.search(r"apt-get install --no-install-recommends nmap tshark suricata", output) and "nothing was changed." in output.lower() and ran == ""
    assert not (ROOT / ".venv-script-test").exists()


def test_without_a_terminal_nothing_is_installed(kali):
    output, ran = kali("--groups", "network", "--environment", ".venv-script-test")
    assert ran == "" and "Nothing was changed" in output and not (ROOT / ".venv-script-test").exists()


def test_only_a_typed_yes_runs_the_command(kali):
    output, ran = kali("--groups", "blue_team_network", "--environment", "../outside", answer="no")
    assert ran == "" and "Not run." in output
    output, ran = kali("--groups", "blue_team_network", "--environment", "../outside", answer="yes")
    assert ran.strip().endswith("apt-get install --no-install-recommends suricata".removeprefix("apt-get ")) and "Cannot continue" in output


@pytest.mark.skipif(shutil.which("pwsh") is None and shutil.which("powershell") is None, reason="needs PowerShell")
def test_the_windows_script_makes_a_dry_run():
    shell = shutil.which("pwsh") or shutil.which("powershell")
    done = subprocess.run([shell, "-NoProfile", "-File", str(WINDOWS), "-DryRun", "-Groups", "blue_team_siem,blue_team_network"], capture_output=True, text=True, timeout=300)
    assert "Dry run: nothing was changed." in done.stdout + done.stderr or "No lock file fits" in done.stdout, done.stdout + done.stderr
