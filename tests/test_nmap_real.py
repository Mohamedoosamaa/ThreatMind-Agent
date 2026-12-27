"""The real Nmap against services on this computer whose weaknesses are known. Skipped where Nmap or python-nmap is missing."""
import shutil
import subprocess
import sys
import time

import pytest

from _controlled_target import controlled_target, silent_service

from treatmind_security_engine.core.isolation import ScannerDeadline, run_scan_isolated
from treatmind_security_engine.core.result import ExecutionStatus
from treatmind_security_engine.scanners.network import NmapScanner
from treatmind_security_engine.targets import NetworkTarget

pytest.importorskip("nmap")
if shutil.which("nmap") is None:
    pytest.skip("Nmap is not installed", allow_module_level=True)


class Monitor:
    def __init__(self, cancel_at=None):
        self.heard, self.cancel_at = [], cancel_at

    def receive(self, message):
        self.heard.append((time.monotonic(), message))

    def cancelled(self):
        return self.cancel_at is not None and any(message.kind == self.cancel_at for _, message in self.heard)


def scan(monitor=None, **options):
    target = NetworkTarget("127.0.0.1", "network", ["127.0.0.1"])
    target.scanner_options = {"nmap": options}
    scanner = NmapScanner()
    scanner.initialize(target)
    return run_scan_isolated(scanner, ScannerDeadline(scanner.own_time_limit() + 30), monitor=monitor)


def running():
    if sys.platform == "win32":
        return subprocess.run(["tasklist", "/FI", "IMAGENAME eq nmap.exe", "/NH"], capture_output=True, text=True).stdout.lower().count("nmap.exe")
    states = subprocess.run(["ps", "-eo", "stat=,comm="], capture_output=True, text=True).stdout.splitlines()
    return sum(line.split()[-1] == "nmap" and not line.startswith("Z") for line in states)  # Z: ended, but not collected yet


def test_known_weaknesses_are_found_and_proven(tmp_path):
    pytest.importorskip("cryptography")
    monitor = Monitor()
    with controlled_target(tmp_path, weak=True) as (web, tls):
        result = scan(monitor, profile="vulnerability", ports=f"{web},{tls}")
    print(result.message, result.details.get("commands"), *(f"\n  {item.kind} {item.severity.value} {item.title}" for item in result.findings))
    assert result.status is ExecutionStatus.COMPLETED and "incomplete" not in result.details, result.message
    confirmed = [item for item in result.findings if item.kind == "confirmed_vulnerability"]
    assert [item.evidence["port"] for item in confirmed if item.evidence["script"] == "ssl-dh-params"] == [tls]
    assert "1024" in confirmed[0].evidence["script_output"]
    assert any(item.title.startswith("HTTP TRACE is enabled") and item.evidence["port"] == web for item in result.findings)
    assert not [item for item in result.findings if item.cve]  # neither weakness has a number of its own
    commands = [message.text for _, message in monitor.heard if message.kind == "command"]
    assert len(commands) == len(result.details["commands"]) == 2 and all(entry["arguments"].split(" --host-timeout")[0] in shown for entry, shown in zip(result.details["commands"], commands))
    assert len(result.raw_evidence) == 2
    assert all("-oX ./result.xml" in shown for shown in commands)  # no temporary folder, and so no user name


def test_correct_services_give_no_weakness(tmp_path):
    pytest.importorskip("cryptography")
    with controlled_target(tmp_path, weak=False) as (web, tls):
        result = scan(profile="vulnerability", ports=f"{web},{tls}")
    print(result.message, *(f"\n  {item.kind} {item.title}" for item in result.findings))
    assert result.status is ExecutionStatus.COMPLETED and result.details["open_ports"] == 2 and len(result.details["scripts"]) >= 10 and not result.details["script_errors"]
    assert [item.kind for item in result.findings] == ["observation"]


def test_nmaps_own_limit_for_a_host_is_reported_as_such():
    with silent_service() as port:
        result = scan(profile="custom", ports=str(port), timeout=60, host_timeout=3)
    assert result.status is ExecutionStatus.FAILED and result.details["limit_reached"] == {"limit": "host", "seconds": 3}, result.message
    assert running() == 0


def test_the_limit_of_the_whole_run_stops_nmap():
    with silent_service() as port:
        started = time.monotonic()
        result = scan(profile="custom", ports=str(port), timeout=3, host_timeout=3)
    assert result.status is ExecutionStatus.FAILED and result.details["limit_reached"]["limit"] in ("process", "host") and time.monotonic() - started < 30
    assert running() == 0


def test_cancelling_stops_nmap_within_seconds():
    monitor = Monitor(cancel_at="command")
    with silent_service() as port:
        started = time.monotonic()
        result = scan(monitor, profile="custom", ports=str(port), timeout=120, host_timeout=120)
    assert result.details["cancelled"] is True and time.monotonic() - started < 30
    time.sleep(1)
    assert running() == 0
