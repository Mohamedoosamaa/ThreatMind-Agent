"""Digital forensics and host monitoring: memory images, file integrity, and the local host."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from pathlib import Path

from ...core.result import Severity
from .base import AdapterError, DefensiveScanner

VOLATILITY_PLUGINS = ("banners.Banners", "windows.info.Info", "windows.pslist.PsList", "windows.netscan.NetScan",
                      "windows.malware.malfind.Malfind", "linux.pslist.PsList", "linux.bash.Bash", "mac.pslist.PsList")


class VolatilityScanner(DefensiveScanner):
    """Run reviewed Volatility 3 plugins against a memory image, offline."""
    name = "volatility3"
    supported_target_types = {"memory"}
    modules = ("volatility3",)
    programs = ("vol",)

    def analyze(self):
        requested = tuple(item.strip() for item in os.getenv("TREATMIND_VOLATILITY_PLUGINS", "banners.Banners").split(",") if item.strip())
        unknown = sorted(set(requested) - set(VOLATILITY_PLUGINS))
        if unknown or not requested:
            raise AdapterError("TREATMIND_VOLATILITY_PLUGINS contains a plugin that is not on the reviewed list.")
        results = {}
        findings = []
        for plugin in requested:
            # --offline prevents symbol downloads, so nothing about the image leaves the host.
            completed = self.run_program(["vol", "-q", "--offline", "-r", "json", "-f", str(self.path), plugin], timeout=240)
            try:
                rows = json.loads(completed.stdout[completed.stdout.index("["):])
            except ValueError:
                raise AdapterError(f"Volatility returned no readable result for {plugin}.") from None
            results[plugin] = {"row_count": len(rows), "rows": rows[:200]}
            if plugin.endswith("Malfind"):
                for row in rows[:50]:
                    findings.append(self.finding(
                        "Injected code candidate in memory", "malfind reported executable private memory. Just-in-time compilers can cause this too.",
                        Severity.HIGH, {"process": row.get("Process"), "pid": row.get("PID"), "protection": row.get("Protection")},
                        recommendation="Dump and inspect the region in an isolated environment.", confidence=0.6))
        total = sum(item["row_count"] for item in results.values())
        return {"plugins": results}, findings, f"Volatility ran {len(requested)} plugin(s) and returned {total} row(s)."


def build_manifest(root: Path, limit: int = 50_000) -> tuple[dict[str, dict], bool]:
    """Digest every regular file below ``root`` without following symbolic links."""
    manifest: dict[str, dict] = {}
    for directory, names, files in os.walk(root, followlinks=False):
        names.sort()
        for name in sorted(files):
            path = Path(directory) / name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                continue
            if len(manifest) >= limit:
                return manifest, True
            digest = hashlib.sha256()
            try:
                with path.open("rb") as stream:
                    while chunk := stream.read(1024 * 1024):
                        digest.update(chunk)
                value = digest.hexdigest()
            except OSError:
                value = None  # recorded as unreadable rather than silently skipped
            manifest[path.relative_to(root).as_posix()] = {"sha256": value, "size": info.st_size,
                                                           "mode": stat.S_IMODE(info.st_mode)}
    return manifest, False


class FileIntegrityScanner(DefensiveScanner):
    """Check permissions below a directory and compare it with an approved baseline."""
    name = "file-integrity"
    supported_target_types = {"directory"}

    def analyze(self):
        manifest, truncated = build_manifest(self.path)
        findings = []
        for name, item in manifest.items():
            if item["mode"] & stat.S_ISUID:
                findings.append(self.finding("Set-user-ID file", "The file runs with its owner's privileges.", Severity.MEDIUM,
                                             {"file": name, "mode": oct(item["mode"])},
                                             recommendation="Remove the bit unless it is required.", classification="configuration_warning"))
            if os.name == "posix" and item["mode"] & stat.S_IWOTH:
                findings.append(self.finding("World-writable file", "Any local account can change this file.", Severity.MEDIUM,
                                             {"file": name, "mode": oct(item["mode"])},
                                             recommendation="Restrict write access.", classification="configuration_warning"))
        configured = bool(os.getenv("TREATMIND_INTEGRITY_BASELINE"))
        changes = None
        if configured:
            try:
                baseline = json.loads(self.configured_path("TREATMIND_INTEGRITY_BASELINE").read_text(encoding="utf-8"))
                expected = {str(name): str(item["sha256"]) for name, item in baseline["files"].items()}
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                raise AdapterError("The integrity baseline could not be parsed.") from None
            changes = {"modified": sorted(n for n in expected if n in manifest and manifest[n]["sha256"] != expected[n]),
                       "removed": sorted(set(expected) - set(manifest)) if not truncated else [],
                       "added": sorted(set(manifest) - set(expected))}
            for kind, severity in (("modified", Severity.HIGH), ("removed", Severity.MEDIUM), ("added", Severity.MEDIUM)):
                for name in changes[kind][:60]:
                    findings.append(self.finding(f"File {kind} since the baseline", "The directory differs from its approved baseline.",
                                                 severity, {"file": name, "change": kind, "sha256": manifest.get(name, {}).get("sha256")},
                                                 recommendation="Confirm that the change was approved.", confidence=0.99))
        summary = json.dumps({name: item["sha256"] for name, item in sorted(manifest.items())}).encode("utf-8")
        return ({"file_count": len(manifest), "input_truncated": truncated, "baseline_configured": configured,
                 "change_counts": {key: len(value) for key, value in changes.items()} if changes else None,
                 "unreadable_files": sum(item["sha256"] is None for item in manifest.values()),
                 "manifest_sha256": hashlib.sha256(summary).hexdigest()}, findings,
                "Compared with the configured baseline." if configured else
                "Permissions were checked. No baseline is configured, so changes were not evaluated.")


class HostMonitorScanner(DefensiveScanner):
    """Snapshot listening services and suspicious processes on this machine."""
    name = "host-monitor"
    supported_target_types = {"host"}
    modules = ("psutil",)
    RISKY_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 2375: "Docker API without TLS", 3389: "RDP", 5900: "VNC",
                   6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}

    def analyze(self):
        import psutil
        findings, listeners, denied = [], {}, 0
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            raise AdapterError("This account may not list the host's network connections.") from None
        for item in connections:
            if item.status != psutil.CONN_LISTEN:
                continue
            exposed = item.laddr.ip in {"0.0.0.0", "::"}
            entry = listeners.setdefault(item.laddr.port, {"port": item.laddr.port, "exposed": False, "process": None})
            entry["exposed"] = entry["exposed"] or exposed
            if item.pid and entry["process"] is None:
                try:
                    entry["process"] = psutil.Process(item.pid).name()
                except psutil.Error:
                    pass
        for entry in listeners.values():
            if entry["exposed"] and entry["port"] in self.RISKY_PORTS:
                findings.append(self.finding(f"{self.RISKY_PORTS[entry['port']]} listens on every interface",
                                             "A service that is often attacked accepts connections from any network.", Severity.HIGH, entry,
                                             recommendation="Bind the service to loopback or restrict it with a firewall."))
        processes = 0
        for process in psutil.process_iter(["pid", "name"]):
            processes += 1
            try:
                executable = process.exe()
            except psutil.AccessDenied:
                denied += 1
                continue
            except psutil.Error:
                continue
            if executable.endswith(" (deleted)"):
                findings.append(self.finding("Process runs from a deleted executable", "The program file was removed after start. Package upgrades cause this too.",
                                             Severity.MEDIUM, {"pid": process.info["pid"], "process": process.info["name"]},
                                             recommendation="Confirm a recent upgrade; otherwise capture the process for analysis.", confidence=0.5))
            elif re.match(r"^(?:/tmp|/var/tmp|/dev/shm)/", executable):
                findings.append(self.finding("Process runs from a temporary directory", "Malware often starts from world-writable directories; build tools can as well.",
                                             Severity.MEDIUM, {"pid": process.info["pid"], "process": process.info["name"]},
                                             recommendation="Identify who started the process.", confidence=0.5))
        return ({"listening_ports": sorted(listeners.values(), key=lambda item: item["port"])[:200], "process_count": processes,
                 "processes_not_inspectable": denied, "established_connections": sum(c.status == psutil.CONN_ESTABLISHED for c in connections)},
                findings, "Local host snapshot completed.")


SCANNERS = (VolatilityScanner, FileIntegrityScanner, HostMonitorScanner)
