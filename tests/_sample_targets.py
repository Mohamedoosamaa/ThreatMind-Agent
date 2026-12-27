"""One valid target for each target type, with files in a temporary directory."""
from __future__ import annotations

from pathlib import Path

from treatmind_security_engine import targets as t


def sample_targets(directory: Path) -> dict:
    def file(name, text="x"):
        path = directory / name
        path.write_text(text, encoding="utf-8")
        return str(path)
    specification = file("api.json", '{"openapi":"3.0.0","info":{"title":"t","version":"1"},"paths":{"/items":{"get":{"responses":{"200":{"description":"ok"}}}}}}')
    log, capture, binary = file("a.log"), file("a.pcap"), file("a.bin")
    found = {
        "network": t.NetworkTarget("192.0.2.10", "network", ["192.0.2.10"], available_services=["smb"]),
        "web": t.WebTarget("https://192.0.2.10/", "web", ["192.0.2.10"]),
        "domain": t.DomainTarget("example.com", "domain", ["example.com"]),
        "ip": t.IPAddressTarget("192.0.2.10", "ip", ["192.0.2.10"]),
        "api": t.APITarget(specification, "api", ["192.0.2.10"], base_url="https://192.0.2.10"),
        "auth": t.AuthenticationTarget("sample", "auth", ["sample"]),
        "host": t.HostTarget("localhost", "host", ["localhost"]), "docker": t.DockerTarget("local", "docker", ["local"]),
        "interface": t.InterfaceTarget("lo", "interface", ["lo"]), "directory": t.DirectoryTarget(str(directory), "directory", [str(directory)]),
        "binary": t.BinaryTarget(binary, "binary", [binary]), "pcap": t.CaptureTarget(capture, "pcap", [capture]),
        "linux": t.LinuxTarget("192.0.2.10", "linux", ["192.0.2.10"]), "windows": t.WindowsTarget("192.0.2.10", "windows", ["192.0.2.10"]),
    }
    for name, kind in (("artifact", t.ArtifactTarget), ("log", t.LogTarget), ("config", t.ConfigTarget), ("manifest", t.ManifestTarget),
                       ("certificate", t.CertificateTarget), ("memory", t.MemoryTarget)):
        found[name] = kind(log, name, [log])
    return found
