from treatmind_security_engine.core.isolation import (
    ScannerDeadline,
    run_scan_isolated,
    default_start_method,
)
from treatmind_security_engine.core.result import (
    ToolExecution,
    ExecutionStatus,
)
from treatmind_security_engine.scanners.network import NmapScanner


class NmapVersionProbe(NmapScanner):
    def run_scan(self):
        import nmap

        scanner = nmap.PortScanner()
        version = scanner.nmap_version()

        return ToolExecution(
            self.name,
            ExecutionStatus.COMPLETED,
            "Nmap version check completed inside child process.",
            details={
                "version": version,
                "profile": self.profile,
                "ports": self.ports,
            },
        )


if __name__ == "__main__":
    scanner = NmapVersionProbe(
        profile="custom",
        ports="22",
        timeout=30,
        host_timeout=20,
    )

    print("Start method:", default_start_method())

    result = run_scan_isolated(
        scanner,
        ScannerDeadline(timeout_seconds=15),
    )

    print("Status:", result.status)
    print("Message:", result.message)
    print("Details:", result.details)
