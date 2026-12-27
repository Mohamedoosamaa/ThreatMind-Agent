"""Minimal CLI for authorized reconnaissance assessments."""
import argparse
import json
import os
import sys

from .core import SecurityOrchestrator
from .engine import build_default_plugin_manager
from .reporting import ReportGenerationError
from .scanners.reconnaissance import register_reconnaissance_plugins
from .scanners.network import register_network_plugins
from .scanners.web import register_web_plugins
from .scanners.api import register_api_plugins
from .scanners.infrastructure import register_infrastructure_plugins
from .scanners.authentication import register_authentication_plugins
from .scanners.binary import register_binary_plugins
from .scanners.blue_team import DEFENSIVE_TARGET_TYPES, register_blue_team_plugins
from .targets import (APITarget, ArtifactTarget, AuthenticationTarget, BinaryTarget, CaptureTarget, CertificateTarget,
                      ConfigTarget, DirectoryTarget, DockerTarget, DomainTarget, HostTarget, IPAddressTarget,
                      InterfaceTarget, LinuxTarget, LogTarget, ManifestTarget, MemoryTarget, NetworkTarget, WebTarget,
                      WindowsTarget)


def _render_summary(result):
    assessment = result.consolidated
    if assessment is None:
        return "Consolidated assessment unavailable."
    lines = [
        f"Overall risk: {assessment.overall_risk_level} ({assessment.overall_risk_score:.2f}/100)",
        f"Findings: {assessment.total_findings} | by severity: " + ", ".join(f"{key}={value}" for key, value in assessment.findings_by_severity.items()),
        f"Scanner executions: completed={assessment.successful_scanner_count}, failed={assessment.failed_scanner_count}, skipped={assessment.skipped_scanner_count}, unavailable={assessment.unavailable_scanner_count}, requires_configuration={assessment.configuration_required_scanner_count}",
        "Highest-priority findings:",
    ]
    if assessment.prioritized_findings:
        lines.extend(f"  {item.priority}. [{item.severity} | risk {item.risk_score:.2f}] {item.title} ({item.canonical_finding_id})" for item in assessment.prioritized_findings[:5])
    else:
        lines.append("  None reported; no findings does not mean the target is secure.")
    lines.append(f"Correlated finding groups: {len(assessment.correlated_finding_groups)}")
    for group in assessment.correlated_finding_groups[:5]:
        lines.append(f"  {group.relationship_type}: {', '.join(group.finding_ids)} (confidence {group.confidence_score:.2f})")
    lines.append("Scanner statuses:")
    lines.extend(f"  {row['tool']}: {row['status']}" for row in assessment.scanner_execution_summary["executions"])
    lines.append("Warnings:")
    lines.extend(f"  - {warning}" for warning in assessment.assessment_warnings) if assessment.assessment_warnings else lines.append("  None")
    return "\n".join(lines)


def add_authorization_options(parser):
    """The options that say what a person allows. Each one names a single thing; there is no 'approve all'."""
    group = parser.add_argument_group("approval", "Operations that need an answer are left out and named when it is missing. "
                                                  "In a terminal, TreatMind asks for each one.")
    group.add_argument("--approve", action="append", default=[], metavar="TOOL.OPERATION",
                       help="approve one operation for this run, for example nmap.scan_network; repeat for more")
    group.add_argument("--consent", action="append", default=[], metavar="RECIPIENT",
                       help="allow sending the named data to one recipient, for example api.shodan.io or a DNS server; repeat for more")
    group.add_argument("--acknowledge-request-risk", action="append", default=[], metavar="ADDRESS",
                       help="accept for this exact address that the server may change data on any request, GET and HEAD included")
    group.add_argument("--own-service", action="append", default=[], metavar="HOST",
                       help="mark a service, DNS server or proxy as your own; it is still shown and recorded")
    group.add_argument("--audit-database", help="where audit records go (default: $TREATMIND_AUDIT_DATABASE or data/treatmind-audit.db)")
    group.add_argument("--no-questions", action="store_true", help="never ask in the terminal")


def own_services(names=()):
    """Marked as the owner's own by option or in TREATMIND_OWN_SERVICES (separated by commas)."""
    return [*names, *(item for item in os.environ.get("TREATMIND_OWN_SERVICES", "").split(",") if item.strip())]


def authorization_from(args):
    from .policy.approvals import Authorization, ask_in_terminal
    interactive = not args.no_questions and sys.stdin is not None and sys.stdin.isatty()
    return Authorization(actor="command line", approvals=args.approve, consents=args.consent, acknowledged=args.acknowledge_request_risk,
                         own_services=own_services(args.own_service), ask=ask_in_terminal if interactive else None)


def open_audit(path=None):
    """The audit log, or None with an explanation on the terminal. Operations that need a record then do not run."""
    from .policy.audit import CHECKPOINT_ENV, DATABASE_ENV, DEFAULT_DATABASE, AuditError, AuditLog
    path = path or os.environ.get(DATABASE_ENV) or DEFAULT_DATABASE
    try:
        log = AuditLog(path, checkpoint_file=os.environ.get(CHECKPOINT_ENV) or None)
    except AuditError as exc:
        print(f"No audit records: {exc} Operations that need approval or consent will not run.", file=sys.stderr)
        return None
    print(f"Audit records: {path}", file=sys.stderr)
    return log


# Exit codes (see README "Exit codes"). argparse itself exits 2 on usage errors.
EXIT_COMPLETE = 0
EXIT_SCANNER_FAILED = 1
EXIT_USAGE_OR_INCOMPLETE = 2
EXIT_INCOMPLETE_COVERAGE = 3  # only with --exit-codes distinct


def main(argv=None):
    parser = argparse.ArgumentParser(description="TreatMind authorized security assessment")
    parser.add_argument("--target", required=True, help="Domain, URL, IP/CIDR, interface name, 'localhost', or the path of a file or directory to analyze")
    parser.add_argument("--type", required=True, choices=("domain", "web", "api", "auth", "binary", "ip", "network", "linux", "windows", "docker", "pcap", "interface",
                                                             "artifact", "log", "config", "manifest", "certificate", "memory", "directory", "host"))
    parser.add_argument("--scope", required=True, action="append", help="Authorized hostname, IP, CIDR, or file/directory path; repeatable")
    parser.add_argument("--blue-team", action="store_true",
                        help="Also run the defensive tools that support an ip, domain, pcap, or binary target. "
                             "Configured reputation and SIEM services then receive the target's value")
    parser.add_argument("--api-base-url", help="Explicit authorized API server URL for a local/remote OpenAPI document")
    parser.add_argument("--timeout", type=float, default=8.0, help="API request timeout in seconds")
    parser.add_argument("--max-cases", type=int, default=5, help="Maximum generated API cases (1-50)")
    parser.add_argument("--concurrency", type=int, default=1, help="Maximum concurrent API requests (1-4)")
    parser.add_argument("--auth-env", help="Environment variable name containing a test bearer token")
    parser.add_argument("--allow-state-changing", action="store_true", help="Allow POST/PUT/PATCH/DELETE operations")
    parser.add_argument("--isolated-test-environment", action="store_true", help="Confirm API is a private/loopback isolated test environment")
    parser.add_argument("--output", help="Write assessment JSON to this file instead of stdout")
    parser.add_argument("--report-format", choices=("json", "html", "csv", "pdf"), help="Generate a formatted assessment report")
    parser.add_argument("--output-dir", default="./reports", help="Directory for --report-format output (default: ./reports)")
    parser.add_argument("--enable-smb", action="store_true", help="Explicitly authorize the SMB negotiation check for this host")
    parser.add_argument("--architecture", help="Explicit architecture for raw binary disassembly, e.g. x86_64 or arm64")
    parser.add_argument("--nmap-profile", choices=("discovery", "safe", "connect", "full_safe", "custom", "vulnerability"), help="Nmap scan profile; connect leaves out version detection; full_safe scans all TCP ports and can take much longer; vulnerability runs reviewed, safe checks against the open ports")
    parser.add_argument("--ports", help="TCP ports/ranges for --nmap-profile custom or vulnerability, e.g. 22,80,443 or 1-1000,8080")
    parser.add_argument("--nmap-timeout", type=int, help="Nmap process wall-clock timeout in seconds (1-1800); defaults scale by profile")
    parser.add_argument("--nmap-host-timeout", type=int, help="Nmap per-host timeout in seconds (1-1800); cannot exceed process timeout")
    parser.add_argument("--summary", action="store_true", help="Display a concise consolidated risk and coverage summary")
    parser.add_argument("--scanner-timeout", type=float,
                        help="Opt-in wall-clock limit in seconds (1-3600) for each scanner; a scanner still running "
                             "is killed in its own process group and reported FAILED, never retried (POSIX only)")
    parser.add_argument("--exit-codes", choices=("legacy", "distinct"), default="legacy",
                        help="Exit-code scheme. legacy (default): 0 complete, 1 a scanner failed, 2 incomplete "
                             "coverage OR usage error. distinct: 0 complete, 1 a scanner failed, 2 usage error, "
                             f"{EXIT_INCOMPLETE_COVERAGE} incomplete coverage")
    add_authorization_options(parser)
    args = parser.parse_args(argv)
    try:
        authorization = authorization_from(args)
    except ValueError as exc:
        parser.error(str(exc))
    from .core import tool_environment
    if tool_environment.notice():
        print(tool_environment.notice(), file=sys.stderr)
    audit = None
    if args.type != "network" and any(value is not None for value in (args.nmap_profile, args.ports, args.nmap_timeout, args.nmap_host_timeout)):
        parser.error("Nmap options can only be used with --type network")
    if args.nmap_profile == "custom" and not args.ports:
        parser.error("--nmap-profile custom requires --ports")
    if args.ports is not None and args.nmap_profile not in ("custom", "vulnerability"):
        parser.error("--ports requires --nmap-profile custom or vulnerability")
    if args.nmap_timeout is not None and not 1 <= args.nmap_timeout <= 1800:
        parser.error("--nmap-timeout must be between 1 and 1800 seconds")
    if args.nmap_host_timeout is not None and not 1 <= args.nmap_host_timeout <= 1800:
        parser.error("--nmap-host-timeout must be between 1 and 1800 seconds")
    if args.nmap_timeout is not None and args.nmap_host_timeout is not None and args.nmap_host_timeout > args.nmap_timeout:
        parser.error("--nmap-host-timeout cannot exceed --nmap-timeout")
    if args.scanner_timeout is not None and not 1 <= args.scanner_timeout <= 3600:
        parser.error("--scanner-timeout must be between 1 and 3600 seconds")
    if args.scanner_timeout is not None:
        from .core.isolation import isolation_available
        if not isolation_available():
            parser.error("--scanner-timeout needs POSIX process isolation, which is unavailable on this host")
    if args.ports is not None:
        from .scanners.network import NmapScanner
        try:
            args.ports = NmapScanner.normalize_ports(args.ports)
        except ValueError as exc:
            parser.error(str(exc))
    target_cls = {"domain": DomainTarget, "web": WebTarget, "api": APITarget, "auth": AuthenticationTarget, "binary": BinaryTarget, "ip": IPAddressTarget, "network": NetworkTarget, "linux": LinuxTarget, "windows": WindowsTarget, "docker": DockerTarget, "pcap": CaptureTarget, "interface": InterfaceTarget,
                  "artifact": ArtifactTarget, "log": LogTarget, "config": ConfigTarget, "manifest": ManifestTarget, "certificate": CertificateTarget,
                  "memory": MemoryTarget, "directory": DirectoryTarget, "host": HostTarget}[args.type]
    try:
        if args.type == "api":
            target = APITarget(args.target, "api", args.scope, base_url=args.api_base_url, timeout=args.timeout, max_cases=args.max_cases, concurrency=args.concurrency, auth_env=args.auth_env, allow_state_changing=args.allow_state_changing, isolated_test_environment=args.isolated_test_environment)
        else:
            target = target_cls(args.target, args.type, args.scope, **({"architecture": args.architecture} if args.type == "binary" and args.architecture else {}))
        if args.type == "network" and any(value is not None for value in (args.nmap_profile, args.ports, args.nmap_timeout, args.nmap_host_timeout)):
            target.scanner_options.setdefault("nmap", {}).update({
                key: value for key, value in {
                    "profile": args.nmap_profile, "ports": args.ports,
                    "timeout": args.nmap_timeout, "host_timeout": args.nmap_host_timeout,
                }.items() if value is not None
            })
        if args.type == "interface": target.network_interface = args.target
        if args.enable_smb: target.available_services.append("smb")
        if args.report_format and args.output:
            parser.error("--output is for legacy JSON output; use --output-dir with --report-format")
        registerers = [register_reconnaissance_plugins, register_network_plugins, register_web_plugins,
                       register_api_plugins, register_infrastructure_plugins, register_authentication_plugins,
                       register_binary_plugins]
        if args.blue_team or args.type in DEFENSIVE_TARGET_TYPES:
            registerers.append(register_blue_team_plugins)
        plugins = build_default_plugin_manager(tuple(registerers))
        if args.scanner_timeout is not None:
            from .core.isolation import ScannerDeadline
            deadlines = {name: ScannerDeadline(args.scanner_timeout) for name in plugins.names()}
            orchestrator = SecurityOrchestrator(plugins, deadlines=deadlines)
        else:
            orchestrator = SecurityOrchestrator(plugins)
        audit = open_audit(args.audit_database)
        orchestrator.authorization, orchestrator.audit, orchestrator.entry_point = authorization, audit, "cli"
        result = orchestrator.assess(target)
        for item in result.executions:
            if item.status.value == "SKIPPED" and (item.details or {}).get("left_out"):
                print(f"{item.tool}: {item.message}", file=sys.stderr)
        if args.report_format:
            from .reporting import ReportGenerator
            report_path = ReportGenerator().generate(result, args.report_format, args.output_dir)
            print(f"Report written: {report_path}")
        rendered = json.dumps(result.to_dict(), indent=2, default=str)
        if args.output:
            from .core.private_files import open_private
            with open_private(args.output, encoding="utf-8") as stream:
                stream.write(rendered)
        if args.summary:
            print(_render_summary(result))
        elif not args.output and not args.report_format:
            print(rendered)
        if any(item.status.value == "FAILED" for item in result.executions):
            return EXIT_SCANNER_FAILED
        coverage = getattr(result.consolidated, "scanner_execution_summary", None)
        if not isinstance(coverage, dict) or not coverage.get("coverage_complete", False):
            return EXIT_INCOMPLETE_COVERAGE if args.exit_codes == "distinct" else EXIT_USAGE_OR_INCOMPLETE
        return EXIT_COMPLETE
    except (ValueError, TypeError, ReportGenerationError) as exc:
        parser.error(str(exc))
    finally:
        if audit is not None:
            audit.close()


if __name__ == "__main__":
    sys.exit(main())
