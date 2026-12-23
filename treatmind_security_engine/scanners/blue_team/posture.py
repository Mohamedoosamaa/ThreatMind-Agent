"""Security posture: cloud logs, infrastructure code, hardening, dependencies, and certificates."""
from __future__ import annotations

import json
import re
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ...core.result import Severity
from .base import AdapterError, DefensiveScanner, load_json_events

CLOUDTRAIL_ACTIONS = {
    "StopLogging": ("CloudTrail logging stopped", Severity.CRITICAL), "DeleteTrail": ("CloudTrail trail deleted", Severity.CRITICAL),
    "DeleteFlowLogs": ("VPC flow logs deleted", Severity.HIGH), "DeleteDetector": ("GuardDuty detector deleted", Severity.CRITICAL),
    "DisableKey": ("Encryption key disabled", Severity.HIGH), "ScheduleKeyDeletion": ("Encryption key scheduled for deletion", Severity.HIGH),
    "CreateAccessKey": ("Access key created", Severity.LOW), "DeactivateMFADevice": ("MFA device deactivated", Severity.HIGH),
    "PutBucketPolicy": ("Bucket policy changed", Severity.LOW), "DeleteBucketPublicAccessBlock": ("Bucket public access block removed", Severity.HIGH),
}
ADMINISTRATOR_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess"


class CloudTrailScanner(DefensiveScanner):
    """Detect high-risk activity in exported AWS CloudTrail logs, offline."""
    name = "cloudtrail"
    supported_target_types = {"log"}

    def analyze(self):
        events, _ = load_json_events(self.text_lines())
        records = [item for item in events if "eventName" in item and "eventSource" in item]
        if not records:
            return {"record_count": 0, "applicable": False}, [], "The log holds no CloudTrail records, so no cloud checks applied."
        findings = []
        grouped: dict[tuple, dict] = {}
        denied: Counter = Counter()

        def add(title, severity, record, advice):
            identity = record.get("userIdentity") or {}
            actor = str(identity.get("arn") or identity.get("type") or "unknown")[:200]
            entry = grouped.setdefault((title, actor), {"severity": severity, "advice": advice, "count": 0,
                                                        "first_at": record.get("eventTime"), "source_ip": record.get("sourceIPAddress"),
                                                        "action": record.get("eventName")})
            entry["count"] += 1

        for record in records:
            identity = record.get("userIdentity") or {}
            name = record["eventName"]
            if record.get("errorCode") in {"AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation"}:
                denied[str(identity.get("arn") or "unknown")[:200]] += 1
                continue
            if record.get("errorCode"):
                continue
            if identity.get("type") == "Root" and not identity.get("invokedBy"):
                add("Root account used", Severity.HIGH, record, "Use named roles and keep root for account recovery.")
            if name == "ConsoleLogin" and (record.get("responseElements") or {}).get("ConsoleLogin") == "Success" and \
                    (record.get("additionalEventData") or {}).get("MFAUsed") == "No":
                add("Console login without MFA", Severity.HIGH, record, "Require MFA for every console user.")
            if name in CLOUDTRAIL_ACTIONS:
                title, severity = CLOUDTRAIL_ACTIONS[name]
                add(title, severity, record, "Confirm the change with its owner and revert it if it was not approved.")
            if name in {"AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy"} and \
                    (record.get("requestParameters") or {}).get("policyArn") == ADMINISTRATOR_POLICY:
                add("Administrator access granted", Severity.HIGH, record, "Grant only the permissions that are needed.")
            if name == "AuthorizeSecurityGroupIngress" and "0.0.0.0/0" in json.dumps(record.get("requestParameters") or {}):
                add("Security group opened to the internet", Severity.HIGH, record, "Limit the rule to known addresses.")
        for (title, actor), entry in grouped.items():
            findings.append(self.finding(title, "A high-risk cloud action is recorded in CloudTrail.", entry["severity"],
                                         {"actor": actor, **{k: v for k, v in entry.items() if k not in {"severity", "advice"}}},
                                         recommendation=entry["advice"], confidence=0.95))
        for actor, count in denied.items():
            if count >= 10:
                findings.append(self.finding("Repeated denied cloud API calls", "One identity was denied many times, which can indicate permission probing.",
                                             Severity.MEDIUM, {"actor": actor, "count": count},
                                             recommendation="Check whether the identity is compromised or misconfigured."))
        return ({"record_count": len(records), "applicable": True, "denied_calls": sum(denied.values()),
                 "input_truncated": self.input_truncated}, findings, f"{len(records)} CloudTrail record(s) examined offline.")


class CheckovScanner(DefensiveScanner):
    """Scan infrastructure-as-code with Checkov's bundled policies."""
    name = "checkov"
    supported_target_types = {"directory"}
    programs = ("checkov",)
    FRAMEWORKS = ("terraform", "cloudformation", "kubernetes", "dockerfile", "helm", "arm", "bicep", "github_actions")

    def analyze(self):
        # Exit status 1 means failed checks. --skip-download keeps the scan offline.
        completed = self.run_program(["checkov", "-d", str(self.path), "-o", "json", "--compact", "--quiet",
                                      "--skip-download", "--framework", *self.FRAMEWORKS], timeout=200, accepted=(0, 1))
        try:
            document = json.loads(completed.stdout)
        except ValueError:
            raise AdapterError("Checkov did not return a JSON report.") from None
        reports = [item for item in (document if isinstance(document, list) else [document]) if isinstance(item, dict)]
        findings, failed, passed = [], 0, 0
        for report in reports:
            summary = report.get("summary") or report
            failed += int(summary.get("failed", 0) or 0)
            passed += int(summary.get("passed", 0) or 0)
            for item in (report.get("results") or {}).get("failed_checks", []):
                findings.append(self.finding(
                    f"{item.get('check_id')}: {item.get('check_name')}", "A Checkov infrastructure policy failed.",
                    Severity.MEDIUM, {"check_id": item.get("check_id"), "file": str(item.get("file_path", "")).lstrip("/"),
                                      "lines": item.get("file_line_range"), "resource": item.get("resource"),
                                      "framework": report.get("check_type")},
                    recommendation=str(item.get("guideline") or "Review the resource against the named policy."),
                    confidence=0.9, classification="configuration_warning"))
        return ({"checks_failed": failed, "checks_passed": passed, "frameworks": [r.get("check_type") for r in reports if r.get("check_type")]},
                findings, f"Checkov evaluated {failed + passed} check(s); {failed} failed.")


_SSHD_CHECKS = (
    ("permitrootlogin", {"yes"}, "SSH allows root password login", Severity.HIGH, "Set PermitRootLogin to no."),
    ("passwordauthentication", {"yes"}, "SSH allows password login", Severity.MEDIUM, "Use keys and set PasswordAuthentication to no."),
    ("permitemptypasswords", {"yes"}, "SSH allows empty passwords", Severity.CRITICAL, "Set PermitEmptyPasswords to no."),
    ("x11forwarding", {"yes"}, "SSH X11 forwarding is enabled", Severity.LOW, "Set X11Forwarding to no."),
    ("protocol", {"1", "2,1", "1,2"}, "SSH protocol 1 is enabled", Severity.CRITICAL, "Remove protocol 1."),
)
_WEAK_SSH = re.compile(r"(?i)\b(?:3des-cbc|arcfour\d*|blowfish-cbc|hmac-md5\S*|diffie-hellman-group1-sha1)\b")


class ConfigurationAuditScanner(DefensiveScanner):
    """Built-in hardening checks for sshd_config, Dockerfiles, and nginx configuration."""
    name = "config-audit"
    supported_target_types = {"config"}

    def analyze(self):
        lines = [line.strip() for line in self.text_lines()]
        active = [(number, line) for number, line in enumerate(lines, 1) if line and not line.startswith("#")]
        name = self.path.name.casefold()
        words = {line.split()[0].casefold() for _, line in active}
        if "dockerfile" in name or "from" in words and words & {"run", "cmd", "entrypoint", "copy"}:
            kind, findings = "dockerfile", self._docker(active)
        elif "sshd" in name or words & {"permitrootlogin", "passwordauthentication", "authorizedkeysfile"}:
            kind, findings = "sshd", self._sshd(active)
        elif "nginx" in name or words & {"server_name", "proxy_pass", "ssl_protocols"}:
            kind, findings = "nginx", self._nginx(active)
        else:
            raise AdapterError("The file is not a supported sshd, Dockerfile, or nginx configuration.")
        return {"configuration_kind": kind, "directives": len(active)}, findings, f"{kind} hardening checks completed."

    def _issue(self, title, severity, line, advice):
        return self.finding(title, "The setting weakens the service's configuration.", severity, {"line": line},
                            recommendation=advice, confidence=0.95, classification="configuration_warning")

    def _sshd(self, active):
        # sshd uses the first value for each keyword; Match blocks are conditional and skipped.
        settings: dict[str, tuple[int, str]] = {}
        for number, line in active:
            key, _, value = line.replace("=", " ", 1).partition(" ")
            if key.casefold() == "match":
                break
            settings.setdefault(key.casefold(), (number, value.strip().strip('"')))
        findings = [self._issue(title, severity, settings[key][0], advice)
                    for key, bad, title, severity, advice in _SSHD_CHECKS
                    if key in settings and settings[key][1].casefold() in bad]
        if "passwordauthentication" not in settings:
            findings.append(self._issue("SSH password login is not explicitly disabled", Severity.LOW, None,
                                        "OpenSSH allows passwords by default; set PasswordAuthentication to no."))
        for key in ("ciphers", "macs", "kexalgorithms"):
            if key in settings and not settings[key][1].startswith("-") and _WEAK_SSH.search(settings[key][1]):
                findings.append(self._issue(f"SSH {key} includes a weak algorithm", Severity.MEDIUM, settings[key][0], "Remove legacy algorithms."))
        return findings

    def _docker(self, active):
        findings, user = [], None
        stages: set[str] = set()
        for number, line in active:
            keyword, _, value = line.partition(" ")
            keyword, value = keyword.upper(), value.strip()
            if keyword == "FROM":
                user = None  # each build stage starts with its base image's user
                parts = [part for part in value.split() if not part.startswith("--")]
                image = parts[0] if parts else ""
                if image and image.casefold() not in stages | {"scratch"} and "$" not in image and "@sha256:" not in image and \
                        (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")):
                    findings.append(self._issue("Base image is not pinned to a version", Severity.MEDIUM, number, "Pin a version tag or digest."))
                if len(parts) >= 3 and parts[1].casefold() == "as":
                    stages.add(parts[2].casefold())
            elif keyword == "USER":
                user = value.split(":", 1)[0]
            elif keyword == "ADD" and re.match(r"https?://", value):
                findings.append(self._issue("Remote file added without verification", Severity.MEDIUM, number, "Download with a checksum or use COPY."))
            elif keyword in {"ENV", "ARG"} and re.search(r"(?i)(?:password|secret|token|api_?key)\w*\s*[= ]\s*\S+", value):
                findings.append(self._issue("Possible credential stored in the image", Severity.HIGH, number, "Pass credentials at run time or with build secrets."))
            elif keyword == "RUN" and re.search(r"(?:curl|wget)[^|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", value):
                findings.append(self._issue("Downloaded script is run without verification", Severity.HIGH, number, "Verify a checksum or signature first."))
        if user in {None, "root", "0"}:
            findings.append(self._issue("Container runs as root", Severity.MEDIUM, None, "Add a USER instruction with an unprivileged account."))
        return findings

    def _nginx(self, active):
        findings = []
        for number, line in active:
            text = line.casefold()
            if text.startswith("ssl_protocols") and re.search(r"\b(?:sslv2|sslv3|tlsv1|tlsv1\.1)(?=[\s;])", text):
                findings.append(self._issue("Obsolete TLS version is enabled", Severity.HIGH, number, "Allow only TLSv1.2 and TLSv1.3."))
            elif text.startswith("autoindex") and "on" in text.rstrip(";").split():
                findings.append(self._issue("Directory listing is enabled", Severity.MEDIUM, number, "Set autoindex off."))
            elif text.startswith("server_tokens") and "on" in text.rstrip(";").split():
                findings.append(self._issue("Server version is disclosed", Severity.LOW, number, "Set server_tokens off."))
            elif text.startswith("proxy_ssl_verify") and "off" in text.rstrip(";").split():
                findings.append(self._issue("Upstream certificate checks are disabled", Severity.HIGH, number, "Set proxy_ssl_verify on."))
        return findings


class LynisScanner(DefensiveScanner):
    """Audit this Linux or macOS host with Lynis.

    Lynis inspects the whole machine with the rights of the current user. Its package update test and its
    version check are switched off, because they contact outside servers and write to system folders.
    """
    name = "lynis"
    supported_target_types = {"host"}
    programs = ("lynis",)

    def check_dependencies(self):
        if sys.platform == "win32":
            return False, "UNSUPPORTED: Lynis runs on Linux, macOS, and BSD."
        return super().check_dependencies()

    def analyze(self):
        with tempfile.TemporaryDirectory(prefix="treatmind-lynis-") as directory:
            report = Path(directory) / "report.dat"
            profile = Path(directory) / "treatmind.prf"
            profile.write_text("skip-test=PKGS-7392\nskip-upgrade-test=yes\n", encoding="utf-8")
            system_profile = next((item for item in ("/etc/lynis/default.prf", "/usr/local/etc/lynis/default.prf") if Path(item).is_file()), None)
            self.run_program(["lynis", "audit", "system", "--quick", "--quiet", "--no-colors",
                              *(("--profile", system_profile) if system_profile else ()), "--profile", str(profile), "--report-file", str(report),
                              "--log-file", str(Path(directory) / "lynis.log")], timeout=280, accepted=(0, 78), cwd=directory)
            if not report.is_file():
                raise AdapterError("Lynis finished without writing its report.")
            entries = [line.partition("=")[::2] for line in report.read_text(encoding="utf-8", errors="replace").splitlines()]
        findings, index = [], None
        for key, value in entries:
            if key == "hardening_index" and value.isdigit():
                index = int(value)
            elif key in {"warning[]", "suggestion[]"}:
                parts = value.split("|")
                if len(parts) > 1:
                    warning = key == "warning[]"
                    findings.append(self.finding(f"Lynis {parts[0]}: {parts[1]}", "Lynis reported a host hardening item.",
                                                 Severity.MEDIUM if warning else Severity.LOW, {"test_id": parts[0], "kind": key[:-2]},
                                                 recommendation=parts[2] if len(parts) > 2 and parts[2] != "-" else "Follow the Lynis control named in the title.",
                                                 confidence=0.8, classification="configuration_warning"))
        findings.sort(key=lambda item: item.severity is not Severity.MEDIUM)
        return {"hardening_index": index, "item_count": len(findings)}, findings, f"Lynis audit completed; hardening index {index}."


class DependencyAuditScanner(DefensiveScanner):
    """Look up pinned Python dependencies in the PyPI advisory database (pip-audit)."""
    name = "pip-audit"
    supported_target_types = {"manifest"}
    modules = ("pip_audit",)
    programs = ("pip-audit",)

    def analyze(self):
        # --no-deps with --disable-pip reads pins only; no package is downloaded or installed.
        completed = self.run_program(["pip-audit", "-r", str(self.path), "--no-deps", "--disable-pip", "-f", "json",
                                      "--progress-spinner", "off"], timeout=110, accepted=(0, 1))
        try:
            dependencies = json.loads(completed.stdout)["dependencies"]
        except (ValueError, KeyError, TypeError):
            raise AdapterError("pip-audit could not audit the manifest. Every dependency must be pinned with ==, and pypi.org must be reachable.") from None
        findings = []
        for item in dependencies:
            for advisory in item.get("vulns", []):
                aliases = [str(alias) for alias in advisory.get("aliases", [])]
                cve = next((alias for alias in [advisory.get("id"), *aliases] if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(alias))), None)
                fixed = [str(version) for version in advisory.get("fix_versions", [])]
                findings.append(self.finding(
                    f"Vulnerable dependency: {item['name']} {item.get('version')}", str(advisory.get("description", ""))[:1500] or "A published advisory applies.",
                    Severity.HIGH if cve else Severity.MEDIUM,
                    {"package": item["name"], "version": item.get("version"), "advisory": advisory.get("id"), "aliases": aliases, "fixed_in": fixed},
                    recommendation=f"Upgrade to {fixed[-1]} or later." if fixed else "No fixed version is published; assess exposure.",
                    confidence=0.95, classification="vulnerability", cve=cve))
        skipped = [str(item.get("name")) for item in dependencies if item.get("skip_reason")]
        return ({"dependency_count": len(dependencies), "not_audited": skipped}, findings,
                f"{len(dependencies)} pinned dependency(ies) checked; {len(findings)} advisory match(es).")


class CertificateAuditScanner(DefensiveScanner):
    """Check an X.509 certificate file for expiry and weak cryptography, offline."""
    name = "x509-audit"
    supported_target_types = {"certificate"}
    modules = ("cryptography",)

    def analyze(self):
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        data = self.path.read_bytes()
        try:
            certificate = x509.load_pem_x509_certificate(data) if b"-----BEGIN" in data else x509.load_der_x509_certificate(data)
        except ValueError:
            raise AdapterError("The file does not contain a readable X.509 certificate.") from None
        now = datetime.now(timezone.utc)
        remaining = (certificate.not_valid_after_utc - now).days
        key = certificate.public_key()
        algorithm = certificate.signature_hash_algorithm.name if certificate.signature_hash_algorithm else "none"
        base = {"serial": format(certificate.serial_number, "x"), "subject": certificate.subject.rfc4514_string()[:300]}
        findings = []

        def add(title, severity, extra, advice):
            findings.append(self.finding(title, "The certificate does not meet current recommendations.", severity, {**base, **extra},
                                         recommendation=advice, confidence=0.99, classification="configuration_warning"))
        if certificate.not_valid_after_utc < now:
            add("Certificate has expired", Severity.HIGH, {"expired_at": certificate.not_valid_after_utc.isoformat()}, "Replace the certificate.")
        elif remaining <= 30:
            add("Certificate expires soon", Severity.MEDIUM, {"days_remaining": remaining}, "Renew the certificate.")
        if certificate.not_valid_before_utc > now:
            add("Certificate is not valid yet", Severity.MEDIUM, {"valid_from": certificate.not_valid_before_utc.isoformat()}, "Check the issue date and host clock.")
        if algorithm in {"md5", "sha1"}:
            add("Certificate uses a weak signature", Severity.HIGH, {"signature_hash": algorithm}, "Reissue with SHA-256 or stronger.")
        if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048 or isinstance(key, ec.EllipticCurvePublicKey) and key.key_size < 224:
            add("Certificate key is too short", Severity.HIGH, {"key_bits": key.key_size}, "Reissue with RSA 2048 bits or EC P-256.")
        return ({**base, "issuer": certificate.issuer.rfc4514_string()[:300], "days_remaining": remaining, "signature_hash": algorithm,
                 "key_type": type(key).__name__.strip("_"), "key_bits": getattr(key, "key_size", None),
                 "self_issued": certificate.issuer == certificate.subject}, findings, "Certificate checks completed offline.")


SCANNERS = (CloudTrailScanner, CheckovScanner, ConfigurationAuditScanner, LynisScanner, DependencyAuditScanner, CertificateAuditScanner)
