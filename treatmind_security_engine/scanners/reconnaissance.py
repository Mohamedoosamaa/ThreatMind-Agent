"""Reconnaissance adapters. External services are read-only and scope gated."""
from __future__ import annotations

import importlib.util
import ipaddress
import os
import re
from datetime import date, datetime
from urllib.parse import urlparse

from ..core import name_resolution
from ..core.base_scanner import BaseScanner
from ..core.result import ExecutionStatus, Finding, Severity, ToolExecution
from ..targets import DomainTarget, IPAddressTarget, WebTarget


class ReconScanner(BaseScanner):
    def _dependency(self, package):
        return (importlib.util.find_spec(package) is not None, f"Install optional dependency: {package}")

    def _target_finding(self, title, description, evidence):
        return Finding(title, description, self.target.target_id, self.name,
                       Severity.INFORMATIONAL, evidence=evidence, classification="informational")

    def _result(self, data, message=""):
        self.raw_results = data
        parsed = self.parse_results(data)
        findings = self.generate_findings(parsed)
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, message, findings)


class DNSScanner(ReconScanner):
    name = "dns"
    supported_target_types = {"domain", "hostname"}
    record_types = ("A", "AAAA", "MX", "NS", "TXT", "CNAME")

    def validate_target(self, target):
        super().validate_target(target)
        DomainTarget(target.identifier, "domain", list(target.authorized_scope)).validate()

    def check_dependencies(self): return self._dependency("dns")

    def run_scan(self):
        import dns.exception
        import dns.resolver
        sample = name_resolution.sample_in_use()
        resolver = dns.resolver.Resolver(configure=False) if sample else dns.resolver.Resolver()
        if sample:
            resolver.nameservers, resolver.port = list(sample[0]), sample[1]
        resolver.timeout = float(os.getenv("TREATMIND_DNS_TIMEOUT", "3"))
        resolver.lifetime = float(os.getenv("TREATMIND_DNS_LIFETIME", "6"))
        data, errors = {}, {}
        for record in self.record_types:
            try:
                answer = resolver.resolve(self.target.identifier, record, raise_on_no_answer=False)
                data[record] = [r.to_text() for r in answer] if answer.rrset else []
            except dns.resolver.NXDOMAIN:
                errors[record] = "NXDOMAIN"
            except dns.resolver.NoNameservers:
                errors[record] = "No nameservers available"
            except dns.resolver.NoAnswer:
                data[record] = []
            except dns.exception.Timeout:
                errors[record] = "DNS query timed out"
            except (dns.exception.DNSException, OSError) as exc:
                errors[record] = type(exc).__name__
        data["errors"] = errors
        return self._result(data, "DNS records queried; individual query errors are included in evidence.")

    def parse_results(self, raw): return {k: list(v) for k, v in raw.items() if k in self.record_types}
    def generate_findings(self, parsed):
        return [self._target_finding("DNS records discovered", "DNS returned record data for the authorized hostname.", parsed)] if any(parsed.values()) else []


class WhoisScanner(ReconScanner):
    name = "whois"
    supported_target_types = {"domain"}

    def validate_target(self, target):
        super().validate_target(target)
        DomainTarget(target.identifier, "domain", list(target.authorized_scope)).validate()

    def check_dependencies(self): return self._dependency("whois")

    def run_scan(self):
        import whois
        try:
            item = whois.whois(self.target.identifier)
            data = {key: getattr(item, key, None) for key in ("domain_name", "registrar", "creation_date", "expiration_date", "updated_date", "name_servers", "status")}
            return self._result(data)
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"WHOIS lookup failed: {type(exc).__name__}")

    def parse_results(self, raw):
        def clean(value):
            if isinstance(value, (date, datetime)): return value.isoformat()
            if isinstance(value, (list, tuple, set)): return [clean(v) for v in value]
            return value
        return {k: clean(v) for k, v in raw.items() if v is not None}

    def generate_findings(self, parsed):
        return [self._target_finding("WHOIS registration data available", "Public registration metadata was returned by WHOIS.", parsed)] if parsed else []


class IPWhoisScanner(ReconScanner):
    name = "ipwhois"
    supported_target_types = {"ip"}

    def validate_target(self, target):
        super().validate_target(target)
        try: ipaddress.ip_address(target.identifier)
        except ValueError as exc: raise ValueError("IPWhois target must be a valid IP address") from exc

    def check_dependencies(self): return self._dependency("ipwhois")

    def run_scan(self):
        from ipwhois import IPWhois
        try:
            response = IPWhois(self.target.identifier).lookup_rdap(depth=1)
            network = response.get("network") or {}
            data = {"asn": response.get("asn"), "asn_description": response.get("asn_description"), "asn_country_code": response.get("asn_country_code"), "network_name": network.get("name"), "network_start": network.get("start_address"), "network_end": network.get("end_address"), "network_country": network.get("country"), "handle": network.get("handle")}
            return self._result({k: v for k, v in data.items() if v is not None})
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"RDAP lookup failed: {type(exc).__name__}")

    def parse_results(self, raw): return dict(raw)
    def generate_findings(self, parsed):
        return [self._target_finding("IP ownership metadata available", "RDAP returned network or ASN registration metadata.", parsed)] if parsed else []


class DomainScanner(ReconScanner):
    name = "domain"
    supported_target_types = {"domain", "hostname", "web", "api"}

    def check_dependencies(self): return self._dependency("tldextract")

    def run_scan(self):
        import tldextract
        identifier = self.target.identifier
        host = urlparse(identifier).hostname if "://" in identifier else identifier
        if not host: return ToolExecution(self.name, ExecutionStatus.FAILED, "Input does not contain a valid hostname")
        try:
            normalized = host.encode("idna").decode("ascii").rstrip(".").lower()
            if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*", normalized):
                raise ValueError("invalid hostname")
            ext = tldextract.TLDExtract(suffix_list_urls=())(normalized)
            data = {"input": identifier, "hostname": normalized, "subdomain": ext.subdomain, "domain": ext.domain, "registered_domain": ext.top_domain_under_public_suffix, "public_suffix": ext.suffix}
            return self._result(data)
        except (ValueError, UnicodeError) as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, str(exc))

    def parse_results(self, raw): return dict(raw)
    def generate_findings(self, parsed):
        return [self._target_finding("Domain components extracted", "Hostname normalized and split using the public suffix list.", parsed)] if parsed.get("registered_domain") else []


class ShodanScanner(ReconScanner):
    name = "shodan"
    supported_target_types = {"ip"}

    def validate_target(self, target):
        super().validate_target(target)
        ip = ipaddress.ip_address(target.identifier)
        if not ip.is_global: raise ValueError("Shodan lookup supports public IP addresses only")

    def check_dependencies(self):
        available, message = self._dependency("shodan")
        if not available: return available, message
        if not os.getenv("SHODAN_API_KEY"): return False, "CONFIG: SHODAN_API_KEY is not configured"
        return True, ""

    def run_scan(self):
        import shodan
        key = os.environ["SHODAN_API_KEY"]
        try:
            api = shodan.Shodan(key)
            # This call performs a real authenticated API request; never log or serialize the key.
            info = api.host(self.target.identifier)
            return self._result({"ip_str": info.get("ip_str"), "org": info.get("org"), "isp": info.get("isp"), "country_name": info.get("country_name"), "ports": info.get("ports", []), "hostnames": info.get("hostnames", []), "services": [{"port": s.get("port"), "transport": s.get("transport"), "product": s.get("product"), "version": s.get("version"), "data": s.get("data"), "vulns": s.get("vulns")} for s in info.get("data", [])]})
        except shodan.APIError as exc:
            # The service's own text can repeat the key, so only a fixed reason is returned.
            text = str(exc).casefold()
            reason = ("key_rejected" if "api key" in text else "access_denied" if "403" in text or "denied" in text else
                      "no_information" if "no information" in text else "connection_failed" if "unable to connect" in text else "request_failed")
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"Shodan API request failed: {reason}.")
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"Shodan request failed: {type(exc).__name__}")

    def parse_results(self, raw): return dict(raw)
    def generate_findings(self, parsed):
        return [self._target_finding("Shodan service intelligence available", "Shodan returned externally observed service metadata; validate it directly before treating it as a finding.", parsed)] if parsed else []


class CensysScanner(ReconScanner):
    name = "censys"
    supported_target_types = {"ip"}

    def validate_target(self, target):
        super().validate_target(target)
        ip = ipaddress.ip_address(target.identifier)
        if not ip.is_global: raise ValueError("Censys lookup supports public IP addresses only")

    def check_dependencies(self):
        available, message = self._dependency("censys")
        if not available: return available, message
        if not (os.getenv("CENSYS_API_ID") and os.getenv("CENSYS_API_SECRET")): return False, "CONFIG: CENSYS_API_ID and CENSYS_API_SECRET are required"
        return True, ""

    def run_scan(self):
        from censys.search import CensysHosts
        try:
            client = CensysHosts(api_id=os.environ["CENSYS_API_ID"], api_secret=os.environ["CENSYS_API_SECRET"])
            info = client.view(self.target.identifier)
            services = info.get("services", [])
            return self._result({"ip": info.get("ip"), "autonomous_system": info.get("autonomous_system"), "location": info.get("location"), "services": [{"port": s.get("port"), "service_name": s.get("service_name"), "transport_protocol": s.get("transport_protocol"), "certificate": s.get("tls", {}).get("certificates")} for s in services]})
        except Exception as exc:
            return ToolExecution(self.name, ExecutionStatus.FAILED, f"Censys API request failed: {type(exc).__name__}")

    def parse_results(self, raw): return dict(raw)
    def generate_findings(self, parsed):
        return [self._target_finding("Censys service intelligence available", "Censys returned externally observed service metadata; validate it directly before treating it as a finding.", parsed)] if parsed else []


RECON_SCANNERS = (DNSScanner, WhoisScanner, IPWhoisScanner, DomainScanner, ShodanScanner, CensysScanner)


def register_reconnaissance_plugins(plugin_manager):
    for scanner in RECON_SCANNERS: plugin_manager.register(scanner)
    return plugin_manager
