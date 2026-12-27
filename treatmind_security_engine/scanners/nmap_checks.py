"""The vulnerability checks that TreatMind lets Nmap run, and what their answers mean.

Only the scripts named here can run, and only if the installed Nmap itself files them under "safe" and under none of
``FORBIDDEN_CATEGORIES``. So a changed or replaced script collection cannot bring in an attack. Never part of it: scripts
that exploit, guess passwords, disturb a service or ask an outside service.

``KNOWN_VERSIONS`` holds a few versions whose weakness is documented. A version is read from the banner of a service, which
can be wrong or patched without a new number. So a match is only a *potential* vulnerability, never a confirmed one.

CVSS values and CWE numbers were read from the National Vulnerability Database (NVD) on 27 December 2026. Only the rating of the NVD
itself is used: version 3, or version 2 where it has given no other. Where it names no CWE, none stands here.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

FORBIDDEN_CATEGORIES = frozenset({"exploit", "brute", "dos", "intrusive", "external", "fuzzer", "malware"})


@dataclass(frozen=True)
class Check:
    """``direct``: the script observes the weakness itself. Otherwise it concludes it from an answer that has other causes too."""
    script: str
    about: str
    direct: bool = True


CHECKS = (
    Check("ssl-heartbleed", "Heartbleed in OpenSSL"),
    Check("ssl-ccs-injection", "CCS injection in OpenSSL"),
    Check("ssl-poodle", "SSL 3.0 with CBC ciphers (POODLE)"),
    Check("ssl-dh-params", "Weak or anonymous Diffie-Hellman groups (Logjam)"),
    Check("ssl-known-key", "Certificates whose private key is public"),
    Check("rsa-vuln-roca", "RSA keys with the ROCA weakness"),
    Check("smb-vuln-ms17-010", "Missing MS17-010 update for SMBv1"),
    Check("http-vuln-cve2015-1635", "HTTP.sys range weakness (MS15-034)"),
    Check("http-vuln-cve2011-3192", "Apache range header weakness", direct=False),
    Check("http-vuln-cve2010-0738", "JBoss console without sign-in"),
    Check("http-trace", "HTTP TRACE method"),
    Check("realvnc-auth-bypass", "RealVNC sign-in bypass"),
    Check("sshv1", "SSH protocol 1"),
    Check("smb-protocols", "SMB versions, SMBv1 included"),
)
CHECKS_BY_SCRIPT = {item.script: item for item in CHECKS}


@dataclass(frozen=True)
class Weakness:
    """What is known about one CVE. ``cvss`` is (score, version, vector) as published by the NVD."""
    cwe: str | None = None
    cvss: tuple[float, str, str] | None = None


@dataclass(frozen=True)
class KnownVersion:
    product: str                   # as Nmap names it
    version: str                   # a complete regular expression
    cve: str
    title: str
    advice: str
    condition: str = ""            # what else must be true, for people


KNOWN_VERSIONS = (
    KnownVersion("vsftpd", r"2\.3\.4", "CVE-2011-2523", "vsftpd 2.3.4 may contain a backdoor", "Install vsftpd from a trusted source, version 2.3.5 or later.",
                 "Only copies downloaded between 30 June and 3 July 2011 contain it."),
    KnownVersion("Apache httpd", r"2\.4\.49", "CVE-2021-41773", "Apache 2.4.49 allows access outside the web folder", "Update to Apache 2.4.51 or later.",
                 "It depends on the access rules of the server."),
    KnownVersion("Apache httpd", r"2\.4\.(?:49|50)", "CVE-2021-42013", "Apache 2.4.49 and 2.4.50 allow access outside the web folder", "Update to Apache 2.4.51 or later.",
                 "It depends on the access rules of the server."),
    KnownVersion("ProFTPD", r"1\.3\.5", "CVE-2015-3306", "ProFTPD 1.3.5 may let anyone copy files", "Update ProFTPD, or switch off the module mod_copy.", "Only with the module mod_copy."),
    KnownVersion("UnrealIRCd", r"3\.2\.8\.1", "CVE-2010-2075", "UnrealIRCd 3.2.8.1 may contain a backdoor", "Install UnrealIRCd from a trusted source.",
                 "Only copies from certain mirrors between November 2009 and June 2010 contain it."),
)

WEAKNESSES: dict[str, Weakness] = {
    "CVE-2014-0160": Weakness("CWE-125", (7.5, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")),
    "CVE-2017-15361": Weakness(None, (5.9, "3.0", "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N")),
    "CVE-2017-0143": Weakness(None, (8.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")),
    "CVE-2015-1635": Weakness("CWE-94", (10.0, "2.0", "AV:N/AC:L/Au:N/C:C/I:C/A:C")),
    "CVE-2011-3192": Weakness("CWE-400", (7.8, "2.0", "AV:N/AC:L/Au:N/C:N/I:N/A:C")),
    "CVE-2010-0738": Weakness(None, (5.3, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N")),
    "CVE-2006-2369": Weakness("CWE-287", (7.5, "2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P")),
    "CVE-2021-41773": Weakness("CWE-22", (9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
    "CVE-2021-42013": Weakness("CWE-22", (9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
    "CVE-2015-3306": Weakness("CWE-284", (10.0, "2.0", "AV:N/AC:L/Au:N/C:C/I:C/A:C")),
    "CVE-2010-2075": Weakness("CWE-20", (7.5, "2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P")),
    "CVE-2014-3566": Weakness("CWE-310", (3.4, "3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:N/A:N")),
    "CVE-2015-4000": Weakness("CWE-310", (3.7, "3.0", "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N")),
    "CVE-2014-0224": Weakness("CWE-326", (7.4, "3.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N")),
    "CVE-2011-2523": Weakness("CWE-78", (9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")),
}

_ENTRY = re.compile(r'Entry\s*\{\s*filename\s*=\s*"([^"]+)\.nse"\s*,\s*categories\s*=\s*\{([^}]*)\}')


def script_database(program: str) -> Path | None:
    """``script.db`` of this Nmap. On Windows it lies beside the program, elsewhere below ``share``."""
    folder = Path(program).resolve().parent
    for place in (folder / "scripts", folder.parent / "share" / "nmap" / "scripts", Path("/usr/share/nmap/scripts"), Path("/usr/local/share/nmap/scripts")):
        if (place / "script.db").is_file():
            return place / "script.db"
    return None


def usable_checks(database: Path | None) -> tuple[tuple[Check, ...], dict[str, str]]:
    """(checks that may run, reason for each other one), decided by the categories that the installed Nmap states."""
    if database is None:
        return (), {item.script: "The script collection of Nmap was not found." for item in CHECKS}
    try:
        text = database.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return (), {item.script: "The script collection of Nmap cannot be read." for item in CHECKS}
    stated = {name: set(re.findall(r'"([^"]+)"', categories)) for name, categories in _ENTRY.findall(text)}
    usable, refused = [], {}
    for item in CHECKS:
        categories = stated.get(item.script)
        if categories is None:
            refused[item.script] = "This Nmap does not include it."
        elif categories & FORBIDDEN_CATEGORIES or "safe" not in categories:
            refused[item.script] = f"This Nmap does not file it as safe only: {', '.join(sorted(categories))}."
        else:
            usable.append(item)
    return tuple(usable), refused
