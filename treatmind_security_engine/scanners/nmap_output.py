"""Reads what python-nmap leaves out of Nmap's XML: hosts that were given up, and the structured answers of scripts."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ElementTree
from dataclasses import dataclass, field

MAXIMUM_XML = 64 * 1024 * 1024
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


@dataclass
class ScriptAnswer:
    """The answer of one script for one port, or for the host if ``port`` is None."""
    script: str
    output: str
    protocol: str | None = None
    port: int | None = None
    weaknesses: list[dict] = field(default_factory=list)      # from Nmap's own library for vulnerabilities
    values: dict = field(default_factory=dict)

    @property
    def error(self) -> str | None:
        first = self.output.strip().splitlines()[0] if self.output.strip() else ""
        return first[:200] if first.startswith("ERROR:") or first.endswith("(TIMEOUT)") else None


@dataclass
class HostExtras:
    address: str
    timed_out: bool = False
    scripts: list[ScriptAnswer] = field(default_factory=list)


def _texts(table) -> list[str]:
    return [" ".join(item.text.split()) for item in (table if table is not None else ()) if item.tag == "elem" and item.text and item.text.strip()]


def _child(table, key: str):
    return next((item for item in table if item.get("key") == key), None)


def _value(table, key: str) -> str | None:
    item = _child(table, key)
    return " ".join(item.text.split()) if item is not None and item.tag == "elem" and item.text else None


def _weakness(table) -> dict | None:
    """One entry of the library ``vulns``. Its state is what the script concluded."""
    state, title = _value(table, "state"), _value(table, "title")
    if not state or not title:
        return None
    references = _texts(_child(table, "refs"))
    named = [match.group().upper() for text in _texts(_child(table, "ids")) for match in _CVE.finditer(text)]
    source = "named by the script"
    if not named:
        # Some scripts name the CVE only in their references. More than one could mean "related", so then none is taken.
        found = {match.group().upper() for text in references for match in _CVE.finditer(text)} | {
            f"CVE-{match[1]}" for text in references for match in re.finditer(r"/cve/(\d{4}-\d{4,7})", text)}
        named, source = (sorted(found), "the only one in the script's references") if len(found) == 1 else ([], "")
    scores = _child(table, "scores")
    return {"title": title, "state": state, "cves": list(dict.fromkeys(named)), "cve_source": source or None, "risk_factor": _value(table, "risk_factor"),
            "description": " ".join(_texts(_child(table, "description")))[:1500], "disclosed": _value(table, "disclosure"),
            "check_results": _texts(_child(table, "check_results"))[:30], "extra": _texts(_child(table, "extra_info"))[:20], "references": references[:12],
            "scores": {item.get("key"): " ".join((item.text or "").split()) for item in scores} if scores is not None else {}}


def _script(node, protocol: str | None = None, port: int | None = None) -> ScriptAnswer:
    answer = ScriptAnswer(node.get("id", ""), node.get("output", "")[:20000], protocol, port)
    for item in node:
        if item.tag == "table" and (found := _weakness(item)) is not None:
            answer.weaknesses.append(found)
        elif item.tag == "table" and item.get("key"):
            answer.values[item.get("key")] = _texts(item)[:50]
        elif item.tag == "elem" and item.get("key"):
            answer.values[item.get("key")] = " ".join((item.text or "").split())[:500]
    return answer


def read_extras(xml: str) -> dict[str, HostExtras]:
    """By address. Raises ValueError for text that is not Nmap's XML."""
    if len(xml) > MAXIMUM_XML or "<!ENTITY" in xml[:4096]:
        raise ValueError("malformed Nmap result: the XML is not acceptable")
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ValueError("malformed Nmap result: the XML is incomplete") from exc
    if root.tag != "nmaprun":
        raise ValueError("malformed Nmap result: this is not the XML of Nmap")
    hosts = {}
    for node in root.iter("host"):
        address = next((item.get("addr") for item in node.iter("address") if item.get("addrtype") in ("ipv4", "ipv6")), None)
        if not address:
            continue
        host = hosts.setdefault(address, HostExtras(address))
        host.timed_out = host.timed_out or node.get("timedout") == "true"
        for port in node.iter("port"):
            host.scripts += [_script(item, port.get("protocol"), int(port.get("portid"))) for item in port.findall("script")]
        for group in node.findall("hostscript"):
            host.scripts += [_script(item) for item in group.findall("script")]
    return hosts
