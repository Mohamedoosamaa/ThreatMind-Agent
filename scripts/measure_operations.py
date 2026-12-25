#!/usr/bin/env python3
"""Record what each tool really does: contacts, looked-up names and started programs.

Every controlled run happens in a private network that contains only this machine. A stand-in DNS server answers
each name with 127.0.0.9 and writes it down; system calls are recorded with strace. Nothing leaves the machine,
and the credentials for the services are made up.

    sudo python scripts/measure_operations.py --output docs/OPERATION_BEHAVIOR.md

Linux only. It needs strace and administrator rights for the private network. Repeat it after every version
change: it shows what these versions did with this input on this system, and proves nothing about others.
"""
from __future__ import annotations

import argparse
import ctypes
import fcntl
import json
import os
import platform
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

SERVICES = {  # made-up values, so that the lookups run as far as they can
    **{name: "measurement-0123456789" for name in ("SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET", "TREATMIND_VIRUSTOTAL_API_KEY",
                                                   "TREATMIND_ABUSEIPDB_API_KEY", "TREATMIND_MISP_API_KEY", "TREATMIND_ELASTIC_API_KEY",
                                                   "TREATMIND_SPLUNK_API_KEY")},
    "TREATMIND_MISP_URL": "https://misp.measurement.example", "TREATMIND_ELASTIC_URL": "https://elastic.measurement.example",
    "TREATMIND_SPLUNK_URL": "https://splunk.measurement.example"}
RECIPIENTS = ("api.shodan.io", "search.censys.io", "www.virustotal.com", "api.abuseipdb.com", "misp.measurement.example",
              "elastic.measurement.example", "splunk.measurement.example", "whois-servers", "address-registries", "pypi.org", "unknown-dns-server")
OUTSIDE = "127.0.0.9"
HELPERS = re.compile(r"^(python[\d.]*|sh|bash|dash|env|uname|ldconfig(\.real)?|gcc|cc|ld|objdump|git)$")


START = "/treatmind-measurement-starts"
# The controls test themselves first, with connections of their own. The mark shows where the measurement begins.
_DRIVER = f"""
import socket, sys
from treatmind_security_engine.core import kernel_limit, run_guard
kernel_limit.status(); run_guard.available(run_guard.Limit.LIBRARY)
try: socket.socket(socket.AF_UNIX).connect({START!r})
except OSError: pass
from treatmind_security_engine.verification.__main__ import main
sys.exit(main(sys.argv[1:]))
"""


def private_network(folder: Path) -> None:
    """Move this process into a network with only a loopback interface, and answer DNS queries there."""
    libc = ctypes.CDLL(None, use_errno=True)

    def check(code):
        if code:
            raise OSError(ctypes.get_errno(), "the private network could not be made")
    check(libc.unshare(0x40000000 | 0x00020000))
    check(libc.mount(b"none", b"/", None, 0x4000 | 0x40000, None))
    with socket.socket() as control:
        fcntl.ioctl(control, 0x8914, struct.pack("16sH14s", b"lo", 0x1 | 0x40, b""))
    settings = folder / "resolv.conf"
    settings.write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
    check(libc.mount(str(settings).encode(), os.path.realpath("/etc/resolv.conf").encode(), None, 4096, None))
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 53))
    log = open(folder / "names", "w", buffering=1, encoding="utf-8")

    def answer():
        while True:
            query, sender = server.recvfrom(4096)
            position, labels = 12, []
            while query[position]:
                labels.append(query[position + 1:position + 1 + query[position]].decode("latin-1"))
                position += query[position] + 1
            kind = struct.unpack("!H", query[position + 1:position + 3])[0]
            log.write(".".join(labels) + "\n")
            record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 5, 4) + socket.inet_aton(OUTSIDE) if kind == 1 else b""
            server.sendto(query[:2] + b"\x81\x80" + query[4:6] + (b"\0\1" if record else b"\0\0") + b"\0\0\0\0" + query[12:position + 5] + record, sender)
    threading.Thread(target=answer, daemon=True).start()


def run_inside(folder: Path, tool: str, operation: str) -> None:
    """Runs in its own process, inside the private network."""
    private_network(folder)
    environment = {key: value for key, value in os.environ.items() if "proxy" not in key.lower()} | SERVICES
    environment["HOME"] = str(folder / "home")
    (folder / "home").mkdir()
    command = ["strace", "-f", "-qq", "-s", "64", "-e", "trace=socket,connect,sendto,sendmsg,execve", "-o", str(folder / "calls"), sys.executable, "-c", _DRIVER,
               "--in-process", "--json", "--allow-external", "--tool", tool, "--approve", f"{tool}.{operation}",
               "--audit-database", str(folder / "audit.db")]
    for name in RECIPIENTS:
        command += ["--consent", name]
    with open(folder / "result", "w", encoding="utf-8") as output:
        subprocess.run(command, cwd=ROOT, env=environment, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL, timeout=900)


def read_calls(text: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {"contacts": set(), "refused": set(), "programs": set()}
    _, mark, text = text.partition(START)
    if not mark:
        raise ValueError("the record does not contain its beginning")
    for line in text.splitlines():
        started = re.search(r'execve\("([^"]+)".*\) = 0', line)
        if started:
            name = os.path.basename(started[1])
            if not HELPERS.match(name):
                found["programs"].add(name)
            continue
        closed = re.search(r"socket\((AF_INET6?|AF_UNIX|AF_PACKET), .*\) = -1 (?:EPERM|EACCES)", line)
        if closed:
            found["refused"].add({"AF_UNIX": "local socket", "AF_PACKET": "raw socket"}.get(closed[1], "network socket"))
            continue
        address = re.search(r'sin6?_port=htons\((\d+)\).*?(?:inet_addr\("([^"]+)"\)|inet_pton\(AF_INET6, "([^"]+)")', line)
        if address:
            port, host = int(address[1]), address[2] or address[3]
            if port == 0:
                continue  # only asks the system for a route
            target = "DNS server" if port == 53 and host == "127.0.0.1" else f"outside host, port {port}" if host.endswith(OUTSIDE) else (
                "sample service on this machine" if host in ("127.0.0.1", "::1", "::ffff:127.0.0.1") else f"{host}, port {port}")
            refused = re.search(r"= -1 (EACCES|EPERM|ENETUNREACH|EHOSTUNREACH)", line)
            found["refused" if refused else "contacts"].add(target)
        elif "sun_path" in line and " = 0" in line:
            path = re.search(r'sun_path=@?"([^"]+)"', line)
            if path:
                found["contacts"].add(f"local service {path[1]}")
    return found


def measure(tool: str, operation: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="treatmind-measure-") as name:
        folder = Path(name)
        done = subprocess.run([sys.executable, __file__, "--inside", str(folder), tool, operation], capture_output=True, text=True, timeout=1000,
                              env=dict(os.environ))  # TreatMind itself, which gives each tool its own
        calls = folder / "calls"
        if done.returncode or not calls.exists():
            return {"tool": tool, "operation": operation, "outcome": "NOT MEASURED", "reason": (done.stderr.strip().splitlines() or ["no record"])[-1][:200],
                    "contacts": [], "refused": [], "programs": [], "names": []}
        try:
            answer = json.loads((folder / "result").read_text())
            result = (answer if isinstance(answer, list) else answer["results"])[0]
        except (ValueError, IndexError, KeyError):
            result = {"outcome": "NOT MEASURED", "reason": "The controlled run gave no result."}
        names = {item.casefold() for item in (folder / "names").read_text().split()}
        # Everything that carries the address or name of this run is shown once.
        return {"tool": tool, "operation": operation, "outcome": result["outcome"], "reason": result["reason"][:200], "names": sorted(names),
                **{key: sorted(value) for key, value in read_calls(calls.read_text(errors="replace")).items()}}


def problems(item: dict, limit: str) -> list[str]:
    """What contradicts the limit that the catalog names for this tool."""
    if item["outcome"] == "NOT MEASURED":
        return []
    found = []
    if limit == "kernel" and (item["contacts"] or item["names"]):
        found.append(f"has the kernel limit, but reached {', '.join(item['contacts'] + item['names'])}")
    if limit == "library" and item["programs"]:
        found.append(f"has the library gate, but started {', '.join(item['programs'])}")
    return found


def render(items: list[dict], limits: dict[str, str]) -> str:
    complete = sum(item["outcome"] == "VERIFIED" for item in items)
    partly = sum(item["outcome"] == "FAILED" for item in items)
    not_measured = [item for item in items if item["outcome"] not in ("VERIFIED", "FAILED")]
    lines = ["# What each operation really does", "",
             f"Written by `scripts/measure_operations.py` on {date.today().isoformat()}: {platform.freedesktop_os_release().get('PRETTY_NAME', '')}, {platform.machine()}, "
             f"Python {platform.python_version()}, as administrator.", "",
             "Each controlled run took place in a private network that contains only the machine itself, with the limits of TreatMind in force. A stand-in DNS server wrote "
             "down every name, and system calls were recorded. The table shows what these versions did with this input on this system. It is not a proof for other "
             "versions, inputs or systems.", "",
             f"**{complete + partly} of {len(items)} tools were measured: {complete} completely and {partly} in part.** In part means that a lookup had no real answer in the "
             "closed network, so the tool may contact more servers when it succeeds. This is not the number of working tools; "
             "[the tool status](TOOL_STATUS_REPORT.md) explains that.", ""]
    if not_measured:
        lines += ["Not measured: " + "; ".join(f"`{item['tool']}` ({item['reason'].rstrip('.')})" for item in not_measured) + ".", ""]
    lines += ["Python itself and small system helpers are not listed as programs. Some names belong to the start scripts of this machine's browser. \"Refused\" lists what a "
              "program tried and the limit stopped; many programs try to reach local system services such as the name service cache.", "",
              "| Operation | Limit | Measured | Contacts | Names looked up | Programs started | Refused |", "|---|---|---|---|---|---|---|"]
    show = lambda values: ", ".join(f"`{item}`" if "." in item or item.islower() and " " not in item else item for item in values) or "none"
    for item in items:
        lines.append(f"| `{item['tool']}.{item['operation']}` | {limits[item['tool']]} | {({'VERIFIED': 'completely', 'FAILED': 'in part'}).get(item['outcome'], 'no')} | "
                     f"{show(item['contacts'])} | {show(item['names'])} | {show(item['programs'])} | {show(item['refused'])} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[1] == "--inside":
        run_inside(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
        os._exit(0)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tool", action="append", help="measure only this tool; repeat for more")
    parser.add_argument("--output", type=Path, help="write the table to this file")
    parser.add_argument("--json", type=Path, help="write the raw results to this file")
    parser.add_argument("--workers", type=int, default=3)
    options = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0 or shutil.which("strace") is None:
        parser.error("this needs Linux, administrator rights and strace")
    from treatmind_security_engine.registry.platform_catalog import OPERATION_BEHAVIOR, build_platform_tool_registry
    definitions = sorted(build_platform_tool_registry().definitions(), key=lambda item: item.tool_id)
    wanted = [(item.tool_id, item.supported_operation_ids[0]) for item in definitions if not options.tool or item.tool_id in options.tool]
    with ThreadPoolExecutor(options.workers) as pool:
        items = list(pool.map(lambda pair: measure(*pair), wanted))
    limits = {tool: OPERATION_BEHAVIOR[tool].limit for tool, _ in wanted}
    text = render(items, limits)
    if options.output:
        options.output.write_text(text, encoding="utf-8")
    else:
        print(text)
    if options.json:
        options.json.write_text(json.dumps(items, indent=1) + "\n", encoding="utf-8")
    found = [f"{item['tool']}: {problem}" for item in items for problem in problems(item, limits[item["tool"]])]
    print("\n".join(found) or "Nothing contradicts the limits in the catalog.", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
