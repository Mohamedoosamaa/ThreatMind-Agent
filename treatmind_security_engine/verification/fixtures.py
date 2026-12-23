"""Synthetic evidence and loopback services used to verify tools.

All values are invented or come from documentation address ranges. Services bind
to 127.0.0.1 only. Nothing here imitates a tool: each fixture is input for the
real one.
"""
from __future__ import annotations

import json
import socket
import struct
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# The industry-standard harmless antivirus test string, split so that this source file is not flagged.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}" + "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!" + "$H+H*"

_HTML = (b"<!doctype html><html><head><title>TreatMind verification page</title></head><body>"
         b"<form action='/submit' method='post'><input name='q'></form><a href='/about'>About</a></body></html>")


def _openapi(base: str) -> dict:
    return {"openapi": "3.0.3", "info": {"title": "TreatMind verification API", "version": "1.0"}, "servers": [{"url": base}],
            "paths": {"/items": {"get": {"operationId": "listItems", "responses": {"200": {
                "description": "ok", "content": {"application/json": {"schema": {
                    "type": "object", "required": ["items"], "properties": {"items": {"type": "array", "items": {"type": "string"}}}}}}}}}}}}


@contextmanager
def dns_service():
    """A DNS server on this machine that knows one name: sample.example is 192.0.2.10. Yields its port."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))

    def answer():
        while True:
            try:
                query, sender = server.recvfrom(4096)
            except OSError:
                return
            end = query.index(b"\0", 12) + 5  # the name, its type and class
            question = query[12:end]
            known = question == b"\x06sample\x07example\0\0\x01\0\x01"
            record = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04" + bytes((192, 0, 2, 10)) if known else b""
            server.sendto(query[:2] + b"\x85\x80\0\x01" + (b"\0\x01" if known else b"\0\0") + b"\0\0\0\0" + question + record, sender)
    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    try:
        yield server.getsockname()[1]
    finally:
        try:
            server.shutdown(socket.SHUT_RDWR)  # wakes the thread
        except OSError:
            pass
        server.close()


@contextmanager
def http_service():
    """A small loopback web application with one page and one documented API operation."""
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _answer(self, body: bool):
            path = self.path.split("?", 1)[0]
            if path == "/openapi.json":
                data, kind = json.dumps(_openapi(self.server.base)).encode(), "application/json"
            elif path == "/items":
                data, kind = b'{"items": ["one", "two"]}', "application/json"
            else:
                data, kind = _HTML, "text/html; charset=utf-8"
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Set-Cookie", "verification=1; Path=/")
            self.end_headers()
            if body:
                self.wfile.write(data)

        def do_GET(self):
            self._answer(True)

        def do_HEAD(self):
            self._answer(False)

        def log_message(self, *_):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.base = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield server.base
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def wait_for_port(port: int, seconds: float = 20.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError("the loopback verification service did not start")


# --------------------------------------------------------------------------- captures
def _checksum(data: bytes) -> int:
    total = sum(struct.unpack(f"!{len(data) // 2}H", data)) if len(data) % 2 == 0 else _checksum_odd(data)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _checksum_odd(data: bytes) -> int:
    data += b"\0"
    return sum(struct.unpack(f"!{len(data) // 2}H", data))


def _tcp(source: str, destination: str, sport: int, dport: int, flags: int, seq=1, ack=0, payload=b"") -> bytes:
    src, dst = socket.inet_aton(source), socket.inet_aton(destination)
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    header = header[:16] + struct.pack("!H", _checksum(pseudo + header + payload)) + header[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(header) + len(payload), 1, 0, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return b"\x02\0\0\0\0\2\x02\0\0\0\0\1\x08\0" + ip + header + payload


def write_capture(path: Path) -> Path:
    """A capture with an HTTP path-traversal request, a 20-port SYN scan, and a regular beacon."""
    SYN, ACK, PSH = 0x02, 0x10, 0x08
    client, server = "192.0.2.10", "198.51.100.20"
    request = b"GET /download?file=../../../etc/passwd HTTP/1.1\r\nHost: example.test\r\nUser-Agent: verification\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    packets = [
        (0.00, _tcp(client, server, 40000, 80, SYN, 100)),
        (0.01, _tcp(server, client, 80, 40000, SYN | ACK, 500, 101)),
        (0.02, _tcp(client, server, 40000, 80, ACK, 101, 501)),
        (0.03, _tcp(client, server, 40000, 80, PSH | ACK, 101, 501, request)),
        (0.04, _tcp(server, client, 80, 40000, PSH | ACK, 501, 101 + len(request), response)),
        (0.05, _tcp(client, server, 40000, 80, ACK, 101 + len(request), 501 + len(response))),
    ]
    packets += [(1 + index / 100, _tcp("192.0.2.66", server, 45000, 20 + index, SYN, 1)) for index in range(20)]
    packets += [(2 + index * 30.0, _tcp("192.0.2.77", "203.0.113.9", 46000 + index, 443, SYN, 1)) for index in range(10)]
    base = 1_700_000_000
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for offset, frame in packets:
            seconds = int(offset)
            stream.write(struct.pack("<IIII", base + seconds, int((offset - seconds) * 1_000_000), len(frame), len(frame)) + frame)
    return path


# --------------------------------------------------------------------------- executables
_CODE = b"\x55\x48\x89\xe5\x31\xc0\x5d\xc3" + b"\x58\xc3" + b"\x5f\xc3" + b"\x90" * 52  # push/mov/xor/pop/ret


def write_elf(path: Path) -> Path:
    """A minimal, valid 64-bit ELF with one code section. It is only ever read."""
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    strings = b"\0verification_entry\0"
    code_offset, address = 0x1000, 0x401000
    symbols = b"\0" * 24 + struct.pack("<IBBHQQ", 1, 0x12, 0, 1, address, 8)
    symbol_offset = code_offset + len(_CODE)
    string_offset = symbol_offset + len(symbols)
    name_offset = string_offset + len(strings)
    section_offset = (name_offset + len(names) + 7) & ~7
    header = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8 + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, address, 64, section_offset, 0, 64, 56, 1, 64, 5, 4)
    program = struct.pack("<IIQQQQQQ", 1, 5, code_offset, address, address, len(_CODE), len(_CODE), 0x1000)

    def section(name, kind, flags, addr, offset, size, link=0, info=0, align=1, entry=0):
        return struct.pack("<IIQQQQIIQQ", names.index(name) if name else 0, kind, flags, addr, offset, size, link, info, align, entry)
    sections = (section(b"", 0, 0, 0, 0, 0, align=0) + section(b".text", 1, 6, address, code_offset, len(_CODE), align=16)
                + section(b".symtab", 2, 0, 0, symbol_offset, len(symbols), 3, 1, 8, 24)
                + section(b".strtab", 3, 0, 0, string_offset, len(strings))
                + section(b".shstrtab", 3, 0, 0, name_offset, len(names)))
    data = (header + program).ljust(code_offset, b"\0") + _CODE + symbols + strings + names
    path.write_bytes(data.ljust(section_offset, b"\0") + sections)
    return path


def write_pe(path: Path) -> Path:
    """A minimal, valid 64-bit PE with one code section. It is only ever read."""
    dos = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 1_700_000_000, 0, 0, 240, 0x22)
    optional = struct.pack("<HBBIIIII", 0x20B, 14, 0, 0x200, 0, 0, 0x1000, 0x1000)
    optional += struct.pack("<QIIHHHHHHIIIIHH", 0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0x8160)
    optional += struct.pack("<QQQQII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16) + b"\0" * 128
    section = b".text\0\0\0" + struct.pack("<IIIIIIHHI", len(_CODE), 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    path.write_bytes((dos + coff + optional + section).ljust(0x200, b"\0") + _CODE.ljust(0x200, b"\0"))
    return path


# --------------------------------------------------------------------------- defensive evidence
AUTH_LOG = "\n".join(
    [f"Jan 10 03:00:{second:02d} lab sshd[100]: Failed password for root from 203.0.113.50 port 4{second:04d} ssh2" for second in range(6)]
    + ["Jan 10 03:01:00 lab sshd[101]: Accepted password for root from 203.0.113.50 port 50000 ssh2",
       "Jan 10 03:02:00 lab useradd[102]: new user: name=support, UID=0, GID=0, home=/root, shell=/bin/bash"]) + "\n"

WINDOWS_EVENTS = "\n".join(json.dumps(item) for item in (
    {"EventID": 1, "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
     "CommandLine": "powershell.exe -nop -enc VgBlAHIAaQBmAHkA"},
    {"EventID": 1, "Image": "C:\\Windows\\notepad.exe", "CommandLine": "notepad.exe notes.txt"},
    {"EventID": 1102, "Channel": "Security"})) + "\n"

CLOUDTRAIL = json.dumps({"Records": [
    {"eventName": "StopLogging", "eventSource": "cloudtrail.amazonaws.com", "eventTime": "2026-01-10T03:00:00Z",
     "sourceIPAddress": "203.0.113.50", "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/example"}},
    {"eventName": "DescribeInstances", "eventSource": "ec2.amazonaws.com", "eventTime": "2026-01-10T03:01:00Z",
     "sourceIPAddress": "203.0.113.51", "userIdentity": {"type": "AssumedRole", "arn": "arn:aws:sts::111122223333:role/example"}}]})

SSHD_CONFIG = "Port 22\nPermitRootLogin yes\nPasswordAuthentication no\n"
DOCKERFILE = "FROM alpine:latest\nRUN echo ok\nCMD [\"sh\"]\n"
STIX_FEED = json.dumps({"type": "bundle", "id": "bundle--6a1f7f5e-6f0e-4f3f-9a39-6a5a0b1c1d10", "objects": [
    {"type": "indicator", "spec_version": "2.1", "id": "indicator--6a1f7f5e-6f0e-4f3f-9a39-6a5a0b1c1d11", "name": "Verification address",
     "pattern_type": "stix", "pattern": "[ipv4-addr:value = '203.0.113.50']"}]})
MACRO_SOURCE = ('Attribute VB_Name = "Module1"\nSub AutoOpen()\n    Dim target As String\n'
                '    CreateObject("WScript.Shell").Run "notepad.exe"\nEnd Sub\n')


def write_certificate(path: Path) -> Path:
    """An expired, self-signed certificate. The private key is discarded."""
    from datetime import datetime, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "verification.example.test")])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(1000).not_valid_before(datetime(2020, 1, 1, tzinfo=timezone.utc))
                   .not_valid_after(datetime(2021, 1, 1, tzinfo=timezone.utc)).sign(key, hashes.SHA256()))
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return path


def write_memory_image(path: Path) -> Path:
    """A synthetic raw image holding a Linux kernel banner that Volatility can locate."""
    banner = b"Linux version 5.15.0-verification (builder@example) (gcc 11.4.0) #1 SMP Mon Jan 1 00:00:00 UTC 2024\n\0"
    path.write_bytes(b"\0" * 0x10000 + banner + b"\0" * 0x20000)
    return path
