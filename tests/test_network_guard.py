"""The built-in network guard blocks external traffic and keeps loopback working."""
from __future__ import annotations

import multiprocessing
import os
import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import _network_guard

pytestmark = pytest.mark.expects_blocked_network


def test_guard_is_installed_without_external_plugins():
    assert _network_guard.installed()


@pytest.mark.parametrize("address", [("203.0.113.10", 80), ("2001:db8::1", 443), ("example.com", 80)])
def test_external_tcp_connect_is_blocked(address):
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        pytest.skip("IPv6 sockets are not supported on this host")
    with sock:
        sock.settimeout(0.2)
        with pytest.raises(_network_guard.ExternalNetworkBlocked):
            sock.connect(address)
    assert _network_guard.attempts()


def test_external_connect_ex_and_create_connection_are_blocked():
    with socket.socket() as sock:
        with pytest.raises(_network_guard.ExternalNetworkBlocked):
            sock.connect_ex(("198.51.100.7", 443))
    with pytest.raises(_network_guard.ExternalNetworkBlocked):
        socket.create_connection(("example.org", 443), timeout=0.2)


def test_external_udp_send_and_dns_resolution_are_blocked():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        with pytest.raises(_network_guard.ExternalNetworkBlocked):
            sock.sendto(b"\x00", ("192.0.2.53", 53))
    for resolver in (lambda: socket.getaddrinfo("example.net", 443),
                     lambda: socket.gethostbyname("example.net"),
                     lambda: socket.gethostbyname_ex("example.net"),
                     lambda: socket.gethostbyaddr("192.0.2.1")):
        with pytest.raises(_network_guard.ExternalNetworkBlocked):
            resolver()


@pytest.mark.parametrize("target", ["192.0.2.0/24", "203.0.113.9", "2001:db8::1", "scanme.example.org"])
def test_nmap_cannot_be_started_against_an_external_target(target):
    _network_guard.clear_attempts()
    with pytest.raises(_network_guard.ExternalNetworkBlocked):
        subprocess.Popen(["nmap", "-oX", "-", target, "-sT", "-p", "80,443"])
    assert any(target in item for item in _network_guard.attempts())


def test_nmap_on_loopback_and_other_programs_are_not_refused():
    _network_guard.clear_attempts()
    for command in (["nmap", "-oX", "-", "127.0.0.1", "-p", "80"], ["/usr/bin/nmap", "-V"], ["echo", "192.0.2.1"], "nmap --top-ports 100 localhost"):
        _network_guard._check_command(command)
    assert _network_guard.attempts() == ()


def test_swallowed_attempts_are_still_recorded():
    _network_guard.clear_attempts()
    try:
        socket.create_connection(("192.0.2.20", 80), timeout=0.1)
    except OSError:
        pass  # what a scanner's broad exception handler would do
    assert any("192.0.2.20" in item for item in _network_guard.attempts())


def test_loopback_http_server_and_unix_sockets_remain_available():
    _network_guard.clear_attempts()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        for host in ("127.0.0.1", "localhost"):
            with socket.create_connection((host, port), timeout=2) as sock:
                sock.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                assert b"200" in sock.recv(64)
    finally:
        server.shutdown()
        server.server_close()
    left, right = socket.socketpair()
    with left, right:
        left.sendall(b"x")
        assert right.recv(1) == b"x"
    assert _network_guard.attempts() == ()


def _child_attempt(queue):
    try:
        socket.create_connection(("203.0.113.99", 80), timeout=0.2)
        queue.put("connected")
    except _network_guard.ExternalNetworkBlocked:
        queue.put("blocked")
    except OSError as exc:
        queue.put(f"other:{type(exc).__name__}")


@pytest.mark.skipif(not hasattr(os, "fork"), reason="fork start method is POSIX-only")
def test_guard_is_inherited_by_forked_scanner_processes():
    context = multiprocessing.get_context("fork")
    queue = context.Queue()
    process = context.Process(target=_child_attempt, args=(queue,))
    process.start()
    process.join(10)
    assert queue.get(timeout=5) == "blocked"
