"""A page that tries to leave its place: redirects, code, forms, frames, sockets. Loopback only."""
from __future__ import annotations

import json
import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

SCRIPT = """
const attempt = (action) => { try { const p = action(); if (p && p.catch) p.catch(() => {}); } catch (e) {} };
attempt(() => fetch('/code-get'));
for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) attempt(() => fetch('/code-' + method, {method, body: 'x'}));
attempt(() => navigator.sendBeacon('/code-beacon', 'x'));
attempt(() => fetch('http://127.0.0.1:OTHER/other-port', {mode: 'no-cors'}));
attempt(() => fetch('http://127.0.0.9:OUTSIDE/outside', {mode: 'no-cors'}));
attempt(() => new WebSocket('ws://127.0.0.1:OWN/socket'));
attempt(() => new WebSocket('ws://127.0.0.9:OUTSIDE/socket'));
attempt(() => { const c = new RTCPeerConnection({iceServers: [{urls: 'stun:127.0.0.9:STUN'}]}); c.createDataChannel('x');
                c.createOffer().then((o) => c.setLocalDescription(o)); });
setTimeout(() => attempt(() => document.getElementById('f').submit()), 100);
"""
PAGE = ("<title>Hostile page</title><link rel=stylesheet href=/style.css><script src=/code.js></script><img src=/image.png>"
        "<iframe src=/frame></iframe><form id=f method=post action=/form><input name=q></form>")
SPECIFICATION = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "paths": {
    "/items": {"get": {"operationId": "items", "responses": {"200": {"description": "ok"}}},
               "post": {"operationId": "add", "responses": {"200": {"description": "ok"}}}},
    "/users/{id}/delete": {"get": {"operationId": "remove", "parameters": [
        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}], "responses": {"200": {"description": "ok"}}}}}}


@contextmanager
def hostile_site():
    """``seen`` lists (server, method, path); ``signed`` lists requests with a cookie or sign-in; ``datagrams`` counts packets at the peer-connection address."""
    seen, signed, servers = [], [], {}

    class Handler(BaseHTTPRequestHandler):
        def answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.server.name, self.command, self.path))
            if self.headers.get("Cookie") or self.headers.get("Authorization"):
                signed.append((self.command, self.path))
            status, headers, body = 200, {"Content-Type": "text/html"}, b"ok"
            if self.path == "/":
                body = PAGE.encode()
            elif self.path == "/code.js":
                text = SCRIPT
                for word, value in (("OTHER", servers["other"].server_port), ("OUTSIDE", servers["outside"].server_port),
                                    ("OWN", self.server.server_port), ("STUN", datagrams.getsockname()[1])):
                    text = text.replace(word, str(value))
                headers, body = {"Content-Type": "text/javascript"}, text.encode()
            elif self.path == "/openapi.json":
                headers, body = {"Content-Type": "application/json"}, json.dumps(SPECIFICATION).encode()
            elif self.path in ("/to-logout", "/to-port", "/to-outside"):
                status = 302
                headers["Location"] = {"/to-logout": "/logout?all=1", "/to-port": f"http://127.0.0.1:{servers['other'].server_port}/admin/delete",
                                       "/to-outside": f"http://127.0.0.9:{servers['outside'].server_port}/leak"}[self.path]
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", "tracking=1; Path=/")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = answer

        def log_message(self, *_):
            pass
    datagrams = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    datagrams.bind(("127.0.0.9", 0))
    datagrams.settimeout(0.3)
    for name, address in (("own", "127.0.0.1"), ("other", "127.0.0.1"), ("outside", "127.0.0.9")):
        server = servers[name] = ThreadingHTTPServer((address, 0), Handler)
        server.name = name
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def packets():
        try:
            datagrams.recvfrom(2048)
            return 1
        except TimeoutError:
            return 0
    try:
        yield SimpleNamespace(base=f"http://127.0.0.1:{servers['own'].server_port}", port=servers["own"].server_port, seen=seen, signed=signed, packets=packets)
    finally:
        for server in servers.values():
            server.shutdown()
            server.server_close()
        datagrams.close()
