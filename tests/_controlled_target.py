"""Small services on this computer whose weaknesses are known, as targets for the real Nmap. They hold no data and end with the test."""
from __future__ import annotations

import socket
import ssl
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The 1024-bit group 2 of RFC 2409. It is public, and today it is too small.
_SMALL_PRIME = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
                   "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)


class _Page(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


class _TracingPage(_Page):
    def do_TRACE(self):
        request = (self.requestline + "\r\n" + str(self.headers)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "message/http")
        self.send_header("Content-Length", str(len(request)))
        self.end_headers()
        self.wfile.write(request)


def _certificate(folder):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import dh, rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "controlled.test")])
    now = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2)).sign(key, hashes.SHA256()))
    (folder / "server.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) + certificate.public_bytes(serialization.Encoding.PEM))
    (folder / "small.pem").write_bytes(dh.DHParameterNumbers(_SMALL_PRIME, 2).parameters().parameter_bytes(serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3))
    return folder / "server.pem", folder / "small.pem"


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    context = None

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(5)
        # The handshake happens in the thread of the connection, so a silent client does not block the others.
        return (self.context.wrap_socket(request, server_side=True, do_handshake_on_connect=False) if self.context else request), address

    def handle_error(self, request, client_address):
        pass  # Nmap ends many connections early


@contextmanager
def controlled_target(folder, *, weak: bool):
    """Two ports on 127.0.0.1: web and web with TLS. The weak ones repeat TRACE requests and use a Diffie-Hellman group of 1024 bits."""
    chain, small = _certificate(folder)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain)
    if weak:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:@SECLEVEL=0")
        context.load_dh_params(str(small))
    else:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE+AESGCM")
    plain = _Server(("127.0.0.1", 0), _TracingPage if weak else _Page)
    encrypted = _Server(("127.0.0.1", 0), _Page)
    encrypted.context = context
    servers = (plain, encrypted)
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield tuple(server.server_address[1] for server in servers)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


@contextmanager
def silent_service():
    """A port that accepts connections and never answers, so version detection has to wait."""
    listener, kept, ended = socket.create_server(("127.0.0.1", 0), backlog=64), [], threading.Event()

    def accept():
        while not ended.is_set():
            try:
                kept.append(listener.accept()[0])
            except OSError:
                return
    threading.Thread(target=accept, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        ended.set()
        listener.close()
        for item in kept:
            item.close()
