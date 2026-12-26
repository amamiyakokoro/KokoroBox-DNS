"""Short-lived CA and observable DoT/HTTP/1.1 DNS endpoints for loopback tests."""
import base64
from http.server import BaseHTTPRequestHandler
from pathlib import Path
import re
import socket
from socketserver import ThreadingTCPServer
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import parse_qsl, urlsplit

from loopback import HOST, frame, read_frame, reply


def make_identity(folder: Path, openssl: Path, name="resolver.test"):
    """Return the server context and a CA file under the caller's temporary folder."""
    if not openssl.is_absolute() or not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", name):
        raise ValueError("expected absolute OpenSSL path and simple test hostname")
    tmp = Path(tempfile.mkdtemp(prefix="tls-", dir=folder)).resolve()
    ca = tmp / "ca.pem"
    (tmp / "test.cnf").write_text(
        "[req]\ndistinguished_name=dn\n[dn]\n"
        "[root]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
        "[server]\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:{name}\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
    )

    def run(*args):
        subprocess.run([openssl, *args], cwd=tmp, stdin=subprocess.DEVNULL,
                       capture_output=True, timeout=15, check=True)

    req = ("req", "-config", "test.cnf", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256")
    run(*req, "-x509", "-days", "1", "-extensions", "root", "-subj", "/CN=Loopback test CA",
        "-keyout", "ca.key", "-out", "ca.pem")
    run(*req, "-subj", f"/CN={name}", "-keyout", "server.key", "-out", "server.csr")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-set_serial", "2", "-days", "1", "-sha256", "-extfile", "test.cnf",
        "-extensions", "server", "-out", "server.pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp / "server.pem", tmp / "server.key")
    for filename in ("ca.key", "server.key", "server.csr", "server.pem", "test.cnf"):
        (tmp / filename).unlink()
    return ctx, ca


class _DoH(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass  # Never log requests, including base64-encoded DNS questions.

    def send_error(self, code, *args, **kwargs):
        self.server.errors.append(f"DoH HTTP {code}")
        self.close_connection = True
        self.send_response_only(code)
        self.send_header("Connection", "close")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        try:
            url = urlsplit(self.path)
            if (url.scheme or url.netloc or url.fragment or url.path != "/dns-query"
                    or "Transfer-Encoding" in self.headers):
                raise ValueError
            if self.command == "POST":
                if url.query or self.headers.get_content_type() != "application/dns-message":
                    raise ValueError
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 65535:
                    raise ValueError
                packet = self.rfile.read(size)
                if len(packet) != size:
                    raise ValueError
            else:
                [(key, encoded)] = parse_qsl(url.query, strict_parsing=True, max_num_fields=1)
                if key != "dns":
                    raise ValueError
                packet = base64.b64decode(encoded + "=" * (-len(encoded) % 4),
                                          altchars=b"-_", validate=True)
            body = self.server.answer(packet, self.client_address, self.command)
        except ValueError:
            return self.send_error(400)
        self.send_response_only(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


class Upstream(ThreadingTCPServer):
    """Record accepted peers before TLS, SNI during TLS, and each decoded query."""
    def __init__(self, context, transport, ip):
        if transport not in ("dot", "doh"):
            raise ValueError("expected dot or doh")
        self.context, self.transport, self.ip = context, transport, ip
        self.peers, self.snis, self.requests, self.errors = [], [], [], []
        self._active = set()
        self._lock = threading.Lock()
        self._thread = None
        if transport == "doh":
            context.set_alpn_protocols(["http/1.1"])
        super().__init__((HOST, 0), _DoH)
        self.addr = self.server_address
        context.sni_callback = self._sni

    def _sni(self, tls, name, _ctx):
        self.snis.append((tls.getpeername(), name))

    def get_request(self):
        raw, peer = self.socket.accept()
        self.peers.append(peer)
        raw.settimeout(6)
        tls = self.context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
        with self._lock:
            self._active.add(tls)
        return tls, peer

    def close_request(self, request):
        with self._lock:
            self._active.discard(request)
        super().close_request(request)

    def finish_request(self, tls, peer):
        try:
            tls.do_handshake()
            if self.transport == "doh":
                super().finish_request(tls, peer)
            else:
                while True:
                    tls.sendall(frame(self.answer(read_frame(tls), peer, "dot")))
        except ssl.SSLError as exc:
            # A client rejecting our certificate can send an alert or close.
            reason = exc.reason or ""
            if not ("ALERT_" in reason and ("CERTIFICATE" in reason or "UNKNOWN_CA" in reason)
                    or isinstance(exc, ssl.SSLEOFError)):
                self.errors.append(reason or "TLS failure")
        except (EOFError, ConnectionError, TimeoutError):
            pass

    def handle_error(self, request, client_address):
        self.errors.append(f"unexpected {self.transport} handler failure")

    def answer(self, wire, peer, method):
        # Our own fixtures send a single IN A question with uncompressed labels.
        if len(wire) < 17 or wire[2] & 128 or wire[4:6] != b"\0\1":
            raise ValueError("invalid DNS request")
        labels, pos = [], 12
        while pos < len(wire) and 0 < wire[pos] <= 63:
            size = wire[pos]
            labels.append(wire[pos + 1:pos + 1 + size].decode("ascii"))
            pos += 1 + size
        if not labels or wire[pos:pos + 5] != b"\0\0\1\0\1":
            raise ValueError("expected A IN")
        self.requests.append((peer, ".".join(labels), method))
        return reply(wire, self.ip)

    def __enter__(self):
        self._thread = threading.Thread(target=self.serve_forever, args=(.03,))
        self._thread.start()
        return self

    def stop(self):
        if self._thread is not None:
            self.shutdown()
            self._thread.join()
            self._thread = None
        with self._lock:
            for conn in self._active:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        self.server_close()  # ThreadingTCPServer joins all request threads.
        self.context.sni_callback = None

    def __exit__(self, *args):
        self.stop()
