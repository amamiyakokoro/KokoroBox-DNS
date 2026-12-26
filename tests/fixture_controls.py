"""Loopback controls for the DNS fixtures. No MosDNS binary is used here."""
import argparse
from base64 import urlsafe_b64encode
import http.client
from pathlib import Path
import socket
import ssl
import tempfile
import unittest

from loopback import HOST, ROOT, frame, question, read_frame, reply
from socks_fixture import Relay
from tls_upstream import Upstream, make_identity


def connect(proxy, target):
    sock = socket.socket()
    try:
        sock.settimeout(4)
        sock.connect(proxy or target)
        if proxy:
            sock.sendall(b"\x05\x01\x00")
            with sock.makefile("rb") as stream:
                assert stream.read(2) == b"\x05\x00"
                sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST)
                             + target[1].to_bytes(2, "big"))
                assert stream.read(10)[:4] == b"\x05\x00\x00\x01"
        return sock
    except BaseException:
        sock.close()
        raise


def send(tls, method, packet):
    if method == "dot":
        tls.sendall(frame(packet))
        return read_frame(tls)
    path, body = b"/dns-query", packet
    if method == "GET":
        path += b"?dns=" + urlsafe_b64encode(packet).rstrip(b"=")
        body = b""
    tls.sendall(method.encode() + b" " + path + b" HTTP/1.1\r\nHost: resolver.test\r\n"
                b"Content-Type: application/dns-message\r\nContent-Length: "
                + str(len(body)).encode() + b"\r\n\r\n" + body)
    with http.client.HTTPResponse(tls) as response:
        response.begin()
        assert response.status == 200 and response.getheader("Content-Type") == "application/dns-message"
        return response.read()


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory(dir=ROOT / "target")
        cls.addClassCleanup(directory.cleanup)
        cls.ctx, ca = make_identity(Path(directory.name), args.openssl)
        cls.trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        cls.trusted.load_verify_locations(cafile=str(ca))
        cls.unknown = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    def check_route(self, transport, proxied):
        ip = "192.0.2.17"
        with Upstream(self.ctx, transport, ip) as server, Relay(server.addr) as relay:
            proxy = relay.addr if proxied else None
            with connect(proxy, server.addr) as s, self.trusted.wrap_socket(
                    s, server_hostname="resolver.test") as tls:
                methods = ["dot", "dot"] if transport == "dot" else ["GET", "POST"]
                for method in methods:
                    request = question("control.test")
                    self.assertEqual(send(tls, method, request), reply(request, ip))
            for ctx, name in [(self.trusted, "wrong.test"), (self.unknown, "resolver.test")]:
                with connect(proxy, server.addr) as s, self.assertRaises(ssl.SSLCertVerificationError):
                    ctx.wrap_socket(s, server_hostname=name)
            relay.stop()
            if proxied:
                with self.assertRaises(ConnectionRefusedError):
                    connect(proxy, server.addr)
        self.assertEqual([m for _, _, m in server.requests], methods)
        self.assertEqual([name for _, name in server.snis], ["resolver.test", "wrong.test", "resolver.test"])
        self.assertEqual(relay.targets, [server.addr] * (3 if proxied else 0))
        if proxied:
            self.assertEqual(server.peers, relay.peers)
        self.assertEqual(server.errors + relay.errors, [])

    def test_dot(self):
        self.check_route("dot", False)

    def test_dot_socks(self):
        self.check_route("dot", True)

    def test_doh(self):
        self.check_route("doh", False)

    def test_doh_socks(self):
        self.check_route("doh", True)

    def test_relay_never_dials_a_client_selected_target(self):
        with self.assertRaises(ValueError):
            Relay(("192.0.2.1", 853))
        with socket.socket() as target:
            target.bind((HOST, 0))
            target.listen()
            with Relay(target.getsockname()) as relay:
                with self.assertRaises(AssertionError):
                    connect(relay.addr, (HOST, 1))
            self.assertEqual(relay.targets, [(HOST, 1)])
            self.assertFalse(relay.peers)
            self.assertTrue(relay.errors)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", required=True, type=Path)
    args = parser.parse_args()
    if not __debug__ or not args.openssl.is_absolute():
        parser.error("enable assertions and provide an absolute OpenSSL path")
    unittest.main(argv=[__file__], verbosity=2)
