"""Loopback controls for the DNS fixtures. No MosDNS binary is used here."""
import argparse
from base64 import urlsafe_b64encode
import http.client
from pathlib import Path
import socket
import ssl
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from loopback import HOST, ROOT, frame, question, read_frame, reply
from socks_fixture import Relay
from tls_upstream import PipelineServer, Upstream, make_identity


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
                response = stream.read(10)
                assert len(response) == 10 and response[:4] == b"\x05\x00\x00\x01", response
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
    def test_srv_wire(self):
        from tls_upstream import _response
        req = question("_sip._tcp.example.test", 33)
        resp = _response(req, 33, 0, 60, [(10, 5, 5060, "proxy.test")])
        data = b"\x00\x0a\x00\x05\x13\xc4\x05proxy\x04test\x00"
        self.assertEqual(resp[len(req):], b"\xc0\x0c" + struct.pack("!HHIH",33,1,60,len(data)) + data)
        with self.assertRaises(ValueError):
            _response(req, 33, 0, 60, [(10, 5, 5060, "broken..test")])

    def test_cname_chain_owners_and_terminal_address(self):
        from tls_upstream import _response
        req = question("one.test")
        reply = _response(req, 1, 0, 30, ["192.0.2.8"], ["two.test","end.test"])
        two, end = b"\x03two\x04test\0", b"\x03end\x04test\0"
        self.assertEqual(reply[6:12], b"\0\3\0\0\0\0")
        self.assertEqual(reply[len(req):],
            b"\xc0\x0c" + struct.pack("!HHIH",5,1,30,len(two)) + two +
            two + struct.pack("!HHIH",5,1,30,len(end)) + end +
            end + struct.pack("!HHIH",1,1,30,4) + socket.inet_aton("192.0.2.8"))

    def test_isolation_rejects_routes_and_active_links(self):
        import trusted
        with patch.object(trusted.sys, "platform", "linux"), \
                patch.object(socket, "if_nameindex", return_value=[(1, "lo"), (2, "tunl0")]), \
                patch.object(Path, "read_text") as read:
            for lo, tunnel, routes, allowed in [
                ("0x9", "0x80", "Iface Destination\n", True),
                ("0x8", "0x80", "Iface Destination\n", False),
                ("0x9", "0x81", "Iface Destination\n", False),
                ("0x9", "0x80", "Iface Destination\ntunl0 00000000\n", False),
                ("0x9", "0x80", "", False),
            ]:
                read.side_effect = [lo, tunnel, routes]
                self.assertEqual(trusted.loopback_only(), allowed)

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

    def test_expiry_cycle_rejects_stale_answers_and_extra_lookups(self):
        import cache_load
        for count in (0, 1, 601):
            with self.assertRaises(ValueError):
                cache_load.expiry_cycles(None, None, count)
        for fault in ("none", "stale", "duplicate"):
            with self.subTest(fault=fault):
                upstream = SimpleNamespace(records={}, questions=[])
                cached = {}

                def answer(port, tcp, name, kind):
                    key = name, kind
                    code, ttl, values = upstream.records[key]
                    if not code:
                        upstream.questions.append(key)
                        if fault != "stale" or key not in cached:
                            cached[key] = (kind, min(ttl, 2), cache_load.ip_address(values[0]).packed)
                    elif fault == "duplicate":
                        upstream.questions.append(key)
                    return [cached[key]]

                with patch.object(cache_load, "answers", answer), patch.object(cache_load.time, "sleep"):
                    if fault == "none":
                        cache_load.expiry_cycles(None, upstream, 2)
                        self.assertEqual(len(upstream.questions), 8)
                    else:
                        with self.assertRaises(AssertionError):
                            cache_load.expiry_cycles(None, upstream, 2)

    def test_dot_pipeline_reverse_pair(self):
        for proxied in (False, True):
            with self.subTest(proxied=proxied), PipelineServer(self.ctx) as server, Relay(server.addr) as relay:
                with connect(relay.addr if proxied else None,server.addr) as sock, self.trusted.wrap_socket(
                        sock,server_hostname="resolver.test") as tls:
                    first = question("one.pipe.test")
                    second = b"\x12\x34" + question("two.pipe.test")[2:]
                    tls.sendall(frame(first) + frame(second))
                    self.assertEqual(read_frame(tls),reply(second,"192.0.2.22"))
                    self.assertEqual(read_frame(tls),reply(first,"192.0.2.11"))
                self.assertTrue(server.closed_by_peer.wait(2))
                self.assertEqual(len(server.peers),1)
                self.assertEqual(server.snis,[(server.peers[0],"resolver.test")])
                self.assertEqual(relay.peers,server.peers if proxied else [])
                self.assertEqual(server.errors + relay.errors,[])

    def test_dot(self):
        self.check_route("dot", False)

    def test_dot_socks(self):
        self.check_route("dot", True)

    def test_doh(self):
        self.check_route("doh", False)

    def test_doh_socks(self):
        self.check_route("doh", True)

    def check_records(self, transport):
        records = {
            ("dual.test", 1): (0, 11, ["192.0.2.1", "198.51.100.9"]),
            ("dual.test", 28): (0, 23, ["2001:db8::1", "2001:db8:1::1"]),
            ("missing.test", 1): (3, 31, []),
            ("empty.test", 28): (0, 47, []),
        }
        methods = ["dot"] if transport == "dot" else ["GET", "POST"]
        with Upstream(self.ctx, transport, "192.0.2.17") as server:
            server.records.update(records)
            with connect(None, server.addr) as sock, self.trusted.wrap_socket(
                    sock, server_hostname="resolver.test") as tls:
                for method in methods:
                    for (name, kind), (rcode, ttl, ips) in records.items():
                        request = question(name, kind)
                        wire = send(tls, method, request)
                        self.assertEqual(wire[:2], request[:2])
                        self.assertEqual(struct.unpack_from("!5H", wire, 2),
                                         (0x8180 | rcode, 1, len(ips), int(not ips), 0))
                        pos = len(request)
                        self.assertEqual(wire[12:pos], request[12:])
                        for ip in ips:
                            packed = socket.inet_pton(socket.AF_INET if kind == 1 else socket.AF_INET6, ip)
                            self.assertEqual(struct.unpack_from("!HHHIH", wire, pos),
                                             (0xC00C, kind, 1, ttl, len(packed)))
                            pos += 12
                            self.assertEqual(wire[pos:pos + len(packed)], packed)
                            pos += len(packed)
                        if not ips:
                            owner, rrtype, cls, expiry, size = struct.unpack_from("!HHHIH", wire, pos)
                            self.assertEqual((rrtype, cls, expiry), (6, 1, ttl))
                            self.assertEqual(wire[owner & 0x3fff:len(request) - 4], b"\x04test\0")
                            pos += 12 + size
                            self.assertEqual(int.from_bytes(wire[pos - 4:pos], "big"), ttl)
                        self.assertEqual(pos, len(wire))
        self.assertEqual(server.questions, list(records) * len(methods))
        self.assertEqual([(n, m) for _, n, m in server.requests],
                         [(name, method) for method in methods for name, _ in records])
        self.assertFalse(server.errors)

    def test_dot_records(self):
        self.check_records("dot")

    def test_doh_records(self):
        self.check_records("doh")

    def test_relay_tracks_independent_pinned_peers(self):
        with self.assertRaises(ValueError):
            Relay((HOST, 853), secondary=("192.0.2.1", 443))
        with Upstream(self.ctx, "doh", "192.0.2.11") as a, \
                Upstream(self.ctx, "doh", "192.0.2.12") as b, \
                Relay(a.addr, secondary=b.addr) as relay:
            for server in (b, a, b):
                with connect(relay.addr, server.addr) as s, self.trusted.wrap_socket(
                        s, server_hostname="resolver.test") as tls:
                    request = question("control.test")
                    self.assertEqual(send(tls, "GET", request), reply(request, server.ip))
            self.assertEqual(relay.by_target, {a.addr: a.peers, b.addr: b.peers})
            self.assertEqual([len(a.peers), len(b.peers)], [1, 2])

    def test_relay_never_dials_a_client_selected_target(self):
        with self.assertRaises(ValueError):
            Relay(("192.0.2.1", 853))
        with socket.socket() as target:
            target.bind((HOST, 0))
            target.listen()
            with Relay(target.getsockname()) as relay:
                with self.assertRaises(AssertionError) as denied:
                    connect(relay.addr, (HOST, 1))
                self.assertEqual(denied.exception.args[0][:4], b"\x05\x02\x00\x01")
            self.assertEqual(relay.targets, [(HOST, 1)])
            self.assertFalse(relay.peers)
            self.assertEqual(relay.errors, ["ValueError: expected only the pinned numeric IPv4 destination"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", required=True, type=Path)
    args = parser.parse_args()
    if not __debug__ or not args.openssl.is_absolute():
        parser.error("enable assertions and provide an absolute OpenSSL path")
    unittest.main(argv=[__file__], verbosity=2)
