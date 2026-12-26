"""Readiness against private loopback fixtures. No system resolver or DNS service."""
import json
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import unittest

from loopback import CLI, HOST, ROOT, frame, question, read_frame


class Readiness(unittest.TestCase):
    def setUp(self):
        self.tcp = socket.socket()
        self.addCleanup(self.tcp.close)
        self.tcp.settimeout(3)
        self.tcp.bind((HOST, 0))  # Reserve TCP but do not listen until the test allows it.
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(self.udp.close)
        self.udp.settimeout(3)
        self.udp.bind(self.tcp.getsockname())
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(tmp.cleanup)
        self.policy = Path(tmp.name) / "policy.json"
        data = json.loads((ROOT / "examples/policy.json").read_bytes())
        data["listen_port"] = self.tcp.getsockname()[1]
        self.policy.write_text(json.dumps(data))

    def start(self, *options):
        proc = subprocess.Popen([CLI, "doctor", self.policy, *options],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def stop():
            if proc.poll() is None:
                proc.kill()
            proc.communicate()

        self.addCleanup(stop)
        return proc

    def response(self, query, kind):
        self.assertEqual(query[2:], question("localhost", kind)[2:])
        ip = socket.inet_pton(socket.AF_INET6, "::1") if kind == 28 else socket.inet_aton(HOST)
        return (query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + query[12:]
                + struct.pack("!HHHIH", 0xc00c, kind, 1, 30, len(ip)) + ip)

    def udp_pair(self):
        for kind in (1, 28):
            query, peer = self.udp.recvfrom(512)
            self.udp.sendto(self.response(query, kind), peer)

    def test_tcp_refusal_restarts_all_four_checks(self):
        proc = self.start("--wait", "5")
        self.udp_pair()
        # A second UDP question proves the initial TCP refusal was retried.
        query, peer = self.udp.recvfrom(512)
        self.tcp.listen()
        self.udp.sendto(self.response(query, 1), peer)
        query, peer = self.udp.recvfrom(512)
        self.udp.sendto(self.response(query, 28), peer)
        for kind in (1, 28):
            with self.tcp.accept()[0] as conn:
                conn.settimeout(2)
                conn.sendall(frame(self.response(read_frame(conn), kind)))
        out, err = proc.communicate(timeout=2)
        self.assertEqual((proc.returncode, err), (0, b""))
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertEqual([(r["transport"], r["qtype"]) for r in report["checks"]],
                         [(t, q) for t in ("udp", "tcp") for q in ("A", "AAAA")])

    def test_wrong_answer_fails_without_waiting_for_another_listener(self):
        proc = self.start("--wait", "60")
        query, peer = self.udp.recvfrom(512)
        self.udp.sendto(self.response(query, 1)[:-1] + b"\x02", peer)
        out, err = proc.communicate(timeout=2)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(out, b"")
        self.assertIn(b"invalid reply", err)

    def test_default_does_not_retry(self):
        proc = self.start()
        self.udp_pair()
        # A bound but non-listening port may refuse immediately or time out.
        out, err = proc.communicate(timeout=4)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(out, b"")
        self.assertIn(b"tcp localhost A", err)
        self.udp.setblocking(False)
        with self.assertRaises(BlockingIOError):
            self.udp.recvfrom(512)

    def test_tcp_frame_uses_remaining_budget(self):
        self.tcp.listen()
        proc = self.start("--wait", "1")
        self.udp_pair()
        with self.tcp.accept()[0] as conn:
            conn.settimeout(2)
            start = time.monotonic()
            reply = self.response(read_frame(conn), 1)
            time.sleep(.4)
            conn.sendall(frame(reply)[:3])  # Leave the TCP response incomplete.
            out, err = proc.communicate(timeout=1.5)
            self.assertLess(time.monotonic() - start, 1.85)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(out, b"")
        self.assertIn(b"DNS readiness timeout", err)

    def test_invalid_wait_is_rejected_before_probing(self):
        for value in ("0", "61", "-1", "+1", "1.5", "", "18446744073709551616"):
            proc = self.start("--wait", value)
            out, err = proc.communicate(timeout=2)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(out, b"")
            self.assertIn(b"--wait expects", err)
        self.udp.setblocking(False)
        with self.assertRaises(BlockingIOError):
            self.udp.recvfrom(512)


if __name__ == "__main__":
    unittest.main()
