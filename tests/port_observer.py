"""No host state required."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from port_observer import address, collect


def row(src, dst, port=2053, proto="udp", reply=None, mapped_port=None):
    return (f"ipv4 2 {proto} 17 15 src={src} dst={dst} sport=41200 dport={port} "
            f"src={reply or dst} dst={src} sport={mapped_port or port} dport=41200 use=1")


class Inventory(unittest.TestCase):
    def test_local_and_external(self):
        local = "192.0.2.5"
        rows = [row("127.0.0.1", "127.0.0.1"), row("::1", "::1", proto="tcp"),
                row(local, local), row("192.0.2.7", local), row("192.0.2.7", local)]
        counts, sources = collect(rows, {address(local)}, 2053)
        self.assertEqual(counts, dict(udp_loopback=1, tcp_loopback=1, udp_same_host=1, udp_external=2))
        self.assertEqual(len(sources), 4)

    def test_translated_not_forwarded(self):
        local = "192.0.2.5"
        rows = [row("192.0.2.6", local, 53, reply=local, mapped_port=2053),
                row("192.0.2.7", local, reply="198.51.100.2"),
                row(local, "198.51.100.4"), row(local, local, mapped_port=15353)]
        counts, _ = collect(rows, {address(local)}, 2053)
        self.assertEqual(counts, dict(udp_external=1))

    def test_missing_and_mapped(self):
        counts, _ = collect(["ip udp dport=2053 use=1", row("::ffff:127.0.0.1", "::1")], set(), 2053)
        self.assertEqual(counts, dict(incomplete=1, udp_loopback=1))


if __name__ == "__main__":
    unittest.main()
