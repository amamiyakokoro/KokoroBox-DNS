"""Offline privacy and window checks using synthetic log lines only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/query_metrics.py"


def entry(uid, kind=1, code=0, *, block=False):
    tag = "kbox_block" if block else "kbox_query"
    name = "redirect.private.example" if block else "private.example"
    fields = dict(uqid=uid, qname=name, qtype=kind, client="192.0.2.85", error="private error")
    if code is not None:
        fields["rcode"] = code
    return f"2026-01-01T01:02:03\tINFO\ttest\t{tag}\t{json.dumps(fields)}\n".encode()


class QueryMetrics(unittest.TestCase):
    def setUp(self):
        (ROOT / "target").mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(tmp.cleanup)
        self.log = Path(tmp.name) / "private.log"

    def cli(self, code, *args):
        result = subprocess.run([sys.executable, "-B", TOOL, *args], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stderr, b"")
        data = json.loads(result.stdout)
        if code == 2:
            self.assertEqual(data, {"error": "invalid_input"})
        return data

    def test_aggregate_allowlist_and_block_pairing(self):
        self.log.write_bytes(entry(1, 1, 3, block=True) + entry(1, 1, 3) + entry(2, 28, 2)
                             + entry(3, 12, 5) + entry(4, 65) + entry(5, 65432, 4095)
                             + entry(6, 1, None))
        self.assertEqual(self.cli(0, self.log), {
            "status": "ok", "window_full": False, "total": 6, "blocked": 1, "failed": 2,
            "cache": {"hit":0, "miss":0, "bypass":0, "unknown":6},
            "qtype": {"A": 2, "AAAA": 1, "PTR": 1, "HTTPS": 1, "other": 1},
            "rcode": {"NOERROR": 1, "SERVFAIL": 1, "NXDOMAIN": 1, "REFUSED": 1,
                      "unknown": 1, "other": 1},
        })

    def test_cache_pairing_and_window(self):
        def mark(uid, kind):
            return entry(uid).replace(b"kbox_query", b"kbox_cache_"+kind)
        self.log.write_bytes(mark(0,b"hit")+entry(0)+entry(10)*496
                             +mark(1,b"hit")+entry(1)+mark(2,b"miss")+entry(2,code=2)
                             +mark(3,b"bypass")+entry(3)+mark(4,b"hit")+mark(4,b"miss")+entry(4))
        stats = self.cli(0,self.log)
        self.assertEqual(stats["cache"],dict(hit=1,miss=1,bypass=1,unknown=497))
        self.assertNotIn("private",json.dumps(stats))

    def test_empty_malformed_and_mixed(self):
        bad = (b"private error\n\xff\n" + entry(1, block=True)
               + entry(2).replace(b'"uqid": 2', b'"uqid": "private"')
               + entry(3).replace(b"INFO", b"WARN") + entry(4)[:-5] + b"\n")
        for content, status in [(b"", "empty"), (bad, "no_queries")]:
            self.log.write_bytes(content)
            result = self.cli(1, self.log)
            self.assertEqual((result["status"], result["total"]), (status, 0))
            self.assertNotIn("private", json.dumps(result))
        self.log.write_bytes(bad + entry(5))
        self.assertEqual(self.cli(0, self.log)["total"], 1)

    def test_window_limits(self):
        for content, count, full in [
            (entry(1, 1, 2) + entry(2) * 500, 500, True),
            (entry(1, 1, 2) + b"x" * (512 * 1024) + b"\n" + entry(2), 1, True),
            (entry(2) * 499, 499, False),
        ]:
            self.log.write_bytes(content)
            result = self.cli(0, self.log)
            self.assertEqual((result["total"], result["failed"], result["window_full"]),
                             (count, 0, full))

    def test_input_errors_do_not_include_paths(self):
        self.cli(2)
        self.cli(2, self.log, "private")
        self.cli(2, self.log)
        self.cli(2, self.log.parent)
        self.log.write_bytes(entry(1))
        link = self.log.with_suffix(".link")
        link.symlink_to(self.log)
        self.cli(2, link)
        fifo = self.log.with_suffix(".fifo")
        os.mkfifo(fifo)
        self.cli(2, fifo)


if __name__ == "__main__":
    unittest.main()
