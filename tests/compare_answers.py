"""Offline CLI tests with synthetic DNS answers only."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "compare_answers.py"


def sample(*rows):
    return dict(host_id="hidden-site", rows=list(rows))


def row(case="c1", **changes):
    result = dict(case_id=case, transport="udp", qtype="A", rcode=0,
                  answers=[rr("A", "192.0.2.1")], route="hidden-local")
    return {**result, **changes}


def rr(kind, value, ttl=30):
    return dict(type=kind, value=value, ttl=ttl)


class OfflineComparison(unittest.TestCase):
    def setUp(self):
        (ROOT / "target").mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(tmp.cleanup)
        self.old = Path(tmp.name) / "private-base.json"
        self.new = Path(tmp.name) / "private-next.json"

    def cli(self, code, *args):
        result = subprocess.run([sys.executable, "-B", TOOL, *args], capture_output=True,
                                timeout=5, check=False)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stderr, b"")
        if code == 2:
            self.assertEqual(json.loads(result.stdout), {"error": "invalid_input"})
        return json.loads(result.stdout)

    def compare(self, old, new, code):
        for path, data in ((self.old, old), (self.new, new)):
            path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
        return self.cli(code, self.old, self.new)

    def test_normalization_order_ttl_and_unknown_routes(self):
        a = row()
        ptr = row(qtype="PTR", answers=[rr("PTR", "Private.Test.")])
        del ptr["route"]
        alias = row(qtype="CNAME", answers=[rr("CNAME", "Edge.Test.")])
        v6 = row(qtype="AAAA", transport="tcp",
                 answers=[rr("CNAME", "CDN.Test."), rr("AAAA", "2001:0DB8:0:0:0:0:0:1")])
        old = sample(a, ptr, alias, v6)
        a2 = {**a, "answers": [rr("A", "192.0.2.1", 0)]}
        del a2["route"]
        new = sample({**v6, "answers": [rr("AAAA", "2001:db8::1", 2), rr("CNAME", "cdn.test")]},
                     {**alias, "answers": [rr("CNAME", "edge.test")]}, a2,
                     {**ptr, "answers": [rr("PTR", "private.test", 1)]})
        self.assertEqual(self.compare(old, new, 0),
                         dict(compared=4, missing=0, extra=0, different=0, route_checked=2,
                              route_unchecked=2, differences=[]))

    def test_diff_redacts_answers_hosts_routes_and_paths(self):
        old = sample(row("a", answers=[rr("CNAME", "secret.test"), rr("A", "192.0.2.1")]),
                     row("b"), row("c"), row("d", qtype="PTR", answers=[rr("PTR", "secret.test")]),
                     row("e", answers=[], rcode=3))
        new = sample(row("a", route="private-remote",
                         answers=[rr("CNAME", "secret.test.", 31), rr("A", "192.0.2.2")]),
                     row("b", answers=[rr("A", "192.0.2.1", 31)]), row("c", transport="tcp"),
                     row("d", qtype="PTR", answers=[rr("CNAME", "secret.test")]),
                     row("e", answers=[], rcode=2))
        self.assertEqual(self.compare(old, new, 1), dict(
            compared=4, missing=1, extra=1, different=6, route_checked=4, route_unchecked=0,
            differences=[
                dict(case_id="a", transport="udp", qtype="A", fields=["answers", "ttl", "route"]),
                dict(case_id="b", transport="udp", qtype="A", fields=["ttl"]),
                dict(case_id="c", transport="tcp", qtype="A", fields=["extra"]),
                dict(case_id="c", transport="udp", qtype="A", fields=["missing"]),
                dict(case_id="d", transport="udp", qtype="PTR", fields=["answers"]),
                dict(case_id="e", transport="udp", qtype="A", fields=["rcode"]),
            ]))

    def test_migration_requires_route_and_regular_files(self):
        unknown = row()
        del unknown["route"]
        self.compare(sample(row()), sample(unknown), 0)
        report = self.cli(1, "--require-route", self.old, self.new)
        self.assertEqual(report["route_unchecked"], 1)
        self.assertEqual(report["differences"][0]["fields"], ["route_unknown"])
        self.cli(0, "--require-route", self.old, self.old)
        self.new.unlink()
        self.new.symlink_to(self.old)
        self.cli(2, self.new, self.old)
        self.new.unlink()
        with self.new.open("wb") as large:
            large.truncate(16 * 1024 * 1024 + 1)
        self.cli(2, self.new, self.old)

    def test_matching_placeholders_are_not_route_evidence(self):
        missing = row("missing")
        del missing["route"]
        same = sample(missing, *(row(label, route=label) for label in
                                ("UNKNOWN", "route_unknown", "unobserved", "Unchecked")))
        summary = self.compare(same, same, 0)
        self.assertEqual((summary["route_checked"], summary["route_unchecked"]), (0, 5))
        report = self.cli(1, "--require-route", self.old, self.new)
        self.assertEqual(report["different"], 5)
        self.assertTrue(all(d["fields"] == ["route_unknown"] for d in report["differences"]))
        self.compare(sample(row(route="unknown")), sample(row()), 0)
        self.assertEqual(self.cli(1, "--require-route", self.old, self.new)
                         ["differences"][0]["fields"], ["route_unknown"])

    def test_invalid_documents_and_keys(self):
        valid = sample(row())
        nested = json.dumps(valid).replace('"ttl": 30', '"ttl": 30, "ttl": 10').encode()
        for data in [
            b"", b"\xff", b'{"host_id":', nested, b"[]", sample(), sample(row(), row()),
            {**valid, "host_id": "other-site"}, {**valid, "rows": None},
            {**valid, "host_id": "private.test"}, {**valid, "extra": 1},
            sample(row("secret.test")), sample(row("192.0.2.1")), sample(row("x\n")),
            sample(row(route=None)), sample(row(route="")), sample(row(name="private.test")),
            sample(row(qtype="TXT")), sample(row(transport="https")), sample(row(rcode=False)),
            sample(row(rcode=4096)), sample(row(rcode=-1)), sample(row(answers=None)),
            sample({k: v for k, v in row().items() if k != "answers"}),
        ]:
            with self.subTest(data=data):
                self.compare(valid, data, 2)
        self.compare(b"{}", valid, 2)
        self.old.unlink()
        self.cli(2, self.old, self.new)
        self.cli(2, self.new)

    def test_invalid_records(self):
        for records in [
            [None], [{}], [dict(rr("A", "192.0.2.1"), name="x.test")],
            [rr("A", "::1")], [rr("AAAA", "192.0.2.1")], [rr("AAAA", "fe80::1%lo")],
            [rr("PTR", "bad..test")], [rr("CNAME", "")], [rr("NS", "ns.test")],
            [rr("A", 1)], [rr("PTR", "x" * 64 + ".test")], [rr("PTR", "x.test\n")],
            [rr("AAAA", "2001:db8::1"), rr("AAAA", "2001:0DB8::1", 20)],
            [rr("CNAME", "X.test."), rr("CNAME", "x.test")],
            *([rr("A", "192.0.2.1", x)] for x in (-1, True, 1.5, 2**31)),
        ]:
            with self.subTest(records=records):
                self.compare(sample(row()), sample(row(answers=records)), 2)


if __name__ == "__main__":
    unittest.main()
