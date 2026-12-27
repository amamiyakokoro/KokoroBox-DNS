"""Synthetic offline regression for the diagnose series CLI."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "diagnose_series.py"


def plan(n=1, **options):
    return dict(rounds=n, queries={"q1": {"A": "address", "AAAA": "nodata"}}, **options)


def sample(number=1, alias="q1", us=10):
    def family(kind, reply):
        return dict(qtype=kind, comparison="same", udp=dict(reply, elapsed_us=us),
                    tcp=dict(reply, elapsed_us=us+1))
    v4 = family(1, dict(status="NOERROR", rcode=0, answer_count=1, addresses=1, min_ttl=60, soa_ttl=None))
    v6 = family(28, dict(status="NODATA", rcode=0, answer_count=0, addresses=0, min_ttl=None, soa_ttl=0))
    return dict(query_id=alias, round=number, report=dict(mode="live", listen_port=42553, families=[v4, v6]))


def a(row):
    return row["report"]["families"][0]


class Series(unittest.TestCase):
    def run_cli(self, policy, samples, code):
        (ROOT / "target").mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as temp:
            paths = [Path(temp) / name for name in ("plan.json", "private.test")]
            for path, data in zip(paths, (policy, samples)):
                path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
            run = subprocess.run([sys.executable, "-B", TOOL, *paths], timeout=5, capture_output=True)
        self.assertEqual(run.returncode, code, (run.stdout, run.stderr))
        self.assertEqual(run.stderr, b"")
        self.assertNotIn(b"private.test", run.stdout)
        self.assertNotIn(b"42553", run.stdout)
        result = json.loads(run.stdout)
        if code == 2:
            self.assertEqual(result, {"error": "invalid_input"})
            return
        self.assertEqual(result["passed"], code == 0)
        return {(g["query_id"], g["qtype"], g["transport"]): g for g in result["groups"]}

    def test_interleaved_cases_families_and_transports(self):
        spec = plan(20, max_p95_us=120, max_us=121)
        spec["queries"]["other"] = spec["queries"]["q1"]
        rows = []
        for i in range(20, 0, -1):
            row = sample(i, us=i)
            a(row)["tcp"]["elapsed_us"] = 121 if i == 20 else i + 80
            row["report"]["families"].reverse()
            rows.extend((row, sample(i, "other", i + 100)))
        groups = self.run_cli(spec, rows, 0)
        self.assertEqual(len(groups), 8)
        for key, peak, p95 in [(("q1","A","tcp"),121,99), (("q1","AAAA","tcp"),21,20),
                               (("q1","A","udp"),20,19), (("other","A","tcp"),121,120)]:
            self.assertEqual((groups[key]["peak_us"], groups[key]["p95_us"]), (peak, p95))
        groups = self.run_cli(dict(spec, max_p95_us=119, max_us=120), rows, 1)
        self.assertEqual(groups["other","A","tcp"]["violations"], ["peak_limit","p95_limit"])
        self.assertEqual(groups["q1","A","tcp"]["violations"], ["peak_limit"])

    def test_precision_and_sample_minimum(self):
        rows = [sample(i, us=0) for i in range(1, 22)]
        for row in rows:
            for family in row["report"]["families"]:
                family["tcp"]["elapsed_us"] = 0
        good = self.run_cli(plan(20, max_us=0, max_p95_us=0), rows[:20], 0)
        self.assertTrue(all(g["p95_us"] == g["peak_us"] == 0 for g in good.values()))
        few = self.run_cli(plan(19, max_p95_us=0), rows[:19], 1)
        self.assertTrue(all(g["p95_us"] is None and g["violations"] == ["insufficient_p95"]
                            for g in few.values()))
        for i, row in enumerate(rows):
            a(row)["udp"]["elapsed_us"] = i
        self.assertEqual(self.run_cli(plan(21), rows, 0)["q1","A","udp"]["p95_us"], 19)

    def test_missing_or_failed_never_timed(self):
        rows = [sample(i) for i in range(1, 9)]
        for row, status in zip(rows, ["INVALID","UNAVAILABLE","SERVFAIL","TRUNCATED","REFUSED"]):
            a(row)["udp"] = dict(status=status, elapsed_us=0)
            a(row)["comparison"] = "inconclusive"
        del a(rows[5])["udp"]["elapsed_us"]
        del a(rows[6])["udp"]
        rows[7]["report"]["families"].pop(0)
        group = self.run_cli(plan(9, max_us=0), rows, 1)["q1","A","udp"]
        self.assertEqual(group["problems"], dict(invalid=1, unavailable=1, servfail=1, truncated=1,
                                                  refused=1, unmeasured=1, missing=3))
        self.assertEqual(group["usable"], 0)
        self.assertIsNone(group["peak_us"])
        self.assertIsNone(group["p95_us"])
        self.assertEqual(self.run_cli(plan(), [], 1)["q1","AAAA","tcp"]["problems"], {"missing":1})

    def test_confirmation_and_incomplete_reports(self):
        rows = [sample(i) for i in range(1, 5)]
        a(rows[0])["comparison"] = "different"
        a(rows[1])["udp"]["answer_count"] = 65
        a(rows[2])["udp"].update(addresses=0, min_ttl=None)
        del a(rows[3])["udp"]["min_ttl"]
        groups = self.run_cli(plan(4), rows, 1)
        self.assertEqual(groups["q1","A","udp"]["problems"], dict(unconfirmed=1, incomplete=2,
                                                                  unexpected_answer=1))
        self.assertEqual(groups["q1","AAAA","udp"]["usable"], 4)

    def test_negative_and_empty_need_explicit_expectations(self):
        row = sample()
        for protocol in ("udp", "tcp"):
            a(row)[protocol].update(status="NXDOMAIN", rcode=3, answer_count=0, addresses=0, min_ttl=None)
            row["report"]["families"][1][protocol].update(status="NOERROR", soa_ttl=None)
        self.run_cli(plan(), [row], 1)
        spec = plan()
        spec["queries"]["q1"] = {"A":"nxdomain", "AAAA":"empty"}
        self.run_cli(spec, [row], 0)

    def test_ordered_recovery_is_separate_for_each_group(self):
        spec = plan(12, recovery_rounds=3)
        spec["queries"]["q2"] = spec["queries"]["q1"]
        rows = []
        for i in (12, 1, 11, 10, 2, 4, 5, 6, 7, 8, 9, 3):
            row = sample(i, us=0)
            if i in (2, 3, 9):
                a(row)["udp"] = dict(status="SERVFAIL", elapsed_us=0)
                a(row)["comparison"] = "inconclusive"
            rows.extend([row, sample(i, "q2")])
        groups = self.run_cli(spec, rows, 1)
        bad = groups["q1","A","udp"]
        self.assertFalse(bad["passed"])
        self.assertEqual(bad["recovery"], dict(state="confirmed", last_breach_round=9,
                                              last_gap_round=None, longest_breach_run=2,
                                              trailing_ok=3, confirmed_at_round=12))
        self.assertEqual(groups["q1","A","tcp"]["recovery"]["state"], "unknown")
        self.assertEqual(groups["q1","AAAA","udp"]["recovery"]["state"], "no_breach")
        self.assertEqual(groups["q2","A","udp"]["recovery"]["state"], "no_breach")
        self.assertEqual(groups, self.run_cli(spec, rows[::-1], 1))

    def test_recovery_requires_uninterrupted_evidence(self):
        def scenario(pattern):
            rows = []
            for i, mark in enumerate(pattern, 1):
                if mark == "-":
                    continue
                row = sample(i, us=0)
                if mark == "?":
                    del a(row)["udp"]["elapsed_us"]
                elif mark == "!":
                    a(row)["udp"] = dict(status="UNAVAILABLE", elapsed_us=0)
                    a(row)["comparison"] = "inconclusive"
                elif mark == "t":
                    a(row)["udp"] = dict(status="TRUNCATED", elapsed_us=0)
                    a(row)["comparison"] = "inconclusive"
                rows.append(row)
            return self.run_cli(plan(len(pattern)), rows, 1)["q1","A","udp"]["recovery"]
        for pattern, state in (("!+", "insufficient"), ("!+?+", "insufficient"),
                               ("!++!", "failing"), ("!++t", "failing"), ("!++-", "unknown"),
                               ("-++", "unknown"), ("!++?", "unknown"), ("!+-+", "insufficient")):
            result = scenario(pattern)
            self.assertEqual(result["state"], state, pattern)
            self.assertIsNone(result["confirmed_at_round"])
        self.assertEqual(scenario("!-!+++"), dict(state="confirmed", last_breach_round=3,
                                                  last_gap_round=2, longest_breach_run=1,
                                                  trailing_ok=3, confirmed_at_round=5))

    def test_peak_recovery_never_cancels_limits(self):
        rows = [sample(i, us=value) for i, value in enumerate((10, 11, 10, 0), 1)]
        groups = self.run_cli(plan(4, max_us=10, max_p95_us=10), rows, 1)
        udp = groups["q1","A","udp"]
        self.assertEqual(udp["recovery"]["confirmed_at_round"], 4)
        self.assertEqual(udp["violations"], ["peak_limit", "insufficient_p95"])
        self.assertEqual(groups["q1","A","tcp"]["recovery"]["state"], "insufficient")
        for invalid in (True, 0, 1, 2.0, None, 5):
            self.run_cli(plan(4, recovery_rounds=invalid), rows, 2)

    def test_invalid_units_and_schema(self):
        for invalid in (False, -1, None, 0.1, "0", 2**53):
            row = sample()
            a(row)["udp"]["elapsed_us"] = invalid
            self.run_cli(plan(), [row], 2)
            self.run_cli(plan(max_p95_us=invalid), [sample()], 2)
        for field, value in (("rcode", False), ("status","private.test"), ("addresses",2),
                             ("answer_count",1.0), ("min_ttl",None)):
            row = sample()
            a(row)["udp"][field] = value
            self.run_cli(plan(), [row], 2)
        self.run_cli(plan(max_us=2**53-1), [sample()], 0)

    def test_same_requires_consistent_counts_but_not_identical_ttl(self):
        row = sample()
        a(row)["tcp"]["min_ttl"] = 0
        self.run_cli(plan(), [row], 0)
        a(row)["udp"]["answer_count"] = 2
        self.run_cli(plan(), [row], 2)
        a(row)["tcp"].update(answer_count=2, addresses=2)
        self.run_cli(plan(), [row], 2)

    def test_reject_ambiguous_inputs(self):
        row = sample()
        row["report"]["families"].append(a(row))
        for rows in ([row], [sample(),sample()], [sample(True)], [sample(2)], [sample(0)],
                     [sample(alias="unexpected")], b'[{"round":1,"round":2}]', b'[{'):
            self.run_cli(plan(), rows, 2)
        row = sample(2)
        row["report"]["listen_port"] += 1
        self.run_cli(plan(2), [row,sample()], 2)
        for invalid in (0, True, 50_001):
            self.run_cli(plan(invalid), [], 2)


if __name__ == "__main__":
    unittest.main()
