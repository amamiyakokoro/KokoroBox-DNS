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

    def test_plan_catches_shared_omissions_and_matching_wrong_answers(self):
        path = self.old.with_name("plan.json")
        case = dict(case_id="c1", qtype="A", routes={"udp":"hidden-local", "tcp":"cache"},
                    rcode=0, max_ttl=30)
        path.write_text(json.dumps(dict(host_id="hidden-site", cases=[case])))
        good = sample(row(), row(transport="tcp", route="cache"))
        self.compare(good, good, 0)
        result = self.cli(0, "--plan", path, "--require-route", self.old, self.new)
        self.assertEqual((result["planned"], result["missing_both"], result["route_checked"]), (2, 0, 2))
        bad = sample(row(route="private-exit", rcode=2, answers=[rr("A", "192.0.2.8", 31)]),
                     row("extra"))
        self.compare(bad, bad, 0)
        result = self.cli(1, "--plan", path, self.old, self.new)
        self.assertEqual(result["missing_both"], 1)
        self.assertEqual(result["different"], 3)
        self.assertCountEqual([item["fields"] for item in result["differences"]],
                              [["unexpected_rcode", "unexpected_route", "ttl_limit"],
                               ["missing_both"], ["unplanned"]])
        for private in ("private-exit", "cache", "192.0.2.8", "hidden-site"):
            self.assertNotIn(private, str(result))
        unknown = sample(row(), row(transport="tcp", route="unknown"))
        self.compare(unknown, unknown, 0)
        result = self.cli(1, "--plan", path, self.old, self.new)
        self.assertEqual(result["differences"][0]["fields"], ["route_unknown"])

    def test_alias_owners_distinguish_links_and_plan_requires_evidence(self):
        path = self.old.with_name("aliases.json")
        case = dict(case_id="c1", qtype="A", routes={"udp":"hidden-local", "tcp":"hidden-local"}, rcode=0)
        path.write_text(json.dumps(dict(host_id="hidden-site", cases=[case])))
        links = [{**rr("CNAME", "edge.test"), "owner":"alias.test"},
                 {**rr("CNAME", "cdn.test"), "owner":"edge.test"},
                 {**rr("A", "192.0.2.3"), "owner":"cdn.test"}]

        def both(records):
            return sample(row(answers=records), row(transport="tcp", answers=records))

        same = [{**r, "owner":r["owner"].upper() + "."} for r in reversed(links)]
        self.compare(both(links), both(same), 0)
        self.cli(0, "--plan", path, self.old, self.new)
        # Identical targets and terminal IP, different owners.
        changed = [{**r, "owner":"other.test"} if i == 0 else r for i, r in enumerate(links)]
        result = self.compare(both(links), both(changed), 1)
        self.assertEqual(result["differences"][0]["fields"], ["answers"])
        self.assertNotIn(".test", str(result))
        partial = both(links[:2] + [rr("A", "192.0.2.3")])
        self.compare(partial, partial, 0)
        result = self.cli(1, "--plan", path, self.old, self.new)
        self.assertEqual(result["different"], 2)
        self.assertEqual(result["differences"][0]["fields"], ["owner_unknown"])
        for owner in (None, 123, "x..test", "bad name"):
            self.compare(both(links), both([{**links[0], "owner":owner}]), 2)

    def planned(self, qtype, expected, actual, status, rcode=0):
        path = self.old.with_name("plan.json")
        case = dict(case_id="c1", qtype=qtype, rcode=rcode, expected_answers=expected,
                    routes={"udp": "hidden-local", "tcp": "hidden-local"})
        path.write_text(json.dumps(dict(host_id="hidden-site", cases=[case])))
        both = sample(*(row(transport=t, qtype=qtype, rcode=rcode, answers=actual)
                        for t in ("udp", "tcp")))
        self.compare(both, both, 0)
        return self.cli(status, "--plan", path, self.old, self.new)

    def test_pinned_answers_catch_identical_wrong_results_and_nodata(self):
        for kind, want, wrong in [
            ("A", "192.0.2.1", "192.0.2.2"), ("AAAA", "2001:db8::1", "2001:db8::2"),
            ("PTR", "NAS.private.test.", "other.private.test"),
        ]:
            expected = [dict(type=kind, value=want)]
            self.planned(kind, expected, [rr(kind, want.lower().rstrip("."), 2)], 0)
            for answers in ([], [rr(kind, wrong)], [rr(kind, wrong), rr(kind, want)]):
                result = self.planned(kind, expected, answers, 1)
                self.assertEqual([d["fields"] for d in result["differences"]], [["unexpected_answers"]] * 2)
                for secret in (want, wrong, "private", "hidden"):
                    self.assertNotIn(secret, str(result))
        self.planned("A", [], [], 0)
        self.planned("A", [], [rr("A", "192.0.2.1")], 1)
        self.planned("A", [], [], 0, rcode=3)

    def test_pinned_chain_normalizes_rrs_and_checks_owners(self):
        links = [dict(type="CNAME", owner="alias.test", value="edge.test"),
                 dict(type="CNAME", owner="edge.test", value="cdn.test"),
                 dict(type="AAAA", owner="cdn.test", value="2001:db8::1")]
        actual = [dict(r, ttl=10, owner=r["owner"].upper() + ".") for r in reversed(links)]
        actual[0]["value"] = "2001:DB8:0::1"
        self.planned("AAAA", links, actual, 0)
        actual[0]["owner"] = "different.test"
        result = self.planned("AAAA", links, actual, 1)
        self.assertNotIn(".test", str(result))
        self.assertEqual(result["different"], 2)
        self.planned("CNAME", links[:1], [dict(links[0], ttl=0)], 0)
        self.planned("AAAA", links[:1], [dict(links[0], ttl=0)], 0, rcode=3)

    def test_invalid_pins_reject_conflicts_and_unsafe_aliases(self):
        alias = dict(type="CNAME", owner="alias.test", value="edge.test")
        address = dict(type="A", owner="edge.test", value="192.0.2.1")
        for expected in [None, {}, [rr("A", "192.0.2.1")], [address, address],
                         [dict(type="AAAA", value="2001:db8::2")], [dict(address, value="bad")],
                         [dict(type="CNAME", value="edge.test")],
                         [alias, dict(alias, value="other.test")],
                         [alias, dict(alias, owner="edge.test", value="alias.test")],
                         [alias, dict(alias, owner="other.test")],
                         [alias, dict(alias, owner="edge.test", value="loop.test"),
                          dict(alias, owner="loop.test", value="edge.test")],
                         [alias, dict(address, owner="unrelated.test")]]:
            with self.subTest(expected=expected):
                self.planned("A", expected, [], 2)
        self.planned("A", [address], [], 2, rcode=3)

    def check_case(self, case, rows, status):
        """Compare matching samples against expectations for both transports."""
        plan = self.old.with_name("plan.json")
        target = dict(case_id="c1", qtype="A", rcode=0, routes={"udp":"hidden-local", "tcp":"hidden-local"})
        target.update(case)
        plan.write_text(json.dumps(dict(host_id="hidden-site", cases=[target])))
        data = json.dumps(sample(*(row(transport=t, qtype=target["qtype"], rcode=target["rcode"], **rows)
                                   for t in ("udp", "tcp"))))
        self.old.write_text(data)
        self.new.write_text(data)
        return self.cli(status, "--plan", plan, self.old, self.new)

    def test_dynamic_positive_requires_terminal_of_query_type(self):
        case = {"require_answer": True}
        link = dict(rr("CNAME", "edge.private.test"), owner="alias.private.test")
        end = dict(rr("A", "192.0.2.8"), owner="edge.private.test")
        self.check_case(case, {"answers": [end, link]}, 0)
        self.check_case(case, {"answers": [end, dict(end, value="192.0.2.9")]}, 0)
        for kind, answer in [("CNAME", link), ("AAAA", rr("AAAA", "2001:db8::1")),
                             ("PTR", rr("PTR", "private.test"))]:
            self.check_case(dict(case, qtype=kind), {"answers":[answer]}, 0)
        for answers in ([], [link], [rr("AAAA", "2001:db8::1")],
                        [link, dict(end, owner="other.test")],
                        [link, dict(link, owner="edge.private.test", value="alias.private.test"), end]):
            report = self.check_case(case, {"answers": answers}, 1)
            self.assertEqual([d["fields"] for d in report["differences"]], [["answer_required"]] * 2)
            for secret in ("private", "hidden", "192.0.2", "2001:db8"):
                self.assertNotIn(secret, str(report))
        self.check_case({}, {"answers": []}, 0)

    def test_ttl_window_covers_aliases_and_boundaries(self):
        case = dict(require_answer=True, min_ttl=10, max_ttl=30)
        link = dict(rr("CNAME", "edge.test", 10), owner="alias.test")
        end = dict(rr("A", "192.0.2.1", 30), owner="edge.test")
        self.check_case(case, {"answers": [link, end]}, 0)
        result = self.check_case(case, {"answers": [dict(link, ttl=9), dict(end, ttl=31)]}, 1)
        self.assertEqual([d["fields"] for d in result["differences"]], [["ttl_below_min", "ttl_limit"]] * 2)
        self.check_case(dict(min_ttl=0, max_ttl=0), {"answers": [dict(end, ttl=0)]}, 0)
        for bad in ({"require_answer": 1}, {"require_answer": None}, {"require_answer": True, "rcode": 3},
                    {"require_answer": True, "expected_answers": []}, {"min_ttl": 10, "max_ttl": 9},
                    *({"min_ttl": n} for n in (-1, True, 1.2, 2**31))):
            self.check_case(bad, {}, 2)

    def test_observed_ttl_zero_is_valid_but_missing_is_not_zero(self):
        # Measured TTLs are not the policy's strictly positive DDNS cap.
        case = dict(require_answer=True, max_ttl=1)
        record = dict(type="A", value="192.0.2.4")
        for ttl in (0, 1):
            self.check_case(case, {"answers":[dict(record, ttl=ttl)]}, 0)
        self.check_case(case, {"answers":[record]}, 2)
        for invalid in (None, False, -1, "0"):
            self.check_case(case, {"answers":[dict(record, ttl=invalid)]}, 2)
        too_long = self.check_case(case, {"answers":[dict(record, ttl=2)]}, 1)
        self.assertEqual([d["fields"] for d in too_long["differences"]], [["ttl_limit"]] * 2)

    def test_elapsed_budgets_compare_matching_transports_only(self):
        plan = self.old.with_name("plan.json")
        limits = dict(max_elapsed_us=120000, max_increase_us=20000)
        self.check_case(limits, {"elapsed_us": 120000}, 0)
        old = sample(row(elapsed_us=90000), row(transport="tcp", elapsed_us=150000))
        new = sample(row(transport="tcp", elapsed_us=120001), row(elapsed_us=110001))
        self.compare(old, new, 0)  # No plan, no timing gate.
        report = self.cli(1, "--plan", plan, self.old, self.new)
        self.assertEqual({d["transport"]: d["fields"] for d in report["differences"]},
                         {"tcp": ["elapsed_limit"], "udp": ["elapsed_increase"]})
        for private in ("90000", "120001", "110001", "hidden", "192.0.2"):
            self.assertNotIn(private, str(report))
        self.compare(old, sample(row(elapsed_us=110000), row(transport="tcp", elapsed_us=0)), 0)
        self.cli(0, "--plan", plan, self.old, self.new)
        both = self.check_case(limits, {"elapsed_us": 120001}, 1)
        self.assertEqual([d["fields"] for d in both["differences"]], [["elapsed_limit"]] * 2)

    def test_elapsed_missing_zero_and_other_failures(self):
        plan = self.old.with_name("plan.json")
        limits = dict(max_elapsed_us=0, max_increase_us=0)
        self.check_case(limits, {"elapsed_us": 0}, 0)
        report = self.check_case(limits, {}, 1)
        self.assertEqual([d["fields"] for d in report["differences"]],
                         [["candidate_elapsed_missing", "baseline_elapsed_missing"]] * 2)
        before = sample(row(elapsed_us=0), row(transport="tcp"))
        after = sample(row(elapsed_us=1, rcode=2, answers=[]), row(transport="tcp", elapsed_us=0))
        self.compare(before, after, 1)
        report = self.cli(1, "--plan", plan, self.old, self.new)
        self.assertEqual(report["differences"][0]["fields"], ["baseline_elapsed_missing"])
        self.assertEqual(report["differences"][1]["fields"],
                         ["rcode", "answers", "unexpected_rcode", "candidate_elapsed_error",
                          "elapsed_limit", "elapsed_increase"])
        self.check_case({"max_elapsed_us": 0}, {"elapsed_us": 0}, 0)
        self.old.write_text(json.dumps(before))
        self.cli(0, "--plan", plan, self.old, self.new)

    def test_measured_zero_is_distinct_from_failed_or_absent_timing(self):
        limits = dict(max_elapsed_us=0, max_increase_us=0)
        self.check_case(limits, {"elapsed_us": 0}, 0)
        self.check_case(limits, {"elapsed_us": 1}, 1)
        self.check_case(dict(limits, rcode=3), {"answers": [], "elapsed_us": 0}, 0)
        for code in (2, 5):
            # Identical errors on both sides never qualify, even at zero.
            for elapsed in (0, 1):
                report = self.check_case(dict(max_elapsed_us=1, max_increase_us=0, rcode=code),
                                         {"answers": [], "elapsed_us": elapsed}, 1)
                self.assertEqual([d["fields"] for d in report["differences"]],
                                 [["candidate_elapsed_error", "baseline_elapsed_error"]] * 2)
            report = self.check_case(dict(limits, rcode=code), {"answers": []}, 1)
            self.assertIn("candidate_elapsed_missing", report["differences"][0]["fields"])
        # Diagnostics without a DNS response may include elapsed_us but no rcode.
        for status in ("INVALID", "UNAVAILABLE"):
            self.compare(sample(row()), sample(dict(case_id="c1", transport="udp", qtype="A",
                                                     status=status, elapsed_us=0)), 2)

    def test_elapsed_input_is_an_optional_exact_integer(self):
        self.check_case({"max_elapsed_us": 2**53-1}, {"elapsed_us": 2**53-1}, 0)
        for bad in (None, True, -1, 1.25, "secret", 2**53):
            self.compare(sample(row()), sample(row(elapsed_us=bad)), 2)
            for key in ("max_elapsed_us", "max_increase_us"):
                self.check_case({key: bad}, {}, 2)

    def test_negative_soa_observations_and_missing_sides(self):
        def observation(**fields):
            return sample(row(rcode=3, answers=[], **fields))

        old = observation(negative_soa={"ttl": 76543, "minimum": 45678})
        shorter = observation(negative_soa={"ttl": 45677, "minimum": 76544})
        zero = observation(negative_soa={"ttl": 0, "minimum": 45678})
        self.compare(old, shorter, 0)
        self.compare(shorter, zero, 0)
        self.compare(observation(), observation(), 0)
        for first, second, reason in [
            (shorter, old, "negative_ttl"), (zero, shorter, "negative_ttl"),
            (zero, observation(), "candidate_soa_missing"),
            (observation(), zero, "baseline_soa_missing")
        ]:
            result = self.compare(first, second, 1)
            self.assertEqual(result["differences"][0]["fields"], [reason])
            for private in ("hidden", "45678", "76543", "45677", "76544", "private-"):
                self.assertNotIn(private, str(result))

    def test_negative_plan_requires_soa_even_for_matching_snapshots(self):
        for code in (0, 3):
            case = {"max_negative_ttl": 2, "rcode": code}
            data = {"answers": [], "negative_soa": {"ttl": 120, "minimum": 2}}
            self.check_case(case, data, 0)
            self.check_case(dict(case, expected_answers=[]), data, 0)
            too_long = self.check_case(dict(case, max_negative_ttl=1), data, 1)
            self.assertEqual([d["fields"] for d in too_long["differences"]], [["negative_ttl_limit"]] * 2)
            missing = self.check_case(case, {"answers":[]}, 1)
            self.assertEqual([d["fields"] for d in missing["differences"]],
                             [["baseline_soa_missing", "candidate_soa_missing"]] * 2)
        result = self.check_case({"max_negative_ttl": 0}, {}, 1)
        self.assertIn("unexpected_answers", result["differences"][0]["fields"])
        self.check_case({"max_negative_ttl": 0}, {"answers": [], "negative_soa": {"ttl": 5, "minimum": 0}}, 0)

    def test_negative_soa_rejects_inconsistent_or_identifying_input(self):
        soa = {"ttl": 5, "minimum": 3}
        invalid = (True, -1, 1.2, 2**31, None, "3")
        for value in (None, [], {}, {"ttl": 5}, dict(soa, owner="private.test"),
                      *(dict(soa, **{field: bad}) for field in soa for bad in invalid)):
            self.compare(sample(row()), sample(row(answers=[], negative_soa=value)), 2)
        for case in (row(negative_soa=soa), row(rcode=2, answers=[], negative_soa=soa),
                     row(rcode=3, answers=[rr("CNAME", "private.test")], negative_soa=soa)):
            self.compare(sample(row()), sample(case), 2)
        for conflict in ({"rcode": 2}, {"require_answer": True}, {"min_ttl": 0}, {"max_ttl": 5},
                         {"expected_answers": [{"type":"A", "value":"192.0.2.1"}]},
                         *({"max_negative_ttl": n} for n in invalid)):
            self.check_case({"max_negative_ttl": 5, **conflict}, {"answers":[]}, 2)

    def test_plan_validation(self):
        path = self.old.with_name("plan.json")
        case = dict(case_id="c1", qtype="AAAA", routes={"udp":"local", "tcp":"cache"}, rcode=0)
        self.compare(sample(row()), sample(row()), 0)
        for cases in ([], [case, case], [None], [{**case, "rcode": True}], [{**case, "max_ttl": -1}],
                      [{**case, "routes": {"udp":"local"}}], [{**case, "name": "private.example"}],
                      [{**case, "routes":{"udp":"unknown","tcp":"cache"}}]):
            path.write_text(json.dumps(dict(host_id="hidden-site", cases=cases)))
            self.cli(2, "--plan", path, self.old, self.new)
        path.write_text(json.dumps(dict(host_id="another-host", cases=[case])))
        self.cli(2, "--plan", path, self.old, self.new)
        self.cli(2, "--plan", self.old, self.new)
        path.unlink()
        path.symlink_to(self.old)
        self.cli(2, "--plan", path, self.old, self.new)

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
