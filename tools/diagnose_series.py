"""Evaluate ordered, de-identified KokoroBox DNS diagnose reports offline."""
from collections import Counter
import json
import sys

from compare_answers import document, microseconds, require, token

FAMILIES = {1: "A", 28: "AAAA"}
MAX_FAMILY_ROUNDS = 100_000
P95_MIN = 20


def integer(value, upper):
    return type(value) is int and 0 <= value <= upper


def check_plan(plan):
    require(isinstance(plan, dict) and plan.keys() - {"max_us", "max_p95_us"} == {"rounds", "queries"})
    n, queries = plan["rounds"], plan["queries"]
    require(integer(n, MAX_FAMILY_ROUNDS) and n > 0 and isinstance(queries, dict) and queries)
    require(n * len(queries) * len(FAMILIES) <= MAX_FAMILY_ROUNDS)
    for alias, expected in queries.items():
        token(alias)
        require(isinstance(expected, dict) and expected.keys() == {"A", "AAAA"})
        for kind in expected.values():
            require(kind in ("address", "empty", "nodata", "nxdomain"))
    return microseconds(plan, "max_us"), microseconds(plan, "max_p95_us")


def index_reports(plan, samples):
    require(isinstance(samples, list))
    seen, families, port = set(), {}, None
    for sample in samples:
        require(isinstance(sample, dict) and sample.keys() == {"query_id", "round", "report"})
        alias, number, report = token(sample["query_id"]), sample["round"], sample["report"]
        require(alias in plan["queries"] and integer(number, plan["rounds"]) and number > 0)
        require((alias, number) not in seen)
        seen.add((alias, number))
        require(isinstance(report, dict) and report.keys() == {"mode", "listen_port", "families"})
        require(report["mode"] == "live" and integer(report["listen_port"], 65535))
        require(report["listen_port"] > 0 and port in (None, report["listen_port"]))
        port = report["listen_port"]
        require(isinstance(report["families"], list))
        for entry in report["families"]:
            require(isinstance(entry, dict) and entry.keys() - {"udp", "tcp"} == {"qtype", "comparison"})
            qtype = entry["qtype"]
            require(type(qtype) is int and qtype in FAMILIES)
            require(entry["comparison"] in ("same", "different", "inconclusive"))
            key = alias, number, FAMILIES[qtype]
            require(key not in families)
            families[key] = entry
    return families


def observation(entry, transport, expected):
    """Only time confirmed, complete replies of the planned answer class."""
    if entry is None or transport not in entry:
        return "missing", None
    reply = entry[transport]
    require(isinstance(reply, dict) and isinstance(reply.get("status"), str))
    elapsed = microseconds(reply, "elapsed_us")
    status = reply["status"]
    if status in ("INVALID", "UNAVAILABLE", "TRUNCATED", "SERVFAIL", "REFUSED",
                  "FORMERR", "NOTIMP", "OTHER"):
        return status.lower(), None
    require(status in ("NOERROR", "NXDOMAIN", "NODATA"))
    code, count = reply.get("rcode"), reply.get("answer_count")
    require(integer(code, 15) and code == (3 if status == "NXDOMAIN" else 0))
    require(integer(count, 65535))
    if count > 64 or not {"addresses", "min_ttl", "soa_ttl"} <= reply.keys():
        return "incomplete", None
    addresses, ttl, soa = reply["addresses"], reply["min_ttl"], reply.get("soa_ttl")
    require(integer(addresses, count))
    require(integer(ttl, 2**32-1) if addresses else ttl is None)
    require(soa is None or integer(soa, 2**32-1))
    if status == "NXDOMAIN":
        require(addresses == 0)
        actual = "nxdomain"
    elif status == "NODATA":
        require(count == 0 and soa is not None)
        actual = "nodata"
    else:
        require(count > 0 or soa is None)
        actual = "address" if addresses else ("empty" if count == 0 else "alias_only")
    if actual != expected:
        return "unexpected_answer", None
    if elapsed is None:
        return "unmeasured", None
    return None, elapsed


def paired(entry, expected):
    # A single healthy-looking peer cannot establish that both replies agree.
    results = {t: observation(entry, t, expected) for t in ("udp", "tcp")}
    if (entry is None or entry["comparison"] != "same"
            or any(problem not in (None, "unmeasured") for problem, _ in results.values())):
        for transport, (problem, _) in results.items():
            if problem is None:
                results[transport] = ("unconfirmed", None)
    return results


def summarize(events, peak_limit, p95_limit):
    times = sorted(us for problem, us in events if problem is None)
    problems = Counter(problem for problem, _ in events if problem is not None)
    n = len(times)
    peak = times[-1] if times else None
    # Nearest rank, using integer arithmetic. Below 20 the 95th percentile
    # would just report the maximum, so expose only the peak.
    p95 = times[(95*n + 99)//100 - 1] if n >= P95_MIN else None
    violations = []
    if peak_limit is not None and peak is not None and peak > peak_limit:
        violations.append("peak_limit")
    if p95_limit is not None:
        if p95 is None:
            violations.append("insufficient_p95")
        elif p95 > p95_limit:
            violations.append("p95_limit")
    return dict(usable=n, problems=dict(problems), peak_us=peak, p95_us=p95,
                violations=violations, passed=not problems and not violations)


def evaluate(plan, samples):
    limits = check_plan(plan)
    families = index_reports(plan, samples)
    groups = []
    for alias, expected in sorted(plan["queries"].items()):
        for kind in FAMILIES.values():
            rounds = [paired(families.get((alias, i, kind)), expected[kind])
                      for i in range(1, plan["rounds"] + 1)]
            for transport in ("udp", "tcp"):
                events = [pair[transport] for pair in rounds]
                groups.append(dict(query_id=alias, qtype=kind, transport=transport,
                                   **summarize(events, *limits)))
    return dict(rounds=plan["rounds"], groups=groups, passed=all(g["passed"] for g in groups))


def main(args):
    if args in (["-h"], ["--help"]):
        print("Usage: diagnose_series.py PLAN.json SAMPLES.json")
        return 0
    try:
        require(len(args) == 2)
        report = evaluate(document(args[0]), document(args[1]))
    except (ValueError, OSError, RecursionError, OverflowError):
        print(json.dumps({"error": "invalid_input"}))
        return 2
    print(json.dumps(report))
    return int(not report["passed"])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
