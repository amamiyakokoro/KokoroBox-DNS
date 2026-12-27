"""Compare two de-identified DNS snapshots without making queries."""
import ipaddress
import json
import os
import re
import stat
import sys
from typing import NamedTuple

TYPES = ("A", "AAAA", "PTR", "CNAME")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
MAX_BYTES = 16 * 1024 * 1024
MAX_TTL = 2**31 - 1
UNKNOWN_ROUTES = {"unknown", "route_unknown", "unobserved", "unchecked"}


def require(condition):
    if not condition:
        raise ValueError("invalid sample")


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def token(value):
    require(isinstance(value, str) and TOKEN.fullmatch(value))
    return value


def dns_name(value):
    require(isinstance(value, str) and value.isascii())
    name = value.removesuffix(".").lower()
    require(len(name) <= 253 and all(LABEL.fullmatch(s) for s in name.split(".")))
    return name


def ttl_seconds(value):
    require(type(value) is int and 0 <= value <= MAX_TTL)
    return value


def records(answers, *, planned=False):
    require(isinstance(answers, list))
    output = {}
    fields = {"type", "value"} if planned else {"type", "value", "ttl"}
    for rr in answers:
        require(isinstance(rr, dict) and rr.keys() - {"owner"} == fields)
        kind, value, ttl = rr["type"], rr["value"], rr.get("ttl", 0)
        require(kind in TYPES and isinstance(value, str) and value.isascii())
        ttl_seconds(ttl)
        if kind in ("A", "AAAA"):
            require("%" not in value)  # no scoped IPv6 addresses in DNS answers
            value = (ipaddress.IPv4Address if kind == "A" else ipaddress.IPv6Address)(value)
        else:
            value = dns_name(value)
        owner = dns_name(rr["owner"]) if "owner" in rr else None
        key = kind, owner, value
        require(key not in output)
        output[key] = ttl
    return output


def document(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_BYTES)
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)


def incomplete_alias(answers):
    return (any(kind == "CNAME" for kind, _, _ in answers)
            and any(owner is None for _, owner, _ in answers))


def negative_ttl(row):
    """Compare only the observed SOA fields, never infer a resolver cache hit."""
    if "negative_soa" not in row:
        return None
    soa = row["negative_soa"]
    require(row["rcode"] in (0, 3) and row["answers"] == [])
    require(isinstance(soa, dict) and soa.keys() == {"ttl", "minimum"})
    return min(ttl_seconds(soa["ttl"]), ttl_seconds(soa["minimum"]))


def microseconds(fields, key):
    if key not in fields:
        return None
    value = fields[key]
    require(type(value) is int and 0 <= value <= 2**53 - 1)
    return value


class Observation(NamedTuple):
    code: int
    answers: dict
    route: str | None
    negative: int | None
    elapsed: int | None


def load(path):
    doc = document(path)
    require(isinstance(doc, dict) and doc.keys() == {"host_id", "rows"})
    host = token(doc["host_id"])
    require(isinstance(doc["rows"], list) and doc["rows"])
    rows = {}
    for row in doc["rows"]:
        require(isinstance(row, dict) and row.keys() - {"route", "negative_soa", "elapsed_us"} == {
            "case_id", "transport", "qtype", "rcode", "answers"
        })
        key = token(row["case_id"]), row["transport"], row["qtype"]
        require(key[1] in ("udp", "tcp") and key[2] in TYPES and key not in rows)
        require(type(row["rcode"]) is int and 0 <= row["rcode"] <= 4095)
        route = token(row["route"]) if "route" in row else None
        if route and route.lower() in UNKNOWN_ROUTES:
            route = None
        rows[key] = Observation(row["rcode"], records(row["answers"]), route, negative_ttl(row),
                                microseconds(row, "elapsed_us"))
    return host, rows


def expected_answers(case):
    """None leaves variable answers unpinned. An empty list requires no answers."""
    if "expected_answers" not in case:
        return None
    keys = frozenset(records(case["expected_answers"], planned=True))
    check_chain(keys, case["qtype"], case["rcode"])
    return keys


def check_chain(keys, qtype, rcode):
    """Check the supplied links without assuming an unobserved query name."""
    require(not incomplete_alias(keys))
    links, terminals = {}, set()
    for kind, owner, value in keys:
        if kind == "CNAME":
            require(owner not in links and rcode in (0, 3))
            links[owner] = value
        else:
            require(kind == qtype and rcode == 0)
            terminals.add(owner)
    require(len(terminals) <= 1)
    if links:
        # Require a single connected chain, irrespective of RR order.
        destinations = set(links.values())
        require(len(destinations) == len(links))
        roots = links.keys() - destinations
        require(len(roots) == 1)
        node = roots.pop()
        while node in links:
            node = links.pop(node)
        require(not links and (not terminals or terminals == {node}))


def has_answer(keys, qtype):
    if not any(kind == qtype for kind, _, _ in keys):
        return False
    try:
        check_chain(keys, qtype, 0)
    except ValueError:
        return False
    return True


class Target(NamedTuple):
    code: int
    route: str
    minimum: int
    maximum: int
    expected: frozenset | None
    require_answer: bool
    negative_limit: int | None
    elapsed_limit: int | None
    increase_limit: int | None


def load_plan(path, host):
    """Require independent expectations for both transports on this one host."""
    doc = document(path)
    require(isinstance(doc, dict) and doc.keys() == {"host_id", "cases"} and doc["host_id"] == host)
    require(isinstance(doc["cases"], list) and doc["cases"])
    targets = {}
    options = {"min_ttl", "max_ttl", "expected_answers", "require_answer", "max_negative_ttl",
               "max_elapsed_us", "max_increase_us"}
    for case in doc["cases"]:
        require(isinstance(case, dict) and case.keys() - options == {
            "case_id", "qtype", "rcode", "routes"
        })
        case_id, kind = token(case["case_id"]), case["qtype"]
        code, routes = case["rcode"], case["routes"]
        require(kind in TYPES and type(code) is int and 0 <= code <= 4095)
        require(isinstance(routes, dict) and routes.keys() == {"udp", "tcp"})
        minimum = ttl_seconds(case.get("min_ttl", 0))
        maximum = ttl_seconds(case.get("max_ttl", MAX_TTL))
        require(minimum <= maximum)
        expected = expected_answers(case)
        positive = case.get("require_answer", False)
        require(type(positive) is bool)
        if positive:
            require(code == 0 and expected is None)
        negative_limit = None
        if "max_negative_ttl" in case:
            negative_limit = ttl_seconds(case["max_negative_ttl"])
            require(code in (0, 3) and not positive and not expected)
            require("min_ttl" not in case and "max_ttl" not in case)
            expected = frozenset()
        for transport, route in routes.items():
            key = case_id, transport, kind
            require(key not in targets and token(route).lower() not in UNKNOWN_ROUTES)
            targets[key] = Target(code, route, minimum, maximum, expected, positive, negative_limit,
                                  microseconds(case, "max_elapsed_us"), microseconds(case, "max_increase_us"))
    return targets


def timing_differences(target, baseline, candidate):
    # NOERROR and NXDOMAIN can both be usable responses. A fast failure
    # cannot satisfy a timing budget or serve as a speed reference.
    fields = []
    if target.elapsed_limit is None and target.increase_limit is None:
        return fields
    if candidate.code not in (0, 3):
        fields.append("candidate_elapsed_error")
    if candidate.elapsed is None:
        fields.append("candidate_elapsed_missing")
    elif target.elapsed_limit is not None and candidate.elapsed > target.elapsed_limit:
        fields.append("elapsed_limit")
    if target.increase_limit is not None:
        if baseline is not None and baseline.code not in (0, 3):
            fields.append("baseline_elapsed_error")
        if baseline is None or baseline.elapsed is None:
            fields.append("baseline_elapsed_missing")
        elif candidate.elapsed is not None and candidate.elapsed - baseline.elapsed > target.increase_limit:
            fields.append("elapsed_increase")
    return fields


def compare(baseline, candidate, require_route=False, plan=None):
    old_host, old = load(baseline)
    new_host, new = load(candidate)
    require(old_host == new_host)
    targets = load_plan(plan, old_host) if plan is not None else {}
    differences = []
    compared = checked = 0
    for key in sorted(old.keys() | new.keys() | targets.keys()):
        if key not in old and key not in new:
            fields = ["missing_both"]
        elif key not in new:
            fields = ["missing"]
        elif key not in old:
            fields = ["extra"]
        else:
            compared += 1
            code, answers, route, old_negative, _ = old[key]
            new_code, new_answers, new_route, new_negative, _ = new[key]
            fields = []
            if code != new_code:
                fields.append("rcode")
            if answers.keys() != new_answers.keys():
                fields.append("answers")
            # Equal value sets alone cannot show which alias points where.
            if targets and (incomplete_alias(answers) or incomplete_alias(new_answers)):
                fields.append("owner_unknown")
            # A shorter remaining cache lifetime is fine. Compare only identical RRs.
            if any(new_answers[k] > answers[k] for k in answers.keys() & new_answers.keys()):
                fields.append("ttl")
            # Omitted SOA data is unknown. Zero is an observed value.
            if old_negative is not None or new_negative is not None or (
                    key in targets and targets[key].negative_limit is not None):
                if old_negative is None:
                    fields.append("baseline_soa_missing")
                if new_negative is None:
                    fields.append("candidate_soa_missing")
                elif old_negative is not None and new_negative > old_negative:
                    fields.append("negative_ttl")
            if route is not None and new_route is not None:
                checked += 1
                if route != new_route:
                    fields.append("route")
            elif require_route or targets:
                fields.append("route_unknown")
        if targets and key not in targets:
            fields.append("unplanned")
        elif key in targets and key in new:
            # Check candidate against independent requirements, even when the
            # baseline has the same fault or omits this case altogether.
            target = targets[key]
            observed, records_by_key, via, observed_negative, _ = new[key]
            if observed != target.code:
                fields.append("unexpected_rcode")
            if target.require_answer and not has_answer(records_by_key, key[2]):
                fields.append("answer_required")
            if target.expected is not None and records_by_key.keys() != target.expected:
                fields.append("unexpected_answers")
            if via is not None and via != target.route:
                fields.append("unexpected_route")
            if any(ttl < target.minimum for ttl in records_by_key.values()):
                fields.append("ttl_below_min")
            if any(ttl > target.maximum for ttl in records_by_key.values()):
                fields.append("ttl_limit")
            if (target.negative_limit is not None and observed_negative is not None
                    and observed_negative > target.negative_limit):
                fields.append("negative_ttl_limit")
            fields.extend(timing_differences(target, old.get(key), new[key]))
        if fields:
            differences.append(dict(case_id=key[0], transport=key[1], qtype=key[2], fields=fields))
    report = dict(compared=compared, missing=len(old) - compared, extra=len(new) - compared,
                  different=len(differences), route_checked=checked, route_unchecked=compared - checked,
                  differences=differences)
    if targets:
        report.update(planned=len(targets), missing_both=len(targets.keys() - old.keys() - new.keys()))
    return report


def main(args):
    if args in (["-h"], ["--help"]):
        print("Usage: compare_answers.py [--require-route] [--plan PLAN.json] BASELINE.json CANDIDATE.json")
        return 0
    try:
        strict, plan = False, None
        while args and args[0].startswith("--"):
            if args[0] == "--require-route" and not strict:
                strict, args = True, args[1:]
            elif args[0] == "--plan" and plan is None and len(args) >= 2:
                plan, args = args[1], args[2:]
            else:
                raise ValueError("invalid options")
        require(len(args) == 2)
        report = compare(*args, require_route=strict, plan=plan)
    except (ValueError, OSError, RecursionError, OverflowError):
        # Parsing errors can contain private names, addresses, input fragments and paths.
        print(json.dumps({"error": "invalid_input"}))
        return 2
    print(json.dumps(report))
    return int(bool(report["different"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
