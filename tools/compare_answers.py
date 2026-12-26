"""Compare two de-identified DNS snapshots without making queries."""
import ipaddress
import json
import os
import re
import stat
import sys

TYPES = ("A", "AAAA", "PTR", "CNAME")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
MAX_BYTES = 16 * 1024 * 1024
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


def records(answers):
    require(isinstance(answers, list))
    output = {}
    for rr in answers:
        require(isinstance(rr, dict) and rr.keys() == {"type", "value", "ttl"})
        kind, value, ttl = rr["type"], rr["value"], rr["ttl"]
        require(kind in TYPES and isinstance(value, str) and value.isascii())
        require(type(ttl) is int and 0 <= ttl <= 2**31 - 1)
        if kind in ("A", "AAAA"):
            require("%" not in value)  # no scoped IPv6 addresses in DNS answers
            value = (ipaddress.IPv4Address if kind == "A" else ipaddress.IPv6Address)(value)
        else:
            value = value.removesuffix(".").lower()
            require(len(value) <= 253 and all(LABEL.fullmatch(s) for s in value.split(".")))
        key = kind, value
        require(key not in output)
        output[key] = ttl
    return output


def load(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_BYTES)
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES)
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    require(isinstance(doc, dict) and doc.keys() == {"host_id", "rows"})
    host = token(doc["host_id"])
    require(isinstance(doc["rows"], list) and doc["rows"])
    rows = {}
    for row in doc["rows"]:
        require(isinstance(row, dict) and row.keys() - {"route"} == {
            "case_id", "transport", "qtype", "rcode", "answers"
        })
        key = token(row["case_id"]), row["transport"], row["qtype"]
        require(key[1] in ("udp", "tcp") and key[2] in TYPES and key not in rows)
        require(type(row["rcode"]) is int and 0 <= row["rcode"] <= 4095)
        route = token(row["route"]) if "route" in row else None
        if route and route.lower() in UNKNOWN_ROUTES:
            route = None
        rows[key] = row["rcode"], records(row["answers"]), route
    return host, rows


def compare(baseline, candidate, require_route=False):
    old_host, old = load(baseline)
    new_host, new = load(candidate)
    require(old_host == new_host)
    differences = []
    compared = checked = 0
    for key in sorted(old.keys() | new.keys()):
        if key not in new:
            fields = ["missing"]
        elif key not in old:
            fields = ["extra"]
        else:
            compared += 1
            code, answers, route = old[key]
            new_code, new_answers, new_route = new[key]
            fields = []
            if code != new_code:
                fields.append("rcode")
            if answers.keys() != new_answers.keys():
                fields.append("answers")
            # A shorter remaining cache lifetime is fine. Compare only identical RRs.
            if any(new_answers[k] > answers[k] for k in answers.keys() & new_answers.keys()):
                fields.append("ttl")
            if route is not None and new_route is not None:
                checked += 1
                if route != new_route:
                    fields.append("route")
            elif require_route:
                fields.append("route_unknown")
        if fields:
            differences.append(dict(case_id=key[0], transport=key[1], qtype=key[2], fields=fields))
    return dict(compared=compared, missing=len(old) - compared, extra=len(new) - compared,
                different=len(differences), route_checked=checked, route_unchecked=compared - checked,
                differences=differences)


def main(args):
    if args in (["-h"], ["--help"]):
        print("Usage: compare_answers.py [--require-route] BASELINE.json CANDIDATE.json")
        return 0
    try:
        strict = args[:1] == ["--require-route"]
        if strict:
            args = args[1:]
        require(len(args) == 2)
        report = compare(*args, require_route=strict)
    except (ValueError, OSError, RecursionError, OverflowError):
        # Parsing errors can contain private names, addresses, input fragments and paths.
        print(json.dumps({"error": "invalid_input"}))
        return 2
    print(json.dumps(report))
    return int(bool(report["different"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
