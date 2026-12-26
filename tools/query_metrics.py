"""Aggregate a local MosDNS log window without exporting per-query fields."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "web"))
from server import read_file, summarize

QTYPES = {1: "A", 28: "AAAA", 12: "PTR", 65: "HTTPS"}
RCODES = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED", None: "unknown"}


def counts(rows, field, labels):
    # Never create labels from input, even for numeric types or response codes.
    result = dict.fromkeys((*labels.values(), "other"), 0)
    for row in rows:
        result[labels.get(row[field], "other")] += 1
    return result


def metrics(path):
    raw = read_file(path, tail=True)
    summary = summarize(raw)
    rows = summary["rows"]
    status = "ok" if rows else ("no_queries" if raw else "empty")
    # Reaching a bound suggests possible truncation, not proof of lost records.
    return dict(status=status, window_full=len(raw) >= 512 * 1024 or len(rows) >= 500,
                total=summary["total"], cache=summary["cache"], blocked=summary["blocked"], failed=summary["failed"],
                qtype=counts(rows, "kind", QTYPES), rcode=counts(rows, "code", RCODES))


def main(args):
    if args in (["-h"], ["--help"]):
        print("Usage: query_metrics.py LOG")
        return 0
    try:
        if len(args) != 1:
            raise ValueError
        result = metrics(args[0])
    except (OSError, ValueError, RecursionError, OverflowError):
        print(json.dumps({"error": "invalid_input"}))
        return 2
    print(json.dumps(result))
    return int(result["total"] == 0)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
