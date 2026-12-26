"""Bounded read-only Linux backend inventory. Never print original tuples."""
import argparse
from collections import Counter
from ipaddress import ip_address
import json
from pathlib import Path
import subprocess
import time


def address(value):
    ip = ip_address(value.split("%", 1)[0])
    return getattr(ip, "ipv4_mapped", None) or ip


def local_addresses():
    raw = subprocess.check_output(["ip", "-j", "addr"], timeout=5, stderr=subprocess.DEVNULL)
    return {address(row["local"]) for dev in json.loads(raw) for row in dev["addr_info"]}


def collect(lines, local, port):
    counts = Counter()
    clients = set()
    for line in lines:
        if f" dport={port} " not in line and f" sport={port} " not in line:
            continue
        fields = line.split()
        proto = next((p for p in ("udp", "tcp") if p in fields), None)
        if not proto:
            continue
        # First tuple is the original direction. The reply source identifies
        # translated destinations. Exclude outbound connections to another DNS.
        src, dst, sport, dport = ([v.split("=", 1)[1] for v in fields if v.startswith(k+"=")]
                                  for k in ("src", "dst", "sport", "dport"))
        if not all((src, dst, sport, dport)):
            counts["incomplete"] += 1
            continue
        origin, dest = address(src[0]), address(dst[0])
        if len(src) > 1 and len(sport) > 1:
            dest, target = address(src[1]), sport[1]
        else:
            target = dport[0]
        if target != str(port) or not (dest.is_loopback or dest in local):
            continue
        category = ("loopback" if origin.is_loopback else "same_host" if origin in local
                    else "external")
        key = f"{proto}_{category}"
        counts[key] += 1
        clients.add((key, origin))
    return counts, clients


def observe(port, seconds, interval):
    started = time.monotonic()
    local = local_addresses()
    samples, peak, seen = 0, Counter(), set()
    while True:
        with Path("/proc/net/nf_conntrack").open() as table:
            counts, clients = collect(table, local, port)
        samples += 1
        peak |= counts
        seen.update(clients)
        left = seconds - (time.monotonic() - started)
        if left <= 0:
            break
        time.sleep(min(interval, left))
    return dict(port=port, samples=samples, seconds=round(time.monotonic()-started, 1),
                peak_entries=dict(peak), distinct_sources=dict(Counter(k for k, _ in seen)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=2053)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--interval", type=int, default=5)
    args = parser.parse_args()
    if not (1 <= args.port <= 65535 and 0 <= args.seconds <= 3600 and 1 <= args.interval <= 60):
        parser.error("invalid port or observation window")
    try:
        print(json.dumps(observe(args.port, args.seconds, args.interval), sort_keys=True))
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        parser.exit(1, "Linux connection tracking or interface metadata unavailable\n")
