"""Bounded cache/TTL trials with synthetic names in a loopback-only Linux namespace."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from ipaddress import ip_address
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from advanced import answers, ready
from agh import cache_checks, frontend, listeners
from loopback import CLI, HOST, ROOT, running
from socks_fixture import Relay
from tls_upstream import Upstream, make_identity
from trusted import require_isolated, start, udp_sent


def batch(probe, count, workers):
    """Bound both the submission count and outstanding queries."""
    if not (1 <= count <= 512 and 1 <= workers <= 8):
        raise ValueError("trial exceeds isolated test limits")

    def one(index):
        begin = time.perf_counter()
        ttl = probe(index)
        return (time.perf_counter() - begin) * 1000, ttl

    begin = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        samples = list(pool.map(one, range(count)))
    elapsed = time.perf_counter() - begin
    timings, ttls = zip(*sorted(samples))
    return dict(queries=count, workers=workers, qps=round(count / elapsed, 1),
                p50_ms=round(timings[math.ceil(count * .5)-1], 3),
                p95_ms=round(timings[math.ceil(count * .95)-1], 3),
                max_ms=round(timings[-1], 3), ttl_range=[min(ttls), max(ttls)])


def probe(port, idx):
    # Each batch cycles A/AAAA and UDP/TCP equally. Include
    # distinct addresses so incorrect cache keys cannot pass.
    k = idx % 64
    name = f"n{k // 2}.remote.example"
    kind = 28 if k % 2 else 1
    addr = f"2001:db8::{k + 1:x}" if kind == 28 else f"198.51.100.{k + 1}"
    data, = answers(port, bool((idx // 2 + idx // 64) % 2), name, kind)
    assert data[0] == kind and data[2] == ip_address(addr).packed
    assert 0 < data[1] <= 120
    return data[1]


def populate(remote, ttl=120):
    for k in range(64):
        name = f"n{k // 2}.remote.example"
        kind = 28 if k % 2 else 1
        addr = f"2001:db8::{k + 1:x}" if kind == 28 else f"198.51.100.{k + 1}"
        remote.records[name, kind] = (0, ttl, [addr])


def expiry_cycles(front, remote, cycles):
    """Observe successive versions of the same short-lived A and AAAA keys."""
    if not 2 <= cycles <= 600:
        raise ValueError("expected 2 to 600 cycles")
    started = time.monotonic()
    initial = len(remote.questions)
    for i in range(cycles):
        if i:
            time.sleep(3)
        before = len(remote.questions)
        for name, ttl in [("rotate.remote.example", 2), ("rotate.dynamic.remote.example", 90)]:
            for kind, addr in [(1, f"198.51.100.{1 + i % 250}"), (28, f"2001:db8::{i + 1:x}")]:
                remote.records[name, kind] = (0, ttl, [addr])
                remaining = 2
                for tcp in (bool(i % 2), not bool(i % 2)):
                    item, = answers(front, tcp, name, kind)
                    assert item[0] == kind and item[2] == ip_address(addr).packed, (i, name, kind)
                    assert 0 < item[1] <= remaining
                    remaining = item[1]
                    # A second transport must hit the front cache even for DDNS.
                    remote.records[name, kind] = (2, 0, [])
        assert len(remote.questions) == before + 4
        if (i + 1) % 10 == 0 or i + 1 == cycles:
            print(json.dumps(dict(expiry_cycles=i+1, queries=(i+1)*8,
                                  upstream_queries=len(remote.questions)-initial,
                                  elapsed_s=round(time.monotonic()-started, 2))), flush=True)


def trial(root, core, agh, openssl, schema=35, cycles=None):
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("requires a private loopback-only Linux namespace")
    initial = listeners()
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    with Upstream(lctx, "doh", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        opts = dict(cache_entries=102400, ddns_domains=["dynamic.remote.example"], ddns_ttl=2)
        with start(root, core, trusted, local, remote, relay, True, "resolver.test", opts) as backend:
            with frontend(root, agh, backend, cache=True, schema=schema) as front:
                populate(remote)
                for label, port, count, workers, misses in [
                        ("backend_cold", backend, 64, 4, 64),
                        ("backend_warm", backend, 256, 8, 0),
                        ("frontend_cold_backend_warm", front, 64, 4, 0),
                        ("frontend_warm", front, 256, 8, 0)]:
                    before, sent = len(remote.questions), udp_sent()
                    report = batch(lambda i: probe(port, i), count, workers)
                    report.update(stage=label, upstream_queries=len(remote.questions)-before,
                                  udp_datagrams=udp_sent()-sent)
                    print(json.dumps(report, sort_keys=True), flush=True)
                    assert report["upstream_queries"] == misses
                    # Each client UDP request and reply adds two packets. Cold
                    # AGH additionally sends every lookup to the backend via UDP.
                    assert report["udp_datagrams"] == count * (3 if label.startswith("frontend_cold") else 1)
                if cycles is not None:
                    expiry_cycles(front, remote, cycles)
                assert not local.questions
                assert set(relay.targets) == {remote.addr}
                assert sorted(remote.peers) == sorted(relay.peers)

                def value(port, name, tcp, expected, limit):
                    item, = answers(port, tcp, name)
                    assert item[2] == ip_address(expected).packed and 0 < item[1] <= limit
                    return item[1]

                normal, dynamic = "ttl.remote.example", "dynamic.remote.example"
                for n, ttl in [(normal, 2), (dynamic, 90)]:
                    remote.records[n, 1] = (0, ttl, ["198.51.100.73"])
                    assert value(front, n, False, "198.51.100.73", 2) <= 2
                    remote.records[n, 1] = (0, ttl, ["198.51.100.74"])
                    value(front, n, True, "198.51.100.73", 2)
                before = len(remote.questions)
                value(backend, dynamic, False, "198.51.100.74", 2)
                assert len(remote.questions) == before + 1
                time.sleep(3)
                for n in (normal, dynamic):
                    value(front, n, True, "198.51.100.74", 2)
                assert len(remote.questions) == before + 3
                relay.stop()
                value(front, normal, False, "198.51.100.74", 2)
                assert not answers(front, True, "fresh.remote.example", rcode=2)
                time.sleep(3)
                assert not answers(front, False, normal, rcode=2)
                print("PASS TTL expiry, DDNS cap and bypass, fresh and expired failures", flush=True)
    assert listeners() == initial


def restart_trial(root, core, agh, openssl, schema=35, rounds=3):
    """Restart both layers independently and test the remaining backend lifetime."""
    if not __debug__ or {n for _, n in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("requires a private loopback-only Linux namespace")
    if not 1 <= rounds <= 60:
        raise ValueError("expected 1 to 60 bursts")
    initial = listeners()
    state = root / "cache"
    state.mkdir(mode=0o700)
    policy, config = root / "policy.json", root / "mosdns.json"
    ctx, ca = make_identity(root, openssl)
    env = dict(os.environ, SSL_CERT_FILE=str(ca), SSL_CERT_DIR=str(ca.parent))
    with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
        tcp.bind((HOST, 0))
        udp.bind(tcp.getsockname())
        port = tcp.getsockname()[1]

    @contextmanager
    def backend():
        with running(core, policy, config, env, subprocess.DEVNULL, ["--cache-dir", state, "--no-web"]) as proc:
            ready(proc, port)
            yield
        assert proc.returncode == 0 and (state / "kokorobox-cache-v1").is_file()

    with Upstream(ctx, "doh", "198.51.100.17") as remote, Relay(remote.addr) as relay:
        endpoint = dict(transport="doh", server_name="resolver.test", dial_ip=HOST, port=remote.addr[1])
        data = json.loads((ROOT / "examples/policy.json").read_bytes())
        dynamic, short = "dynamic.remote.example", "short.remote.example"
        data.update(listen_port=port, local=endpoint, remote=endpoint,
                    remote_path=dict(socks5=f"{HOST}:{relay.addr[1]}"),
                    resolution=dict(cache_entries=4096, ddns_domains=[dynamic], ddns_ttl=2))
        policy.write_text(json.dumps(data))
        subprocess.run([CLI, "render", policy, config], check=True, timeout=5)
        populate(remote)
        for name, ttl in [(short, 2), (dynamic, 90)]:
            remote.records[name, 1] = (0, ttl, ["198.51.100.73"])
        with frontend(root, agh, port, cache=True, schema=schema) as front:
            with backend():
                batch(lambda i: probe(front, i), 64, 4)
                for name in (short, dynamic):
                    item, = answers(front, False, name)
                    assert item[1] == 2 and item[2] == ip_address("198.51.100.73").packed
                    remote.records[name, 1] = (0, 90, ["198.51.100.74"])
                assert len(remote.questions) == 66
            # AGH remains available while its only backend is stopped.
            probe(front, 0)
            assert not answers(front, True, "miss.remote.example", rcode=2)
            time.sleep(3)
            for name in (short, dynamic):
                assert not answers(front, False, name, rcode=2)
            assert len(remote.questions) == 66

        snapshot = json.loads(subprocess.check_output([CLI, "cache-check", policy, config, core, state], timeout=5))
        assert snapshot["state"] == "ready" and snapshot["eligible"] == 64
        assert 0 < snapshot["max_remaining_secs"] < 120
        fresh = root / "fresh"
        fresh.mkdir(mode=0o700)
        with backend(), frontend(fresh, agh, port, cache=True, schema=schema, bind=front) as restored:
            before = udp_sent()
            cold = batch(lambda i: probe(restored, i), 64, 4)
            assert udp_sent() - before == 192 and len(remote.questions) == 66
            last = cold["ttl_range"][1]
            assert last < 120
            for index in range(rounds):
                before = udp_sent()
                report = batch(lambda i: probe(restored, i), 512, 8)
                assert udp_sent() - before == 512
                assert len(remote.questions) == 66
                assert report["ttl_range"][1] <= last
                last = report["ttl_range"][1]
                print(json.dumps(dict(report, restored_burst=index + 1, upstream_queries=0)), flush=True)
            for name in (short, dynamic):
                item, = answers(restored, True, name)
                assert item[2] == ip_address("198.51.100.74").packed
                assert 0 < item[1] <= (2 if name == dynamic else 90)
            assert len(remote.questions) == 68
            assert set(relay.targets) == {remote.addr} and sorted(remote.peers) == sorted(relay.peers)
    assert listeners() == initial
    print("PASS AGH outage window, cold frontend, restored backend, expired and DDNS refresh", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("core", "agh", "openssl"):
        parser.add_argument("--" + option, type=Path, required=True)
    parser.add_argument("--schema", type=int, choices=(33, 35), default=35)
    parser.add_argument("--expiry", action="store_true",
                        help="also test frontend-only and stacked negative cache expiry and outages")
    parser.add_argument("--restart-rounds", type=int, choices=range(1, 61), metavar="1..60",
                        help="also restart both layers and issue this many 512-query bursts")
    parser.add_argument("--expiry-cycles", type=int, choices=range(2, 601), metavar="2..600",
                        help="repeat normal and DDNS A/AAAA checks with three seconds between cycles")
    args = parser.parse_args()
    require_isolated(parser)
    if not all(p.is_absolute() and p.is_file() for p in (args.core, args.agh, args.openssl)):
        parser.error("expected absolute paths to trusted local tools")
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        trial(Path(tmp), args.core, args.agh, args.openssl, args.schema, args.expiry_cycles)
    if args.restart_rounds:
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            restart_trial(Path(tmp), args.core, args.agh, args.openssl, args.schema, args.restart_rounds)
    if args.expiry:
        for stacked in (False, True):
            with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
                cache_checks(Path(tmp), args.core, args.agh, args.openssl,
                             stacked=stacked, schema=args.schema)
