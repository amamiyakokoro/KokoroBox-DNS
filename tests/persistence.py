"""Opt-in real core cache tests, Linux with only loopback and synthetic TLS."""
import argparse
from contextlib import contextmanager
from ipaddress import ip_address
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from advanced import answers, ready
from loopback import CLI, HOST, ROOT, core_args, running
from tls_upstream import Upstream, make_identity
from trusted import loopback_only


def exercise(root, core, openssl):
    assert loopback_only()
    state = root / "cache"
    state.mkdir(mode=0o700)
    snapshot = state / "kokorobox-cache-v1"
    policy, config = root / "policy.json", root / "mosdns.json"
    ctx, ca = make_identity(root, openssl)
    env = dict(os.environ, SSL_CERT_FILE=str(ca), SSL_CERT_DIR=str(ca.parent))
    data = json.loads((ROOT / "examples/policy.json").read_text())
    with socket.socket() as sock, socket.socket(type=socket.SOCK_DGRAM) as udp:
        sock.bind((HOST, 0))
        udp.bind(sock.getsockname())
        port = sock.getsockname()[1]
    data.update(listen_port=port, remote_path="direct",
                resolution=dict(cache_entries=128, ddns_domains=["dyn.example"], ddns_ttl=3))

    def render():
        policy.write_text(json.dumps(data))
        config.unlink(missing_ok=True)
        subprocess.run([CLI, "render", policy, config], check=True)
        assert b"dump_file" not in config.read_bytes()

    @contextmanager
    def session(web=False, cold=False, skip=False):
        flags = ["--cache-dir", state] + ([] if web else ["--no-web"])
        if cold:
            flags.append("--cold-start")
        with running(core, policy, config, env, subprocess.DEVNULL, flags) as proc:
            ready(proc, port)
            assert not snapshot.exists()
            assert (policy.with_suffix(".web") / "session.json").exists() == web
            yield
        assert proc.returncode == 0
        if skip:
            assert not list(state.iterdir())
            return
        assert list(state.iterdir()) == [snapshot]
        assert snapshot.stat().st_mode & 0o777 == 0o600

    with Upstream(ctx, "doh", "192.0.2.1") as server:
        endpoint = dict(server_name="resolver.test", dial_ip=HOST,
                        port=server.addr[1], transport="doh")
        data.update(local=endpoint, remote=endpoint)
        render()
        original = config.read_bytes()
        warm = "warm.local.example"
        short = "short.remote.example"
        dynamic = "x.dyn.example"
        negatives = [("nx.example", 3), ("empty.example", 0), ("fail.example", 2)]
        a, aaaa = "192.0.2.1", "2001:db8::8"
        server.records[warm, 28] = (0, 30, [aaaa])
        server.records[short, 1] = (0, 2, [a])
        for name, code in negatives:
            server.records[name, 1] = (code, 30, [])

        def check(name, address, kind=1, tcp=False):
            rows = answers(port, tcp, name, kind)
            assert len(rows) == 1 and rows[0][2] == ip_address(address).packed
            return rows[0][1]

        with session(web=True):
            second = subprocess.run([CLI, "run", policy, config, core, "--no-web",
                                     "--cache-dir", state], env=env, capture_output=True, timeout=4)
            assert second.returncode and b"cannot lock cache directory" in second.stderr
            assert check(warm, a) == check(warm, aaaa, 28) == 30
            assert check(short, a) == 2
            assert check(dynamic, a) == 3
            for name, code in negatives:
                assert not answers(port, False, name, rcode=code)
        assert config.read_bytes() == original
        print("PASS: private state lock, Web lifecycle and unchanged config")
        time.sleep(2.2)
        new = "192.0.2.2"
        for name in (warm, short, dynamic, *(n for n, _ in negatives)):
            server.records[name, 1] = (0, 30, [new])
        before = len(server.questions)
        saved_bytes = snapshot.read_bytes()
        inspect = [CLI, "cache-check", policy, config, *core_args(core), state]
        view = json.loads(subprocess.check_output(inspect))
        assert view["state"] == "ready" and view["eligible"] == 2 and view["skipped"] == 1, view
        assert 0 < view["min_remaining_secs"] <= view["max_remaining_secs"] <= 28
        assert snapshot.read_bytes() == saved_bytes and list(state.iterdir()) == [snapshot]
        admin = policy.with_suffix(".web") / "session.json"
        with session(web=True):
            opened = json.loads(subprocess.check_output([CLI,"status",admin]))["active"]["snapshot"]
            assert opened["eligible"] == 2 and opened["skipped"] == 1
            assert 0 < opened["min_remaining_secs"] <= view["min_remaining_secs"]
            print("PASS read-only snapshot check, two usable entries, one expired, startup summary")
            ttl = check(warm, a, tcp=True)
            assert 0 < ttl <= 28 and 0 < check(warm, aaaa, 28) <= 28
            assert len(server.questions) == before
            assert check(short, new) == 30
            assert check(dynamic, new) == 3
            for name, _ in negatives:
                check(name, new)
            assert len(server.questions) == before + 5
        print("PASS: UDP/TCP, aged A/AAAA, expired, DDNS, NXDOMAIN/NODATA/SERVFAIL", ttl)

        time.sleep(1.1)
        with session():
            aged = check(warm, a)
            assert 0 < aged < ttl
        # Replacing the upstream value alone must not replace a live hit.
        def command(*args):
            return json.loads(subprocess.check_output([CLI, args[0], admin, *args[1:]]))
        with session(web=True,skip=True):
            assert command("status")["active"]["snapshot_loaded"]
            assert command("cache-next","cold")=={"cache_next":"cold"}
            check(warm,a,tcp=True)
        with session(web=True):
            assert not command("status")["active"]["snapshot_loaded"]
            check(warm,new)
            command("cache-next","cold")
            command("cache-next","save")
        server.records[warm,1]=(0,30,[a])
        with session():
            check(warm,new)
        with session(cold=True):
            check(warm,a)
        server.records[warm,1]=(0,30,[new])
        print("PASS: skip next snapshot, cancel, cold start, live entry unaffected",flush=True)
        snapshot.write_bytes(snapshot.read_bytes()[:-1])
        with session():
            check(warm, new)
        data["resolution"]["deny_ips"] = [new]
        render()
        with session():
            assert not answers(port, True, warm, rcode=2)
            server.records[short, 1] = (0, 2, [a])
            check("live.example", a)
            check(short, a)
        print("PASS: repeated restart, truncated snapshot and changed policy", aged)

    time.sleep(2.2)
    with session(web=True):
        assert 0 < check("live.example", a, tcp=True) <= 28
        assert not answers(port, False, short, rcode=2)
        assert not answers(port, True, "miss.example", rcode=2)
    print("PASS: upstream down, fresh hit only, expired and miss fail closed")

    # Bounded, sequential synthetic load. Check every key after a real restart.
    ctx.set_alpn_protocols(["dot"])
    with Upstream(ctx, "dot", a) as server:
        tls = dict(endpoint, transport="dot", port=server.addr[1])
        data.update(local=tls, remote=tls, resolution=dict(cache_entries=4096))
        render()
        names = [f"bulk-{i}.remote.example" for i in range(1024)]
        for name in names:
            server.records[name, 1] = (0, 300, [a])
        with session(cold=True):
            for name in names:
                assert check(name, a) == 300
            assert len(server.questions) == len(names)
            stopping = time.monotonic()
        elapsed = time.monotonic() - stopping
        size = snapshot.stat().st_size
        stats = json.loads(subprocess.check_output(inspect, timeout=10))
        assert stats["eligible"] == len(names) and stats["skipped"] == 0, stats
        # Any upstream re-query would now return a different address.
        server.records.clear()
        server.ip = new
        with session():
            for i, name in enumerate(names):
                assert 0 < check(name, a, tcp=bool(i % 2)) <= 300
        assert len(server.questions) == len(names) and not server.errors
        print(f"PASS: {len(names)} cache hits after restart, UDP/TCP, no re-query, "
              f"{size} snapshot bytes, stop and save {elapsed:.3f}s", flush=True)

        # The lock and snapshot bind only the compiled cache branches. With
        # global caching disabled, only this group's positive answer survives.
        saved, fresh = "hold.group.test", "fresh.group.test"
        data.update(resolution=dict(cache_entries=0),ordered_rules=[
            "group:hold full:" + saved, "group:fresh full:" + fresh],
            upstream_groups=[dict(name="hold",path="direct",upstreams=[tls],cache_entries=128),
                             dict(name="fresh",path="direct",upstreams=[tls],cache_entries=0)])
        render()
        with session(cold=True):
            check(saved,new)
            check(fresh,new)
        assert json.loads(subprocess.check_output(inspect))["eligible"] == 1
        server.ip = a
        before = len(server.questions)
        with session():
            check(saved,new,tcp=True)
            check(fresh,a,tcp=True)
        assert server.questions[before:] == [(fresh,1)]
        data["upstream_groups"][0]["cache_entries"] = 64
        render()
        incompatible = subprocess.run(inspect, capture_output=True, timeout=10)
        assert incompatible.returncode == 1 and json.loads(incompatible.stdout)["state"] == "invalid", incompatible
        with session():
            check(saved,a)
        assert server.questions.count((saved,1)) == 2
        print("PASS group-only restart, disabled peer re-queries, resize invalidates snapshot",flush=True)

        # A newly tightened group limit must not reuse the old snapshot.
        data["upstream_groups"][0]["cache_ttl_max"] = 2
        render()
        incompatible = subprocess.run(inspect, capture_output=True, timeout=10)
        assert incompatible.returncode == 1 and json.loads(incompatible.stdout)["state"] == "invalid", incompatible
        print("PASS group TTL change invalidates prior snapshot",flush=True)
        del data["upstream_groups"][0]["cache_ttl_max"]
        data["resolution"].update(cache_ttl_max=4, response_ttl_max=1)
        render()
        server.ip = new
        with session(cold=True):
            assert check(saved,new) == 1
            received = time.monotonic()
        report = json.loads(subprocess.check_output(inspect))
        assert report["eligible"] == 1 and 0 < report["max_remaining_secs"] <= 4, report
        server.ip = a
        before = len(server.questions)
        # Both cache-check and run hash the core. Include that work in the
        # elapsed time, not in addition to a fixed sleep. MosDNS serializes
        # the absolute expiry in whole seconds, so up to 1s is lost on dump.
        time.sleep(max(0, received + 1.2 - time.monotonic()))
        with session():
            warm_at = time.monotonic() - received
            warm = answers(port,True,saved)
            assert warm == [(1,1,ip_address(new).packed)] and len(server.questions) == before, (
                warm_at, report, warm, server.questions[before:])
        time.sleep(max(0, received + 4.2 - time.monotonic()))
        with session():
            cold_at = time.monotonic() - received
            assert check(saved,a) == 1
        assert server.questions[before:] == [(saved,1)]
        print(f"PASS cache TTL snapshot: 1s downstream, 4s stored, hit at {warm_at:.3f}s, "
              f"refresh at {cold_at:.3f}s after restart",flush=True)

        # A tighter suffix limit must invalidate the old generation, even
        # when the same answers would be eligible for caching after restart.
        data["resolution"]["cache_ttl_limits"] = ["group.test 2"]
        render()
        rejected = subprocess.run(inspect,capture_output=True,timeout=10)
        assert rejected.returncode == 1 and json.loads(rejected.stdout)["state"] == "invalid"
        server.ip = new
        with session():
            check(saved,new,tcp=True)
        report = json.loads(subprocess.check_output(inspect))
        assert report["eligible"] == 1 and 0 < report["max_remaining_secs"] <= 2, report
        print("PASS suffix storage TTL: prior snapshot rejected and new expiry bounded",flush=True)

        # A single built-in override can own the entire snapshot.
        saved, fresh = "saved.local.example", "fresh.remote.example"
        data.update(resolution=dict(cache_entries=0,local_cache_entries=128),
                    ordered_rules=[],upstream_groups=[])
        render()
        server.ip = a
        with session(cold=True):
            check(saved,a)
            check(fresh,a)
        assert json.loads(subprocess.check_output(inspect))["eligible"] == 1
        server.ip = new
        before = len(server.questions)
        with session():
            check(saved,a,tcp=True)
            check(fresh,new,tcp=True)
        assert server.questions[before:] == [(fresh,1)]
        data["resolution"]["local_cache_entries"] = 64
        render()
        invalid = subprocess.run(inspect,capture_output=True,timeout=10)
        assert invalid.returncode == 1 and json.loads(invalid.stdout)["state"] == "invalid"
        with session():
            check(saved,new)
        server.ip = a
        print("PASS route cache: local-only restart, remote fresh and resize invalidation",flush=True)

        # v5.3.4 divides capacity over 64 shards. Count actual retained
        # entries without assuming uniform hashing or predicting eviction.
        names = [f"shard-{i}.test" for i in range(96)]
        sizes = {}
        for size in (63,64):
            data.update(resolution=dict(cache_entries=size), ordered_rules=[], upstream_groups=[])
            if size == 64:
                data["resolution"]["cache_entries"] = 0
                data["ordered_rules"] = ["group:hold keyword:shard-"]
                data["upstream_groups"] = [dict(name="hold",path="direct",upstreams=[tls],cache_entries=size)]
            render()
            with session(cold=True):
                for name in names:
                    check(name,a)
            sizes[size] = json.loads(subprocess.check_output(inspect))["eligible"]
        assert sizes[63] == 96 and 0 < sizes[64] <= 64, sizes
        print("PASS 96 distinct answers, snapshot entries by configured capacity:",sizes,flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or not loopback_only():
        parser.error("requires assertions and a private loopback-only network")
    with tempfile.TemporaryDirectory() as td:
        exercise(Path(td).resolve(), args.core, args.openssl)
