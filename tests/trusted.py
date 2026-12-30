"""Real MosDNS: authenticated DoT and DoH, only inside isolated Linux networking."""
import argparse
import hashlib
from contextlib import contextmanager
from ipaddress import ip_address
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from advanced import answers, ready
from loopback import CLI, HOST, ROOT, running
from socks_fixture import Relay
from tls_upstream import PipelineServer, Upstream, make_identity


def udp_counter(field):
    """In this private network namespace only the client and server use UDP."""
    rows = Path("/proc/net/snmp").read_text().splitlines()
    keys, stats = [row.split() for row in rows if row.startswith("Udp:")]
    return int(stats[keys.index(field)])


def udp_sent():
    return udp_counter("OutDatagrams")


def check_pair(port, suffix, ip=None):
    sent = udp_sent()
    names = []
    for tcp in (False, True):
        name = ("tcp." if tcp else "udp.") + suffix
        rows = answers(port, tcp, name, rcode=0 if ip else 2)
        if ip:
            assert len(rows) == 1 and rows[0][0] == 1 and rows[0][2] == socket.inet_aton(ip), (name, rows)
        else:
            assert not rows, (name, rows)
        names.append(name)
    # Only a single UDP request and reply are expected; the other query uses TCP.
    assert udp_sent() - sent == 2, "unexpected UDP traffic in the isolated namespace"
    return names


@contextmanager
def start(folder, core, trusted, local, remote, relay, proxied, expected_name,
          resolution=None, *, records=None, filtering=None, front_test=False, unreachable_lan=False, pair=None, standby=False, ordered=None, groups=None):
    policy, config = folder / "policy.json", folder / "config.json"
    data = json.loads((ROOT / "examples/policy.json").read_text())
    # A working default must never rescue a failed explicit remote query.
    data["default"] = "local"
    if front_test:
        data["query_log"] = True
        data["filter"] = dict(enabled=True, rules=["blocked.remote.example"])
        data["records"] = dict(hosts=["private.home.arpa 192.0.2.82"])
    if filtering:
        data["filter"] = filtering
        data["query_log"] = True
    if records:
        data["records"] = records
    if resolution:
        data["resolution"] = resolution
        if resolution.get("cache_log") or resolution.get("upstream_log"):
            data["query_log"] = True
    endpoint = f"{HOST}:{relay.addr[1]}"
    data["remote_path"] = "direct" if proxied else {"socks5": endpoint}
    flags = ("--proxy", "on" if proxied else "off")
    status = json.dumps(dict(limited=True, service=dict(running=True), proxy=dict(
        port=relay.addr[1], listening=True, authenticated=False))).encode() if proxied else None
    if unreachable_lan:
        assert not proxied
        # This test runs only in a network namespace with no non-loopback link.
        endpoint = "10.1.2.3:1080"
        data["remote_path"] = {"lan_socks5": endpoint}
        flags = ()
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind((HOST, 0))
        udp.bind(tcp.getsockname())
        port = data["listen_port"] = tcp.getsockname()[1]
        for tag, server, name in [("local", local, "local.test"), ("remote", remote, expected_name)]:
            data[tag] = dict(transport=server.transport, server_name=name,
                             dial_ip=HOST, port=server.addr[1])
            if server.transport == "doh" and server.doh_path != "/dns-query":
                data[tag]["doh_path"] = server.doh_path
        if groups:
            data["upstream_groups"] = groups
        if ordered:
            data["ordered_rules"] = ordered
        if standby:
            data.update(default="fallback", resolution=dict(local_ips=["192.0.2.0/24"],
                        deny_ips=["203.0.113.1"]), ordered_rules=[
                            "local domain:cdn7.test:@tag", r"remote regexp:^cdn\d+\.test$"])
        if pair:
            for tag, other in zip(("local", "remote"), pair):
                data[tag + "_secondary"] = dict(data[tag], port=other.addr[1])
            data.update(default="gray", resolution=dict(resolution or {}, local_ips=["192.0.2.0/24"]),
                        ordered_rules=["local full:keep.remote.example", "local keyword:trustme",
                                       "nxdomain qtype:65", "remote domain:remote.example",
                                       "local domain:example"])
        policy.write_text(json.dumps(data))
        subprocess.run([CLI, "render", policy, config, *flags], input=status, check=True)
        subprocess.run([CLI, "check", policy, config, *flags], input=status,
                       check=True, stdout=subprocess.DEVNULL)
        forwards = {p["tag"].removesuffix("_wire"): p["args"] for p in json.loads(config.read_text())["plugins"]
                    if p["type"] == "forward"}
        assert {k for k in forwards if not k.startswith("group_")} == {"local_tls", "remote_tls"}
        for tag, server in [("local", local), ("remote", remote)]:
            entry = forwards[tag + "_tls"]
            upstream = entry["upstreams"][0]
            assert len(entry["upstreams"]) == (2 if pair else 1)
            scheme = "tls://" if server.transport == "dot" else "https://"
            assert entry["concurrent"] == len(entry["upstreams"]) and upstream["addr"].startswith(scheme)
            assert upstream["insecure_skip_verify"] is False and "bootstrap" not in upstream
            assert upstream["dial_addr"] == f"{HOST}:{server.addr[1]}"
            assert upstream.get("socks5") == (endpoint if (proxied or unreachable_lan) and tag == "remote" else None)
    empty = folder / "empty"
    empty.mkdir()
    # Trust only the ephemeral CA files in this child. Inherit no proxy variables.
    env = dict(SSL_CERT_FILE=str(trusted), SSL_CERT_DIR=str(empty), HOME=str(folder),
               TMPDIR=str(folder), PATH=os.defpath)
    with (folder / "core.log").open("wb") as log:
        if resolution and (resolution.get("cache_log") or resolution.get("upstream_log")):
            flags=("--web-log", folder / "core.log", *flags)
        with running(core, policy, config, env, log, flags, status) as proc:
            ready(proc, port)
            yield port
            assert proc.poll() is None


def exercise(folder, core, trusted, contexts, transport, proxied, mode):
    local_ctx, remote_ctx, unknown_ctx = contexts
    expected_name = "wrong.test" if mode == "wrong-name" else "resolver.test"
    if mode == "unknown-ca":
        remote_ctx = unknown_ctx
    successful = mode not in ("wrong-name", "unknown-ca")
    with Upstream(local_ctx, transport, "192.0.2.17") as local, \
            Upstream(remote_ctx, transport, "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        with start(folder, core, trusted, local, remote, relay, proxied, expected_name) as port:
            # first use the remote route, so even a TLS-only fallback is visible
            names = check_pair(port, "remote.example", remote.ip if successful else None)
            assert not local.peers, "remote name leaked to the default resolver"
            assert remote.snis and all(sni == expected_name for _, sni in remote.snis)
            if mode in ("proxy-down", "upstream-down"):
                before = len(remote.peers), len(relay.targets)
                if mode == "proxy-down":
                    relay.stop()
                else:
                    remote.stop()
                check_pair(port, "fresh.remote.example")
                assert not local.peers and len(remote.peers) == before[0], "unexpected fallback"
                if proxied and mode == "upstream-down":
                    assert len(relay.targets) > before[1], "proxy was not used for retry"
            local_names = check_pair(port, "local.example", local.ip)
    messages = (folder / "core.log").read_bytes()
    if mode == "unknown-ca":
        assert b"unknown authority" in messages
    elif mode == "wrong-name":
        assert b"x509:" in messages and b"valid for resolver.test" in messages and b"wrong.test" in messages
    else:
        assert b"connection refused" in messages, "expected transport failure after disconnect"
    check_connections(local, remote, relay, proxied)
    assert len(remote.snis) == len(remote.peers)
    assert [name for _, name, _ in remote.requests] == (names if successful else [])
    assert [name for _, name, _ in local.requests] == local_names
    methods = sorted({method for _, _, method in remote.requests})
    print("PASS", transport, "socks5" if proxied else "direct", mode,
          "UDP+TCP", methods or "no DNS payload", flush=True)


def check_connections(local, remote, relay, proxied):
    assert not (relay.errors or local.errors or remote.errors), (relay.errors, local.errors, remote.errors)
    assert local.snis and all(sni == "local.test" for _, sni in local.snis)
    if proxied:
        assert relay.targets and set(relay.targets) == {remote.addr}
        assert sorted(remote.peers) == sorted(relay.peers), "direct TCP bypass detected"
    else:
        assert not relay.targets and not relay.peers


def policy_checks(folder, core, trusted, contexts, transport):
    # Real encrypted answers, including a previously rejected name. No mocks
    # replace the forward plugins, and the core sees only its test CA bundle.
    opts = dict(gray_domains=["gray.example"], local_ips=["192.0.2.0/24"],
                deny_ips=["203.0.113.0/24"], cache_entries=128,
                ddns_domains=["dynamic.example"], ddns_ttl=7, cache_log=True, upstream_log=True)
    with Upstream(contexts[0], transport, "192.0.2.17") as local, \
            Upstream(contexts[1], transport, "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        with start(folder, core, trusted, local, remote, relay, True, "resolver.test", opts) as port:
            session = folder / "policy.web" / "session.json"
            state = json.loads(subprocess.check_output([CLI,"status",session]))
            assert state["active"]["listen_port"] == port and state["active"]["proxy"] and not state["pending"]
            predicted = json.loads(subprocess.check_output([CLI,"status",session,"www.remote.example","A"]))
            assert predicted["route"] == "remote" and not local.questions and not remote.questions
            def lookup(name, ip, tcp=False):
                rows = answers(port, tcp, name, rcode=0 if ip else 2)
                if not ip:
                    assert not rows
                    return
                assert len(rows) == 1 and rows[0][0] == 1 and rows[0][2] == socket.inet_aton(ip)
                return rows[0][1]

            lookup("stay.gray.example", local.ip)
            local.ip = "198.51.100.8"
            lookup("retry.gray.example", remote.ip)
            lookup("retry.gray.example", remote.ip, True)  # one lookup on each route
            remote.ip = "203.0.113.5"
            lookup("blocked.remote.example", None)
            remote.ip = "198.51.100.29"
            lookup("blocked.remote.example", remote.ip, True)
            assert lookup("dynamic.example", local.ip) == 7
            local.ip = "192.0.2.18"
            assert lookup("dynamic.example", local.ip, True) == 7
            # A hit needs no upstream request. Each DDNS query bypasses the cache.
            def counters():
                return json.loads(subprocess.check_output([CLI,"metrics",session]))["cache"]
            cache=counters()
            print("cache branch counts",transport,cache,flush=True)
            assert cache == dict(hit=1, bypass=2, miss=4, unknown=1)  # localhost is unmarked
            # Disconnect the local branch. Neither strict local nor gray may
            # fail over on transport errors, even when the remote is healthy.
            local.stop()
            check_pair(port, "lost.local.example")
            check_pair(port, "lost.gray.example")
            lookup("healthy.remote.example", remote.ip)
            report = json.loads(subprocess.check_output([CLI,"metrics",session]))["upstreams"]
            rows = {r["id"].split("-")[0]:r for r in report["rows"]}
            assert rows["local"]["attempts"] == 8 and rows["local"]["errors"] == 4, rows
            assert rows["remote"]["attempts"] == rows["remote"]["success"] == 4, rows
            assert rows["remote"]["id"] == predicted["lookup"]["upstreams"][0]["observation"]
            assert report["incomplete"] == 0 and all(r["mean_us"] > 0 for r in rows.values())
            print("PASS observed", transport, "4/8 local, 4/4 proxy, no duplicate on cache hit",flush=True)

    check_connections(local, remote, relay, True)
    assert [name for _, name, _ in local.requests] == [
        "stay.gray.example", "retry.gray.example", "dynamic.example", "dynamic.example"]
    assert [name for _, name, _ in remote.requests] == [
        "retry.gray.example", "blocked.remote.example", "blocked.remote.example", "healthy.remote.example"]
    print("PASS", transport, "gray retry, cache, denied IP, DDNS, local outage", flush=True)


def dual_stack_checks(folder, core, trusted, contexts, transport, proxied, expiry):
    """Compare received answers with both TLS endpoints' request histories."""
    opts = dict(gray_domains=["gray.example"], local_ips=["192.0.2.0/24", "2001:db8:1::/48"],
                deny_ips=["203.0.113.0/24", "2001:db8:bad::/48"], cache_entries=128)
    v4, v6 = "198.51.100.21", "2001:db8:2::21"
    local_v6 = "2001:db8:1::7"
    with Upstream(contexts[0], transport, "192.0.2.17") as local, \
            Upstream(contexts[1], transport, v4) as remote, Relay(remote.addr) as relay:
        with start(folder, core, trusted, local, remote, relay, proxied, "resolver.test", opts) as port:
            def expect(key, ips, sources, *, code=0, tcp=False):
                counts = len(local.questions), len(remote.questions)
                rows = answers(port, tcp, *key, rcode=code)
                assert all(kind == key[1] for kind, _, _ in rows), (key, rows)
                assert sorted(ip_address(data) for _, _, data in rows) == sorted(map(ip_address, ips)), (key, rows)
                for server, before in zip((local, remote), counts):
                    expected = [key] if server in sources else []
                    assert server.questions[before:] == expected, (key, server.questions[before:], expected)

            session = folder / "policy.web" / "session.json"
            def inspect(name,kind,protocol):
                result=json.loads(subprocess.check_output([CLI,"query",session,name,kind,protocol]))
                assert result["listen_port"]==port and result["transport"]==protocol
                return result
            for protocol in ("udp","tcp"):
                reply=inspect("localhost","A",protocol)
                assert reply["answers"][0]["value"]=="127.0.0.1"
            # Same owner, distinct RR types. A cache hit must not answer AAAA.
            dual = ("dual.remote.example", 28)
            remote.records[dual] = (0, 60, [v6, "2001:db8:2::22"])
            expect((dual[0], 1), [v4], [remote])
            expect(dual, remote.records[dual][2], [remote], tcp=True)
            expect(dual, remote.records[dual][2], [])
            before=len(remote.questions)
            live=inspect(dual[0],"AAAA","tcp")
            assert {row["value"] for row in live["answers"]}==set(remote.records[dual][2])
            assert all(0 < row["ttl"] <= 60 for row in live["answers"]) and len(remote.questions)==before
            report=json.loads(subprocess.check_output([CLI,"diagnose",session,dual[0]]))
            assert report["listen_port"] == port and len(remote.questions)==before
            assert len(report["families"]) == 2 and dual[0] not in json.dumps(report)
            for result, expected in zip(report["families"], (1,2)):
                assert result["comparison"] == "same"
                for protocol in ("udp","tcp"):
                    assert result[protocol]["addresses"] == expected and result[protocol]["min_ttl"] > 0
            print("PASS live dual-stack UDP/TCP summaries",transport,"proxy" if proxied else "direct")
            stay = ("stay.gray.example", 28)
            local.records[stay] = (0, 60, [local_v6])
            expect(stay, [local_v6], [local])

            # An allowed IP in a multi-record response cannot rescue another IP.
            for kind, good, foreign, blocked in [(1, local.ip, v4, "203.0.113.9"),
                                                  (28, local_v6, v6, "2001:db8:bad::9")]:
                mixed = ("mixed.gray.example", kind)
                local.records[mixed] = (0, 60, [good, foreign])
                remote.records[mixed] = (0, 60, [foreign])
                expect(mixed, [foreign], [local, remote])
                expect(mixed, [foreign], [], tcp=True)
                unsafe = ("mixed.remote.example", kind)
                remote.records[unsafe] = (0, 60, [foreign, blocked])
                expect(unsafe, [], [remote], code=2)
                remote.records[unsafe] = (0, 60, [foreign])
                expect(unsafe, [foreign], [remote], tcp=True)

            # Change the upstream immediately. A negative hit returns the prior
            # RCODE with zero answers and causes no second upstream request.
            missing, empty = ("missing.remote.example", 28), ("empty.remote.example", 28)
            for key, code in [(missing, 3), (empty, 0)]:
                remote.records[key] = (code, 2, [])
                expect(key, [], [remote], code=code)
                remote.records[key] = (0, 60, [v6])
                expect(key, [], [], code=code, tcp=True)
                negative=inspect(key[0],"AAAA","udp")
                assert negative["status"]==("NXDOMAIN" if code else "NODATA")
                assert not negative["answers"] and 0 <= negative["soa_ttl"] <= 2
            expect((empty[0], 1), [v4], [remote])
            for label, code in [("nx", 3), ("nodata", 0)]:
                key = (label + ".gray.example", 28)
                local.records[key] = (code, 60, [])
                remote.records[key] = (0, 60, [v6])
                expect(key, [v6], [local, remote])
                expect(key, [v6], [], tcp=True)
            if expiry and proxied:
                # v5.3.4 uses 30 s for NXDOMAIN independently of the SOA TTL.
                time.sleep(3)
                expect(empty, [v6], [remote])
                expect(missing, [], [], code=3)
                time.sleep(28)
                expect(missing, [v6], [remote], tcp=True)
    check_connections(local, remote, relay, proxied)
    print("PASS", transport, "socks5" if proxied else "direct",
          "AAAA, mixed IPs, NXDOMAIN and NODATA",
          "including expiry" if expiry and proxied else "hits", flush=True)


def ip_identity_checks(core, openssl, root):
    """Trust each leaf's issuing CA and check matching and mismatched IP SANs."""
    local_ctx, local_ca = make_identity(root, openssl, "local.test")
    for identity in (HOST, "127.0.0.2"):
        ctx, ca = make_identity(root, openssl, identity)
        trusted = root / "ip-trust.pem"
        trusted.write_bytes(local_ca.read_bytes() + ca.read_bytes())
        with tempfile.TemporaryDirectory(dir=root) as tmp, \
                Upstream(local_ctx, "doh", "192.0.2.17") as local, \
                Upstream(ctx, "doh", "198.51.100.29") as remote, \
                Relay(remote.addr) as relay:
            accepted = identity == HOST
            with start(Path(tmp), core, trusted, local, remote, relay, False, HOST) as port:
                names = check_pair(port, "remote.example", remote.ip if accepted else None)
            assert remote.peers and not local.peers and not relay.targets
            assert [name for _, name, _ in remote.requests] == (names if accepted else [])
            if not accepted:
                messages = (Path(tmp) / "core.log").read_bytes()
                assert b"x509:" in messages and identity.encode() in messages
        print("PASS DoH IP SAN", "accepted" if accepted else "mismatch refused", flush=True)


def lan_down_check(core, trusted, root, contexts):
    """Keep both resolvers reachable, but isolate the private IPv4 proxy."""
    assert loopback_only()
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        with start(Path(tmp), core, trusted, local, remote, relay, False,
                   "resolver.test", unreachable_lan=True) as port:
            check_pair(port, "remote.example")
            assert not local.peers and not remote.peers and not relay.targets
            names = check_pair(port, "local.example", local.ip)
        assert not remote.peers and not relay.targets
        assert [name for _, name, _ in local.requests] == names
        assert b"network is unreachable" in (Path(tmp) / "core.log").read_bytes()
    print("PASS unreachable LAN SOCKS5, no direct or local fallback, UDP+TCP", flush=True)


def hosts_switch_check(core, trusted, root, contexts):
    with Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        raw = b"192.0.2.5 NAS.home.arpa\r\n2001:db8::5 nas.home.arpa\r\n192.0.2.6 site.remote.example\n"
        parsed = json.loads(subprocess.check_output(
            [CLI, "import-set", "hosts", hashlib.sha256(raw).hexdigest()], input=raw, timeout=5))
        assert parsed["matched"] and len(parsed["entries"]) == 2
        for disabled in (False, True):
            records = dict(disable_hosts=disabled, ptr_from_hosts=True,
                           hosts=parsed["entries"],
                           ptr=["192.0.2.6 explicit.test"])
            with tempfile.TemporaryDirectory(dir=root) as tmp, \
                    start(Path(tmp), core, trusted, local, remote, relay, True,
                          "resolver.test", records=records) as port:
                for tcp in (False, True):
                    assert answers(port,tcp,"6.2.0.192.in-addr.arpa",12)[0][0] == 12
                    for name, kind in [("nas.home.arpa",1), ("5.2.0.192.in-addr.arpa",12)]:
                        rows = answers(port,tcp,name,kind,rcode=5 if disabled else 0)
                        assert bool(rows) != disabled
                    v6 = answers(port, tcp, "nas.home.arpa", 28, rcode=5 if disabled else 0)
                    if disabled:
                        assert not v6
                    else:
                        assert v6[0][2] == ip_address("2001:db8::5").packed
                    expected = remote.ip if disabled else "192.0.2.6"
                    assert answers(port,tcp,"site.remote.example")[0][2] == ip_address(expected).packed
            assert not local.questions
            assert remote.questions == [("site.remote.example",1)] * (2 if disabled else 0)
            assert bool(relay.targets) == disabled
    print("PASS IP-first dual-stack import, Hosts switch, manual and derived PTR, private refusal, UDP/TCP via SOCKS5")


def cname_check(core, trusted, root, contexts):
    """Observe the selected answer, not just the original QTYPE or the first alias."""
    for enabled, mode, code in [(False,"refused",None),(True,"refused",5),
                                (True,"nodata",0),(True,"nxdomain",3)]:
        with tempfile.TemporaryDirectory(dir=root) as tmp, \
                Upstream(contexts[0], "doh", "192.0.2.17") as local, \
                Upstream(contexts[1], "dot", "198.51.100.29") as remote, \
                Relay(remote.addr) as relay:
            opts = dict(cache_entries=32, cache_log=True, response_ttl_max=12,
                        local_ips=["192.0.2.0/24"], fallback_always_standby=False,
                        fallback_threshold_ms=2500, ddns_domains=["dyn.test"], ddns_ttl=3)
            nodes = [dict(transport=s.transport, server_name=n, dial_ip=HOST, port=s.addr[1])
                     for s,n in [(local,"local.test"),(remote,"resolver.test")]]
            group = dict(name="pair",path="direct",upstreams=nodes,threshold_ms=2500,
                         retry_rcodes=["NXDOMAIN","REFUSED"])
            rules = ["gray full:gray.test","fallback full:fallback.test","group:pair full:group.test"]
            filtering = dict(enabled=enabled, rules=[], response=mode, cname_domains=["AdS.test"])
            with start(Path(tmp), core, trusted, local, remote, relay, True, "resolver.test",
                       opts, filtering=filtering, ordered=rules, groups=[group]) as port:
                for name, kind, server, chain in [
                    ("middle.remote.example",1,remote,["ok.test","Edge.ADS.test","safe.test"]),
                    ("last.remote.example",28,remote,["ok.test","ads.test"]),
                    ("gray.test",1,local,["ads.test"]),
                    ("fallback.test",1,local,["sub.ads.test"]),
                    ("group.test",1,local,["ads.test"]),
                    ("dyn.test",1,local,["ads.test"]),
                    ("clean.test",1,local,["notads.test","ads.test.safe.test"]),
                    ("ads.test",1,local,[])]:  # the owner is not a CNAME target
                    ip = server.ip if kind==1 else "2001:db8::7"
                    server.records[name,kind] = (0,60,[ip],chain)
                    block = enabled and name not in ("clean.test","ads.test")
                    for tcp in (False, True):
                        rows = answers(port,tcp,name,kind,code if block else 0)
                        if block:
                            assert not rows, (name,mode,rows)
                        else:
                            assert [r[0] for r in rows] == [5] * len(chain) + [kind], (name,rows)
                            assert rows[-1][2] == ip_address(ip).packed and rows[-1][1] <= 12
                    assert server.questions.count((name,kind)) == (2 if name=="dyn.test" else 1)
                assert len(local.questions)==7 and len(remote.questions)==2, (local.questions,remote.questions)
                session = Path(tmp) / "policy.web" / "session.json"
                metrics = json.loads(subprocess.check_output([CLI, "metrics", session]))
                assert metrics["cache"]["hit"] == 7 and metrics["cache"]["bypass"] == 2, metrics
                assert metrics["blocked"] == (12 if enabled else 0), metrics
            check_connections(local, remote, relay, True)
    print("PASS CNAME targets: mixed chains, gray, fallback, group, DDNS, cached UDP/TCP and SOCKS5",flush=True)


def typed_filter_check(core, trusted, root, contexts):
    rules = ["||remote.example^$dnstype=AAAA|HTTPS|SVCB", "@@||ok.remote.example^$dnstype=AAAA",
             "@@||pass.remote.example^", "||all.test^", "@@||ok.all.test^$dnstype=A",
             "||ok.all.test^$dnstype=A", "||deny.test^$dnstype=MX|TXT|CNAME"]
    for response, code in [("nodata", 0), ("refused", 5), ("nxdomain", 3)]:
        with tempfile.TemporaryDirectory(dir=root) as tmp, \
                Upstream(contexts[0], "doh", "192.0.2.17") as local, \
                Upstream(contexts[1], "dot", "198.51.100.29") as remote, \
                Relay(remote.addr) as relay:
            records = dict(redirects=["alias.test ads.remote.example"])
            filtering = dict(enabled=True, rules=rules, response=response)
            with start(Path(tmp), core, trusted, local, remote, relay, True, "resolver.test",
                       records=records, filtering=filtering, ordered=["nxdomain qtype:65"]) as port:
                for tcp in (False, True):
                    for name, kind in [("ads.remote.example",28), ("ok.remote.example",65),
                                       ("ok.remote.example",64), ("ok.all.test",28), ("all.test",33),
                                       ("deny.test",5), ("deny.test",15), ("deny.test",16)]:
                        assert not answers(port,tcp,name,kind,code)
                    assert not any(rr[0]==28 for rr in answers(port,tcp,"alias.test",28,code))
                    assert not answers(port,tcp,"other.test",65,3)
                assert not local.questions and not remote.questions and not relay.targets
                for tcp in (False, True):
                    assert answers(port,tcp,"ok.all.test")[0][2] == ip_address(local.ip).packed
                    assert answers(port,tcp,"ads.remote.example")[0][2] == ip_address(remote.ip).packed
                    for host in ("ok.remote.example","pass.remote.example"):
                        remote.records[host,28] = (0,30,["2001:db8::1"])
                        assert answers(port,tcp,host,28)[0][2] == ip_address("2001:db8::1").packed
                assert local.questions == [("ok.all.test",1)] * 2
                assert remote.questions == [("ads.remote.example",1), ("ok.remote.example",28),
                                            ("pass.remote.example",28)] * 2
        check_connections(local, remote, relay, True)
    print("PASS dnstype UDP/TCP: scoped blocks and exceptions, alias, all three replies, direct and SOCKS5", flush=True)


def aaaa_policy_check(core, trusted, root, contexts):
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        settings = dict(suppress_upstream_aaaa=True, cache_entries=16,
                        gray_domains=["gray.test"], local_ips=["192.0.2.0/24"])
        with start(Path(tmp), core, trusted, local, remote, relay, True, "resolver.test",
                   settings, front_test=True, ordered=["remote keyword:edge"]) as port:
            for tcp in (False, True):
                for name in ("other.test","edge.test","gray.test","host.remote.example"):
                    assert not answers(port, tcp, name, 28)
                assert not answers(port,tcp,"blocked.remote.example",28,3)
                assert not answers(port,tcp,"unlisted.home.arpa",28,5)
                assert answers(port,tcp,"localhost",28)[0][2] == ip_address("::1").packed
            assert not local.questions and not remote.questions and not relay.targets
            for tcp in (False,True):
                for name, server in [("other.test",local),("edge.test",remote)]:
                    assert answers(port,tcp,name)[0][2] == ip_address(server.ip).packed
                    assert not answers(port,tcp,name,28)
            session = Path(tmp) / "policy.web" / "session.json"
            report = json.loads(subprocess.check_output([CLI,"diagnose",session,"edge.test"]))
            a,aaaa=report["families"]
            assert a["comparison"] == aaaa["comparison"] == "same"
            for transport in ("udp","tcp"):
                assert a[transport]["addresses"] == 1 and aaaa[transport]["addresses"] == 0
            assert local.questions == [("other.test",1)] and remote.questions == [("edge.test",1)]
            assert relay.targets
    print("PASS upstream AAAA suppression, privacy and filter priority, cached A via direct/SOCKS5")


def scoped_aaaa_check(core, trusted, root, contexts):
    """Observe both resolvers. Empty replies alone cannot prove suppression."""
    for global_stop in (False, True):
        with tempfile.TemporaryDirectory(dir=root) as tmp, \
                Upstream(contexts[0], "doh", "192.0.2.17") as local, \
                Upstream(contexts[1], "dot", "198.51.100.29") as remote, \
                Relay(remote.addr) as relay:
            opts = dict(cache_entries=32, suppress_upstream_aaaa=global_stop,
                        suppress_aaaa_domains=[] if global_stop else ["V4.Test","v4.test"],
                        aaaa_exceptions=["DuAL.v4.test"])
            records = dict(hosts=["host.v4.test 2001:db8::9"],
                           redirects=["in.dual.v4.test stop.v4.test","out.v4.test api.dual.v4.test"])
            filtering = dict(enabled=True,rules=["||deny.dual.v4.test^$dnstype=AAAA",
                                                   "||held.v4.test^","@@||ok.held.v4.test^"])
            with start(Path(tmp),core,trusted,local,remote,relay,True,"resolver.test",
                       opts,records=records,filtering=filtering,
                       ordered=["remote domain:v4.test"]) as port:
                for tcp in (False,True):
                    for name in ("v4.test","deep.host.v4.test","notdual.v4.test","ok.held.v4.test"):
                        assert not answers(port,tcp,name,28)
                    assert not any(row[0]==28 for row in answers(port,tcp,"in.dual.v4.test",28))
                    assert not answers(port,tcp,"deny.dual.v4.test",28,3)
                    assert not answers(port,tcp,"unknown.home.arpa",28,5)
                    assert answers(port,tcp,"host.v4.test",28)[0][2] == ip_address("2001:db8::9").packed
                assert not local.peers and not remote.peers and not relay.targets
                for name in ("dual.v4.test","api.dual.v4.test"):
                    remote.records[name,28] = (0,30,["2001:db8::12"])
                local.records["notv4.test",28] = (0,30,["2001:db8::11"])
                for tcp in (False,True):
                    assert answers(port,tcp,"v4.test")[0][2] == ip_address(remote.ip).packed
                    assert answers(port,tcp,"dual.v4.test",28)[0][2] == ip_address("2001:db8::12").packed
                    alias = answers(port,tcp,"out.v4.test",28)
                    assert [r[0] for r in alias] == [5,28] and alias[-1][2] == ip_address("2001:db8::12").packed
                    rows = answers(port,tcp,"notv4.test",28)
                    if global_stop:
                        assert not rows
                    else:
                        assert rows[0][2] == ip_address("2001:db8::11").packed
                    assert answers(port,tcp,"notv4.test")[0][2] == ip_address(local.ip).packed
                assert remote.questions == [("v4.test",1),("dual.v4.test",28),("api.dual.v4.test",28)], remote.questions
                assert local.questions == ([] if global_stop else [("notv4.test",28)]) + [("notv4.test",1)], local.questions
            check_connections(local,remote,relay,True)
    print("PASS scoped/global AAAA, suffix exceptions, redirects, filter order, cache, direct and SOCKS5 UDP/TCP",flush=True)


def srv_check(core, trusted, root, contexts):
    """SRV answers are DNS data. Never connect to the advertised targets."""
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "dot", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        service = "_sip._tcp.home.arpa"
        routed = "_sip._tcp.video.test"
        records = dict(hosts=["one.home.arpa 192.0.2.66"],
                       local_rr=[f"{service} 0 SRV 10 0 1 one.home.arpa",
                                 f"{service} 0 SRV 65535 65535 65535 two.home.arpa",
                                 f"{service} 30 TXT companion",
                                 "_sip._udp.home.arpa 86400 SRV 0 0 0 .",
                                 "_blank._udp.home.arpa 60 TXT only",
                                 "_hidden._tcp.home.arpa 60 SRV 0 0 443 hidden.test"])
        options = dict(cache_entries=128, cache_bypass_types=["SRV"], response_ttl_max=12)
        rules = [f"remote qtype:SRV full:{routed}", "local domain:video.test", "remote domain:home.arpa"]
        filtering = dict(enabled=True, rules=["||_hidden._tcp.home.arpa^$dnstype=SRV"])
        with start(Path(tmp), core, trusted, local, remote, relay, True, "resolver.test",
                   options, records=records, filtering=filtering, ordered=rules) as port:
            session = Path(tmp)/"policy.web"/"session.json"
            def srv(name, tcp):
                report = json.loads(subprocess.check_output(
                    [CLI, "query", session, name, "SRV", "tcp" if tcp else "udp"], timeout=10))
                assert report["rcode"] == 0 and not report["truncated"], report
                return sorted((r["type"], r["ttl"], r["value"]) for r in report["answers"])

            for tcp in (False, True):
                assert srv(service.upper()+".", tcp) == [
                    (33, 0, "10 0 1 one.home.arpa."), (33, 0, "65535 65535 65535 two.home.arpa.")]
                assert srv("_sip._udp.home.arpa", tcp) == [(33, 86400, "0 0 0 .")]
                assert not srv("_blank._udp.home.arpa", tcp)
                txt = answers(port, tcp, service, 16)
                assert txt == [(16, 30, b"\x09companion")], txt
                assert not answers(port, tcp, service, 1)
                assert not answers(port, tcp, "_hidden._tcp.home.arpa", 33, 3)
                assert not answers(port, tcp, "_absent._tcp.home.arpa", 33, 5)
                assert answers(port, tcp, "one.home.arpa")[0][2] == ip_address("192.0.2.66").packed
            assert not local.peers and not remote.peers and not relay.targets
            for tcp in (False, True):
                for number in (5060, 5061):
                    remote.records[routed, 33] = (0, 60, [(10, 5, number, "proxy.test")])
                    assert srv(routed, tcp) == [(33, 12, f"10 5 {number} proxy.test.")]
                assert answers(port, tcp, routed)[0][2] == ip_address(local.ip).packed
            assert remote.questions == [(routed, 33)] * 4, remote.questions
            assert local.questions == [(routed, 1)], local.questions
        check_connections(local, remote, relay, True)
    print("PASS SRV local multi-target, unavailable, empty, blocked, direct A cache, SOCKS5 DoT SRV bypass UDP/TCP", flush=True)


def local_ptr_check(core, trusted, root, contexts):
    """Manual overrides and both local sources preempt negative zones and forwarding."""
    for disabled in (False, True):
        with tempfile.TemporaryDirectory(dir=root) as tmp, \
                Upstream(contexts[0], "doh", "192.0.2.17") as local, \
                Upstream(contexts[1], "dot", "198.51.100.29") as remote, Relay(remote.addr) as relay:
            records = dict(disable_hosts=disabled, ptr_from_hosts=True, ptr_from_local_rr=True,
                           hosts=["desk.home.arpa 192.0.2.9 192.0.2.12"],
                           wildcard_hosts=["*.home.arpa 192.0.2.15"],
                           local_rr=["Dual.home.arpa 0 A 192.0.2.11", "dual.home.arpa 0 A 192.0.2.12",
                                     "dual.home.arpa 86400 AAAA 2001:0db8::11",
                                     "other.home.arpa 1 AAAA 2001:db8::11",
                                     "dual.home.arpa 86400 AAAA 2001:db8::12",
                                     "blocked.remote.example 20 A 192.0.2.13"],
                           redirects=["alias.home.arpa dual.home.arpa"],
                           ptr=["192.0.2.12 selected.home.arpa","2001:db8::11 selected.home.arpa"],
                           ptr_nxdomain=["2.0.192.in-addr.arpa","ip6.arpa"])
            opts = dict(cache_entries=128, response_ttl_max=1, suppress_upstream_aaaa=True)
            with start(Path(tmp),core,trusted,local,remote,relay,True,"resolver.test",opts,
                       records=records,front_test=True) as port:
                session = Path(tmp)/"policy.web"/"session.json"
                for tcp in (False,True):
                    for addr,ttl,target in [
                            ("192.0.2.11",0,"dual"),("192.0.2.12",60,"selected"),
                            ("2001:db8::11",60,"selected"),("2001:db8::12",86400,"dual"),
                            ("192.0.2.13",20,"blocked.remote.example")]:
                        name = ip_address(addr).reverse_pointer
                        result = json.loads(subprocess.check_output(
                            [CLI,"query",session,name,"PTR","tcp" if tcp else "udp"],timeout=10))
                        assert result["rcode"]==0 and not result["truncated"],result
                        expected = target + ("." if "." in target else ".home.arpa.")
                        assert [(r["type"],r["ttl"],r["value"]) for r in result["answers"]] == [
                            (12,ttl,expected)], result
                    host = answers(port,tcp,"9.2.0.192.in-addr.arpa",12,3 if disabled else 0)
                    assert bool(host) != disabled
                    assert not answers(port,tcp,"15.2.0.192.in-addr.arpa",12,3)
                    assert not answers(port,tcp,ip_address("2001:db8::13").reverse_pointer,12,3)
                    assert not answers(port,tcp,"42.100.51.198.in-addr.arpa",12,5)
                    assert not answers(port,tcp,"blocked.remote.example",1,3)
                assert not local.peers and not remote.peers and not relay.targets
                check_pair(port,"regular.remote.example",remote.ip)
    print("PASS local PTR via UDP/TCP: 0/86400, overrides, Hosts off/on, filter, NXDOMAIN, REFUSED, no forwarding",flush=True)


def local_rr_check(core, trusted, root, contexts):
    """Observe real replies and ensure absent types do not reach any resolver."""
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "dot", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        records = dict(hosts=["office.home.arpa 192.0.2.9"], ptr_from_hosts=True,
                       redirects=["alias.home.arpa office.home.arpa","masked.test blocked.remote.example",
                                  "web.home.arpa dual.home.arpa"],
                       ptr=["192.0.2.11 dual.home.arpa"],
                       wildcard_hosts=["*.home.arpa 192.0.2.7"],
                       local_rr=["office.home.arpa 0 TXT first  text", "office.home.arpa 0 TXT Second",
                                 "office.home.arpa 86400 MX 0 mx.test", "office.home.arpa 86400 MX 65535 spare.test",
                                 "_dmarc.home.arpa 60 TXT v=DMARC1; p=reject",
                                 "only.home.arpa 60 TXT local", "only.remote.example 30 TXT " + "x"*255,
                                 "blocked.remote.example 10 TXT never", "blocked.remote.example 10 A 192.0.2.44",
                                 "dual.home.arpa 0 A 192.0.2.11", "dual.home.arpa 0 A 192.0.2.12",
                                 "dual.home.arpa 86400 AAAA 2001:0db8:0::11", "dual.home.arpa 86400 AAAA 2001:db8::12",
                                 "dual.home.arpa 60 TXT companion", "v4.home.arpa 30 A 192.0.2.15",
                                 "v6.remote.example 10 AAAA 2001:db8::19"])
        with start(Path(tmp),core,trusted,local,remote,relay,True,"resolver.test",
                   dict(cache_entries=128,response_ttl_max=1,suppress_aaaa_domains=["dual.home.arpa","v6.remote.example"]),
                   records=records,front_test=True,
                   ordered=["remote domain:home.arpa"]) as port:
            session = Path(tmp)/"policy.web"/"session.json"
            for tcp in (False,True):
                def lookup(name, kind, rcode=0):
                    output = subprocess.check_output([CLI,"query",session,name,kind,"tcp" if tcp else "udp"])
                    report = json.loads(output)
                    assert report["rcode"] == rcode and not report["truncated"], report
                    return [(r["type"],r["ttl"],r["value"]) for r in report["answers"]]
                for kind,expected in [
                        ("A",[(1,0,"192.0.2.11"),(1,0,"192.0.2.12")]),
                        ("AAAA",[(28,86400,"2001:db8::11"),(28,86400,"2001:db8::12")])]:
                    assert sorted(lookup("DUAL.home.arpa.",kind)) == expected
                    alias=lookup("web.home.arpa",kind)
                    assert alias[0][0]==5 and sorted(alias[1:])==expected,alias
                assert lookup("dual.home.arpa","TXT")==[(16,60,'"companion"')]
                assert lookup("v6.remote.example","AAAA")==[(28,10,"2001:db8::19")]
                assert lookup("v4.home.arpa","A")==[(1,30,"192.0.2.15")]
                assert not lookup("v4.home.arpa","AAAA")  # no wildcard fill
                assert not lookup("v6.remote.example","A")  # no remote lookup
                assert not lookup("blocked.remote.example","A",3)
                assert lookup("11.2.0.192.in-addr.arpa","PTR")==[(12,60,"dual.home.arpa.")]
                assert not lookup("12.2.0.192.in-addr.arpa","PTR",5)
                assert sorted(lookup("OFFICE.home.arpa.","TXT")) == [
                    (16,0,'"Second"'),(16,0,'"first  text"')]
                assert sorted(lookup("office.home.arpa","MX")) == [
                    (15,86400,"0 mx.test."),(15,86400,"65535 spare.test.")]
                assert lookup("_dmarc.home.arpa","TXT")==[(16,60,'"v=DMARC1; p=reject"')]
                alias=lookup("alias.home.arpa","MX")
                assert alias[0][0]==5 and sorted(alias[1:])==sorted(lookup("office.home.arpa","MX")),alias
                assert answers(port,tcp,"only.remote.example",16)==[(16,30,b"\xff"+b"x"*255)]
                assert answers(port,tcp,"office.home.arpa")[0][2]==ip_address("192.0.2.9").packed
                assert lookup("9.2.0.192.in-addr.arpa","PTR")==[(12,60,"office.home.arpa.")]
                # redirect adds a CNAME even when the destination is blocked.
                # Require NXDOMAIN and exactly the alias, never the hidden TXT.
                assert lookup("masked.test", "TXT", 3) == [(5, 1, "blocked.remote.example.")]
                for name,kind,rcode in [("only.home.arpa",1,0),("only.remote.example",15,0),
                                        ("only.remote.example",28,0),("office.home.arpa",65,0),
                                        ("blocked.remote.example",16,3),
                                        ("x.only.home.arpa",16,5)]:
                    assert not answers(port,tcp,name,kind,rcode), (name,kind)
            assert not local.peers and not remote.peers and not relay.targets
            check_pair(port,"regular.remote.example",remote.ip)
    print("PASS local A/AAAA: UDP/TCP, per-family TTL 0/86400, alias, manual PTR, NODATA, no upstream",flush=True)
    print("PASS local TXT/MX: UDP/TCP, exact TTL, multi-value, alias, PTR, filter, NODATA and no upstream leak",flush=True)


def wildcard_hosts_check(core, trusted, root, contexts):
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        records = dict(hosts=["nas.home.arpa 192.0.2.9"], ptr_from_hosts=True,
                       redirects=["files.home.arpa nas.home.arpa"],
                       private_domains=["secret.lab.test"],
                       wildcard_hosts=["*.HOME.arpa 192.0.2.7 2001:db8::7",
                                       "*.remote.example 192.0.2.8", "*.lab.test 192.0.2.4"])
        with start(Path(tmp), core, trusted, local, remote, relay, True, "resolver.test",
                   front_test=True, records=records) as port:
            for tcp in (False, True):
                for name, kind, ip in [("pc.home.arpa",1,"192.0.2.7"),
                                       ("pc.home.arpa",28,"2001:db8::7"),
                                       ("nas.home.arpa",1,"192.0.2.9"),
                                       ("files.home.arpa",1,"192.0.2.9"),
                                       ("x.remote.example",1,"192.0.2.8")]:
                    rows = answers(port,tcp,name,kind)
                    assert rows and rows[-1][2] == ip_address(ip).packed, (name,kind)
                for name, kind, code in [("home.arpa",1,5), ("deep.pc.home.arpa",1,5),
                                         ("secret.lab.test",1,5), ("pc.home.arpa",16,0),
                                         ("blocked.remote.example",1,3), ("nas.home.arpa",28,0),
                                         ("x.remote.example",28,0), ("7.2.0.192.in-addr.arpa",12,5)]:
                    assert not answers(port,tcp,name,kind,rcode=code), (name,kind)
            assert not local.questions and not remote.questions and not relay.targets
            for name in ("remote.example", "deep.x.remote.example"):
                assert answers(port,False,name)[0][2] == ip_address(remote.ip).packed
            assert remote.questions == [("remote.example",1),("deep.x.remote.example",1)]
    print("PASS wildcard Hosts A/AAAA, exact entries, redirect, private refusal, filter, PTR, no miss leak")


def wildcard_check(core, trusted, root, contexts):
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        rules = ["local full:keep.video.test", "remote wildcard:*.ViDeO.test",
                 "local wildcard:.video.test", "remote wildcard:+.video.test",
                 "remote wildcard:cdn.*.lab.test", "remote wildcard:*.home.arpa"]
        cases = [("keep.video.test",local,1), ("a.video.test",remote,2),
                 ("a.b.video.test",local,3), ("video.test",remote,4),
                 ("cdn.x.lab.test",remote,5), ("cdn.a.b.lab.test",local,"-"),
                 ("a.avideo.test",local,"-")]
        with start(Path(tmp),core,trusted,local,remote,relay,True,"resolver.test",ordered=rules) as port:
            plan = "".join(f"{name} A {'local' if server is local else 'remote'} {line}\n"
                           for name, server, line in cases) + "secret.home.arpa A refused -\n"
            result = json.loads(subprocess.check_output(
                [CLI,"route-check",Path(tmp)/"policy.json"],input=plan.encode(),timeout=5))
            assert result["passed"] == len(cases) + 1
            for tcp in (False,True):
                for name, server, _ in cases:
                    assert answers(port,tcp,name)[0][2] == ip_address(server.ip).packed, name
                assert not answers(port,tcp,"secret.home.arpa",rcode=5)
            for upstream in (local,remote):
                assert upstream.questions == [(n,1) for n,s,_ in cases if s is upstream] * 2
            assert relay.targets
    print("PASS wildcard route boundaries, ordered exceptions, no private forwarding, UDP/TCP")


def typed_route_check(core, trusted, root, contexts):
    """Use the actual question stream to distinguish routing from a cached or empty answer."""
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "dot", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        rules = ["local qtype:A domain:video.test", "local qtype:A keyword:edge",
                 "group:video qtype:AAAA wildcard:*.video.test",
                 "remote qtype:HTTPS full:cdn.video.test", "nxdomain qtype:65",
                 "remote qtype:TXT regexp:^cdn[.]video[.]test$", "local domain:video.test"]
        group = dict(name="video",path="remote",upstreams=[
            dict(transport="dot",server_name="resolver.test",dial_ip=HOST,port=remote.addr[1])])
        records = dict(redirects=["alias.test cdn.video.test"])
        name = "cdn.video.test"
        remote.records[name,28] = (0,30,["2001:db8::29"])
        local.records["x.cdn.video.test",28] = (0,30,["2001:db8::17"])
        with start(Path(tmp),core,trusted,local,remote,relay,True,"resolver.test",
                   records=records,ordered=rules,groups=[group]) as port:
            for tcp in (False,True):
                assert answers(port,tcp,name,1)[0][2] == ip_address(local.ip).packed
                assert answers(port,tcp,name,28)[0][2] == ip_address("2001:db8::29").packed
                assert answers(port,tcp,"alias.test",28)[-1][2] == ip_address("2001:db8::29").packed
                assert answers(port,tcp,"x.cdn.video.test",28)[0][2] == ip_address("2001:db8::17").packed
                for kind in [65,16,15,64,5]:
                    assert not answers(port,tcp,name,kind)
                assert not answers(port,tcp,"other.video.test",65,3)
                assert not answers(port,tcp,"edge.home.arpa",1,5)
            assert local.questions == [(name,1),("x.cdn.video.test",28),(name,15),(name,64),(name,5)] * 2, local.questions
            assert remote.questions == [(name,28),(name,28),(name,65),(name,16)] * 2, remote.questions
            plan = ("cdn.video.test A local 1\nalias.test AAAA group:video 3\n"
                    "cdn.video.test HTTPS remote 4\nother.video.test HTTPS nxdomain 5\n"
                    "cdn.video.test TXT remote 6\ncdn.video.test MX local 7\nedge.home.arpa A refused -")
            report=json.loads(subprocess.check_output([CLI,"route-check",Path(tmp)/"policy.json"],input=plan.encode()))
            assert report["passed"]==7
        check_connections(local,remote,relay,True)
    print("PASS typed routes: UDP/TCP, direct DoH, group and SOCKS5 DoT, alias, legacy HTTPS reject and query counts",flush=True)


def ordered_pair_check(core, trusted, root, contexts):
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[0], "doh", local.ip) as local2, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, \
            Upstream(contexts[1], "doh", remote.ip) as remote2, \
            Relay(remote.addr) as relay:
        with start(Path(tmp), core, trusted, local, remote, relay, False, "resolver.test",
                   resolution={"upstream_log":True}, pair=(local2, remote2)) as port:
            for tcp in (False, True):
                for name, ip in [("keep.remote.example", local.ip),
                                 ("xtrustme.remote.example", local.ip),
                                 ("child.keep.remote.example", remote.ip),
                                 ("unknown.test", local.ip)]:
                    assert answers(port, tcp, name)[0][2] == socket.inet_aton(ip)
                assert not answers(port, tcp, "child.remote.example", 65, 3)
            for name, kind, route, lines in [
                    ("xtrustme.remote.example", "A", "local", [2,4,5]),
                    ("child.remote.example", "HTTPS", "nxdomain", [3,4,5])]:
                result = json.loads(subprocess.check_output(
                    [CLI, "explain", Path(tmp)/"policy.json", name, kind, "--proxy", "off"]))
                assert result["route"] == route and result["rule"] == lines[0]
                assert [m["rule"] for m in result["ordered_trace"]["matches"]] == lines
            plan = (b"keep.remote.example A local 1\nxtrustme.remote.example A local 2\n"
                    b"child.remote.example HTTPS nxdomain 3\nchild.keep.remote.example A remote 4\n"
                    b"unknown.test A gray -\n")
            batch = json.loads(subprocess.check_output([CLI,"route-check",Path(tmp)/"policy.json"],input=plan))
            assert batch["passed"] == batch["total"] == 5
            print("PASS ordered offline batch matches five UDP/TCP outcomes")
            # A single fast response does not establish fan-out. Require each
            # controlled upstream to have seen the matching names only.
            for _ in range(50):
                if all(s.requests for s in (local, local2, remote, remote2)):
                    break
                time.sleep(.02)
            for s in (local, local2):
                assert s.requests and {r[1] for r in s.requests} <= {
                    "keep.remote.example", "xtrustme.remote.example", "unknown.test"}
            for s in (remote, remote2):
                assert {r[1] for r in s.requests} == {"child.keep.remote.example"}
            remote.stop()
            check_pair(port, "remote.example", remote2.ip)
            session = Path(tmp) / "policy.web" / "session.json"
            def verify_members(expected, failures):
                for _ in range(40):
                    stats = json.loads(subprocess.check_output([CLI,"metrics",session]))["upstreams"]
                    row, = [r for r in stats["rows"] if r["id"].startswith("remote-2-")]
                    counts = {e["member"]:e["warnings"] for e in stats["member_errors"] if e["id"] == row["id"]}
                    if counts == expected and row["failed"] == failures:
                        return
                    time.sleep(.025)
                raise AssertionError((counts,row))
            verify_members({1:2},0)
            remote2.stop()
            before = len(local.requests), len(local2.requests)
            check_pair(port, "fresh.remote.example")
            verify_members({1:4,2:2},2)
            print("PASS parallel warnings: 2 on first (batch succeeds), then 2 each (batch fails)",flush=True)
            assert (len(local.requests), len(local2.requests)) == before
    print("PASS parallel DoH, ordered rules, qtype, gray default, one/both down", flush=True)


def proxied_pair_check(core, trusted, root, contexts, openssl):
    """Compare the sockets accepted at *each* remote with the pinned relay."""
    # Each responder installs its own SNI callback on its TLS context.
    other, ca = make_identity(root, openssl)
    bundle = ca.parent / "pair.pem"
    bundle.write_bytes(trusted.read_bytes() + ca.read_bytes())
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[0], "doh", local.ip) as local2, \
            Upstream(contexts[1], "doh", "198.51.100.29") as first, \
            Upstream(other, "doh", "198.51.100.30") as second, \
            Relay(first.addr, secondary=second.addr) as relay:
        with start(Path(tmp), core, bundle, local, first, relay, True, "resolver.test",
                   pair=(local2, second)) as port:
            # Wait for the losing branch too. An answer alone cannot identify both paths.
            for tcp in (False, True):
                name = ("tcp" if tcp else "udp") + ".remote.example"
                item, = answers(port, tcp, name)
                assert item[2] in {socket.inet_aton(s.ip) for s in (first, second)}
                for _ in range(100):
                    if all((name, 1) in s.questions for s in (first, second)):
                        break
                    time.sleep(.01)
                assert all((name, 1) in s.questions for s in (first, second))
            first.stop()
            check_pair(port, "survivor.remote.example", second.ip)
            relay.stop()
            before = len(second.questions)
            check_pair(port, "outage.remote.example")
            assert len(second.questions) == before and not local.peers and not local2.peers
            for server in (first, second):
                assert server.peers and sorted(server.peers) == sorted(relay.by_target[server.addr])
                assert server.snis and all(name == "resolver.test" for _, name in server.snis)
            assert set(relay.targets) == {first.addr, second.addr}
    print("PASS two DoH relay paths, one survivor, then proxy-down SERVFAIL without direct peers", flush=True)


def fallback_checks(core, trusted, root, contexts):
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        with start(Path(tmp), core, trusted, local, remote, relay, True,
                   "resolver.test", standby=True) as port:
            def lookup(name, tcp, expected, kind=1):
                rows = answers(port, tcp, name, kind, 0 if expected else 2)
                assert [r[2] for r in rows] == [ip_address(ip).packed for ip in expected], name

            for tcp in (False, True):
                lookup("cdn7.test", tcp, [remote.ip])
                assert not local.questions
            predicted = json.loads(subprocess.check_output(
                [CLI, "explain", Path(tmp)/"policy.json", "cdn7.test", "A", "--proxy", relay.addr[0]+":"+str(relay.addr[1])]))
            assert predicted["rule"] == 2 and predicted["route"] == "remote"
            assert predicted["ordered_trace"]["tagged"] == [1]
            assert predicted["ordered_trace"]["matches"] == [{"kind":"regexp","rule":2}]
            for tcp in (False, True):
                lookup("fast.test", tcp, [local.ip])
                for name, ips, expected in [
                        ("mixed.test", [local.ip, remote.ip], [local.ip, remote.ip]),
                        ("outside.test", [remote.ip], [remote.ip]),
                        ("denied.test", [local.ip, "203.0.113.1"], [remote.ip]),
                        ("empty.test", [], [remote.ip])]:
                    local.records[name, 1] = (0, 60, ips)
                    lookup(name, tcp, expected)
                local.records["negative.test", 1] = (3, 60, [])
                lookup("negative.test", tcp, [remote.ip])
                remote.records["v6.test", 28] = (0, 60, ["2001:db8::8"])
                lookup("v6.test", tcp, ["2001:db8::8"], 28)
            # Both standby queries must actually be observed. A cache hit or
            # an explanation alone cannot establish what reached the upstream.
            for name in ("mixed.test", "outside.test", "empty.test", "negative.test", "denied.test"):
                assert (name, 1) in local.questions and (name, 1) in remote.questions
            original = local.answer

            def delayed(*args):
                time.sleep(1.5)
                return original(*args)

            local.answer = delayed
            before = time.monotonic()
            lookup("slow.test", True, [remote.ip])
            elapsed = time.monotonic() - before
            assert .4 < elapsed < 1.45, elapsed
            local.stop()
            check_pair(port, "outage.test", remote.ip)
            relay.stop()
            check_pair(port, "both-down.test")
            check_pair(port, "remote.example")
            assert set(relay.targets) == {remote.addr}
            assert sorted(remote.peers) == sorted(relay.peers)
        print(f"PASS fallback mixed, rejected, negative, AAAA, delay {elapsed:.3f}s, outages, regex", flush=True)


def timed_rule_checks(core, trusted, root, contexts):
    """Measure actual requests at both TLS endpoints, including the SOCKS5 route."""
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay:
        local.doh_path, remote.doh_path = "/local/query", "/team/profile-2"
        settings = dict(local_ips=["192.0.2.0/24", "2001:db8::/48"],
                        remote_ips=["192.0.2.99"], deny_ips=["203.0.113.9"],
                        fallback_threshold_ms=250, fallback_always_standby=False,
                        fallback_require_all=True)
        ordered = ["remote full:private.group.test", "gray keyword:cdn",
                   "fallback domain:group.test", "local domain:test"]
        with start(Path(tmp), core, trusted, local, remote, relay, True,
                   "resolver.test", settings, ordered=ordered) as port:
            def check(name, tcp, expected, kind=1):
                result = answers(port, tcp, name, kind, 0 if expected else 2)
                assert [r[2] for r in result] == [ip_address(ip).packed for ip in expected], name

            local.records["v6.group.test", 28] = (0, 30, ["2001:db8::1", "2001:db8:1::1"])
            remote.records["v6.group.test", 28] = (0, 30, ["2001:db8:1::2"])
            for tcp in (False, True):
                check("fast.group.test", tcp, [local.ip])
                check("cdn.group.test", tcp, [local.ip])
                check("private.group.test", tcp, [remote.ip])
                check("v6.group.test", tcp, ["2001:db8:1::2"], 28)
                for label, ips in [("mixed", [local.ip, remote.ip]), ("empty", []),
                                   ("prefer", ["192.0.2.99"]), ("deny", ["203.0.113.9"])]:
                    name = label + ".group.test"
                    local.records[name, 1] = (0, 30, ips)
                    check(name, tcp, [remote.ip])
                    assert (name, 1) in local.questions and (name, 1) in remote.questions
            assert ("private.group.test", 1) not in local.questions
            assert ("v6.group.test", 28) in local.questions
            original = local.answer

            def slow(*args):
                time.sleep(1.25)
                return original(*args)

            local.answer = slow
            before = time.monotonic()
            check("late.group.test", True, [remote.ip])
            elapsed = time.monotonic() - before
            assert .20 < elapsed < 1.2, elapsed
            local.stop()
            check("outage.group.test", False, [remote.ip])
            relay.stop()
            check("lost.group.test", True, [])
            for name in ("fast.group.test", "cdn.group.test"):
                assert local.questions.count((name, 1)) == 2
                assert (name, 1) not in remote.questions
            assert set(relay.targets) == {remote.addr} and sorted(remote.peers) == sorted(relay.peers)
        print(f"PASS scoped gray/fallback, delayed {elapsed:.3f}s, strict A/AAAA, custom DoH paths, SOCKS5 and outages", flush=True)


def required_proxy_checks(core, trusted, root, contexts):
    """The base policy is direct. start supplies a synthetic --proxy on status."""
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "dot", "192.0.2.11") as first, \
            Upstream(contexts[1], "doh", "198.51.100.22") as second, \
            Relay(first.addr, secondary=second.addr) as relay:
        nodes = [dict(transport=s.transport, dial_ip=HOST, port=s.addr[1], server_name=name)
                 for s,name in [(first,"local.test"), (second,"resolver.test")]]
        groups = [dict(name="pair", path="require_socks5", upstreams=nodes, concurrent=2),
                  dict(name="retry", path="require_socks5", upstreams=nodes)]
        ordered = [f"group:{g['name']} domain:{g['name']}.test" for g in groups]
        with start(Path(tmp), core, trusted, first, second, relay, True, "resolver.test",
                   dict(upstream_log=True), groups=groups, ordered=ordered) as port:
            for tcp in (False, True):
                prefix = "tcp" if tcp else "udp"
                key = (prefix + ".pair.test",1)
                row, = answers(port,tcp,*key)
                assert row[2] in (ip_address(first.ip).packed,ip_address(second.ip).packed)
                for _ in range(100):
                    if all(key in s.questions for s in (first,second)):
                        break
                    time.sleep(.01)
                assert all(key in s.questions for s in (first,second))
                key = (prefix + ".retry.test",28)
                first.records[key] = (2,0,[])
                second.records[key] = (0,30,["2001:db8::22"])
                row, = answers(port,tcp,*key)
                assert row[2] == ip_address("2001:db8::22").packed
                assert all(key in s.questions for s in (first,second))
            relay.stop()
            before = [(len(s.peers),len(s.questions)) for s in (first,second)]
            for suffix in ("closed.pair.test","closed.retry.test"):
                check_pair(port,suffix)
            assert before == [(len(s.peers),len(s.questions)) for s in (first,second)]
            for server,name in [(first,"local.test"),(second,"resolver.test")]:
                assert server.peers and sorted(server.peers)==sorted(relay.by_target[server.addr])
                assert server.snis and all(sni == name for _,sni in server.snis)
            assert not relay.errors
            # The same TLS server is still reachable on an explicitly local route.
            check_pair(port,"local.example",first.ip)
        for options in ([], ["--no-web"]):
            rejected = subprocess.run([CLI,"run",Path(tmp)/"policy.json",Path(tmp)/"config.json",
                                       core,*options,"--proxy","off"],capture_output=True,timeout=5)
            assert rejected.returncode == 1 and b"require_socks5" in rejected.stderr
        print("PASS required SOCKS5: both parallel peers, DoT to DoH backup, closed relay SERVFAIL, local control and --proxy off refusal",flush=True)


def group_standby_checks(core, trusted, root, contexts):
    """Hold the primary open to distinguish early dispatch from early adoption."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.10") as first, \
            Upstream(contexts[1], "dot", "198.51.100.20") as second, \
            Upstream(contexts[0], "doh", "192.0.2.30") as third, \
            Relay(first.addr, secondary=second.addr) as relay:
        servers = first, second, third
        nodes = [dict(transport=s.transport, server_name="resolver.test" if s is second else "local.test",
                      dial_ip=HOST, port=s.addr[1]) for s in servers]
        groups = [
            dict(name="lazy", path="direct", upstreams=nodes, threshold_ms=2500),
            dict(name="eager", path="direct", upstreams=nodes, threshold_ms=2500, always_standby=True),
            dict(name="pair", path="direct", upstreams=nodes, threshold_ms=2500, concurrent=2, always_standby=True),
            dict(name="tunnel", path="remote", upstreams=nodes[:2], threshold_ms=500, always_standby=True)]
        ordered = [f"group:{g['name']} domain:{g['name']}.test" for g in groups]
        opts = dict(cache_entries=4096,upstream_log=True)
        with start(Path(tmp),core,trusted,first,second,relay,True,"resolver.test",opts,
                   ordered=ordered,groups=groups) as port, ThreadPoolExecutor(1) as pool:
            def received(key, members):
                deadline = time.monotonic() + 1
                while not all(key in s.questions for s in members) and time.monotonic() < deadline:
                    time.sleep(.01)
                assert all(key in s.questions for s in members), key

            key = ("cold.lazy.test",1)
            assert answers(port,False,*key)[0][2] == ip_address(first.ip).packed
            assert key not in second.questions + third.questions
            original = first.answer
            for name, members, timed in [("all.eager.test",servers,False),("via.tunnel.test",servers[:2],True)]:
                key = (name,1)
                release = Event()
                def held(*args):
                    reply = original(*args)
                    release.wait(3)
                    return reply
                first.answer = held
                before = time.monotonic()
                job = pool.submit(answers,port,timed,*key)
                try:
                    received(key,members)
                    seen = time.monotonic() - before
                    assert seen < (.5 if timed else 2.5) and not job.done(), (key,seen)
                    if timed:
                        row, = job.result(timeout=2)
                        elapsed = time.monotonic() - before
                        assert elapsed >= .45 and row[2] == ip_address(second.ip).packed, (elapsed,row)
                        print(f"PASS standby SOCKS5: both queries by {seen:.3f}s, 500 ms backup returned at {elapsed:.3f}s",flush=True)
                finally:
                    release.set()
                    first.answer = original
                row, = job.result(timeout=3)
                assert row[2] in [ip_address(s.ip).packed for s in members]
                assert answers(port,not timed,*key)[0][2] == row[2]
                assert all(s.questions.count(key)==1 for s in members)
            key = ("parallel.pair.test",28)
            for s in (first,second):
                s.records[key] = (2,0,[])
            third.records[key] = (0,30,["2001:db8::3"])
            assert answers(port,True,*key)[0][2] == ip_address("2001:db8::3").packed
            received(key,servers)
            assert all(s.questions.count(key)==1 for s in servers)
            for server in servers[:2]:
                peers = [peer for peer,name,_ in server.requests if name == "via.tunnel.test"]
                assert len(peers)==1 and peers[0] in relay.by_target[server.addr]
            assert not relay.errors
            relay.stop()
            check_pair(port,"closed.tunnel.test")
            assert all(not any(q.endswith("closed.tunnel.test") for q,_ in s.questions) for s in servers)
        print("PASS group standby: three batches before primary release, parallel AAAA, warm hits and closed SOCKS5",flush=True)


def group_rcode_checks(core, trusted, root, contexts):
    """Observe which resolver gets the query, including when a cached reply masks a retry."""
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.10") as first, \
            Upstream(contexts[1], "dot", "198.51.100.20") as second, \
            Relay(first.addr, secondary=second.addr) as relay:
        nodes = [dict(transport=s.transport, server_name=n, dial_ip=HOST, port=s.addr[1])
                 for s, n in [(first, "local.test"), (second, "resolver.test")]]
        groups = [dict(name=key, path="remote", upstreams=nodes, threshold_ms=2500,
                       retry_rcodes=codes) for key, codes in [("nx", ["NXDOMAIN"]), ("keep", [])]]
        groups.append(dict(name="empty", path="remote", upstreams=nodes, threshold_ms=2500,
                           retry_rcodes=[], retry_empty_address=True))
        groups.append(dict(name="single", path="remote", upstreams=nodes[:1], answer_allow_ips=[second.ip]))
        groups.append(dict(name="scoped", path="require_socks5", upstreams=nodes, threshold_ms=2500,
                           retry_rcodes=[], answer_deny_ips=["192.0.2.8/30","2001:db8:1::/48"]))
        groups.append(dict(name="bounded", path="remote", upstreams=nodes, threshold_ms=2500,
                           retry_rcodes=[], answer_allow_ips=["198.51.100.0/24","2001:db8::/48","203.0.113.1"]))
        ordered = [f"group:{g['name']} domain:{g['name']}.test" for g in groups]
        opts = dict(cache_entries=32, deny_ips=["203.0.113.1"])
        with start(Path(tmp), core, trusted, first, second, relay, True, "resolver.test",
                   opts, ordered=ordered, groups=groups) as port:
            for tcp in (False, True):
                suffix = "tcp" if tcp else "udp"
                for key, code in [("nx", 2), ("nx", 5), ("nx", 0), ("keep", 3), ("keep", 2)]:
                    name = f"{suffix}{code}.{key}.test"
                    first.records[name, 1] = (code, 30, [])
                    assert not answers(port, tcp, name, rcode=code)
                    assert (name, 1) in first.questions and (name, 1) not in second.questions
                name = suffix + ".nx.test"
                first.records[name, 1] = (3, 30, [])
                for stream in (tcp, not tcp):
                    row, = answers(port, stream, name)
                    assert row[2] == ip_address(second.ip).packed
                assert all(s.questions.count((name, 1)) == 1 for s in (first, second))
            # Selected NOERROR lacking the requested address, through the
            # same SOCKS5 relay on both batches. The positive answer is cached.
            for kind, ip in [(1,second.ip),(28,"2001:db8::20")]:
                for label, chain in [("none",[]),("alias",["alias.test"])]:
                    key = (label + ".empty.test",kind)
                    first.records[key] = (0,30,[],chain)
                    second.records[key] = (0,30,[ip])
                    for tcp in (False, True):
                        row, = answers(port,tcp,*key)
                        assert row[0] == kind and row[2] == ip_address(ip).packed, row
                    assert all(s.questions.count(key) == 1 for s in (first,second)), key
            for kind, code in [(1,3),(28,2),(1,5),(16,0),(65,0),(5,0)]:
                key = (f"keep{code}.empty.test",kind)
                first.records[key] = (code,30,[])
                assert not answers(port,True,*key,rcode=code)
                assert key in first.questions and key not in second.questions
            key = ("positive.empty.test",1)
            first.records[key] = (0,30,[first.ip],["alias.test"])
            assert [r[0] for r in answers(port,True,*key)] == [5,1] and key not in second.questions
            key = ("last.empty.test",28)
            assert not answers(port,False,*key)
            assert all(s.questions.count(key) == 1 for s in (first,second))
            key = ("unsafe.empty.test",1)
            first.records[key] = (0,30,[])
            second.records[key] = (0,30,["203.0.113.1"])
            assert not answers(port,True,*key,rcode=2)
            assert all(key in s.questions for s in (first,second))
            print("PASS empty address: A/AAAA, alias only, cached UDP/TCP, final empty/denied, other types and RCODEs via SOCKS5",flush=True)
            for kind, good, bad in [(1, second.ip, first.ip), (28, "2001:db8::2", "2001:db8:1::2")]:
                key = ("mixed.bounded.test", kind)
                first.records[key] = (0,30,[good,bad],["alias.test"])
                second.records[key] = (0,30,[good])
                for tcp in (False,True):
                    row, = answers(port,tcp,*key)
                    assert row[2] == ip_address(good).packed
                assert all(s.questions.count(key)==1 for s in (first,second))
                # No rejected response (including the last batch) may warm the cache.
                key = ("retry.bounded.test",kind)
                first.records[key] = second.records[key] = (0,30,[bad])
                assert not answers(port,True,*key,rcode=2)
                first.records[key] = (0,30,[good])
                row, = answers(port,False,*key)
                assert row[2] == ip_address(good).packed
                assert first.questions.count(key)==2 and second.questions.count(key)==1
            for code in (0,3):
                key = (f"empty{code}.bounded.test",1)
                first.records[key] = (code,30,[])
                assert not answers(port,False,*key,rcode=code)
                assert key in first.questions and key not in second.questions
            key = ("single.test",1)
            assert not answers(port,False,*key,rcode=2)
            first.records[key] = (0,30,[second.ip])
            assert answers(port,True,*key)[0][2] == ip_address(second.ip).packed
            assert first.questions.count(key)==2 and key not in second.questions
            key = ("deny.bounded.test",1)
            first.records[key] = (0,30,["203.0.113.1"])
            assert answers(port,True,*key)[0][2] == ip_address(second.ip).packed
            assert all(key in s.questions for s in (first,second))
            print("PASS group ranges: mixed A/AAAA and CNAME, SOCKS5 backup, global deny, final SERVFAIL and recovery",flush=True)
            # Same synthetic address can be used in another group, but no
            # rejected mixed answer may enter this group's cache.
            for kind, bad, good in [(1, first.ip, second.ip), (28, "2001:db8:1::9", "2001:db8:2::9")]:
                control = ("control.keep.test",kind)
                first.records[control] = (0,30,[bad])
                assert answers(port,False,*control)[0][2] == ip_address(bad).packed
                assert control not in second.questions
                key = ("mixed.scoped.test",kind)
                first.records[key] = (0,30,[good,bad],["hop.test"])
                second.records[key] = (0,30,[good])
                for tcp in (True,False):
                    row, = answers(port,tcp,*key)
                    assert row[0] == kind and row[2] == ip_address(good).packed
                assert all(s.questions.count(key)==1 for s in (first,second))
                key = ("retry.scoped.test",kind)
                first.records[key] = second.records[key] = (0,30,[bad])
                assert not answers(port,False,*key,rcode=2)
                first.records[key] = (0,30,[good])
                assert answers(port,True,*key)[0][2] == ip_address(good).packed
                assert first.questions.count(key)==2 and second.questions.count(key)==1
            key = ("global.scoped.test",1)
            first.records[key] = (0,30,["203.0.113.1"])
            assert answers(port,True,*key)[0][2] == ip_address(second.ip).packed
            assert all(key in s.questions for s in (first,second))
            key = ("negative.scoped.test",1)
            first.records[key] = (3,30,[])
            assert not answers(port,False,*key,rcode=3) and key not in second.questions
            print("PASS group deny: SOCKS5 A/AAAA mixed, scope, global, negative, cache and SERVFAIL recovery",flush=True)
            name = "last.nx.test"
            for s in (first, second):
                s.records[name, 28] = (3, 30, [])
            assert not answers(port, True, name, 28, 3)
            assert all((name, 28) in s.questions for s in (first, second))
            first.records["deny.keep.test", 1] = (0, 30, ["203.0.113.1"])
            assert answers(port, False, "deny.keep.test")[0][2] == ip_address(second.ip).packed
            first.stop()
            check_pair(port, "down.keep.test", second.ip)
            relay.stop()
            before = len(second.questions)
            check_pair(port, "closed.nx.test")
            assert len(second.questions) == before
        for server in (first, second):
            assert server.peers and sorted(server.peers) == sorted(relay.by_target[server.addr])
    print("PASS group RCODEs: NXDOMAIN retry, cache, last batch, retained errors, deny, transport and SOCKS5 loss", flush=True)


def group_checks(core, trusted, root, contexts):
    """Use distinct TLS responders to prove order, fan-out and route isolation."""
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "doh", "192.0.2.10") as first, \
            Upstream(contexts[0], "doh", "192.0.2.11") as second, \
            Upstream(contexts[0], "doh", "192.0.2.12") as third, \
            Upstream(contexts[1], "dot", "198.51.100.20") as remote, \
            Relay(remote.addr) as relay:
        def endpoint(s):
            return dict(transport=s.transport, server_name="resolver.test" if s is remote else "local.test",
                        dial_ip=HOST, port=s.addr[1])
        def imported(kind, text):
            raw = text.encode()
            digest = hashlib.sha256(raw).hexdigest()
            parsed = json.loads(subprocess.check_output([CLI, "import-set", kind, digest], input=raw))
            assert parsed["matched"]
            return parsed["entries"]

        domains = imported("domain_set", "# synthetic\nfull:private.group.test\ngroup.test\n")
        ordered = ["remote " + domains[0], "group:series " + domains[1],
                   "group:pair domain:pair.test", "group:tunnel domain:tunnel.test",
                   "group:negative domain:negative.test"]
        groups = [
            dict(name="series", path="direct", upstreams=list(map(endpoint, (first, second, third))),
                 concurrent=1, threshold_ms=250),
            dict(name="pair", path="direct", upstreams=list(map(endpoint, (second, third, first))),
                 concurrent=2, threshold_ms=250),
            # The relay will refuse the first destination. Neither may be dialed directly.
            dict(name="tunnel", path="remote", upstreams=list(map(endpoint, (third, remote)))),
            dict(name="negative", path="direct", upstreams=list(map(endpoint, (second, third, first))),
                 concurrent=2, threshold_ms=2500, retry_rcodes=["NXDOMAIN"],retry_empty_address=True,
                 answer_allow_ips=[first.ip,"192.0.2.129"],answer_deny_ips=["192.0.2.129"])]
        settings = dict(cache_entries=100, deny_ips=imported("ip_set", "203.0.113.9\n"),
                        ddns_domains=["dyn.group.test"], ddns_ttl=4, upstream_log=True)
        with start(Path(tmp), core, trusted, first, remote, relay, True,
                   "resolver.test", settings, ordered=ordered, groups=groups) as port:
            def check(name, server, tcp=False):
                rows = answers(port, tcp, name, rcode=0 if server else 2)
                if not server:
                    assert not rows
                    return
                assert len(rows) == 1 and rows[0][2] == ip_address(server.ip).packed, name
                return rows[0][1]

            for tcp in (False, True):
                check("hot.group.test", first, tcp)
                assert check("dyn.group.test", first, tcp) == 4
            assert first.questions.count(("hot.group.test", 1)) == 1
            assert first.questions.count(("dyn.group.test", 1)) == 2
            assert not second.questions and not third.questions
            for name, code in (("nx.group.test", 3), ("empty.group.test", 0)):
                first.records[name, 1] = (code, 30, [])
                assert not answers(port, False, name, rcode=code)
            for name, result in (("bad.group.test", (0, 30, ["203.0.113.9"])),
                                 ("retry.group.test", (2, 0, [])), ("refused.group.test", (5, 0, []))):
                first.records[name, 1] = result
                check(name, second, True)
            first.records["last.group.test", 1] = (2, 0, [])
            second.records["last.group.test", 1] = (5, 0, [])
            check("last.group.test", third)
            assert third.questions == [("last.group.test", 1)]
            assert ("nx.group.test", 1) not in second.questions and ("empty.group.test", 1) not in second.questions
            check("private.group.test", remote)
            assert ("private.group.test", 1) not in first.questions
            check("play.tunnel.test", remote, True)
            assert third.addr in relay.targets and remote.addr in relay.targets
            assert ("play.tunnel.test", 1) not in third.questions
            relay.stop()
            check("out.tunnel.test", None)
            assert ("out.tunnel.test", 1) not in third.questions + remote.questions + first.questions
            rows = answers(port, False, "both.pair.test")
            assert rows[0][2] in (ip_address(second.ip).packed, ip_address(third.ip).packed)
            for _ in range(50):
                if all(("both.pair.test", 1) in s.questions for s in (second, third)):
                    break
                time.sleep(.01)
            assert all(("both.pair.test", 1) in s.questions for s in (second, third))
            assert ("both.pair.test", 1) not in first.questions
            # Identical negative results avoid assuming an arrival order.
            for code in (3,0):
                key = (f"both{code}.negative.test", 1)
                for server in (second, third):
                    server.records[key] = (code, 30, [])
                check(key[0], first, True)
                for _ in range(50):
                    if all(key in server.questions for server in (second, third)):
                        break
                    time.sleep(.01)
                assert all(server.questions.count(key) == 1 for server in (first, second, third))
            print("PASS parallel NXDOMAIN and NODATA batches to direct DoH backup", flush=True)
            key = ("range.negative.test",1)
            check(key[0],first)
            for _ in range(50):
                if all(key in s.questions for s in (second,third)):
                    break
                time.sleep(.01)
            assert all(s.questions.count(key)==1 for s in (first,second,third))
            print("PASS parallel direct DoH answers outside group range reach allowed backup",flush=True)
            key = ("denied.negative.test",1)
            for server in (second,third):
                server.records[key] = (0,30,["192.0.2.129"])
            for tcp in (False,True):
                check(key[0],first,tcp)
            for _ in range(50):
                if all(key in s.questions for s in (second,third)):
                    break
                time.sleep(.01)
            assert all(s.questions.count(key)==1 for s in (first,second,third))
            print("PASS group deny: parallel direct DoH, deny inside allowed list, backup cached",flush=True)
            original = first.answer

            def slow(*args):
                time.sleep(1)
                return original(*args)

            first.answer = slow
            before = time.monotonic()
            check("late.group.test", second, True)
            elapsed = time.monotonic() - before
            assert .19 < elapsed < .95, elapsed
            first.stop()
            second.stop()
            check("fail.group.test", third)
            third.stop()
            check("dead.group.test", None, True)
            session = Path(tmp) / "policy.web" / "session.json"
            stats = json.loads(subprocess.check_output([CLI,"metrics",session]))["upstreams"]
            rows = {r["id"].split("-")[0]:r for r in stats["rows"]}
            assert rows["g1b1"]["nxdomain"] == 1 and rows["g1b1"]["servfail"] == 2, rows
            assert rows["g1b1"]["refused"] == 1 and rows["g1b3"]["errors"] >= 1, rows
            assert rows["g2b1"]["width"] == 2 and rows["g2b1"]["attempts"] == 1, rows
            assert "g2b2" not in rows and rows["g3b1"]["errors"] >= 1, rows
            print("PASS per-batch observations, RCODEs and SOCKS5 faults",flush=True)
        print(f"PASS groups: priority, batches, delayed {elapsed:.3f}s, SOCKS5 isolation, cache, DDNS, RCODE and outages", flush=True)


def group_ttl_checks(core, trusted, root, contexts):
    """Observe the same DoH upstream through routes with different TTL limits."""
    opts = dict(cache_entries=128, cache_ttl_max=20, response_ttl_max=12,
                ddns_domains=["dyn.short.test"], ddns_ttl=3,
                cache_bypass_domains=["skip.short.test"], cache_bypass_types=["TXT"])
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "dot", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        node = dict(server_name="resolver.test",transport="doh",dial_ip=HOST,port=remote.addr[1])
        def group(name, **caps):
            return dict(name=name,path="require_socks5",upstreams=[node],**caps)
        groups = [group("short",cache_ttl_max=2,response_ttl_max=8),
                  group("long",cache_ttl_max=15,response_ttl_max=1),
                  group("off",cache_entries=0,response_ttl_max=4),
                  group("loose",cache_ttl_max=60,response_ttl_max=60)]
        ordered = ["group:{name} domain:{name}.test".format(**g) for g in groups]
        with start(Path(tmp),core,trusted,local,remote,relay,True,"resolver.test",opts,
                   groups=groups,ordered=ordered) as port:
            assert answers(port,False,"control.local.example")==[(1,12,ip_address(local.ip).packed)]
            old,new = remote.ip,"198.51.100.30"
            for name,source,cap in [("off.test",30,4),("skip.short.test",30,8),
                                    ("dyn.short.test",30,3),("zero.short.test",0,0)]:
                for tcp,value in [(False,old),(True,new)]:
                    remote.records[name,1]=(0,source,[value])
                    assert answers(port,tcp,name)==[(1,cap,ip_address(value).packed)],name
                assert remote.questions.count((name,1))==2,name
            for tcp,text in [(True,"old"),(False,"new")]:
                remote.records["short.test",16]=(0,30,[text])
                rows = answers(port,tcp,"short.test",16)
                assert rows == [(16,8,bytes([len(text)]) + text.encode())], rows
            assert remote.questions.count(("short.test",16))==2
            for name,ttl in [("loose.test",12),("short.test",2),("long.test",1)]:
                for kind,a,b in [(1,old,new),(28,"2001:db8::1","2001:db8::2")]:
                    remote.records[name,kind]=(0,30,[a])
                    assert answers(port,False,name,kind)==[(kind,ttl,ip_address(a).packed)]
                    remote.records[name,kind]=(0,30,[b])
                    row, = answers(port,True,name,kind)
                    assert row[2]==ip_address(a).packed and 0 < row[1] <= ttl,(name,row)
                    assert remote.questions.count((name,kind))==1
            time.sleep(2.3)
            for name,ttl,refresh in [("short.test",2,True),("long.test",1,False),("loose.test",12,False)]:
                for kind,a,b in [(1,old,new),(28,"2001:db8::1","2001:db8::2")]:
                    row, = answers(port,True,name,kind)
                    assert row==(kind,ttl,ip_address(b if refresh else a).packed),(name,row)
                    assert remote.questions.count((name,kind))==(2 if refresh else 1)
            assert local.questions == [("control.local.example",1)]
        check_connections(local,remote,relay,True)
    print("PASS group TTL A/AAAA storage expiry vs response cap, global ceiling, zero, DDNS, TXT and name bypass via SOCKS5",flush=True)


def group_cache_checks(core, trusted, root, contexts):
    """Only the named remote group caches. Cold global routes stay unmarked."""
    opts = dict(cache_entries=0, cache_log=True, cache_bypass_domains=["fresh.media.test"],
                ddns_domains=["dyn.media.test"], ddns_ttl=3, response_ttl_max=9)
    with tempfile.TemporaryDirectory(dir=root) as tmp, \
            Upstream(contexts[0], "dot", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        node = dict(server_name="resolver.test",transport="doh",dial_ip=HOST,port=remote.addr[1])
        group = dict(name="media",path="remote",cache_entries=4096,upstreams=[node])
        ordered = ["group:media domain:media.test"]
        with start(Path(tmp),core,trusted,local,remote,relay,True,"resolver.test",opts,
                   groups=[group],ordered=ordered) as port:
            for name, server, kind, ttl, cached in [
                ("live.local.example",local,1,9,False), ("normal.media.test",remote,1,9,True),
                ("normal.media.test",remote,28,9,True), ("dyn.media.test",remote,28,3,False),
                ("x.fresh.media.test",remote,1,9,False)]:
                key = (name,kind)
                a,b = ("192.0.2.10","192.0.2.11") if kind==1 else ("2001:db8::1","2001:db8::2")
                for tcp, value in [(False,a),(True,b)]:
                    server.records[key]=(0,30,[value])
                    row, = answers(port,tcp,*key)
                    assert row == (kind,ttl,ip_address(a if cached else value).packed), (key,row)
                assert server.questions.count(key)==(1 if cached else 2),key
            # Positive control for the TXT bypass test. Without the option
            # the second TXT must reuse the original answer, independent of A.
            key = ("normal.media.test",16)
            for tcp, value in [(False,"old"),(True,"new")]:
                remote.records[key]=(0,30,[value])
                assert answers(port,tcp,*key)==[(16,9,b"\x03old")]
            assert remote.questions.count(key)==1
            print("PASS TXT cached without type bypass",flush=True)
            admin = Path(tmp)/"policy.web"/"session.json"
            counts = json.loads(subprocess.check_output([CLI,"metrics",admin]))["cache"]
            assert counts == dict(hit=3,miss=3,bypass=4,unknown=3), counts
            assert not any(name.endswith("media.test") for name,_ in local.questions)
        check_connections(local,remote,relay,True)
    print("PASS group-only SOCKS5 cache, UDP/TCP, A/AAAA, DDNS, bypass, cap and metrics",flush=True)


def cache_ttl_checks(core, trusted, root, contexts):
    """Change the upstream value, then distinguish an actual hit from a fresh lookup."""
    opts = dict(cache_entries=4096, cache_ttl_max=2, cache_bypass_types=["TXT", "AAAA"],
                ddns_domains=["dyn.test"], ddns_ttl=7,
                cache_bypass_domains=["fresh.test"], gray_domains=["gray.test"],
                local_ips=["192.0.2.0/24","2001:db8::/32"], fallback_always_standby=False)
    with tempfile.TemporaryDirectory(dir=root) as tmp, Upstream(contexts[0], "dot", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        node = dict(transport="doh",server_name="resolver.test",dial_ip=HOST,port=remote.addr[1])
        groups = [dict(name="nocache",path="remote",cache_entries=0,upstreams=[node]),
                  dict(name="edge",path="remote",cache_entries=4096,upstreams=[node])]
        ordered = ["group:nocache full:off.test", "group:edge full:edge.test",
                   "fallback full:standby.test"]
        with start(Path(tmp),core,trusted,local,remote,relay,True,"resolver.test",opts,
                   ordered=ordered,groups=groups) as port:
            def probe(name, ip, ttl, tcp=False):
                rows = answers(port,tcp,name)
                assert rows == [(1,ttl,ip_address(ip).packed)], (name,rows)
            for name, server, ttl in [("dyn.test",local,7),("fresh.test",local,30),("off.test",remote,30)]:
                probe(name,server.ip,ttl)
                server.records[name,1] = (0,30,["192.0.2.21"])
                probe(name,"192.0.2.21",ttl,True)
                assert server.questions.count((name,1)) == 2
            for ttl in (0,1):
                name = f"short{ttl}.test"
                local.records[name,1] = (0,ttl,[local.ip])
                probe(name,local.ip,ttl)
            # The same gray, group and fallback names still cache A below.
            for name, server in [("stay.gray.test",local),("edge.test",remote),("standby.test",local)]:
                key = (name,28)
                for tcp, value in [(False,"2001:db8::10"),(True,"2001:db8::11")]:
                    server.records[key]=(0,30,[value])
                    assert answers(port,tcp,*key)==[(28,30,ip_address(value).packed)]
                assert server.questions.count(key)==2, key
            print("PASS AAAA bypass skips storage cap on gray, group and fallback",flush=True)
            local.records["leave.gray.test",1] = (0,30,["203.0.113.30"])
            cases = [("stay.gray.test",local),("leave.gray.test",remote),
                     ("edge.test",remote),("warm.remote.example",remote),("standby.test",local)]
            for name, server in cases:
                probe(name,server.ip,2)
                server.records[name,1] = (0,30,["192.0.2.22"])
                probe(name,server.ip,2,True)
                assert server.questions.count((name,1)) == 1
            negatives = [("nodata.test",0),("nx.test",3),("fail.test",2)]
            for name, code in negatives:
                local.records[name,1] = (code,30,[])
                assert not answers(port,False,name,rcode=code)
                local.records[name,1] = (0,30,[local.ip])
                assert not answers(port,True,name,rcode=code)
                assert local.questions.count((name,1)) == 1
            time.sleep(2.35)
            probe("nodata.test",local.ip,2,True)
            assert local.questions.count(("nodata.test",1)) == 2
            for name, code in negatives[1:]:
                assert not answers(port,True,name,rcode=code)
                assert local.questions.count((name,1)) == 1
            for name, server in cases:
                probe(name,"192.0.2.22",2,True)
                assert server.questions.count((name,1)) == 2
    check_connections(local,remote,relay,True)
    print("PASS cache TTL: gray both legs, fallback, group, bypass, DDNS, NODATA refresh, NXDOMAIN/SERVFAIL retained",flush=True)


def ddns_limit_checks(core, trusted, root, contexts):
    """Distinguish per-suffix bypass from short cache writes by changing answers immediately."""
    opts = dict(cache_entries=512, cache_ttl_max=1, response_ttl_max=12,
                ddns_domains=["dyn.remote.example"], ddns_ttl=8,
                ddns_limits=["Fast.Dyn.Remote.Example 2", "slow.dyn.remote.example 15",
                             "group.test 7", "local.test 3", "gray.test 4"],
                gray_domains=["gray.test"], local_ips=["192.0.2.0/24"])
    with tempfile.TemporaryDirectory(dir=root) as tmp, Upstream(contexts[0], "dot", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        node = dict(transport="doh", server_name="resolver.test", dial_ip=HOST, port=remote.addr[1])
        group = dict(name="media", path="require_socks5", response_ttl_max=5, upstreams=[node])
        with start(Path(tmp), core, trusted, local, remote, relay, True, "resolver.test", opts,
                   groups=[group], ordered=["group:media domain:group.test"]) as port:
            for name, server, kind, ttl, cap in [
                    ("x.fast.dyn.remote.example", remote, 1, 30, 2),
                    ("slow.dyn.remote.example", remote, 28, 30, 8),
                    ("notfast.dyn.remote.example", remote, 1, 30, 8),
                    ("x.local.test", local, 1, 30, 3),
                    ("short.local.test", local, 1, 1, 1),
                    ("zero.local.test", local, 28, 0, 0),
                    ("x.gray.test", local, 1, 30, 4),
                    ("group.test", remote, 28, 30, 5)]:
                key = name, kind
                for tcp, n in [(False, 1), (True, 2)]:
                    ip = f"192.0.2.{n}" if kind == 1 else f"2001:db8::{n}"
                    server.records[key] = (0, ttl, [ip])
                    got = answers(port, tcp, *key)
                    assert got == [(kind, cap, ip_address(ip).packed)], (name, got)
                    assert server.questions.count(key) == n, (name, server.questions)
                assert key not in (local if server is remote else remote).questions
            key = "missing.group.test", 1
            remote.records[key] = (3, 30, [])
            assert not answers(port, False, *key, rcode=3)
            remote.records[key] = (0, 30, [remote.ip])
            assert answers(port, True, *key) == [(1, 5, ip_address(remote.ip).packed)]
            assert remote.questions.count(key) == 2
    check_connections(local, remote, relay, True)
    print("PASS DDNS suffix caps: UDP/TCP, A/AAAA, overlap, zero, gray, SOCKS5 group and NXDOMAIN refresh", flush=True)


def response_ttl_checks(core, trusted, root, contexts):
    """A downstream TTL ceiling must not expire the MosDNS cache early."""
    # v5.3.4 hashes keys into 64 shards with a per-process seed. At 64
    # entries the AAAA can evict the warm A even before its TTL expires.
    # Leave room for every key in each route on a single shard.
    opts = dict(cache_entries=256, response_ttl_max=2, ddns_domains=["dynamic.example"],
                ddns_ttl=7, gray_domains=["gray.example"], local_ips=["192.0.2.0/24"])
    with tempfile.TemporaryDirectory(dir=root) as tmp, Upstream(contexts[0], "dot", "192.0.2.17") as local, \
            Upstream(contexts[1], "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        for ttl in (0, 1, 2):
            local.records[(f"ttl{ttl}.test", 1)] = (0, ttl, [local.ip])
        remote.records[("ip6.remote.example", 28)] = (0, 90, ["2001:db8::1"])
        with start(Path(tmp), core, trusted, local, remote, relay, True, "resolver.test", opts,
                   records=dict(hosts=["fixed.test 192.0.2.77"])) as port:
            def expect(name, ip, ttl, tcp=False):
                addr = ip_address(ip)
                kind = 1 if addr.version == 4 else 28
                rows = answers(port, tcp, name, kind)
                assert rows == [(kind, ttl, addr.packed)], (name, rows)

            expect("warm.remote.example", remote.ip, 2)
            expect("stay.gray.example", local.ip, 2)
            expect("ip6.remote.example", "2001:db8::1", 2, True)
            expect("dynamic.example", local.ip, 2)
            for ttl in (0, 1, 2):
                expect(f"ttl{ttl}.test", local.ip, ttl)
            assert answers(port, True, "fixed.test")[0][1] > 2
            time.sleep(2.3)
            # Responses have expired downstream, but the original 30 s
            # records should still be in the separate per-route caches.
            expect("warm.remote.example", remote.ip, 2, True)
            expect("stay.gray.example", local.ip, 2, True)
            local.ip = "192.0.2.18"
            expect("dynamic.example", local.ip, 2, True)
            assert remote.questions == [("warm.remote.example", 1), ("ip6.remote.example", 28)], remote.questions
            assert local.questions.count(("stay.gray.example", 1)) == 1
            assert local.questions.count(("dynamic.example", 1)) == 2
    check_connections(local, remote, relay, True)
    print("PASS response TTL cap, warm cache, gray, DDNS, AAAA, short/zero TTL and hosts", flush=True)


def pipeline_checks(core, openssl, root):
    """Optional Linux-only check. Local TLS fixture controls alone cannot prove core behavior."""
    from concurrent.futures import ThreadPoolExecutor
    local, local_ca = make_identity(root, openssl, "local.test")
    remote, remote_ca = make_identity(root, openssl)
    trusted = root / "trusted.pem"
    trusted.write_bytes(local_ca.read_bytes() + remote_ca.read_bytes())
    for proxied in (False, True):
        with tempfile.TemporaryDirectory(dir=root) as tmp, Upstream(local,"dot","192.0.2.99") as unused, \
                PipelineServer(remote) as server, Relay(server.addr) as relay:
            node = dict(transport="dot",server_name="resolver.test",dial_ip=HOST,
                        port=server.addr[1],enable_pipeline=True,idle_timeout=2)
            groups = [dict(name="pipe",path="remote",upstreams=[node])]
            with start(Path(tmp),core,trusted,unused,server,relay,proxied,"resolver.test",
                       ordered=["group:pipe domain:pipe.test"],groups=groups) as port:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    a = pool.submit(answers,port,False,"one.pipe.test")
                    b = pool.submit(answers,port,True,"two.pipe.test")
                    assert a.result()==[(1,30,socket.inet_aton("192.0.2.11"))]
                    assert b.result()==[(1,30,socket.inet_aton("192.0.2.22"))]
                # The fixture has a six-second read deadline. An ordinary
                # ten-second DoT connection cannot satisfy this window.
                assert not server.closed_by_peer.wait(0.5)
                assert server.closed_by_peer.wait(4)
                assert len(server.peers)==1 and not unused.peers
                assert server.snis==[(server.peers[0],"resolver.test")]
                assert relay.peers==(server.peers if proxied else [])
                assert not (server.errors or relay.errors)
        print("PASS DoT pipeline, reversed pair and idle close", "SOCKS5" if proxied else "direct")


def run(core, openssl, root, expiry):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        pipeline_checks(core, openssl, Path(tmp))
    ip_identity_checks(core, openssl, root)
    local, local_ca = make_identity(root, openssl, "local.test")
    remote, remote_ca = make_identity(root, openssl)
    unknown, _ = make_identity(root, openssl)
    trusted = root / "trusted.pem"
    trusted.write_bytes(local_ca.read_bytes() + remote_ca.read_bytes())
    lan_down_check(core, trusted, root, (local, remote))
    hosts_switch_check(core, trusted, root, (local, remote))
    cname_check(core, trusted, root, (local, remote))
    typed_filter_check(core, trusted, root, (local, remote))
    aaaa_policy_check(core, trusted, root, (local, remote))
    scoped_aaaa_check(core, trusted, root, (local, remote))
    local_rr_check(core, trusted, root, (local, remote))
    local_ptr_check(core, trusted, root, (local, remote))
    srv_check(core, trusted, root, (local, remote))
    wildcard_hosts_check(core, trusted, root, (local, remote))
    wildcard_check(core, trusted, root, (local, remote))
    typed_route_check(core, trusted, root, (local, remote))
    ordered_pair_check(core, trusted, root, (local, remote))
    proxied_pair_check(core, trusted, root, (local, remote), openssl)
    fallback_checks(core, trusted, root, (local, remote))
    timed_rule_checks(core, trusted, root, (local, remote))
    group_checks(core, trusted, root, (local, remote))
    required_proxy_checks(core, trusted, root, (local, remote))
    group_standby_checks(core, trusted, root, (local, remote))
    group_rcode_checks(core, trusted, root, (local, remote))
    group_ttl_checks(core, trusted, root, (local, remote))
    group_cache_checks(core, trusted, root, (local, remote))
    cache_ttl_checks(core, trusted, root, (local, remote))
    ddns_limit_checks(core, trusted, root, (local, remote))
    response_ttl_checks(core, trusted, root, (local, remote))
    for transport in ("dot", "doh"):
        for proxied in (False, True):
            with tempfile.TemporaryDirectory(dir=root) as tmp:
                dual_stack_checks(Path(tmp), core, trusted, (local, remote), transport, proxied, expiry)
            modes = ["upstream-down", "wrong-name", "unknown-ca"]
            if proxied:
                modes.append("proxy-down")
            for mode in modes:
                with tempfile.TemporaryDirectory(dir=root) as tmp:
                    exercise(Path(tmp), core, trusted, (local, remote, unknown), transport, proxied, mode)
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            policy_checks(Path(tmp), core, trusted, (local, remote), transport)


def loopback_only():
    # Docker Desktop can expose inactive tunnels even with --network=none.
    # Require loopback UP, no other link UP and an empty IPv4 routing table.
    if sys.platform != "linux":
        return False
    active = {name for _, name in socket.if_nameindex()
              if int((Path("/sys/class/net") / name / "flags").read_text(), 16) & 1}
    routes = Path("/proc/net/route").read_text().splitlines()
    return active == {"lo"} and len(routes) == 1 and routes[0].startswith("Iface")


def require_isolated(parser):
    if not loopback_only():
        parser.error("requires a private Linux network namespace with only loopback up")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pipeline-only", action="store_true", help="only test DoT pipelining and idle close")
    mode.add_argument("--expiry", action="store_true",
                        help="also wait for proxied NXDOMAIN and NODATA expiry (62 extra seconds)")
    args = parser.parse_args()
    if not __debug__ or not all(p.is_absolute() and p.is_file() for p in (args.core, args.openssl)):
        parser.error("enable assertions and supply absolute paths to trusted binaries")
    require_isolated(parser)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        if args.pipeline_only:
            pipeline_checks(args.core, args.openssl, Path(tmp))
        else:
            run(args.core, args.openssl, Path(tmp), args.expiry)
