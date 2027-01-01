"""Optional real AdGuard Home -> KokoroBox DNS test inside a private Linux network."""
import argparse
from collections import Counter
from contextlib import ExitStack, contextmanager
from ipaddress import ip_address
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time

from advanced import answers
from loopback import CLI, HOST, ROOT, managed, question
from socks_fixture import Relay
from tls_upstream import Upstream, make_identity
from trusted import check_connections, loopback_only, require_isolated, start, udp_counter, udp_sent


def listeners():
    """Only the listener set in this disposable network namespace is in scope."""
    result = set()
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        for row in (Path("/proc/net") / proto).read_text().splitlines()[1:]:
            fields = row.split()
            if fields[3] == ("0A" if proto.startswith("tcp") else "07"):
                addr, port = fields[1].split(":")
                result.add((proto, addr, int(port, 16)))
    return result


@contextmanager
def frontend(root, binary, backend, *, cache=False, schema=35, bind=0, private_ptr=False):
    work = root / "agh"
    work.mkdir(mode=0o700)
    config = work / "AdGuardHome.yaml"
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, \
            socket.socket() as http:
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((HOST, bind))
        udp.bind(tcp.getsockname())
        http.bind((HOST, 0))
        port, ui = tcp.getsockname()[1], http.getsockname()[1]
        endpoint = f"{HOST}:{backend}"
        # JSON is a subset of YAML. Explicit bootstrap avoids the public defaults.
        data = dict(
            schema_version=schema, http=dict(address=f"{HOST}:{ui}"), users=[],
            dns=dict(bind_hosts=[HOST], port=port, upstream_dns=[endpoint],
                     bootstrap_dns=[endpoint], fallback_dns=[], use_private_ptr_resolvers=private_ptr,
                     local_ptr_upstreams=[endpoint] if private_ptr else [], cache_enabled=cache, cache_size=4194304,
                     cache_optimistic=False, cache_ttl_min=0, hostsfile_enabled=False,
                     ratelimit=0, enable_dnssec=False),
            filtering=dict(protection_enabled=True, filtering_enabled=True,
                           safebrowsing_enabled=False, parental_enabled=False,
                           filters_update_interval=0, blocking_mode="nxdomain",
                           rewrites_enabled=True, rewrites=[
                               dict(domain="rewrite.example", answer="192.0.2.81", enabled=True)]),
            filters=[], whitelist_filters=[],
            user_rules=["||ads.remote.example^", "@@||allow.ads.remote.example^"],
            clients=dict(runtime_sources=dict(whois=False, arp=False, rdns=False, dhcp=False, hosts=False)),
            querylog=dict(enabled=False, file_enabled=False), statistics=dict(enabled=False),
            dhcp=dict(enabled=False), tls=dict(enabled=False), log=dict(enabled=False))
        config.write_text(json.dumps(data))
    cmd = ([CLI, "agh", config, work] if binary is None else
           [binary, "-c", config, "-w", work, "--web-addr", f"{HOST}:{ui}", "--no-check-update"])
    env = dict(HOME=str(work), TMPDIR=str(work), PATH=os.defpath)
    baseline = listeners()
    with (work / "console.log").open("wb") as log:
        try:
            subprocess.run([*cmd, "--check-config"], cwd=work, env=env, stdout=log,
                           stderr=subprocess.STDOUT, timeout=8, check=True)
            with managed(cmd, work, env, log) as proc:
                for _ in range(150):
                    assert proc.poll() is None, "AdGuard Home exited during startup"
                    current = listeners() - baseline
                    expected = {("tcp", "0100007F", ui), ("tcp", "0100007F", port),
                                ("udp", "0100007F", port)}
                    if current == expected:
                        break
                    time.sleep(.04)
                else:
                    raise AssertionError(("unexpected AGH listeners", current, expected))
                yield port
                assert listeners() - baseline == expected
                assert proc.poll() is None
        except Exception:
            print((work / "console.log").read_text(errors="replace")[-1200:])
            raise


def rollback(root, core, agh, openssl, schema=35):
    """Exercise a disposable front end on a stable DNS port, with no real upstreams."""
    assert loopback_only()
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    # A stands in for a previous backend. It can only answer a static marker.
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind((HOST, 0))
        udp.bind(tcp.getsockname())
        old = tcp.getsockname()[1]
    listeners_a = [dict(tag=kind, type=kind, args=dict(listen=f"{HOST}:{old}", entry="static"))
                   for kind in ("udp_server", "tcp_server")]
    config = root / "prior.json"
    config.write_text(json.dumps(dict(plugins=[
        dict(tag="hosts", type="hosts", args=dict(entries=["full:cutover.test 192.0.2.80"])),
        dict(tag="static", type="sequence", args=[{"exec":"$hosts"}]), *listeners_a])))
    before = listeners()
    with (root / "old.log").open("wb") as log, \
            managed([core, "start", "-c", config], root, dict(HOME=str(root), PATH=os.defpath), log) as prior, \
            Upstream(lctx, "doh", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay, ExitStack() as candidate:
        new = candidate.enter_context(start(root, core, trusted, local, remote, relay, True,
                                           "resolver.test", standby=True))
        public_port = 0
        for stage, target, marker in [("A",old,"192.0.2.80"), ("B",new,local.ip),
                                      ("restore",old,"192.0.2.80")]:
            folder = root / stage
            folder.mkdir(mode=0o700)
            with frontend(folder, agh, target, schema=schema, bind=public_port) as port:
                assert not public_port or port == public_port
                public_port = port
                for tcp_mode in (False, True):
                    def check(name, ip):
                        assert [r[2] for r in answers(port, tcp_mode, name)] == [ip_address(ip).packed]
                    check("cutover.test", marker)
                    check("rewrite.example", "192.0.2.81")
                    assert not answers(port, tcp_mode, "ads.remote.example", rcode=3)
                    if stage == "B":
                        check("allow.ads.remote.example", remote.ip)
                        check("cdn7.test", remote.ip)
                if stage == "B":
                    assert not any(n == "cdn7.test" for n, _ in local.questions)
                    candidate.close()
                    for tcp_mode in (False, True):
                        assert not answers(port, tcp_mode, "unavailable.test", rcode=2)
                assert prior.poll() is None
            print("PASS isolated AGH", stage, "UDP/TCP, marker, filter, rewrite", flush=True)
    assert listeners() == before
    print("PASS AGH backend outage and A -> B -> A on one loopback DNS port", flush=True)


def local_ptr_checks(root, core, agh, openssl):
    """AGH private PTR handling can mask valid answers from the backend."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    addresses = [("192.0.2.21", 0), ("10.0.0.21", 0), ("fd00::21", 86400)]
    manual = [("192.0.2.22", 0), ("10.0.0.22", 17), ("fd00::22", 86400)]
    records = dict(ptr_from_local_rr=True, local_rr=[
        f"dual.test {ttl} {'AAAA' if ':' in addr else 'A'} {addr}" for addr, ttl in addresses
    ] + ["other.test 42 AAAA fd00::22"], ptr_nxdomain=["2.0.192.in-addr.arpa"],
        ptr=[f"{addr} manual.test ttl={ttl}" for addr, ttl in manual])
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test", records=records) as backend:
        for enabled in (False, True):
            folder = root / ("forward" if enabled else "deny")
            folder.mkdir(mode=0o700)
            with frontend(folder, agh, backend, private_ptr=enabled) as port:
                # AGH v1.0.3 can return NXDOMAIN without forwarding a private
                # PTR replayed immediately with the same ID across UDP/TCP.
                txid = 2000
                for tcp in (False, True):
                    assert answers(backend, tcp, ip_address("192.0.2.23").reverse_pointer, 12, 3) == []
                    assert answers(backend, tcp, ip_address("fd00::23").reverse_pointer, 12, 5) == []
                    for addr, ttl in addresses + manual:
                        owner = ip_address(addr).reverse_pointer
                        label = b"manual" if (addr, ttl) in manual else b"dual"
                        want = [(12, ttl, bytes([len(label)]) + label + b"\x04test\x00")]
                        session = root / "policy.web" / "session.json"
                        report = json.loads(subprocess.check_output(
                            [CLI, "query", session, addr, "PTR", "tcp" if tcp else "udp"], timeout=10))
                        assert report["status"] == "NOERROR" and not report["truncated"], report
                        assert report["answers"] == [dict(owner=owner+".", type=12, ttl=ttl,
                                                          value=label.decode()+".test.")], report
                        assert answers(backend, tcp, owner, 12) == want
                        txid += 1
                        before = udp_sent()
                        result = answers(port, tcp, owner, 12, 0 if enabled else 3, txid=txid)
                        sent = udp_sent() - before
                        assert result == (want if enabled else []), (enabled, tcp, addr, result)
                        assert sent == (0 if tcp else 2) + (2 if enabled else 0), (enabled, tcp, addr, sent)
            assert not local.peers and not remote.peers and not relay.targets
            print("PASS AGH local PTR UDP/TCP IPv4/IPv6:",
                  "explicit backend manual + derived 0/17/86400" if enabled else "frontend NXDOMAIN", flush=True)


def exercise(root, core, agh, openssl):
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay, ExitStack() as clients:
        v6 = "2001:db8:2::9"
        remote.records["allow.ads.remote.example", 28] = (0, 60, [v6])
        node = dict(transport="doh",server_name="resolver.test",dial_ip=HOST,port=remote.addr[1])
        group = dict(name="secure",path="require_socks5",upstreams=[node])
        with start(root, core, trusted, local, remote, relay, True, "resolver.test",
                   front_test=True, groups=[group], ordered=["group:secure domain:secure.test"],
                   records=dict(hosts=["private.home.arpa 192.0.2.82"],
                                local_rr=["info.test 40 TXT local", "info.test 90 MX 10 mx.test",
                                          "dual.test 0 A 192.0.2.21", "dual.test 86400 AAAA 2001:db8::21",
                                          "rewrite.example 1 A 192.0.2.22", "ads.remote.example 1 A 192.0.2.23",
                                          "_sip._tcp.info.test 60 SRV 2 4 443 sip.test", "_sip._udp.info.test 90 SRV 0 0 0 .",
                                          "_sip._tcp.ads.remote.example 60 SRV 0 0 443 hidden.test",
                                          "ads.remote.example 60 TXT hidden", "ads.remote.example 60 MX 10 mx.test"])) as backend:
            port = clients.enter_context(frontend(root, agh, backend))

            def expect(tcp, name, ip=None, kind=1, rcode=0, *, offline=False):
                sent, missed = udp_sent(), udp_counter("NoPorts")
                rows = answers(port, tcp, name, kind, rcode)
                # The client UDP round trip contributes two packets. A frontend
                # decision stops there. Otherwise AGH uses UDP to the backend.
                front_only = name in ("ads.remote.example", "rewrite.example", "_sip._tcp.ads.remote.example")
                want = (0 if tcp else 2) + (0 if front_only else 2)
                assert udp_sent() - sent == want, (name, tcp, "unexpected UDP traffic")
                # dnsproxy v0.87.1 retries once on connection refused. Both
                # sends hit an unbound local port instead of receiving an answer.
                failed = udp_counter("NoPorts") - missed
                assert failed == (2 if offline else 0), (name, tcp, failed)
                if ip:
                    assert len(rows) == 1 and rows[0][0] == kind and rows[0][2] == ip_address(ip).packed, rows
                else:
                    assert not rows, (name, rows)

            for tcp in (False, True):
                expect(tcp, "ads.remote.example", rcode=3)
                expect(tcp, "rewrite.example", "192.0.2.81")
                expect(tcp, "blocked.remote.example", rcode=3)
                # AGH v1.0.3 genDNSFilterMessage answers filtered TXT/MX with
                # NODATA even in NXDOMAIN mode. Neither may contact the backend.
                for kind in (16, 15):
                    expect(tcp, "ads.remote.example", kind=kind, rcode=0)
                assert answers(port,tcp,"info.test",16)==[(16,40,b"\x05local")]
                mx = answers(port, tcp, "info.test", 15)
                assert len(mx) == 1 and mx[0][:2] == (15, 90) and mx[0][2].startswith(b"\x00\x0a\x02mx"), mx
                expect(tcp, "info.test",kind=28)
                assert answers(port,tcp,"dual.test",1)==[(1,0,ip_address("192.0.2.21").packed)]
                assert answers(port,tcp,"dual.test",28)==[(28,86400,ip_address("2001:db8::21").packed)]
                expect(tcp, "dual.test",kind=15)
                expect(tcp, "_sip._tcp.ads.remote.example", kind=33, rcode=0)
                assert answers(port, tcp, "_sip._tcp.info.test", 33) == [
                    (33, 60, b"\x00\x02\x00\x04\x01\xbb\x03sip\x04test\x00")]
                assert answers(port, tcp, "_sip._udp.info.test", 33) == [(33, 90, bytes(7))]
                expect(tcp, "private.home.arpa", "192.0.2.82")
                expect(tcp, "ok.local.example", local.ip)
                expect(tcp, "allow.ads.remote.example", remote.ip)
                expect(tcp, "allow.ads.remote.example", v6, 28)
            assert len(remote.questions) == 4
            for tcp in (False, True):
                expect(tcp, "ok.secure.test", remote.ip)
            relay.stop()
            before = len(remote.peers)
            for tcp in (False, True):
                expect(tcp, "fresh.remote.example", rcode=2)
                expect(tcp, "down.secure.test", rcode=2)
                expect(tcp, "healthy.local.example", local.ip)
            assert len(remote.peers) == before
        # The same AGH process is still alive after the verified backend exits.
        # New names must fail. Frontend-only filtering and rewrites still work.
        for tcp in (False, True):
            expect(tcp, "new.remote.example", rcode=2, offline=True)
            expect(tcp, "ads.remote.example", rcode=3)
            expect(tcp, "rewrite.example", "192.0.2.81")
    check_connections(local, remote, relay, True)
    assert local.questions == [("ok.local.example", 1)] * 2 + [("healthy.local.example", 1)] * 2
    assert remote.questions == [("allow.ads.remote.example", k) for k in (1, 28)] * 2 + [("ok.secure.test", 1)] * 2
    # Query summaries at the second hop distinguish frontend-only answers
    # from an unintended backend lookup that happened to return the same code.
    seen = Counter()
    for line in (root / "core.log").read_bytes().splitlines():
        parts = line.split(b"\t", 4)
        if len(parts) == 5 and parts[3] == b"kbox_query":
            seen[json.loads(parts[4])["qname"].rstrip(".")] += 1
    assert seen == Counter({"localhost": 1, "blocked.remote.example": 2, "private.home.arpa": 2, "info.test": 6,
                            "_sip._tcp.info.test": 2, "_sip._udp.info.test": 2, "dual.test": 6,
                            "ok.local.example": 2, "allow.ads.remote.example": 4,
                            "fresh.remote.example": 2, "healthy.local.example": 2,
                            "ok.secure.test": 2, "down.secure.test": 2}), seen
    print("PASS AGH local A/AAAA per-family TTL, filter and rewrite precedence, NODATA",flush=True)
    print("PASS AGH local TXT/MX/SRV, frontend priority and empty AAAA via UDP/TCP",flush=True)
    print("PASS AGH required SOCKS5: UDP/TCP via pinned relay, fresh queries fail closed on proxy loss",flush=True)
    print("PASS AGH UDP/TCP: filter, exception, rewrite, backend block + hosts, A/AAAA, proxy and backend outages")


def typed_filter_checks(root, core, agh, openssl):
    """A backend NODATA must leave the same owner's address family usable through AGH."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    sctx, sca = make_identity(root, openssl, "spare.test")
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes() + sca.read_bytes())
    name = "typed.remote.example"
    allowed = "ok." + name
    filtering = dict(enabled=True, response="nodata", cname_domains=["tracker.test"], rules=[
        "||typed.remote.example^$dnstype=AAAA|HTTPS", "@@||ok.typed.remote.example^$dnstype=AAAA",
        "||ads.remote.example^", "@@||ads.remote.example^$dnstype=A"])

    def address_group(primary, backup):
        nodes = [dict(transport=s.transport, server_name=n, dial_ip=HOST, port=s.addr[1])
                 for s,n in [(primary,"local.test"),(backup,"spare.test")]]
        return dict(name="addr",path="direct",retry_empty_address=True,upstreams=nodes,threshold_ms=2500,
                    answer_allow_ips=["192.0.2.0/24","2001:db8::/48"],answer_deny_ips=["192.0.2.55"])

    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(sctx, "doh", "192.0.2.18") as spare, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  dict(cache_entries=32, cache_log=True, suppress_aaaa_domains=["addr.test"],
                       aaaa_exceptions=["dual.addr.test"]), filtering=filtering,
                  groups=[address_group(local,spare),
                          dict(address_group(local,spare),name="eager",always_standby=True)],
                  ordered=["group:eager domain:eager.addr.test","group:addr domain:addr.test",
                      "local qtype:A domain:split.test", "remote qtype:AAAA domain:split.test"]) as backend, \
            frontend(root, agh, backend, cache=True) as port:
        remote.records[allowed, 28] = (0, 30, ["2001:db8::7"])
        assert not answers(port, False, name, 28)
        assert not answers(port, True, allowed, 65)
        assert not answers(port, True, "ads.remote.example", 1, 3)  # AGH decides first.
        assert not remote.questions and not local.questions and not relay.targets
        assert answers(port, False, name)[0][2] == ip_address(remote.ip).packed
        sent = udp_sent()
        assert answers(port, True, name)[0][2] == ip_address(remote.ip).packed
        assert sent == udp_sent(), "expected a cached A at AGH"
        assert answers(port, True, allowed, 28)[0][2] == ip_address("2001:db8::7").packed
        alias = "alias.remote.example"
        remote.records[alias,1] = (0,30,[remote.ip],["hop.test","sub.tracker.test","end.test"])
        assert not answers(port,True,alias)
        assert remote.questions == [(name, 1), (allowed, 28), (alias,1)]
        assert answers(port, False, "control.local.example")[0][2] == ip_address(local.ip).packed
        session = root / "policy.web" / "session.json"
        metrics = json.loads(subprocess.check_output([CLI, "metrics", session]))
        assert metrics["blocked"] == 3 and metrics["failed"] == 0, metrics
        split = "same.split.test"
        remote.records[split,28] = (0,30,["2001:db8::29"])
        for tcp in (False, True):
            assert answers(port,tcp,split,1)[0][2] == ip_address(local.ip).packed
            assert answers(port,tcp,split,28)[0][2] == ip_address("2001:db8::29").packed
        assert [q for q in local.questions if q[0] == split] == [(split,1)]
        assert [q for q in remote.questions if q[0] == split] == [(split,28)]
        assert not spare.questions
        print("PASS AGH + MosDNS: same name A direct and AAAA via SOCKS5, no cross-family cache reuse",flush=True)
        # A suppressed AAAA must stop before even a group that retries missing addresses.
        counts = len(local.questions), len(spare.questions), len(remote.questions)
        for tcp in (False,True):
            assert not answers(port,tcp,"onlyv4.addr.test",28)
        assert counts == (len(local.questions),len(spare.questions),len(remote.questions))
        assert answers(port,False,"onlyv4.addr.test",1)[0][2] == ip_address(local.ip).packed
        key = ("dual.addr.test",28)
        spare.records[key] = (0,30,["2001:db8::18"])
        for tcp in (False,True):
            assert answers(port,tcp,*key)[0][2] == ip_address("2001:db8::18").packed
        assert all(s.questions.count(key)==1 for s in (local,spare))
        print("PASS AGH + MosDNS scoped AAAA stops before group retry, exception reaches backup, A preserved",flush=True)
        key = ("dual.addr.test",1)
        local.records[key] = (0,30,[])
        assert answers(port,False,*key)[0][2] == ip_address(spare.ip).packed
        sent = udp_sent()
        assert answers(port,True,*key)[0][2] == ip_address(spare.ip).packed
        assert sent == udp_sent(), "AGH must cache the selected address"
        assert answers(backend,True,*key)[0][2] == ip_address(spare.ip).packed
        assert all(s.questions.count(key)==1 for s in (local,spare))
        assert spare.snis and all(sni == "spare.test" for _,sni in spare.snis)
        key = ("mixed.addr.test",1)
        local.records[key] = (0,30,[local.ip,"198.51.100.5"])
        # The namespace counts both legs. Cold TCP adds only AGH's backend
        # exchange. Warm UDP adds only the client exchange, warm TCP neither.
        for tcp, hit in [(True,False),(False,True),(True,True)]:
            sent = udp_sent()
            row, = answers(port,tcp,*key)
            assert row[2] == ip_address(spare.ip).packed
            delta = udp_sent() - sent
            assert delta == (0 if tcp else 2) + (0 if hit else 2), (key,tcp,hit,delta)
        assert answers(backend,True,*key)[0][2] == ip_address(spare.ip).packed
        assert all(s.questions.count(key)==1 for s in (local,spare))
        key = ("outside.addr.test",1)
        local.records[key] = spare.records[key] = (0,30,["198.51.100.5"])
        assert not answers(port,False,*key,rcode=2)
        assert all(key in s.questions for s in (local,spare))
        print("PASS AGH + MosDNS: group IP restriction, cached backup and final out-of-range failure",flush=True)
        key = ("denied.addr.test",1)
        local.records[key] = (0,30,[local.ip,"192.0.2.55"])
        for tcp, hit in [(True,False),(False,True),(True,True)]:
            sent = udp_sent()
            row, = answers(port,tcp,*key)
            assert row[2] == ip_address(spare.ip).packed
            assert udp_sent()-sent == (0 if tcp else 2) + (0 if hit else 2)
        assert answers(backend,True,*key)[0][2] == ip_address(spare.ip).packed
        assert all(s.questions.count(key)==1 for s in (local,spare))
        key = ("all-denied.addr.test",1)
        local.records[key] = spare.records[key] = (0,30,["192.0.2.55"])
        assert not answers(port,True,*key,rcode=2)
        local.records[key] = (0,30,[local.ip])
        # Test backend recovery directly, independent of AGH negative caching.
        assert answers(backend,False,*key)[0][2] == ip_address(local.ip).packed
        assert local.questions.count(key)==2 and spare.questions.count(key)==1
        print("PASS AGH group deny: mixed primary, backup at both caches, final SERVFAIL and backend recovery",flush=True)
        # A policy block after answer selection must never invoke another batch.
        key = ("blocked.addr.test",1)
        local.records[key] = (0,30,[local.ip],["tracker.test"])
        assert not answers(port,False,*key)
        assert key in local.questions and key not in spare.questions and not spare.errors
        print("PASS AGH + MosDNS empty address: backup cached on both layers, no retry on CNAME policy block", flush=True)
        key = ("one.eager.addr.test",1)
        # Make the winner immaterial. Both legs must see the cold lookup
        # even with a usable primary, and neither should see a warm hit.
        spare.records[key] = (0,30,[local.ip])
        assert answers(port,False,*key)[0][2] == ip_address(local.ip).packed
        for _ in range(100):
            if all(key in s.questions for s in (local,spare)):
                break
            time.sleep(.01)
        sent = udp_sent()
        assert answers(port,True,*key)[0][2] == ip_address(local.ip).packed
        assert sent == udp_sent()
        assert answers(backend,True,*key)[0][2] == ip_address(local.ip).packed
        assert all(s.questions.count(key)==1 for s in (local,spare))
        for target in (port,backend):
            assert not answers(target,True,key[0],28)
        assert all((key[0],28) not in s.questions for s in (local,spare,remote))
        print("PASS AGH group standby: both see cold A, no repeat on either cache hit, AAAA stopped first",flush=True)
    check_connections(local, remote, relay, True)
    print("PASS AGH + MosDNS dnstype: NODATA, cached A, AAAA exception, CNAME target, frontend priority and block metrics", flush=True)


def group_cname_checks(root, core, agh, openssl):
    """Discard a batch answer before backend caching. Global blocks do not retry."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        nodes = [dict(transport=s.transport, server_name=n, dial_ip=HOST, port=s.addr[1])
                 for s,n in [(local,"local.test"),(remote,"resolver.test")]]
        group = dict(name="edge", path="direct", upstreams=nodes, threshold_ms=2500,
                     answer_deny_cnames=["Bad.Test"], answer_deny_ips=["192.0.2.55"])
        pair = dict(name="pair", path="direct", upstreams=nodes, concurrent=2,
                    answer_deny_cnames=["bad.test"])
        with start(root, core, trusted, local, remote, relay, False, "resolver.test",
                   dict(cache_entries=128, response_ttl_max=15),
                   ordered=["group:edge domain:edge.test","group:pair domain:pair.test"],
                   groups=[group,pair], filtering=dict(enabled=True, rules=[], response="nxdomain",
                                                       cname_domains=["ads.test"])) as backend, \
                frontend(root, agh, backend, cache=True) as front:
            for kind, first, last in [(1,local.ip,remote.ip),(28,"2001:db8::17","2001:db8::29")]:
                key = ("alias.edge.test",kind)
                local.records[key] = (0,60,[first],["hop.test","sub.BAD.test","end.test"])
                remote.records[key] = (0,60,[last])
                for port, tcp in [(front,False),(front,True),(backend,True)]:
                    sent = udp_sent()
                    row, = answers(port,tcp,*key)
                    assert row[0] == kind and row[2] == ip_address(last).packed
                    if tcp and port == front:
                        assert sent == udp_sent()
                assert all(s.questions.count(key) == 1 for s in (local,remote))
            key = ("retry.edge.test",1)
            local.records[key] = remote.records[key] = (0,60,[local.ip],["bad.test"])
            assert not answers(backend,False,*key,rcode=2)
            remote.records[key] = (0,60,[remote.ip])
            assert answers(backend,True,*key)[0][2] == ip_address(remote.ip).packed
            assert all(s.questions.count(key) == 2 for s in (local,remote))
            # One concurrent batch. Both candidate answers violate the same guard.
            key = ("race.pair.test",1)
            local.records[key] = remote.records[key] = (0,60,[local.ip],["bad.test"])
            assert not answers(backend,True,*key,rcode=2)
            for name, target in [("ok.edge.test","notbad.test"),("other.test","bad.test")]:
                key = (name,1)
                local.records[key] = (0,60,[local.ip],[target])
                assert answers(backend,False,*key)[-1][2] == ip_address(local.ip).packed
                assert key not in remote.questions
            key = ("blocked.edge.test",1)
            local.records[key] = (0,60,[local.ip],["ads.test"])
            assert not answers(backend,True,*key,rcode=3)
            assert key in local.questions and key not in remote.questions
            key = ("ip.edge.test",1)
            local.records[key] = (0,60,["192.0.2.55"])
            assert answers(backend,False,*key)[0][2] == ip_address(remote.ip).packed
        check_connections(local, remote, relay, False)
    print("PASS group CNAME: A/AAAA backup, AGH + MosDNS cache, final SERVFAIL, recovery, IP and global controls", flush=True)


def typed_retry_checks(root, core, agh, openssl):
    """Only selected NOERROR replies lacking the requested type should change batches."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    with Upstream(lctx, "dot", "192.0.2.17") as first, \
            Upstream(rctx, "doh", "198.51.100.29") as second, \
            Relay(first.addr, secondary=second.addr) as relay:
        nodes = [dict(transport=s.transport, server_name=n, dial_ip=HOST, port=s.addr[1])
                 for s,n in [(first,"local.test"),(second,"resolver.test")]]
        types = ["HTTPS","MX","CNAME","TXT","SRV","SVCB","CAA","NS","SOA"]
        group = dict(name="edge", path="require_socks5", upstreams=nodes, threshold_ms=2500,
                     retry_nodata_types=types, retry_rcodes=[])
        with start(root, core, trusted, first, second, relay, True, "resolver.test",
                   dict(cache_entries=512), groups=[group,dict(group,name="web",retry_nodata_types=["HTTPS"]),
                       dict(group,name="ipv4",retry_empty_address=True,retry_address_type="A"),
                       dict(group,name="ipv6",retry_empty_address=True,retry_address_type="AAAA")],
                   ordered=["group:edge domain:edge.test","group:web domain:web.test",
                            "group:ipv4 domain:ipv4.test","group:ipv6 domain:ipv6.test"]) as backend, \
                frontend(root, agh, backend, cache=True) as front:
            for kind, values in [(2,[b"\x02ns\x04test\0"]),
                                 (6,[b"\x02ns\x04test\0\x04mail\x04test\0" + struct.pack("!5I",1,2,3,4,5)]),
                                 (5,[]),(15,[b"\0\x0a\x04mail\x04test\0"]),(16,["backup"]),
                                 (33,[(0,1,443,"srv.test")]),(64,[b"\0\x01\0"]),
                                 (65,[b"\0\x01\0"]),(257,[b"\0\x05issueca.test"])]:
                key = (f"data{kind}.edge.test",kind)
                first.records[key] = (0,60,[],["alias.test"] if kind == 16 else [])
                second.records[key] = (0,60,values,["alias.test"] if kind == 5 else [])
                for tcp in (False, True):
                    row, = answers(backend,tcp,*key)
                    assert row[0] == kind and row[1] > 0, row
                # High types always bypass the MosDNS v5.3.4 cache.
                assert all(s.questions.count(key) == (2 if kind == 257 else 1) for s in (first,second)), key
            for kind, code in [(1,0),(28,0),(65,3),(65,5),(65,2)]:
                key = (f"keep{kind}-{code}.edge.test",kind)
                first.records[key] = (code,60,[])
                assert not answers(backend,True,*key,rcode=code)
                assert key in first.questions and key not in second.questions
            # Two families share each owner. Only a selected NODATA may reach DoH.
            for zone, selected in [("ipv4.test",1),("ipv6.test",28)]:
                for tcp in (False,True):
                    for port, path in [(backend,"core"),(front,"agh")]:
                        name = f"{path}-{int(tcp)}.{zone}"
                        for kind, ip in [(1,second.ip),(28,"2001:db8::29")]:
                            key = name,kind
                            first.records[key] = (0,60,[])
                            second.records[key] = (0,60,[ip])
                            rows = answers(port,tcp,*key)
                            if kind == selected:
                                assert [r[2] for r in rows] == [ip_address(ip).packed], (key,rows)
                                assert answers(backend,not tcp,*key)[0][2] == ip_address(ip).packed
                            else:
                                assert not rows, (key,rows)
                            assert first.questions.count(key) == 1
                            assert second.questions.count(key) == int(kind == selected), key
                for code in (3,5):
                    key = f"keep{code}.{zone}",selected
                    first.records[key] = (code,60,[])
                    assert not answers(backend,True,*key,rcode=code)
                    assert key in first.questions and key not in second.questions
                key = "terminal." + zone,selected
                first.records[key] = second.records[key] = (0,60,[])
                assert not answers(backend,False,*key)
                assert all(s.questions.count(key)==1 for s in (first,second))
            print("PASS address scope: A-only and AAAA-only, MosDNS/AGH UDP/TCP, selected cache, RCODEs and final NODATA",flush=True)
            key = ("alias.edge.test",16)
            first.records[key] = (0,60,["first"],["target.test"])
            assert [r[0] for r in answers(backend,False,*key)] == [5,16]
            assert key not in second.questions
            key = ("last.edge.test",65)
            assert not answers(backend,True,*key)
            assert all(s.questions.count(key) == 1 for s in (first,second))
            key = ("other.web.test",16)
            assert not answers(backend,False,*key) and key not in second.questions
            key = ("service.web.test",65)
            second.records[key] = (0,60,[b"\0\x01\0"])
            assert answers(front,False,*key)[0][0] == 65
            sent = udp_sent()
            assert answers(front,True,*key)[0][0] == 65 and udp_sent() == sent
            assert answers(backend,True,*key)[0][0] == 65
            assert all(s.questions.count(key) == 1 for s in (first,second))
        assert not (relay.errors or first.errors or second.errors)
        assert set(relay.targets) == {first.addr,second.addr}
        assert sorted(first.peers + second.peers) == sorted(relay.peers)
    print("PASS typed NODATA: 9 types, terminal reply, aliases, RCODEs, SOCKS5 DoT/DoH and both caches",flush=True)


def route_cache_checks(root, core, agh, openssl):
    """A route owns the cache even when a different upstream supplies the answer."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    rules = ["gray domain:gray.test","fallback domain:backup.test"]
    for reverse in (False, True):
        folder = root / str(reverse)
        folder.mkdir(mode=0o700)
        on, off = (0, 512) if reverse else (512, 0)
        options = dict(cache_entries=128 if reverse else 0, local_cache_entries=off,
                       remote_cache_entries=on, gray_cache_entries=on, fallback_cache_entries=off,
                       cache_log=True, cache_ttl_max=10, response_ttl_max=20,
                       ddns_domains=["dyn.gray.test","dyn.backup.test"], ddns_ttl=2,
                       local_ips=["192.0.2.0/24"], fallback_always_standby=False,
                       fallback_threshold_ms=2500)
        with Upstream(lctx, "dot", "192.0.2.17") as local, \
                Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
                start(folder, core, trusted, local, remote, relay, True, "resolver.test",
                      options, ordered=rules) as backend:
            for name, server, cached, kind, first, second in [
                    ("local.test",local,reverse,1,local.ip,"192.0.2.22"),
                    ("x.remote.example",remote,not reverse,28,"2001:db8::1","2001:db8::2"),
                    ("x.gray.test",local,not reverse,1,local.ip,"192.0.2.23"),
                    ("x.backup.test",remote,reverse,1,remote.ip,"198.51.100.30")]:
                key = name, kind
                if name.endswith("backup.test"):
                    local.records[key] = (0,60,["203.0.113.8"])  # outside local range
                server.records[key] = (0,60,[first])
                assert answers(backend,False,*key) == [(kind,10 if cached else 20,ip_address(first).packed)]
                server.records[key] = (0,60,[second])
                row, = answers(backend,True,*key)
                assert row[2] == ip_address(first if cached else second).packed
                assert server.questions.count(key) == (1 if cached else 2)
                if name.endswith("backup.test"):
                    assert local.questions.count(key) == remote.questions.count(key)
            for name in ["dyn.gray.test","dyn.backup.test"]:
                for tcp, value in [(False,"192.0.2.4"),(True,"192.0.2.5")]:
                    local.records[name,1] = (0,60,[value])
                    assert answers(backend,tcp,name) == [(1,2,ip_address(value).packed)]
                assert local.questions.count((name,1)) == 2
            session = folder / "policy.web" / "session.json"
            counts = json.loads(subprocess.check_output([CLI, "metrics", session]))["cache"]
            assert (counts["hit"],counts["miss"],counts["bypass"]) == (2,2,2), counts
            with frontend(folder, agh, backend, cache=True) as front:
                # A disabled backend route does not disable frontend caching.
                name, server = ("front.remote.example",remote) if reverse else ("front.test",local)
                assert answers(front,False,name)[0][2] == ip_address(server.ip).packed
                server.records[name,1] = (0,60,["192.0.2.99"])
                assert answers(backend,True,name)[0][2] == ip_address("192.0.2.99").packed
                sent = udp_sent()
                assert answers(front,True,name)[0][2] == ip_address(server.ip).packed
                assert sent == udp_sent() and server.questions.count((name,1)) == 2
        check_connections(local, remote, relay, True)
    print("PASS route cache: local, remote, gray, fallback, DDNS, TTL, counts and independent AGH hits",flush=True)


def local_soa_checks(root, core, agh, openssl):
    """An explicit SOA answer does not add negative authority or route children."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    site = "office.home.arpa"
    numbers = (4294967295,3600,600,86400,0)
    records = dict(hosts=[f"{site} 192.0.2.9"],redirects=[f"alias.home.arpa {site}"],
                   local_rr=[f"{site} 0 SOA NS.test Admin.zone.example 4294967295 3600 600 86400 0",
                             f"{site} 25 NS ns.test",
                             "zone.test 86400 SOA ns.test admin.zone.example 0 0 0 0 4294967295",
                             "hidden.test 30 SOA ns.test admin.zone.example 1 2 3 4 5"])
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  dict(cache_entries=512,response_ttl_max=7),records=records,
                  ordered=["remote qtype:SOA domain:zone.test","remote domain:home.arpa"],
                  filtering=dict(enabled=True,rules=["||hidden.test^$dnstype=SOA"])) as backend, \
            frontend(root, agh, backend, cache=False) as front:
        session = root / "policy.web" / "session.json"
        for tcp in (False,True):
            for owner, ttl, mailbox, fields in [(site,0,"Admin",numbers),
                        ("zone.test",86400,"admin",(0,0,0,0,4294967295))]:
                for port in (backend,front):
                    row, = answers(port,tcp,owner,6)
                    assert row[:2] == (6,ttl) and row[2][-20:] == struct.pack("!5I",*fields), row
                result = json.loads(subprocess.check_output([CLI,"query",session,owner,"SOA",
                                    "tcp" if tcp else "udp"],timeout=10))
                assert result["status"] == "NOERROR" and not result["truncated"],result
                assert result["soa_ttl"] is None and "negative_soa" not in result
                row, = result["answers"]
                assert row["value"] == f"ns.test. {mailbox}.zone.example. " + " ".join(map(str,fields)),row
                assert row["ttl"] == ttl
            for port in (backend,front):
                assert answers(port,tcp,site,1)[0][2] == ip_address("192.0.2.9").packed
                assert answers(port,tcp,site,2)[0][:2] == (2,25)
            assert [r[0] for r in answers(backend,tcp,"alias.home.arpa",6)] == [5,6]
            assert not answers(backend,tcp,"hidden.test",6,3)
            assert not answers(backend,tcp,"child.office.home.arpa",6,5)
            empty = json.loads(subprocess.check_output([CLI,"query",session,"zone.test","A",
                                    "tcp" if tcp else "udp"],timeout=10))
            assert empty["status"] == "NOERROR" and not empty["answers"] and empty["soa_ttl"] is None
        assert not local.questions and not remote.questions and not relay.targets
        key = "child.zone.test",6
        remote.records[key] = (0,47,[])
        negative = json.loads(subprocess.check_output([CLI,"query",session,key[0],"SOA","tcp"],timeout=10))
        assert negative["status"] == "NODATA" and negative["negative_soa"]["minimum"] == 47,negative
        assert not local.questions and remote.questions == [key] and relay.targets
    print("PASS local SOA: UDP/TCP + AGH, u32 limits, Hosts/NS, aliases, typed filter, separate child negative SOA",flush=True)


def local_ns_checks(root, core, agh, openssl):
    """Exact NS answers must not delegate children or follow the targets."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    owner = "office.home.arpa"
    records = dict(hosts=[f"{owner} 192.0.2.8"], redirects=["alias.home.arpa office.home.arpa"],
                   local_rr=[f"{owner} 0 NS One.test", f"{owner} 0 NS two.example",
                             "site.test 86400 NS two.example", "site.test 5 TXT ok",
                             "hidden.test 60 NS ns.test"])
    # Distinct suffixes avoid name compression in the two literal targets.
    targets = [(2,0,b"\x03one\x04test\0"), (2,0,b"\x03two\x07example\0")]
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  dict(cache_entries=512,response_ttl_max=7), records=records,
                  ordered=["remote qtype:NS domain:site.test","remote domain:home.arpa"],
                  filtering=dict(enabled=True,rules=["||hidden.test^$dnstype=NS"])) as backend, \
            frontend(root, agh, backend, cache=False) as front:
        session = root / "policy.web" / "session.json"
        for tcp in (False,True):
            for port in (backend,front):
                actual = answers(port,tcp,owner,2)
                assert sorted(actual) == targets, actual
                assert answers(port,tcp,owner,1)[0][2] == ip_address("192.0.2.8").packed
                assert answers(port,tcp,"site.test",2) == [(2,86400,targets[1][2])]
                assert answers(port,tcp,"site.test",16) == [(16,5,b"\x02ok")]
                assert not answers(port,tcp,"site.test",6)
            assert not answers(backend,tcp,"hidden.test",2,3)
            assert not answers(backend,tcp,"child.office.home.arpa",2,5)
            assert [r[0] for r in answers(backend,tcp,"alias.home.arpa",2)] == [5,2,2]
            result = json.loads(subprocess.check_output([CLI,"query",session,owner,"NS",
                                "tcp" if tcp else "udp"],timeout=10))
            assert result["status"] == "NOERROR" and not result["truncated"],result
            assert sorted(row["value"] for row in result["answers"]) == ["one.test.","two.example."]
        assert not local.questions and not remote.questions and not relay.targets
        # Descendants keep their route and the forwarding TTL cap.
        key = "child.site.test",2
        remote.records[key] = (0,60,[targets[1][2]])
        assert answers(front,False,*key) == [(2,7,targets[1][2])]
        assert answers(backend,True,*key)[0][2] == targets[1][2]
        assert not local.questions and remote.questions == [key] and relay.targets
    print("PASS local NS: exact set, UDP/TCP, AGH, Hosts, redirect, filter, TTL and child SOCKS5 route", flush=True)


def zone_checks(root, core, agh, openssl):
    """Compare actual upstream requests with managed query output and the AGH path."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    opts = dict(cache_entries=512, cache_bypass_rules=["SOA split.test"])
    rules = ["remote qtype:SOA domain:split.test", "local qtype:NS domain:split.test"]
    filtering = dict(enabled=True, response="nodata", rules=["||blocked.split.test^$dnstype=NS|SOA"])
    ns = b"\x02ns\x05split\x04test\0"
    zone = ns + b"\x0ahostmaster\x05split\x04test\0"
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  opts, ordered=rules, filtering=filtering) as backend, \
            frontend(root, agh, backend, cache=False) as front:
        session = root / "policy.web" / "session.json"
        def ask(name, kind, tcp):
            result = json.loads(subprocess.check_output([CLI,"query",session,name,kind,
                                "tcp" if tcp else "udp"],timeout=10))
            assert not result["truncated"]
            return result
        name = "split.test"
        local.records[name,2] = (0,60,[ns])
        for tcp in (False,True):
            serial = 4294967294 + int(tcp)
            remote.records[name,6] = (0,60,[zone + struct.pack("!5I",serial,3600,600,86400,0)])
            for kind, qtype, value in [("NS",2,"ns.split.test."),
                    ("SOA",6,f"ns.split.test. hostmaster.split.test. {serial} 3600 600 86400 0")]:
                r = ask(name,kind,tcp)
                row, = r["answers"]
                assert r["status"] == "NOERROR" and r["qtype"] == row["type"] == qtype
                assert row["value"] == value and row["ttl"] > 0 and r["soa_ttl"] is None, r
                assert "negative_soa" not in r
                wire, = answers(front,tcp,name,qtype)
                assert wire[0] == qtype and wire[1] > 0
                if qtype == 6:
                    assert wire[2][-20:] == struct.pack("!5I",serial,3600,600,86400,0)
                assert not answers(backend,tcp,"blocked.split.test",qtype)
        assert local.questions == [(name,2)],local.questions
        assert remote.questions == [(name,6)]*4,remote.questions
        for code,status in [(0,"NODATA"),(3,"NXDOMAIN")]:
            negative = f"missing{code}.split.test"
            remote.records[negative,6] = (code,47,[])
            r = ask(negative,"SOA",bool(code))
            assert r["status"] == status and not r["answers"],r
            assert r["negative_soa"] == dict(ttl=47,minimum=47) and r["soa_ttl"] == 47,r
            assert "hostmaster" not in json.dumps(r)
    check_connections(local, remote, relay, True)
    print("PASS zone queries: NS cached, SOA serial refresh, managed CLI + AGH UDP/TCP, typed filter, DoT/SOCKS5 DoH, negative SOA",flush=True)


def caa_checks(root, core, agh, openssl):
    """Same-owner A and CAA must remain independent in either query order."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    opts = dict(cache_entries=4096, cache_log=True, cache_ttl_max=5, response_ttl_max=20,
                cache_bypass_domains=["fresh.test"])
    filtering = dict(enabled=True, response="nodata", rules=["||filtered.test^$dnstype=CAA"])
    rules = ["remote qtype:CAA full:split.test", "remote domain:proxy.test"]
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  opts, ordered=rules, filtering=filtering) as backend, \
            frontend(root, agh, backend, cache=False) as front:
        session = root / "policy.web" / "session.json"
        def ask(name, transport):
            return json.loads(subprocess.check_output(
                [CLI, "query", session, name, "CAA", transport], timeout=10))
        initial = b"\0\x05issueca.test"
        changed = b"\x80\x09issuewild;"
        for server, name, order in [(local,"office.test",(1,257)), (remote,"proxy.test",(257,1))]:
            server.records[name,257] = (0,60,[initial])
            for kind in order:
                row, = answers(backend, False, name, kind)
                assert row == ((1,5,ip_address(server.ip).packed) if kind == 1 else (257,20,initial)), row
            server.records[name,257] = (0,60,[changed])
            result = ask(name, "tcp")
            assert result["qtype"] == 257 and not result["truncated"]
            assert result["answers"] == [dict(owner=name+".", type=257, ttl=20, value='128 issuewild ";"')], result
            assert answers(front, False, name, 257) == [(257,20,changed)]
            assert answers(front, True, name, 257) == [(257,20,changed)]
            row, = answers(backend, True, name, 1)
            assert row[0] == 1 and row[2] == ip_address(server.ip).packed
            assert server.questions.count((name,1)) == 1 and server.questions.count((name,257)) == 4
        # Overlap with an explicit bypass must only log one bypass.
        assert ask("fresh.test", "udp")["answer_count"] == 0
        counts = json.loads(subprocess.check_output([CLI, "metrics", session]))["cache"]
        assert (counts["hit"],counts["miss"],counts["bypass"]) == (2,2,9), counts
        remote.records["split.test",257] = (0,60,[initial])
        assert ask("split.test","udp")["answers"][0]["value"] == '0 issue "ca.test"'
        assert answers(backend,True,"split.test")[0][2] == ip_address(local.ip).packed
        assert ("split.test",257) not in local.questions and ("split.test",1) not in remote.questions
        assert not answers(backend,False,"filtered.test",257)
        assert not any(("filtered.test",257) in s.questions for s in (local,remote))
    check_connections(local, remote, relay, True)
    print("PASS CAA: managed CLI, AGH UDP/TCP, A cache isolation, bypass counts, TTL, typed filter and DoT/proxied DoH split", flush=True)


def mx_checks(root, core, agh, openssl):
    """Distinguish an explicit Null MX from NOERROR without an MX."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    site = "office.home.arpa"
    mail = "mail.home.arpa"
    records = dict(hosts=[f"{site} 192.0.2.1 2001:db8::1"], redirects=["alias.home.arpa office.home.arpa"],
                   local_rr=[f"{site} 0 MX 0 .", f"{site} 60 TXT companion",
                             f"{mail} 86400 MX 0 Relay.Test", f"{mail} 86400 MX 65535 backup.test",
                             "missing.home.arpa 5 TXT local", "hidden.test 60 MX 0 ."])
    null = b"\0\0\0"
    backup = b"\0\x0a\x04mail\x04test\0"
    with Upstream(lctx, "dot", "192.0.2.17") as first, \
            Upstream(rctx, "doh", "198.51.100.29") as second, \
            Relay(first.addr, secondary=second.addr) as relay:
        nodes = [dict(transport=s.transport, server_name=n, dial_ip=HOST, port=s.addr[1])
                 for s,n in [(first,"local.test"),(second,"resolver.test")]]
        group = dict(name="mail", path="require_socks5", upstreams=nodes, threshold_ms=2500,
                     retry_nodata_types=["MX"], retry_rcodes=[])
        with start(root, core, trusted, first, second, relay, True, "resolver.test",
                   dict(cache_entries=512, response_ttl_max=30), records=records, groups=[group],
                   ordered=["group:mail qtype:MX domain:edge.test","remote domain:home.arpa"],
                   filtering=dict(enabled=True, rules=["||hidden.test^$dnstype=MX"])) as backend, \
                frontend(root, agh, backend, cache=False) as front:
            session = root / "policy.web" / "session.json"
            for tcp in (False, True):
                for port in (backend, front):
                    assert answers(port,tcp,site,15) == [(15,0,null)]
                    assert answers(port,tcp,site,1)[0][2] == ip_address("192.0.2.1").packed
                    assert answers(port,tcp,site,28)[0][2] == ip_address("2001:db8::1").packed
                    assert answers(port,tcp,site,16) == [(16,60,b"\x09companion")]
                    assert not answers(port,tcp,"missing.home.arpa",15)
                    # MX exchanges can use compression on the wire.
                    rows = answers(port,tcp,mail,15)
                    assert sorted((kind,ttl,data[:2]) for kind,ttl,data in rows) == [
                        (15,86400,b"\0\0"), (15,86400,b"\xff\xff")]
                assert not answers(backend,tcp,"hidden.test",15,3)
                assert [r[0] for r in answers(backend,tcp,"alias.home.arpa",15)] == [5,15]
                # MosDNS returns an empty NOERROR without authority SOA here.
                # The live query API reserves NODATA for replies with SOA.
                for owner, values in [(site,["0 ."]), ("missing.home.arpa",[]),
                                      (mail,["0 relay.test.","65535 backup.test."])]:
                    result = json.loads(subprocess.check_output([CLI, "query", session, owner, "MX",
                                       "tcp" if tcp else "udp"],timeout=10))
                    assert result["status"] == "NOERROR" and result["rcode"] == 0 and not result["truncated"], result
                    assert result["answer_count"] == len(values) and result["soa_ttl"] is None, result
                    assert sorted(r["value"] for r in result["answers"]) == values, result
            assert not first.questions and not second.questions and not relay.targets
            for tcp in (False, True):
                for missing in (False, True):
                    key = (f"mx-{int(tcp)}-{int(missing)}.edge.test",15)
                    first.records[key] = (0,60,[] if missing else [null])
                    second.records[key] = (0,60,[backup])
                    # The encoder may point the "test" label back into the question.
                    offset = question(*key).index(b"\x04test\0")
                    compressed = backup[:-6] + struct.pack("!H", 0xc000 | offset)
                    expected = (backup,compressed) if missing else (null,)
                    for port in (front,backend):
                        row, = answers(port,tcp,*key)
                        assert row[0] == 15 and 0 < row[1] <= 30 and row[2] in expected, row
                    result = json.loads(subprocess.check_output(
                        [CLI, "query", session, key[0], "MX", "tcp" if tcp else "udp"],timeout=10))
                    assert [r["value"] for r in result["answers"]] == (["10 mail.test."] if missing else ["0 ."])
                    assert first.questions.count(key) == 1 and second.questions.count(key) == int(missing)
        assert not (relay.errors or first.errors or second.errors)
        assert set(relay.targets) == {first.addr,second.addr}
        assert sorted(first.peers + second.peers) == sorted(relay.peers)
    print("PASS MX: AGH UDP/TCP, local Null MX vs NODATA, Hosts, TTL, filter, alias, SOCKS5 retry and cache",flush=True)


def local_caa_checks(root, core, agh, openssl):
    """Compare the raw flags, tag and value through both local DNS layers."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    site = "office.home.arpa"
    records = dict(hosts=[f"{site} 192.0.2.1 2001:db8::1"], wildcard_hosts=["*.lab.test 192.0.2.7"],
                   redirects=["alias.home.arpa office.home.arpa"],
                   local_rr=[f"{site} 0 CAA 0 issue CA.test", f"{site} 0 CAA 0 issue spare.test",
                             f"{site} 0 CAA 128 issuewild ;", f"{site} 90 HTTPS 1 .",
                             "node.lab.test 86400 CAA 0 issue ;", "hidden.test 90 CAA 0 issue ca.test"])
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  dict(cache_entries=128, response_ttl_max=2, cache_ttl_max=1), records=records,
                  ordered=["remote qtype:CAA domain:lab.test"],
                  filtering=dict(enabled=True, rules=["||hidden.test^$dnstype=CAA"])) as backend, \
            frontend(root, agh, backend, cache=False) as front:
        expected = [(257, 0, b"\x00\x05issueca.test"), (257, 0, b"\x00\x05issuespare.test"),
                    (257, 0, b"\x80\x09issuewild;")]
        session = root / "policy.web" / "session.json"
        for tcp in (False, True):
            for port in (backend, front):
                assert answers(port, tcp, site, 1)[0][2] == ip_address("192.0.2.1").packed
                got = sorted(answers(port, tcp, site, 257))
                assert got == expected, got
                assert answers(port, tcp, site, 28)[0][2] == ip_address("2001:db8::1").packed
                assert answers(port, tcp, site, 65) == [(65, 90, b"\0\1\0")]
                assert answers(port, tcp, "node.lab.test", 257) == [(257, 86400, b"\0\x05issue;")]
                assert not answers(port, tcp, "node.lab.test", 1)
            assert [r[0] for r in answers(backend, tcp, "alias.home.arpa", 257)] == [5, 257, 257, 257]
            assert not answers(backend, tcp, "hidden.test", 257, 3)
            assert not answers(backend, tcp, "unknown.home.arpa", 257, 5)
            report = json.loads(subprocess.check_output(
                [CLI, "query", session, site, "CAA", "tcp" if tcp else "udp"], timeout=10))
            assert report["status"] == "NOERROR" and not report["truncated"]
            assert sorted(r["value"] for r in report["answers"]) == [
                '0 issue "ca.test"', '0 issue "spare.test"', '128 issuewild ";"'], report
        assert not local.peers and not remote.peers and not relay.targets
    print("PASS local CAA: AGH UDP/TCP, 0/86400, CLI, Hosts, HTTPS, filters, alias, no upstream", flush=True)


def local_binding_checks(root, core, agh, openssl):
    """Exercise arbitrary service records without connecting to advertised services."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    site = "office.home.arpa"
    dns = "_dns.home.arpa"
    records = dict(hosts=[f"{site} 192.0.2.1 2001:db8::1"], wildcard_hosts=["*.lab.test 192.0.2.7"],
                   redirects=["alias.home.arpa office.home.arpa"],
                   local_rr=[f"{site} 0 HTTPS 1 . port=8443 alpn=h2,h3",
                             f"{site} 0 HTTPS 2 Spare.Home.Arpa port=65535",
                             f"{site} 60 TXT companion",
                             f"{dns} 86400 SVCB 65535 NS.home.arpa alpn=dot,doq port=853",
                             "node.lab.test 30 HTTPS 1 .",
                             "node.lab.test 40 SVCB 1 backend.test alpn=http/1.1",
                             "hidden.test 90 HTTPS 2 ."])
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  dict(cache_entries=128, response_ttl_max=2,cache_ttl_max=1),records=records,
                  ordered=["remote domain:lab.test","remote domain:home.arpa"],
                  filtering=dict(enabled=True,rules=["||hidden.test^$dnstype=HTTPS"])) as backend, \
            frontend(root, agh, backend, cache=False) as front:
        session = root / "policy.web" / "session.json"
        web = [b"\0\1\0\0\1\0\6\2h2\2h3\0\3\0\2\x20\xfb",
               b"\0\2\5spare\4home\4arpa\0\0\3\0\2\xff\xff"]
        resolver = b"\xff\xff\2ns\4home\4arpa\0\0\1\0\10\3dot\3doq\0\3\0\2\3\x55"
        for tcp in (False,True):
            for port in (backend,front):
                assert sorted(answers(port,tcp,site,65)) == [(65,0,data) for data in web]
                assert answers(port,tcp,dns,64) == [(64,86400,resolver)]
                assert answers(port,tcp,site,1)[0][2] == ip_address("192.0.2.1").packed
                assert answers(port,tcp,site,28)[0][2] == ip_address("2001:db8::1").packed
                assert answers(port,tcp,site,16) == [(16,60,b"\x09companion")]
                assert not answers(port,tcp,site,64)
                assert not answers(port,tcp,"node.lab.test",1)
                assert answers(port,tcp,"node.lab.test",65) == [(65,30,b"\0\1\0")]
            assert not answers(backend,tcp,"hidden.test",65,3)
            assert not answers(backend,tcp,"unknown.home.arpa",64,5)
            assert [r[0] for r in answers(backend,tcp,"alias.home.arpa",65)] == [5,65,65]
            for name, kind, expected in [
                    (site,"HTTPS",["1 . alpn=h2,h3 port=8443","2 spare.home.arpa. port=65535"]),
                    (dns,"SVCB",["65535 ns.home.arpa. alpn=dot,doq port=853"]),
                    ("node.lab.test","SVCB",["1 backend.test. alpn=http/1.1"])]:
                report = json.loads(subprocess.check_output([CLI,"query",session,name.upper()+".",
                                    kind,"tcp" if tcp else "udp"],timeout=10))
                assert not report["truncated"] and sorted(r["value"] for r in report["answers"]) == expected, report
        assert not local.peers and not remote.peers and not relay.targets
    print("PASS local HTTPS/SVCB: AGH UDP/TCP, CLI, ALPN, port, Hosts, NODATA, filters, redirect, zero upstream connections",flush=True)


def binding_checks(root, core, agh, openssl):
    """Query real managed DNS by type. No client should follow targets or hints."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    name = "service.test"
    alias = b"\0\0\x03api\x04test\0"
    service = (b"\0\x01\0\0\x01\0\x06\x02h2\x02h3\0\x03\0\x02\x01\xbb" +
               b"\0\x04\0\x04\xc0\0\x02\x05\0\x06\0\x10" + ip_address("2001:db8::5").packed)
    expected = "1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.5 ipv6hint=2001:db8::5"
    rules = ["nodata qtype:HTTPS full:empty.test", "refused qtype:SVCB full:empty.test",
             "remote qtype:HTTPS full:service.test", "local qtype:SVCB full:service.test"]
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  dict(cache_entries=0, response_ttl_max=12), ordered=rules) as backend:
        session = root / "policy.web" / "session.json"
        local.records[name, 64] = (0, 60, [alias])
        remote.records[name, 65] = (0, 60, [service])

        def query(owner, kind, transport):
            result = json.loads(subprocess.check_output(
                [CLI, "query", session, owner, kind, transport], timeout=10))
            assert result["listen_port"] == backend and result["transport"] == transport
            assert result["qtype"] == {"https":65, "SVCB":64}[kind] and not result["truncated"]
            return result

        for transport in ("udp", "tcp"):
            for kind, rcode in (("https", 0), ("SVCB", 5)):
                result = query("empty.test", kind, transport)
                assert result["rcode"] == rcode and result["answer_count"] == 0, result
        assert not local.peers and not remote.peers and not relay.targets
        with frontend(root, agh, backend, cache=False) as front:
            for transport in ("udp", "tcp"):
                for kind, code, data, text in [("SVCB", 64, alias, "0 api.test."),
                                               ("https", 65, service, expected)]:
                    result = query(name.upper()+".", kind, transport)
                    assert result["status"] == "NOERROR" and result["answer_count"] == 1
                    assert result["answers"] == [dict(owner=name+".", type=code, ttl=12, value=text)], result
                    assert answers(front, transport=="tcp", name, code) == [(code, 12, data)]
        assert remote.questions == [(name,65)] * 4 and local.questions == [(name,64)] * 4, (
            remote.questions, local.questions)
    check_connections(local, remote, relay, True)
    print("PASS live HTTPS/SVCB: managed CLI, AGH UDP/TCP, DoT and proxied DoH, TTL, no target lookup", flush=True)


def ordered_reply_checks(root, core, agh, openssl):
    """Observe terminal answers on both hops before allowing any TLS connection."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    rules = ["local full:keep.private.test", "nodata qtype:HTTPS domain:video.remote.example",
             "nodata qtype:HTTPS full:another.test", "refused qtype:TXT domain:video.remote.example",
             "nxdomain domain:gone.test", "nxdomain qtype:65", "nxdomain full:next.test",
             "refused domain:private.test", "refused full:rewrite.example"]
    records = dict(hosts=["host.gone.test 192.0.2.3"], redirects=["alias.test cdn.video.remote.example"])
    filtering = dict(enabled=True, rules=["||ads.private.test^"], response="nxdomain")
    video = "cdn.video.remote.example"
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test",
                  dict(cache_entries=512), ordered=rules, records=records, filtering=filtering) as backend:
        with frontend(root, agh, backend, cache=False) as front:
            for port in (backend, front):
                for tcp in (False, True):
                    for name, kind, code in [(video, 65, 0), ("another.test", 65, 0),
                                             (video, 16, 5), ("gone.test", 28, 3),
                                             ("outside.test", 65, 3), ("next.test", 1, 3),
                                             ("x.private.test", 1, 5), ("ads.private.test", 1, 3)]:
                        assert not answers(port, tcp, name, kind, rcode=code)
                    assert answers(port, tcp, "host.gone.test")[0][2] == ip_address("192.0.2.3").packed
            for tcp in (False, True):
                for kind, code in [(65, 0), (16, 5)]:
                    alias = answers(backend, tcp, "alias.test", kind, rcode=code)
                    assert [rr[0] for rr in alias] == [5], alias
            assert not answers(backend, True, "rewrite.example", rcode=5)
            assert answers(front, False, "rewrite.example")[0][2] == ip_address("192.0.2.81").packed
            assert not local.peers and not remote.peers and not relay.targets
            for port, tcp in [(backend, False), (front, True)]:
                assert answers(port, tcp, video)[0][2] == ip_address(remote.ip).packed
                assert answers(port, tcp, "keep.private.test")[0][2] == ip_address(local.ip).packed
                assert not answers(port, tcp, video, 65)
            assert remote.questions == [(video, 1)] and local.questions == [("keep.private.test", 1)]
    check_connections(local, remote, relay, True)
    print("PASS ordered replies: UDP/TCP, AGH priority, no forwarding, typed and cached controls", flush=True)


def group_type_bypass_checks(root, core, agh, openssl):
    """Keep other types and groups warm while one group's TXT tracks its upstream."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    opts = dict(cache_entries=512, cache_log=True, cache_ttl_max=15, response_ttl_max=25,
                cache_bypass_types=["AAAA"], cache_bypass_rules=["AAAA overlap.edge.test"],
                ddns_limits=["overlap.edge.test 3"])
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        node = dict(transport="doh", server_name="resolver.test", dial_ip=HOST, port=remote.addr[1])
        group = dict(name="edge", path="require_socks5", upstreams=[node],
                     cache_bypass_types=["TXT","AAAA"], cache_ttl_max=10, response_ttl_max=20)
        normal = dict(name="normal", path="require_socks5", upstreams=[node])
        with start(root, core, trusted, local, remote, relay, True, "resolver.test", opts,
                   groups=[group,normal], ordered=["group:edge domain:edge.test",
                                                  "group:normal domain:normal.test"]) as backend:
            key = "data.edge.test", 16
            remote.records[key] = (3, 60, [])
            assert not answers(backend,False,*key,rcode=3)
            remote.records[key] = (0, 60, ["new"])
            assert answers(backend,True,*key) == [(16,20,b"\x03new")]
            assert remote.questions.count(key) == 2
            for name, ttl in [("data.edge.test",20), ("overlap.edge.test",3), ("data.normal.test",25)]:
                key = name, 28
                for tcp, value in [(False,"2001:db8::1"), (True,"2001:db8::2")]:
                    remote.records[key] = (0, 60, [value])
                    assert answers(backend,tcp,*key) == [(28,ttl,ip_address(value).packed)]
                assert remote.questions.count(key) == 2
            for key, server, old, new, want, ttl in [
                    (("data.edge.test",1),remote,"192.0.2.1","192.0.2.2",ip_address("192.0.2.1").packed,10),
                    (("data.normal.test",16),remote,"old","new",b"\x03old",15),
                    (("data.local.test",16),local,"old","new",b"\x03old",15)]:
                server.records[key] = (0,60,[old])
                assert answers(backend,False,*key) == [(key[1],ttl,want)]
                server.records[key] = (0,60,[new])
                row, = answers(backend,True,*key)
                assert row[0] == key[1] and 0 < row[1] <= ttl and row[2] == want
                assert server.questions.count(key) == 1
            with frontend(root, agh, backend, cache=True) as front:
                key = "front.edge.test", 16
                remote.records[key] = (0,60,["old"])
                assert answers(front,False,*key) == [(16,20,b"\x03old")]
                remote.records[key] = (0,60,["new"])
                assert answers(backend,True,*key) == [(16,20,b"\x03new")]
                before = udp_sent()
                row, = answers(front,True,*key)
                assert row[0] == 16 and 0 < row[1] <= 20 and row[2] == b"\x03old"
                assert udp_sent() == before and remote.questions.count(key) == 2
            session = root / "policy.web" / "session.json"
            counts = json.loads(subprocess.check_output([CLI, "metrics", session]))["cache"]
            assert counts == dict(hit=3, miss=3, bypass=10, unknown=1), counts
        check_connections(local, remote, relay, True)
    print("PASS group cache types: TXT refresh, NXDOMAIN, AAAA overlap, DDNS, caps, metrics, AGH independent cache",flush=True)


def scoped_bypass_checks(root, core, agh, openssl):
    """A new upstream value distinguishes bypass from ordinary cache hits."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    opts = dict(cache_entries=512, cache_log=True, cache_ttl_max=15, response_ttl_max=20,
                cache_bypass_rules=["TXT Verify.Test", "TXT _acme-challenge.example.org",
                                    "AAAA gray.test", "A overlap.test"],
                cache_bypass_domains=["overlap.test"], cache_bypass_types=["A"],
                ddns_limits=["overlap.test 3"], gray_domains=["gray.test"],
                local_ips=["192.0.2.0/24", "2001:db8::/32"])
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        node = dict(transport="doh", server_name="resolver.test", dial_ip=HOST, port=remote.addr[1])
        group = dict(name="edge", path="require_socks5", upstreams=[node])
        with start(root, core, trusted, local, remote, relay, True, "resolver.test", opts,
                   groups=[group], ordered=["group:edge domain:verify.test"]) as backend:
            for name, upstream in [("x.verify.test", remote), ("_acme-challenge.example.org", local)]:
                key = name, 16
                upstream.records[key] = (3, 30, [])
                assert not answers(backend, False, *key, rcode=3)
                upstream.records[key] = (0, 30, ["new"])
                assert answers(backend, True, *key) == [(16, 20, b"\x03new")]
                assert upstream.questions.count(key) == 2
            for key, server, old, new, data in [
                    (("x.verify.test", 28), remote, "2001:db8::1", "2001:db8::2", ip_address("2001:db8::1").packed),
                    (("notverify.test", 16), local, "old", "new", b"\x03old")]:
                server.records[key] = (0, 30, [old])
                assert answers(backend, False, *key) == [(key[1], 15, data)]
                server.records[key] = (0, 30, [new])
                row, = answers(backend, True, *key)
                assert row[0] == key[1] and 0 < row[1] <= 15 and row[2] == data
                assert server.questions.count(key) == 1
            for name, kind, values, ttl in [
                    ("gray.test", 28, ["2001:db8::5", "2001:db8::6"], 20),
                    ("overlap.test", 1, ["192.0.2.1", "192.0.2.2"], 3)]:
                for tcp, value in zip((False, True), values):
                    local.records[name, kind] = (0, 30, [value])
                    assert answers(backend, tcp, name, kind) == [(kind, ttl, ip_address(value).packed)]
                assert local.questions.count((name, kind)) == 2
            with frontend(root, agh, backend, cache=True) as front:
                key = "front.verify.test", 16
                remote.records[key] = (0, 30, ["old"])
                assert answers(front, False, *key) == [(16, 20, b"\x03old")]
                remote.records[key] = (0, 30, ["new"])
                assert answers(backend, True, *key) == [(16, 20, b"\x03new")]
                before = udp_sent()
                row, = answers(front, True, *key)
                assert row[0] == 16 and 0 < row[1] <= 20 and row[2] == b"\x03old"
                assert udp_sent() == before and remote.questions.count(key) == 2
            session = root / "policy.web" / "session.json"
            counts = json.loads(subprocess.check_output([CLI, "metrics", session]))["cache"]
            assert counts == dict(hit=2, miss=2, bypass=10, unknown=1), counts
            assert len(local.questions) == 7 and len(remote.questions) == 5
        check_connections(local, remote, relay, True)
        print("PASS scoped cache bypass: TXT, AAAA, gray, SOCKS5 group, NXDOMAIN, overlap and independent AGH hit", flush=True)


def bypass_checks(root, core, agh, openssl):
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    opts = dict(cache_entries=128, cache_log=True, cache_bypass_domains=["Fresh.Remote.Example"],
                cache_bypass_types=["MX","TXT"],
                ddns_domains=["dyn.fresh.remote.example", "dyn.local.example"], ddns_ttl=1)
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test", opts) as backend:
        def check(port, name, value, ttl, tcp=False):
            addr = ip_address(value)
            kind = 1 if addr.version == 4 else 28
            row, = answers(port, tcp, name, kind)
            assert row[0] == kind and row[2] == addr.packed and 0 < row[1] <= ttl, (name, row)
            return row[1]

        for name, server, ttl in [("fresh.remote.example", remote, 30),
                                  ("dyn.fresh.remote.example", remote, 1),
                                  ("dyn.local.example", local, 1)]:
            assert check(backend, name, server.ip, ttl) == ttl
            server.records[name, 1] = (0, 30, ["192.0.2.88"])
            assert check(backend, name, "192.0.2.88", ttl, True) == ttl
            assert server.questions.count((name, 1)) == 2
        control = "notfresh.remote.example"
        check(backend, control, remote.ip, 30)
        remote.records[control, 1] = (0, 30, ["192.0.2.88"])
        check(backend, control, remote.ip, 30, True)
        assert remote.questions.count((control, 1)) == 1
        # A remains warm above. Type alone or three overlapping reasons
        # should each count once, including a negative reply on the first try.
        for name, ttl, initial in [(control,30,0), ("dyn.fresh.remote.example",1,0),
                                   ("negative.remote.example",30,3)]:
            key = (name,16)
            remote.records[key] = (initial,30,[] if initial else ["old"])
            expected = [] if initial else [(16,ttl,b"\x03old")]
            assert answers(backend,False,*key,rcode=initial) == expected
            remote.records[key] = (0,30,["new"])
            assert answers(backend,True,*key) == [(16,ttl,b"\x03new")]
            assert remote.questions.count(key) == 2
        name = "nx.fresh.remote.example"
        remote.records[name, 28] = (3, 60, [])
        assert not answers(backend, False, name, 28, 3)
        remote.records[name, 28] = (0, 30, ["2001:db8::2"])
        check(backend, name, "2001:db8::2", 30, True)
        assert remote.questions.count((name, 28)) == 2
        with frontend(root, agh, backend, cache=True) as front:
            key = ("front-type.remote.example",16)
            remote.records[key] = (0,30,["old"])
            assert answers(front,False,*key) == [(16,30,b"\x03old")]
            remote.records[key] = (0,30,["new"])
            assert answers(backend,True,*key) == [(16,30,b"\x03new")]
            sent = udp_sent()
            row, = answers(front,True,*key)
            assert row[0] == 16 and 0 < row[1] <= 30 and row[2] == b"\x03old"
            assert sent == udp_sent() and remote.questions.count(key) == 2
            name = "front.fresh.remote.example"
            remote.records[name, 1] = (0, 2, [remote.ip])
            assert check(front, name, remote.ip, 2) == 2
            remote.records[name, 1] = (0, 2, ["192.0.2.89"])
            sent = udp_sent()
            check(front, name, remote.ip, 2, True)
            assert udp_sent() == sent and remote.questions.count((name, 1)) == 1
            time.sleep(2.3)
            check(front, name, "192.0.2.89", 2, True)
            assert remote.questions.count((name, 1)) == 2
        session = root / "policy.web" / "session.json"
        counts = json.loads(subprocess.check_output([CLI, "metrics", session]))["cache"]
        assert counts == dict(hit=1, miss=1, bypass=18, unknown=1), counts
        print("PASS TXT bypass, cached A, negative refresh, triple overlap and independent AGH cache",flush=True)
    check_connections(local, remote, relay, True)
    print("PASS suffix bypass, DDNS overlap counted once, NXDOMAIN refresh, AGH still caches", flush=True)


def suffix_storage_checks(root, core, agh, openssl):
    """Verify expiry by changing the upstream answer and counting actual lookups."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    opts = dict(cache_entries=512, cache_ttl_max=18, response_ttl_max=25,
                cache_ttl_limits=["Media.Test 12", "fast.media.test 2", "slow.fast.media.test 30",
                                  "gray.test 4", "backup.test 5", "local.example 6"],
                response_ttl_limits=["front.media.test 2"], ddns_limits=["dyn.fast.media.test 7"],
                cache_bypass_rules=["TXT fast.media.test"], local_ips=["192.0.2.0/24"],
                gray_domains=["gray.test"], fallback_always_standby=False, fallback_threshold_ms=2500)
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        node = dict(server_name="resolver.test",transport="doh",dial_ip=HOST,port=remote.addr[1])
        group = dict(name="media", path="require_socks5", upstreams=[node],cache_ttl_max=9)
        with start(root, core, trusted, local, remote, relay, True, "resolver.test", opts,
                   groups=[group], ordered=["group:media domain:media.test","fallback domain:backup.test"]) as backend, \
                frontend(root, agh, backend, cache=True) as front:
            for name, ttl, server in [("desk.local.example",6,local),("x.media.test",9,remote),
                                      ("x.gray.test",4,local),("notmedia.test",18,local),
                                      ("retry.gray.test",4,remote),("retry.backup.test",5,remote)]:
                if name.startswith("retry."):
                    local.records[name,1] = (0,60,["203.0.113.1"])
                assert answers(backend,False,name) == [(1,ttl,ip_address(server.ip).packed)], name
                assert answers(backend,True,name)[0][2] == ip_address(server.ip).packed
                assert server.questions.count((name,1)) == 1
            for kind, name, data, ttl in [(1,"dyn",remote.ip,7),(16,"typed","text",25),
                                           (257,"high",b"\0\x05issueca.test",25)]:
                key = (name+".fast.media.test",kind)
                remote.records[key] = (0,60,[data])
                for tcp in (True,False):
                    assert answers(backend,tcp,*key)[0][1] == ttl
                assert remote.questions.count(key) == 2
            for ttl in (0,1):
                name = f"short{ttl}.fast.media.test"
                remote.records[name,1] = (0,ttl,[remote.ip])
                assert answers(backend,False,name)[0][1] == ttl
            # Identical frontend TTLs but different lifetimes in the backend.
            cases = [("slow.fast.media.test",1,remote.ip,"198.51.100.90"),
                     ("fast.media.test",28,"2001:db8::1","2001:db8::2"),
                     ("front.media.test",1,remote.ip,"198.51.100.91")]
            for name, kind, old, new in cases:
                remote.records[name,kind] = (0,60,[old])
                assert answers(front,False,name,kind) == [(kind,2,ip_address(old).packed)]
                remote.records[name,kind] = (0,60,[new])
                sent = udp_sent()
                assert answers(front,True,name,kind)[0][2] == ip_address(old).packed and sent == udp_sent()
            for code in (0,3,2):
                key = (f"negative{code}.fast.media.test",1)
                remote.records[key] = (code,60,[])
                assert not answers(backend,False,*key,rcode=code)
                remote.records[key] = (0,60,[remote.ip])
                assert not answers(backend,True,*key,rcode=code)
            time.sleep(2.3)
            for name, kind, old, new in cases:
                refresh = name != "front.media.test"
                row, = answers(front,True,name,kind)
                assert row[2] == ip_address(new if refresh else old).packed, (name,row)
                assert remote.questions.count((name,kind)) == (2 if refresh else 1)
            for code in (0,3,2):
                key = (f"negative{code}.fast.media.test",1)
                rows = answers(backend,True,*key,rcode=code)
                assert bool(rows) == (code == 0), (code,rows)
                assert remote.questions.count(key) == (2 if code == 0 else 1)
    check_connections(local, remote, relay, True)
    print("PASS suffix storage TTL: AGH expiry, A/AAAA refresh, NODATA vs NXDOMAIN/SERVFAIL, gray, fallback, group and bypass",flush=True)


def suffix_response_checks(root, core, agh, openssl):
    """AGH expires first. MosDNS must still answer without re-querying."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    opts = dict(cache_entries=512, cache_ttl_max=20, response_ttl_max=15,
                response_ttl_limits=["Media.Test 6", "fast.media.test 2", "dyn.media.test 4",
                                     "gray.test 3", "desk.local.example 5"],
                ddns_limits=["dyn.media.test 1"], local_ips=["192.0.2.0/24"],
                gray_domains=["gray.test"])
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay:
        node = dict(server_name="resolver.test",transport="doh",dial_ip=HOST,port=remote.addr[1])
        group = dict(name="media", path="require_socks5", upstreams=[node],response_ttl_max=5)
        name = "video.fast.media.test"
        with start(root, core, trusted, local, remote, relay, True, "resolver.test", opts,
                   groups=[group], ordered=["group:media domain:media.test"]) as backend, \
                frontend(root, agh, backend, cache=True) as front:
            for owner, ttl in [("gray.test",3),("desk.local.example",5),("notdesk.local.example",15)]:
                assert answers(backend, False, owner) == [(1, ttl, ip_address(local.ip).packed)]
            assert answers(backend, True, "www.media.test") == [(1, 5, ip_address(remote.ip).packed)]
            for value in (remote.ip, "198.51.100.44"):
                remote.records["dyn.media.test", 1] = (0, 60, [value])
                assert answers(backend, True, "dyn.media.test") == [(1, 1, ip_address(value).packed)]
            assert remote.questions.count(("dyn.media.test", 1)) == 2
            for ttl in (0, 1):
                owner = f"short{ttl}.fast.media.test"
                remote.records[owner, 1] = (0, ttl, [remote.ip])
                assert answers(backend, False, owner) == [(1, ttl, ip_address(remote.ip).packed)]
            for kind, old, new in [(1, remote.ip, "198.51.100.55"), (28,"2001:db8::1","2001:db8::2")]:
                remote.records[name, kind] = (0, 60, [old])
                assert answers(front, False, name, kind) == [(kind, 2, ip_address(old).packed)]
                remote.records[name, kind] = (0, 60, [new])
                sent = udp_sent()
                row, = answers(front, True, name, kind)
                assert row[2] == ip_address(old).packed and udp_sent() == sent
            time.sleep(2.3)
            for kind, old in [(1, remote.ip), (28, "2001:db8::1")]:
                sent = udp_sent()
                assert answers(front, True, name, kind) == [(kind, 2, ip_address(old).packed)]
                assert udp_sent() - sent == 2 and remote.questions.count((name,kind)) == 1
    check_connections(local, remote, relay, True)
    print("PASS suffix response TTL: AGH expiry, retained MosDNS A/AAAA, DDNS bypass, group and gray",flush=True)


def response_cap_checks(root, core, agh, openssl, *, stacked, storage=False):
    """Separate AGH expiry from MosDNS storage and encrypted upstream refresh."""
    lctx, lca = make_identity(root, openssl, "local.test")
    rctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    warm = "cap.remote.example"
    dynamic = "dyn.remote.example"
    zero = "zero.remote.example"
    # Reverse the global choice on one group. Probe both legs before and
    # after the AGH TTL expires, without changing the frontend cache.
    scoped = "scoped.remote.example"
    short = "short.remote.example"
    def scoped_group(server):
        node = dict(server_name="resolver.test",transport="doh",dial_ip=HOST,port=server.addr[1])
        return dict(name="media",path="remote",upstreams=[node],cache_entries=0 if stacked else 128)
    opts = dict(cache_entries=128 if stacked else 0, response_ttl_max=3,
                ddns_domains=[dynamic], ddns_ttl=1, ddns_limits=["tier.remote.example 2"])
    if storage:
        assert stacked
        opts["cache_ttl_max"] = 3
    with Upstream(lctx, "dot", "192.0.2.17") as local, \
            Upstream(rctx, "doh", "198.51.100.29") as remote, Relay(remote.addr) as relay, \
            start(root, core, trusted, local, remote, relay, True, "resolver.test", opts,
                  groups=[scoped_group(remote),dict(scoped_group(remote),name="short",cache_entries=128,
                          cache_ttl_max=2 if stacked else 15,response_ttl_max=1)],
                  ordered=["group:media full:" + scoped,"group:short full:" + short]) as backend, \
            frontend(root, agh, backend, cache=True) as port:
        def probe(owner, ip, cap, tcp, layer):
            kind = 28 if ":" in ip else 1
            before, sent = len(remote.questions), udp_sent()
            row, = answers(port, tcp, owner, kind)
            delta = udp_sent() - sent
            assert row[0] == kind and row[2] == ip_address(ip).packed, (owner, row, layer)
            assert (0 < row[1] <= cap if cap else row[1] == 0), (owner, row, cap)
            assert delta == (0 if tcp else 2) + (0 if layer == "agh" else 2), (owner, layer, delta)
            assert remote.questions[before:] == ([(owner, kind)] if layer == "upstream" else []), (owner, layer)
            return row[1]

        old, new = remote.ip, "198.51.100.30"
        old6, new6 = "2001:db8::1", "2001:db8::2"
        remote.records[warm, 28] = (0, 30, [old6])
        # AGH can expire a 1s answer at the next wall-clock second.
        # Start the immediate hit pairs early in a second. Keep exact
        # datagram and upstream counts for both hits and post-expiry probes.
        time.sleep((0.1 - time.time()) % 1)
        assert probe(short, old, 1, True, "upstream") == 1
        remote.records[short, 1] = (0, 30, [new])
        probe(short, old, 1, False, "agh")
        assert probe(scoped, old, 3, True, "upstream") == 3
        remote.records[scoped, 1] = (0, 30, [new])
        probe(scoped, old, 3, False, "agh")
        assert probe(warm, old, 3, False, "upstream") == 3
        assert probe(warm, old6, 3, True, "upstream") == 3
        remote.records[warm, 1] = (0, 30, [new])
        remote.records[warm, 28] = (0, 30, [new6])
        probe(warm, old, 3, True, "agh")
        probe(warm, old6, 3, False, "agh")
        probe(dynamic, old, 1, False, "upstream")
        remote.records[dynamic, 1] = (0, 30, [new])
        probe(dynamic, old, 1, True, "agh")
        for tcp, value in [(False, old), (True, new)]:
            remote.records[zero, 1] = (0, 0, [value])
            probe(zero, value, 0, tcp, "upstream")
        time.sleep(1.3)
        probe(dynamic, new, 1, True, "upstream")
        probe(warm, old, 3, False, "agh")
        time.sleep(2.1)
        scoped_layer = "upstream" if stacked else "mosdns"
        # AGH's 1s entry is gone in either case. Only the 2s backend
        # group must refresh. The 15s group still has the prior answer.
        time.sleep((0.1 - time.time()) % 1)
        probe(short, new if stacked else old, 1, True, scoped_layer)
        probe(short, new if stacked else old, 1, False, "agh")
        print("PASS group TTL after AGH expiry:", scoped_layer, flush=True)
        probe(scoped, new if stacked else old, 3, False, scoped_layer)
        probe(scoped, new if stacked else old, 3, True, "agh")
        print("PASS AGH expiry with opposite group cache override:", scoped_layer, flush=True)
        retained = stacked and not storage
        layer = "mosdns" if retained else "upstream"
        probe(warm, old if retained else new, 3, True, layer)
        probe(warm, old6 if retained else new6, 3, False, layer)
        probe(warm, old if retained else new, 3, False, "agh")
        # Independent of the legacy 1s DDNS list. AGH can retain an answer
        # even though direct queries immediately see the changed record.
        tier = "child.tier.remote.example"
        assert probe(tier, old, 2, True, "upstream") == 2
        remote.records[tier, 1] = (0, 30, [new])
        probe(tier, old, 2, False, "agh")
        assert answers(backend, True, tier) == [(1, 2, ip_address(new).packed)]
        assert remote.questions.count((tier, 1)) == 2
        time.sleep(2.2)
        assert probe(tier, new, 2, False, "upstream") == 2
        print("PASS AGH holds per-suffix DDNS until expiry, backend bypasses", stacked, storage, flush=True)
        assert not local.questions
        # Exercise direct DoT separately so both SNI and relay checks are meaningful.
        assert answers(port, True, "cap.local.example") == [(1, 3, ip_address(local.ip).packed)]
        assert local.questions == [("cap.local.example", 1)]
    check_connections(local, remote, relay, True)
    print("PASS 3s response cap, 1s DDNS, zero TTL, A/AAAA after AGH expiry:", layer, "storage cap:", storage, flush=True)


def cache_checks(root, core, agh, openssl, *, stacked, schema=35):
    """Distinguish AGH hits, MosDNS hits, and upstream refreshes."""
    local_ctx, lca = make_identity(root, openssl, "local.test")
    remote_ctx, rca = make_identity(root, openssl)
    trusted = root / "bundle.pem"
    trusted.write_bytes(lca.read_bytes() + rca.read_bytes())
    name, v6 = "cached.remote.example", "2001:db8::11"
    with Upstream(local_ctx, "dot", "192.0.2.17") as local, \
            Upstream(remote_ctx, "doh", "198.51.100.29") as remote, \
            Relay(remote.addr) as relay, ExitStack() as clients:
        remote.records[name, 1] = (0, 2, [remote.ip])
        remote.records[name, 28] = (0, 60, [v6])
        ddns = "dynamic.remote.example"
        missing = "missing.remote.example"
        negative = [(missing, 3), ("empty.remote.example", 0), ("missing." + ddns, 3)]
        remote.records[ddns, 1] = (0, 60, [remote.ip])
        opts = dict(ddns_domains=[ddns], ddns_ttl=2, cache_entries=128 if stacked else 0)
        with start(root, core, trusted, local, remote, relay, True, "resolver.test", opts) as backend:
            port = clients.enter_context(frontend(root, agh, backend, cache=True, schema=schema))

            def check(tcp, kind, value, *, hit, ttl=60, owner=name, code=0):
                sent = udp_sent()
                result = answers(port, tcp, owner, kind, code)
                # AGH forwards via UDP only on a miss, including failed lookups.
                delta = udp_sent() - sent
                assert delta == (0 if tcp else 2) + (0 if hit else 2), (owner, kind, hit, delta)
                if value:
                    (row,) = result
                    assert row[0] == kind and 0 < row[1] <= ttl and row[2] == ip_address(value).packed, row
                else:
                    assert not result

            check(False, 1, remote.ip, hit=False, ttl=2)
            remote.records[name, 1] = (0, 2, ["198.51.100.30"])
            check(True, 1, remote.ip, hit=True, ttl=2)
            check(True, 28, v6, hit=False)
            check(False, 28, v6, hit=True)
            # Only the generated policy caps this 60s upstream TTL.
            check(False, 1, remote.ip, owner=ddns, hit=False, ttl=2)
            remote.records[ddns, 1] = (0, 60, ["198.51.100.31"])
            check(True, 1, remote.ip, owner=ddns, hit=True, ttl=2)
            for owner, code in negative:
                remote.records[owner, 28] = (code, 2, [])
                check(False, 28, None, owner=owner, hit=False, code=code)
                remote.records[owner, 28] = (0, 60, [v6])
                check(True, 28, None, owner=owner, hit=True, code=code)
            time.sleep(3)
            refreshed = []
            for owner, _ in negative:
                before = len(remote.questions)
                if stacked and owner == missing:
                    # AGH has expired the SOA, but MosDNS still has NXDOMAIN.
                    check(True, 28, None, owner=owner, hit=False, code=3)
                    assert len(remote.questions) == before
                else:
                    check(True, 28, v6, owner=owner, hit=False)
                    refreshed.append((owner, 28))
                    assert remote.questions[before:] == [(owner, 28)]
            if stacked:
                time.sleep(28)
                check(False, 28, v6, owner=missing, hit=False)
                refreshed.append((missing, 28))
            check(True, 1, "198.51.100.31", owner=ddns, hit=False, ttl=2)
            check(False, 1, "198.51.100.30", hit=False, ttl=2)
            assert answers(port, True, "healthy.local.example")[0][2] == ip_address(local.ip).packed
            relay.stop()
            check(True, 1, "198.51.100.30", hit=True, ttl=2)
            time.sleep(3)
            check(False, 1, None, hit=False, code=2)
            check(True, 28, v6, hit=True)
        # Backend has exited. A previously cached AAAA still works. New names fail.
        check(False, 28, v6, hit=True)
        missed = udp_counter("NoPorts")
        assert not answers(port, True, "cold.remote.example", rcode=2)
        assert udp_counter("NoPorts") - missed == 2
    check_connections(local, remote, relay, True)
    negatives = [(owner, 28) for owner, _ in negative]
    expected = [(name, 1), (name, 28), (ddns, 1)] + negatives + refreshed + [(ddns, 1), (name, 1)]
    assert remote.questions == expected, remote.questions
    assert local.questions == [("healthy.local.example", 1)]
    print("PASS", "AGH + MosDNS" if stacked else "AGH only",
          "A/AAAA isolation, DDNS, NXDOMAIN/NODATA expiry, proxy loss, backend outage", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--agh", type=Path)
    group.add_argument("--bundled-agh", action="store_true")
    for option in ("core", "openssl"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or not all(p.is_absolute() and p.is_file() for p in (args.core, args.agh or CLI, args.openssl)):
        parser.error("enable assertions and supply absolute paths to trusted binaries")
    require_isolated(parser)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        local_ptr_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        exercise(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        rollback(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        typed_filter_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        suffix_storage_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        suffix_response_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        group_cname_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        typed_retry_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        route_cache_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        local_soa_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        local_ns_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        zone_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        caa_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        mx_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        local_caa_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        local_binding_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        binding_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        ordered_reply_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        group_type_bypass_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        scoped_bypass_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        bypass_checks(Path(tmp), args.core, args.agh, args.openssl)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        response_cap_checks(Path(tmp), args.core, args.agh, args.openssl, stacked=True, storage=True)
    for stacked in (False, True):
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            response_cap_checks(Path(tmp), args.core, args.agh, args.openssl, stacked=stacked)
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            cache_checks(Path(tmp), args.core, args.agh, args.openssl, stacked=stacked)
