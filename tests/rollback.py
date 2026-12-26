"""Explicitly restart a trusted MosDNS core with two disposable Web drafts."""
import argparse
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

from advanced import answers, ready
from client_tls import listeners, quic_request, tls_request
from loopback import CLI, HOST, ROOT, expect_failure, question, running
from socks_fixture import Relay
from tls_upstream import Upstream, make_identity
from trusted import require_isolated, udp_sent

sys.path.insert(0, str(ROOT / "web"))
from server import Editor


def exercise(folder, core, openssl, doq, trusted):
    local_ctx, local_ca = make_identity(folder, openssl, "local.test")
    remote_ctx, remote_ca = make_identity(folder, openssl, "remote.test")
    # Listener and upstream trust are independent. The default is the negative control.
    with Upstream(local_ctx, "dot", "192.0.2.11") as local, \
            Upstream(remote_ctx, "doh", "192.0.2.12") as remote, Relay(remote.addr) as proxy:
        with listeners(folder, openssl) as tls, socket.socket() as tcp, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            if not doq:
                del tls["doq_port"]
            tcp.bind((HOST, 0))
            udp.bind(tcp.getsockname())
            port = tcp.getsockname()[1]
            data = json.loads((ROOT / "examples/policy.json").read_bytes())
            data.update(listen_port=port, client_tls=tls, query_log=True,
                        remote_path={"socks5": f"{HOST}:{proxy.addr[1]}"})
            for tag, service in (("local", local), ("remote", remote)):
                data[tag] = dict(server_name=tag + ".test", transport=service.transport,
                                 port=service.addr[1], dial_ip=HOST)
            source = folder / "source.json"
            original = json.dumps(data).encode()
            source.write_bytes(original)
            editor = Editor(source, CLI, folder / "drafts", None)
            versions = []
            for default, mode, ip in [("remote", "nxdomain", "192.0.2.7"), ("local", "refused", "192.0.2.8")]:
                saved = editor.request("/api/save", dict(revision=editor.revision, settings={
                    "default": default, "filter": dict(enabled=True, rules=["blocked.test"], response=mode),
                    "records": dict(hosts=[f"nas.home.arpa {ip}"], redirects=["alias.home.arpa nas.home.arpa"])
                }))
                draft = editor.workspace / saved["folder"]
                versions.append((draft / "policy.json", draft / "mosdns.json"))

        old, new = versions
        originals = {path: path.read_bytes() for pair in versions for path in pair}
        client = ssl.create_default_context(cafile=tls["cert"])
        env = dict(PATH=os.defpath, TMPDIR=str(folder), HOME=str(folder))
        if trusted:
            bundle, empty = folder / "roots.pem", folder / "empty"
            bundle.write_bytes(local_ca.read_bytes() + remote_ca.read_bytes())
            empty.mkdir()
            env.update(SSL_CERT_FILE=str(bundle), SSL_CERT_DIR=str(empty))
        for index, pair in enumerate((old, new, old)):
            if index == 2:
                # Never silently replace an old config or accept an override
                # that would bypass its selected SOCKS route.
                assert b"differs from policy" in expect_failure("check", old[0], new[1])
                assert b"differs from policy" in expect_failure("run", old[0], new[1], core)
                assert b"differs from policy" in expect_failure("check", *old, "--proxy", "off")
                key = Path(tls["key"])
                key.chmod(0o640)
                try:
                    assert b"client_tls.key" in expect_failure("check", *old)
                finally:
                    key.chmod(0o600)
            subprocess.run([CLI, "check", *pair], check=True, capture_output=True, timeout=4)
            old_active = pair == old
            ip = socket.inet_aton("192.0.2.7" if old_active else "192.0.2.8")
            code = 3 if old_active else 5
            # These are only predictions. The checks below independently
            # confirm actual replies and TLS connection attempts.
            def explain(name):
                value = subprocess.check_output([CLI, "explain", pair[0], name, "A"], timeout=4)
                assert name.encode() not in value and HOST.encode() not in value
                return json.loads(value)

            assert explain("blocked.test")["rcode"] == code
            alias = explain("alias.home.arpa")
            assert alias["route"] == "static" and alias["redirected"]
            expected = explain(f"probe-{index}-0.test")
            assert expected["mode"] == "offline" and expected["reason"] == "default"
            upstream, = expected["lookup"]["upstreams"]
            assert (upstream["path"], upstream["transport"]) == (
                ("socks5", "doh") if old_active else ("direct", "dot"))
            before = len(local.peers), len(remote.peers), len(proxy.targets)
            log_path = folder / f"core-{index}.log"
            with log_path.open("x+b") as log:
                with running(core, *pair, env, log) as proc:
                    ready(proc, port)
                    report = subprocess.check_output([CLI, "doctor", pair[0]], timeout=10)
                    assert json.loads(report)["ok"]
                    for stream in (False, True):
                        assert not answers(port, stream, "blocked.test", rcode=code)
                        alias = answers(port, stream, "alias.home.arpa")
                        assert [r[0] for r in alias] == [5, 1] and alias[1][2] == ip
                    request = b"\0\0" + question("nas.home.arpa")[2:]
                    for protocol in ["dot", "GET", "POST"] + (["doq"] if doq else []):
                        if protocol == "doq":
                            result = quic_request(openssl, tls, request)
                        else:
                            target = tls["dot_port" if protocol == "dot" else "doh_port"]
                            result = tls_request(client, target, protocol, request)
                        assert result[:2] == request[:2] and result[3] & 15 == 0 and result.endswith(ip)
                    assert (len(local.peers), len(remote.peers), len(proxy.targets)) == before
                    active, other = (remote, local) if old_active else (local, remote)
                    expected_queries = list(active.questions)
                    inactive_queries = list(other.questions)
                    sent = udp_sent() if trusted else None
                    for stream in (False, True):
                        name = f"probe-{index}-{int(stream)}.test"
                        rows = answers(port, stream, name, rcode=0 if trusted else 2)
                        if trusted:
                            assert len(rows) == 1 and rows[0][0] == 1
                            assert rows[0][2] == socket.inet_aton(active.ip)
                            expected_queries.append((name, 1))
                        else:
                            assert not rows
                    if trusted:
                        assert udp_sent() - sent == 2
                    assert active.questions == expected_queries and other.questions == inactive_queries
                    assert proc.poll() is None
                log.seek(0)
                messages = log.read()
                if not trusted:
                    # Darwin trust and Go's built-in verifier word untrusted roots differently.
                    for stream in (0, 1):
                        label = f'"qname": "probe-{index}-{stream}.test."'.encode()
                        assert any(label in line and b"x509:" in line and
                                   (b"unknown authority" in line or b"certificate is not trusted" in line)
                                   for line in messages.splitlines()), "missing upstream TLS rejection"
            aggregate = subprocess.check_output(
                [sys.executable, "-B", ROOT / "tools/query_metrics.py", log_path], timeout=5)
            stats = json.loads(aggregate)
            assert stats["blocked"] == 2 and stats["failed"] == (0 if trusted else 2), stats
            assert stats["total"] == 14 + int(doq), stats
            assert stats["rcode"]["NXDOMAIN" if old_active else "REFUSED"] == 2, stats
            assert all(term not in aggregate for term in (b".arpa", b".test", b"127.0.0.1", b"x509"))
            # A valid TLS connection can be reused within one core process.
            minimum = 1 if trusted else 2
            if old_active:
                assert len(local.peers) == before[0] and len(remote.peers) >= before[1] + minimum
                assert len(proxy.targets) >= before[2] + minimum
            else:
                assert len(local.peers) >= before[0] + minimum and len(remote.peers) == before[1]
                assert len(proxy.targets) == before[2]
            assert not local.errors and not remote.errors
            print("PASS", "A SOCKS5 -> DoH" if old_active else "B direct DoT",
                  "trusted upstream answers" if trusted else "upstream certificate rejection")
        assert source.read_bytes() == original and editor.revision == 2
        assert all(path.read_bytes() == value for path, value in originals.items())
        assert not proxy.errors and set(proxy.targets) == {remote.addr}
        assert sorted(proxy.peers) == sorted(remote.peers)
        for server, name in ((local, "local.test"), (remote, "remote.test")):
            assert len(server.snis) == len(server.peers)
            assert {sni for _, sni in server.snis} == {name}
    print("PASS A -> B -> A, mismatched pair, proxy override and unsafe key rejected")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--openssl", type=Path, required=True)
    parser.add_argument("--doq", action="store_true", help="also use OpenSSL s_client -quic")
    parser.add_argument("--trusted", action="store_true",
                        help="trust the two temporary upstream roots inside isolated Linux only")
    args = parser.parse_args()
    if args.trusted:
        require_isolated(parser)
    if not __debug__ or not all(p.is_absolute() and p.is_file() for p in (args.core, args.openssl)):
        parser.error("enable assertions and supply absolute paths to trusted binaries")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as temp:
        exercise(Path(temp), args.core, args.openssl, args.doq, args.trusted)
