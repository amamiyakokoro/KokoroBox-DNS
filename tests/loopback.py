"""Isolated launch test. Real MosDNS and a test CA require explicit opt-in."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager, ExitStack

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "target/debug/kokorobox-dns"
HOST = "127.0.0.1"


def frame(data):
    return struct.pack("!H", len(data)) + data


def read_frame(conn):
    def take(n):
        data = b""
        while len(data) < n:
            chunk = conn.recv(n - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data

    return take(int.from_bytes(take(2), "big"))


def reply(request, ip):
    # The fixture accepts only the simple uncompressed questions sent below.
    end = request.index(b"\0", 12) + 5
    header = request[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 30, 4) + socket.inet_aton(ip)
    return header + request[12:end] + answer


def question(name, qtype=1, *, txid=1234):
    labels = b"".join(bytes([len(s)]) + s.encode("ascii") for s in name.split("."))
    return struct.pack("!6H", txid, 256, 1, 0, 0, 0) + labels + struct.pack("!BHH", 0, qtype, 1)


def query(port, tcp, name, qtype=1, *, txid=1234):
    data = question(name, qtype, txid=txid)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(7)
        s.connect((HOST, port))
        if tcp:
            s.sendall(frame(data))
            answer = read_frame(s)
        else:
            s.send(data)
            answer = s.recv(4096)
    assert answer[:2] == data[:2] and answer[2] & 128
    return answer


def dot_server(listener, ctx, ip):
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        with conn:
            try:
                conn.settimeout(4)
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    while True:
                        tls.sendall(frame(reply(read_frame(tls), ip)))
            except (EOFError, OSError):
                pass


def local_tls(openssl, folder, name="resolver.test"):
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", f"/CN={name}", "-addext", f"subjectAltName=DNS:{name}",
                    "-keyout", key, "-out", cert], check=True, cwd=folder,
                   stderr=subprocess.PIPE)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx, str(cert)


def core_args(core):
    # The release rehearsal must exercise default resolution from a different cwd.
    return [] if core == CLI.parent / "cores/mosdns" else [core]


def running(core, policy, config, env, log=None, flags=(), status=None):
    return managed([CLI, "run", policy, config, *core_args(core), *flags], config.parent, env, log, status)


@contextmanager
def managed(command, folder, env, log, status=None):
    proc = subprocess.Popen(command, cwd=folder, env=env,
                            stdin=subprocess.PIPE if status else subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        if status:
            proc.stdin.write(status)
            proc.stdin.close()
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def expect_failure(*args):
    r = subprocess.run([CLI, *args], capture_output=True, timeout=3)
    assert r.returncode != 0 and r.stderr, args
    return r.stderr


def probe_fixture(cert, listener, ip):
    # Independent positive control for the DoT server, not a MosDNS answer.
    ctx = ssl.create_default_context(cafile=cert)
    with socket.socket() as conn:
        conn.settimeout(3)
        conn.connect(listener.getsockname())
        with ctx.wrap_socket(conn, server_hostname="resolver.test") as tls:
            request = question("control.test")
            tls.sendall(frame(request))
            assert read_frame(tls) == reply(request, ip)


def check_local_answers(send, attempts):
    before = len(attempts)
    for domain, kind, ip, family in [("localhost", 1, HOST, socket.AF_INET),
                                     ("test.localhost", 28, "::1", socket.AF_INET6)]:
        answer = send(domain, kind)
        assert answer[2] & 128 and answer[3] & 15 == 0 and answer[6:8] == b"\0\1"
        assert answer.endswith(socket.inet_pton(family, ip)), (domain, answer)
    assert len(attempts) == before, "localhost query escaped to an upstream"


def check_filter(port, attempts):
    for tcp in [False, True]:
        before = len(attempts)
        for name, kind in [("ads.example", 1), ("cdn.ads.example", 28),
                           ("metrics.example", 65), ("pixel.example", 1)]:
            assert query(port, tcp, name, kind)[3] & 15 == 3, name
        assert len(attempts) == before, "blocked name reached upstream"
        for name in ["allowed.ads.example", "sub.allowed.ads.example",
                     "notads.example", "a.pixel.example", "a.metrics.example"]:
            before = len(attempts)
            assert query(port, tcp, name)[3] & 15 == 2, name
            assert set(attempts[before:]) == {(2, "resolver.test")}, name


def check_untrusted(port, attempts, default):
    # Each refused TLS session must reach just the selected listener. RCODE
    # alone could also be caused by an unrelated failure before dialing.
    other = 1 if default == "local" else 2
    for tcp in [False, True]:
        check_local_answers(lambda name, kind: query(port, tcp, name, kind), attempts)
        for name, last in [("local.example", 1), ("a.local.example", 1),
                           ("remote.example", 2), ("a.remote.example", 2),
                           ("other.test", other), ("notlocal.example", other)]:
            before = len(attempts)
            answer = query(port, tcp, name)
            assert answer[3] & 15 == 2 and answer[6:8] == b"\0\0", name
            seen = attempts[before:]
            assert seen and set(seen) == {(last, "resolver.test")}, (name, seen)
        before = len(attempts)
        for name, kind in [("1.0.0.127.in-addr.arpa", 12), ("host.local", 1)]:
            assert query(port, tcp, name, kind)[3] & 15 == 5
        assert len(attempts) == before, "refused query reached an upstream"
        print(f"PASS: default={default} {'TCP' if tcp else 'UDP'}: 2 local A/AAAA, 6 routed SERVFAIL, 2 REFUSED")


def mock_rollback(folder, mock, policy, config, env, port, ready):
    """Explicit A -> B -> A restart. The mock never interprets the filter."""
    sys.path.insert(0, str(ROOT / "web"))
    from server import Editor
    drafts = folder / "drafts"
    editor = Editor(policy, CLI, drafts, None)
    original = (policy.read_bytes(), config.read_bytes())

    def launch(pair, expected):
        subprocess.run([CLI, "check", *pair], check=True, timeout=3, capture_output=True)
        with tempfile.TemporaryFile(dir=folder) as log:
            with running(mock, *pair, env, log) as proc:
                ready(proc)
                for tcp in (False, True):
                    assert query(port, tcp, "rollback.test").endswith(socket.inet_aton("192.0.2.99"))
                assert proc.poll() is None
            log.seek(0)
            assert log.read().strip() == b"mock loaded " + hashlib.sha256(expected).hexdigest().encode()

    versions = []
    for revision, action in enumerate(("nxdomain", "refused")):
        result = editor.request("/api/save", {"revision": revision, "settings": {
            "filter": {"enabled": True, "rules": ["blocked.example"], "response": action}}})
        path = drafts / result["folder"]
        pair = path / "policy.json", path / "mosdns.json"
        versions.append((pair, pair[1].read_bytes()))
    (old, old_bytes), (new, new_bytes) = versions
    assert old_bytes != new_bytes
    launch(old, old_bytes)
    launch(new, new_bytes)
    # Block an accidental mix of versions before replacing the launcher.
    assert b"differs from policy" in expect_failure("check", old[0], new[1])
    assert b"differs from policy" in expect_failure("run", old[0], new[1], mock)
    launch(old, old_bytes)
    assert original == (policy.read_bytes(), config.read_bytes())
    assert editor.revision == 2 and editor.policy["filter"]["response"] == "refused"
    assert old[1].read_bytes() == old_bytes and new[1].read_bytes() == new_bytes
    print("PASS: mock draft A -> B -> A, mismatched pair rejected, UDP/TCP after each restart")


def exercise(folder, args, local, remote):
    mock = ROOT / "tests/mock_core.py"
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    policy, config = folder / "policy.json", folder / "config.json"
    data = json.loads((ROOT / "examples/policy.json").read_text())
    data["remote_path"] = "direct"
    if args.untrusted_ca:
        data["filter"] = dict(enabled=True, rules=(ROOT / "examples/filters.txt").read_text().splitlines())
        data["query_log"] = True
    # Reserve both upstream addresses even for the mock. No public endpoints.
    for route, listener in [("local", local), ("remote", remote)]:
        listener.bind((HOST, 0))
        listener.listen()
        data[route] = dict(transport="dot", dial_ip=HOST, server_name="resolver.test",
                           port=listener.getsockname()[1])
    if args.core:
        ctx, cert = local_tls(args.openssl, folder)
        attempts = []
        routes = {local.getsockname(): 1, remote.getsockname(): 2}

        def record_sni(conn, name, _ctx):
            attempts.append((routes[conn.getsockname()], name))

        ctx.sni_callback = record_sni
        if args.untrusted_ca:
            env.pop("SSL_CERT_FILE", None)
        else:
            env["SSL_CERT_FILE"] = cert
        for listener, ip in [(local, "192.0.2.1"), (remote, "192.0.2.2")]:
            threading.Thread(target=dot_server, args=(listener, ctx, ip), daemon=True).start()
            probe_fixture(cert, listener, ip)
        print("PASS: Python client verified both DoT fixtures (independent of MosDNS)")

    with ExitStack() as stack:
        tcp = stack.enter_context(socket.socket())
        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        tcp.bind((HOST, 0))
        port = tcp.getsockname()[1]
        udp.bind((HOST, port))
        data["listen_port"] = port
        if args.client_tls:
            from client_tls import listeners, exercise_clients
            tls = stack.enter_context(listeners(folder, args.openssl))
            data["client_tls"] = tls
        policy.write_text(json.dumps(data))
        if args.client_tls:
            key = Path(tls["key"])
            key.chmod(0o644)
            expect_failure("check", policy)
            key.chmod(0o600)
        subprocess.run([CLI, "check", policy], check=True)
        subprocess.run([CLI, "render", policy, config], check=True)
        assert config.stat().st_mode & 0o077 == 0
        original = config.read_bytes()
        expect_failure("render", policy, config)
        assert config.read_bytes() == original
        expect_failure("run", policy, config, "mosdns")
        config.write_bytes(original + b" ")
        expect_failure("check", policy, config)
        assert b"differs from policy" in expect_failure("run", policy, config, mock)
        config.write_bytes(original)
        config.chmod(0o620)
        expect_failure("check", policy, config)
        config.chmod(0o600)
        link = folder / "link.json"
        link.symlink_to(config)
        expect_failure("check", policy, link)
        subprocess.run([CLI, "check", policy, config], check=True)
        bad = folder / "bad.json"
        bad.write_text('{"default":"local"}')
        expect_failure("render", bad, folder / "unused.json")
        assert not (folder / "unused.json").exists()

    def ready(proc):
        deadline = time.monotonic() + 5
        while True:
            assert proc.poll() is None, "core exited before readiness"
            try:
                # Readiness must not depend on trust at an upstream.
                response = query(port, True, "1.0.0.127.in-addr.arpa", 12)
                assert response[3] & 15 == (5 if args.core else 0)
                return
            except ConnectionRefusedError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

    if args.untrusted_ca:
        for default in ["remote", "local"]:
            if default != data["default"]:
                data["default"] = default
                policy.write_text(json.dumps(data))
                config = folder / "local-default.json"
                subprocess.run([CLI, "render", policy, config], check=True)
            with tempfile.TemporaryFile(dir=folder) as log:
                with running(args.core, policy, config, env, log) as proc:
                    ready(proc)
                    check_untrusted(port, attempts, default)
                    if default == "remote":
                        check_filter(port, attempts)
                    if args.client_tls and default == "remote":
                        exercise_clients(args.openssl, tls, True, attempts)
                    if default == "remote":
                        sys.path.insert(0, str(ROOT / "web"))
                        from server import Editor, summarize
                        # Saving a disabled draft must leave live rules and files untouched.
                        editor = Editor(policy, CLI, folder / "drafts", None)
                        initial = (policy.read_bytes(), config.read_bytes())
                        editor.request("/api/save", {"revision": 0, "settings": {
                            "filter": {"enabled": False, "rules": []}}})
                        assert initial == (policy.read_bytes(), config.read_bytes())
                        assert query(port, True, "ads.example")[3] & 15 == 3
                    assert proc.poll() is None
                log.seek(0)
                messages = log.read()
                assert b"certificate signed by unknown authority" in messages, messages
                if default == "remote":
                    stats = summarize(messages)
                    assert stats["blocked"] == (13 if args.client_tls else 9), stats["blocked"]
                    assert stats["total"] == (64 if args.client_tls else 40), stats["total"]
                    print("PASS: live filter unaffected by draft, summaries", stats["total"], stats["blocked"])
        # Gray re-evaluation is based on answers only. An untrusted local
        # connection must terminate without retrying the other resolver.
        data["resolution"] = {"gray_domains": ["gray.example"], "local_ips": ["192.0.2.0/24"],
                              "deny_ips": ["203.0.113.0/24"], "cache_entries": 128}
        policy.write_text(json.dumps(data))
        config = folder / "gray.json"
        subprocess.run([CLI, "render", policy, config], check=True)
        with tempfile.TemporaryFile(dir=folder) as log:
            with running(args.core, policy, config, env, log) as proc:
                ready(proc)
                for tcp in (False, True):
                    for kind, route in [(1, 1), (28, 1), (16, 2)]:
                        before = len(attempts)
                        answer = query(port, tcp, "gray.example", kind)
                        assert answer[3] & 15 == 2 and answer[6:8] == bytes(2)
                        assert set(attempts[before:]) == {(route, "resolver.test")}, attempts[before:]
            log.seek(0)
            assert b"certificate signed by unknown authority" in log.read()
        print("PASS: untrusted gray A/AAAA stopped locally; TXT only went to remote")
        print("PASS: real MosDNS rejected untrusted CA. Trusted DoT answers NOT tested.")
        return

    with running(args.core or mock, policy, config, env) as proc:
        ready(proc)
        if not args.core:
            # A responsive port with the wrong A record is not healthy.
            assert b"invalid reply" in expect_failure("doctor", policy)
            assert b"kokorobox-dns doctor" in expect_failure("doctor", policy, "--proxy", "off")
        if args.client_tls:
            exercise_clients(args.openssl, tls, False, attempts)
        for tcp in [False, True]:
            if args.core:
                check_local_answers(lambda name, kind: query(port, tcp, name, kind), attempts)
            for name, last in [("a.local.example", 1), ("remote.example", 2),
                               ("other.test", 2), ("notlocal.example", 2)]:
                result = query(port, tcp, name)
                expected = f"192.0.2.{last if args.core else 99}"
                assert result[3] & 15 == 0 and result.endswith(socket.inet_aton(expected)), (
                    name, "unexpected DNS answer", result[3] & 15,
                    "check upstream trust; macOS Go does not use SSL_CERT_FILE"
                )
            if args.core:
                assert query(port, tcp, "1.0.0.127.in-addr.arpa", 12)[3] & 15 == 5
        assert proc.poll() is None
    if args.core:
        # A bad certificate name on the remote route must not receive the
        # successful answer available from the default (local) resolver.
        data["default"] = "local"
        data["remote"]["server_name"] = "wrong.test"
        policy.write_text(json.dumps(data))
        config = folder / "mismatch.json"
        subprocess.run([CLI, "render", policy, config], check=True)
        with running(args.core, policy, config, env) as proc:
            ready(proc)
            assert query(port, True, "local.example").endswith(socket.inet_aton("192.0.2.1"))
            for tcp in [False, True]:
                assert query(port, tcp, "remote.example")[3] & 15 == 2
    else:
        mock_rollback(folder, mock, policy, config, env, port, ready)
    print("PASS: real MosDNS + loopback DoT" if args.core else
          "PASS: mock launch and UDP/TCP only. Real MosDNS and TLS NOT tested.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path)
    parser.add_argument("--openssl", type=Path)
    parser.add_argument("--untrusted-ca", action="store_true",
                        help="test TLS rejection and SNI routing separately from trusted answers")
    parser.add_argument("--client-tls", action="store_true",
                        help="add local DoT, DoH and DoQ (OpenSSL s_client -quic required)")
    args = parser.parse_args()
    if args.client_tls and not args.core:
        parser.error("--client-tls requires a real core")
    if args.untrusted_ca and not args.core:
        parser.error("--untrusted-ca requires a real core")
    if bool(args.core) != bool(args.openssl) or any(
        p and not p.is_absolute() for p in (args.core, args.openssl)
    ):
        parser.error("real test requires absolute paths for both --core and --openssl")
    if not __debug__:
        parser.error("do not disable assertions")
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as folder:
        with socket.socket() as local, socket.socket() as remote:
            exercise(Path(folder), args, local, remote)
