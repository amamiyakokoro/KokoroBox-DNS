"""Explicitly supplied MosDNS, ephemeral SOCKS5 relay and DoT on loopback."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

from loopback import CLI, HOST, ROOT, dot_server, expect_failure, local_tls, query, running
from socks_fixture import Relay


def test(folder, core, openssl, local, remote, proxy):
    ctx, _ = local_tls(openssl, folder)
    seen = []
    ctx.sni_callback = lambda conn, name, _: seen.append((conn.getsockname(), conn.getpeername(), name))
    for s in (local, remote):
        threading.Thread(target=dot_server, args=(s, ctx, "192.0.2.1"), daemon=True).start()

    data = json.loads((ROOT / "examples/policy.json").read_text())
    data["remote_path"] = "direct"
    for tag, s in [("local", local), ("remote", remote)]:
        data[tag] = dict(transport="dot", server_name="resolver.test", dial_ip=HOST,
                         port=s.getsockname()[1])
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind((HOST, 0))
        udp.bind(tcp.getsockname())
        port = data["listen_port"] = tcp.getsockname()[1]
    policy, config = folder / "policy.json", folder / "core.json"
    policy.write_text(json.dumps(data))
    endpoint = f"{HOST}:{proxy.addr[1]}"
    public = json.dumps(dict(limited=True, service=dict(running=True), proxy=dict(
        port=proxy.addr[1], listening=True, authenticated=False))).encode()
    subprocess.run([CLI, "render", policy, config, "--proxy", "on"], input=public, check=True)
    subprocess.run([CLI, "check", policy, config, "--proxy", endpoint], check=True)
    expect_failure("check", policy, config, "--proxy", "off")
    for invalid in [f"{HOST}:{port}", f"{HOST}:{local.getsockname()[1]}",
                    f"{HOST}:{remote.getsockname()[1]}", "192.0.2.1:7890"]:
        expect_failure("check", policy, "--proxy", invalid)
    auth = public.replace(b"false", b"true")
    assert subprocess.run([CLI, "check", policy, "--proxy", "on"], input=auth,
                          capture_output=True).returncode != 0

    env = dict(os.environ)
    env.pop("SSL_CERT_FILE", None)
    def ready(proc):
        for _ in range(100):
            assert proc.poll() is None
            try:
                assert query(port, True, "host.local")[3] & 15 == 5
                return
            except ConnectionRefusedError:
                time.sleep(.04)
        raise TimeoutError("core not ready")

    with tempfile.TemporaryFile(dir=folder) as log:
        with running(core, policy, config, env, log, ("--proxy", "on"), public) as proc:
            ready(proc)
            assert query(port, False, "remote.example")[3] & 15 == 2
            assert proxy.targets == [remote.getsockname()] and len(proxy.peers) == 1
            assert seen == [(remote.getsockname(), proxy.peers[0], "resolver.test")], seen
            assert query(port, True, "local.example")[3] & 15 == 2
            assert len(seen) == 2 and seen[-1][0] == local.getsockname()
            proxy.stop()
            assert not proxy.errors, proxy.errors
            for tcp in (False, True):
                assert query(port, tcp, "other.test")[3] & 15 == 2
            assert len(seen) == 2, "unexpected direct TLS after proxy outage"
            assert query(port, True, "localhost").endswith(socket.inet_aton(HOST))
        log.seek(0)
        messages = log.read()
        assert b"unknown authority" in messages and b"connection refused" in messages, messages
        print("PASS: CLI status fixture -> real SOCKS5 CONNECT -> local DoT, untrusted CA rejected")
        print("PASS: local route separate, offline proxy SERVFAIL on UDP/TCP, no direct TLS observed")

    data["remote_path"] = {"socks5": endpoint}
    policy.write_text(json.dumps(data))
    direct = folder / "direct.json"
    subprocess.run([CLI, "render", policy, direct, "--proxy", "off"], check=True)
    assert b"socks5" not in direct.read_bytes() and direct.read_bytes().count(b"tls://") == 2
    with tempfile.TemporaryFile(dir=folder) as log:
        with running(core, policy, direct, env, log, ("--proxy", "off")) as proc:
            ready(proc)
            assert query(port, True, "remote.example")[3] & 15 == 2
            assert len(seen) == 3 and seen[-1][0] == remote.getsockname()
    print("PASS: explicit off restored direct DoT only")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True, type=Path)
    parser.add_argument("--openssl", required=True, type=Path)
    a = parser.parse_args()
    if not __debug__ or not all(p.is_absolute() for p in (a.core, a.openssl)):
        parser.error("use absolute trusted paths and enable assertions")
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        with socket.socket() as local, socket.socket() as remote:
            for listener in (local, remote):
                listener.bind((HOST, 0))
                listener.listen()
            with Relay(remote.getsockname()) as proxy:
                test(Path(tmp), a.core, a.openssl, local, remote, proxy)
