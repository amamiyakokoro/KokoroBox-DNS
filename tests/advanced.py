"""Run the verified policy, then exercise response policies with in-core test data."""
import argparse
from ipaddress import ip_address
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

from loopback import CLI, HOST, ROOT, managed, query, question, running


def ready(proc, port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        assert proc.poll() is None, "core exited before readiness"
        try:
            assert query(port, True, "localhost").endswith(socket.inet_aton(HOST))
            return
        except ConnectionRefusedError:
            time.sleep(.05)
    raise AssertionError("no loopback listener")


def answers(port, tcp, name, kind=1, rcode=0, *, txid=1234):
    wire = query(port, tcp, name, kind, txid=txid)
    assert wire[3] & 15 == rcode, (name, kind, wire)
    pos = len(question(name, kind))
    result = []
    for _ in range(int.from_bytes(wire[6:8], "big")):
        # Skip owner labels (possibly terminated by a compression pointer).
        while 0 < wire[pos] <= 63:
            pos += wire[pos] + 1
        pos += 2 if wire[pos] & 192 == 192 else 1
        typ, cls, ttl, size = struct.unpack_from("!HHIH", wire, pos)
        pos += 10
        assert cls == 1
        result.append((typ, ttl, wire[pos:pos + size]))
        pos += size
    return result


def check_records(port, policy):
    report = json.loads(subprocess.check_output([CLI, "doctor", policy], timeout=10))
    assert report["ok"] and report["listen"] == f"{HOST}:{port}"
    assert {(r["transport"], r["qtype"], r["answer"]) for r in report["checks"]} == {
        (t, k, ip) for t in ["udp", "tcp"] for k, ip in [("A", HOST), ("AAAA", "::1")]}
    for tcp in [False, True]:
        for kind, ip in [(1, "192.0.2.5"), (28, "2001:db8::5")]:
            addr = ip_address(ip)
            assert answers(port, tcp, "NAS.home.arpa", kind)[0][2] == addr.packed
            alias = answers(port, tcp, "files.home.arpa", kind)
            assert [r[0] for r in alias] == [5, kind] and alias[1][2] == addr.packed, alias
            ptr = answers(port, tcp, addr.reverse_pointer, 12)
            assert ptr == [(12, 60, b"\x03nas\x04home\x04arpa\0")], ptr
        # Explicit owner for an address shared by multiple forward names.
        ptr = answers(port, tcp, "6.2.0.192.in-addr.arpa", 12)
        assert ptr == [(12, 60, b"\x07primary\x06office\x07example\0")], ptr
        assert answers(port, tcp, "printer.office.example")[0][2] == socket.inet_aton("192.0.2.6")
        for kind in [28, 65]:
            assert not answers(port, tcp, "printer.office.example", kind)
        for name, kind in [("x.nas.home.arpa", 1), ("other.office.example", 28),
                           ("7.2.0.192.in-addr.arpa", 12), ("host.local", 1)]:
            assert not answers(port, tcp, name, kind, 5)
        for name in ["alias.example", "blocked.example"]:
            assert not any(typ in (1, 28) for typ, _, _ in answers(port, tcp, name, 1, 3))
    print("PASS: doctor, hosts, aliases, private zones, IPv4/IPv6 PTR from hosts, explicit override, filters (UDP/TCP)")


def synthetic(config):
    # Replace only forward plugins in a disposable copy. No TLS option or
    # verification bypass is exposed by the policy compiler or its run path.
    local = {
        "good.gray.example": "192.0.2.8", "v6.gray.example": "2001:db8::8",
        "foreign.gray.example": "198.51.100.1", "prefer.gray.example": "192.0.2.150",
        "mixed.gray.example": "192.0.2.8 198.51.100.1", "deny.gray.example": "192.0.2.40",
        "blocked.local.example": "192.0.2.8 203.0.113.9", "ok.local.example": "192.0.2.8",
        "bad.gray.example": "198.51.100.2",
        "mixed6.gray.example": "2001:db8::1 2001:db8:1::1",
    }
    remote = {n + ".gray.example": "198.51.100.20"
              for n in ("foreign", "prefer", "mixed", "deny", "missing")}
    remote.update({"mixed6.gray.example": "2001:db8:2::1", "short.dyn.example": "198.51.100.23",
                   "bad.gray.example": "203.0.113.9", "blocked.remote.example": "2001:db8:ffff::1",
                   "cache.example": "198.51.100.21", "sub.dyn.example": "198.51.100.22"})
    plugins = []
    for plugin in config["plugins"]:
        if plugin["type"] != "forward":
            plugins.append(plugin)
            continue
        route = plugin["tag"].removesuffix("_tls")
        rows = {"local": local, "remote": remote}[route]
        tag = f"{route}_answers"
        entries = [f"full:{name} {ip}" for name, ip in rows.items()]
        plugins.append(dict(tag=tag, type="hosts", args=dict(entries=entries)))
        plugins.append(dict(tag=plugin["tag"], type="sequence", args=[
            {"exec": f"query_summary fixture_{route}"}, {"exec": "$" + tag},
            {"matches": ["!has_resp"], "exec": "reject 3"}, {"exec": "ttl 120"},
            {"matches": ["qname full:short.dyn.example"], "exec": "ttl 5"}]))
    return {"plugins": plugins}


def check_routes(port):
    for tcp in [False, True]:
        # The CNAME wrapping the alias must not pollute the target's cache.
        alias = answers(port, tcp, "shortcut.example")
        assert [row[0] for row in alias] == [5, 1]
        for name, ip in [("good.gray.example", "192.0.2.8"), ("v6.gray.example", "2001:db8::8"),
                         ("ok.local.example", "192.0.2.8"), ("cache.example", "198.51.100.21"),
                         ("sub.dyn.example", "198.51.100.22")]:
            kind = 28 if ":" in ip else 1
            rows = answers(port, tcp, name, kind)
            assert len(rows) == 1 and rows[0][2] == ip_address(ip).packed, (name, rows)
            ttl = rows[0][1]
            assert (ttl == 20 if name == "sub.dyn.example" else 100 < ttl <= 120), (name, ttl)
        assert answers(port, tcp, "short.dyn.example")[0][1] == 5
        rows = answers(port, tcp, "mixed6.gray.example", 28)
        assert len(rows) == 1 and rows[0][2] == ip_address("2001:db8:2::1").packed, rows
        for sub in ["mixed", "foreign", "prefer", "deny", "missing"]:
            name = f"{sub}.gray.example"
            rows = answers(port, tcp, name)
            assert len(rows) == 1 and rows[0][2] == ip_address("198.51.100.20").packed, (name, rows)
        for name, kind in [("blocked.local.example", 1), ("blocked.remote.example", 28),
                           ("bad.gray.example", 1)]:
            assert not answers(port, tcp, name, kind, 2)
        # The synthetic NXDOMAIN is negative-cached across transports.
        assert not answers(port, tcp, "txt.gray.example", 16, 3)


def check_calls(log):
    def count(route, name):
        return sum(f"fixture_{route}" in line and name in line for line in log.splitlines())
    for name, local, remote in [
        ("good.gray.example", 1, 0), ("v6.gray.example", 1, 0), ("mixed.gray.example", 1, 1),
        ("mixed6.gray.example", 1, 1), ("short.dyn.example", 0, 2),
        ("txt.gray.example", 0, 1), ("cache.example", 0, 1), ("sub.dyn.example", 0, 2),
        ("blocked.local.example", 2, 0), ("blocked.remote.example", 0, 2), ("bad.gray.example", 2, 2)
    ]:
        hits = count("local", name), count("remote", name)
        assert hits == (local, remote), (name, hits, (local, remote))
    print("PASS: in-core fixtures for gray routes, IP rejection, cache and DDNS (no upstream TLS)")


def exercise(folder, core, local, remote):
    data = json.loads((ROOT / "examples/advanced.json").read_text())
    data["remote_path"] = "direct"
    data["query_log"] = True
    # Derive both NAS addresses. Keep the shared printer IP deterministic.
    data["records"]["ptr_from_hosts"] = True
    data["records"]["hosts"].append("second.office.example 192.0.2.6")
    data["records"]["ptr"] = ["192.0.2.6 primary.office.example"]
    data["records"]["redirects"].append("shortcut.example cache.example")
    data["filter"] = dict(enabled=True, rules=["blocked.example", "target.example", "host.local"])
    data["records"]["redirects"] += ["alias.example target.example", "blocked.example nas.home.arpa"]
    for route, s in [("local", local), ("remote", remote)]:
        s.bind((HOST, 0))
        data[route] = dict(transport="dot", server_name="resolver.test", dial_ip=HOST,
                           port=s.getsockname()[1])
    policy, config = folder / "policy.json", folder / "config.json"
    fixture = folder / "fixture.json"
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind((HOST, 0))
        data["listen_port"] = port = tcp.getsockname()[1]
        udp.bind((HOST, port))
        policy.write_text(json.dumps(data))
        subprocess.run([CLI, "render", policy, config], check=True)
        subprocess.run([CLI, "check", policy, config], check=True)
        fixture.write_text(json.dumps(synthetic(json.loads(config.read_text()))))

    for mock in [False, True]:
        with tempfile.TemporaryFile(dir=folder) as log:
            env = dict(os.environ)
            service = (managed([core, "start", "-c", fixture], folder, env, log)
                       if mock else running(core, policy, config, env, log))
            try:
                with service as proc:
                    ready(proc, port)
                    if mock:
                        check_routes(port)
                    else:
                        check_records(port, policy)
                    assert proc.poll() is None
                log.seek(0)
                if mock:
                    check_calls(log.read().decode())
                else:
                    sys.path.insert(0, str(ROOT / "web"))
                    from server import summarize
                    report = summarize(log.read())
                    assert report["blocked"] == 4 and dict(report["top"]) == {
                        "alias.example.": 2, "blocked.example.": 2}, report["top"]
            except Exception:
                log.seek(0)
                print(log.read().decode()[-2500:])
                raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or not args.core.is_absolute():
        parser.error("enable assertions and supply an absolute path to a verified core")
    with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
        with socket.socket() as local, socket.socket() as remote:
            exercise(Path(tmp), args.core, local, remote)
