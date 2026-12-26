"""Check the packaged service command sequence without starting systemd."""
import argparse
import configparser
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile

from advanced import answers
from loopback import CLI, HOST, ROOT, managed
from trusted import require_isolated

UNIT = ROOT / "packaging/systemd/kokorobox-dns@.service"
BIN = "/usr/local/bin/kokorobox-dns"
CORE = "/usr/local/bin/mosdns"


def read_unit():
    unit = configparser.ConfigParser(interpolation=None, strict=True)
    unit.optionxform = str
    with UNIT.open() as stream:
        unit.read_file(stream)
    service = unit["Service"]
    assert service["UMask"] == "0077" and service["StandardInput"] == "null"
    assert service["TimeoutStartSec"] == "20" and service["TimeoutStopSec"] == "10"
    assert service["User"] == service["Group"] == "kokorobox-dns"
    assert service["WorkingDirectory"] == "/etc/kokorobox-dns/%i"
    assert service["NoNewPrivileges"] == "yes" and service["CapabilityBoundingSet"] == ""
    assert service["ProtectSystem"] == "strict" and service["ProtectHome"] == "yes"
    assert service["StandardOutput"] == service["StandardError"] == "null"
    assert service["Restart"] == "on-failure" and unit["Unit"]["StartLimitBurst"] == "3"
    assert {k for k in service if k.startswith("Exec")} == {"ExecStartPre", "ExecStart", "ExecStartPost"}
    # Allow only these literal arguments, with no shell or proxy overrides.
    pair = ["policy.json", "mosdns.json"]
    commands = [service[key].split() for key in ("ExecStartPre", "ExecStart", "ExecStartPost")]
    assert service["StateDirectory"] == "kokorobox-dns-%i" and service["StateDirectoryMode"] == "0700"
    assert commands == [[BIN, "check", *pair], [BIN, "run", *pair, CORE, "--web-dir", "/var/lib/kokorobox-dns-%i"],
                        [BIN, "doctor", pair[0], "--wait", "8"]]
    return commands


def exercise(folder, commands, core):
    # Substitute the verified test paths and private state directory. Profile inputs remain
    # relative to the per-version working directory throughout the rehearsal.
    from tls_draft import api

    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    pre, run, post = [[{BIN: CLI, CORE: core}.get(word, word) for word in cmd] for cmd in commands]

    def state_dir(work):
        return folder / ("state-" + work.name)

    def command(work):
        return [state_dir(work) if arg == "/var/lib/kokorobox-dns-%i" else arg for arg in run]

    env = dict(PATH=os.defpath, HOME=str(folder), TMPDIR=str(folder))
    policy = json.loads((ROOT / "examples/policy.json").read_bytes())
    with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        tcp.bind((HOST, 0))
        udp.bind(tcp.getsockname())
        policy["listen_port"] = port = tcp.getsockname()[1]
        policy["remote_path"] = "direct"
        for route in ("local", "remote"):
            policy[route].update(dial_ip=HOST, port=10443 if port != 10443 else 11443)
        profiles = [(folder / "a", "192.0.2.11"), (folder / "b", "192.0.2.12")]
        for work, ip in profiles:
            work.mkdir(mode=0o700)
            policy["records"] = {"hosts": [f"nas.home.arpa {ip}"]}
            (work / "policy.json").write_text(json.dumps(policy))
            subprocess.run([CLI, "render", "policy.json", "mosdns.json"], cwd=work,
                           env=env, check=True, timeout=5)

            state_dir(work).mkdir(mode=0o700)
            for path in work.iterdir():
                path.chmod(0o400)

    def contents(work):
        return {p.name: p.read_bytes() for p in work.iterdir()}

    def launch(work, expected, *, save=False, restored=False):
        original = contents(work)
        state = state_dir(work)
        session = state / "session.json"
        assert not session.exists()
        assert len(list(state.glob("draft-*"))) == int(restored)
        work.chmod(0o500)
        try:
            assert not os.access(work, os.W_OK), "run as an unprivileged user"
            subprocess.run(pre, cwd=work, env=env, check=True, timeout=5, capture_output=True)
            check_run(work, expected, session, original, save)
        finally:
            work.chmod(0o700)
        assert not session.exists() and contents(work) == original
        assert len(list(state.glob("draft-*"))) == int(save or restored)
        print("PASS profile", work.name, "read-only pair, private Web state, readiness and UDP/TCP", flush=True)

    def check_run(work, expected, session, original, save):
        with managed(command(work), work, env, subprocess.DEVNULL) as proc:
            ready = subprocess.check_output(post, cwd=work, env=env, timeout=12)
            assert json.loads(ready)["ok"] and proc.poll() is None
            assert session.stat().st_mode & 0o777 == 0o600
            status = json.loads(subprocess.check_output([CLI, "status", session], env=env, timeout=6))
            assert not status["pending"] and status["active"]["listen_port"] == port
            assert status["active"]["config_sha256"] == sha256(original["mosdns.json"]).hexdigest()
            if save:
                # A saved draft must affect neither live answers nor the later rollback.
                api(session, "save", revision=0,
                    settings=dict(records=dict(hosts=["nas.home.arpa 192.0.2.99"])))
                assert api(session, "status")["pending"]
            for stream in (False, True):
                (record,) = answers(port, stream, "nas.home.arpa")
                assert record[0] == 1 and record[2] == socket.inet_aton(expected)
            assert proc.poll() is None
        assert proc.returncode == 0

    launch(*profiles[0], save=True)
    bad = folder / "mismatch"
    bad.mkdir()
    for filename, (work, _) in zip(("policy.json", "mosdns.json"), profiles):
        (bad / filename).write_bytes((work / filename).read_bytes())
    state_dir(bad).mkdir(mode=0o700)
    for cmd in (pre, command(bad)):
        result = subprocess.run(cmd, cwd=bad, env=env, capture_output=True, timeout=5)
        assert result.returncode and b"differs from policy" in result.stderr
    assert not list(state_dir(bad).iterdir())
    launch(*profiles[1])
    # A valid profile can still fail at startup. Hold only a synthetic UDP
    # socket, then verify that a failed launch leaves the prior pair usable.
    candidate = profiles[1][0]
    before = contents(candidate)
    with socket.socket(type=socket.SOCK_DGRAM) as occupied:
        occupied.bind((HOST, port))
        subprocess.run(pre, cwd=candidate, env=env, check=True, timeout=5, capture_output=True)
        with managed(command(candidate), candidate, env, subprocess.DEVNULL) as proc:
            assert proc.wait(timeout=8) > 0
        assert not (state_dir(candidate) / "session.json").exists()
        assert contents(candidate) == before and occupied.getsockname() == (HOST, port)
        with socket.socket() as check:
            check.settimeout(1)
            assert check.connect_ex((HOST, port)) != 0
    print("PASS blocked UDP startup, no stale session or TCP server", flush=True)
    launch(*profiles[0], restored=True)
    print("PASS rejected mismatched files and restored profile A (no service manager)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, help="also rehearse with a verified core on isolated Linux")
    args = parser.parse_args()
    if not __debug__:
        parser.error("enable assertions")
    commands = read_unit()
    print("PASS service template contract")
    if args.core:
        require_isolated(parser)
        if not args.core.is_absolute() or not args.core.is_file():
            parser.error("provide an absolute path to a verified core")
        os.umask(0o077)
        with tempfile.TemporaryDirectory(dir=ROOT / "target") as tmp:
            exercise(Path(tmp), commands, args.core)
