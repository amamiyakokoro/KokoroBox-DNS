"""Check the packaged service command sequence without starting systemd."""
import argparse
import configparser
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
    pre, run, post = [[{BIN: CLI, CORE: core, "/var/lib/kokorobox-dns-%i":"admin"}.get(word, word) for word in cmd] for cmd in commands]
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

    def launch(work, expected):
        subprocess.run(pre, cwd=work, env=env, check=True, timeout=5, capture_output=True)
        with managed(run, work, env, subprocess.DEVNULL) as proc:
            ready = subprocess.check_output(post, cwd=work, env=env, timeout=12)
            assert json.loads(ready)["ok"] and proc.poll() is None
            for stream in (False, True):
                (record,) = answers(port, stream, "nas.home.arpa")
                assert record[0] == 1 and record[2] == socket.inet_aton(expected)
            assert proc.poll() is None
        print("PASS profile", work.name, "check, run, readiness and UDP/TCP answers", flush=True)

    launch(*profiles[0])
    bad = folder / "mismatch"
    bad.mkdir()
    for filename, (work, _) in zip(("policy.json", "mosdns.json"), profiles):
        (bad / filename).write_bytes((work / filename).read_bytes())
    for cmd in (pre, run):
        result = subprocess.run(cmd, cwd=bad, env=env, capture_output=True, timeout=5)
        assert result.returncode and b"differs from policy" in result.stderr
    launch(*profiles[1])
    launch(*profiles[0])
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
