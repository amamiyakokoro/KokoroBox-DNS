"""Isolated Linux only. Edit client TLS ports via the run API, then verify a new pair."""
import argparse
import errno
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile

from advanced import ready
from client_tls import listeners, quic_request, tls_request
from loopback import CLI, HOST, ROOT, question, running


def api(session, action, **body):
    data = json.loads(session.read_text())
    origin = data["url"].rstrip("/")
    assert origin.startswith("http://127.0.0.1:")
    conn = http.client.HTTPConnection(HOST, int(origin.rsplit(":", 1)[1]), timeout=4)
    try:
        conn.request("POST", "/api/"+action, json.dumps(body), {
            "Origin":origin, "Authorization":"Bearer "+data["token"], "Content-Type":"application/json"})
        reply = conn.getresponse()
        assert reply.status == 200, (action, reply.status)
        return json.loads(reply.read())
    finally:
        conn.close()


def exercise(root, core, openssl):
    assert {n for _, n in socket.if_nameindex()} == {"lo"}
    env = dict(HOME=str(root), TMPDIR=str(root), PATH=os.defpath)
    policy, config = root/"policy.json", root/"mosdns.json"
    workspace = policy.with_suffix(".web")
    session = workspace/"session.json"
    with listeners(root, openssl) as target:
        with socket.socket() as dot, socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            dot.bind((HOST,0))
            tcp.bind((HOST,0))
            udp.bind(tcp.getsockname())
            old = dot.getsockname()[1]
            port = tcp.getsockname()[1]
            source = json.loads((ROOT/"examples/policy.json").read_text())
            source.update(listen_port=port, remote_path="direct",
                          client_tls=dict(cert=target["cert"],key=target["key"],dot_port=old))
            policy.write_text(json.dumps(source))
            subprocess.run([CLI,"render",policy,config],check=True)
        ctx = ssl.create_default_context(cafile=target["cert"])
        request = question("localhost")
        address = socket.inet_aton(HOST)
        with running(core, policy, config, env, subprocess.DEVNULL) as proc:
            ready(proc,port)
            assert api(session,"state")["settings"]["client_tls"] == dict(dot_port=old)
            patch = {k:v for k,v in target.items() if k.endswith("_port")}
            draft = api(session,"save",revision=0,settings=dict(client_tls=patch))
            assert api(session,"status")["active"]["dot_port"] == old
            assert tls_request(ctx,old,"dot",request).endswith(address)
            folder = workspace/draft["folder"]
    assert json.loads(policy.read_text()) == source
    policy, config = folder/"policy.json", folder/"mosdns.json"
    assert json.loads(policy.read_text())["client_tls"] == target
    subprocess.run([CLI,"check",policy,config],check=True)
    with running(core, policy, config, env, subprocess.DEVNULL) as proc:
        ready(proc,port)
        for protocol in ("dot","POST","GET"):
            endpoint = target["dot_port" if protocol=="dot" else "doh_port"]
            assert tls_request(ctx,endpoint,protocol,request).endswith(address)
            try:
                tls_request(ctx,endpoint,protocol,request,"wrong.test")
            except ssl.SSLCertVerificationError:
                pass
            else:
                raise AssertionError("incorrect TLS identity accepted")
        print("PASS TLS draft: old port retained until restart, DoT and DoH GET/POST, hostname mismatch")
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            try:
                udp.bind((HOST,target["doq_port"]))
            except OSError as err:
                assert err.errno == errno.EADDRINUSE
            else:
                raise AssertionError("DoQ port not bound")
        help_text = subprocess.run([openssl,"s_client","-help"],capture_output=True)
        if b"-quic " in help_text.stdout + help_text.stderr:
            assert quic_request(openssl,target,b"\0\0"+request[2:]).endswith(address)
            print("PASS DoQ query")
        else:
            print("PASS DoQ UDP bind only, no QUIC client available in this OpenSSL")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core",required=True,type=Path)
    parser.add_argument("--openssl",required=True,type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT/"target") as tmp:
        exercise(Path(tmp),args.core.resolve(strict=True),args.openssl.resolve(strict=True))
