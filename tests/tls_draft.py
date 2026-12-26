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

from advanced import answers, ready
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


def check_doq_upstream(root, core, target, env):
    """A second managed instance is the QUIC client, even with older OpenSSL."""
    empty = root / "no-system-trust"
    empty.mkdir()
    untrusted = empty / "empty.pem"
    untrusted.write_bytes(b"")
    for mode in ("trusted", "wrong-name", "unknown-ca"):
        folder = root / mode
        folder.mkdir(mode=0o700)
        policy, config = folder/"policy.json", folder/"config.json"
        data = json.loads((ROOT/"examples/policy.json").read_text())
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((HOST,0))
            udp.bind(tcp.getsockname())
            port = tcp.getsockname()[1]
            data.update(listen_port=port, remote_path="direct",
                        remote=dict(transport="doq", dial_ip=HOST, port=target["doq_port"],
                                    server_name="wrong.test" if mode=="wrong-name" else "client.test"))
            policy.write_text(json.dumps(data))
            subprocess.run([CLI,"render",policy,config],check=True)
            endpoint=next(p for p in json.loads(config.read_text())["plugins"] if p["tag"]=="remote_tls")
            assert endpoint["args"]["upstreams"][0]["addr"].startswith("quic://")
        trust = dict(env, SSL_CERT_DIR=str(empty),
                     SSL_CERT_FILE=str(untrusted) if mode=="unknown-ca" else target["cert"])
        with running(core, policy, config, trust, subprocess.DEVNULL) as child:
            ready(child,port)
            for stream in (False,True):
                rows=answers(port,stream,"probe.remote.example",rcode=0 if mode=="trusted" else 2)
                if mode=="trusted":
                    assert len(rows)==1 and rows[0][2]==socket.inet_aton("192.0.2.77")
                else:
                    assert not rows
        print("PASS DoQ upstream and client listener",mode,flush=True)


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
            source.update(listen_port=port, remote_path="direct",ordered_rules=["remote full:old.test"],
                          records=dict(hosts=["probe.remote.example 192.0.2.77"]),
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
            draft = api(session,"save",revision=0,settings=dict(client_tls=patch,
                        records=dict(hosts=["probe.remote.example 192.0.2.77","extra.home.arpa 192.0.2.45"])))
            assert api(session,"status")["active"]["dot_port"] == old
            assert tls_request(ctx,old,"dot",request).endswith(address)
            plan = api(session,"plan")
            assert plan["pending"] and plan["revision"]==draft["revision"]
            change = json.loads(subprocess.check_output([CLI,"prepare",session,str(plan["revision"])]))
            folder = workspace/change["folder"]/"candidate"
            rollback = workspace/change["folder"]/"rollback"
            assert (rollback/"mosdns.json").read_bytes()==config.read_bytes()
            assert (folder/"mosdns.json").read_bytes()==(workspace/draft["folder"]/"mosdns.json").read_bytes()
            saved_id = draft["folder"]
            assert tls_request(ctx,old,"dot",request).endswith(address)
    assert json.loads(policy.read_text()) == source
    check = json.loads(subprocess.check_output([CLI,"check-change",folder.parent,"extra.home.arpa","A"]))
    assert check["candidate"]["prediction"]["route"]=="static"
    assert check["rollback"]["prediction"]["route"]=="refused"
    batch = json.loads(subprocess.check_output([CLI,"check-change",folder.parent,"--routes"],
        input=b"extra.home.arpa A refused - => static -\nlocalhost A loopback -\n"))
    assert batch["verified"] and batch["routes_passed"]
    assert all(batch[k]["routes"]["passed"] == 2 for k in ("rollback","candidate"))
    policy, config = folder/"policy.json", folder/"mosdns.json"
    assert json.loads(policy.read_text())["client_tls"] == target
    subprocess.run([CLI,"check",policy,config],check=True)
    with running(core, policy, config, env, subprocess.DEVNULL) as proc:
        ready(proc,port)
        for tcp in (False,True):
            assert answers(port,tcp,"extra.home.arpa")[0][2] == socket.inet_aton("192.0.2.45")
            assert answers(port,tcp,"localhost")[0][2] == address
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
        check_doq_upstream(root,core,target,env)
        help_text = subprocess.run([openssl,"s_client","-help"],capture_output=True)
        if b"-quic " in help_text.stdout + help_text.stderr:
            assert quic_request(openssl,target,b"\0\0"+request[2:]).endswith(address)
            print("PASS DoQ query")
        else:
            print("SKIP independent OpenSSL QUIC client, verified with MosDNS above")

    # The harness alone stops the disposable instances and selects each pair.
    policy, config = rollback/"policy.json",rollback/"mosdns.json"
    subprocess.run([CLI,"check",policy,config],check=True)
    with running(core,policy,config,env,subprocess.DEVNULL,("--web-dir",workspace)) as proc:
        ready(proc,port)
        assert tls_request(ctx,old,"dot",request).endswith(address)
        assert not answers(port,True,"extra.home.arpa",rcode=5)
        active=api(session,"status")["active"]
        assert active["config_sha256"]==plan["active_sha256"] and active["doh_port"] is None
        previous=api(session,"draft-plan",id=saved_id)
        restored=json.loads(subprocess.check_output([CLI,"draft-restore",session,saved_id,
                                                   str(previous["revision"]),previous["policy_sha256"]]))
        assert restored["folder"] != saved_id
        assert (workspace/restored["folder"]/"mosdns.json").read_bytes()==(folder/"mosdns.json").read_bytes()
        assert api(session,"status")["active"]["config_sha256"]==plan["active_sha256"]
        assert not answers(port,False,"extra.home.arpa",rcode=5)
        assert tls_request(ctx,old,"dot",request).endswith(address)
        for tcp in (False,True):
            assert answers(port,tcp,"localhost")[0][2] == address
        print("PASS verified rollback/candidate batches match static, REFUSED and localhost over UDP/TCP")
        print("PASS session draft recovery with original live answers and DoT unchanged")
        versions = [api(session,"source-add",source="media",target="remote",text=text,sha256="")["version"]
                    for text in ("full:old.test","full:new.test")]
        assert api(session,"source-status",version=versions[0])["active"]["position"]==1
        review=json.loads(subprocess.check_output([CLI,"source-plan",session,*versions]))
        assert not review["matched"]
        subprocess.run([CLI,"source-restore",session,*versions,str(review["revision"])],
                       stdout=subprocess.DEVNULL,check=True)
        located=api(session,"source-status",version=versions[1])
        assert located["active"]["matches"]==0 and located["saved"]["position"]==1
        assert api(session,"status")["active"]["config_sha256"]==plan["active_sha256"]
        assert not answers(port,True,"extra.home.arpa",rcode=5)
        print("PASS archive status separates startup and saved content after scoped replacement")
    print("PASS packaged startup -> candidate -> rollback on disposable instances")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core",required=True,type=Path)
    parser.add_argument("--openssl",required=True,type=Path)
    args=parser.parse_args()
    with tempfile.TemporaryDirectory(dir=ROOT/"target") as tmp:
        exercise(Path(tmp),args.core.resolve(strict=True),args.openssl.resolve(strict=True))
