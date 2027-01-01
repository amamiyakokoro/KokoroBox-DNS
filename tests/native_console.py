"""Black-box tests for an isolated binary. Python is the client, never a child of run."""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web"))
from server import Editor, ASSETS, LIMIT

BIN = ROOT / "target/debug/kokorobox-dns"
HOST = "127.0.0.1"


class Fixture:
    def __init__(self, root, binary=None):
        self.root = root
        self.cli = root / "kokorobox-dns"
        shutil.copyfile(binary or BIN, self.cli)
        self.cli.chmod(0o700)
        self.source = root / "policy.json"
        self.source.write_bytes((ROOT / "examples/policy.json").read_bytes())
        self.config = root / "config.json"
        self.workspace = root / "policy.web"
        self.session = self.workspace / "session.json"
        self.log = root / "synthetic.log"
        self.log.write_bytes(b'2026-01-01T01:02:03\tINFO\tdispatch.r0\tkbox_query\t'
                             b'{"uqid":1,"qname":"query.private.example","qtype":1,"rcode":3}\n')
        self.core = root / "test-double"
        self.core.write_text('#!/bin/sh\n[ "$1" = start ] && [ "$2" = -c ] || exit 9\n'
                             'echo $$ > child.pid\nexec /bin/sleep 90\n')
        self.core.chmod(0o700)
        self.env = {"PATH":str(root / "no-programs"), "HOME":str(root)}
        self.cmd = [self.cli, "run", self.source, self.config, self.core]
        subprocess.run([self.cli, "render", self.source, self.config], check=True, env=self.env, cwd=root)

    def persistent_core(self):
        # The persistent supervisor expects a clean exit and an empty dump is valid.
        self.core.write_text("#!/bin/sh\ntrap 'exit 0' TERM\necho $$ > child.pid\nwhile :; do /bin/sleep 0.1; done\n")
        policy=json.loads(self.source.read_text())
        policy["resolution"]={"cache_entries":100}
        self.source.write_text(json.dumps(policy))
        self.config.unlink()
        subprocess.run([self.cli,"render",self.source,self.config],check=True,env=self.env)
        state=(self.root/"cache").resolve()
        state.mkdir(mode=0o700)
        return state

    @property
    def revision(self):
        return self.api("state")["revision"]

    @property
    def policy(self):
        return self.api("state")["settings"]

    @contextmanager
    def running(self, *options, standalone=False):
        cmd = [self.cli,"web",self.source] if standalone else self.cmd
        with subprocess.Popen([*cmd, *options], env=self.env, cwd=self.root, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                for _ in range(200):
                    if proc.poll() is not None:
                        raise AssertionError(proc.stderr.read())
                    if self.session.is_file() and self.session.stat().st_size and (standalone or (self.root / "child.pid").is_file()):
                        break
                    time.sleep(.02)
                state = json.loads(self.session.read_bytes())
                self.token = state["token"]
                self.origin = state["url"].rstrip("/")
                self.port = urlsplit(self.origin).port
                assert self.origin == f"http://127.0.0.1:{self.port}"
                if standalone:
                    assert not (self.root / "child.pid").exists()
                else:
                    self.pid = int((self.root / "child.pid").read_text())
                yield proc
            finally:
                if proc.poll() is None:
                    proc.terminate()
                try:
                    out, err = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
                assert not self.session.exists()
                assert not out and not err, (out,err)

    def request(self, path, body=None, method="POST", **headers):
        conn = http.client.HTTPConnection(HOST, self.port, timeout=5)
        try:
            auth = {"Origin": self.origin, "Content-Type": "application/json",
                    "Authorization": "Bearer " + self.token, **headers}
            payload = body if isinstance(body, bytes) else json.dumps(body or {}).encode()
            conn.request(method, path, body=payload if method == "POST" else None,
                         headers={k:v for k,v in auth.items() if v is not None})
            r = conn.getresponse()
            return r.status, r.headers, r.read()
        finally:
            conn.close()

    def api(self, action, body=None):
        status, _, response = self.request("/api/" + action, body)
        assert status == 200, (action,status,response[:120])
        return json.loads(response)


class Native(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(tmp.cleanup)
        self.f = Fixture(Path(tmp.name))

    def test_source_versions_survive_sessions_without_saving_a_draft(self):
        from hashlib import sha256
        f=self.f
        with f.running(standalone=True):
            saved=f.api("source-add",dict(source="net",target="deny_ips",text="192.0.2.0/24\n",sha256=""))
            self.assertFalse(saved["matched"])
        data=b"198.51.100.0/24\r\n"
        other=json.loads(subprocess.check_output([f.cli,"source-add",f.workspace,"net","deny_ips",
                                                 sha256(data).hexdigest()],input=data))
        with f.running():
            self.assertCountEqual(f.api("sources")["versions"],[saved,other])
            for row in (saved,other):
                result=f.api("source-show",dict(version=row["version"]))
                self.assertEqual(result["matched"],row["matched"])
            self.assertFalse(f.api("status")["pending"])
            self.assertEqual(f.revision,0)
        self.assertFalse(list(f.workspace.glob("draft-*")))
        f.workspace.chmod(0o755)
        self.assertNotEqual(subprocess.run([f.cli,"sources",f.workspace],capture_output=True).returncode,0)

    def test_source_byte_exact_roundtrip(self):
        from source_versions import exercise
        exercise(self.f.root, self.f.cli)

    def test_hosts_source_recovery_preserves_local_records(self):
        from hashlib import sha256
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        with f.running():
            def archive(text):
                return f.api("source-add", dict(source="lan", target="hosts", text=text,
                             sha256=sha256(text.encode()).hexdigest()))["version"]

            old = archive("192.0.2.1 NAS.home.arpa\r\n2001:db8::1 nas.home.arpa\r\n")
            new = archive("192.0.2.2 nas.home.arpa\n")
            conflict = archive("192.0.2.3 other.test")
            records = dict(hosts=["other.test 192.0.2.4","nas.home.arpa 192.0.2.1 2001:db8::1"],
                           ptr=["192.0.2.4 other.test"], disable_hosts=True)
            f.api("save", dict(revision=0, settings=dict(records=records)))
            def invoke(action, *args, fail=False):
                result = subprocess.run([f.cli, "source-" + action, f.session, *args],
                                        capture_output=True, timeout=8)
                if fail:
                    self.assertNotEqual(result.returncode, 0)
                    return
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout)
            self.assertEqual(invoke("status",old)["saved"]["position"],2)
            invoke("plan",old,conflict,fail=True)
            self.assertEqual(f.policy["records"], records)
            for rev, (prior, target) in enumerate(((old,new),(new,old)),1):
                plan = invoke("plan",prior,target)
                self.assertEqual(plan["diff"]["changes"],[dict(field="records.hosts",added=1,removed=1)])
                invoke("restore",prior,target,str(rev))
                self.assertEqual(invoke("status",target)["saved"]["position"],2)
                self.assertEqual(f.policy["records"]["ptr"], records["ptr"])
                self.assertTrue(f.policy["records"]["disable_hosts"])
            self.assertEqual(f.policy["records"],records)
            self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_source_location_and_scoped_restore(self):
        from hashlib import sha256
        f=self.f
        original=json.loads(f.source.read_bytes())
        original.update(ordered_rules=["local full:before.test","remote full:old.test:@cn",
            "local full:after.test"]+["remote domain:dup.test"]*3,
            resolution=dict(deny_ips=["192.0.2.0/24","198.51.100.1"]))
        f.source.write_text(json.dumps(original))
        f.config.unlink()
        subprocess.run([f.cli,"render",f.source,f.config],check=True)
        def version(text,key="media",target="remote",matched=True):
            return f.api("source-add",dict(source=key,target=target,text=text,
                          sha256=sha256(text.encode()).hexdigest() if matched else ""))["version"]
        def invoke(action,*args,fail=False):
            p=subprocess.run([f.cli,"source-"+action,f.session,*args],capture_output=True)
            if fail:
                self.assertNotEqual(p.returncode,0)
                return
            self.assertEqual(p.returncode,0,p.stderr)
            return json.loads(p.stdout)
        with f.running():
            old=version("full:old.test:@cn")
            new=version("other.test\nkeyword:media")
            repeated=version("dup.test\ndup.test")
            self.assertEqual(invoke("status",repeated)["active"],dict(matches=2,position=None))
            status=invoke("status",old)
            self.assertEqual(status["saved"],dict(matches=1,position=2))
            self.assertNotIn("old.test",json.dumps(status))
            for a,b in [(new,old),(repeated,new),(old,version("new.test",matched=False)),
                        (old,version("new.test","foreign")),(old,version("new.test",target="local"))]:
                invoke("plan",a,b,fail=True)
            invoke("restore",old,new,"0",fail=True)
            plan=invoke("plan",old,new)
            self.assertEqual(plan["diff"]["changes"],[dict(field="ordered_rules",added=2,removed=1)])
            self.assertFalse(list(f.workspace.glob("draft-*")))
            invoke("restore",old,new,"1",fail=True)
            result=invoke("restore",old,new,"0")
            self.assertEqual(result["revision"],1)
            self.assertEqual(invoke("status",old)["saved"]["matches"],0)
            self.assertEqual(invoke("status",old)["active"]["position"],2)
            self.assertEqual(invoke("status",new)["saved"]["position"],2)
            invoke("restore",old,new,"0",fail=True)
            invoke("plan",new,old)
            invoke("restore",new,old,"1")
            self.assertEqual(f.policy["ordered_rules"],original["ordered_rules"])
            self.assertFalse(f.api("status")["pending"])
            a=version("192.0.2.0/24","deny","deny_ips")
            b=version("203.0.113.8","deny","deny_ips")
            invoke("plan",a,b)
            f.api("save",dict(revision=2,settings={"query_log":True}))
            invoke("restore",a,b,"2",fail=True)
            invoke("plan",a,b)
            invoke("restore",a,b,"3")
            self.assertEqual(f.policy["resolution"]["deny_ips"],["203.0.113.8","198.51.100.1"])
            self.assertTrue(f.policy["query_log"])
            self.assertEqual(json.loads(f.source.read_bytes()),original)

    def test_cli_draft_recovery_after_restart_and_pair_substitution(self):
        f=self.f
        def cli(cmd,*args,fail=False):
            result=subprocess.run([f.cli,cmd,f.session,*args],capture_output=True)
            if fail:
                self.assertNotEqual(result.returncode,0)
                return
            self.assertEqual(result.returncode,0,result.stderr)
            return json.loads(result.stdout)
        with f.running(standalone=True):
            draft=f.api("save",dict(revision=0,settings={"listen_port":21553}))["folder"]
            plan=cli("draft-plan",draft)
        with f.running():
            args=(draft,"0",plan["policy_sha256"])
            cli("draft-restore",*args,fail=True)
            new=cli("draft-plan",draft)
            self.assertEqual(new["revision"],0)
            old=f.workspace/draft
            policy,config=old/"policy.json",old/"mosdns.json"
            saved=policy.read_bytes(),config.read_bytes()
            policy.write_bytes(f.source.read_bytes())
            config.write_bytes(f.config.read_bytes())
            cli("draft-restore",*args,fail=True)
            self.assertEqual(f.revision,0)
            policy.write_bytes(saved[0])
            config.write_bytes(saved[1])
            cli("draft-plan",draft)
            copy=cli("draft-restore",*args)
            self.assertNotEqual(copy["folder"],draft)
            self.assertEqual(f.policy["listen_port"],21553)
            self.assertEqual(f.api("status")["active"]["listen_port"],15353)
            self.assertTrue(f.api("status")["pending"])

    def test_cname_targets_cli_active_and_both_editors(self):
        f = self.f
        reference = Editor(f.source, f.cli, f.root/"python", None)
        original = f.source.read_bytes(), f.config.read_bytes()
        base = dict(enabled=True, response="refused", rules=[])
        options = dict(base, cname_domains=["ads.test","ADS.test"])
        draft = dict(revision=0,settings=dict(filter=options))
        q = dict(name="client.test",qtype="AAAA",cname_targets="cdn.test sub.ads.test.")
        with f.running():
            for invalid in [None, True, 12, {}, [], "", "bad..test", "x.test "*17, "a.test"+" "*4091]:
                bad = dict(q,**draft,cname_targets=invalid)
                self.assertEqual(f.request("/api/explain",bad)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/explain",bad)
            for other in ("outcomes","answer_ips","other"):
                mixed = dict(q,**{other:"NODATA"})
                self.assertEqual(f.request("/api/explain-active",mixed)[0],400)
                self.assertEqual(f.request("/api/explain",dict(mixed,**draft))[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/explain",dict(mixed,**draft))
            for invalid in [None, 1, "ads.test", ["*.example"], [False]]:
                bad = dict(revision=0,settings=dict(filter=dict(base,cname_domains=invalid)))
                self.assertEqual(f.request("/api/save",bad)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",bad)
            self.assertEqual((f.revision,reference.revision),(0,0))
            report = f.api("explain",dict(draft,**q))
            self.assertEqual(report,reference.request("/api/explain",dict(draft,**q)))
            self.assertEqual(report["cname_sample"],dict(count=2, matched=1, decision="block"))
            self.assertEqual(report["lookup"]["cname_filter"],dict(suffixes=1, block_rcode=5))
            self.assertNotIn(".test",json.dumps(report))
            preview = f.api("preview",draft)
            self.assertEqual(preview, reference.request("/api/preview",draft))
            self.assertIn(dict(field="filter.cname_domains",added=2,removed=0),preview["diff"]["changes"])
            a,b = f.api("save",draft),reference.request("/api/save",draft)
            folder = f.workspace/a["folder"]
            self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            self.assertEqual(f.api("state")["settings"]["filter"],options)
            args=[q["name"],q["qtype"],"--cname-targets"]
            content=q["cname_targets"].encode()
            cmd=[f.cli,"explain",folder/"policy.json",*args]
            self.assertEqual(json.loads(subprocess.check_output(cmd,input=content)),report)
            self.assertNotEqual(subprocess.run([*cmd,"--proxy","on"],input=content,capture_output=True).returncode,0)
            active=f.api("explain-active",q)
            self.assertEqual(active["cname_sample"]["decision"],"disabled")
            self.assertEqual(json.loads(subprocess.check_output([f.cli,"status",f.session,*args],input=content)),active)
            for changes,removed in [(base,False),(dict(base,cname_domains=[]),True)]:
                body=dict(revision=1,settings=dict(filter=changes))
                result=f.api("preview",body)
                self.assertEqual(result,reference.request("/api/preview",body))
                self.assertEqual(result["diff"]["changes"],
                    [dict(field="filter.cname_domains",added=0,removed=2)] if removed else [])
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_answer_samples_draft_active_and_python_editor(self):
        f = self.f
        reference = Editor(f.source, f.cli, f.root/"python", None)
        original = f.source.read_bytes(), f.config.read_bytes()
        settings = dict(ordered_rules=["gray full:private.test"],
                        resolution=dict(local_ips=["192.0.2.0/24"], remote_ips=["192.0.2.128/25"],
                                        deny_ips=["192.0.2.12"]))
        q = dict(name="private.test", qtype="A", answer_ips="192.0.2.12 192.0.2.128")
        draft = dict(settings=settings, revision=0, **q)
        with f.running():
            result = f.api("explain", draft)
            self.assertEqual(result, reference.request("/api/explain", draft))
            self.assertEqual(result["answer_sample"], dict(count=2, decision="remote_backup",
                             local=2, require="all", prefer_remote=1, denied=1))
            self.assertNotIn("private.test", json.dumps(result))
            self.assertNotIn("192.0.2.", json.dumps(result))
            active = f.api("explain-active", q)
            self.assertEqual(active["answer_sample"], dict(count=2, decision="unchecked"))
            cmd = [f.cli,"status",f.session,q["name"],q["qtype"],"--answer-ips"]
            self.assertEqual(json.loads(subprocess.check_output(cmd, input=q["answer_ips"].encode())),active)
            err = subprocess.run(cmd, input=b"2001:db8::1", capture_output=True, timeout=5)
            self.assertNotEqual(err.returncode,0)
            self.assertIn(b"answer IPs",err.stderr)
            self.assertNotIn(b"2001:",err.stderr)
            for invalid in [None,False,{},[],1,""," ","<img>", "192.0.2.0/24","192.0.2.1 "*33," "*2049]:
                body = dict(draft,answer_ips=invalid)
                self.assertEqual(f.request("/api/explain",body)[0],400)
                self.assertEqual(f.request("/api/explain-active",dict(q,answer_ips=invalid))[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/explain",body)
            for path,body in [("explain",draft),("explain-active",q)]:
                self.assertEqual(f.request("/api/"+path,dict(body,port=53))[0],400)
            for path in ["/api/preview","/api/save"]:
                extra = dict(revision=0,settings=settings,answer_ips=q["answer_ips"])
                self.assertEqual(f.request(path,extra)[0],400)
                with self.assertRaises(ValueError):
                    reference.request(path,extra)
            self.assertEqual((f.revision,reference.revision),(0,0))
            self.assertFalse(list(reference.workspace.iterdir()))
            self.assertFalse(list(f.workspace.glob("draft-*")))
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_outcomes_against_every_completion_order(self):
        from itertools import permutations, product
        f = self.f
        policy = json.loads(f.source.read_bytes())
        endpoints = [dict(policy["remote"],dial_ip=f"192.0.2.{i}") for i in range(1,4)]
        policy["default"] = "group:media"
        source = f.root/"synthetic.json"
        checks = orders = 0
        for width in (1,2,3):
            policy["upstream_groups"] = [dict(name="media",path="direct",concurrent=width,
                                              upstreams=endpoints[:width])]
            source.write_text(json.dumps(policy))
            for members in product(("NXDOMAIN","NODATA","SERVFAIL","TIMEOUT","REFUSED","IP=2001:db8::1"),repeat=width):
                # Independently replay all completion orders, including
                # different endpoints that return the same outcome.
                expected = set()
                for order in permutations(enumerate(members,1)):
                    orders += 1
                    for index, (member, outcome) in enumerate(order):
                        if outcome == "TIMEOUT":
                            continue
                        if outcome in ("SERVFAIL","REFUSED") and index+1 < width:
                            continue
                        expected.add(("IP",member) if outcome.startswith("IP=") else (outcome,None))
                        break
                    else:
                        expected.add(("forward_error",None))
                cmd = [f.cli,"explain",source,"cdn.test","AAAA","--outcomes"]
                result = json.loads(subprocess.check_output(cmd, input=" ".join(members).encode(),timeout=5))
                sample = result["outcome_sample"]
                self.assertEqual(sample["final"],"unknown")
                batch, = sample["batches"]
                actual = [(p["result"],p.get("member")) for p in batch["possibilities"]]
                self.assertCountEqual(actual,expected,members)
                self.assertNotIn("2001:db8:",json.dumps(sample))
                self.assertEqual(batch["state"],"derived" if len(expected)==1 else "order_dependent")
                checks += 1
        self.assertEqual((checks,orders),(258,1374))

    def test_outcomes_active_and_draft_isolation(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        settings = dict(ordered_rules=["gray domain:test"],
                        local_secondary=p["remote"], resolution=dict(local_ips=["192.0.2.0/24"]))
        q = dict(name="private.test",qtype="A",outcomes="SERVFAIL TIMEOUT\nNXDOMAIN")
        draft = dict(q,revision=0,settings=settings)
        with f.running():
            result = f.api("explain",draft)
            self.assertEqual(result,reference.request("/api/explain",draft))
            self.assertNotIn("private.test",json.dumps(result))
            batches = result["outcome_sample"]["batches"]
            self.assertEqual(batches[0]["state"],"order_dependent")
            self.assertEqual(batches[1]["trigger"],"conditional")
            self.assertEqual(f.request("/api/explain-active",q)[0],400)
            mixed = dict(draft,outcomes="IP=192.0.2.1 IP=198.51.100.1\nREFUSED")
            reply = f.api("explain",mixed)
            self.assertEqual(reply,reference.request("/api/explain",mixed))
            self.assertNotIn("192.0.2.",json.dumps(reply))
            self.assertNotIn("198.51.100.",json.dumps(reply))
            first, backup = reply["outcome_sample"]["batches"]
            self.assertEqual([(x["member"],x["action"]) for x in first["possibilities"]],
                             [(1,"eligible"),(2,"remote_backup")])
            self.assertEqual(backup["trigger"],"conditional")
            self.assertEqual(backup["possibilities"],[dict(result="REFUSED",action="refused_reply")])
            active = f.api("explain-active",dict(q,outcomes="SERVFAIL"))
            cmd = [f.cli,"status",f.session,q["name"],"A","--outcomes"]
            self.assertEqual(active,json.loads(subprocess.check_output(cmd,input=b"SERVFAIL")))
            self.assertEqual(active["outcome_sample"]["batches"][0]["possibilities"][0]["action"],"servfail_reply")
            active = f.api("explain-active",dict(q,outcomes="IP=192.0.2.1"))
            self.assertEqual(active,json.loads(subprocess.check_output(cmd,input=b"IP=192.0.2.1")))
            self.assertEqual(active["outcome_sample"]["batches"][0]["possibilities"][0]["action"],"unchecked")
            err = subprocess.run(cmd,input=b"invalid.private",capture_output=True,timeout=5)
            self.assertNotEqual(err.returncode,0)
            self.assertNotIn(b"private",err.stderr)
            self.assertIn(b"512",err.stderr)
            for value in [None,False,[],{},"","TIMEOUT","TIMEOUT TIMEOUT\nNXDOMAIN","IP=192.0.2.1, REFUSED","IP=::1 TIMEOUT"," "*513,"<img>"]:
                body = dict(draft,outcomes=value)
                self.assertEqual(f.request("/api/explain",body)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/explain",body)
            for key in ("answer_ips","extra"):
                body = dict(draft,**{key:"192.0.2.1"})
                self.assertEqual(f.request("/api/explain",body)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/explain",body)
                self.assertEqual(f.request("/api/explain-active",dict(q,outcomes="TIMEOUT",**{key:"192.0.2.1"}))[0],400)
            for action in ["/api/preview","/api/save"]:
                body = dict(settings=settings,revision=0,outcomes="NODATA")
                self.assertEqual(f.request(action,body)[0],400)
                with self.assertRaises(ValueError):
                    reference.request(action,body)
            self.assertEqual((f.revision,reference.revision),(0,0))
            self.assertFalse(list(reference.workspace.iterdir()))
            self.assertFalse(list(f.workspace.glob("draft-*")))
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_managed_status_and_active_prediction(self):
        from hashlib import sha256
        f = self.f
        def cli(*args):
            return json.loads(subprocess.check_output([f.cli, "status", f.session, *args]))
        with f.running():
            state = cli()
            self.assertEqual(state["active"]["pid"], f.pid)
            self.assertFalse(state["pending"])
            self.assertFalse(state["active"]["cache_persistence"])
            self.assertEqual(state["active"]["config_sha256"], sha256(f.config.read_bytes()).hexdigest())
            self.assertNotIn(f.token, json.dumps(state))
            original = f.policy
            f.api("save", dict(settings={"listen_port":21553, "ordered_rules":["local domain:example"]},revision=0))
            state = f.api("status")
            self.assertTrue(state["pending"])
            self.assertEqual((state["active"]["listen_port"],state["saved"]["listen_port"]), (15353,21553))
            q = dict(name="site.example",qtype="AAAA")
            self.assertEqual(cli(*q.values())["route"], "remote")
            self.assertEqual(f.api("explain",dict(settings={},revision=1,**q))["route"],"local")
            self.assertEqual(f.request("/api/explain-active",dict(port=53,**q))[0],400)
            self.assertEqual(f.request("/api/status", Origin=None)[0],403)
            f.api("save", dict(settings={**original,"ordered_rules":[]},revision=1))
            self.assertFalse(cli()["pending"])
            f.session.chmod(0o644)
            result = subprocess.run([f.cli,"status",f.session],capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertNotIn(f.token.encode(), result.stdout+result.stderr)

    def test_prepare_verified_change_without_applying_it(self):
        from hashlib import sha256
        f=self.f
        f.config.unlink()
        subprocess.run([f.cli,"render",f.source,f.config,"--proxy","off"],check=True)
        with f.running("--proxy","off"):
            self.assertEqual(f.request("/api/prepare",{"revision":0})[0],400)
            saved=f.api("save",dict(revision=0,settings=dict(ordered_rules=["local domain:private.test"])))
            plan=json.loads(subprocess.check_output([f.cli,"plan",f.session]))
            self.assertEqual(plan["diff"]["changes"],[dict(field="ordered_rules",added=1,removed=0)])
            self.assertNotIn("private.test",json.dumps(plan))
            self.assertEqual(f.request("/api/prepare",{"revision":0})[0],400)
            self.assertEqual(f.request("/api/prepare",{"revision":1,"dir":"../out"})[0],400)
            self.assertEqual(f.request("/api/prepare",{"revision":1},Origin=None)[0],403)
            self.assertFalse(list(f.workspace.glob("change-*")))
            # Ignore subsequently replaced files. Use the verified in-memory snapshots.
            f.source.write_text("{}")
            (f.workspace/saved["folder"]/"policy.json").write_text("{}")
            result=json.loads(subprocess.check_output([f.cli,"prepare",f.session,"1"]))
            folder=f.workspace/result.pop("folder")
            self.assertEqual(result,plan)
            manifest=json.loads((folder/"manifest.json").read_bytes())
            for role,digest in [("rollback","active_sha256"),("candidate","saved_sha256")]:
                policy,config=folder/role/"policy.json",folder/role/"mosdns.json"
                self.assertEqual(policy.stat().st_mode & 0o777,0o600)
                self.assertEqual(json.loads(policy.read_bytes())["remote_path"],"direct")
                self.assertEqual(sha256(config.read_bytes()).hexdigest(),plan[digest])
                self.assertEqual(manifest[role],dict(config_sha256=plan[digest],
                        policy_sha256=sha256(policy.read_bytes()).hexdigest()))
                subprocess.run([f.cli,"check",policy,config],check=True,capture_output=True)
            self.assertEqual(f.revision,1)
            self.assertEqual(f.api("status")["active"]["pid"],f.pid)
            self.assertEqual(f.api("plan"),plan)

    def test_offline_change_validation_and_predictions(self):
        import hashlib
        f=self.f
        with f.running():
            f.api("save",dict(revision=0,settings=dict(ordered_rules=["local domain:private.test"],
                resolution=dict(cache_entries=5, ddns_domains=["private.test"], ddns_ttl=1))))
            folder=f.workspace/f.api("prepare",dict(revision=1))["folder"]
        # This works after the supervisor has exited, without a session or any DNS.
        cmd=[f.cli,"check-change",folder]
        self.assertTrue(json.loads(subprocess.check_output(cmd))["verified"])
        result=json.loads(subprocess.check_output([*cmd,"news.private.test","AAAA"]))
        self.assertEqual(result["rollback"]["prediction"]["route"],"remote")
        self.assertEqual(result["candidate"]["prediction"]["route"],"local")
        self.assertNotIn("private.test",json.dumps(result))
        cases=b"# both\nunchanged.test A remote -\nnews.private.test AAAA remote - => local 1\n"
        def check_batch(text):
            proc=subprocess.run([*cmd,"--routes"],input=text,capture_output=True,timeout=5)
            self.assertNotIn(b"private.test",proc.stdout+proc.stderr)
            return proc
        via = check_batch(b"news.private.test AAAA remote - via=socks5 transport=dot => local 1 via=direct transport=doh")
        self.assertEqual(via.returncode, 0)
        self.assertEqual(check_batch(b"news.private.test A remote cache=off ddns=off => local cache=bypass ddns=1s").returncode,0)
        mismatch = check_batch(b"news.private.test A remote cache=off => local cache=off ddns=2s")
        self.assertEqual(mismatch.returncode, 1)
        failure = json.loads(mismatch.stdout)["candidate"]["routes"]["failures"][0]
        self.assertEqual((failure["cache"], failure["ddns"]), ("bypass", "1s"))
        self.assertFalse(check_batch(b"news.private.test A remote => local ddns=0s").stdout)
        protocol = check_batch(b"news.private.test AAAA remote transport=dot => local transport=dot")
        self.assertEqual(protocol.returncode, 1)
        self.assertEqual(json.loads(protocol.stdout)["candidate"]["routes"]["failures"][0]["transport"], "doh")
        wrong = check_batch(b"news.private.test AAAA remote via=socks5 => local via=socks5")
        self.assertEqual(wrong.returncode, 1)
        self.assertEqual(json.loads(wrong.stdout)["candidate"]["routes"]["failures"][0]["via"], "direct")
        self.assertFalse(check_batch(b"news.private.test A remote => local via=unknown").stdout)
        ok=check_batch(cases)
        self.assertEqual(ok.returncode,0)
        report=json.loads(ok.stdout)
        self.assertTrue(report["verified"] and report["routes_passed"])
        self.assertEqual(report["candidate"]["routes"]["passed"],2)
        for side, bad in [("rollback",cases.replace(b"remote - =>",b"local =>")),
                          ("candidate",cases.replace(b"local 1",b"local 2")),
                          ("candidate",cases.replace(b" => local 1",b""))]:
            failed=check_batch(bad)
            self.assertEqual(failed.returncode,1)
            report=json.loads(failed.stdout)
            self.assertTrue(report["verified"])
            self.assertFalse(report["routes_passed"])
            self.assertEqual(report[side]["routes"]["failures"][0]["line"],3)
            self.assertEqual(sum(report[k]["routes"]["passed"] for k in ("candidate","rollback")),3)
        for bad in [b"=>", b"remote =>", b"=> local", b"remote => local => remote", b"remote => bad"]:
            failed=check_batch(b"news.private.test A "+bad)
            self.assertEqual(failed.returncode,1)
            self.assertFalse(failed.stdout)
        def reject():
            batch=check_batch(cases)
            self.assertEqual(batch.returncode,1)
            self.assertFalse(batch.stdout)
            result=subprocess.run(cmd,capture_output=True,timeout=5)
            self.assertNotEqual(result.returncode,0)
            self.assertFalse(result.stdout)
            self.assertNotIn(b"private.test",result.stderr)
        manifest=folder/"manifest.json"
        original=manifest.read_bytes()
        for role in ("candidate","rollback"):
            for name in ("policy.json","mosdns.json"):
                file=folder/role/name
                good=file.read_bytes()
                file.write_bytes(good+b" ")
                reject()
                file.write_bytes(good)
        # A self-consistent digest for a mismatched config still fails recompilation.
        config=folder/"candidate"/"mosdns.json"
        good=config.read_bytes()
        config.write_bytes((folder/"rollback"/"mosdns.json").read_bytes()+b" ")
        changed=json.loads(original)
        changed["candidate"]["config_sha256"]=hashlib.sha256(config.read_bytes()).hexdigest()
        manifest.write_text(json.dumps(changed))
        reject()
        config.write_bytes(good)
        manifest.write_bytes(original.replace(b'"format": 1',b'"format": 2'))
        reject()
        manifest.write_bytes(original)
        moved=folder/"ignored"
        config.rename(moved)
        config.symlink_to(moved)
        reject()

    def test_prepare_revalidates_certificates_without_partial_output(self):
        f=self.f
        policy=json.loads(f.source.read_bytes())
        tls={"dot_port":18530}
        for key in ("cert","key"):
            path=f.root/("test-"+key)
            path.write_text("placeholder for permission tests")
            path.chmod(0o600)
            tls[key]=str(path)
        f.source.write_text(json.dumps({**policy,"client_tls":tls}))
        f.config.unlink()
        subprocess.run([f.cli,"render",f.source,f.config],check=True)
        with f.running():
            old=f.api("save",dict(revision=0,settings={"listen_port":21553}))["folder"]
            self.assertNotIn(str(f.root),json.dumps(f.api("draft-plan",dict(id=old))))
            alternate=f.workspace/"draft-aaaaaaaaaaaaaaaa"
            alternate.mkdir(mode=0o700)
            alternate_policy=alternate/"policy.json"
            alternate_policy.write_text(json.dumps(policy))
            alternate_policy.chmod(0o600)
            subprocess.run([f.cli,"render",alternate_policy,alternate/"mosdns.json"],check=True)
            self.assertEqual(f.request("/api/draft-plan",dict(id=alternate.name))[0],400)
            path.chmod(0o644)
            self.assertEqual(f.request("/api/draft-plan",dict(id=old))[0],400)
            code,_,body=f.request("/api/prepare",dict(revision=1))
            self.assertEqual(code,400)
            self.assertNotIn(str(f.root),body.decode())
            self.assertFalse(list(f.workspace.glob("change-*")))
            self.assertFalse(list(f.workspace.glob(".tmp-*")))
            self.assertEqual(f.revision,1)

    def test_query_rejects_unmanaged_or_retargeted_requests(self):
        f = self.f
        req = dict(name="localhost",qtype="A",transport="udp")
        with f.running(standalone=True):
            self.assertEqual(f.request("/api/query",req)[0],400)
        with f.running():
            for field in ({"port":53},{"name":"bad name"},{"transport":"http"},{"qtype":"ANY"},
                          {"qtype":"65"},{"qtype":"SVCB","transport":"https"},{"qtype":"HTTPS","port":53}):
                self.assertEqual(f.request("/api/query",{**req,**field})[0],400)
            self.assertEqual(f.request("/api/query",req,Origin="http://example.org")[0],403)

    def test_diagnostic_uses_only_the_managed_port_and_reports_partial_failure(self):
        from loopback import question, reply, frame, read_frame
        f = self.f
        name = "private.test"
        with f.running(standalone=True):
            self.assertEqual(f.request("/api/diagnose",dict(name=name))[0],400)
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            tcp.bind((HOST,0))
            port=tcp.getsockname()[1]
            tcp.listen()
            udp.bind((HOST,port))
            tcp.settimeout(5)
            udp.settimeout(5)
            policy=json.loads(f.source.read_bytes())
            policy["listen_port"]=port
            f.source.write_text(json.dumps(policy))
            f.config.unlink()
            subprocess.run([f.cli,"render",f.source,f.config],check=True)
            with f.running():
                for invalid in (dict(name="bad..test"),dict(name=name,port=53),dict(name=name,qtype="ANY")):
                    self.assertEqual(f.request("/api/diagnose",invalid)[0],400)
                self.assertEqual(f.request("/api/diagnose",dict(name=name),Origin="https://example.org")[0],403)
                f.api("save",dict(revision=0,settings=dict(listen_port=21554 if port!=21554 else 21555)))
                def diagnose(fault):
                    def answer(packet, kind, stream):
                        self.assertEqual(packet[12:], question(name, kind)[12:])
                        if kind == 1:
                            return reply(packet, "192.0.2.2" if fault and stream else "192.0.2.1")
                        if fault and not stream:
                            return b"bad"
                        return packet[:2] + b"\x81\x80" + packet[4:]

                    with subprocess.Popen([f.cli, "diagnose", f.session, "PRIVATE.test."],
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                        for kind in (1, 28):
                            packet, peer = udp.recvfrom(512)
                            self.assertEqual(f.revision, 1)
                            udp.sendto(answer(packet, kind, False), peer)
                            conn, _ = tcp.accept()
                            with conn:
                                conn.settimeout(3)
                                conn.sendall(frame(answer(read_frame(conn), kind, True)))
                        out, err = child.communicate(timeout=5)
                        self.assertEqual(child.returncode, 0, err)
                    self.assertNotIn(name.encode(), out)
                    self.assertNotIn(b"192.0.", out)
                    return json.loads(out)

                data = diagnose(True)
                self.assertEqual(data["listen_port"], port)
                a, aaaa = data["families"]
                self.assertEqual(a["comparison"], "different")
                self.assertEqual(a["udp"]["addresses"], 1)
                self.assertEqual(aaaa["comparison"], "inconclusive")
                self.assertEqual(aaaa["udp"]["status"], "INVALID")
                self.assertEqual(aaaa["tcp"]["addresses"], 0)

                def evaluate(reports, expected_exit):
                    plan = f.root / "plan.json"
                    samples = f.root / "samples.json"
                    queries = {"probe": {"A": "address", "AAAA": "empty"}}
                    plan.write_text(json.dumps(dict(rounds=len(reports), queries=queries)))
                    series = [dict(round=i, query_id="probe", report=r) for i, r in enumerate(reports, 1)]
                    samples.write_text(json.dumps(series[::-1]))
                    check = subprocess.run([sys.executable, "-B", ROOT / "tools/diagnose_series.py", plan, samples],
                                           capture_output=True, timeout=5)
                    self.assertEqual(check.returncode, expected_exit, check.stderr)
                    return json.loads(check.stdout)["groups"]

                groups = evaluate([data], 1)
                self.assertEqual([g["problems"] for g in groups],
                                 [{"unconfirmed":1}, {"unconfirmed":1}, {"invalid":1}, {"unconfirmed":1}])
                self.assertTrue(all(g["peak_us"] is None for g in groups))

                # Follow the failed round with two independent, matching reports.
                healthy = [diagnose(False), diagnose(False)]
                self.assertTrue(all(g["passed"] for g in evaluate(healthy, 0)))
                groups = evaluate([data, *healthy], 1)
                self.assertTrue(all(g["usable"] == 2 and g["peak_us"] is not None for g in groups))
                self.assertEqual([g["recovery"]["confirmed_at_round"] for g in groups], [None, None, 3, None])

    def test_member_errors_are_independent_and_bounded(self):
        def warning(member):
            data = dict(upstream="kbox_node_"+member,error="secret.private",qname="hidden.test.")
            return ("T\tWARN\twire\tupstream error\t"+json.dumps(data)+"\n").encode()
        label = "remote-2-0123456789abcdef"
        raw = warning(label+"-1") + warning(label+"-2")*500 + warning(label+"-3") + warning("private-2-1")
        raw += warning(label+"-1").replace(b"WARN",b"INFO")
        stats = json.loads(subprocess.check_output([self.f.cli,"upstream-stats"],input=raw))
        self.assertEqual(stats["member_errors"],[dict(id=label,member=2,warnings=500)])
        self.assertTrue(stats["window_full"])
        self.assertEqual(stats["rows"],[])
        self.assertNotIn("private",json.dumps(stats))
        self.assertNotIn("hidden",json.dumps(stats))

    def test_forward_window_matches_cli_and_does_not_export_log_values(self):
        f = self.f
        label = "local-1-0123456789abcdef"
        def event(start, t, label=label, **extra):
            kind = "begin" if start else "end"
            msg = dict(uqid=3,qtype=1,qname="private.test.",elapsed=t,**extra)
            return ("T\tINFO\tseq\tkbox_"+kind+"_"+label+"\t"+json.dumps(msg)+"\n").encode()
        first = event(True,"500µs")
        last = event(False,"2.5ms",rcode=0)
        other = "g1b2-2-0011223344556677"
        raw = (first + event(True,"0s",other) + last + event(False,"1.2s",other,rcode=3)
               + first + event(False,"800µs",error="private.test refused",rcode=0)
               + first + event(False,"5ms",rcode=2) + first + event(False,"1ms",rcode=5)
               + last + first + first + last + first + event(False,"1ns",rcode=0)
               + event(True,"1s","bad.private.test") + event(False,"2s","bad.private.test",rcode=0))
        def offline(data):
            return json.loads(subprocess.check_output([f.cli,"upstream-stats"],input=data))
        stats = offline(raw)
        self.assertEqual(stats["incomplete"],3)
        batch, single = stats["rows"]
        self.assertEqual((batch["width"],batch["nxdomain"],batch["success_pct"],batch["mean_us"]),(2,1,100,1200000))
        self.assertEqual((single["attempts"],single["failed"],single["success_pct"],single["p95_us"]),(4,3,25,4500))
        self.assertEqual([single[k] for k in ("errors","refused","servfail")],[1,1,1])
        self.assertNotIn("private",json.dumps(stats))
        self.assertEqual(offline((first+last)*501)["rows"][0]["attempts"],500)
        self.assertTrue(offline(b" "*(512*1024))["window_full"])
        self.assertNotEqual(subprocess.run([f.cli,"upstream-stats"],input=b" "*(512*1024+1),capture_output=True).returncode,0)
        f.log.write_bytes(raw)
        with f.running("--web-log",f.log):
            self.assertEqual(stats,f.api("metrics")["upstreams"])
            self.assertEqual(stats,f.api("logs")["upstreams"])
            self.assertEqual(0,f.api("metrics")["total"])

    def test_cache_stats_exclude_query_details_and_unpaired_markers(self):
        f = self.f
        entry = f.log.read_bytes()
        marker = entry.replace(b"kbox_query",b"kbox_cache_hit").replace(b"query.private",b"redirect.private")
        f.log.write_bytes(marker+entry+entry+marker+marker+entry+
                          marker.replace(b"_hit",b"_miss")+entry.replace(b'"rcode":3',b'"rcode":2'))
        with f.running("--web-log",f.log):
            stats=json.loads(subprocess.check_output([f.cli,"metrics",f.session]))
            self.assertEqual(stats["cache"],dict(hit=1,miss=1,bypass=0,unknown=2))
            self.assertNotIn("private",json.dumps(stats))
            self.assertEqual([r["cache"] for r in f.api("logs")["rows"]],["miss","unknown","unknown","hit"])
            self.assertEqual(f.request("/api/metrics",{"file":"bad"})[0],400)

    def test_editor_has_no_running_policy(self):
        f = self.f
        with f.running(standalone=True):
            self.assertEqual(f.api("status"),dict(mode="editor"))
            self.assertEqual(f.request("/api/plan")[0],400)
            self.assertEqual(f.request("/api/prepare",{"revision":0})[0],400)
            self.assertEqual(f.request("/api/explain-active",dict(name="localhost",qtype="A"))[0],400)

    def test_binary_only_assets_and_child_lifecycle(self):
        f = self.f
        with f.running() as proc:
            self.assertFalse((f.root / "web").exists())
            self.assertEqual(f.session.stat().st_mode & 0o777, 0o600)
            self.assertEqual(f.workspace.stat().st_mode & 0o777, 0o700)
            for path,(name, mime) in ASSETS.items():
                code, headers, payload = f.request(path, method="GET", Authorization=None, Origin=None)
                self.assertEqual(code, 200)
                self.assertEqual(payload, (ROOT / "web" / name).read_bytes())
                self.assertIn(mime, headers["Content-Type"])
                self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
                self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertFalse(f.api("state")["logs"])
        self.assertEqual(proc.returncode, 0)
        with self.assertRaises(ProcessLookupError):
            os.kill(f.pid, 0)
        with self.assertRaises(OSError):
            socket.create_connection((HOST, f.port), .3)

    def test_conflicts_and_early_exit(self):
        f = self.f
        def reject(*flags):
            result = subprocess.run([*f.cmd, *flags], cwd=f.root, env=f.env, capture_output=True, timeout=4)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((f.root / "child.pid").exists())
        with socket.socket() as sock:
            sock.bind((HOST, 0))
            sock.listen()
            reject("--web-port", str(sock.getsockname()[1]))
        for bad in ("53", "15353", "7890", "65536", "0.0.0.0:18080"):
            reject("--web-port",bad)
        f.workspace.mkdir(mode=0o700)
        f.session.write_text("keep")
        reject()
        self.assertEqual(f.session.read_text(), "keep")
        f.session.unlink()
        f.core.write_text("#!/bin/sh\nexit 9\n")
        reject()
        self.assertFalse(f.session.exists())
        self.assertEqual(subprocess.run([*f.cmd, "--no-web"], cwd=f.root, env=f.env, timeout=4).returncode,9)

    def test_cache_check_never_consumes_or_launches(self):
        f=self.f
        state=f.persistent_core()
        snap=state/"kokorobox-cache-v1"
        cmd=[f.cli,"cache-check",f.source,f.config,f.core,state]
        def inspect(expected):
            before = {p.name:p.read_bytes() for p in state.iterdir()}
            result=subprocess.run(cmd,capture_output=True,env=f.env,cwd=f.root,timeout=4)
            self.assertEqual(result.returncode,0 if expected=="empty" else 1)
            self.assertEqual(json.loads(result.stdout)["state"],expected)
            self.assertEqual(before,{p.name:p.read_bytes() for p in state.iterdir()})
            self.assertFalse((f.root/"child.pid").exists() or f.session.exists())
            return json.loads(result.stdout)
        inspect("missing")
        with f.running("--cache-dir",state):
            self.assertEqual(f.api("status")["active"]["snapshot"],{"state":"missing"})
            locked=subprocess.run(cmd,capture_output=True,timeout=4)
            self.assertNotEqual(locked.returncode,0)
            self.assertFalse(locked.stdout)
        (f.root/"child.pid").unlink()
        self.assertEqual(inspect("empty"),dict(state="empty",eligible=0,skipped=0,
                        min_remaining_secs=None,max_remaining_secs=None))
        core=f.core.read_bytes()
        f.core.write_bytes(core+b"\n")
        inspect("invalid")
        f.core.write_bytes(core)
        self.assertFalse(subprocess.run([*cmd,"--proxy","off"],capture_output=True).stdout)
        inspect("empty")
        with f.running("--cache-dir",state,"--cold-start"):
            self.assertEqual(f.api("status")["active"]["snapshot"]["state"],"forced")
        (f.root/"child.pid").unlink()
        snap.write_bytes(snap.read_bytes()[:-1])
        inspect("invalid")
        snap.chmod(0o644)
        self.assertFalse(subprocess.run(cmd,capture_output=True).stdout)

    def test_next_snapshot_selection(self):
        f=self.f
        with f.running():
            self.assertEqual(f.request("/api/cache-next",{"mode":"cold"})[0],400)
        (f.root/"child.pid").unlink()
        state=f.persistent_core()
        for cold in (False,True):
            with f.running("--cache-dir",state):
                self.assertEqual(f.api("status")["active"]["snapshot_loaded"],cold)
                self.assertEqual(f.api("status")["active"]["snapshot"]["state"],"empty" if cold else "missing")
                for req in ({"mode":"clear"},{"mode":"cold","dir":"/"}):
                    self.assertEqual(f.request("/api/cache-next",req)[0],400)
                self.assertEqual(f.request("/api/cache-next",{"mode":"cold"},Origin=None)[0],403)
                self.assertEqual(f.api("status")["active"]["cache_next"],"save")
                out=json.loads(subprocess.check_output([f.cli,"cache-next",f.session,"cold"]))
                self.assertEqual(out,dict(cache_next="cold"))
                if not cold:
                    f.api("cache-next",dict(mode="save"))
                self.assertEqual(f.api("status")["active"]["cache_next"],"cold" if cold else "save")
                self.assertEqual(f.revision,0)
            self.assertEqual((state/"kokorobox-cache-v1").exists(),not cold)
            (f.root/"child.pid").unlink()

    def test_cache_opt_in_and_abnormal_exit(self):
        f = self.f
        state = (f.root / "cache").resolve()
        state.mkdir(mode=0o700)
        def reject(*flags):
            result = subprocess.run([*f.cmd, *flags], cwd=f.root, env=f.env,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((f.root / "child.pid").exists())
            self.assertFalse(f.session.exists())
            return result.stderr

        self.assertIn(b"--cache-dir",reject("--cold-start"))
        reject("--cold-start","--cold-start","--cache-dir",state)
        self.assertIn(b"cache_entries", reject("--cache-dir", state, "--no-web"))
        policy = json.loads(f.source.read_bytes())
        policy["resolution"] = {"cache_entries": 100}
        f.source.write_text(json.dumps(policy))
        self.assertIn(b"config differs", reject("--cache-dir", state))
        f.config.unlink()
        subprocess.run([f.cli, "render", f.source, f.config], check=True, env=f.env)
        reject("--cache-dir", "cache", "--no-web")
        reject("--cache-dir", state, "--cache-dir", state)
        reject("--no-web", "--cache-dir", state, "--web-port", "0")
        foreign = state / "unrelated"
        foreign.write_bytes(b"keep")
        reject("--cache-dir", state)
        self.assertEqual(foreign.read_bytes(), b"keep")
        foreign.unlink()
        f.core.write_text("#!/bin/sh\nexit 9\n")
        for flags in ([], ["--no-web"]):
            self.assertIn(b"MosDNS exited", reject(*flags, "--cache-dir", state))
            self.assertEqual(list(state.iterdir()), [])

    def test_standalone_configured_listener_and_workspace(self):
        f = self.f
        with socket.socket() as reserve:
            reserve.bind((HOST,0))
            port = reserve.getsockname()[1]
        f.workspace = f.root / "private"
        f.session = f.workspace / "session.json"
        with f.running("--web-dir", f.workspace, "--web-port", str(port), standalone=True):
            self.assertEqual(f.port,port)
            self.assertEqual(f.revision,0)
            first = f.token
            result = f.api("save",{"revision":0,"settings":{"listen_port":22553}})
            folder = f.workspace/result["folder"]
        f.source = folder/"policy.json"
        with f.running("--web-dir", f.workspace, standalone=True):
            self.assertNotEqual(first,f.token)
            self.assertEqual(f.api("state")["port"],22553)
            self.assertEqual(f.request("/api/state",Authorization="Bearer "+first)[0],403)

    def test_reject_untrusted_policy_input(self):
        f = self.f
        link = f.root/"link.json"
        link.symlink_to(f.source)
        fifo = f.root/"pipe.json"
        os.mkfifo(fifo)
        huge = f.root/"huge.json"
        huge.write_bytes(f.source.read_bytes() + b" " * LIMIT)
        for p in (link, fifo, huge, f.root):
            for command in ([f.cli,"web",p], [f.cli,"run",p,f.config,f.core]):
                result = subprocess.run(command, cwd=f.root, env=f.env, capture_output=True,timeout=3)
                self.assertNotEqual(result.returncode,0)
                self.assertFalse(f.session.exists())
                self.assertFalse((f.root/"child.pid").exists())

    def test_http_boundaries(self):
        f = self.f
        with f.running():
            with socket.create_connection((HOST,f.port),timeout=3) as slow:
                slow.sendall(b"GET / HTTP/1.1\r\n")
                time.sleep(.1)
                slow.sendall(f"Host: {HOST}:{f.port}\r\n\r\n".encode())
                self.assertIn(b"200 OK",slow.recv(128))
            for bad in ({"Host":"localhost:"+str(f.port)}, {"Origin":"null"}, {"Origin":None},
                        {"Origin":f.origin+".other"}, {"Sec-Fetch-Site":"same-site"},
                        {"Authorization":None}, {"Authorization":"Bearer wrong"},
                        {"Transfer-Encoding":"chunked"}, {"Content-Type":"text/plain"},
                        {"Content-Length":str(LIMIT+1)}):
                self.assertIn(f.request("/api/state", **bad)[0], (400,403,413))
            self.assertEqual(f.request("/api/save",method="OPTIONS")[0],403)
            for path in ("/../session.json","/%2e%2e/policy.json","/app.js?key=x","/api/state"):
                self.assertEqual(f.request(path,method="GET")[0],404)
            with socket.create_connection((HOST, f.port), timeout=3) as sock:
                host = f"Host: {HOST}:{f.port}\r\n"
                sock.sendall(("GET / HTTP/1.1\r\n" + host + host + "\r\n").encode())
                self.assertIn(b"400",sock.recv(160))
            for body in [b'{"revision":0,"settings":{"local":{"port":1,"port":2}}}',
                         *({"revision":0,"settings": s} for s in [
                             {"client_tls":{"key":"../../secret"}},{"core":"/bin/sh"},
                             {"log":"../other"},{"listen_port":f.port},
                             {"remote":{"insecure_skip_verify": True}},{"local":{"port":53}}])]:
                self.assertEqual(f.request("/api/save",body)[0],400)
            self.assertFalse(list(f.workspace.glob("draft-*")))

    def test_cross_open_advanced_drafts_and_preserve_hidden_tls(self):
        f = self.f
        policy = json.loads((ROOT/"examples/advanced.json").read_bytes())
        tls = {"dot_port":18530,"doh_port":18443,"doq_port":18530}
        for key in ("cert","key"):
            path = f.root/("private-" + key)
            path.write_text("placeholder only, never used to establish TLS")
            path.chmod(0o600)
            tls[key] = str(path)
        policy["client_tls"] = tls
        f.source.write_text(json.dumps(policy))
        legacy = Editor(f.source, f.cli, f.root/"legacy", None)
        draft = legacy.request("/api/save", {"revision":0,"settings":{"query_log":True}})
        f.source = legacy.workspace/draft["folder"]/"policy.json"
        with f.running("--web-dir", f.workspace, standalone=True):
            state = f.api("state")
            self.assertEqual(state["settings"],legacy.request("/api/state",{})["settings"])
            self.assertNotIn(str(f.root),json.dumps(state))
            result = f.api("save", {"revision":0,"settings":{"resolution":{"ddns_ttl":15}}})
            saved = f.workspace/result["folder"]
        expected = {**policy, "query_log":True,
                    "resolution":{**policy["resolution"],"ddns_ttl":15}}
        self.assertEqual(json.loads((saved/"policy.json").read_bytes()),expected)
        reopened = Editor(saved/"policy.json", f.cli, f.root/"reopened",None)
        self.assertEqual(reopened.policy,expected)
        reopened.render("check",saved/"policy.json",saved/"mosdns.json")

    def test_tls_ports_only_merge_without_paths(self):
        f=self.f
        source=json.loads(f.source.read_text())
        private={}
        for key in ("cert","key"):
            path=f.root/("never-expose-"+key)
            path.write_text("placeholder")
            path.chmod(0o600)
            private[key]=str(path)
        source["client_tls"]=dict(private,dot_port=18530,doh_port=18443)
        f.source.write_text(json.dumps(source))
        ref=Editor(f.source,f.cli,f.root/"other",None)
        with f.running(standalone=True):
            ref.web_port=f.port
            self.assertEqual(f.policy["client_tls"],dict(dot_port=18530,doh_port=18443))
            self.assertNotIn("never-expose",json.dumps(f.api("state")))
            for bad in (None,[],dict(cert="/tmp/other"),dict(key=None),dict(doh_port=f.port),
                        dict(dot_port=18443),dict(doq_port=15353),dict(dot_port=None,doh_port=None),
                        dict(doq_port=53),dict(dot_port="2053")):
                body=dict(revision=0,settings=dict(client_tls=bad))
                with self.assertRaises(ValueError):
                    ref.request("/api/save",body)
                self.assertEqual(f.request("/api/save",body)[0],400)
            body=dict(revision=0,settings=dict(client_tls=dict(doh_port=None,doq_port=18530)))
            self.assertEqual(f.api("preview",body),ref.request("/api/preview",body))
            q=dict(body,name="localhost",qtype="AAAA")
            self.assertEqual(f.api("explain",q),ref.request("/api/explain",q))
            result=f.api("save",body)
            other=ref.request("/api/save",body)
            self.assertEqual(f.policy["client_tls"],dict(dot_port=18530,doq_port=18530))
            for folder in [f.workspace/result["folder"],ref.workspace/other["folder"]]:
                self.assertEqual(json.loads((folder/"policy.json").read_text())["client_tls"],{**private,**f.policy["client_tls"]})
            self.assertEqual(json.loads(f.source.read_text()),source)

    def test_web_workspace_and_proxy_override(self):
        f = self.f
        private = f.root/"private"
        private.mkdir(mode=0o700)
        link = f.root/"link"
        link.symlink_to(private)
        for invalid in (link, f.source, f.root/"nonexistent"/"child"):
            result = subprocess.run([*f.cmd,"--web-dir",invalid],cwd=f.root,env=f.env,
                                    timeout=3,capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertFalse((f.root/"child.pid").exists())
        self.assertFalse(list(private.iterdir()))
        f.config.unlink()
        subprocess.run([f.cli,"render",f.source,f.config,"--proxy","off"],check=True,env=f.env)
        with f.running("--proxy","off"):
            self.assertEqual(f.policy["remote_path"],"direct")
            self.assertNotEqual(json.loads(f.source.read_bytes())["remote_path"],"direct")

    def test_migration_sized_synthetic_sets(self):
        import hashlib
        f = self.f
        domains = [f"regexp:^cdn{i}\\.test$" for i in range(147)]
        domains.extend(f"domain:x{i}.test:@sample" for i in range(1260))
        domains.extend(f"suffix{i}.test" for i in range(19920 - len(domains)))
        ips = [f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}/32" for i in range(92349)]

        def load(kind, lines):
            text = "\ufeff" + "\r\n".join(lines)
            digest = hashlib.sha256(text.encode()).hexdigest()
            parsed = f.api("import-set", dict(kind=kind, text=text, sha256=digest))
            self.assertTrue(parsed["matched"])
            self.assertEqual(len(parsed["entries"]), len(lines))
            return parsed["entries"]

        with f.running(standalone=True):
            expressions = load("domain_set", domains)
            self.assertEqual(expressions[:1407], domains[:1407])
            networks = load("ip_set", ips)
            self.assertEqual(networks, ips)
            candidate = dict(revision=0, settings=dict(
                ordered_rules=["remote " + s for s in expressions],
                resolution={"deny_ips": networks}))
            preview = f.api("preview", candidate)
            counts = {item["field"]:item["added"] for item in preview["diff"]["changes"]}
            self.assertEqual(counts, {"ordered_rules":19920, "resolution.deny_ips":92349})
            cases = "cdn146.test A remote 147\nx1259.test AAAA remote -\nsuffix0.test A remote 1408"
            self.assertEqual(f.api("route-check",dict(candidate,cases=cases))["passed"],3)
            self.assertEqual(f.revision,0)
            self.assertFalse(list(f.workspace.glob("draft-*")))

    def test_ordered_replies_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        rules = ["nodata qtype:HTTPS domain:video.test", "refused qtype:TXT full:cdn.video.test",
                 "nxdomain domain:gone.test", "nxdomain qtype:65", "remote domain:video.test"]
        body = dict(revision=0, settings=dict(ordered_rules=rules))
        cases = ("cdn.video.test HTTPS empty 1 via=none cache=none\n"
                 "cdn.video.test TXT refused 2 via=none\n"
                 "gone.test HTTPS nxdomain 3\nother.test HTTPS nxdomain 4\ncdn.video.test A remote 5")
        q = dict(name="cdn.video.test", qtype="HTTPS")
        with f.running():
            bad = dict(revision=0, settings=dict(ordered_rules=["nxdomain qtype:A domain:test"]))
            self.assertEqual(f.request("/api/save", bad)[0], 400)
            with self.assertRaises(ValueError):
                reference.request("/api/save", bad)
            for endpoint, payload in [("preview",body), ("explain",dict(body,**q)),
                                      ("route-check",dict(body,cases=cases))]:
                result = f.api(endpoint,payload)
                self.assertEqual(result,reference.request("/api/"+endpoint,payload))
                if endpoint == "explain":
                    self.assertEqual((result["route"],result["rule"],result["rcode"]),("empty",1,0))
                elif endpoint == "route-check":
                    self.assertEqual(result["passed"],5)
            a,b = f.api("save",body),reference.request("/api/save",body)
            folder = f.workspace/a["folder"]
            self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            self.assertEqual(f.api("state")["settings"]["ordered_rules"],rules)
            self.assertEqual(json.loads(subprocess.check_output([f.cli,"route-check",folder/"policy.json"],input=cases.encode())),result)
            self.assertNotIn("rule",f.api("explain-active",q))
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_typed_routes_cli_and_both_editors(self):
        f=self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p=json.loads(original[0])
        group=dict(name="video", path="remote", upstreams=[p["remote"]])
        rules=["local qtype:A domain:video.test","group:video qtype:AAAA full:cdn.video.test",
               "remote qtype:HTTPS wildcard:*.video.test","nxdomain qtype:65","local domain:video.test"]
        def form(lines):
            return dict(revision=0,settings=dict(ordered_rules=lines,upstream_groups=[group]))
        with f.running():
            for bad in ("remote qtype:AAAA", "remote qtype:PTR full:x.test", "local qtype:65 full:x.test",
                        "group:video qtype:MX bad:test", "local qtype:AAAA qtype:A full:x.test"):
                body=form(rules+[bad])
                self.assertEqual(f.request("/api/save",body)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",body)
            self.assertEqual((f.revision,reference.revision),(0,0))
            body=form(rules)
            cases=("cdn.video.test A local 1 via=direct transport=doh\n"
                   "cdn.video.test AAAA group:video 2 via=socks5 transport=dot\n"
                   "cdn.video.test HTTPS remote 3\nvideo.test HTTPS nxdomain 4 via=none\n"
                   "cdn.video.test TXT local 5")
            report=f.api("route-check",dict(body,cases=cases))
            self.assertEqual(report["passed"],5)
            self.assertEqual(report,reference.request("/api/route-check",dict(body,cases=cases)))
            q=dict(name="cdn.video.test",qtype="AAAA")
            expected=f.api("explain",dict(body,**q))
            self.assertEqual(expected,reference.request("/api/explain",dict(body,**q)))
            self.assertEqual(expected["ordered_trace"]["matches"],
                             [dict(rule=2,kind="full",qtype="AAAA"),dict(rule=5,kind="domain")])
            self.assertNotIn(q["name"],json.dumps(expected))
            self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
            a,b=f.api("save",body),reference.request("/api/save",body)
            folder=f.workspace/a["folder"]
            self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            self.assertEqual(f.api("state")["settings"]["ordered_rules"],rules)
            self.assertEqual(json.loads(subprocess.check_output([f.cli,"route-check",folder/"policy.json"],input=cases.encode())),report)
            self.assertEqual(json.loads(subprocess.check_output([f.cli,"explain",folder/"policy.json",q["name"],q["qtype"]])),expected)
            self.assertNotIn("rule",f.api("explain-active",q))
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_scoped_aaaa_both_editors_and_cli(self):
        f = self.f
        reference = Editor(f.source, f.cli, f.root/"python", None)
        original = f.source.read_bytes(), f.config.read_bytes()
        def draft(revision=0, **changes):
            return dict(revision=revision,settings=dict(resolution=changes))
        with f.running():
            for invalid in [
                dict(aaaa_exceptions=["example.test"]), dict(suppress_aaaa_domains="example.test"),
                dict(suppress_aaaa_domains=["v4.test"],aaaa_exceptions=["notv4.test"]),
                dict(suppress_upstream_aaaa=True,suppress_aaaa_domains=["v4.test"]),
                dict(aaaa_exceptions=["*.bad.test"],suppress_upstream_aaaa=True),
                dict(suppress_aaaa_domains=[False]), dict(aaaa_exceptions=None),
            ]:
                body = draft(**invalid)
                self.assertEqual(f.request("/api/save",body)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",body)
            self.assertEqual((f.revision,reference.revision),(0,0))
            changes = draft(suppress_aaaa_domains=["v4.test"],aaaa_exceptions=["dual.v4.test"])
            preview = f.api("preview",changes)
            self.assertEqual(preview,reference.request("/api/preview",changes))
            self.assertEqual({c["field"] for c in preview["diff"]["changes"]},
                             {"resolution.suppress_aaaa_domains","resolution.aaaa_exceptions"})
            cases = ("v4.test AAAA empty - via=none cache=none ddns=none ttl=none\n"
                     "x.dual.v4.test AAAA remote - via=socks5 transport=dot\n"
                     "v4.test A remote - via=socks5\nnotv4.test AAAA remote")
            batch = f.api("route-check",dict(changes,cases=cases))
            self.assertEqual(batch,reference.request("/api/route-check",dict(changes,cases=cases)))
            self.assertEqual(batch["passed"],4)
            self.assertEqual(f.api("route-check-active",dict(cases=cases))["passed"],3)
            for body in [changes,draft(1,cache_entries=16),
                         draft(2,suppress_upstream_aaaa=True,suppress_aaaa_domains=[]),
                         draft(3,suppress_upstream_aaaa=None,aaaa_exceptions=[],cache_entries=None)]:
                a,b = f.api("save",body), reference.request("/api/save",body)
                folder = f.workspace/a["folder"]
                self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                if body["revision"]==0:
                    output = subprocess.check_output([f.cli,"route-check",folder/"policy.json"],input=cases.encode())
                    self.assertEqual(json.loads(output),batch)
                q = dict(name="dual.v4.test",qtype="AAAA")
                plan = f.api("explain",dict(draft(f.revision),**q))
                self.assertEqual(plan,reference.request("/api/explain",dict(draft(f.revision),**q)))
                self.assertEqual(plan.get("aaaa_exception",False),body["revision"]<3)
                self.assertNotIn("aaaa_exception",f.api("explain-active",q))
            self.assertFalse(f.api("status")["pending"])
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_aaaa_policy_preview_and_restore(self):
        f = self.f
        with f.running():
            def form(flag,rev=0):
                return dict(revision=rev,settings=dict(resolution=dict(suppress_upstream_aaaa=flag)))
            self.assertEqual(f.api("preview",form(False))["diff"]["changes"],[])
            self.assertEqual(f.request("/api/save",form("yes"))[0],400)
            cases="test.cn A local\ntest.cn AAAA empty -\nlocalhost AAAA loopback"
            self.assertEqual(f.api("route-check",dict(form(True),cases=cases))["passed"],3)
            saved=f.api("save",form(True))
            self.assertEqual(saved["diff"]["changes"],[dict(field="resolution.suppress_upstream_aaaa")])
            self.assertEqual(f.api("route-check-active",dict(cases=cases))["passed"],2)
            self.assertTrue(f.api("status")["pending"])
            f.api("save",form(None,1))
            self.assertNotIn("suppress_upstream_aaaa",f.policy["resolution"])
            self.assertFalse(f.api("status")["pending"])

    def test_route_paths_reject_missing_unknown_and_invalid_proxy_config(self):
        f = self.f
        policy = json.loads(f.source.read_bytes())
        del policy["remote_path"]
        for fields in [{}, {"remote_path": None}, {"remote_path": "unknown"},
                       {"remote_path": {"socks5": "missing-port"}},
                       {"remote_path": {"socks5": "192.0.2.1:7890"}}]:
            f.source.write_text(json.dumps({**policy, **fields}))
            result = subprocess.run([f.cli, "route-check", f.source], capture_output=True,
                                    input=b"private.test A remote via=direct", timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)
            self.assertNotIn(b"private.test", result.stderr)

    def test_route_cache_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        sizes = dict(local_cache_entries=0,remote_cache_entries=128,gray_cache_entries=64,
                     fallback_cache_entries=256)
        rules = ["gray domain:gray.test","fallback domain:fb.test"]
        def draft(revision, **resolution):
            return dict(revision=revision,settings=dict(resolution=resolution))
        with f.running():
            for bad in (dict(local_cache_entries=63),dict(remote_cache_entries="64"),
                        dict(gray_cache_entries=0),dict(fallback_cache_entries=128)):
                for path in ("/api/preview","/api/save"):
                    self.assertEqual(f.request(path,draft(0,**bad))[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(path,draft(0,**bad))
            body = draft(0,cache_entries=128,local_ips=["192.0.2.0/24"],**sizes)
            body["settings"]["ordered_rules"]=rules
            cases = ("a.cn A local cache=off cache_source=route\nfb.test A fallback entries=256 cache_source=route\n"
                     "other.test A remote entries=128 cache_source=route\ngray.test AAAA gray entries=64 cache_source=route")
            check = dict(body,cases=cases)
            result = f.api("route-check",check)
            self.assertEqual(result,reference.request("/api/route-check",check))
            self.assertEqual(result["passed"],4)
            q = dict(name="other.test",qtype="A")
            for rev,edit in enumerate([body,draft(1,response_ttl_max=10),
                                       draft(2,**dict.fromkeys(sizes))]):
                preview = f.api("preview",edit)
                self.assertEqual(preview,reference.request("/api/preview",edit))
                fields = {item["field"] for item in preview["diff"]["changes"]}
                self.assertEqual(fields & {"resolution."+k for k in sizes},
                                 set() if rev==1 else {"resolution."+k for k in sizes})
                plan = f.api("explain",dict(edit,**q))
                self.assertEqual(plan,reference.request("/api/explain",dict(edit,**q)))
                self.assertEqual(plan["lookup"]["cache_source"],"route" if rev<2 else "resolution")
                a,b = f.api("save",edit),reference.request("/api/save",edit)
                self.assertEqual((f.workspace/a["folder"]/"mosdns.json").read_bytes(),
                                 (reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual({k:v for k,v in f.policy["resolution"].items() if k in sizes},
                                 sizes if rev<2 else {})
                self.assertEqual(f.api("explain-active",q)["lookup"]["cache_entries"],0)
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_zone_types_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        group = dict(name="zone",path="remote",upstreams=[p["local"],p["remote"]],
                     retry_nodata_types=["NS","SOA"])
        settings = dict(ordered_rules=["group:zone qtype:NS domain:split.test",
                                       "local qtype:SOA domain:split.test"],
                        upstream_groups=[group],
                        resolution=dict(cache_entries=128,cache_bypass_types=["NS"],
                                        cache_bypass_rules=["SOA fresh.split.test"]),
                        filter=dict(enabled=True,response="nodata",
                                    rules=["||ads.split.test^$dnstype=NS|SOA"]))
        body = dict(revision=0, settings=settings)
        with f.running():
            trial = dict(body,name="split.test",qtype="NS",outcomes="NODATA\nNODATA")
            result = f.api("explain",trial)
            self.assertEqual(result,reference.request("/api/explain",trial))
            steps = result["outcome_sample"]["batches"]
            self.assertEqual([s["possibilities"][0]["action"] for s in steps],["next_batch","negative_reply"])
            batch = dict(body,cases="split.test NS group:zone 1 cache=bypass nodata_retry=on\n"
                         "split.test 6 local 2 cache=eligible\nfresh.split.test SOA local 2 cache=bypass\n"
                         "ads.split.test 2 blocked\nads.split.test SOA blocked\nsplit.test A remote")
            report = f.api("route-check",batch)
            self.assertEqual(report["passed"],6,report)
            self.assertEqual(report,reference.request("/api/route-check",batch))
            self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
            a,b = f.api("save",body),reference.request("/api/save",body)
            self.assertEqual((f.workspace/a["folder"]/"mosdns.json").read_bytes(),
                             (reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            self.assertEqual(f.api("state"),reference.request("/api/state",{}))
            self.assertEqual(f.api("explain-active",dict(name="split.test",qtype="NS"))["route"],"remote")
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_caa_routing_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        settings = dict(ordered_rules=["local qtype:CAA domain:split.test"],
                        resolution=dict(cache_entries=128,cache_ttl_max=2),
                        filter=dict(enabled=True,response="nodata",rules=["||blocked.split.test^$dnstype=CAA"]))
        body = dict(revision=0, settings=settings)
        with f.running():
            trial = dict(body,name="split.test",qtype="CAA")
            result = f.api("explain",trial)
            self.assertEqual(result,reference.request("/api/explain",trial))
            self.assertEqual((result["qtype"],result["rule"],result["route"]),(257,1,"local"))
            self.assertTrue(result["lookup"]["cache_bypass_high_type"])
            batch = dict(body,cases="split.test 257 local 1 cache=bypass cache_ttl=off\n"
                         "split.test A remote cache=eligible cache_ttl=2s\nblocked.split.test CAA blocked")
            report = f.api("route-check",batch)
            self.assertEqual(report["passed"],3)
            self.assertEqual(report,reference.request("/api/route-check",batch))
            preview = f.api("preview",body)
            self.assertEqual(preview,reference.request("/api/preview",body))
            self.assertEqual(preview["counts"]["deny_257"],1)
            a,b = f.api("save",body),reference.request("/api/save",body)
            self.assertEqual((f.workspace/a["folder"]/"mosdns.json").read_bytes(),
                             (reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            self.assertEqual(f.api("state"),reference.request("/api/state",{}))
            self.assertEqual(f.api("explain-active",dict(name="split.test",qtype="CAA"))["route"],"remote")
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_typed_filters_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        rules = ["||ads.example^$dnstype=SVCB|HTTPS", "@@||ok.ads.example^$dnstype=HTTPS",
                 "||all.example^", "@@||v4.all.example^$dnstype=A"]
        def draft(lines):
            return dict(revision=0,settings=dict(filter=dict(enabled=True, response="nodata", rules=lines)))
        with f.running():
            for op in ("/api/preview", "/api/save"):
                bad = draft(rules + ["||private.test^$dnstype=HTTPS|~TXT"])
                self.assertEqual(f.request(op,bad)[0],400)
                with self.assertRaises(ValueError):
                    reference.request(op,bad)
            self.assertEqual((f.revision, reference.revision), (0,0))
            body = draft(rules)
            q = dict(name="ads.example", qtype="SVCB")
            plan = f.api("explain",dict(body,**q))
            self.assertEqual(plan, reference.request("/api/explain",dict(body,**q)))
            self.assertEqual((plan["route"],plan["rcode"]),("blocked",0))
            cases = ("ads.example SVCB blocked via=none\nads.example A remote\n"
                     "ok.ads.example HTTPS remote\nv4.all.example A remote\nv4.all.example AAAA blocked")
            batch = dict(body, cases=cases)
            result = f.api("route-check",batch)
            self.assertEqual(result,reference.request("/api/route-check",batch))
            self.assertEqual(result["passed"],5)
            preview = f.api("preview",body)
            self.assertEqual(preview,reference.request("/api/preview",body))
            for key in ("deny", "deny_64", "deny_65", "allow_1", "allow_65"):
                self.assertEqual(preview["counts"][key],1)
            a,b = f.api("save",body),reference.request("/api/save",body)
            left,right = f.workspace/a["folder"],reference.workspace/b["folder"]
            self.assertEqual((left/"mosdns.json").read_bytes(),(right/"mosdns.json").read_bytes())
            self.assertEqual(f.api("state"),reference.request("/api/state",{}))
            self.assertEqual(f.api("state")["settings"]["filter"],body["settings"]["filter"])
            self.assertEqual(f.api("explain-active",q)["route"],"remote")
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_manual_ptr_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        with f.running():
            invalid = dict(revision=0, settings=dict(records=dict(ptr=["192.0.2.7 private.test ttl=86401"])))
            for action in ("/api/preview", "/api/save"):
                status, _, response = f.request(action, invalid)
                self.assertEqual(status, 400)
                self.assertNotIn("private.test", str(response))
                with self.assertRaises(ValueError):
                    reference.request(action, invalid)
            rows = ["192.0.2.7 private.test ttl=0", "2001:db8::7 node.test ttl=86400"]
            body = dict(revision=0, settings=dict(records=dict(ptr=rows)))
            for addr, ttl in [("192.0.2.7", 0), ("2001:db8::7", 86400)]:
                req = dict(body, name=addr, qtype="PTR")
                report = f.api("explain", req)
                self.assertEqual(report, reference.request("/api/explain", req))
                self.assertEqual(report["ptr"], dict(source="manual", ttl=ttl))
                self.assertNotIn(".test", str(report))
            req = dict(body, cases="192.0.2.7 PTR static_ptr ptr_target=other.test ptr_ttl=0s\n"
                       "2001:db8::7 PTR static_ptr ptr_target=node.test ptr_ttl=86400s")
            batch = f.api("route-check", req)
            self.assertEqual(batch, reference.request("/api/route-check", req))
            self.assertEqual(batch["passed"], 1)
            self.assertIs(batch["failures"][0]["ptr_target_mismatch"], True)
            self.assertNotIn(".test", str(batch))
            preview = f.api("preview", body)
            self.assertEqual(preview, reference.request("/api/preview", body))
            self.assertNotIn("private.test", str(preview["diff"]))
            a, b = f.api("save", body), reference.request("/api/save", body)
            self.assertEqual((f.workspace/a["folder"]/"mosdns.json").read_bytes(),
                             (reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            state = f.api("state")
            self.assertEqual(state, reference.request("/api/state", {}))
            self.assertEqual(state["settings"]["records"]["ptr"], rows)
            self.assertEqual(f.api("explain-active", dict(name="192.0.2.7", qtype="PTR"))["route"], "refused")
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_local_rr_ptr_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        rows = ["dual.home.arpa 0 A 192.0.2.8","dual.home.arpa 86400 AAAA 2001:db8::8"]
        q = dict(name="8.2.0.192.in-addr.arpa",qtype="PTR")
        with f.running():
            for bad in [None,1,"true",True]:
                settings = dict(records=dict(local_rr=rows + ["other.home.arpa 5 A 192.0.2.8"],
                                             ptr_from_local_rr=bad))
                request = dict(revision=0,settings=settings)
                for action in ("/api/preview","/api/save"):
                    status, _, response = f.request(action,request)
                    self.assertEqual(status,400)
                    self.assertNotIn("home.arpa",str(response))
                    with self.assertRaises(ValueError):
                        reference.request(action,request)
            for rev,source,seconds in [(0,"none","none"),(1,"local_rr","0s"),(2,"manual","60s"),(3,"none","none")]:
                settings = dict(records=dict(local_rr=rows,ptr_from_local_rr=rev in (1,2),
                                             ptr=["192.0.2.8 owner.home.arpa"] if rev==2 else []))
                body = dict(revision=rev,settings=settings)
                preview = f.api("preview",body)
                self.assertEqual(preview,reference.request("/api/preview",body))
                if rev==0:
                    baseline=preview["diff"]["after_sha256"]
                if rev==1:
                    self.assertEqual(preview["diff"]["changes"],[dict(field="records.ptr_from_local_rr")])
                if rev==3:
                    self.assertEqual(preview["diff"]["after_sha256"],baseline)
                plan = f.api("explain",dict(body,**q))
                self.assertEqual(plan,reference.request("/api/explain",dict(body,**q)))
                route = "refused" if source=="none" else "static_ptr"
                cases = f"{q['name']} PTR {route} ptr_source={source} ptr_ttl={seconds} via=none"
                batch = f.api("route-check",dict(body,cases=cases))
                self.assertEqual(batch,reference.request("/api/route-check",dict(body,cases=cases)))
                self.assertEqual(batch["passed"],1)
                self.assertNotIn("home.arpa",json.dumps([plan,batch,preview["diff"]]))
                a,b=f.api("save",body),reference.request("/api/save",body)
                left=f.workspace/a["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                state = f.api("state")
                self.assertEqual(state,reference.request("/api/state",{}))
                self.assertEqual(state["settings"]["records"].get("ptr_from_local_rr",False),rev in (1,2))
                self.assertEqual(json.loads(subprocess.check_output([f.cli,"route-check",left/"policy.json"],input=cases.encode())),batch)
                self.assertEqual(f.api("explain-active",q)["route"],"refused")
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_local_address_ttl_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        rows = ["dual.home.arpa 0 A 192.0.2.12", "dual.home.arpa 0 A 192.0.2.13",
                "dual.home.arpa 86400 AAAA 2001:db8::12"]
        with f.running():
            for invalid in [dict(local_rr=rows,hosts=["dual.home.arpa 192.0.2.23"]),
                            dict(local_rr=["dual.home.arpa 12 A 2001:db8::12"]),
                            dict(local_rr=rows+["dual.home.arpa 1 A 192.0.2.25"])]:
                body = dict(revision=0,settings=dict(records=invalid))
                for endpoint in ("/api/preview","/api/save"):
                    self.assertEqual(f.request(endpoint,body)[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(endpoint,body)
            for rev,items in enumerate([rows,rows[:1],[]]):
                body = dict(revision=rev, settings=dict(records=dict(local_rr=items)))
                q = dict(name="dual.home.arpa",qtype="AAAA")
                plan = f.api("explain",dict(body,**q))
                self.assertEqual(plan,reference.request("/api/explain",dict(body,**q)))
                if items:
                    count = 1 if rev == 0 else 0
                    self.assertEqual(plan["local_rr"],dict(count=count,ttl=86400 if count else None))
                    cases = (f"dual.home.arpa A static local_rr=0s local_count={2-rev}\n"
                             f"dual.home.arpa AAAA static local_count={count}")
                else:
                    self.assertEqual(plan["route"],"refused")
                    cases = "dual.home.arpa A refused local_count=none"
                batch = f.api("route-check",dict(body,cases=cases))
                self.assertEqual(batch,reference.request("/api/route-check",dict(body,cases=cases)))
                self.assertFalse(batch["failures"])
                preview = f.api("preview",body)
                self.assertEqual(preview,reference.request("/api/preview",body))
                for value in ("192.0.2.12", "2001:db8::12"):
                    self.assertNotIn(value,json.dumps([plan,preview["diff"],batch]))
                a,b = f.api("save",body),reference.request("/api/save",body)
                left = f.workspace/a["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual(f.policy["records"]["local_rr"],items)
                self.assertEqual(f.api("explain-active",q)["route"],"refused")
                self.assertEqual(json.loads(subprocess.check_output([f.cli,"route-check",left/"policy.json"],input=cases.encode())),batch)
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_local_rr_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        with f.running():
            for bad in (None, "test", [False], ["home.test 60 TXT a\nb.test 0 MX 0 c.test"],
                        ["home.test 0 TXT yes","home.test 10 TXT no"],
                        ["home.test 60 MX 5 ."],
                        ["home.test 60 MX 0 .","home.test 60 MX 5 private-target.test"],
                        ["home.test 0 SOA ns.test admin.zone.test 0 1 2 3"],
                        ["home.test 60 SOA ns.test admin.zone.test 0 1 2 3 4"] * 2,
                        ["home.test 60 NS 192.0.2.2"],
                        ["home.test 0 NS ns.test","HOME.test 0 NS NS.test"],
                        ["home.test 60 CAA 1 issue ca.test"],
                        ["home.test 60 CAA 0 issue ;","home.test 60 CAA 128 issue ca.test"],
                        ["home.test 2 HTTPS 0 other.test"], ["_dns.home.arpa 2 SVCB 1 ns.test port=0"],
                        ["_sip._udp.home.arpa 90 SRV 1 2 65536 invalid.test"],
                        ["_sip._udp.home.arpa 90 SRV 0 0 0 .", "_sip._udp.home.arpa 90 SRV 1 2 53 x.test"]):
                invalid = dict(revision=0,settings=dict(records=dict(local_rr=bad)))
                for action in ("/api/preview","/api/save"):
                    self.assertEqual(f.request(action,invalid)[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(action,invalid)
            rows=["check.home.arpa 0 TXT hidden-data","check.home.arpa 300 MX 5 mail.home.arpa",
                  "check.home.arpa 300 MX 5 private-target.test","no-mail.home.arpa 0 MX 0 .",
                  "check.home.arpa 86400 SOA secret.test mailbox.zone.test 0 1 2 3 4294967295",
                  "check.home.arpa 0 NS private-ns.test","check.home.arpa 0 NS other.test",
                  "check.home.arpa 86400 CAA 0 issue private-issuer.test",
                  "check.home.arpa 86400 CAA 128 issuewild ;",
                  "check.home.arpa 0 HTTPS 1 . alpn=h2,h3 port=8443",
                  "_dns.home.arpa 120 SVCB 1 private-target.test port=853",
                  "_sip._tcp.home.arpa 90 SRV 1 2 5060 private-target.test",
                  "_sip._udp.home.arpa 0 SRV 0 0 0 ."]
            q = dict(name="check.home.arpa",qtype="TXT")
            for rev, items in enumerate((rows, [])):
                body = dict(revision=rev,settings=dict(records=dict(local_rr=items)))
                plan = f.api("explain",dict(body,**q))
                self.assertEqual(plan,reference.request("/api/explain",dict(body,**q)))
                if items:
                    self.assertEqual(plan["local_rr"],dict(count=1,ttl=0))
                    cases = ("check.home.arpa MX static local_rr=300s\ncheck.home.arpa A static local_rr=nodata\n"
                             "check.home.arpa HTTPS static binding=owner local_rr=0s\n"
                             "_dns.home.arpa SVCB static binding=target local_rr=120s\n"
                             "_sip._tcp.home.arpa SRV static srv=targets local_rr=90s\n"
                             "_sip._udp.home.arpa 33 static srv=unavailable local_rr=0s")
                    service = dict(body, name="_sip._tcp.home.arpa", qtype="SRV")
                    report = f.api("explain",service)
                    self.assertEqual(report,reference.request("/api/explain",service))
                    self.assertEqual(report["local_rr"],dict(count=1,ttl=90,srv="targets"))
                    self.assertNotIn("private-target",json.dumps(report))
                    svc = dict(body, name="_dns.home.arpa", qtype="SVCB")
                    report = f.api("explain",svc)
                    self.assertEqual(report,reference.request("/api/explain",svc))
                    self.assertEqual(report["local_rr"],dict(count=1,ttl=120,binding="target"))
                    self.assertNotIn("private-target",json.dumps(report))
                    batch=f.api("route-check",dict(body,cases=cases))
                    self.assertEqual(batch["passed"],6)
                    self.assertEqual(batch,reference.request("/api/route-check",dict(body,cases=cases)))
                    for owner, expected in [("check.home.arpa",dict(mode="targets",minimum=5,preferred=2)),
                                            ("no-mail.home.arpa",dict(mode="null"))]:
                        mx = dict(body, name=owner, qtype="MX")
                        report = f.api("explain",mx)
                        self.assertEqual(report,reference.request("/api/explain",mx))
                        self.assertEqual(report["local_rr"]["mx"],expected)
                        self.assertNotIn("private-target",str(report))
                    req = dict(body,cases="check.home.arpa MX static mx=5:private-target.test,5:mail.home.arpa\n"
                               "no-mail.home.arpa MX static mx=null local_rr=0s\n"
                               "check.home.arpa MX static mx=5:wrong.test,5:mail.home.arpa")
                    batch = f.api("route-check",req)
                    self.assertEqual(batch,reference.request("/api/route-check",req))
                    self.assertEqual(batch["passed"],2)
                    self.assertIs(batch["failures"][0]["mx_mismatch"],True)
                    self.assertNotIn("private-target",str(batch))
                    self.assertNotIn("wrong.test",str(batch))
                    soa = dict(body, name="check.home.arpa", qtype="SOA")
                    report = f.api("explain",soa)
                    self.assertEqual(report,reference.request("/api/explain",soa))
                    self.assertEqual(report["local_rr"],dict(count=1,ttl=86400,
                        soa=dict(serial=0,refresh=1,retry=2,expire=3,minimum=4294967295)))
                    req = dict(body,cases="check.home.arpa SOA static soa_serial=0 local_rr=86400s\n"
                               "check.home.arpa SOA static soa=secret.test:mailbox.zone.test:0:1:2:3:4294967295\n"
                               "check.home.arpa SOA static soa=wrong.test:mailbox.zone.test:0:1:2:3:4294967295\n"
                               "check.home.arpa SOA static soa_serial=1")
                    batch = f.api("route-check",req)
                    self.assertEqual(batch,reference.request("/api/route-check",req))
                    self.assertEqual(batch["passed"],2)
                    self.assertIs(batch["failures"][0]["soa_mismatch"],True)
                    self.assertIs(batch["failures"][1]["soa_serial_mismatch"],True)
                    for token in ("secret.test","wrong.test","mailbox.zone.test"):
                        self.assertNotIn(token,str([report,batch]))
                    ns = dict(body, name="check.home.arpa", qtype="NS")
                    report = f.api("explain",ns)
                    self.assertEqual(report,reference.request("/api/explain",ns))
                    self.assertEqual(report["local_rr"],dict(count=2,ttl=0))
                    req = dict(body,cases="check.home.arpa NS static ns=other.test,private-ns.test local_rr=0s\n"
                               "check.home.arpa NS static ns=private-ns.test,wrong.test")
                    batch = f.api("route-check",req)
                    self.assertEqual(batch,reference.request("/api/route-check",req))
                    self.assertEqual(batch["passed"],1)
                    self.assertIs(batch["failures"][0]["ns_mismatch"],True)
                    self.assertNotIn("private-ns",str([report,batch]))
                    self.assertNotIn("wrong.test",str(batch))
                    caa = dict(body, name="check.home.arpa", qtype="CAA")
                    report = f.api("explain", caa)
                    self.assertEqual(report,reference.request("/api/explain",caa))
                    self.assertEqual(report["local_rr"], dict(count=2,ttl=86400,caa=dict(issue=1,issuewild=1)))
                    req = dict(body,cases="check.home.arpa CAA static caa=128:issuewild:;,0:issue:private-issuer.test\n"
                               "check.home.arpa CAA static caa=0:issue:wrong.test,128:issuewild:;")
                    batch = f.api("route-check",req)
                    self.assertEqual(batch,reference.request("/api/route-check",req))
                    self.assertEqual(batch["passed"],1)
                    self.assertIs(batch["failures"][0]["caa_mismatch"],True)
                    self.assertNotIn("private-issuer",str([report,batch]))
                    self.assertNotIn("wrong.test",str(batch))
                else:
                    self.assertEqual(plan["route"],"refused")
                preview = f.api("preview",body)
                self.assertEqual(preview,reference.request("/api/preview",body))
                self.assertIn(dict(field="records.local_rr",added=len(items),removed=len(rows)-len(items)),preview["diff"]["changes"])
                self.assertNotIn("hidden-data",json.dumps([plan,preview["diff"]]))
                self.assertNotIn("private-issuer",json.dumps(preview["diff"]))
                self.assertNotIn("mailbox.zone.test",json.dumps(preview["diff"]))
                self.assertNotIn("private-ns",json.dumps(preview["diff"]))
                a,b = f.api("save",body),reference.request("/api/save",body)
                left = f.workspace/a["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual(f.policy["records"]["local_rr"],items)
                self.assertEqual(f.api("explain-active",q)["route"],"refused")
                self.assertEqual(json.loads(subprocess.check_output([f.cli,"explain",left/"policy.json",q["name"],"TXT"])),plan)
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_required_proxy_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        group = dict(name="secure",path="require_socks5",upstreams=[p["local"],p["remote"]])
        body = dict(revision=0,settings=dict(default="group:secure",upstream_groups=[group],
                    remote_path=dict(socks5="127.0.0.1:17654")))
        with f.running():
            for path in ("direct",dict(socks5="192.168.2.3:16666")):
                invalid = dict(body,settings=dict(body["settings"],remote_path=path))
                for action in ("/api/preview","/api/save"):
                    self.assertEqual(f.request(action,invalid)[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(action,invalid)
            q = dict(name="private.test",qtype="A")
            plan = f.api("explain",dict(body,**q))
            self.assertEqual(plan,reference.request("/api/explain",dict(body,**q)))
            self.assertEqual(plan["lookup"]["group_path"],"require_socks5")
            self.assertNotIn("17654",json.dumps(plan))
            cases = "private.test A group:secure group_path=require_socks5 via=socks5"
            batch = f.api("route-check",dict(body,cases=cases))
            self.assertEqual(batch["passed"],1)
            self.assertEqual(batch,reference.request("/api/route-check",dict(body,cases=cases)))
            self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
            a,b = f.api("save",body),reference.request("/api/save",body)
            self.assertEqual((f.workspace/a["folder"]/"mosdns.json").read_bytes(),
                             (reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            self.assertEqual(f.api("state"),reference.request("/api/state",{}))
            self.assertEqual(f.policy["upstream_groups"],[group])
            self.assertNotIn("group_path",f.api("explain-active",q)["lookup"])
            # A partial edit must still enforce the saved group's mode.
            off = dict(revision=1,settings=dict(remote_path="direct"))
            self.assertEqual(f.request("/api/save",off)[0],400)
            with self.assertRaises(ValueError):
                reference.request("/api/save",off)
            self.assertEqual(f.revision,1)
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_group_cache_bypass_types_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        def draft(revision, **opts):
            group = dict(name="edge",path="direct",upstreams=[p["local"]],**opts)
            return dict(revision=revision,settings=dict(default="group:edge",upstream_groups=[group],
                        resolution=dict(cache_entries=128,cache_bypass_types=["AAAA"],cache_ttl_max=5)))
        with f.running():
            for bad in (None, [], ["CAA"], ["TXT","TXT"], ["private.test"], ["PTR"], ["txt"], 16):
                body = draft(0,cache_bypass_types=bad)
                for action in ("/api/preview","/api/save"):
                    status, _, report = f.request(action,body)
                    self.assertEqual(status,400)
                    self.assertNotIn("private.test",str(report))
                    with self.assertRaises(ValueError):
                        reference.request(action,body)
            body = draft(0,cache_entries=0,cache_bypass_types=["TXT"])
            self.assertEqual(f.request("/api/save",body)[0],400)
            with self.assertRaises(ValueError):
                reference.request("/api/save",body)
            for rev,opts in enumerate([dict(cache_bypass_types=["TXT","NS"]),{}]):
                body = draft(rev,**opts)
                q = dict(name="other.test",qtype="TXT")
                report = f.api("explain",dict(body,**q))
                self.assertEqual(report,reference.request("/api/explain",dict(body,**q)))
                state = "matched" if not rev else "off"
                self.assertEqual(report["lookup"]["group_cache_type"],state)
                self.assertFalse(report["lookup"]["cache_bypass_type_match"])
                self.assertEqual(report["lookup"]["cache_eligible"],bool(rev))
                batch = dict(body,cases=f"other.test TXT group:edge group_cache_type={state}\n"
                             f"other.test AAAA group:edge group_cache_type={'unmatched' if not rev else 'off'} cache=bypass")
                result = f.api("route-check",batch)
                self.assertEqual(result,reference.request("/api/route-check",batch))
                self.assertEqual(result["passed"],2)
                self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
                a,b = f.api("save",body),reference.request("/api/save",body)
                folder = f.workspace/a["folder"]
                self.assertEqual((folder/"mosdns.json").read_bytes(),
                                 (reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual(f.policy["upstream_groups"],body["settings"]["upstream_groups"])
                self.assertNotIn("group_cache_type",f.api("explain-active",q)["lookup"])
                self.assertEqual(json.loads(subprocess.check_output([f.cli,"route-check",folder/"policy.json"],
                                 input=batch["cases"].encode())),result)
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_group_cache_cli_and_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        def draft(rev, **opts):
            group = dict(name="edge",path="direct",upstreams=[p["local"]],**opts)
            return dict(revision=rev,settings=dict(default="group:edge",upstream_groups=[group],
                                                  resolution=dict(cache_entries=128)))
        with f.running():
            for bad in (None, -1, 1, 63, 65, 1000064, True, "64"):
                body = draft(0, cache_entries=bad)
                self.assertEqual(f.request("/api/save",body)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",body)
            for rev, size in enumerate((0,64,None)):
                body = draft(rev,**({} if size is None else dict(cache_entries=size)))
                want = 128 if size is None else size
                q = dict(name="other.test",qtype="AAAA")
                plan = f.api("explain",dict(body,**q))
                self.assertEqual(plan,reference.request("/api/explain",dict(body,**q)))
                self.assertEqual(plan["lookup"]["cache_entries"],want)
                self.assertEqual(plan["lookup"]["cache_source"],"resolution" if size is None else "group")
                cases = f"other.test AAAA group:edge entries={want}\nlocalhost A loopback entries=none"
                batch = f.api("route-check",dict(body,cases=cases))
                self.assertEqual(batch["passed"],2)
                self.assertEqual(batch,reference.request("/api/route-check",dict(body,cases=cases)))
                self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
                a,b = f.api("save",body),reference.request("/api/save",body)
                folder = f.workspace/a["folder"]
                self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual(f.policy["upstream_groups"],body["settings"]["upstream_groups"])
                self.assertEqual(json.loads(subprocess.check_output([f.cli,"route-check",folder/"policy.json"],input=cases.encode())),batch)
                self.assertEqual(f.api("explain-active",q)["lookup"]["cache_entries"],0)
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_group_ttl_cli_and_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        def draft(rev, **opts):
            group = dict(name="edge",path="direct",upstreams=[json.loads(original[0])["local"]],**opts)
            return dict(revision=rev,settings=dict(default="group:edge",upstream_groups=[group],
                        resolution=dict(cache_entries=128,cache_ttl_max=15,response_ttl_max=30)))
        with f.running():
            for invalid in [dict(cache_entries=0,cache_ttl_max=1),dict(response_ttl_max=None),
                            dict(cache_ttl_max=0),dict(response_ttl_max=86401)]:
                body = draft(0,**invalid)
                self.assertEqual(f.request("/api/save",body)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",body)
            for rev,(opts,storage,response) in enumerate([
                    (dict(cache_ttl_max=4,response_ttl_max=2),4,2),
                    (dict(cache_ttl_max=20,response_ttl_max=86400),15,30),
                    ({},15,30)]):
                body = draft(rev,**opts)
                query = dict(body,name="other.test",qtype="AAAA")
                plan = f.api("explain",query)
                self.assertEqual(plan,reference.request("/api/explain",query))
                for key,cap in (("cache_ttl_max",storage),("response_ttl_max",response)):
                    self.assertEqual(plan["lookup"][key],cap)
                    self.assertEqual(plan["lookup"].get("group_"+key),opts.get(key))
                cases = f"other.test AAAA group:edge cache_ttl={storage}s ttl={response}s"
                batch = f.api("route-check",dict(body,cases=cases))
                self.assertEqual(batch["passed"],1)
                self.assertEqual(batch,reference.request("/api/route-check",dict(body,cases=cases)))
                self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
                a,b = f.api("save",body),reference.request("/api/save",body)
                folder = f.workspace/a["folder"]
                self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual(f.policy["upstream_groups"],body["settings"]["upstream_groups"])
                self.assertEqual(json.loads(subprocess.check_output([f.cli,"route-check",folder/"policy.json"],input=cases.encode())),batch)
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_group_cname_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        def draft(names):
            group = dict(name="edge", path="direct", upstreams=[p["local"],p["remote"]],
                         answer_deny_cnames=names)
            return dict(revision=0, settings=dict(default="group:edge", upstream_groups=[group]))
        with f.running():
            for bad in [None, [], ["bad.test","Bad.Test"], ["*.bad.test"], ["bad.test."], ["test"]]:
                for action in ("/api/preview","/api/save"):
                    self.assertEqual(f.request(action,draft(bad))[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(action,draft(bad))
            body = draft(["Bad.Test"])
            q = dict(name="other.test",qtype="A",cname_targets="edge.bad.test.")
            plan = f.api("explain",dict(body,**q))
            self.assertEqual(plan,reference.request("/api/explain",dict(body,**q)))
            self.assertEqual(plan["cname_sample"],dict(count=1,group_matched=1,decision="next_batch"))
            batch = dict(body,cases="other.test A group:edge group_cname=deny")
            self.assertEqual(f.api("route-check",batch)["passed"],1)
            self.assertEqual(f.api("route-check",batch),reference.request("/api/route-check",batch))
            preview = f.api("preview",body)
            self.assertEqual(preview,reference.request("/api/preview",body))
            self.assertNotIn("bad.test",json.dumps([preview["diff"],plan]).lower())
            a,b = f.api("save",body),reference.request("/api/save",body)
            folder = f.workspace/a["folder"]
            self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            self.assertEqual(f.policy["upstream_groups"],body["settings"]["upstream_groups"])
            cmd = [f.cli,"explain",folder/"policy.json",q["name"],"A","--cname-targets"]
            self.assertEqual(json.loads(subprocess.check_output(cmd,input=q["cname_targets"].encode())),plan)
            self.assertNotIn("group_cname_suffixes",f.api("explain-active",q)["lookup"])
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_group_denied_answers_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        def draft(rev, **fields):
            g = dict(name="edge",path="direct",upstreams=[p["local"],p["remote"]],**fields)
            return dict(revision=rev,settings=dict(default="group:edge",upstream_groups=[g]))
        with f.running():
            for bad in [None, [], ["192.0.2.9/24"], ["2001:db8::/129"], ["::1"]*65]:
                body = draft(0,answer_deny_ips=bad)
                for action in ("/api/preview","/api/save"):
                    self.assertEqual(f.request(action,body)[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(action,body)
            deny = dict(answer_deny_ips=["192.0.2.7","2001:db8:1::/48"])
            allow = dict(answer_allow_ips=["192.0.2.0/24","2001:db8::/32"])
            q = dict(name="other.test",qtype="A",answer_ips="192.0.2.7 192.0.2.8")
            for rev,(mode,fields) in enumerate([("deny",deny),("both",{**allow,**deny}),("allow",allow),("off",{})]):
                body = draft(rev,**fields)
                plan = f.api("explain",dict(body,**q))
                self.assertEqual(plan,reference.request("/api/explain",dict(body,**q)))
                sample = plan["answer_sample"]
                self.assertEqual(sample.get("group_denied"),1 if rev < 2 else None)
                self.assertEqual(sample["decision"],["next_batch","next_batch","eligible","unchecked"][rev])
                cases = f"other.test A group:edge group_ips={mode}"
                batch = f.api("route-check",dict(body,cases=cases))
                self.assertEqual(batch["passed"],1)
                self.assertEqual(batch,reference.request("/api/route-check",dict(body,cases=cases)))
                preview = f.api("preview",body)
                self.assertEqual(preview,reference.request("/api/preview",body))
                self.assertNotIn("192.0.2.7",json.dumps([preview["diff"],plan]))
                a,b = f.api("save",body),reference.request("/api/save",body)
                folder = f.workspace/a["folder"]
                self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual(f.policy["upstream_groups"],body["settings"]["upstream_groups"])
                cmd = [f.cli,"explain",folder/"policy.json",q["name"],"A","--answer-ips"]
                self.assertEqual(json.loads(subprocess.check_output(cmd,input=q["answer_ips"].encode())),plan)
                self.assertNotIn("answer_deny_check",f.api("explain-active",q)["lookup"])
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_group_answer_ranges_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        def draft(ips):
            g = dict(name="edge",path="direct",upstreams=[p["local"],p["remote"]],answer_allow_ips=ips)
            return dict(revision=0,settings=dict(default="group:edge",upstream_groups=[g]))
        with f.running():
            for invalid in [None, [], ["::/0","0.0.0.0/0"], ["192.0.2.7/24"], ["::1"]*65]:
                self.assertEqual(f.request("/api/save",draft(invalid))[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",draft(invalid))
            body = draft(["192.0.2.0/24","2001:db8::/32"])
            q = dict(name="other.test",qtype="A",answer_ips="192.0.2.1 198.51.100.1")
            report = f.api("explain",dict(body,**q))
            self.assertEqual(report,reference.request("/api/explain",dict(body,**q)))
            self.assertEqual(report["answer_sample"],dict(count=2,outside=1,decision="next_batch"))
            self.assertNotIn("192.0.2.",json.dumps(report))
            self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
            a,b = f.api("save",body),reference.request("/api/save",body)
            folder = f.workspace/a["folder"]
            self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
            self.assertEqual(f.api("state"),reference.request("/api/state",{}))
            cmd = [f.cli,"explain",folder/"policy.json",q["name"],"A","--answer-ips"]
            self.assertEqual(json.loads(subprocess.check_output(cmd,input=q["answer_ips"].encode())),report)
            self.assertNotIn("answer_allow_check",f.api("explain-active",q)["lookup"])
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_group_standby_in_both_editors(self):
        f = self.f
        reference = Editor(f.source, f.cli, f.root/"python", None)
        original = f.source.read_bytes(), f.config.read_bytes()
        p = json.loads(original[0])
        def draft(revision, **options):
            group = dict(name="edge",path="remote",upstreams=[p["local"],p["remote"]], **options)
            return dict(revision=revision,settings=dict(default="group:edge",upstream_groups=[group]))
        with f.running():
            for invalid in [draft(0,always_standby=v) for v in (None,1,"yes")] + [draft(0,always_standby=True,concurrent=2)]:
                for action in ("/api/preview","/api/save"):
                    self.assertEqual(f.request(action,invalid)[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(action,invalid)
            for revision, options in enumerate(({"always_standby":True},{"always_standby":False},{})):
                body = draft(revision,**options)
                q = dict(name="plain.test",qtype="A",outcomes="NODATA")
                plan = f.api("explain",dict(body,**q))
                self.assertEqual(plan,reference.request("/api/explain",dict(body,**q)))
                eager = options.get("always_standby",False)
                self.assertIs(plan["lookup"]["always_standby"],eager)
                second = plan["outcome_sample"]["batches"][1]
                self.assertEqual(second["state"],"missing")
                self.assertEqual(second["trigger"],"standby" if eager else "threshold_only")
                self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
                a,b = f.api("save",body),reference.request("/api/save",body)
                left, right = f.workspace/a["folder"], reference.workspace/b["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(),(right/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertNotIn("always_standby",f.api("explain-active",dict(name="plain.test",qtype="A"))["lookup"])
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_empty_address_cli_and_both_editors(self):
        f = self.f
        reference = Editor(f.source, f.cli, f.root/"python", None)
        original = f.source.read_bytes(), f.config.read_bytes()
        p = json.loads(original[0])
        group = dict(name="edge",path="remote",retry_rcodes=[],upstreams=[p["local"],p["remote"]])
        def draft(rev, flag, **extra):
            item = dict(group,retry_empty_address=flag,**extra)
            return dict(revision=rev,settings=dict(default="group:edge",upstream_groups=[item]))
        with f.running():
            for invalid in [draft(0,bad) for bad in (None,1,"yes",[])] + [draft(0,True,concurrent=2)]:
                self.assertEqual(f.request("/api/save",invalid)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",invalid)
            for bad in [draft(0,False,retry_address_type="A"),
                        *(draft(0,True,retry_address_type=t) for t in ("",None,"both","aaaa",28,["A"]))]:
                self.assertEqual(f.request("/api/save",bad)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",bad)
            for revision, (flag, scope) in enumerate(((True,None),(True,"A"),(True,"AAAA"),(False,None))):
                extra = dict(retry_address_type=scope) if scope else {}
                body = draft(revision,flag,**extra)
                self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
                a,b = f.api("save",body),reference.request("/api/save",body)
                folder = f.workspace/a["folder"]
                self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                for kind in ("A","AAAA","TXT"):
                    q = dict(name="other.test",qtype=kind,outcomes="NODATA\nNODATA")
                    request = dict(draft(revision+1,flag,**extra),**q)
                    plan = f.api("explain",request)
                    self.assertEqual(plan,reference.request("/api/explain",request))
                    cmd = [f.cli,"explain",folder/"policy.json",q["name"],kind,"--outcomes"]
                    self.assertEqual(plan,json.loads(subprocess.check_output(cmd,input=q["outcomes"].encode())))
                    self.assertIs(plan["lookup"]["retry_empty_address"],flag)
                    types = [scope] if scope else (["A","AAAA"] if flag else [])
                    self.assertEqual(plan["lookup"]["retry_address_types"], types)
                    first,last = plan["outcome_sample"]["batches"]
                    self.assertEqual(first["possibilities"][0]["action"],"next_batch" if kind in types else "negative_reply")
                    self.assertEqual(last["possibilities"][0]["action"],"negative_reply")
                self.assertNotIn("retry_empty_address",f.api("explain-active",dict(name="other.test",qtype="A"))["lookup"])
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_typed_nodata_in_both_editors(self):
        f = self.f
        reference = Editor(f.source, f.cli, f.root/"python", None)
        original = f.source.read_bytes(), f.config.read_bytes()
        p = json.loads(original[0])
        def draft(rev, **extra):
            item = dict(name="edge",path="remote",upstreams=[p["local"],p["remote"]],**extra)
            return dict(revision=rev,settings=dict(default="group:edge",upstream_groups=[item]))
        with f.running():
            for bad in ([],None,["AAAA"],["TXT","TXT"],["TXT",1],"TXT"):
                body = draft(0,retry_nodata_types=bad)
                self.assertEqual(f.request("/api/save",body)[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/save",body)
            for rev, extra in enumerate([dict(retry_nodata_types=["TXT","HTTPS"]),{}]):
                body = draft(rev,**extra)
                self.assertEqual(f.api("preview",body),reference.request("/api/preview",body))
                a,b = f.api("save",body),reference.request("/api/save",body)
                folder = f.workspace/a["folder"]
                self.assertEqual((folder/"mosdns.json").read_bytes(),(reference.workspace/b["folder"]/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                for kind in ("HTTPS","TXT","AAAA","SVCB"):
                    q = dict(draft(rev+1,**extra),name="x.test",qtype=kind,outcomes="NODATA\nNODATA")
                    plan = f.api("explain",q)
                    self.assertEqual(plan,reference.request("/api/explain",q))
                    cmd = [f.cli,"explain",folder/"policy.json",q["name"],kind,"--outcomes"]
                    self.assertEqual(plan,json.loads(subprocess.check_output(cmd,input=q["outcomes"].encode())))
                    self.assertEqual(plan["lookup"]["retry_nodata_types"],extra.get("retry_nodata_types",[]))
                    first,last = plan["outcome_sample"]["batches"]
                    retry = extra and kind in ("TXT","HTTPS")
                    self.assertEqual(first["possibilities"][0]["action"],"next_batch" if retry else "negative_reply")
                    self.assertEqual(last["possibilities"][0]["action"],"negative_reply")
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_group_retry_codes_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        group = dict(name="edge", path="remote", upstreams=[p["local"],p["remote"]])
        def draft(rev, changes):
            return dict(revision=rev, settings=dict(default="group:edge", upstream_groups=[dict(group, **changes)]))
        with f.running():
            for bad in (None, ["NXDOMAIN","NXDOMAIN"], ["NODATA"], ["unknown"], "SERVFAIL", [5]):
                for op in ("/api/preview", "/api/save"):
                    body = draft(0,dict(retry_rcodes=bad))
                    self.assertEqual(f.request(op,body)[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(op,body)
            self.assertEqual((f.revision, reference.revision), (0,0))
            q = dict(name="other.test", qtype="A", outcomes="NXDOMAIN\nREFUSED")
            for revision, codes in enumerate((["NXDOMAIN","SERVFAIL"], [], None)):
                body = draft(revision, {} if codes is None else dict(retry_rcodes=codes))
                plan = f.api("explain",dict(body,**q))
                self.assertEqual(plan, reference.request("/api/explain",dict(body,**q)))
                self.assertEqual(plan["lookup"]["retry_rcodes"], codes if codes is not None else ["SERVFAIL","REFUSED"])
                action = plan["outcome_sample"]["batches"][0]["possibilities"][0]["action"]
                self.assertEqual(action, "next_batch" if revision == 0 else "negative_reply")
                self.assertEqual(f.api("preview",body), reference.request("/api/preview",body))
                a, b = f.api("save",body), reference.request("/api/save",body)
                left, right = f.workspace/a["folder"], reference.workspace/b["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(), (right/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertNotIn("retry_rcodes", f.api("explain-active",dict(name="other.test",qtype="A"))["lookup"])
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()),original)

    def test_cache_bypass_types_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        with f.running():
            q = dict(name="verify.test", qtype="TXT")
            for bad in (["TXT", "TXT"], ["A", "PTR"], "TXT", [False], None):
                invalid = dict(revision=0, settings=dict(resolution=dict(cache_bypass_types=bad)))
                for action in ("/api/preview", "/api/save"):
                    self.assertEqual(f.request(action, invalid)[0], 400)
                    with self.assertRaises(ValueError):
                        reference.request(action, invalid)
            for rev, types in enumerate((["TXT","AAAA"], [])):
                body = dict(revision=rev, settings=dict(resolution=dict(cache_entries=128,
                            cache_bypass_types=types)))
                plan = f.api("explain", dict(body, **q))
                self.assertEqual(plan, reference.request("/api/explain", dict(body, **q)))
                self.assertEqual(plan["lookup"]["cache_eligible"], not types)
                preview = f.api("preview", body)
                self.assertEqual(preview, reference.request("/api/preview", body))
                self.assertIn(dict(field="resolution.cache_bypass_types", added=len(types),
                                   removed=2-len(types)), preview["diff"]["changes"])
                saved = f.api("save", body)
                legacy = reference.request("/api/save", body)
                self.assertEqual((f.workspace/saved["folder"]/"mosdns.json").read_bytes(),
                                 (reference.workspace/legacy["folder"]/"mosdns.json").read_bytes())
                state = f.api("state")
                self.assertEqual(state, reference.request("/api/state", {}))
                self.assertEqual(state["settings"]["resolution"].get("cache_bypass_types", []), types)
                self.assertNotIn("cache_bypass_type_match", f.api("explain-active", q)["lookup"])
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_scoped_cache_rules_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        q = dict(name="_acme-challenge.verify.test", qtype="TXT")
        with f.running():
            for bad in (None, "TXT verify.test", [False], ["TXT *.verify.test"],
                        ["TXT verify.test", "TXT VERIFY.test"]):
                body = dict(revision=0, settings=dict(resolution=dict(cache_bypass_rules=bad)))
                for action in ("/api/preview", "/api/save"):
                    status, _, error = f.request(action, body)
                    self.assertEqual(status, 400)
                    self.assertNotIn("verify.test", str(error).lower())
                    with self.assertRaises(ValueError) as exc:
                        reference.request(action, body)
                    self.assertNotIn("verify.test", str(exc.exception).lower())
            for revision, rows in enumerate(([], ["TXT _acme-challenge.verify.test"], [])):
                body = dict(revision=revision, settings=dict(resolution=dict(
                    cache_bypass_rules=rows, cache_entries=128, cache_ttl_max=8)))
                preview = f.api("preview", body)
                self.assertEqual(preview, reference.request("/api/preview", body))
                self.assertNotIn("verify.test", json.dumps(preview["diff"]))
                if not revision:
                    baseline = preview["diff"]["after_sha256"]
                else:
                    self.assertEqual(preview["diff"]["changes"], [dict(field="resolution.cache_bypass_rules",
                                     added=len(rows), removed=1-len(rows))])
                if revision == 2:
                    self.assertEqual(preview["diff"]["after_sha256"], baseline)
                plan = f.api("explain", dict(body, **q))
                self.assertEqual(plan, reference.request("/api/explain", dict(body, **q)))
                self.assertEqual(plan["lookup"].get("cache_bypass_rule_match"), True if rows else None)
                self.assertEqual(plan["lookup"]["cache_eligible"], not rows)
                cases = q["name"] + " TXT remote " + ("cache=bypass cache_rule=matched cache_ttl=off"
                                                       if rows else "cache=eligible cache_rule=off cache_ttl=8s")
                batch = f.api("route-check", dict(body, cases=cases))
                self.assertEqual(batch, reference.request("/api/route-check", dict(body, cases=cases)))
                self.assertEqual(batch["passed"], 1)
                saved = f.api("save", body)
                legacy = reference.request("/api/save", body)
                left, right = f.workspace/saved["folder"], reference.workspace/legacy["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(), (right/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"), reference.request("/api/state", {}))
                self.assertEqual(f.api("state")["settings"]["resolution"].get("cache_bypass_rules", []), rows)
                self.assertNotIn("cache_bypass_rule_match", f.api("explain-active", q)["lookup"])
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_suffix_storage_ttl_both_editors_and_cli(self):
        self.check_suffix_limits("cache_ttl_limits", "cache_suffix_ttl_max",
                                 "cache_suffix_ttl=1s cache_ttl=1s ttl=off",
                                 "cache_suffix_ttl=off cache_ttl=off ttl=off")

    def test_suffix_response_ttl_both_editors_and_cli(self):
        self.check_suffix_limits("response_ttl_limits", "suffix_ttl_max",
                                 "suffix_ttl=1s ttl=1s", "suffix_ttl=off ttl=off")

    def check_suffix_limits(self, field, key, enabled, cleared):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        q = dict(name="child.fast.test", qtype="AAAA")
        with f.running():
            for bad in (None, "fast.test 1", [False], ["fast.test 0"], ["fast.test 1", "Fast.test 2"]):
                body = dict(revision=0, settings=dict(resolution={field:bad, "cache_entries":128}))
                for action in ("/api/preview", "/api/save"):
                    status, _, error = f.request(action, body)
                    self.assertEqual(status, 400)
                    self.assertNotIn("fast.test", str(error))
                    with self.assertRaises(ValueError):
                        reference.request(action, body)
            for revision, limits in enumerate((["Fast.Test 86400", "child.fast.test 1"], [])):
                body = dict(revision=revision, settings=dict(resolution={field:limits, "cache_entries":128}))
                preview = f.api("preview", body)
                self.assertEqual(preview, reference.request("/api/preview", body))
                self.assertIn(dict(field=f"resolution.{field}", added=0 if revision else 2,
                                   removed=2 if revision else 0), preview["diff"]["changes"])
                self.assertNotIn("fast.test", json.dumps(preview["diff"]).lower())
                plan = f.api("explain", dict(body, **q))
                self.assertEqual(plan, reference.request("/api/explain", dict(body, **q)))
                self.assertEqual(plan["lookup"].get(key), 1 if limits else None)
                self.assertTrue(plan["lookup"]["cache_eligible"])
                cases = "child.fast.test AAAA remote cache=eligible " + (enabled if limits else cleared)
                batch = f.api("route-check", dict(body, cases=cases))
                self.assertEqual(batch, reference.request("/api/route-check", dict(body, cases=cases)))
                self.assertEqual(batch["passed"], 1)
                left = f.workspace/f.api("save", body)["folder"]
                right = reference.workspace/reference.request("/api/save", body)["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(), (right/"mosdns.json").read_bytes())
                self.assertEqual(json.loads(subprocess.check_output([f.cli,"route-check",left/"policy.json"],input=cases.encode())),batch)
                self.assertEqual(f.api("state"), reference.request("/api/state", {}))
                self.assertEqual(f.api("state")["settings"]["resolution"].get(field, []), limits)
                self.assertNotIn(key, f.api("explain-active", q)["lookup"])
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_ddns_limits_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        q = dict(name="child.fast.test", qtype="AAAA")
        with f.running():
            for bad in (None, "fast.test 1", [False], ["fast.test 0"], ["fast.test 1", "Fast.test 2"]):
                body = dict(revision=0, settings=dict(resolution=dict(ddns_limits=bad)))
                for action in ("/api/preview", "/api/save"):
                    status, _, error = f.request(action, body)
                    self.assertEqual(status, 400)
                    self.assertNotIn("fast.test", str(error))
                    with self.assertRaises(ValueError):
                        reference.request(action, body)
            rows = ["Fast.Test 3600", "child.fast.test 1"]
            for revision, limits in enumerate((rows, [])):
                body = dict(revision=revision, settings=dict(resolution=dict(ddns_limits=limits, cache_entries=128)))
                preview = f.api("preview", body)
                self.assertEqual(preview, reference.request("/api/preview", body))
                self.assertIn(dict(field="resolution.ddns_limits", added=0 if revision else 2,
                                   removed=2 if revision else 0), preview["diff"]["changes"])
                self.assertNotIn("fast.test", json.dumps(preview["diff"]).lower())
                plan = f.api("explain", dict(body, **q))
                self.assertEqual(plan, reference.request("/api/explain", dict(body, **q)))
                self.assertEqual(plan["lookup"]["ddns_ttl"], 1 if limits else None)
                self.assertEqual(plan["lookup"]["cache_eligible"], not limits)
                cases = "child.fast.test AAAA remote " + ("cache=bypass ddns=1s" if limits else "cache=eligible ddns=off")
                batch = f.api("route-check", dict(body, cases=cases))
                self.assertEqual(batch, reference.request("/api/route-check", dict(body, cases=cases)))
                self.assertEqual(batch["passed"], 1)
                saved = f.api("save", body)
                legacy = reference.request("/api/save", body)
                left = f.workspace/saved["folder"]
                right = reference.workspace/legacy["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(), (right/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"), reference.request("/api/state", {}))
                self.assertEqual(f.api("state")["settings"]["resolution"].get("ddns_limits", []), limits)
                self.assertFalse(f.api("explain-active", q)["lookup"]["ddns_enabled"])
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_cache_bypass_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        with f.running():
            q = dict(name="x.fresh.test", qtype="A")
            for bad in (["*.test"], ["x.test", "bad"], "x.test", [False], None):
                invalid = dict(revision=0, settings=dict(resolution=dict(cache_bypass_domains=bad)))
                for action in ("/api/preview", "/api/save"):
                    self.assertEqual(f.request(action, invalid)[0], 400)
                    with self.assertRaises(ValueError):
                        reference.request(action, invalid)
            for revision, entries in enumerate((["fresh.test"], [])):
                settings = dict(resolution=dict(cache_bypass_domains=entries))
                if not revision:
                    settings["resolution"]["cache_entries"] = 64
                body = dict(revision=revision, settings=settings)
                plan = f.api("explain", dict(body, **q))
                self.assertEqual(plan, reference.request("/api/explain", dict(body, **q)))
                self.assertEqual(plan["lookup"]["cache_eligible"], not entries)
                self.assertFalse(plan["lookup"]["ddns_enabled"])
                preview = f.api("preview", body)
                self.assertEqual(preview, reference.request("/api/preview", body))
                self.assertIn(dict(field="resolution.cache_bypass_domains", added=1-revision,
                                   removed=revision), preview["diff"]["changes"])
                self.assertNotIn("fresh.test", json.dumps(preview["diff"]))
                saved = f.api("save", body)
                legacy = reference.request("/api/save", body)
                left = f.workspace/saved["folder"]
                right = reference.workspace/legacy["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(), (right/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"), reference.request("/api/state", {}))
                self.assertEqual(f.policy["resolution"]["cache_entries"], 64)
                self.assertNotIn("cache_bypass_match", f.api("explain-active", q)["lookup"])
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_cache_ttl_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        with f.running():
            for bad in (0, 86401, -1, True, "3", 1.5, 3):
                invalid = dict(revision=0, settings=dict(resolution=dict(
                    cache_entries=0 if bad == 3 else 128, cache_ttl_max=bad)))
                for action in ("/api/preview", "/api/save"):
                    self.assertEqual(f.request(action, invalid)[0], 400)
                    with self.assertRaises(ValueError):
                        reference.request(action, invalid)
            q = dict(name="other.test", qtype="A")
            for revision, cap in enumerate((86400, 1, None)):
                body = dict(revision=revision, settings=dict(resolution=dict(cache_entries=128, cache_ttl_max=cap)))
                plan = f.api("explain", dict(body, **q))
                self.assertEqual(plan, reference.request("/api/explain", dict(body, **q)))
                self.assertEqual(plan["lookup"]["cache_ttl_max"], cap)
                preview = f.api("preview", body)
                self.assertEqual(preview, reference.request("/api/preview", body))
                self.assertIn({"field":"resolution.cache_ttl_max"}, preview["diff"]["changes"])
                saved = f.api("save", body)
                legacy = reference.request("/api/save", body)
                left = f.workspace/saved["folder"]
                right = reference.workspace/legacy["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(), (right/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"), reference.request("/api/state", {}))
                self.assertIsNone(f.api("explain-active", q)["lookup"]["cache_ttl_max"])
            self.assertNotIn("cache_ttl_max", f.policy["resolution"])
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_response_ttl_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        with f.running():
            for bad in (0, 86401, -1, True, "3", 1.5):
                invalid = dict(revision=0, settings=dict(resolution=dict(response_ttl_max=bad)))
                for action in ("/api/preview", "/api/save"):
                    self.assertEqual(f.request(action, invalid)[0], 400)
                    with self.assertRaises(ValueError):
                        reference.request(action, invalid)
            q = dict(name="other.test", qtype="A")
            for revision, cap in enumerate((86400, 1, None)):
                body = dict(revision=revision, settings=dict(resolution=dict(response_ttl_max=cap)))
                result = f.api("explain", dict(body, **q))
                self.assertEqual(result, reference.request("/api/explain", dict(body, **q)))
                self.assertEqual(result["lookup"].get("effective_ttl_max"), cap)
                preview = f.api("preview", body)
                self.assertEqual(preview, reference.request("/api/preview", body))
                self.assertEqual(preview["diff"]["changes"], [{"field":"resolution.response_ttl_max"}])
                saved = f.api("save", body)
                legacy = reference.request("/api/save", body)
                left = f.workspace/saved["folder"]
                right = reference.workspace/legacy["folder"]
                self.assertEqual((left/"mosdns.json").read_bytes(), (right/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"), reference.request("/api/state", {}))
                self.assertEqual(f.api("status")["pending"], cap is not None)
                self.assertNotIn("response_ttl_max", f.api("explain-active", q)["lookup"])
            self.assertNotIn("response_ttl_max", f.policy["resolution"])
        self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_upstream_connection_settings_in_both_editors(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        p = json.loads(original[0])
        dot = dict(p["remote"],enable_pipeline=True,idle_timeout=7)
        doh = dict(p["local"],idle_timeout=3600)
        group = dict(name="edge",path="remote",upstreams=[doh,dot])
        with f.running():
            for settings in [dict(remote=dict(idle_timeout=8)),dict(local=dict(enable_pipeline=True)),
                             dict(remote=dict(enable_pipeline="false")),dict(local=dict(idle_timeout=0)),
                             dict(remote_secondary=dict(doh,idle_timeout=3601)),
                             dict(upstream_groups=[dict(group,upstreams=[doh,dict(dot,enable_pipeline=False)])])]:
                body = dict(revision=0, settings=settings)
                for action in ["/api/preview","/api/save"]:
                    self.assertEqual(f.request(action,body)[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(action,body)
            self.assertEqual((f.revision,reference.revision),(0,0))
            body = dict(revision=0, settings=dict(remote=dict(enable_pipeline=True,idle_timeout=7),
                        local=dict(idle_timeout=3600),remote_secondary=doh,local_secondary=dot,
                        upstream_groups=[group],default="group:edge"))
            q = dict(name="other.test",qtype="A")
            predicted = f.api("explain",dict(body,**q))
            self.assertEqual(predicted,reference.request("/api/explain",dict(body,**q)))
            first,last = predicted["lookup"]["upstreams"]
            self.assertEqual(first["idle_timeout"],3600)
            self.assertTrue(last["enable_pipeline"])
            self.assertEqual((last["idle_timeout"],last["path"]),(7,"socks5"))
            preview = f.api("preview",body)
            self.assertEqual(preview,reference.request("/api/preview",body))
            self.assertEqual({c["field"] for c in preview["diff"]["changes"]},
                             {"default","local.idle_timeout","remote.enable_pipeline","remote.idle_timeout",
                              "local_secondary","remote_secondary","upstream_groups"})
            for i in range(2):
                saved = f.api("save",body)
                legacy = reference.request("/api/save",body)
                left = f.workspace/saved.pop("folder")
                right = reference.workspace/legacy.pop("folder")
                self.assertEqual(saved,legacy)
                self.assertEqual((left/"mosdns.json").read_bytes(),(right/"mosdns.json").read_bytes())
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual(f.api("status")["pending"],i==0)
                active = f.api("explain-active",q)["lookup"]["upstreams"][0]
                self.assertNotIn("enable_pipeline",active)
                self.assertNotIn("idle_timeout",active)
                body = dict(revision=1,settings=dict(local=dict(idle_timeout=None),
                            remote=dict(enable_pipeline=None,idle_timeout=None),
                            local_secondary=None,remote_secondary=None,upstream_groups=[],default="remote"))
            self.assertEqual(f.policy["remote"],p["remote"])
            self.assertEqual(f.policy["local"],p["local"])
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_doh3_proxy_conflicts_rejected_even_without_form_validation(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        h3 = dict(transport="doh3", server_name="third.test", dial_ip="203.0.113.8",
                  port=443, doh_path="/group/h3")
        p = json.loads(original[0])
        group = dict(name="media",path="remote",concurrent=2,upstreams=[p["local"],p["remote"],h3])
        with f.running(standalone=True):
            for settings in [dict(remote=h3),dict(remote_secondary=h3),dict(upstream_groups=[group])]:
                request = dict(revision=0,settings=settings)
                for action in ["/api/preview", "/api/save"]:
                    self.assertEqual(f.request(action,request)[0],400)
                    with self.assertRaises(ValueError):
                        reference.request(action,request)
            self.assertEqual((f.revision,reference.revision),(0,0))
            self.assertFalse(list(f.workspace.glob("draft-*")))
            self.assertFalse(list(reference.workspace.iterdir()))
            request = dict(revision=0, settings=dict(local_secondary=h3),
                           cases="news.cn A local via=direct transport=doh+doh3")
            result = f.api("route-check",request)
            self.assertEqual(result,reference.request("/api/route-check",request))
            self.assertEqual(result["passed"],1)
        self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)

    def test_route_checks_compare_draft_and_startup_without_writes(self):
        f = self.f
        reference = Editor(f.source, f.cli, f.root/"python", None)
        group = dict(name="media",path="direct",upstreams=[json.loads(f.source.read_bytes())["local"]])
        settings = dict(upstream_groups=[group],
                        ordered_rules=[r"group:media regexp:^cdn\d+\.test$", "nxdomain qtype:65",
                                       "local domain:example.test:@keep", "local keyword:trusted"])
        cases = "cdn7.test A group:media 1\nx.test HTTPS nxdomain 2\nexample.test A remote -\ntrusted.test 28 local"
        body = dict(revision=0, settings=settings, cases=cases)
        with f.running():
            for text, passed in [(cases,4),(cases.replace("group:media","group:other"),3),
                                 (cases.replace("local","local -"),3)]:
                request = dict(body,cases=text)
                response = f.api("route-check",request)
                self.assertEqual(response,reference.request("/api/route-check",request))
                self.assertNotIn(".test",json.dumps(response))
                self.assertEqual(response["passed"],passed)
            self.assertEqual(f.api("route-check-active",dict(cases=cases))["passed"],1)
            text = "cdn7.test A group:media 1 via=direct transport=doh\nx.test HTTPS nxdomain 2 via=none transport=none\nexample.test A remote via=socks5 transport=dot"
            request = dict(body, cases=text)
            self.assertEqual(f.api("route-check",request)["passed"],3)
            request["settings"] = dict(settings, remote_path="direct")
            response = f.api("route-check", request)
            self.assertEqual(response, reference.request("/api/route-check", request))
            self.assertEqual(response["failures"][0]["via"], "direct")
            self.assertEqual(response["failures"][0]["expected_via"], "socks5")
            self.assertEqual(f.api("route-check-active",dict(cases=text))["passed"],1)
            cache_cases = "cdn7.test A group:media cache=bypass ddns=3600s\nexample.test A remote cache=eligible ddns=unmatched"
            resolution = dict(cache_entries=10, ddns_domains=["cdn7.test"],ddns_ttl=3600)
            request = dict(body,cases=cache_cases,settings=dict(settings,resolution=resolution))
            result = f.api("route-check",request)
            self.assertEqual(result,reference.request("/api/route-check",request))
            self.assertEqual(result["passed"],2)
            active = f.api("route-check-active",dict(cases=cache_cases))
            self.assertEqual(active["passed"],0)
            self.assertTrue(all(r["cache"] == r["ddns"] == "off" for r in active["failures"]))
            self.assertEqual(f.request("/api/route-check-active",body)[0],400)
            for bad in [dict(cases=1),dict(revision=1),dict(extra=True),dict(cases="bad..test A remote")]:
                self.assertEqual(f.request("/api/route-check",dict(body,**bad))[0],400)
                with self.assertRaises(ValueError):
                    reference.request("/api/route-check",dict(body,**bad))
            self.assertEqual((f.revision,reference.revision),(0,0))
            self.assertFalse(list(reference.workspace.iterdir()))
            self.assertFalse(list(f.workspace.glob("draft-*")))

    def test_unsaved_route_preview_matches_python_without_writes(self):
        f = self.f
        original = f.source.read_bytes(), f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", None)
        settings = {"ordered_rules":["gray keyword:cdn","fallback domain:example"],
                    "resolution":{"local_ips":["192.0.2.0/24"],"fallback_always_standby":False,
                                  "fallback_require_all":True,"fallback_threshold_ms":220},
                    "filter":{"enabled":True,"rules":["ads.example"]}}
        with f.running():
            for name, kind, expected in [("ads.example","A","blocked"),
                                         ("cdn.example","AAAA","gray"),
                                         ("api.example","HTTPS","fallback"),
                                         ("unknown.home.arpa","A","refused")]:
                body = dict(revision=0, settings=settings, name=name, qtype=kind)
                result = f.api("explain",body)
                self.assertEqual(result, reference.request("/api/explain", body))
                self.assertEqual(result["route"], expected)
                self.assertNotIn(name, json.dumps(result))
                if expected == "fallback":
                    self.assertEqual(result["lookup"]["fallback"]["threshold_ms"],220)
            for change in ({"name":"bad name"},{"qtype":"bogus"},{"revision":1},
                           {"qtype":28},{"extra":True},{"settings":{"resolution":{"fallback_threshold_ms":0}}}):
                with self.assertRaises(ValueError):
                    reference.request("/api/explain", {**body, **change})
                self.assertEqual(f.request("/api/explain", {**body, **change})[0],400)
            self.assertEqual(f.revision,0)
            self.assertEqual(reference.revision,0)
            self.assertFalse(list(reference.workspace.iterdir()))
            self.assertFalse(list(f.workspace.glob("draft-*")))
            self.assertEqual((f.source.read_bytes(), f.config.read_bytes()), original)

    def test_python_and_rust_policy_round_trip(self):
        f = self.f
        original = f.source.read_bytes(),f.config.read_bytes()
        reference = Editor(f.source, f.cli, f.root/"python", f.log)
        with f.running("--web-log", f.log):
            for action in ("state","logs","metrics"):
                self.assertEqual(f.api(action), reference.request("/api/"+action, {}))
            endpoint = json.loads(original[0])["local"]
            group = {"name":"media","path":"remote","upstreams":[endpoint]}
            for revision, settings in enumerate([
                {"upstream_groups":[group],"default":"group:media"},
                {"upstream_groups":[dict(group,path="direct")],"ordered_rules":["group:media domain:one.test"]},
                {"upstream_groups":[],"default":"remote","ordered_rules":[]},
                {"filter":{"enabled": True,"rules":["private.test","! 備註","private.test",""]},
                 "records":{"hosts":["nas.home.arpa 192.0.2.4"],"ptr_from_hosts":True},
                 "query_log":True,"resolution":{"cache_entries":100,"cache_log":True,"upstream_log":True,"suppress_upstream_aaaa":True}},
                {"records":{"wildcard_hosts":["*.home.arpa 192.0.2.9 2001:db8::9"]}},
                {"records":{"disable_hosts":True}},
                {"records":{"disable_hosts":False}},
                {"records":{"wildcard_hosts":[]}},
                {"local":{"doh_path":"/profile/resolver"},"ordered_rules":["gray keyword:cdn","fallback domain:cn"],
                 "resolution":{"fallback_threshold_ms":250,"fallback_always_standby":False,
                               "fallback_require_all":True,"local_ips":["192.0.2.0/24"]}},
                {"listen_port":21553,"local":{"transport":"dot","port":8853,"doh_path":None},
                 "remote":{"dial_ip":"192.0.2.123","server_name":"alt.example"},
                 "records":{"ptr_from_hosts":False},"resolution":{"suppress_upstream_aaaa":None,"cache_entries":None,"cache_log":None,"upstream_log":None,"fallback_threshold_ms":None,
                 "fallback_always_standby":None,"fallback_require_all":None},
                 "filter":{"enabled":True,"rules":["! 備註","private.test"]}},
            ]):
                body = {"revision":revision, "settings":settings}
                preview = f.api("preview",body)
                self.assertEqual(preview, reference.request("/api/preview",body))
                result = f.api("save",body)
                other = reference.request("/api/save",body)
                a,b = f.workspace/result.pop("folder"), reference.workspace/other.pop("folder")
                self.assertEqual(result,other)
                self.assertEqual(f.api("state"),reference.request("/api/state",{}))
                self.assertEqual(json.loads((a/"policy.json").read_bytes()),json.loads((b/"policy.json").read_bytes()))
                self.assertEqual((a/"mosdns.json").read_bytes(), (b/"mosdns.json").read_bytes())
                subprocess.run([f.cli,"check",a/"policy.json",a/"mosdns.json"],check=True,env=f.env,capture_output=True)
                self.assertEqual(f.request("/api/save",body)[0],400)
                self.assertEqual((f.source.read_bytes(),f.config.read_bytes()),original)
                self.assertEqual(f.api("state")["port"],15353)

    @unittest.skipUnless(shutil.which("node"), "optional Node test")
    def test_original_ui_handlers(self):
        f = self.f
        f.log.write_bytes(f.log.read_bytes().replace(b"query.private.example",b"ads.example"))
        with f.running("--web-log", f.log):
            session = {"origin":f.origin,"token":f.token}
            subprocess.run(["node", ROOT/"tests/ui.mjs"],check=True,timeout=30,input=json.dumps(session).encode())
            self.assertEqual(f.revision,5)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--binary"]:
        BIN = Path(sys.argv[2]).resolve(strict=True)
        del sys.argv[1:3]
    unittest.main()
