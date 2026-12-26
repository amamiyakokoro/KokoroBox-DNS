"""Exercise the actual local HTTP server with a disposable private workspace."""
import contextlib
import hashlib
import http.client
import io
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web"))
from server import Editor, Server, LIMIT, summarize

BIN = ROOT / "target/debug/kokorobox-dns"


class WebTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.source = self.folder / "source.json"
        self.original = (ROOT / "examples/policy.json").read_bytes()
        self.source.write_bytes(self.original)
        self.drafts = self.folder / "drafts"
        self.log = self.folder / "dns.log"
        self.log.touch()
        self.editor = Editor(self.source, BIN, self.drafts, self.log)
        server = Server(self.editor)
        self.assertEqual(server.server_address[0], "127.0.0.1")
        self.host, self.port = server.server_address
        self.origin = f"http://{self.host}:{self.port}"
        self.headers = {"Origin": self.origin, "Content-Type": "application/json",
                        "Authorization": "Bearer " + self.editor.token}
        thread = threading.Thread(target=server.serve_forever, args=(.02,))
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def workspace_entries(self):
        return list(self.drafts.iterdir())

    def request(self, path, body=None, method="POST", **headers):
        client = http.client.HTTPConnection(self.host, self.port, timeout=4)
        try:
            headers = {k: v for k, v in {**self.headers, **headers}.items() if v is not None}
            payload = body if isinstance(body, bytes) else json.dumps(body or {}).encode()
            client.request(method, path, body=payload if method == "POST" else None, headers=headers)
            r = client.getresponse()
            self.assertIsNone(r.getheader("Access-Control-Allow-Origin"))
            return r.status, r.headers, r.read()
        finally:
            client.close()

    def test_source_versions_match_cli_and_refuse_damaged_files(self):
        raw = b"\xef\xbb\xbf# test\r\nfull:private.test:@cn\r\nregexp:^cdn\\d+\\.test$\r\n"
        data = dict(source="media-1",target="group:media",text=raw.decode(),
                    sha256=hashlib.sha256(raw).hexdigest())
        for patch in [dict(source="../x"),dict(target="group:../a"),dict(source=""),
                      dict(sha256="a"*63),dict(sha256="f"*64),dict(file="private.test")]:
            self.assertEqual(self.request("/api/source-add",dict(data,**patch))[0],400)
        self.assertEqual(self.request("/api/source-add",data,Origin="https://example.org")[0],403)
        self.assertEqual(self.workspace_entries(),[])
        code, _, response = self.request("/api/source-add",data)
        self.assertEqual(code,200)
        self.assertNotIn(b"private.test",response)
        saved = json.loads(response)
        self.assertTrue(saved["matched"])
        self.assertEqual(saved["sha256"],data["sha256"])
        version = saved["version"]
        repeat = subprocess.check_output([BIN,"source-add",self.drafts,"media-1","group:media",data["sha256"]],input=raw)
        self.assertEqual(saved,json.loads(repeat))
        file, = self.workspace_entries()
        self.assertEqual(file.stat().st_mode & 0o777,0o600)
        self.assertEqual(file.read_bytes().split(b"\n",1)[1],raw)
        self.assertEqual(json.loads(self.request("/api/sources")[2]),dict(versions=[saved],invalid=0))
        show = dict(version=version)
        checked = json.loads(subprocess.check_output([BIN,"source-show",self.drafts,version]))
        self.assertEqual(json.loads(self.request("/api/source-show",show)[2]),checked)
        self.assertEqual(checked["entries"],["full:private.test:@cn",r"regexp:^cdn\d+\.test$"])
        for value in ["../policy.json", version.upper(), version[:-1], "0"*64]:
            self.assertEqual(self.request("/api/source-show",dict(version=value))[0],400)
        original = file.read_bytes()
        for damaged in [original.replace(b"media-1",b"media-2"),original[:-1],
                        original.replace(b"private.test",b"changed.test")]:
            file.write_bytes(damaged)
            self.assertEqual(self.request("/api/source-show",show)[0],400)
            self.assertEqual(self.request("/api/source-add",data)[0],400)
            self.assertEqual(file.read_bytes(),damaged)
        file.unlink()
        file.symlink_to(self.source)
        self.assertEqual(self.request("/api/source-show",show)[0],400)
        self.assertEqual(json.loads(self.request("/api/sources")[2]),dict(versions=[],invalid=1))
        self.assertEqual(self.source.read_bytes(),self.original)
        self.assertEqual(self.editor.revision,0)

    def test_history_revalidates_saved_pair_and_review(self):
        def post(action, status=200, **body):
            code,_,payload = self.request("/api/"+action,body)
            self.assertEqual(code,status,(action,code,payload[:160]))
            return json.loads(payload)
        first = post("save",revision=0,settings=dict(local_domains=["recovery.test"],query_log=True))["folder"]
        other = post("save",revision=1,settings=dict(query_log=False))["folder"]
        self.assertCountEqual([r["id"] for r in post("drafts")["drafts"]],[first,other])
        check = json.loads(subprocess.check_output([BIN,"draft-check",self.drafts,first]))
        request=dict(id=first,revision=2,policy_sha256=check["policy_sha256"])
        for name in ("../"+first,"session.json","draft-../../x",first+"/policy.json"):
            post("draft-plan",400,id=name)
        post("draft-restore",400,**request)
        plan=post("draft-plan",id=first)
        self.assertEqual(plan["diff"]["changes"],[{"field":"query_log"}])
        self.assertNotIn("recovery.test",json.dumps(plan))
        for patch in [dict(revision=1),dict(revision=True),dict(policy_sha256="1"*64),dict(id=other)]:
            post("draft-restore",400,**{**request,**patch})
        config=self.drafts/first/"mosdns.json"
        original=config.read_bytes()
        config.write_bytes(b"{}")
        post("draft-restore",400,**request)
        config.unlink()
        config.symlink_to(self.drafts/other/"mosdns.json")
        post("draft-plan",400,id=first)
        config.unlink()
        config.write_bytes(original)
        config.chmod(0o600)
        link=self.drafts/"draft-aaaaaaaaaaaaaaaa"
        link.symlink_to(self.drafts/first)
        post("draft-plan",400,id=link.name)
        self.assertEqual(len(post("drafts")["drafts"]),2)
        link.unlink()
        post("draft-plan",id=first)
        self.assertEqual(self.editor.revision,2)
        self.assertEqual(len(self.workspace_entries()),2)
        restored=post("draft-restore",**request)
        self.assertEqual(restored["revision"],3)
        self.assertNotIn(restored["folder"],(first,other))
        self.assertEqual((self.drafts/restored["folder"]/"mosdns.json").read_bytes(),original)
        self.assertTrue(post("state")["settings"]["query_log"])
        post("draft-restore",400,**request)
        self.assertEqual(self.source.read_bytes(),self.original)

    def test_ptr_zone_draft(self):
        def save(rev, entries):
            return self.request("/api/save", {"revision":rev,"settings":{"records":{"ptr_nxdomain":entries}}})
        self.assertEqual(save(0, ["example.org"])[0],400)
        for rev, entries in enumerate([["127.in-addr.arpa"],[]]):
            code, _, raw = save(rev, entries)
            self.assertEqual(code,200)
            self.assertEqual(json.loads(raw)["diff"]["changes"],[{"field":"records.ptr_nxdomain"}])
        self.assertEqual(self.source.read_bytes(),self.original)

    def test_opt_in_fallback(self):
        edit = {"revision":0, "settings":{"default":"fallback"}}
        self.assertEqual(self.request("/api/save",edit)[0],400)
        edit["settings"]["resolution"] = {"local_ips":["192.0.2.0/24"]}
        self.assertEqual(self.request("/api/save",edit)[0],200)
        self.assertEqual(json.loads(self.request("/api/state")[2])["settings"]["default"],"fallback")
        self.assertEqual(self.source.read_bytes(),self.original)

    def test_ordered_group_edits(self):
        local = dict(transport="doh", server_name="192.0.2.12", dial_ip="192.0.2.12", port=443)
        remote = dict(transport="dot", server_name="dns.test", dial_ip="198.51.100.32", port=853)
        rules = ["remote full:secret.example.cn", r"remote regexp:^api\d+\.test$",
                 "local domain:foo.example:@cn", "local domain:cn"]
        for bad in [{"remote_secondary":dict(remote, dial_ip="127.0.0.1", port=self.port)},
                    {"local_secondary":dict(local, server_name="192.0.2.44")},
                    {"remote_secondary":list(remote.values())}, {"ordered_rules":["local regexp:.*"]},
                    {"default":"gray"}]:
            self.assertEqual(self.request("/api/save", {"revision":0,"settings":bad})[0],400)
        body = {"revision":0, "settings":dict(local_secondary=local, remote_secondary=remote,
                ordered_rules=rules, default="gray", resolution={"local_ips":["192.0.2.0/24"]})}
        def submit(action, payload):
            code, _, raw = self.request("/api/" + action, payload)
            self.assertEqual(code, 200)
            return json.loads(raw)
        preview = submit("preview", body)
        for value in ("secret.example.cn","192.0.2.12","dns.test"):
            self.assertNotIn(value, str(preview))
        self.assertEqual(submit("save",body)["diff"], preview["diff"])
        state = submit("state",{})["settings"]
        for key, value in body["settings"].items():
            self.assertEqual(state[key],value)
        delta = submit("preview",{"revision":1,"settings":{"ordered_rules":rules[::-1]}})["diff"]
        self.assertEqual(delta["changes"],[{"field":"ordered_rules","added":0,"removed":0}])
        self.assertNotEqual(delta["before_sha256"],delta["after_sha256"])
        cleared = submit("save",{"revision":1,"settings":{"local_secondary":None,"ordered_rules":[]}})
        self.assertIn({"field":"local_secondary"}, cleared["diff"]["changes"])
        state = submit("state",{})["settings"]
        self.assertIsNone(state.get("local_secondary"))
        self.assertEqual(state["remote_secondary"],remote)
        self.assertEqual(self.source.read_bytes(),self.original)

    def test_ip_identity_and_explicit_lan_draft(self):
        route = {"lan_socks5":"10.1.2.3:1080"}
        settings = {"remote_path":route, "local":{"server_name":"192.0.2.10"}}
        body = {"revision":0,"settings":settings}
        for bad in ({"remote_path":{"socks5":"10.1.2.3:1080"}},
                    {"remote_path":{"lan_socks5":"192.0.2.5:1080"}},
                    {"local":{"server_name":"192.0.2.9"}}):
            self.assertEqual(self.request("/api/save",{"revision":0,"settings":bad})[0],400)
        preview = json.loads(self.request("/api/preview",body)[2])
        self.assertNotIn("10.1.2.3",str(preview))
        result = json.loads(self.request("/api/save",body)[2])
        self.assertEqual(preview["diff"],result["diff"])
        state = json.loads(self.request("/api/state")[2])
        self.assertEqual(state["settings"]["remote_path"],route)
        self.assertEqual(state["settings"]["local"]["server_name"],"192.0.2.10")
        self.assertEqual(self.source.read_bytes(),self.original)

    def test_endpoint_draft_and_listener_isolation(self):
        settings = {"listen_port": 21553, "local": {"transport":"dot", "port":8853},
                    "remote":{"dial_ip":"192.0.2.123", "server_name":"alt.example"}}
        for bad in [{"listen_port":self.port}, {"local":{"port":53}},
                    {"remote":{"transport":"udp"}}, {"local":{"insecure_skip_verify":True}}]:
            self.assertEqual(self.request("/api/save", {"revision":0,"settings":bad})[0],400)
        body = {"revision":0, "settings":settings}
        preview = json.loads(self.request("/api/preview", body)[2])
        self.assertNotIn("alt.example", str(preview))
        self.assertFalse(self.workspace_entries())
        result = json.loads(self.request("/api/save", body)[2])
        self.assertEqual(preview["diff"], result["diff"])
        self.assertEqual(len(result["diff"]["changes"]), 5)
        state = json.loads(self.request("/api/state")[2])
        self.assertEqual(state["port"], 15353)
        self.assertEqual(state["settings"]["listen_port"], 21553)
        self.assertEqual(state["settings"]["remote"]["server_name"], "alt.example")
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_language_is_scoped_and_never_part_of_a_draft(self):
        for language, marker in [("en", "filter line 1"), ("zh-Hant", "過濾規則 #1"), ("zh-Hans", "过滤规则 #1")]:
            kwargs = {"X-KokoroBox-Language": language}
            for settings in [{"local_domains": ["private.example", "example"]},
                             {"default": "private.example"},
                             {"filter": {"enabled": True, "response": "refused", "rules": ["||private.example"]}}]:
                code, _, raw = self.request("/api/preview", {"revision": 0, "settings": settings}, **kwargs)
                self.assertEqual(code, 400)
                self.assertNotIn(b"private.example", raw)
                if "filter" in settings:
                    self.assertIn(marker, json.loads(raw)["error"])
            code, _, raw = self.request("/api/preview", {"revision": 0, "settings": {}}, **kwargs)
            self.assertEqual(code, 200)
            diff = json.loads(raw)["diff"]
            self.assertEqual(diff["before_sha256"], diff["after_sha256"])
        for lang in ["--proxy", "../en", "zh-Hant, en", ""]:
            self.assertEqual(self.request("/api/save", {"revision": 0, "settings": {}},
                                          **{"X-KokoroBox-Language": lang})[0], 400)
        self.assertFalse(self.workspace_entries())
        self.assertEqual(self.editor.revision, 0)
        for revision, language in enumerate(["en", "zh-Hans", "zh-Hant"]):
            code, _, raw = self.request("/api/save", {"revision": revision, "settings": {}},
                                        **{"X-KokoroBox-Language": language})
            self.assertEqual(code, 200)
            folder = self.drafts / json.loads(raw)["folder"]
            self.assertEqual(json.loads((folder / "policy.json").read_bytes()), json.loads(self.original))
            config = (folder / "mosdns.json").read_bytes()
            if revision == 0:
                first = config
            self.assertEqual(config, first)

    def test_only_fixed_assets_and_authenticated_json(self):
        for path in ("/", "/app.js", "/i18n.js", "/style.css"):
            code, headers, data = self.request(path, method="GET", Authorization=None, Origin=None)
            self.assertEqual(code, 200)
            self.assertNotIn(self.editor.token.encode(), data)
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertNotIn(b"innerHTML", data)
        for path in ("/api/state", "/../source.json", "/%2e%2e/source.json", "/server.py", "/?token=x"):
            self.assertEqual(self.request(path, method="GET")[0], 404)
        self.assertEqual(self.request("/api/state")[0], 200)
        code, headers, raw = self.request("/api/save", method="OPTIONS", Origin="http://localhost:12345",
                                          **{"Access-Control-Request-Method": "POST",
                                             "Access-Control-Request-Headers": "authorization,content-type"})
        self.assertEqual(code, 403)
        self.assertEqual(json.loads(raw), {"error": "Request rejected"})
        self.assertNotIn("Access-Control-Allow-Headers", headers)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_desktop_icon(self):
        code, headers, html = self.request("/", method="GET", Authorization=None, Origin=None)
        self.assertEqual(code, 200)
        self.assertIn("img-src 'self';", headers["Content-Security-Policy"])
        self.assertIn(b'<img class="app-icon" src="/icon.png"', html)
        self.assertIn(b'rel="icon" type="image/png" sizes="512x512" href="/icon.png"', html)
        self.assertIn(b'rel="apple-touch-icon" href="/icon.png"', html)
        code, headers, raw = self.request("/icon.png", method="GET", Authorization=None, Origin=None)
        self.assertEqual(code, 200)
        self.assertEqual(headers["Content-Type"], "image/png")
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "38ca1a94d6020c33fb4e31a25a182a73c90f96142ed1666668084549b52a245b")
        self.assertEqual(self.request("/icon.png", method="GET", Host="evil.test")[0], 403)
        self.assertEqual(self.request("/../icon.png", method="GET")[0], 404)

    def test_host_origin_token_and_content_type(self):
        for bad in [{"Host":"dns.example"}, {"Host": "localhost:" + str(self.port)},
                    {"Host":"127.0.0.1:1"}, {"Origin":None}, {"Origin":"null"},
                    {"Origin":self.origin+".evil"}, {"Origin":"https://127.0.0.1"},
                    {"Sec-Fetch-Site":"cross-site"}, {"Authorization":None},
                    {"Authorization":"Bearer wrong"}, {"Content-Type":"text/plain"},
                    {"Content-Type":"application/x-www-form-urlencoded"},
                    {"Transfer-Encoding":"chunked"}, {"Content-Length":str(LIMIT+1)}]:
            self.assertIn(self.request("/api/save", {"revision":0,"settings":{}}, **bad)[0],
                          (400,403,413), bad)
        self.assertEqual(self.workspace_entries(), [])

    @unittest.skipUnless(shutil.which("node"), "optional JS handler test requires Node 20+")
    def test_page_handlers_with_loopback_api(self):
        self.log.write_bytes(b'2026-01-01T01:02:03\tINFO\tdispatch.r0\tkbox_query\t'
                             b'{"uqid":1,"qname":"ads.example","qtype":1,"rcode":3}\n')
        session = {"origin":self.origin,"token":self.editor.token}
        subprocess.run(["node", ROOT / "tests/ui.mjs"], check=True, timeout=12,
                       input=json.dumps(session).encode())
        self.assertEqual(self.editor.revision, 5)
        self.assertEqual(len(self.workspace_entries()), 5)
        self.assertIs(self.editor.policy["records"]["ptr_from_hosts"], False)
        self.assertEqual(self.editor.policy["records"]["ptr"], ["192.168.1.10 nas.home.arpa"])
        self.assertEqual(self.editor.policy["remote_path"], {"socks5":"127.0.0.1:17890"})

    def test_automatic_ptr_draft_conflicts_preview_and_disable(self):
        def submit(action, records, status=200):
            body = {"revision": self.editor.revision, "settings": {"records": records}}
            code, _, raw = self.request("/api/" + action, body)
            self.assertEqual(code, status, raw)
            return json.loads(raw)

        def config(result):
            folder = self.drafts / result["folder"]
            return {p["tag"]: p["args"] for p in json.loads((folder / "mosdns.json").read_bytes())["plugins"]}

        hosts = ["nas.home.arpa 192.0.2.5 2001:db8::5"]
        error = submit("save", dict(hosts=hosts + ["other.home.arpa 192.0.2.5"], ptr_from_hosts=True), 400)
        self.assertIn("records.hosts[1]", error["error"])
        self.assertNotIn("192.0.", str(error))
        self.assertNotIn("home.arpa", str(error))
        self.assertEqual(self.editor.revision, 0)
        self.assertFalse(self.workspace_entries())
        off = submit("save", dict(hosts=hosts))
        self.assertNotIn("static_ptr", config(off))
        preview = submit("preview", dict(ptr_from_hosts=True))["diff"]
        self.assertEqual(preview["changes"], [{"field": "records.ptr_from_hosts"}])
        self.assertNotEqual(preview["before_sha256"], preview["after_sha256"])
        self.assertEqual(len(self.workspace_entries()), 1)
        on = submit("save", dict(ptr_from_hosts=True))
        self.assertEqual(preview, on["diff"])
        self.assertEqual(len(config(on)["static_ptr"]["rules"]), 2)
        back = submit("save", dict(ptr_from_hosts=False))
        self.assertEqual(config(back), config(off))
        self.assertEqual(back["diff"]["after_sha256"], preview["before_sha256"])
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_local_records_and_resolution_partial_updates(self):
        settings = {
            "records": {"hosts": ["nas.home.arpa 192.168.1.10"],
                        "private_domains": ["office.internal"]},
            "resolution": {"cache_entries": 400, "deny_ips": ["203.0.113.8"],
                           "ddns_domains": ["dynamic.example"], "ddns_ttl": 60},
        }
        status, _, raw = self.request("/api/save", {"revision": 0, "settings": settings})
        self.assertEqual(status, 200, raw)
        initial = self.drafts / json.loads(raw)["folder"] / "policy.json"
        patch = {"records": {"ptr": ["192.168.1.10 nas.home.arpa"]},
                 "resolution": {"cache_entries": 250}}
        body = {"revision": 1, "settings": patch}
        status, _, raw = self.request("/api/preview", body)
        self.assertEqual(status, 200, raw)
        self.assertEqual(self.editor.policy["resolution"]["cache_entries"], 400)
        status, _, raw = self.request("/api/save", body)
        self.assertEqual(status, 200, raw)
        folder = self.drafts / json.loads(raw)["folder"]
        saved = json.loads((folder / "policy.json").read_bytes())
        state = json.loads(self.request("/api/state")[2])["settings"]
        for group in settings:
            self.assertEqual(state[group], {**settings[group], **patch[group]})
            self.assertEqual(saved[group], state[group])
            self.assertEqual(json.loads(initial.read_bytes())[group], settings[group])
        tags = {p["tag"] for p in json.loads((folder / "mosdns.json").read_bytes())["plugins"]}
        self.assertTrue({"static_hosts", "static_ptr", "unsafe_ips", "local_cache"} <= tags)
        self.assertEqual(self.source.read_bytes(), self.original)

    def test_reject_unknown_and_unsafe_policy_options(self):
        for invalid in [{"records": None}, {"resolution": []}, {"records": {"file": "../target"}},
                        {"records": {"hosts": ["bad.test 192.0.2.1\nexec"]}},
                        {"resolution": {"deny_ips": ["192.0.2.1/24"]}},
                        {"resolution": {"cache_entries": -1}},
                        {"resolution": {"ddns_ttl": 10}},
                        {"resolution": {"gray_domains": ["cdn.example"]}},
                        {"resolution": {"rules_path": "/tmp/inject"}}]:
            body = {"revision": 0, "settings": invalid}
            self.assertEqual(self.request("/api/save", body)[0], 400, invalid)
        self.assertEqual(self.editor.revision, 0)
        self.assertFalse(self.workspace_entries())

    def test_duplicate_headers(self):
        for field in ["Host", "Origin", "Authorization", "Content-Length", "Sec-Fetch-Site"]:
            h = {"Host":self.origin[7:], **self.headers, "Content-Length":"2", "Sec-Fetch-Site":"same-origin"}
            headers = "".join(f"{k}: {v}\r\n" for k,v in h.items())
            raw = f"POST /api/state HTTP/1.1\r\n{headers}{field}: {h[field]}\r\n\r\n{{}}"
            with socket.socket() as s:
                s.settimeout(3)
                s.connect((self.host,self.port))
                s.sendall(raw.encode())
                self.assertIn(s.recv(1024).split()[1], (b"400", b"403"))

    def test_no_path_or_command_injection(self):
        for bad in [{"client_tls":{"key":"../../key"}},{"log":"../other"},
                    {"remote_path":{"socks5":"evil:7890"}},{"local_domains":["$exec"]},
                    {"filter":{"enabled":True,"rules":["||ads.example^$important"]}},
                    {"rules_file":"../../x"},{"path":"../../x"},{"core":"/bin/sh"}]:
            code,_,_ = self.request("/api/save", {"revision":0,"settings":bad})
            self.assertEqual(code, 400, bad)
        for data in (b'{"revision":0,"revision":1,"settings":{}}', b"not-json", b"[]", b"\xff"):
            self.assertEqual(self.request("/api/save",data)[0],400)
        self.assertFalse(self.workspace_entries())
        self.assertEqual(self.source.read_bytes(),self.original)
        self.assertEqual(self.request("/api/logs",{"path":"../other"})[0],400)

    def test_diff_normalizes_defaults_and_excludes_private_fields(self):
        # Reconstruct the fingerprint without any listener, TLS or upstream data.
        view = {"default": "remote", "remote_path": {"socks5": "127.0.0.1:7890"},
                "local_domains": ["cn", "local.example"], "remote_domains": ["remote.example"],
                "query_log": False, "filter": {"enabled": False, "response": "nxdomain", "rules": []},
                "records": {"ptr": [], "redirects": [], "hosts": [], "private_domains": []},
                "resolution": {"cache_entries": 0, "ddns_domains": [], "ddns_ttl": None,
                               "gray_domains": [], "deny_ips": [], "local_ips": [], "remote_ips": []}}
        canonical = json.dumps(view, sort_keys=True, separators=(",", ":")).encode()
        expected = hashlib.sha256(canonical).hexdigest()
        view["filter"]["rules"] = ["", "  "]
        code, _, raw = self.request("/api/preview", {"revision": 0, "settings": view})
        self.assertEqual(code, 200, raw)
        self.assertEqual(json.loads(raw)["diff"], {"changes": [], "before_sha256": expected,
                                                  "after_sha256": expected})
        self.assertFalse(self.workspace_entries())

    def test_diff_lists_revisions_and_privacy(self):
        first = {"filter": {"enabled": True, "rules": ["private.example", "private.example"]},
                 "records": {"hosts": ["nas.home.arpa 192.0.2.7"]},
                 "resolution": {"cache_entries": 25}}
        code, _, raw = self.request("/api/save", {"revision": 0, "settings": first})
        self.assertEqual(code, 200, raw)
        baseline = json.loads(raw)["diff"]
        self.assertNotEqual(baseline["before_sha256"], baseline["after_sha256"])
        self.assertIn({"field": "filter.rules", "added": 2, "removed": 0}, baseline["changes"])
        body = {"revision": 1, "settings": {
            "filter": {"rules": ["private.example", "! 備註"], "enabled": True},
            "local_domains": ["local.example", "cn"],
            "records": {"hosts": []}, "resolution": {"cache_entries": None},
            "remote_path": "direct"}}
        for action in ("preview", "save"):
            code, _, raw = self.request("/api/" + action, body)
            self.assertEqual(code, 200, raw)
            response = json.loads(raw)
            for secret in (self.editor.token, str(self.folder), "example", "nas.home.arpa", "192.0.2.7",
                           "127.0.0.1", "direct", "備註"):
                self.assertNotIn(secret, str(response))
            diff = response["diff"]
            self.assertEqual(diff["before_sha256"], baseline["after_sha256"])
            self.assertRegex(diff["after_sha256"], r"^[0-9a-f]{64}$")
            self.assertNotEqual(diff["before_sha256"], diff["after_sha256"])
            self.assertCountEqual(diff["changes"], [
                {"field": "filter.rules", "added": 1, "removed": 1},
                {"field": "local_domains", "added": 0, "removed": 0},
                {"field": "records.hosts", "added": 0, "removed": 1},
                {"field": "resolution.cache_entries"}, {"field": "remote_path"}])
            if action == "preview":
                preview = diff
                self.assertEqual(self.editor.revision, 1)
                self.assertEqual(len(self.workspace_entries()), 1)
            else:
                self.assertEqual(diff, preview)
        code, _, raw = self.request("/api/preview", {"revision": 2, "settings": {}})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["diff"]["changes"], [])
        self.assertEqual(json.loads(raw)["diff"]["before_sha256"], preview["after_sha256"])

    def test_diff_rejects_positional_sections_and_ambiguous_routes(self):
        for invalid in ({"filter": [True, ["private.example"]]}, {"records": []},
                        {"resolution": []}, {"default": {"local": None}},
                        {"remote_path": {"direct": None}}):
            self.source.write_text(json.dumps({**json.loads(self.original), **invalid}))
            with self.assertRaises(ValueError):
                Editor(self.source, BIN, self.drafts, self.log)
            for action in ("preview", "save"):
                code, _, raw = self.request("/api/" + action, {"revision": 0, "settings": invalid})
                self.assertEqual(code, 400)
                self.assertNotIn(b"private.example", raw)
        self.assertFalse(self.workspace_entries())
        self.assertEqual(self.editor.revision, 0)

    def test_invalid_diff_does_not_reflect_values(self):
        for settings in ({"default": "/secret/path"}, {"remote_domains": ["secret.local.example"]}):
            for action in ("preview", "save"):
                code, _, raw = self.request("/api/" + action, {"revision": 0, "settings": settings})
                self.assertEqual(code, 400)
                self.assertNotIn(b"secret", raw)
                self.assertNotIn(b"diff", raw)
        self.assertFalse(self.workspace_entries())

    def test_revision_no_overwrite(self):
        settings = {"remote_path":{"socks5":"127.0.0.1:17890"}, "query_log":True,
                    "filter":{"enabled":True,"rules":["||ads.example^","@@||ok.ads.example^"]}}
        body = {"revision":0,"settings":settings}
        code,_,preview = self.request("/api/preview", body)
        self.assertEqual(code,200)
        self.assertEqual(json.loads(preview)["counts"]["deny"],1)
        self.assertFalse(self.workspace_entries())
        code,_,saved = self.request("/api/save", body)
        self.assertEqual(code,200)
        folder = self.drafts / json.loads(saved)["folder"]
        self.assertEqual(set(p.name for p in folder.iterdir()),{"policy.json","mosdns.json"})
        self.assertIn(b"127.0.0.1:17890",(folder / "mosdns.json").read_bytes())
        self.assertEqual((folder / "policy.json").stat().st_mode & 0o077,0)
        self.assertEqual(self.request("/api/save",body)[0],400)
        self.assertEqual(self.source.read_bytes(),self.original)
        self.assertEqual(len(self.workspace_entries()),1)

    def test_redirect_blocks_count_original_query_only(self):
        marker = b'2026-01-01T01:02:03\tINFO\tblocked.r0\tkbox_block\t'
        query = b'2026-01-01T01:02:03\tINFO\tdispatch.r0\tkbox_query\t'
        fields = b'{"uqid":42,"qtype":1,"rcode":3,"qname":"shortcut.example"}\n'
        log = marker + fields.replace(b"shortcut", b"target") + query + fields + query + fields
        stats = summarize(log)
        self.assertEqual(stats["total"], 2)
        self.assertEqual(stats["blocked"], 1)
        self.assertEqual(stats["top"], [("shortcut.example", 1)])
        self.assertNotIn("target.example", str(stats))

    def test_log_minimization_and_symlinks(self):
        prefix = b"2026-01-01T01:02:03+0800\tINFO\tdispatch.r0\t"
        detail = b'\t{"uqid":1,"client":"10.9.8.7","qname":"ads.example","qtype":1,"rcode":3,"error":"secret"}\n'
        sample = prefix + b"kbox_query" + detail
        self.log.write_bytes(b"secret\n" + prefix + b"kbox_block" + detail + sample)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code,_,raw = self.request("/api/logs")
            self.request("/?secret",method="GET")
        self.assertFalse(err.getvalue())
        self.assertEqual(code,200)
        self.assertNotIn(b"10.9.8.7",raw)
        self.assertNotIn(b"secret",raw)
        self.assertEqual(json.loads(raw)["blocked"],1)
        self.assertEqual(summarize(sample*550)["total"],500)
        self.log.unlink()
        self.log.symlink_to(self.source)
        self.assertEqual(self.request("/api/logs")[0],500)
        with self.assertRaises(ValueError):
            Server(self.editor, 53)
        link=self.folder / "link"
        link.symlink_to(self.drafts)
        with self.assertRaises(ValueError):
            Editor(self.source, BIN, link, None)


class RustWebTest(WebTest):
    """Repeat the HTTP contract against the independent Rust web command."""
    def setUp(self):
        from native_console import Fixture
        tmp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.editor = Fixture(self.folder)
        self.source, self.log = self.editor.source, self.editor.log
        self.original = self.source.read_bytes()
        self.drafts = self.editor.workspace
        context = self.editor.running("--web-log", self.log, standalone=True)
        context.__enter__()
        self.addCleanup(context.__exit__, None, None, None)
        self.host, self.port = "127.0.0.1", self.editor.port
        self.origin = self.editor.origin
        self.headers = {"Origin":self.origin, "Content-Type":"application/json",
                        "Authorization":"Bearer " + self.editor.token}

    def workspace_entries(self):
        return [p for p in self.drafts.iterdir() if p != self.editor.session]


if __name__ == "__main__":
    unittest.main()
