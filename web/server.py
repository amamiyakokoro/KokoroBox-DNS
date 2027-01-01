"""Optional local policy editor. No process control or live configuration writes."""
import argparse
from collections import Counter
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import socketserver
import stat
import sys
import subprocess
import tempfile
import threading

HERE = Path(__file__).resolve().parent
LIMIT = 4 * 1024 * 1024
SECONDARY = ("local_secondary", "remote_secondary")
TLS_PORTS = ("dot_port", "doh_port", "doq_port")
ROUTE_SIZES = ("local_cache_entries", "remote_cache_entries", "gray_cache_entries", "fallback_cache_entries")
NETWORK = {"listen_port", "local", "remote", *SECONDARY}
GROUPS = ("records", "resolution", "local", "remote")
# Defaults for editable sections mirror the Rust policy.  Treat remote_path as
# a single choice (direct or a SOCKS5 address), never as arbitrary nested keys.
DEFAULTS = {
    "filter": {"enabled": False, "rules": [], "response": "nxdomain", "cname_domains": []},
    "records": {"hosts": [], "wildcard_hosts": [], "local_rr": [], "disable_hosts": False, "ptr": [], "ptr_nxdomain": [], "ptr_from_hosts": False, "ptr_from_local_rr": False, "redirects": [], "private_domains": []},
    "resolution": {"suppress_upstream_aaaa": False, "suppress_aaaa_domains": [], "aaaa_exceptions": [], "cache_entries": 0, **dict.fromkeys(ROUTE_SIZES), "cache_bypass_domains": [], "cache_bypass_types": [], "cache_bypass_rules": [], "cache_log": None, "upstream_log": None, "response_ttl_max": None, "cache_ttl_max": None, "ddns_ttl": None, "ddns_domains": [], "ddns_limits": [], "cache_ttl_limits": [], "response_ttl_limits": [],
                   "deny_ips": [], "gray_domains": [], "local_ips": [], "remote_ips": [],
                   "fallback_threshold_ms": None, "fallback_always_standby": None,
                   "fallback_require_all": None},
}
FIELDS = {*NETWORK, "upstream_groups", "ordered_rules", "query_log", "remote_path", "default", "local_domains", "remote_domains", *DEFAULTS}
ASSETS = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/i18n.js": ("i18n.js", "text/javascript"),
          "/style.css": ("style.css", "text/css"), "/icon.png": ("icon.png", "image/png")}


def unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("duplicate key")
    return result


def read_file(path, tail=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("regular file required")
        if tail:
            stream.seek(max(0, info.st_size - 512 * 1024))
            return stream.read(512 * 1024)
        if info.st_size > LIMIT:
            raise ValueError("policy too large")
        return stream.read(LIMIT)


def summarize(raw):
    """Pair opt-in markers with original requests. Omit client IP and errors."""
    blocked, rows, cache_marks = set(), [], {}
    markers = {b"kbox_cache_hit":"hit", b"kbox_cache_miss":"miss", b"kbox_cache_bypass":"bypass"}
    for line in raw.splitlines():
        parts = line.split(b"\t", 4)
        if len(parts) != 5 or parts[1] != b"INFO" or parts[3] not in (b"kbox_query", b"kbox_block", *markers):
            continue
        try:
            msg = json.loads(parts[4])
            # A redirect changes the name inside the block marker. Pair by
            # query ID, type and result; display only the original query.
            uid, name, kind = msg["uqid"], msg["qname"], msg["qtype"]
            if type(uid) is not int or not isinstance(name, str) or type(kind) is not int:
                continue
            code = msg.get("rcode")
            key = (uid, kind, code if type(code) is int else None)
            if parts[3] in markers:
                # The outer route may convert a rejected answer to SERVFAIL.
                cache_marks[uid,kind] = "unknown" if (uid,kind) in cache_marks else markers[parts[3]]
                continue
            if parts[3] == b"kbox_block":
                blocked.add(key)
                continue
            rows.append(dict(time=parts[0][:19].decode(), name=name[:255], kind=kind,
                             cache=cache_marks.pop((uid,kind),"unknown"), code=key[2], blocked=key in blocked))
            blocked.discard(key)
        except (ValueError, TypeError, KeyError, RecursionError):
            continue
    rows = rows[-500:]
    hits = Counter(row["name"] for row in rows if row["blocked"])
    cache = Counter(row["cache"] for row in rows)
    return dict(cache={k:cache[k] for k in ("hit","miss","bypass","unknown")},
                total=len(rows), blocked=sum(hits.values()), top=hits.most_common(5),
                failed=sum(r["code"] in (None, 2) for r in rows), rows=rows[::-1])


def check_form(policy):
    # Serde can read positional structs and externally tagged unit variants.
    # The editor only supports named sections and scalar route choices.
    for key in ("local", "remote", *DEFAULTS):
        if key == "filter" and policy.get(key) is None:
            continue
        if not isinstance(policy.get(key, {}), dict):
            raise ValueError(f"{key} must be an object")
    if policy.get("client_tls") is not None and not isinstance(policy["client_tls"], dict):
        raise ValueError("invalid client_tls")
    for key in SECONDARY:
        if policy.get(key) is not None and not isinstance(policy[key], dict):
            raise ValueError("expected secondary endpoint")
    groups = policy.get("upstream_groups", [])
    if not isinstance(groups, list) or any(
            not isinstance(g, dict) or not isinstance(g.get("path"), str)
            or not isinstance(g.get("upstreams"), list)
            or any(not isinstance(s, dict) or not isinstance(s.get("transport"), str)
                   for s in g["upstreams"]) for g in groups):
        raise ValueError("invalid group")
    path = policy.get("remote_path")
    if path != "direct" and not (isinstance(path, dict) and set(path) in ({"socks5"}, {"lan_socks5"})):
        raise ValueError("invalid remote_path")
    if not isinstance(policy.get("default"), str):
        raise ValueError("invalid default route")


def editable(policy):
    view = {k:v for k,v in policy.items() if k in FIELDS}
    if policy.get("client_tls"):
        view["client_tls"] = {k:policy["client_tls"][k] for k in TLS_PORTS if policy["client_tls"].get(k) is not None}
    return view


def projection(policy, network=False):
    """Only editable fields, with equivalent unset/empty form values normalized."""
    view = editable(policy)
    if not network:  # Preserve the original API fingerprint for older clients.
        for k in (*NETWORK, "client_tls"):
            view.pop(k, None)
    for key in SECONDARY:
        if view.get(key) is None:
            view.pop(key, None)
    for key in ("ordered_rules", "upstream_groups"):
        if view.get(key) == []:
            del view[key]
    view.setdefault("query_log", False)
    for group, defaults in DEFAULTS.items():
        values = policy.get(group) or {}
        view[group] = {k: values.get(k, default) for k, default in defaults.items()}
    for key in (*ROUTE_SIZES, "response_ttl_max", "cache_ttl_max", "fallback_threshold_ms", "fallback_always_standby", "fallback_require_all", "cache_log", "upstream_log"):
        if view["resolution"][key] is None:
            del view["resolution"][key]
    for key in ("ddns_limits", "cache_ttl_limits", "response_ttl_limits", "cache_bypass_domains", "cache_bypass_types", "cache_bypass_rules", "suppress_aaaa_domains", "aaaa_exceptions"):
        if not view["resolution"][key]:
            del view["resolution"][key]
    if not view["resolution"]["suppress_upstream_aaaa"]:
        del view["resolution"]["suppress_upstream_aaaa"]
    # Keep pre-existing fingerprints stable when automatic PTR is disabled.
    for key in ("ptr_nxdomain", "wildcard_hosts", "local_rr"):
        if not view["records"][key]:
            del view["records"][key]
    for key in ("ptr_from_hosts", "ptr_from_local_rr", "disable_hosts"):
        if not view["records"][key]:
            del view["records"][key]
    if not view["filter"]["cname_domains"]:
        del view["filter"]["cname_domains"]
    view["filter"]["rules"] = [line for line in view["filter"]["rules"] if line.strip()]
    return view


def fingerprint(view):
    data = json.dumps(view, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def policy_diff(base, draft, network=False):
    before, after = projection(base, network), projection(draft, network)
    changes = []

    def compare(field, old, new):
        if old == new:
            return
        change = {"field": field}
        if isinstance(old, list) and isinstance(new, list):
            # Count duplicates and preserve order-only changes as +0/-0.
            if field == "upstream_groups":
                old, new = ([json.dumps(g, sort_keys=True) for g in items] for items in (old, new))
            delta = Counter(new)
            delta.subtract(old)
            change.update(added=sum(n for n in delta.values() if n > 0),
                          removed=sum(-n for n in delta.values() if n < 0))
        changes.append(change)

    for field in sorted(before.keys() | after.keys()):
        if field == "client_tls":
            for key in TLS_PORTS:
                compare(f"client_tls.{key}", before[field].get(key), after[field].get(key))
        elif field in ("local", "remote"):
            for key in sorted(before[field].keys() | after[field].keys()):
                compare(f"{field}.{key}", before[field].get(key), after[field].get(key))
        elif field in DEFAULTS:
            for key in DEFAULTS[field]:
                missing = [] if key in ("local_rr","ddns_limits","cache_ttl_limits","response_ttl_limits","cache_bypass_domains","cache_bypass_types","cache_bypass_rules","cname_domains","suppress_aaaa_domains","aaaa_exceptions") else None
                compare(f"{field}.{key}", before[field].get(key, missing), after[field].get(key, missing))
        else:
            missing = [] if field in ("ordered_rules", "upstream_groups") else None
            compare(field, before.get(field, missing), after.get(field, missing))
    return dict(before_sha256=fingerprint(before), after_sha256=fingerprint(after), changes=changes)


class Editor:
    def __init__(self, policy, binary, workspace, log):
        self.binary, self.workspace, self.log = binary.resolve(strict=True), workspace, log
        self.lock = threading.Lock()
        self.token = secrets.token_urlsafe(32)
        self.revision = 0
        self.review = None
        self.policy = json.loads(read_file(policy), object_pairs_hook=unique)
        if not isinstance(self.policy, dict):
            raise ValueError("expected policy object")
        check_form(self.policy)
        self.render("check", policy.absolute())
        self.initial_port = self.policy["listen_port"]
        self.web_port = None
        if log:
            read_file(log, tail=True)
        workspace.mkdir(mode=0o700, exist_ok=True)
        meta = workspace.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
            raise ValueError("use a private workspace owned by this user (0700)")

    def render(self, *args, language="en", content=None):
        flags = ["--lang", language] if language in ("zh-Hant", "zh-Hans") else []
        r = subprocess.run([self.binary, *flags, *args], input=content,
                           stdin=subprocess.DEVNULL if content is None else None, capture_output=True,
                           timeout=12, cwd=HERE)
        # route-check emits a complete report on a failed expectation.
        # A malformed batch or invalid policy produces no report.
        if args[0] == "route-check" and r.returncode == 1 and r.stdout:
            if json.loads(r.stdout).get("failures"):
                return r.stdout
        if r.returncode:
            # Serde errors may quote submitted values, and overlapping suffixes
            # include private names. Keep line-based rule diagnostics useful.
            message = r.stderr.decode(errors="replace")[:240]
            if message.startswith("policy:"):
                raise ValueError("策略欄位或格式不正確")
            if message.startswith("overlapping suffixes:"):
                raise ValueError("網域後綴重疊，請檢查分流與私有網域")
            raise ValueError(message)
        return r.stdout

    def request(self, action, body, language="en"):
        if action in ("/api/sources", "/api/source-add", "/api/source-show"):
            keys = {"/api/sources": (), "/api/source-add": ("source","target","sha256"),
                    "/api/source-show": ("version",)}[action]
            write = action == "/api/source-add"
            if (set(body) != set(keys).union({"text"} if write else set())
                    or not all(isinstance(v,str) for v in body.values())
                    or any(len(body[k]) > 64 or "\x00" in body[k] for k in keys)):
                raise ValueError("invalid source request")
            return json.loads(self.render(action[5:], self.workspace.absolute(), *(body[k] for k in keys),
                              language=language, content=body["text"].encode() if write else None))
        if action == "/api/import-set":
            if (set(body) != {"kind", "text", "sha256"} or not all(isinstance(v, str) for v in body.values())
                    or body["kind"] not in ("domain_set", "ip_set", "hosts") or len(body["sha256"]) > 64):
                raise ValueError("invalid set request")
            return json.loads(self.render("import-set", body["kind"], body["sha256"],
                                          language=language, content=body["text"].encode("utf-8")))
        if action in ("/api/logs", "/api/state", "/api/status", "/api/metrics") and body:
            raise ValueError("unexpected fields")
        if action == "/api/status":
            return {"mode":"editor"}
        if action in ("/api/logs", "/api/metrics"):
            if not self.log:
                raise ValueError("未指定日誌檔案")
            raw = read_file(self.log, tail=True)
            summary = summarize(raw)
            summary["upstreams"] = json.loads(self.render("upstream-stats", content=raw))
            if action == "/api/metrics":
                return {k:summary[k] for k in ("total","blocked","failed","cache","upstreams")}
            return summary
        if action == "/api/drafts" and not body:
            return json.loads(self.render("drafts", self.workspace.absolute(), language=language))
        with self.lock:
            if action in ("/api/draft-plan","/api/draft-restore"):
                return self.history(action, body, language)
            if action == "/api/state":
                # No client-supplied paths and no private key paths in the response.
                view = editable(self.policy)
                return dict(settings=view, revision=self.revision, logs=bool(self.log),
                            port=self.initial_port,
                            servers=[self.policy[k]["server_name"] for k in ("local", "remote")])
            fields = {"revision", "settings"}
            if action == "/api/explain":
                fields.update(("name", "qtype"))
                samples = ("answer_ips", "outcomes", "cname_targets")
                for key in samples:
                    if key in body:
                        fields.add(key)
                        if not isinstance(body[key], str):
                            raise ValueError("invalid request")
                if sum(key in body for key in samples) > 1:
                    raise ValueError("invalid request")
                if not all(isinstance(body.get(k), str) and len(body[k]) <= 254 for k in ("name", "qtype")):
                    raise ValueError("invalid query")
            if action == "/api/route-check":
                fields.add("cases")
                if not isinstance(body.get("cases"),str):
                    raise ValueError("invalid request")
            if action not in ("/api/save", "/api/preview", "/api/explain", "/api/route-check") or set(body) != fields:
                raise ValueError("invalid request")
            if type(body["revision"]) is not int or body["revision"] != self.revision:
                raise ValueError("版本已變更，請重新載入")
            settings = body["settings"]
            if not isinstance(settings, dict) or not set(settings) <= (FIELDS | {"client_tls"}):
                raise ValueError("unsupported fields")
            candidate = {**self.policy, **settings}
            previous = self.policy.get("filter") or {}
            if isinstance(settings.get("filter"), dict) and "cname_domains" in previous:
                candidate["filter"] = {"cname_domains": previous["cname_domains"], **settings["filter"]}
            if "client_tls" in settings:
                ports = settings["client_tls"]
                if (not self.policy.get("client_tls") or not isinstance(ports,dict)
                        or any(k not in TLS_PORTS for k in ports)):
                    raise ValueError("策略欄位或格式不正確")
                tls = candidate["client_tls"] = dict(self.policy["client_tls"])
                for field,value in ports.items():
                    if value is None:
                        tls.pop(field,None)
                    else:
                        tls[field]=value
            # A partial section edit must not remove unedited records or IP guards.
            # Clearing a number explicitly restores the Rust default.
            for group in GROUPS:
                if group not in settings:
                    continue
                if not isinstance(settings[group], dict):
                    raise ValueError(f"{group} must be an object")
                candidate[group] = {**self.policy.get(group, {}), **settings[group]}
                if group in ("local", "remote"):
                    for key in ("doh_path", "enable_pipeline", "idle_timeout"):
                        if key in settings[group] and settings[group][key] is None:
                            candidate[group].pop(key, None)
                if group == "resolution":
                    for key in (*ROUTE_SIZES, "suppress_upstream_aaaa", "response_ttl_max", "cache_ttl_max", "ddns_ttl", "cache_entries", "fallback_threshold_ms",
                                "fallback_always_standby", "fallback_require_all", "cache_log", "upstream_log"):
                        if key in settings[group] and settings[group][key] is None:
                            candidate[group].pop(key)
            return self.finish(candidate,action,body,settings,language)

    def history(self, action, body, language):
        restore = action == "/api/draft-restore"
        name = body.get("id")
        if not isinstance(name,str) or len(name)>32 or "\x00" in name:
            raise ValueError("invalid or mismatched saved draft")
        if restore:
            if (body != self.review or type(body.get("revision")) is not int
                    or body["revision"] != self.revision):
                raise ValueError("draft changed, compare again")
        else:
            self.review = None
            if set(body) != {"id"}:
                raise ValueError("invalid request")
        info = json.loads(self.render("draft-check", self.workspace.absolute(), name, language=language))
        # Only use the checked folder name and the exact policy bytes verified by Rust.
        raw = read_file(self.workspace / info["id"] / "policy.json")
        if hashlib.sha256(raw).hexdigest() != info["policy_sha256"]:
            raise ValueError("draft changed, compare again")
        candidate = json.loads(raw,object_pairs_hook=unique)
        for k in ("cert","key"):
            if (candidate.get("client_tls") or {}).get(k) != (self.policy.get("client_tls") or {}).get(k):
                raise ValueError("saved draft conflicts with web port or TLS files")
        confirm = dict(id=name,revision=self.revision,policy_sha256=info["policy_sha256"])
        if restore and confirm != body:
            raise ValueError("draft changed, compare again")
        result = self.finish(candidate, "/api/save" if restore else "/api/preview", body,
                             candidate, language, raw)
        if not restore:
            self.review = confirm
        info.update(diff=result["diff"],revision=result["revision"])
        if restore:
            info["folder"] = result["folder"]
        return info

    def finish(self, candidate, action, body, settings, language, raw=None):
        check_form(candidate)
        if self.web_port and (candidate["listen_port"] == self.web_port
                or any((candidate.get("client_tls") or {}).get(k)==self.web_port for k in TLS_PORTS[:2])
                or candidate["remote_path"] == {"socks5": f"127.0.0.1:{self.web_port}"}
                or any(s.get("dial_ip") == "127.0.0.1" and s.get("port") == self.web_port
                       for group in candidate.get("upstream_groups", []) for s in group["upstreams"])
                or any(candidate[key].get("dial_ip") == "127.0.0.1"
                       and candidate[key].get("port") == self.web_port
                       for key in ("local", "remote", *SECONDARY) if candidate.get(key))):
            raise ValueError("管理埠與策略衝突")
        payload = raw if raw is not None else json.dumps(candidate, ensure_ascii=False, separators=(",", ":")).encode()
        if len(payload) > LIMIT:
            raise ValueError("policy too large")
        stage = Path(tempfile.mkdtemp(prefix="draft-", dir=self.workspace))
        keep = False
        try:
            policy, config = stage / "policy.json", stage / "mosdns.json"
            with policy.open("xb") as f:
                f.write(payload)
            policy.chmod(0o600)
            if action == "/api/route-check":
                return json.loads(self.render("route-check", policy.absolute(), language=language,
                                              content=body["cases"].encode()))
            if action == "/api/explain":
                field = next((k for k in ("answer_ips","outcomes","cname_targets") if k in body), None)
                sample = body.get(field)
                flags = ["--" + field.replace("_","-")] if field else []
                return json.loads(self.render("explain", policy.absolute(), body["name"],
                                              body["qtype"], *flags, language=language,
                                              content=sample.encode() if sample is not None else None))
            self.render("render", policy.absolute(), config.absolute(), language=language)
            self.render("check", policy.absolute(), config.absolute(), language=language)
            plugins = json.loads(config.read_bytes())["plugins"]
            counts = {p["tag"]: len(p["args"]["exps"]) for p in plugins if p["type"] == "domain_set"}
            diff = policy_diff(self.policy, candidate, bool((NETWORK | {"client_tls"}).intersection(settings)))
            if action == "/api/save":
                self.review = None
                self.revision += 1
                self.policy = candidate
                keep = True
            return dict(counts=counts, diff=diff, revision=self.revision,
                        folder=stage.name if keep else None)
        finally:
            if not keep:
                shutil.rmtree(stage)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # Never log request targets, credentials, rules or query names.

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def send_bytes(self, status, data, kind="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", kind if kind == "image/png" else kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def deny(self, code=403):
        self.send_bytes(code, b'{"error":"Request rejected"}')

    def allowed(self, post=False):
        host = f"127.0.0.1:{self.server.server_port}"
        origins = self.headers.get_all("Origin", [])
        sites = self.headers.get_all("Sec-Fetch-Site", [])
        return (self.headers.get_all("Host") == [host]
                and (origins == ["http://" + host] or (not post and not origins))
                and (not sites or sites == ["same-origin"] or (not post and sites == ["none"])))

    def do_OPTIONS(self):
        # There is no cross-origin API. Use the same headers as other denials.
        self.deny()

    def do_GET(self):
        if not self.allowed():
            return self.deny()
        if self.path not in ASSETS:
            return self.deny(404)
        name, kind = ASSETS[self.path]
        self.send_bytes(200, (HERE / name).read_bytes(), kind)

    def do_POST(self):
        editor = self.server.editor
        auth = self.headers.get_all("Authorization", [])
        if not self.allowed(True) or len(auth) != 1 or not hmac.compare_digest(
                auth[0].encode(), ("Bearer " + editor.token).encode()):
            return self.deny()
        if self.headers.get_all("Content-Type") != ["application/json"] or "Transfer-Encoding" in self.headers:
            return self.deny(400)
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 8:
            return self.deny(400)
        if int(lengths[0]) > LIMIT:
            return self.deny(413)
        try:
            data = self.rfile.read(int(lengths[0]))
            if len(data) != int(lengths[0]):
                return self.deny(400)
            body = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
            if not isinstance(body, dict):
                return self.deny(400)
            # Language is scoped to this request and never enters the policy.
            languages = self.headers.get_all("X-KokoroBox-Language", ["en"])
            if len(languages) != 1 or languages[0] not in ("zh-Hant", "zh-Hans", "en"):
                return self.deny(400)
            result = editor.request(self.path, body, languages[0])
        except (ValueError, RecursionError) as exc:
            error = "invalid JSON" if isinstance(exc, (UnicodeError, json.JSONDecodeError)) else str(exc)
            self.send_bytes(400, json.dumps(dict(error=error)).encode())
        except (OSError, subprocess.SubprocessError):
            self.deny(500)
        else:
            self.send_bytes(200, json.dumps(result).encode())


class Server(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer normally calls getfqdn here. A loopback-only UI needs no DNS.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def __init__(self, editor, port=0):
        if port and not 1024 <= port <= 65535:
            raise ValueError("expected a high port or 0")
        self.editor = editor
        super().__init__(("127.0.0.1", port), Handler)
        if editor is not None:
            editor.web_port = self.server_port


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", type=Path)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--workspace", required=True, type=Path)
    parser.add_argument("--log", type=Path)
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    if not sys.stdout.isatty():
        parser.error("start from a private terminal to keep the session token out of logs")
    os.umask(0o077)
    editor = Editor(args.policy.absolute(), args.bin, args.workspace.absolute(), args.log)
    with Server(editor, args.port) as server:
        print(f"http://127.0.0.1:{server.server_port}/", flush=True)
        print("Session token", editor.token, flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
