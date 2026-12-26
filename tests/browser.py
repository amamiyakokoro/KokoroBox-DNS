"""Opt-in browser regression. Only synthetic data and isolated loopback listeners."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "web"))
from server import Editor, Server

BIN = ROOT / "target/debug/kokorobox-dns"
HOST = "127.0.0.1"


class Browser:
    """Small synchronous client for a single Chromium tab. No debugging port."""
    def __init__(self, channel):
        self.channel, self.buffer, self.sequence = channel, b"", 0
        self.session = None
        print(self.call("Browser.getVersion")["product"], flush=True)
        target = self.call("Target.createTarget", url="about:blank")
        self.session = self.call("Target.attachToTarget", **target, flatten=True)["sessionId"]
        self.call("Page.enable")

    def call(self, method, **params):
        self.sequence += 1
        message = dict(id=self.sequence, method=method, params=params)
        if self.session and not method.startswith("Browser."):
            message["sessionId"] = self.session
        self.channel.sendall(json.dumps(message).encode() + b"\0")
        while True:
            while b"\0" not in self.buffer:
                block = self.channel.recv(65536)
                if not block:
                    raise RuntimeError("Chrome pipe closed")
                self.buffer += block
            item, _, self.buffer = self.buffer.partition(b"\0")
            result = json.loads(item)
            if result.get("id") == self.sequence:
                if "error" in result:
                    raise RuntimeError(method, result["error"]["message"])
                return result["result"]

    def js(self, expr):
        result = self.call("Runtime.evaluate", expression=expr, returnByValue=True,
                           awaitPromise=True, allowUnsafeEvalBlockedByCSP=False)
        if "exceptionDetails" in result:
            raise RuntimeError("Page evaluation failed", result["exceptionDetails"]["text"])
        return result["result"].get("value")

    def wait(self, expr):
        deadline = time.monotonic() + 6
        while not self.js(expr):
            if time.monotonic() > deadline:
                raise AssertionError("Page condition timed out: " + expr)
            time.sleep(.025)

    def go(self, url):
        self.call("Page.navigate", url=url)
        self.wait(f"location.href === {json.dumps(url)} && document.readyState === 'complete'")

    def click(self, selector):
        self.js(f"document.querySelector({json.dumps(selector)}).click()")

    def fill(self, key, value):
        self.js(f"void (document.getElementById({json.dumps(key)}).value={json.dumps(value)})")

    def text(self, key):
        return self.js(f"document.getElementById({json.dumps(key)}).textContent")


@contextmanager
def chrome(exe, tmp):
    # Never inherit the user's profile or proxy settings. Reserve a local TCP
    # port without listening so non-loopback proxy connections fail closed.
    with socket.socket() as reject:
        reject.bind((HOST, 0))
        args = [str(exe), "--headless", "--remote-debugging-pipe", f"--user-data-dir={tmp}/profile",
                "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync",
                "--disable-background-networking", "--disable-component-update", "--disable-default-apps",
                "--disable-domain-reliability", "--disable-breakpad", "--disable-crash-reporter",
                "--disable-gpu", "--no-pings", "--password-store=basic", "--use-mock-keychain",
                f"--proxy-server=http://{HOST}:{reject.getsockname()[1]}",
                "--proxy-bypass-list=127.0.0.1;localhost",
                "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
                "about:blank"]
        env = dict(PATH=os.defpath, HOME=str(tmp), TMPDIR=str(tmp), CFFIXED_USER_HOME=str(tmp))
        parent, child = socket.socketpair()
        with parent, child, (tmp / "chrome.log").open("wb") as log:
            parent.settimeout(10)
            # Chrome expects fd 3 for commands and fd 4 for replies.
            actions = [(os.POSIX_SPAWN_DUP2, log.fileno(), fd) for fd in (1, 2)]
            actions += [(os.POSIX_SPAWN_DUP2, child.fileno(), fd) for fd in (3, 4)]
            pid = os.posix_spawn(exe, args, env, file_actions=actions, setpgroup=0)
            child.close()
            try:
                tab = Browser(parent)
                try:
                    yield tab
                finally:
                    tab.call("Browser.close")
            finally:
                deadline = time.monotonic() + 7
                while not os.waitpid(pid, os.WNOHANG)[0]:
                    if time.monotonic() > deadline:
                        os.killpg(pid, signal.SIGKILL)
                        os.waitpid(pid, 0)
                        raise RuntimeError("Temporary Chrome did not exit cleanly")
                    time.sleep(.05)


@contextmanager
def serving(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(.04,))
        thread.start()
        try:
            yield f"http://{HOST}:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def login(tab, editor):
    tab.fill("secret", editor.token)
    tab.click("#login button")
    tab.wait("!document.getElementById('workspace').hidden")
    assert tab.js("!document.getElementById('secret').value && isSecureContext && !!crypto.subtle")


def check_layout(tab):
    assert tab.js("document.querySelector('.app-icon').naturalWidth === 512")
    for width in (360, 1100):
        tab.call("Emulation.setDeviceMetricsOverride", width=width, height=800,
                 deviceScaleFactor=1, mobile=False)
        for view in ("routing", "records", "resolution", "history", "filters"):
            tab.click(f"[data-view={view}]")
            assert tab.js(f"!document.getElementById('{view}').hidden")
            overflow = tab.js("document.documentElement.scrollWidth - innerWidth")
            assert overflow == 0, (view, width, overflow)
    print("PASS icon decoded and no page overflow at 360 / 1100 CSS pixels")


def check_import(tab, tmp, editor):
    path = tmp / "rules.txt"
    raw = b"\xef\xbb\xbf||ads.private.example^\r\n@@||ok.ads.private.example^"
    digest = hashlib.sha256(raw).hexdigest()
    tab.click("#filters summary")
    tab.fill("sourceId", "sample-01")
    tab.click("#enabled")
    root = tab.call("DOM.getDocument", depth=0)["root"]["nodeId"]
    field = tab.call("DOM.querySelector", nodeId=root, selector="#file")["nodeId"]

    def upload(content, expected, marker, *, reject=False):
        path.write_bytes(content)
        before = tab.js("document.getElementById('rules').value")
        tab.fill("expectedHash", expected)
        tab.call("DOM.setFileInputFiles", nodeId=field, files=[str(path)])
        tab.wait("!document.getElementById('workspace').inert && !document.getElementById('file').value")
        assert marker in tab.text("importStatus"), marker
        if reject:
            assert tab.js("document.getElementById('rules').value") == before

    upload(raw, "", "未驗證，未提供")
    assert "unverified" in tab.js("document.getElementById('rules').value")
    upload(raw, digest[:-1], "格式錯誤", reject=True)
    upload(raw, hashlib.sha256(raw[3:]).hexdigest(), "不符", reject=True)
    upload(raw, hashlib.sha256(raw.replace(b'\r\n', b'\n')).hexdigest(), "不符", reject=True)
    upload(b"", "", "位元組", reject=True)
    upload(b"!" * 3_000_001, "", "位元組", reject=True)
    for size in (2_999_999, 3_000_000):
        content = b"!" * size
        tab.fill("rules", "")
        upload(content, hashlib.sha256(content).hexdigest(), "相符，來源真偽未驗證")
        assert tab.js("document.getElementById('rules').value.split('\\n')[1].length") == size
    tab.fill("rules", "")
    upload(raw, digest.upper(), "相符，來源真偽未驗證")
    lines = [f"! source sample-01 sha256 {digest}", "||ads.private.example^",
             "@@||ok.ads.private.example^", "! end sample-01"]
    assert tab.js("document.getElementById('rules').value") == "\n".join(lines)
    assert editor.revision == 0 and not list(editor.workspace.iterdir())
    tab.click("#preview")
    tab.wait("!document.getElementById('comparison').hidden")
    assert "封鎖 1，例外 1" in tab.text("notice") and "過濾規則 +4/−0" in tab.text("notice")
    assert "private.example" not in tab.text("notice")
    before, after = [tab.text(k).split()[-1] for k in ("before", "after")]
    assert len(before) == len(after) == 64 and before != after
    assert editor.revision == 0 and not list(editor.workspace.iterdir())
    tab.click("#hashes")
    check_layout(tab)
    tab.click("#save")
    tab.wait("document.getElementById('notice').textContent.includes('未套用')")
    assert tab.text("after").endswith(after) and editor.revision == 1
    draft, = editor.workspace.iterdir()
    assert json.loads((draft / "policy.json").read_bytes())["filter"]["rules"] == lines
    tab.click("#preview")
    tab.wait("document.getElementById('notice').textContent.includes('沒有差異')")
    assert tab.text("before").endswith(after) and tab.text("after").endswith(after)
    print("PASS raw SHA-256, missing / invalid / mismatch, byte limits, preview and isolated save")


def exercise(tab, tmp):
    policy = tmp / "source.json"
    original = (ROOT / "examples/policy.json").read_bytes()
    policy.write_bytes(original)
    log = tmp / "example.log"
    log.write_bytes(b'2026-01-01T01:02:03\tINFO\tdispatch.r0\tkbox_query\t'
                    b'{"uqid":1,"qname":"query.private.example","qtype":1,"rcode":3}\n')
    editor = Editor(policy, BIN, tmp / "drafts", log)
    with serving(Server(editor)) as origin:
        tab.go(origin + "/")
        login(tab, editor)
        check_import(tab, tmp, editor)
    assert policy.read_bytes() == original


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chrome", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or not args.chrome.is_absolute() or not args.chrome.is_file():
        parser.error("enable assertions and supply the absolute path to a trusted installed Chrome")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="web-", dir=ROOT / "target") as folder:
        with chrome(args.chrome, Path(folder)) as browser:
            exercise(browser, Path(folder))
