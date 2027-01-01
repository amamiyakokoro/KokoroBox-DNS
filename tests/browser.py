"""Opt-in browser regression. Only synthetic data and isolated loopback listeners."""
import argparse
from contextlib import contextmanager
import errno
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
from server import Editor, Handler, Server

BIN = ROOT / "target/debug/kokorobox-dns"
HOST = "127.0.0.1"


class Browser:
    """Small synchronous client for a single Chromium tab. No debugging port."""
    def __init__(self, channel):
        self.channel, self.buffer, self.sequence = channel, b"", 0
        self.session = None
        self.statuses = []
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
            if result.get("method") == "Network.responseReceivedExtraInfo":
                self.statuses.append(result["params"]["statusCode"])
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
    tab.call("Emulation.setDeviceMetricsOverride", width=1100, height=800, deviceScaleFactor=1, mobile=False)
    tab.click("#toggle_nav")
    assert tab.js("document.getElementById('rail').offsetWidth === 70")
    tab.click("#toggle_nav")
    assert tab.js("document.getElementById('rail').offsetWidth === 250")
    for mode in ("dark", "light", "system"):
        tab.click("#theme_" + mode)
        assert tab.js("document.documentElement.dataset.theme") == mode
        assert tab.js("document.querySelectorAll('#appearance button[aria-pressed=true]').length === 1")
    print("PASS desktop rail and three appearance modes")
    assert tab.js("document.querySelector('.app-icon').naturalWidth === 512")
    for width in (360, 1100):
        tab.call("Emulation.setDeviceMetricsOverride", width=width, height=800,
                 deviceScaleFactor=1, mobile=False)
        for view in ("overview", "runtime", "routing", "records", "resolution", "history", "filters"):
            if width == 360:
                tab.wait("document.getElementById('rail').inert")
                tab.click("#toggle_nav")
                assert tab.js("document.getElementById('stage').inert")
                tab.click("#close_nav")
                assert tab.js("!document.getElementById('stage').inert")
                tab.click("#toggle_nav")
            tab.click(f"[data-view={view}]")
            assert tab.js("!document.getElementById('stage').inert")
            assert tab.text("page_title")
            assert tab.js(f"!document.getElementById('{view}').hidden")
            overflow = tab.js("Math.max(document.documentElement.scrollWidth - innerWidth,"
                              "el('pages').scrollWidth - el('pages').clientWidth)")
            assert overflow == 0, (view, width, overflow)
            if view in ("routing","records","resolution","history","runtime","filters"):
                # Check all panes (including inactive long forms) without losing selection.
                failures = tab.js("""(() => {
                    const nav = document.querySelector('section:not([hidden]) .subnav');
                    const selected = nav.querySelector('[aria-selected=true]');
                    const issues = [];
                    for (const button of nav.children) {
                        button.click();
                        if (button.id==="show_ad_rules") el("typed_filter").open=true;
                        if (!el(button.getAttribute("aria-controls")).checkVisibility() ||
                            el('pages').scrollWidth > el('pages').clientWidth) issues.push(button.id);
                        if (button.id==="show_ad_rules") el("typed_filter").open=false;
                    }
                    selected.click();
                    return issues;
                })()""")
                assert not failures, (view, width, failures)
    print("PASS icon decoded and no page overflow at 360 / 1100 CSS pixels")


def check_overview(tab, lang, managed):
    assert tab.js("el('toggle_feedback').title") == {
        "en":"Action feedback", "zh-Hans":"操作消息", "zh-Hant":"操作訊息"
    }[lang]
    assert tab.js("el('text_prev').title === el('text_prev').getAttribute('aria-label')")
    assert tab.text("page_title") == {"en":"Overview", "zh-Hans":"概览", "zh-Hant":"概覽"}[lang]
    assert tab.js("!el('overview').hidden && el('metrics_panel').hidden && !el('metric_total').textContent")
    assert tab.js("!el('runtime_info').hidden") == managed
    assert tab.text("summary_local") == "local-resolver.example"
    assert tab.text("summary_remote") == "remote-resolver.example"
    assert tab.js("!performance.getEntriesByType('resource').some(r => "
                  "r.name.endsWith('/api/logs') || r.name.endsWith('/api/metrics'))")
    tab.click("#summary_load")
    tab.wait("!el('summary_load').disabled")
    assert tab.text("metric_total") == "1" and tab.text("metric_hits") == "—", tab.text("summary_hint")
    assert tab.js("!el('overview_upstreams').hidden && el('overview_rows').children.length > 0")
    assert tab.js("!recent.length && !el('rows').children.length")
    assert "query.private.example" not in tab.text("overview") and "secret.detail" not in tab.text("overview")
    tab.click("#go_history")
    assert tab.js("!el('history').hidden")
    tab.click("[data-view=overview]")
    tab.click("#go_runtime")
    assert tab.js("!el('runtime').hidden")
    tab.click("[data-view=overview]")
    tab.click("#go_routing")
    assert tab.js("!el('routing').hidden")
    for key in ("search", "test_name", "answer_ips", "outcomes", "route_cases", "sourceId", "rules"):
        tab.fill(key, "invalid")
        tab.js(f"el('{key}').dispatchEvent(new Event('input',{{bubbles:true}}))")
        assert bool(tab.text("edit_state")) == (key == "rules"), key
        tab.fill(key, "")
    tab.click("[data-view=overview]")
    assert tab.text("edit_state")
    tab.click("#reset")
    assert not tab.text("edit_state")
    tab.click("[data-view=filters]")


def check_rule_links(tab, editor):
    def enter(key, value):
        tab.fill(key, value)
        tab.js(f"el('{key}').dispatchEvent(new Event('input',{{bubbles:true}}))")

    def trial():
        tab.click("#show_route_test")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert tab.js("!!el('test_result').querySelector('button')"), tab.text("test_result")

    def delay():
        tab.js("""(() => {
            const fetch = window.fetch;
            window.resumeRoute = null;
            window.fetch = async (...args) => {
                window.fetch = fetch;
                const response = await fetch(...args);
                await new Promise(resolve => { window.resumeRoute = resolve; });
                return response;
            };
            window.oldRoute = el('explain').onclick();
        })()""")
        tab.wait("!!window.resumeRoute")

    revision = editor.revision
    tab.click("[data-view=routing]")
    tab.click("#show_priority")
    prefix = [f"local full:d{i}.example" for i in range(39)]
    # A name match for the wrong type still occupies an editor slot.
    prefix[1] = "local qtype:MX full:cdn.example"
    raw = "\n".join(prefix + ["", "local full:cdn.example:@tag", "",
                             "remote full:cdn.example", "local domain:example"])
    enter("ordered_rules", raw)
    enter("rule_search", "nomatch")
    tab.click("#rule_mode")
    enter("test_name", "cdn.example")
    enter("listen_port", "23553")
    trial()
    assert tab.js("Array.from(el('test_result').querySelectorAll('button'), b=>b.textContent)") == [
        "定位生效規則 #41", "後續符合 #42", "未套用標記 #40"]
    tab.click("#test_result button")
    assert tab.js("document.activeElement.textContent.startsWith('#41cdn.example') && !el('rule_search').value")
    assert tab.text("rule_page") == "2 / 2"
    assert tab.js("el('ordered_rules').value") == raw
    assert tab.js("el('listen_port').value === '23553' && !!el('edit_state').textContent")

    # A move invalidates the previous ordinal, even if its old button is kept.
    tab.js("window.staleRule = el('test_result').querySelector('button')")
    tab.click(".rule-row .rule-move:last-child")
    assert not tab.text("test_result")
    tab.click("#show_route_test")
    tab.js("window.staleRule.click(); delete window.staleRule")
    assert tab.js("el('route_test').checkVisibility()")
    trial()
    assert "定位生效規則 #41" in tab.text("test_result")
    tab.click("#test_result button:nth-child(2)")
    assert tab.js("document.activeElement.textContent.startsWith('#42cdn.example')")
    tab.click(".rule-row:last-child .rule-edit")
    tab.click("#rule_delete")
    assert not tab.text("test_result")
    trial()
    tab.click("#test_result button:last-child")
    assert tab.js("document.activeElement.textContent.startsWith('#40cdn.example:@tag')")
    tab.click(".rule-row:last-child .rule-edit")
    enter("rule_value", "changed.example")
    tab.click("#rule_apply")
    assert not tab.text("test_result")

    # Programmatic changes without input events also fail closed.
    trial()
    tab.fill("ordered_rules", raw)
    tab.click("#test_result button")
    assert "重新試算" in tab.text("test_result") and tab.js("el('route_test').checkVisibility()")
    assert tab.js("el('ordered_rules').value") == raw
    delay()
    tab.fill("answer_ips", "192.0.2.8")
    tab.js("window.resumeRoute(); window.oldRoute")
    assert "重新試算" in tab.text("test_result") and not tab.js("el('test_result').querySelector('button')")
    enter("answer_ips", "")
    enter("outcomes", "NODATA")
    delay()
    tab.fill("outcomes", "SERVFAIL")
    tab.js("window.resumeRoute(); window.oldRoute")
    assert "重新試算" in tab.text("test_result") and "NODATA" not in tab.text("test_result")
    enter("outcomes", "")
    delay()
    tab.fill("listen_port", "24553")
    tab.js("window.resumeRoute(); window.oldRoute")
    assert "重新試算" in tab.text("test_result")
    delay()
    enter("ordered_rules", "local full:cdn.example")
    tab.js("window.resumeRoute(); window.oldRoute")
    assert not tab.text("test_result")
    delay()
    enter("ordered_rules", "remote full:cdn.example")
    tab.js("el('explain').onclick()")
    newer = tab.text("test_result")
    assert "境外上游" in newer
    tab.js("window.resumeRoute(); window.oldRoute")
    assert tab.text("test_result") == newer
    assert tab.js("el('listen_port').value === '24553' && el('ordered_rules').value === 'remote full:cdn.example'")

    enter("route_cases", "cdn.example A local\ncdn.example AAAA local")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    assert tab.js("el('batch_result').querySelectorAll('button').length === 1")
    tab.click("#batch_result button")
    assert tab.js("document.activeElement.textContent.startsWith('#1cdn.example')")
    enter("ordered_rules", raw)
    assert not tab.text("batch_result")
    assert editor.revision == revision
    tab.click("#reset")
    assert not tab.text("edit_state")
    enter("test_name", "")
    enter("route_cases", "")
    print("PASS draft rule jumps, blank lines, stale moves/deletes/edits and out-of-order replies")


def check_editors(tab, editor):
    check_rule_links(tab, editor)

    def click(selector):
        assert tab.js(f"document.querySelector({json.dumps(selector)}).checkVisibility()"), selector
        tab.click(selector)

    def enter(key, value):
        tab.fill(key, value)
        tab.js(f"el('{key}').dispatchEvent(new Event('input',{{bubbles:true}}))")

    def rules():
        return tab.js("el('ordered_rules').value")

    click("[data-view=runtime]")
    click("#show_lookup")
    if hasattr(editor, "pid"):
        assert tab.js("el('live_panel').checkVisibility()")
        assert tab.js("el('process_status').querySelectorAll('[role=columnheader]').length === 3")
        assert "初始策略" in tab.text("process_status")
    else:
        assert tab.js("el('live_panel').hidden") and "獨立編輯器" in tab.text("no_live")
    click("[data-view=filters]")
    enter("ad_search","missing")
    click("#ad_find")
    assert tab.text("ad_match") == "找不到相符文字" and not tab.text("edit_state")
    enter("rules", "! source one unverified\n||ads.test^\n! end one\n! source one unverified\n! end one")
    click("#open_sources")
    assert "不完整或重複" in tab.text("ad_sources") and not tab.js("el('ad_sources').children.length")
    click("#reset")
    assert not tab.text("edit_state") and not tab.js("el('ad_search').value")
    click("[data-view=overview]")
    click("#go_routing")
    click("#show_priority")
    # Use a real log row on both editors. Cancelling keeps unfinished text,
    # confirming affects the form only, even from another tab and raw mode.
    click("#rule_mode")
    enter("ordered_rules", "local domain:example\n\nremote full:last.example")
    click("[data-view=history]")
    click("#show_queries")
    click("#refresh")
    tab.wait("!!el('rows').querySelector('.log-rule')")
    original = rules()
    click("#rows .log-rule")
    assert tab.text("rule_example") == "remote full:query.private.example"
    assert tab.js("el('rule_position').value === '1' && el('rule_delete').hidden")
    click("#rule_cancel")
    assert rules() == original and not tab.js("el('rule_value').value")
    click("#rows .log-rule")
    click("#rule_apply")
    assert rules() == "remote full:query.private.example\n" + original
    assert tab.js("el('priority').checkVisibility() && document.activeElement.matches('.rule-edit')")
    assert tab.text("edit_state")
    click("#reset")
    assert not rules()
    click("[data-view=history]")
    click("#clear_logs")
    click("[data-view=routing]")
    enter("rule_search", "does-not-match")
    assert not tab.text("edit_state")
    click("#rule_add")
    enter("rule_value", "private.example")
    click("#rule_cancel")
    assert not rules() and not tab.js("el('rule_value').value")
    click("#rule_add")
    enter("rule_value", "video.example:@tag")
    click("#rule_apply")
    assert rules() == "remote domain:video.example:@tag" and tab.text("edit_state")
    click(".rule-edit")
    tab.fill("rule_target", "local")
    click("#rule_apply")
    click("#rule_add")
    tab.fill("rule_kind", "qtype")
    tab.js("el('rule_kind').dispatchEvent(new Event('change'))")
    assert tab.js("el('rule_target').disabled && el('rule_value').disabled")
    click("#rule_apply")
    click(".rule-row:last-child .rule-move")
    assert rules() == "nxdomain qtype:65\nlocal domain:video.example:@tag"
    click(".rule-edit")
    click("#rule_delete")
    assert rules() == "local domain:video.example:@tag"
    click("#rule_mode")
    click("[data-expand=ordered_rules]")
    regex = r"remote regexp:^api\d+\.test$"
    value = rules() + "\n\n" + regex
    enter("text_value", value)
    click("#text_apply")
    click("#rule_mode")
    enter("rule_search", "REGEXP")
    assert tab.js("el('rule_rows').children.length === 1 && !el('rule_rows').querySelector('.rule-move:enabled')")
    click(".rule-edit")
    assert tab.js("el('rule_position').disabled")
    assert tab.js("el('rule_value').value") == regex.split(":", 1)[1]
    click("#rule_apply")
    assert rules() == value
    click("#show_route_test")
    enter("test_name", "api7.test")
    click("#explain")
    tab.wait("!el('workspace').inert")
    assert "#2 regexp" in tab.text("test_result"), tab.text("test_result")
    click("#show_priority")
    enter("rule_search", "")
    click("#rule_add")
    enter("rule_value", "first.example")
    enter("rule_position", "4")
    click("#rule_apply")
    assert tab.js("el('rule_dialog').open") and rules() == value
    enter("rule_position", "1")
    click("#rule_apply")
    assert rules() == "remote domain:first.example\n" + value
    click(".rule-edit")
    enter("rule_position", "3")
    click("#rule_apply")
    # Nonempty slots move, the blank line remains in the third physical slot.
    assert rules().splitlines() == ["local domain:video.example:@tag", regex, "", "remote domain:first.example"]
    click("#rule_mode")
    many = [f"local domain:d{i}.example" for i in range(41)]
    enter("ordered_rules", "\n".join(many))
    click("#rule_mode")
    assert tab.js("el('rule_rows').children.length === 40")
    click(".rule-row:last-child .rule-move:last-child")
    many[-2], many[-1] = many[-1], many[-2]
    assert rules().splitlines() == many and tab.text("rule_page") == "2 / 2"
    click("#rule_prev")
    click("#rule_mode")
    enter("ordered_rules", "unknown <img>\n" + regex)
    click("#rule_mode")
    assert not tab.js("!!el('rule_rows').querySelector('img')")
    click(".rule-edit")
    assert tab.js("el('ordered_rules').checkVisibility() && el('ordered_rules').selectionEnd === 13")
    click("#reset")
    assert not rules() and not tab.text("edit_state")
    click("#show_groups")
    click("#add_group")
    tab.js("""(() => {
        const name = el('group_list').querySelector('[data-field=name]');
        name.value='media';
        name.dispatchEvent(new Event('input',{bubbles:true}));
    })()""")
    click('[data-action="append"]')
    assert "第 2 批" in tab.text("group_list")
    tab.js("""(() => {
        const n = el('group_list').querySelector('[data-field=concurrent]');
        n.value='2';
        n.dispatchEvent(new Event('input',{bubbles:true}));
    })()""")
    assert "第 2 批" not in tab.text("group_list")
    click(".group-row summary")
    assert tab.js("!el('group_list').firstElementChild.open")
    click("#show_priority")
    click("#rule_add")
    tab.fill("rule_target", "group:media")
    enter("rule_value", "cdn.example")
    click("#rule_apply")
    assert rules() == "group:media domain:cdn.example"
    click("[data-view=records]")
    click("[data-expand=hosts]")
    enter("text_value", "nas.home.arpa 192.0.2.22")
    click("#text_cancel")
    assert not tab.js("el('hosts').value")
    click("[data-expand=hosts]")
    enter("text_value", "nas.home.arpa 192.0.2.22")
    click("#text_apply")
    click("#show_reverse")
    click("#show_host_table")
    assert tab.js("el('hosts').value") == "nas.home.arpa 192.0.2.22"
    click("[data-expand=hosts]")
    enter("text_value", "unsaved.private.example")
    tab.js("window.dispatchEvent(new Event('pagehide'))")
    assert tab.js("!el('text_dialog').open && !el('text_value').value && !el('rule_rows').children.length")
    login(tab, editor)
    click("#go_routing")
    click("#rule_add")
    enter("rule_value", "unsaved.private.example")
    tab.js("window.dispatchEvent(new Event('pagehide'))")
    assert tab.js("!el('rule_dialog').open && !el('rule_value').value && !el('rule_example').textContent")
    login(tab, editor)
    assert not rules() and not tab.text("edit_state")
    print("PASS visible rule, group and large editors, literal round trip, pagination, trial and lock")


def check_series(tab, tmp, lang):
    """Use actual offline CLI output from temporary synthetic samples."""
    import subprocess
    from diagnose_series import TOOL, a, plan, sample

    def report(spec, rows, expected):
        paths = [tmp / name for name in ("series-plan.json", "series-rows.json")]
        for path, value in zip(paths, (spec, rows)):
            path.write_text(json.dumps(value))
        res = subprocess.run([sys.executable, "-B", TOOL, *paths], capture_output=True, timeout=5)
        assert res.returncode == expected and not res.stderr
        return res.stdout

    tab.click("[data-view=runtime]")
    tab.js("el('show_service').focus()")
    tab.call("Input.dispatchKeyEvent", type="keyDown", key="End", code="End", windowsVirtualKeyCode=35)
    tab.call("Input.dispatchKeyEvent", type="keyUp", key="End", code="End", windowsVirtualKeyCode=35)
    assert tab.js("""document.activeElement === el('show_series') && el('refresh_status').hidden &&
        el('show_series').getAttribute('aria-selected') === 'true' &&
        el('series').getAttribute('aria-labelledby') === 'show_series' &&
        el('series_open').getAttribute('aria-describedby') === 'series_hint' &&
        el('series_query').labels.length === 1 && el('series_status').getAttribute('role') === 'status'""")
    title, insufficient, missing, unverified = {
        "en": ("Offline diagnostics", "Insufficient", "Missing", "unverified"),
        "zh-Hans": ("离线诊断", "样本不足", "缺测", "未验证"),
        "zh-Hant": ("離線診斷", "樣本不足", "缺測", "未驗證"),
    }[lang]
    assert tab.text("show_series") == title
    draft = tab.js("[el('after').textContent,el('rules').value,el('edit_state').textContent]")
    tab.js("""window.seriesCalls = []; window.normalFetch = window.fetch;
        window.fetch = (...args) => { seriesCalls.push(args[0]); throw Error('unexpected request'); };
        window.seriesScriptRan = false""")
    root = tab.call("DOM.getDocument", depth=0)["root"]["nodeId"]
    field = tab.call("DOM.querySelector", nodeId=root, selector="#series_file")["nodeId"]
    path = tmp / "synthetic-series.json"

    def choose(raw, valid=True):
        path.write_bytes(raw)
        tab.call("DOM.setFileInputFiles", nodeId=field, files=[str(path)])
        tab.wait("!el('series_result').hidden" if valid else
                 "el('series_status').classList.contains('bad') && el('series_clear').disabled")
        assert tab.js("!el('series_file').value")
        if not valid:
            assert tab.js("""el('series_result').hidden && !seriesReport && !el('series_query').length &&
                !el('series_groups').childElementCount && !window.seriesScriptRan &&
                !el('series').querySelector('img,script') && !el('series').textContent.includes('private.test')""")

    absent = report(plan(2, max_p95_us=0), [], 1)
    choose(absent)
    assert missing in tab.text("series_groups") and insufficient in tab.text("series_groups")
    assert "μs" not in tab.text("series_groups")
    assert tab.js("el('series_groups').querySelectorAll('strong.bad').length === 4")
    short = report(plan(), [sample(us=0)], 0)
    choose(short)
    assert insufficient in tab.text("series_groups") and unverified in tab.text("series_status")
    assert tab.js("el('series_groups').querySelectorAll('article').length === 4")
    assert tab.js("el('series_groups').querySelector('article dd:nth-child(2)').textContent") == "1 / 1"
    assert tab.js("el('series_groups').querySelectorAll('dd')[1].textContent") == "0 μs"
    assert not tab.js("el('series_groups').querySelector('strong').textContent.includes('健康')")
    tab.click("#series_clear")
    assert tab.js("document.activeElement === el('series_open') && !seriesReport && !el('series_query').length")

    spec = plan(20, max_p95_us=50)
    alias = "z" * 64
    spec["queries"][alias] = spec["queries"]["q1"]
    rows = [sample(i, alias, 0) for i in range(1, 21)] + [sample(i) for i in range(2, 21)]
    a(rows[-3])["udp"] = dict(status="SERVFAIL", elapsed_us=0)
    a(rows[-3])["comparison"] = "inconclusive"
    mixed = report(spec, rows, 1)
    choose(mixed)
    assert "SERVFAIL" in tab.text("series_groups") and missing in tab.text("series_groups")
    assert insufficient in tab.text("series_groups")
    assert tab.js("el('series_groups').querySelectorAll('strong.bad').length") == 4
    assert "20" in tab.js("el('series_groups').querySelectorAll('dd')[3].textContent")
    tab.js("el('series_query').selectedIndex=1; el('series_query').dispatchEvent(new Event('input',{bubbles:true}));"
           "el('series_query').dispatchEvent(new Event('change'))")
    assert unverified in tab.text("series_groups") and "SERVFAIL" not in tab.text("series_groups")
    assert tab.js("el('series_groups').querySelectorAll('dd')[2].textContent") == "0 μs"
    for width in (360, 1100):
        tab.call("Emulation.setDeviceMetricsOverride", width=width, height=800, deviceScaleFactor=1, mobile=False)
        assert tab.js("el('pages').scrollWidth <= el('pages').clientWidth && "
                      "el('series').scrollWidth <= el('series').clientWidth")

    if lang == "zh-Hant":
        broken = sample(us=0)
        a(broken)["udp"] = dict(status="TRUNCATED", elapsed_us=0)
        a(broken)["comparison"] = "inconclusive"
        choose(report(plan(), [broken], 1))
        assert "TRUNCATED" in tab.text("series_groups")
        assert "μs" not in tab.js("el('series_groups').firstElementChild.textContent")
        incomplete = json.loads(short)
        incomplete["groups"].pop()
        for raw in (b"", b"\xff", b"{", b'{"error":"invalid_input"}', json.dumps(incomplete).encode(),
                    absent.replace(b'"peak_us": null', b'"peak_us": 0', 1),
                    absent.replace(b'"unknown"', b'"no_breach"', 1),
                    short.replace(b'"rounds": 1', b'"rounds": 1.00000000000000001'),
                    short.replace(b'"no_breach"', b'"<img src=private.test>"', 1),
                    short.replace(b'"rounds": 1', b'"rounds": 2, "rounds": 1'),
                    short.replace(b'"q1"', b'"<img src=private.test onerror=seriesScriptRan=true>"'),
                    short.replace(b'"usable": 1', b'"usable": false', 1),
                    short.replace(b'"peak_us": 0', b'"peak_us": -1', 1),
                    short.replace(b'"p95_us": null', b'"p95_us": 0', 1),
                    short.replace(b'"trailing_ok": 1', b'"trailing_ok": 0', 1),
                    short.replace(b'"no_breach"', b'"confirmed"', 1),
                    mixed.replace(b'"passed": false', b'"passed": true'),
                    mixed.replace(b'"missing"', b'"private.test"'),
                    mixed.replace(b'"missing": 1', b'"missing": 0'),
                    mixed.replace(b'"query_id": "q1"', b'"query_id": "q2"', 1),
                    short.replace(b'"transport": "tcp"', b'"transport": "udp"', 1)):
            choose(raw, False)
        choose(short.ljust(4 * 1024 * 1024))
        choose(short.ljust(4 * 1024 * 1024 + 1), False)
        choose(mixed)
        # Reject an I/O failure and clear a cancelled selection before another attempt.
        tab.js("""window.readFileBytes = File.prototype.arrayBuffer;
            File.prototype.arrayBuffer = async () => { throw Error('private.test'); }""")
        choose(short, False)
        tab.js("File.prototype.arrayBuffer = readFileBytes")
        choose(short)
        tab.js("""el('series_file').click = () => {}; el('series_open').click();
            delete el('series_file').click""")
        assert tab.js("!seriesReport && el('series_result').hidden && !el('series_status').textContent")

    def delayed():
        tab.js("""window.readFileBytes = File.prototype.arrayBuffer;
            File.prototype.arrayBuffer = function() {
                File.prototype.arrayBuffer = readFileBytes;
                return new Promise(resolve => { window.finishRead = resolve; });
            }""")
        path.write_bytes(short)
        tab.call("DOM.setFileInputFiles", nodeId=field, files=[str(path)])
        tab.wait("typeof window.finishRead === 'function' && el('series_result').hidden")

    delayed()
    choose(mixed)
    tab.js(f"finishRead(new TextEncoder().encode({json.dumps(short.decode())}).buffer); delete window.finishRead")
    assert "SERVFAIL" in tab.text("series_groups")
    assert tab.js("[el('after').textContent,el('rules').value,el('edit_state').textContent]") == draft
    assert tab.js("!el('comparison').hidden && !seriesCalls.length && !localStorage.length && !sessionStorage.length")
    tab.js("window.fetch = normalFetch")
    if lang == "zh-Hant":
        delayed()
    tab.click("#logout")
    if lang == "zh-Hant":
        tab.js(f"finishRead(new TextEncoder().encode({json.dumps(short.decode())}).buffer); delete window.finishRead")
    assert tab.js("""!seriesReport && !el('series_status').textContent && !el('series_groups').childElementCount &&
        !el('series_query').length && !el('series_file').value && el('series_result').hidden""")
    print("PASS local-only offline series, evidence gaps, keyboard, stale reads and lock", lang)


def check_answer_sample(tab, lang, managed):
    def enter(key, value):
        tab.fill(key, value)
        tab.js(f"el('{key}').dispatchEvent(new Event('input',{{bubbles:true}}))")

    assert tab.js("""el('answer_ips').labels.length === 1 &&
        el('answer_ips').getAttribute('aria-describedby') === 'answer_help' &&
        el('test_result').getAttribute('aria-live') === 'polite' &&
        el('active_result').getAttribute('aria-live') === 'polite'""")
    label, backup, disabled, error = {
        "en": ("First-batch answer IPs", "Local answer rejected", "No answer IP checks", "answer IPs"),
        "zh-Hant": ("首批回覆 IP", "本地回覆不符", "未啟用回覆 IP", "回覆 IP"),
        "zh-Hans": ("首批响应 IP", "本地响应不符", "未启用响应 IP", "响应 IP"),
    }[lang]
    assert label in tab.js("el('answer_ips').labels[0].textContent")
    assert tab.js("""[undefined, {}, {count:2,decision:'eligible',require:'all',local:1},
                        {count:1,decision:'eligible',require:'any',local:1,denied:1}]
        .every(answer_sample => {
            try { describeSample({route:'gray', answer_sample}); return false; }
            catch(e) { return e.message === t('無法判定回覆 IP 條件'); }
        })""")
    tab.js("el('answer_ips').focus()")
    assert tab.js("document.activeElement === el('answer_ips')")
    enter("test_name","trial.test")
    enter("test_qtype","A")
    enter("gray_domains","trial.test")
    enter("local_ips","192.0.2.0/24")
    enter("remote_ips","192.0.2.128/25")
    enter("answer_ips","192.0.2.1\n192.0.2.129")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    text = tab.text("test_result")
    assert backup in text and "2 / 2" in text and "1 / 2" in text and "192.0.2." not in text, text
    if managed:
        tab.click("#explain_active")
        tab.wait("!el('workspace').inert")
        assert disabled in tab.text("active_result") and tab.text("test_result") == text
    enter("answer_ips","<img src=x>")
    assert not tab.text("test_result") and not tab.text("active_result")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    assert error in tab.text("test_result") and backup not in tab.text("test_result"), tab.text("test_result")
    assert tab.js("el('test_result').classList.contains('bad') && !el('test_result').querySelector('img')")
    assert tab.js("!('answer_ips' in settings()) && el('listen_port').value === '21553'")
    assert tab.js("""el('outcomes').labels.length === 1 &&
        el('outcomes').getAttribute('aria-describedby') === 'outcomes_help outcomes_scope' &&
        !('outcomes' in settings())""")
    tab.js("el('outcomes').focus()")
    assert tab.js("document.activeElement === el('outcomes')")
    missing, aborted, unknown = {
        "en": ("No sample","Batch unreachable","Final reply and race winner unknown"),
        "zh-Hant": ("未提供樣本","此批不執行","最終回覆與競速未知"),
        "zh-Hans": ("未提供样本","此批不执行","最终响应与竞速未知"),
    }[lang]
    def scenario(text):
        enter("outcomes",text)
        assert not tab.text("test_result") and not tab.text("active_result")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        return tab.text("test_result")
    assert "IP" in scenario("NODATA") and tab.js("el('test_result').classList.contains('bad')")
    enter("answer_ips","")
    assert missing in scenario("NXDOMAIN")
    assert aborted in scenario("TIMEOUT")
    if managed:
        tab.click("#explain_active")
        tab.wait("!el('workspace').inert")
        assert unknown in tab.text("active_result") and aborted not in tab.text("active_result")
    text = scenario("SERVFAIL\nNODATA")
    assert all(key in text for key in ("SERVFAIL","NODATA",unknown)) and missing not in text
    member = {"en":"Member 1","zh-Hant":"成員 1","zh-Hans":"成员 1"}[lang]
    assert all(v in tab.text("outcomes_help") for v in ("IP=","REFUSED"))
    assert "512" in tab.text("outcomes_scope")
    text = scenario("IP=192.0.2.128\nIP=192.0.2.1")
    assert all(v in text for v in (member,backup,disabled,unknown,"1 / 1")) and "192.0.2." not in text, text
    text = scenario("IP=192.0.2.128\nREFUSED")
    assert all(v in text for v in (member,"REFUSED",unknown)) and disabled not in text
    assert aborted in scenario("IP=192.0.2.1")
    for bad in ("IP=192.0.2.1\nREFUSED","IP=192.0.2.1,","IP=::1","IP=<img>"):
        text = scenario(bad)
        assert unknown not in text and member not in text and tab.js("el('test_result').classList.contains('bad')")
    # Render a full three-member group. The first answer may be rejected
    # even if a slower member would have passed the address filter.
    assert tab.js("""(() => {
        const candidate = (member, denied, action) => ({result:'IP',member,action,
            checks:{count:1,decision:action,denied}});
        const batch = {trigger:'first',members:3,state:'order_dependent',possibilities:[
            candidate(1,1,'next_batch'),{result:'NXDOMAIN',action:'negative_reply'},candidate(3,0,'eligible')]};
        const report = {mode:'offline',qtype:1,route:'group',
            lookup:{deny_ip_check:true,retry_empty_address:false,retry_address_types:[],retry_nodata_types:[],retry_rcodes:['SERVFAIL','REFUSED'],
                    always_standby:false,threshold_ms:500,
                    upstreams:[{route:'group',batch:1,parallel:[{},{},{}]},{route:'group',batch:2,when:'primary_failed_or_threshold'}]},
            outcome_sample:{assumption:'cache_miss',final:'unknown',batches:[batch,
                {trigger:'conditional_or_threshold',members:1,state:'missing',possibilities:[]}]}};
        const text = describeOutcomes(report);
        if (![t('成員 {0}',3),t('本批回覆遭拒，進入下一批'),t('符合 IP 條件，未驗證實際回覆'),
              t('視前一批完成順序或門檻而定'),'NXDOMAIN'].every(s => text.includes(s))) return false;
        for (const codes of [undefined, null, ['NXDOMAIN'], ['unknown'], ['REFUSED','REFUSED']]) {
            try { describeOutcomes({...report,lookup:{...report.lookup,retry_rcodes:codes}}); return false; } catch {}
        }
        for (const types of [undefined,null,['TXT','TXT'],['AAAA'],[65],['txt']]) {
            try { describeOutcomes({...report,lookup:{...report.lookup,retry_nodata_types:types}}); return false; } catch {}
        }
        for (const types of [undefined,null,['AAAA'],['A','A'],['TXT'],[1]]) {
            try { describeOutcomes({...report,lookup:{...report.lookup,retry_address_types:types}}); return false; } catch {}
        }
        for (const types of [undefined,null,[],['A','A'],['AAAA','A'],['aaaa'],['TXT'],[28]]) {
            if (retriesNodata({...report,lookup:{...report.lookup,retry_empty_address:true,retry_address_types:types}})!==null) return false;
        }
        for (const flag of [null, undefined, 0, 'false']) {
            try { describeOutcomes({...report,lookup:{...report.lookup,retry_empty_address:flag}}); return false; } catch {}
        }
        for (const value of [undefined,null,1,'true',true]) {
            try { describeOutcomes({...report,lookup:{...report.lookup,always_standby:value}}); return false; } catch {}
        }
        const eager = {...report.lookup,always_standby:true,upstreams:[report.lookup.upstreams[0],
                       {route:'group',batch:2,when:'always_standby'}]};
        try { describeOutcomes({...report,lookup:eager}); return false; } catch {}
        for (const bad of [candidate(1,0,'eligible'),candidate(3,1,'eligible'),{result:'REFUSED',action:'next_batch'}]) {
            batch.possibilities[2] = bad;
            try { describeOutcomes(report); return false; } catch {}
        }
        return true;
    })()""")
    assert unknown not in scenario("<img>") and not tab.js("el('test_result').querySelector('img')")
    assert tab.js("el('test_result').classList.contains('bad')")
    assert tab.js("""[null, {}, {assumption:'cache_miss',final:'unknown',batches:[]},
        {assumption:'cache_miss',final:'unknown',batches:[{trigger:'first',members:1,state:'derived',possibilities:[]}]},
        {assumption:'cache_miss',final:'unknown',batches:[{trigger:'first',members:1,state:'derived',
            possibilities:[{result:'IP',member:2,action:'unchecked',checks:{count:1,decision:'unchecked'}}]}]},
        {assumption:'cache_miss',final:'unknown',batches:[{trigger:'first',members:1,state:'derived',
            possibilities:[{result:'forward_error',action:'negative_reply'}]}]}]
        .every(outcome_sample => {
            try { describeOutcomes({mode:'offline',qtype:1,route:'remote',lookup:{deny_ip_check:false,upstreams:[{route:'remote'}]},outcome_sample}); return false; }
            catch(e) { return e.message === t('情境資料缺漏或矛盾，無法判定。'); }
        })""")
    enter("outcomes","")
    for key in ("answer_ips","gray_domains","local_ips","remote_ips"):
        enter(key,"")
    enter("test_qtype","AAAA")


def check_typed_rules(tab, lang):
    tab.click("[data-view=filters]")
    tab.click("#show_ad_rules")
    tab.js("el('typed_filter').open=true")
    assert tab.js("""['typed_kind','typed_mode','typed_domain'].every(k=>el(k).labels.length===1)
        && el('typed_add').getAttribute('aria-controls')==='rules'
        && el('typed_status').getAttribute('role')==='status'""")
    assert {"en":"Append to draft","zh-Hans":"追加到草稿","zh-Hant":"附加至草稿"}[lang] == tab.text("typed_add")
    assert all(text in tab.text("typed_hint") for text in ("NODATA","NXDOMAIN"))
    tab.fill("response", "nodata")
    tab.fill("rules", "! retain")
    tab.fill("typed_domain", "ads.test^$dnstype=A")
    tab.click("#typed_add")
    assert tab.js("el('typed_domain').getAttribute('aria-invalid')==='true' && el('rules').value==='! retain'")
    assert "ASCII" in tab.text("typed_status")
    for domain, mode in [("ADS.test.", "block"), ("ok.ads.test", "allow")]:
        tab.fill("typed_domain",domain)
        tab.fill("typed_mode",mode)
        tab.fill("typed_kind","SVCB")
        tab.js("el('typed_add').focus()")
        for phase in ("keyDown","keyUp"):
            tab.call("Input.dispatchKeyEvent", type=phase, key=" ", code="Space", windowsVirtualKeyCode=32)
        assert tab.js("!el('typed_domain').value && !el('typed_domain').hasAttribute('aria-invalid')")
        assert {"en":"Rule added","zh-Hant":"規則已加入草稿","zh-Hans":"规则已添加到草稿"}[lang] in tab.text("typed_status")
    assert tab.js("el('rules').value") == "! retain\n||ads.test^$dnstype=SVCB\n@@||ok.ads.test^$dnstype=SVCB"
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert {"en":"Block 1, allow 1","zh-Hant":"另按類型計算，封鎖 1，例外 1","zh-Hans":"另按类型计算，拦截 1，例外 1"}[lang] in tab.text("notice"), tab.text("notice")
    tab.click("[data-view=routing]")
    tab.click("#show_route_test")
    tab.fill("test_qtype","SVCB")
    for name in ("ads.test","ok.ads.test"):
        tab.fill("test_name",name)
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        if name == "ads.test":
            assert "RCODE 0" in tab.text("test_result") and "NODATA" in tab.text("test_result")
        else:
            assert {"en":"Filter exception applied","zh-Hant":"已套用過濾例外","zh-Hans":"已应用过滤例外"}[lang] in tab.text("test_result")
    tab.click("[data-view=filters]")
    tab.fill("typed_domain","_sip._TCP.more.test.")
    tab.fill("typed_kind","SRV")
    tab.click("#typed_add")
    assert tab.js("el('rules').value.endsWith('||_sip._tcp.more.test^$dnstype=SRV')")
    assert not tab.text("test_result") and tab.js("el('comparison').hidden")
    tab.fill("test_qtype","A")
    tab.fill("response","nxdomain")
    tab.js("el('typed_filter').open=false")
    print("PASS keyboard dnstype builder, scoped counts, NODATA, exception and stale preview",lang)


def check_cname_targets(tab, lang, managed):
    def enter(key, value):
        tab.fill(key, value)
        tab.js(f"el('{key}').dispatchEvent(new Event('input',{{bubbles:true}}))")

    def explain():
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        return tab.text("test_result")

    label, blocked, miss, disabled, conflict = {
        "en": ("Blocked CNAME targets","would be blocked","Actual answer unknown","checks are off","only one"),
        "zh-Hans": ("拦截的 CNAME 目标","拦截整份响应","实际响应未知","检查未启用","只能提供一种"),
        "zh-Hant": ("封鎖的 CNAME 目標","封鎖整份回覆","實際回答未知","檢查未啟用","只能提供一種"),
    }[lang]
    assert tab.js("el('cname_domains').labels[0].textContent") == label
    assert tab.js("""el('cname_domains').getAttribute('aria-describedby')==='cname_hint'
        && el('cname_targets').getAttribute('aria-describedby')==='cname_help'
        && el('cname_targets').labels.length===1""")
    enter("cname_domains","track.test\nTRACK.test")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert label in tab.text("notice") and "track.test" not in tab.text("notice")
    tab.click("[data-view=routing]")
    tab.click("#show_route_test")
    tab.js("el('cname_targets').focus()")
    assert tab.js("document.activeElement===el('cname_targets')")
    enter("test_name","front.test")
    enter("test_qtype","A")
    enter("cname_targets","safe.test\nimg.track.test.")
    text = explain()
    assert blocked in text and "NXDOMAIN" in text and ".test" not in text, text
    if managed:
        tab.click("#explain_active")
        tab.wait("!el('workspace').inert")
        assert disabled in tab.text("active_result")
    enter("cname_targets","nottrack.test")
    assert not tab.text("test_result") and not tab.text("active_result")
    assert miss in explain()
    enter("outcomes","NODATA")
    assert conflict in explain()
    enter("outcomes","")
    enter("cname_targets","<img>")
    assert "4096" in explain() and tab.js("!el('test_result').querySelector('img')")
    assert tab.js("""[null,{}, {count:1,matched:0,decision:'block'}, {count:1,matched:1,decision:'no_match'},
          {count:1,decision:'disabled'}, {count:1,matched:2,decision:'block'}].every(cname_sample =>
          describeCnames({route:'remote',lookup:{cname_filter:{suffixes:1,block_rcode:3}},cname_sample})
          === t('情境資料缺漏或矛盾，無法判定。'))""")
    enter("cname_targets","track.test")
    assert blocked in explain()
    enter("cname_domains","")
    assert not tab.text("test_result") and disabled in explain()
    enter("cname_targets","")
    tab.click("[data-view=filters]")
    print("PASS CNAME filter, target samples, unknowns, keyboard focus and invalidation",lang)


def check_typed_routes(tab, lang):
    def set_type(field, value):
        tab.fill(field,value)
        tab.js(f"el('{field}').dispatchEvent(new Event('change',{{bubbles:true}}))")

    def trial(kind):
        tab.click("#show_route_test")
        tab.fill("test_name","cdn.video.test")
        set_type("test_qtype",kind)
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        return tab.text("test_result")

    tab.click("#show_priority")
    assert not tab.js("el('ordered_rules').value")
    tab.click("#rule_add")
    assert tab.js("""(() => {
        const c=el('rule_qtype'); c.focus();
        return document.activeElement===c && c.labels.length===1 && !c.value &&
            c.getAttribute('aria-describedby')==='rule_scope_hint' && c.options.length===12 && ['CAA','NS','SOA'].every(t=>[...c.options].some(o=>o.value===t));
    })()""")
    assert tab.js("el('rule_qtype').labels[0].textContent") == {
        "en":"Record type constraint", "zh-Hans":"限定记录类型","zh-Hant":"限定記錄類型"}[lang]
    set_type("rule_target","local")
    set_type("rule_kind","wildcard")
    tab.fill("rule_value","*.video.test")
    set_type("rule_qtype","AAAA")
    line="local qtype:AAAA wildcard:*.video.test"
    assert tab.text("rule_example")==line
    tab.click("#rule_apply")
    assert tab.js("el('ordered_rules').value")==line and "AAAA" in tab.text("rule_rows")
    assert "#1 wildcard" not in trial("A")
    assert "#1 wildcard · AAAA" in trial("AAAA")
    tab.click("#test_result button")
    assert tab.js("document.activeElement.matches('.rule-edit')")
    tab.click(".rule-edit")
    assert tab.js("el('rule_qtype').value==='AAAA' && el('rule_kind').value==='wildcard'")
    set_type("rule_qtype","HTTPS")
    tab.click("#rule_cancel")
    assert tab.js("el('ordered_rules').value")==line and not tab.js("el('rule_qtype').value")
    tab.click(".rule-edit")
    set_type("rule_qtype","A")
    tab.click("#rule_apply")
    assert not tab.text("test_result")
    assert "#1 wildcard · A" in trial("A")
    for kind in ("NS","SOA"):
        tab.click("#show_priority")
        tab.click(".rule-edit")
        set_type("rule_qtype",kind)
        tab.click("#rule_apply")
        assert "#1 wildcard · "+kind in trial(kind)
        assert "#1 wildcard" not in trial("A")
    print("PASS zone routing, labels and negative SOA evidence",lang,flush=True)
    tab.click("#show_priority")
    tab.click(".rule-edit")
    set_type("rule_kind","qtype")
    assert tab.js("el('rule_scope').hidden && el('rule_qtype').disabled")
    assert tab.text("rule_example")=="nxdomain qtype:65"
    tab.click("#rule_delete")
    assert not tab.js("el('ordered_rules').value")
    tab.click("#show_route_test")
    set_type("test_qtype","AAAA")
    print("PASS typed routes, focus, jump, cancel, invalidation and legacy rule",lang)

    tab.click("#show_priority")
    tab.click("#rule_add")
    set_type("rule_target","nodata")
    set_type("rule_qtype","HTTPS")
    tab.fill("rule_value","video.test")
    tab.js("el('rule_value').dispatchEvent(new Event('input',{bubbles:true}))")
    assert tab.text("rule_example")=="nodata qtype:HTTPS domain:video.test"
    assert tab.js("""!el('rule_reply_hint').hidden && el('rule_target').getAttribute('aria-describedby')==='rule_reply_hint'
        && ['nodata','refused','nxdomain'].every(v=>Array.from(el('set_target').options).some(o=>o.value===v))""")
    assert tab.js("el('rule_target').selectedOptions[0].text")==("NODATA · Empty answer" if lang=="en" else "NODATA · 空回答")
    tab.click("#rule_apply")
    result = trial("HTTPS")
    assert "RCODE 0" in result and "NODATA" in result, result
    tab.click("#test_result button")
    assert tab.js("document.activeElement.matches('.rule-edit')")
    tab.click(".rule-edit")
    set_type("rule_target","nxdomain")
    assert tab.js("""el('rule_apply').disabled && !el('rule_conflict').hidden && el('rule_qtype').value==='HTTPS'
        && el('rule_qtype').getAttribute('aria-invalid')==='true'
        && el('rule_qtype').getAttribute('aria-describedby')==='rule_scope_hint rule_conflict'""")
    tab.js("el('rule_form').requestSubmit()")
    assert tab.js("el('rule_dialog').open && el('ordered_rules').value==='nodata qtype:HTTPS domain:video.test'")
    set_type("rule_qtype","")
    assert tab.js("!el('rule_apply').disabled && el('rule_conflict').hidden")
    tab.click("#rule_apply")
    assert "RCODE 3" in trial("A")
    tab.click("#test_result button")
    tab.click(".rule-edit")
    assert tab.js("el('rule_target').value==='nxdomain' && el('rule_kind').value==='domain'")
    set_type("rule_target","refused")
    set_type("rule_qtype","TXT")
    tab.click("#rule_apply")
    assert "RCODE 5" in trial("TXT")
    tab.click("#show_priority")
    tab.click(".rule-edit")
    tab.click("#rule_delete")
    assert not tab.js("el('ordered_rules').value")
    tab.click("#show_route_test")
    set_type("test_qtype","AAAA")
    print("PASS ordered replies, conflict guard, jump and edit",lang)


def check_local_ptr(tab,lang):
    label = {"en":"Generate PTR from local A / AAAA","zh-Hans":"从本地 A／AAAA 生成 PTR",
             "zh-Hant":"從本地 A／AAAA 產生 PTR"}[lang]
    tab.fill("local_rr","hidden.home.arpa 0 A 192.0.2.13")
    tab.click("#show_reverse")
    assert tab.js("""(() => {
        const c = el('ptr_from_local_rr');
        c.focus();
        return !c.checked && document.activeElement===c && c.labels.length===1 &&
          c.getAttribute('role')==='switch' && c.getAttribute('aria-describedby')==='ptr_rr_hint ptr_shared_hint';
    })()""")
    assert "TTL" in tab.text("ptr_rr_hint") and "PTR" in tab.text("ptr_shared_hint")
    for action in ("keyDown","keyUp"):
        tab.call("Input.dispatchKeyEvent",type=action,key=" ",code="Space",windowsVirtualKeyCode=32)
    assert tab.js("el('ptr_from_local_rr').checked && !el('ptr_from_hosts').checked")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert label in tab.text("notice") and "hidden.home" not in tab.text("notice"),tab.text("notice")
    tab.click("[data-view=routing]")
    tab.click("#show_route_test")
    tab.fill("test_name","13.2.0.192.in-addr.arpa")
    tab.fill("test_qtype","PTR")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    report=tab.text("test_result")
    assert label in report and "TTL 0 s" in report and "hidden.home" not in report,report
    assert "ptr_source=" in tab.text("route_ptr_options") and "ptr_ttl=" in tab.text("route_ptr_options")
    assert tab.js("el('route_cases').getAttribute('aria-describedby').includes('route_ptr_options')")
    tab.fill("route_cases","13.2.0.192.in-addr.arpa PTR static_ptr ptr_source=manual ptr_ttl=60s")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    mismatch=tab.text("batch_result")
    assert all(word in mismatch for word in ("manual","local_rr","60s"," 0s")),mismatch
    assert "hidden.home" not in mismatch
    tab.click("[data-view=records]")
    tab.click("#show_reverse")
    tab.click("#ptr_from_local_rr")
    assert not tab.text("batch_result") and not tab.text("test_result")
    assert tab.js("""['manual','test','live'].every(k=>{
        const field=el(k==='manual'?'ptr':k+'_name');
        return field.labels.length===1 && field.getAttribute('aria-describedby').includes(k+'_ptr_hint');
    })""")
    assert "ttl=300" in tab.text("manual_ptr_hint") and "ptr_target=" in tab.text("route_ptr_options")
    tab.fill("ptr","192.0.2.13 manual.test ttl=0\n2001:db8::7 node.test ttl=86400")
    tab.click("[data-view=routing]")
    tab.click("#show_route_test")
    tab.fill("test_name","2001:db8::7")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    report=tab.text("test_result")
    assert "TTL 86400 s" in report and "node.test" not in report,report
    tab.fill("route_cases","192.0.2.13 PTR static_ptr ptr_target=wrong.test ptr_ttl=0s\n"
             "2001:db8::7 PTR static_ptr ptr_target=node.test ptr_ttl=86400s")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    mismatch=tab.text("batch_result")
    expected={"en":"PTR target differs","zh-Hant":"反查目標不符","zh-Hans":"反查目标不符"}[lang]
    assert expected in mismatch and ".test" not in mismatch,mismatch
    tab.click("[data-view=records]")
    tab.click("#show_reverse")
    tab.fill("ptr","")
    tab.js("el('ptr').dispatchEvent(new Event('input',{bubbles:true}))")
    assert not tab.text("batch_result") and not tab.text("test_result")
    print("PASS manual PTR address, custom TTL, private target check and hints",lang,flush=True)
    tab.click("#show_host_table")
    assert tab.js("el('local_rr').value==='hidden.home.arpa 0 A 192.0.2.13'")
    tab.fill("local_rr","")
    print("PASS local PTR switch, keyboard, zero TTL, redacted mismatch and invalidation",lang,flush=True)


def check_local_rr(tab,lang):
    assert tab.js("""(() => {
        const box = el('local_rr');
        box.focus();
        return document.activeElement===box && box.labels.length===1 &&
            box.getAttribute('aria-describedby')==='local_rr_hint address_rr_hint srv_hint binding_hint caa_hint mx_hint ns_hint soa_hint';
    })()""")
    label = {"en":"Local A / AAAA / TXT / MX / SRV / HTTPS / SVCB / CAA / NS / SOA","zh-Hans":"本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA／NS／SOA","zh-Hant":"本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA／NS／SOA"}[lang]
    assert all(k in tab.text("address_rr_hint") for k in ("IPv4","IPv6","PTR"))
    assert "local_count=2" in tab.text("route_rr_options")
    assert tab.js("el('route_cases').getAttribute('aria-describedby').includes('route_rr_options')")
    tab.fill("local_rr","mail.home.arpa 60 AAAA 192.0.2.33")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert "records.local_rr[0]" in tab.text("notice") and "192.0.2.33" not in tab.text("notice")
    assert "alpn=h2,h3" in tab.text("binding_hint") and "binding=owner" in tab.text("route_binding_options")
    assert "issuewild" in tab.text("caa_hint") and "caa=0:issue:" in tab.text("route_caa_options")
    assert tab.js("el('route_cases').getAttribute('aria-describedby').includes('route_caa_options')")
    tab.fill("local_rr","site.home.arpa 10 CAA 1 issue private.test")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert "128" in tab.text("notice") and "private.test" not in tab.text("notice"),tab.text("notice")
    tab.fill("local_rr","mail.home.arpa 0 HTTPS 1 private.test port=0")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert "port" in tab.text("notice") and "private.test" not in tab.text("notice"),tab.text("notice")
    assert "65535" in tab.text("srv_hint") and "srv=targets" in tab.text("route_srv_options")
    assert tab.js("el('route_cases').getAttribute('aria-describedby').includes('route_srv_options')")
    tab.fill("local_rr","_sip._tcp.home.arpa 0 SRV 2 5 65536 private.test")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert "_tcp" in tab.text("notice") and "private.test" not in tab.text("notice"), tab.text("notice")
    assert "86400" in tab.text("local_rr_hint") and "local_rr=60s" in tab.text("route_rr_options")
    assert "60 SOA ns.test" in tab.text("soa_hint")
    assert "soa_serial=42" in tab.text("route_soa_options")
    tab.fill("local_rr","zone.home.arpa 0 SOA ns.test hidden.site.test 4294967296 0 1 2 3")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    error=tab.text("notice")
    assert "records.local_rr[0]" in error and "hidden.site.test" not in error and "4294967295" in error,error
    assert "60 NS ns1.home.arpa" in tab.text("ns_hint")
    assert "ns=ns1.test,ns2.test" in tab.text("route_ns_options")
    assert tab.js("el('route_cases').getAttribute('aria-describedby').includes('route_ns_options')")
    tab.fill("local_rr","zone.home.arpa 0 NS private.test.")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    error=tab.text("notice")
    assert "records.local_rr[0]" in error and "private.test" not in error and "NS" in error,error
    assert "MX 0 ." in tab.text("mx_hint") and "mx=null" in tab.text("route_mx_options")
    tab.fill("local_rr","hidden.home.arpa 60 MX 0 .\nhidden.home.arpa 60 MX 20 private.test")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert "records.local_rr[1]" in tab.text("notice") and "private.test" not in tab.text("notice"),tab.text("notice")
    tab.fill("local_rr","mail.home.arpa 65536 MX 65536 private.test")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert "records.local_rr[0]" in tab.text("notice") and "private.test" not in tab.text("notice")
    tab.fill("local_rr","mail.home.arpa 0 TXT hidden-text\nmail.home.arpa 20 MX 10 mail.test\n"
             "mail.home.arpa 20 MX 10 private.test\nmail.home.arpa 20 MX 100 backup.test\n"
             "zone.home.arpa 60 SOA ns.test hidden.site.test 0 1 2 3 4294967295\n"
             "zone.home.arpa 0 NS private.test\nzone.home.arpa 0 NS second.test\n"
             "no-mail.home.arpa 0 MX 0 .\n"
             "edge.home.arpa 0 A 192.0.2.33\nedge.home.arpa 0 A 192.0.2.34\n"
             "edge.home.arpa 86400 AAAA 2001:db8::33\n"
             "edge.home.arpa 0 CAA 0 issue private.test\nedge.home.arpa 0 CAA 128 issuewild ;\n"
             "edge.home.arpa 0 HTTPS 1 . port=8443 alpn=h2,h3\nedge.home.arpa 0 HTTPS 2 private.test\n"
             "_dns.home.arpa 60 SVCB 1 private.test alpn=dot port=853\n"
             "_sip._tcp.home.arpa 90 SRV 2 5 5060 private.test\n_sip._udp.home.arpa 0 SRV 0 0 0 .")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert label in tab.text("notice") and "hidden-text" not in tab.text("notice"), tab.text("notice")
    tab.click("[data-view=routing]")
    tab.click("#show_route_test")
    tab.fill("test_name","edge.home.arpa")
    for kind, phrase in [("A","TTL 0 "),("AAAA","TTL 86400 "),("MX","NODATA")]:
        tab.fill("test_qtype",kind)
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert label in text and phrase in text and "192.0.2." not in text and "2001:db8" not in text,text
    tab.fill("test_qtype","CAA")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    result=tab.text("test_result")
    assert "issue 1" in result and "issuewild 1" in result and "TTL 0 " in result and "private.test" not in result,result
    assert tab.js("""[undefined,null,{}, {issue:1,issuewild:1},{issue:-1,issuewild:2},{issue:'1',issuewild:0}].every(caa =>
        describeRoute({route:'static',reason:'local_rr',qtype:257,local_rr:{count:1,ttl:2,caa}})
        .includes(t('情境資料缺漏或矛盾，無法判定。')))""")
    tab.fill("route_cases","edge.home.arpa CAA static caa=128:issuewild:;,0:issue:private.test\n"
             "edge.home.arpa CAA static caa=0:issue:wrong.test,128:issuewild:;")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    result=tab.text("batch_result")
    assert "1 / 2" in result and ".test" not in result,result
    assert {"en":"CAA set differs","zh-Hant":"CAA 集合不符","zh-Hans":"CAA 集合不符"}[lang] in result,result
    print("PASS local CAA form, tag counts, redacted full-set comparison and missing evidence",lang,flush=True)
    for name,kind,mode,ttl in [("edge.home.arpa","HTTPS","mixed",0),("_dns.home.arpa","SVCB","target",60)]:
        tab.fill("test_name",name)
        tab.fill("test_qtype",kind)
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert {"en":"untested","zh-Hant":"尚未測試連線","zh-Hans":"尚未测试连接"}[lang] in text, text
        assert f"TTL {ttl} " in text and "private.test" not in text and "8443" not in text
        tab.fill("route_cases",f"{name} {kind} static binding=owner")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert mode in tab.text("batch_result") and "owner" in tab.text("batch_result")
    assert tab.js("""[undefined,null,'mixed','other'].every(binding =>
        describeRoute({route:'static',reason:'local_rr',qtype:65,local_rr:{count:1,ttl:2,binding}})
        .includes(t('情境資料缺漏或矛盾，無法判定。')))""")
    print("PASS local HTTPS/SVCB labels, invalid port, redaction, target mismatch and incomplete evidence",lang,flush=True)
    tab.fill("route_cases","edge.home.arpa A static local_rr=0s local_count=0")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    expected = {"en":"Expected 0 local records, configured 2","zh-Hans":"本地条数预期 0，配置为 2","zh-Hant":"本地筆數預期 0，設定為 2"}
    assert expected[lang] in tab.text("batch_result"),tab.text("batch_result")
    tab.fill("test_name","mail.home.arpa")
    for qtype, phrase in [("TXT","TTL 0 "),("MX","TTL 20 "),("AAAA","NODATA")]:
        tab.fill("test_qtype",qtype)
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert label in text and phrase in text and "hidden-text" not in text, text
    tab.fill("test_qtype","MX")
    for name, expected in [("mail.home.arpa",("10","2",{"en":"untested","zh-Hans":"未测试邮件","zh-Hant":"未測試郵件"}[lang])),
                           ("no-mail.home.arpa",("Null MX","TTL 0 "))]:
        tab.fill("test_name",name)
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        result=tab.text("test_result")
        assert all(token in result for token in expected) and ".test" not in result,result
    assert tab.js("""[undefined,null,{}, {mode:'null'}, {mode:'targets',minimum:0,preferred:0},
          {mode:'targets',minimum:65535,preferred:1},{mode:'targets',minimum:'1',preferred:1}].every(mx =>
        describeRoute({route:'static',reason:'local_rr',qtype:15,local_rr:{count:2,ttl:0,mx}})
        .includes(t('情境資料缺漏或矛盾，無法判定。')))""")
    tab.fill("route_cases","no-mail.home.arpa MX static mx=null\n"
             "mail.home.arpa MX static mx=10:private.test,100:backup.test,10:mail.test\n"
             "mail.home.arpa MX static mx=10:private.test,100:backup.test,11:wrong.test")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    result=tab.text("batch_result")
    assert "2 / 3" in result and ".test" not in result,result
    assert {"en":"MX set differs","zh-Hant":"MX 集合不符","zh-Hans":"MX 集合不符"}[lang] in result,result
    print("PASS local MX priority, Null MX, conflict rejection and private set mismatch",lang,flush=True)
    tab.fill("test_qtype","NS")
    tab.fill("test_name","zone.home.arpa")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    result=tab.text("test_result")
    assert label in result and "TTL 0 " in result and ".test" not in result,result
    assert {"en":"No delegation","zh-Hans":"不委派子域名","zh-Hant":"不委派子網域"}[lang] in result,result
    tab.fill("route_cases","zone.home.arpa NS static ns=SECOND.test,private.test local_count=2\n"
             "zone.home.arpa NS static ns=wrong.test,private.test")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    result=tab.text("batch_result")
    assert "1 / 2" in result and ".test" not in result,result
    assert {"en":"NS set differs","zh-Hant":"NS 集合不符","zh-Hans":"NS 集合不符"}[lang] in result,result
    print("PASS local NS: exact answer, complete target check and redacted mismatch",lang,flush=True)
    tab.fill("test_qtype","SOA")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    result=tab.text("test_result")
    assert "TTL 60 " in result and "MINIMUM 4294967295 " in result and ".test" not in result,result
    assert {"en":"serial 0","zh-Hant":"序號 0","zh-Hans":"序号 0"}[lang] in result,result
    assert tab.js("""(() => {
        const soa={serial:0,refresh:0,retry:0,expire:0,minimum:0};
        return [undefined, null, {}, {...soa,serial:'0'}, {...soa,retry:-1},
          {...soa,minimum:4294967296},{...soa,refresh:1.5}].every(value =>
            describeRoute({route:'static',reason:'local_rr',qtype:6,local_rr:{count:1,ttl:0,soa:value}})
            .includes(t('情境資料缺漏或矛盾，無法判定。')));
    })()""")
    tab.fill("route_cases","zone.home.arpa SOA static soa_serial=0\n"
             "zone.home.arpa SOA static soa=ns.test:hidden.site.test:0:1:2:3:4294967295\n"
             "zone.home.arpa SOA static soa_serial=1\n"
             "zone.home.arpa SOA static soa=wrong.test:hidden.site.test:0:1:2:3:4294967295")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    result=tab.text("batch_result")
    assert "2 / 4" in result and ".test" not in result,result
    assert all(token in result for token in {"en":["serial differs","data differs"],
               "zh-Hant":["序號不符","資料不符"],"zh-Hans":["序号不符","数据不符"]}[lang]),result
    print("PASS local SOA: numeric limits, redacted mismatch, malformed evidence",lang,flush=True)
    tab.fill("test_qtype","SRV")
    for proto,phrase in [("tcp", {"en":"untested","zh-Hant":"尚未測試連線","zh-Hans":"尚未测试连接"}),
                         ("udp", {"en":"unavailable","zh-Hant":"明確標示服務不可用","zh-Hans":"明确标明服务不可用"})]:
        tab.fill("test_name",f"_sip._{proto}.home.arpa")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        result = tab.text("test_result")
        assert phrase[lang] in result and "private.test" not in result,result
    tab.fill("route_cases","_sip._udp.home.arpa SRV static srv=targets")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    assert all(v in tab.text("batch_result") for v in ("targets","unavailable")),tab.text("batch_result")
    tab.fill("test_qtype","AAAA")
    tab.fill("route_cases","mail.home.arpa TXT static local_rr=20s")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    assert "20s" in tab.text("batch_result") and " 0s" in tab.text("batch_result"),tab.text("batch_result")
    tab.click("[data-view=records]")
    tab.fill("local_rr","")
    tab.js("el('local_rr').dispatchEvent(new Event('input',{bubbles:true}))")
    assert not tab.text("test_result") and not tab.text("batch_result")
    print("PASS local A/AAAA and TXT/MX/SRV editor, count mismatch, TTL zero, NODATA and redacted preview",lang,flush=True)


def check_required_proxy(tab, lang, summary):
    previous = tab.js("el('ordered_rules').value")
    tab.click("#add_group")
    label = {"en":"Require SOCKS5","zh-Hant":"必須使用 SOCKS5","zh-Hans":"必须使用 SOCKS5"}[lang]
    assert "group_path=require_socks5" in tab.text("route_group_options")
    assert tab.js("""(() => {
        const row=el('group_list').firstElementChild;
        for (const [key,value] of Object.entries({name:"strict",server_name:"reserved.test",
          dial_ip:"192.0.2.42",path:"require_socks5"})) {
            const field=row.querySelector('[data-field='+key+']');
            field.value=value;
            field.dispatchEvent(new Event('input',{bubbles:true}));
        }
        const path=row.querySelector('[data-field=path]');
        path.focus();
        return path===document.activeElement && path.labels.length===1 &&
          path.getAttribute('aria-describedby')==='group_path_hint' &&
          settings().upstream_groups[0].path==='require_socks5';
    })()""")
    assert label in tab.js("el('group_list').querySelector('summary').textContent")
    tab.fill("ordered_rules","group:strict full:strict.test")
    assert "AGH" in tab.text("group_bypass_hint") and "group_cache_type=" in tab.text("route_group_type")
    assert tab.js("""(() => {
        const row = el('group_list').firstElementChild;
        const panel = row.querySelector('.group-type-bypass');
        const boxes = [...panel.querySelectorAll('input')];
        const txt = panel.querySelector('[data-field=skip_TXT]');
        row.querySelector('[data-field=cache_entries]').value='64';
        txt.focus();
        return panel.querySelector('legend').textContent && boxes.length===10 &&
          document.activeElement===txt && boxes.every(b => !b.disabled && !b.checked &&
          b.labels.length===1 && b.getAttribute('role')==='switch' &&
          b.getAttribute('aria-describedby')==='group_bypass_hint');
    })()""")
    for action in ("keyDown","keyUp"):
        tab.call("Input.dispatchKeyEvent",type=action,key=" ",code="Space",windowsVirtualKeyCode=32)
    assert tab.js("settings().upstream_groups[0].cache_bypass_types.join()==='TXT'")
    assert "TXT" in tab.js("el('group_list').querySelector('summary').textContent")
    tab.js("el('group_list').querySelector('[data-field=cache_entries]').value='0'")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert {"en":"Enable the group cache","zh-Hant":"請先啟用該群組","zh-Hans":"请先启用该组"}[lang] in tab.text("notice")
    tab.js("el('group_list').querySelector('[data-field=cache_entries]').value='64'")
    tab.click("#show_route_test")
    tab.fill("test_name","strict.test")
    tab.fill("test_qtype","TXT")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    assert {"en":"Group type matched","zh-Hant":"群組類型命中","zh-Hans":"组内类型命中"}[lang] in tab.text("test_result"),tab.text("test_result")
    tab.fill("route_cases","strict.test TXT group:strict group_cache_type=matched cache=bypass\n"
             "strict.test A group:strict group_cache_type=matched")
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    result = tab.text("batch_result")
    assert all(word in result for word in ("matched","unmatched","1 / 2")),result
    assert tab.js("""[undefined,'unknown',null,'matched'].every(group_cache_type =>
        describeRoute({route:'group',qtype:16,lookup:{group:'strict',upstreams:[],
        cache_entries:64,cache_source:'group',cache_enabled:true,cache_eligible:true,group_cache_type,
        cache_ttl_max:null,ddns_enabled:false,ddns_ttl:null}}).includes(t('無法判定快取或 DDNS 設定')))""")
    tab.click("#show_groups")
    tab.click("[data-field=skip_TXT]")
    assert not tab.text("batch_result") and not tab.text("test_result")
    assert tab.js("!('cache_bypass_types' in settings().upstream_groups[0])")
    print("PASS group type bypass, keyboard, batch mismatch and invalidation",lang,flush=True)
    tab.click("#show_route_test")
    tab.fill("test_name","strict.test")
    tab.fill("test_qtype","A")
    tab.click("#explain")
    tab.wait("!el('workspace').inert")
    assert label in tab.text("test_result") and "192.0.2.42" not in tab.text("test_result"), tab.text("test_result")
    for steps in ([],[dict(batch=1,path="direct",transport="doh")],
                  [dict(batch=1,parallel=[dict(path="socks5",transport="dot"),dict(path="direct",transport="doh")])]):
        sample = dict(route="group",reason="default",lookup=dict(group="strict",group_path="require_socks5",upstreams=steps))
        text = tab.js("describeRoute("+json.dumps(sample)+")")
        assert label not in text and {"en":"Upstream path unknown","zh-Hant":"無法判定上游路徑","zh-Hans":"无法判断上游路径"}[lang] in text, text
    cases = "strict.test A group:strict group_path=require_socks5 via=socks5"
    tab.fill("route_cases",cases)
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    assert summary + " 1 / 1" in tab.text("batch_result"), tab.text("batch_result")
    tab.fill("route_cases",cases.replace("require_socks5","remote"))
    tab.click("#verify_routes")
    tab.wait("!el('workspace').inert")
    assert "require_socks5" in tab.text("batch_result") and summary + " 0 / 1" in tab.text("batch_result")
    tab.click("#proxy")
    assert not tab.text("batch_result")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    error = {"en":"Enable the remote proxy","zh-Hant":"請啟用境外代理","zh-Hans":"请启用境外代理"}[lang]
    assert error in tab.text("notice"), tab.text("notice")
    tab.click("#proxy")
    tab.click("#show_groups")
    for transport in ("doq","doh3"):
        tab.js("el('group_list').querySelector('[data-field=transport]').value="+json.dumps(transport))
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "DoH3" in tab.text("notice") and "DoQ" in tab.text("notice")
    tab.fill("ordered_rules",previous)
    tab.click('[data-action="delete"]')
    print("PASS required SOCKS5 group, mode mismatch, direct and QUIC rejection",lang,flush=True)


def check_scoped_aaaa(tab, lang):
    scope, matched, exempt, conflict = {
        "en": ("Suppress AAAA for domains","AAAA suppression list matched","AAAA exception matched","global or scoped"),
        "zh-Hant": ("停止 AAAA 的網域","命中 AAAA 停用清單","命中 AAAA 例外","請關閉全域"),
        "zh-Hans": ("停止 AAAA 的域名","命中 AAAA 停用列表","命中 AAAA 例外","请关闭全局"),
    }[lang]

    def enter(key, value):
        tab.fill(key, value)
        tab.js(f"el('{key}').dispatchEvent(new Event('input',{{bubbles:true}}))")

    def explain(name):
        enter("test_name",name)
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        return tab.text("test_result")

    tab.click("[data-view=resolution]")
    tab.click("#show_ip_policy")
    for field,help_id in [("suppress_aaaa_domains","aaaa_scope_hint"),("aaaa_exceptions","aaaa_exception_hint")]:
        assert tab.js(f"""(() => {{
            const node=el('{field}');
            node.focus();
            return document.activeElement===node && node.labels.length===1 &&
                node.getAttribute('aria-describedby')==='{help_id}' && el('{help_id}').textContent.length>0;
        }})()""")
    enter("suppress_aaaa_domains","v4.test")
    enter("aaaa_exceptions","dual.v4.test")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert scope in tab.text("notice") and "v4.test" not in tab.text("notice"), tab.text("notice")
    tab.click("#suppress_upstream_aaaa")
    tab.click("#preview")
    tab.wait("!el('workspace').inert")
    assert conflict in tab.text("notice"),tab.text("notice")
    tab.click("#suppress_upstream_aaaa")
    tab.click("[data-view=routing]")
    tab.click("#show_route_test")
    enter("test_qtype","AAAA")
    assert matched in explain("v4.test") and "RCODE 0" in tab.text("test_result")
    assert exempt in explain("a.dual.v4.test") and ".test" not in tab.text("test_result")
    enter("aaaa_exceptions","")
    assert not tab.text("test_result")
    assert matched in explain("a.dual.v4.test")
    enter("suppress_aaaa_domains","")
    assert not tab.text("test_result")
    print("PASS scoped AAAA, exception, localized conflict, keyboard focus and invalidation",lang)


def check_languages(tab, editor, tmp):
    # Switch only on the lock screen. Never persist a token or language.
    digest = None
    path = tmp / "locale.txt"
    path.write_bytes(b"||ads.example^")
    for lang, title, submit, hash_error, rule_error, preview, stats in [
        ("en", "Local admin", "Save draft", "SHA-256 mismatch", "filter line 1", "Offline check", "Queries"),
        ("zh-Hans", "本地管理", "保存草稿", "SHA-256 不符", "过滤规则 #1", "离线检查", "查询"),
        ("zh-Hant", "本機管理", "儲存草稿", "SHA-256 不符", "過濾規則 #1", "離線檢查", "查詢"),
    ]:
        tab.fill("language", lang)
        tab.js("document.getElementById('language').dispatchEvent(new Event('change'))")
        assert tab.js("document.documentElement.lang") == lang
        assert tab.js("document.title").endswith(title) and tab.text("save") == submit
        draft, original, service, conflict = {
            "en": ("Policy draft", "Original policy", "Service and policy", "Admin port conflicts with the policy"),
            "zh-Hans": ("策略草稿", "初始策略", "服务与策略", "管理端口与策略冲突"),
            "zh-Hant": ("策略草稿", "初始策略", "服務與策略", "管理埠與策略衝突"),
        }[lang]
        assert tab.text("version") == draft
        tab.js("performance.clearResourceTimings()")
        login(tab, editor)
        assert tab.text("version") == tab.text("loaded_policy") == original
        assert tab.text("show_service") == service
        # Both editors return the port conflict as a translation key.
        port = tab.js("el('listen_port').value")
        tab.fill("listen_port", tab.js("location.port"))
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert tab.text("notice") == conflict
        tab.click("#reset")
        assert tab.js("el('listen_port').value") == port and not tab.text("edit_state")
        assert original in tab.text("notice")
        check_overview(tab, lang, hasattr(editor, "pid"))
        assert tab.js("el('live_kind').getAttribute('aria-describedby')==='live_binding_hint live_zone_hint' && el('live_kind').labels.length===1")
        assert {"en":"Connectivity is untested","zh-Hant":"未測試連線","zh-Hans":"未测试连接"}[lang] in tab.text("live_binding_hint")
        assert "CAA" in tab.text("live_binding_hint")
        assert {"en":"nameservers","zh-Hant":"名稱伺服器","zh-Hans":"名称服务器"}[lang] in tab.text("live_zone_hint")
        assert tab.js("""['live_kind','typed_kind','test_qtype'].every(id=>el(id).labels.length===1 &&
            ['CAA','NS','SOA'].every(t=>[...el(id).options].some(o=>o.value===t)))""")
        assert tab.js("el('live_result').getAttribute('aria-atomic')==='true'")
        alias_only = dict(transport="udp", listen_port=15353, status="NOERROR", rcode=0, elapsed_us=0,
                          qtype=64, answers=[dict(owner="a.test.",type=5,value="b.test.",ttl=1)], answer_count=1)
        marker = {"en":"contains no SVCB", "zh-Hant":"未包含所查的 SVCB", "zh-Hans":"没有所查的 SVCB"}[lang]
        assert marker in tab.js(f"describeAnswer({json.dumps(alias_only)})")
        assert marker.replace("SVCB","CAA") in tab.js(f"describeAnswer({json.dumps(dict(alias_only,qtype=257))})")
        for kind,code in [("SOA",6),("NS",2)]:
            assert marker.replace("SVCB",kind) in tab.js(f"describeAnswer({json.dumps(dict(alias_only,qtype=code))})")
        neg = dict(alias_only,qtype=6,status="NODATA",answers=[],answer_count=0,soa_ttl=0,negative_soa=dict(ttl=35,minimum=0))
        text = tab.js(f"describeAnswer({json.dumps(neg)})")
        assert "TTL 35" in text and "MINIMUM 0" in text and {"en":"lower value 0","zh-Hant":"較小值 0","zh-Hans":"较小值 0"}[lang] in text,text
        for bad in [dict(truncated=True),dict(negative_soa={}),dict(soa_ttl=35),dict(rcode=2),dict(answer_count=1)]:
            assert "MINIMUM" not in tab.js(f"describeAnswer({json.dumps({**neg,**bad})})")
        for partial in [dict(answer_count=65), dict(truncated=True), dict(status="REFUSED",rcode=5)]:
            assert marker not in tab.js(f"describeAnswer({json.dumps(dict(alias_only,**partial))})")
        assert tab.text("show_route_test") == {"en":"Test routing","zh-Hant":"分流試算","zh-Hans":"分流试算"}[lang]
        tab.click("#show_ad_import")
        assert tab.js("el('expectedHash').checkVisibility() && !el('rules').checkVisibility()")
        assert tab.text("show_queries") == {"en":"Query log","zh-Hant":"查詢明細","zh-Hans":"查询明细"}[lang]
        assert tab.text("show_changes") == {"en":"Changes & drafts","zh-Hant":"變更與草稿","zh-Hans":"变更与草稿"}[lang]
        tab.click("#show_connection")
        buttons = {"en": ("Choose file to update source", "Undo last import"),
                   "zh-Hans": ("选择文件更新来源", "撤销上次导入"), "zh-Hant": ("選取檔案更新來源", "復原上次匯入")}
        assert (tab.text("updateSource"), tab.text("undoImport")) == buttons[lang]
        check_layout(tab)
        tab.fill("expectedHash", "a" * 64)
        root = tab.call("DOM.getDocument", depth=0)["root"]["nodeId"]
        field = tab.call("DOM.querySelector", nodeId=root, selector="#file")["nodeId"]
        tab.call("DOM.setFileInputFiles", nodeId=field, files=[str(path)])
        tab.wait("!!document.getElementById('importStatus').textContent && !document.getElementById('workspace').inert")
        assert hash_error in tab.text("importStatus") and tab.js("!document.getElementById('rules').value")
        tab.click("#enabled")
        tab.fill("rules", "||private.example")
        tab.click("#preview")
        tab.wait("!document.getElementById('workspace').inert")
        assert rule_error in tab.text("notice") and "private" not in tab.text("notice")
        check_typed_rules(tab, lang)
        check_cname_targets(tab, lang, hasattr(editor,"pid"))
        tab.fill("rules", "! 本機管理\n||ads.example^")
        tab.click("#preview")
        tab.wait("!document.getElementById('comparison').hidden")
        assert preview in tab.text("notice")
        tab.click("[data-view=records]")
        assert tab.js("!document.getElementById('ptr_from_hosts').checked")
        tab.fill("hosts", "nas.home.arpa 192.0.2.5 2001:db8::5")
        tab.click("#disable_hosts")
        tab.click("#preview")
        tab.wait("!document.getElementById('comparison').hidden")
        assert ("Disable static hosts" if lang == "en" else "停用固定解析") in tab.text("notice")
        tab.click("#disable_hosts")
        assert tab.js("document.getElementById('hosts').value.startsWith('nas.home.arpa ')")
        check_local_rr(tab,lang)
        check_local_ptr(tab,lang)
        tab.fill("wildcard_hosts","*.home.arpa 192.0.2.9 2001:db8::9")
        tab.click("#ptr_from_hosts")
        tab.click("#preview")
        tab.wait("!document.getElementById('comparison').hidden")
        label = {"en": "Generate PTR from hosts", "zh-Hans": "从 Hosts 生成 PTR", "zh-Hant": "從 Hosts 產生 PTR"}
        assert label[lang] in tab.text("notice") and "nas.home.arpa" not in tab.text("notice")
        tab.click("[data-view=routing]")
        tab.fill("listen_port", "21553")
        tab.click("#show_route_test")
        check_answer_sample(tab, lang, hasattr(editor, "pid"))
        check_scoped_aaaa(tab, lang)
        check_typed_routes(tab, lang)
        tab.fill("test_name", "nas.home.arpa")
        tab.fill("test_qtype", "AAAA")
        tab.click("#explain")
        tab.wait("!document.getElementById('workspace').inert")
        assert {"en":"Static hosts","zh-Hans":"固定解析","zh-Hant":"固定解析"}[lang] in tab.text("test_result")
        assert "nas.home.arpa" not in tab.text("test_result")
        tab.fill("test_name","pc.home.arpa")
        tab.click("#explain")
        tab.wait("!document.getElementById('workspace').inert")
        assert {"en":"Wildcard hosts","zh-Hans":"通配符固定解析","zh-Hant":"萬用字元固定解析"}[lang] in tab.text("test_result")
        tab.fill("route_cases", "nas.home.arpa AAAA static - via=none transport=none\nads.example A local via=direct transport=doh")
        tab.click("#verify_routes")
        tab.wait("!document.getElementById('workspace').inert")
        summary = {"en":"Passed","zh-Hans":"通过","zh-Hant":"通過"}[lang]
        assert summary + " 1 / 2" in tab.text("batch_result")
        assert "blocked" in tab.text("batch_result") and "ads.example" not in tab.text("batch_result")
        expected_via = {"en":"Expected direct, configured none","zh-Hans":"预期 direct，配置为 none",
                        "zh-Hant":"預期 direct，設定為 none"}
        assert expected_via[lang] in tab.text("batch_result")
        protocol = {"en":"Expected upstream protocols doh, configured none","zh-Hans":"上游协议预期 doh，配置为 none",
                    "zh-Hant":"上游協定預期 doh，設定為 none"}
        assert protocol[lang] in tab.text("batch_result")
        assert tab.js("el('route_cases').getAttribute('aria-describedby') === 'route_options route_cache_source route_cache_options route_cache_rule route_group_type route_suffix_ttl route_cache_suffix route_storage_options route_nodata_options route_timer_options route_group_options route_group_cname route_group_ips route_rr_options route_ptr_options route_srv_options route_binding_options route_caa_options route_mx_options route_ns_options route_soa_options' && "
                      "el('batch_result').getAttribute('aria-live') === 'polite'")
        tab.js("document.getElementById('hosts').dispatchEvent(new Event('input',{bubbles:true}))")
        assert not tab.text("test_result")
        tab.fill("cache_entries", "32")
        tab.click("[data-view=resolution]")
        tab.click("#show_ttl_policy")
        write_label = {"en":"Cache write TTL caps by domain", "zh-Hans":"分域名缓存写入 TTL 上限",
                       "zh-Hant":"分網域快取寫入 TTL 上限"}[lang]
        assert tab.js("""(() => { const x=el('cache_ttl_limits'); x.focus();
            return document.activeElement===x && x.labels.length===1 &&
            x.getAttribute('aria-describedby')==='cache_suffix_hint' && !x.value; })()""")
        assert write_label in tab.js("el('cache_ttl_limits').labels[0].textContent")
        assert "86400" in tab.text("cache_suffix_hint") and "cache_suffix_ttl=30s" in tab.text("route_cache_suffix")
        assert {"en":"Cache capacity by route","zh-Hant":"按路徑設定快取容量",
                "zh-Hans":"按路径设置缓存容量"}[lang] in tab.text("route_sizes")
        assert "AGH" in tab.text("route_size_hint") and "cache_source=" in tab.text("route_cache_source")
        assert tab.js("""Array.from(el('route_sizes').elements).length===4 &&
            Array.from(el('route_sizes').elements).every(field=>{
                field.focus();
                return field.labels.length===1 && document.activeElement===field && !field.value &&
                    field.getAttribute('aria-describedby')==='route_size_hint';
            })""")
        for invalid in ("63","1000064"):
            tab.fill("remote_cache_entries",invalid)
            tab.click("#preview")
            tab.wait("!el('workspace').inert")
            assert "64" in tab.text("notice") and "1000000" in tab.text("notice")
        tab.fill("remote_cache_entries","0")
        tab.click("[data-view=routing]")
        tab.click("#show_route_test")
        tab.fill("test_name","check.test")
        tab.fill("test_qtype","A")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        label = {"en":"Remote cache entries","zh-Hant":"境外快取筆數","zh-Hans":"境外缓存条数"}[lang]
        assert label+" · 0" in tab.text("test_result"), tab.text("test_result")
        tab.fill("route_cases","check.test A remote entries=0 cache=off cache_source=resolution")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary+" 0 / 1" in tab.text("batch_result")
        assert "resolution" in tab.text("batch_result") and "route" in tab.text("batch_result")
        tab.fill("remote_cache_entries","")
        tab.js("el('remote_cache_entries').dispatchEvent(new Event('input',{bubbles:true}))")
        assert not tab.text("test_result") and not tab.text("batch_result")
        assert tab.js("!('remote_cache_entries' in settings().resolution)")
        print("PASS route cache: labels, focus, invalid size, explicit zero, source mismatch and reset",lang,flush=True)
        assert tab.js("""el('cache_bypass_domains').labels.length === 1 &&
            el('cache_bypass_domains').getAttribute('aria-describedby') === 'bypass_hint'""")
        assert "AGH" in tab.text("bypass_hint")
        assert tab.js("""el('cache_bypass_types').getAttribute('aria-describedby') === 'bypass_type_hint'
            && el('cache_bypass_types').querySelector('legend').textContent.length > 0
            && el('cache_bypass_types').elements.length === 10
            && Array.from(el('cache_bypass_types').elements).every(b =>
               b.labels.length === 1 && b.getAttribute('role') === 'switch' && !b.checked)""")
        assert "AGH" in tab.text("bypass_type_hint")
        assert tab.js("""el('cache_bypass_rules').labels.length === 1 &&
            el('cache_bypass_rules').getAttribute('aria-describedby') === 'bypass_rule_hint'""")
        assert "AGH" in tab.text("bypass_rule_hint") and "cache_rule=matched" in tab.text("route_cache_rule")
        label = {"en":"Bypass cache by domain and type","zh-Hant":"按網域和類型略過快取",
                 "zh-Hans":"按域名和类型跳过缓存"}[lang]
        assert label in tab.js("el('cache_bypass_rules').labels[0].textContent")
        assert "CAA" in tab.text("bypass_type_hint")
        tab.fill("test_qtype","CAA")
        tab.fill("test_name","verify.test")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert {"en":"Type number above 255","zh-Hans":"类型编号大于 255",
                "zh-Hant":"類型編號大於 255"}[lang] in tab.text("test_result"),tab.text("test_result")
        assert tab.js("""[undefined,null,1,false,true].every(high=>describeRoute({route:'remote',qtype:257,
            lookup:{upstreams:[],cache_source:'resolution',cache_entries:64,cache_enabled:true,
            cache_eligible:true,cache_ttl_max:null,ddns_enabled:false,ddns_ttl:null,cache_bypass_high_type:high}
            }).includes(t("無法判定快取或 DDNS 設定")))""")
        tab.fill("route_cases","verify.test CAA remote cache=bypass cache_ttl=off")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary + " 1 / 1" in tab.text("batch_result"),tab.text("batch_result")
        print("PASS CAA cache bypass, unknown evidence and batch routing",lang,flush=True)
        tab.fill("cache_bypass_rules", "TXT verify.test")
        tab.fill("test_qtype", "TXT")
        tab.fill("test_name", "x.verify.test")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert {"en":"Domain and type matched","zh-Hant":"網域與類型同時命中",
                "zh-Hans":"域名与类型同时命中"}[lang] in tab.text("test_result"), tab.text("test_result")
        tab.fill("route_cases","x.verify.test TXT remote cache=bypass cache_rule=matched\n"
                 "x.verify.test A remote cache=eligible cache_rule=unmatched\n"
                 "other.test TXT remote cache=eligible cache_rule=unmatched")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary + " 3 / 3" in tab.text("batch_result"), tab.text("batch_result")
        tab.fill("route_cases", "x.verify.test A remote cache_rule=matched")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "unmatched" in tab.text("batch_result") and "verify.test" not in tab.text("batch_result")
        tab.fill("cache_bypass_rules", "TXT verify.test\nTXT VERIFY.TEST")
        tab.js("el('cache_bypass_rules').dispatchEvent(new Event('input',{bubbles:true}))")
        assert not tab.text("test_result") and not tab.text("batch_result")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "cache_bypass_rules[1]" in tab.text("notice") and "verify.test" not in tab.text("notice").lower()
        tab.fill("cache_bypass_rules", "")
        print("PASS scoped cache rule, label, mismatch, invalidation and duplicate rejection", lang, flush=True)
        tab.click("#cache_bypass_types input[value=TXT]")
        tab.fill("test_qtype", "TXT")
        tab.fill("test_name", "check.test")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        typed = {"en":"Query type matched, bypassing the MosDNS cache",
                 "zh-Hans":"查询类型命中，跳过 MosDNS 缓存","zh-Hant":"查詢類型命中，略過 MosDNS 快取"}[lang]
        assert typed in tab.text("test_result"), tab.text("test_result")
        tab.fill("route_cases","check.test TXT remote cache=bypass\ncheck.test A remote cache=eligible")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary + " 2 / 2" in tab.text("batch_result"), tab.text("batch_result")
        tab.fill("cache_bypass_domains", "Fresh.Test")
        tab.fill("test_name", "x.fresh.test")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        bypass = {"en":"List matched, bypassing the MosDNS cache",
                  "zh-Hans":"列表命中，跳过 MosDNS 缓存","zh-Hant":"清單命中，略過 MosDNS 快取"}[lang]
        assert bypass in tab.text("test_result") and typed in tab.text("test_result")
        tab.click("#cache_bypass_types input[value=TXT]")
        assert not tab.text("test_result") and not tab.text("batch_result")
        tab.fill("test_qtype", "AAAA")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert bypass in tab.text("test_result") and typed not in tab.text("test_result")
        assert {"en":"unbounded","zh-Hant":"無法限制快取筆數","zh-Hans":"无法限制缓存条数"}[lang] in tab.text("test_result")
        assert "entries=128" in tab.text("route_cache_options")
        tab.fill("route_cases","x.fresh.test A remote cache=bypass entries=32 ddns=off ttl=off")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary + " 1 / 1" in tab.text("batch_result")
        tab.fill("cache_bypass_domains", "")
        tab.js("el('cache_bypass_domains').dispatchEvent(new Event('input',{bubbles:true}))")
        assert not tab.text("batch_result") and not tab.text("test_result")
        tab.fill("ddns_domains", "dynamic.example")
        tab.fill("ddns_ttl", "20")
        assert tab.js("""el('response_ttl_max').labels.length === 1 &&
            el('response_ttl_max').getAttribute('aria-describedby') === 'response_ttl_hint'""")
        cap_label = {"en":"Effective response TTL cap","zh-Hans":"适用的响应 TTL 上限",
                     "zh-Hant":"適用的回覆 TTL 上限"}[lang]
        assert tab.js("""el('cache_ttl_max').labels.length === 1 &&
            el('cache_ttl_max').getAttribute('aria-describedby') === 'cache_ttl_hint'""")
        assert "NXDOMAIN" in tab.text("cache_ttl_hint") and "cache_ttl=60s" in tab.text("route_storage_options")
        storage_label = {"en":"NOERROR cache write cap","zh-Hans":"NOERROR 缓存写入上限",
                         "zh-Hant":"NOERROR 快取寫入上限"}[lang]
        tab.fill("cache_ttl_max", "0")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert "86400" in tab.text("test_result")
        tab.fill("cache_ttl_max", "7")
        tab.fill("test_name", "ordinary.example")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert storage_label + " ≤ 7 s" in tab.text("test_result")
        tab.fill("response_ttl_max", "9")
        tab.fill("route_cases", "dynamic.example A remote cache=eligible ddns=1s ttl=20s cache_ttl=7s")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        cache = {"en":"Expected cache eligible, configured bypass", "zh-Hans":"缓存预期 eligible，配置为 bypass",
                 "zh-Hant":"快取預期 eligible，設定為 bypass"}
        assert cache[lang] in tab.text("batch_result") and "20s" in tab.text("batch_result")
        assert "7s" in tab.text("batch_result") and "9s" in tab.text("batch_result")
        assert tab.js("el('batch_result').classList.contains('bad')")
        tab.fill("test_name", "dynamic.example")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert "≤ 20 s" in tab.text("test_result")
        assert storage_label not in tab.text("test_result")
        assert cap_label + " ≤ 9 s" in tab.text("test_result")
        tab.fill("response_ttl_max", "86401")
        tab.js("el('response_ttl_max').dispatchEvent(new Event('input',{bubbles:true}))")
        assert not tab.text("test_result") and not tab.text("batch_result")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert "86400" in tab.text("test_result") and cap_label not in tab.text("test_result")
        tab.fill("response_ttl_max", "40")
        unknown = tab.js("describeRoute({route:'remote',reason:'default',lookup:{upstreams:[{transport:'dot'}]}})")
        path_unknown = {"en":"Upstream path unknown","zh-Hans":"无法判断上游路径","zh-Hant":"無法判定上游路徑"}[lang]
        assert path_unknown in unknown
        for lookup in (None, {}, {"upstreams":[]}, {"upstreams":[{"route":"remote","transport":"dot"}]},
                       {"upstreams":[{"route":"remote","parallel":[]}]}):
            description = tab.js("describeRoute({route:'remote',reason:'default',lookup:" + json.dumps(lookup) + "})")
            assert path_unknown in description and "undefined" not in description
        assert {"en":"Cache or DDNS configuration unknown","zh-Hans":"无法判断缓存或 DDNS 配置",
                "zh-Hant":"無法判定快取或 DDNS 設定"}[lang] in unknown
        tab.fill("route_cases", "dynamic.example AAAA remote cache=bypass ddns=20s ttl=20s cache_ttl=off")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary + " 1 / 1" in tab.text("batch_result")
        label = {"en":"Response TTL caps by domain","zh-Hans":"分域名响应 TTL 上限","zh-Hant":"分網域回覆 TTL 上限"}[lang]
        assert tab.js("""el('response_ttl_limits').labels.length===1 &&
            el('response_ttl_limits').getAttribute('aria-describedby')==='suffix_ttl_hint'""")
        assert label in tab.js("el('response_ttl_limits').labels[0].textContent")
        assert "86400" in tab.text("suffix_ttl_hint") and "suffix_ttl=30s" in tab.text("route_suffix_ttl")
        tab.fill("response_ttl_limits","ordinary.example 4")
        tab.fill("test_name","child.ordinary.example")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        result = tab.text("test_result")
        assert label + " ≤ 4 s" in result and cap_label + " ≤ 4 s" in result and storage_label + " ≤ 7 s" in result, result
        tab.fill("route_cases","ordinary.example A remote cache=eligible suffix_ttl=5s ttl=4s cache_ttl=7s")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "5s" in tab.text("batch_result") and "4s" in tab.text("batch_result")
        tab.fill("cache_ttl_limits","ordinary.example 6\nchild.ordinary.example 2")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert write_label + " ≤ 2 s" in text and storage_label + " ≤ 2 s" in text and cap_label + " ≤ 4 s" in text, text
        tab.fill("route_cases","child.ordinary.example A remote cache_suffix_ttl=1s cache_ttl=2s ttl=4s")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "1s" in tab.text("batch_result") and "2s" in tab.text("batch_result") and tab.js("el('batch_result').classList.contains('bad')")
        tab.fill("route_cases","child.ordinary.example A remote cache_suffix_ttl=2s cache_ttl=2s ttl=4s\ndynamic.example AAAA remote cache_suffix_ttl=off cache_ttl=off")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary + " 2 / 2" in tab.text("batch_result")
        assert tab.js("""[0,1,86401,'7',true].every(limit => describeRoute({route:'remote',qtype:1,
            lookup:{upstreams:[],cache_source:'resolution',cache_entries:64,cache_enabled:true,
            cache_eligible:true,cache_ttl_max:7,ddns_enabled:false,ddns_ttl:null,cache_suffix_ttl_max:limit}
            }).includes(t("無法判定快取或 DDNS 設定")))""")
        tab.fill("cache_ttl_limits","private.example 0")
        tab.js("el('cache_ttl_limits').dispatchEvent(new Event('input',{bubbles:true}))")
        assert not tab.text("test_result") and not tab.text("batch_result")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "cache_ttl_limits[0]" in tab.text("notice") and "private.example" not in tab.text("notice")
        tab.fill("cache_ttl_limits","")
        print("PASS suffix storage TTL editor, bounds, mismatch and invalidation",lang,flush=True)
        tab.fill("response_ttl_limits","ordinary.example 0")
        tab.js("el('response_ttl_limits').dispatchEvent(new Event('input',{bubbles:true}))")
        assert not tab.text("test_result") and not tab.text("batch_result")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "response_ttl_limits[0]" in tab.text("notice") and "ordinary.example" not in tab.text("notice")
        tab.fill("response_ttl_limits","")
        print("PASS domain response TTL editor, labels, mismatch and invalidation", lang, flush=True)
        assert tab.js("""el('ddns_limits').labels.length === 1 &&
            el('ddns_limits').getAttribute('aria-describedby') === 'ddns_limits_hint'""")
        assert "1–3600" in tab.text("ddns_limits_hint") and "AGH" in tab.text("ddns_limits_hint")
        label = {"en":"DDNS caps by domain","zh-Hans":"分域名 DDNS 上限","zh-Hant":"分網域 DDNS 上限"}[lang]
        assert label in tab.js("el('ddns_limits').labels[0].textContent")
        tab.fill("ddns_limits", "fast.dynamic.example 1")
        tab.fill("test_name", "x.fast.dynamic.example")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert cap_label + " ≤ 1 s" in tab.text("test_result")
        tab.fill("route_cases", "fast.dynamic.example AAAA remote cache=bypass ddns=1s ttl=1s")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary + " 1 / 1" in tab.text("batch_result")
        tab.fill("ddns_limits", "fast.dynamic.example 0")
        tab.js("el('ddns_limits').dispatchEvent(new Event('input',{bubbles:true}))")
        assert not tab.text("test_result") and not tab.text("batch_result")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "check" in tab.text("batch_result") and "fast.dynamic.example" not in tab.text("batch_result")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "3600" in tab.text("notice") and "fast.dynamic.example" not in tab.text("notice")
        assert "ddns_limits[0]" in tab.text("notice"), tab.text("notice")
        assert tab.js("el('batch_result').classList.contains('bad')")
        tab.fill("ddns_limits", "")
        tab.fill("route_cases", "dynamic.example AAAA remote cache=bypass ddns=20s ttl=20s cache_ttl=off")
        print("PASS DDNS caps by suffix, label, expiry of results and invalid limit", lang, flush=True)
        tab.fill("ddns_ttl", "0")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert tab.js("el('batch_result').classList.contains('bad')") and "1 / 1" not in tab.text("batch_result")
        for key in ("cache_entries", "ddns_domains", "ddns_ttl", "response_ttl_max", "cache_ttl_max"):
            tab.fill(key, "")
        assert tab.js("""['local','remote','local_secondary','remote_secondary'].every(k => {
            const select = el(k+'_transport');
            return select.getAttribute('aria-describedby') === 'upstream_udp_hint' &&
                select.querySelector('option[value=doh3]');
        })""")
        hint = {"en":"direct UDP", "zh-Hans":"UDP 直连", "zh-Hant":"UDP 直連"}[lang]
        assert all(hint in tab.text(id_) for id_ in ("upstream_udp_hint", "group_udp_hint"))
        tab.click("#show_connection")
        pipeline, idle = {"en":("DoT query pipelining","Idle 19 s"),
                          "zh-Hans":("DoT 查询流水线","空闲 19 秒"),
                          "zh-Hant":("DoT 查詢管線","閒置 19 秒")}[lang]
        assert tab.js("""['local','remote','local_secondary','remote_secondary'].every(k =>
          ['_enable_pipeline','_idle_timeout'].every(s => {
            const f = el(k+s);
            return f.labels.length === 1 && f.getAttribute('aria-describedby') === 'upstream_connection_hint';
          }))""")
        assert pipeline in tab.text("remote_pipeline_field")
        assert tab.js("el('local_pipeline_field').hidden && el('remote_enable_pipeline').checkVisibility()")
        tab.js("el('remote_enable_pipeline').focus()")
        assert tab.js("document.activeElement === el('remote_enable_pipeline')")
        tab.fill("remote_idle_timeout","19")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert {"en":"Leave the DoT", "zh-Hans":"普通 DoT", "zh-Hant":"一般 DoT"}[lang] in tab.text("notice")
        tab.click("#remote_enable_pipeline")
        for bad in ("0","3601","3.5","1e3"):
            tab.fill("remote_idle_timeout",bad)
            tab.click("#preview")
            tab.wait("!el('workspace').inert")
            assert "3600" in tab.text("notice")
        tab.fill("remote_idle_timeout","19")
        tab.fill("test_name","dynamic.example")
        tab.click("#show_route_test")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert all(v in tab.text("test_result") for v in (pipeline,idle,"SOCKS5")), tab.text("test_result")
        tab.click("#remote_enable_pipeline")
        tab.fill("remote_idle_timeout","")
        assert tab.js("!('idle_timeout' in settings().remote) && !('enable_pipeline' in settings().remote)")
        tab.click("#show_groups")
        check_required_proxy(tab, lang, summary)
        tab.click("#add_group")
        assert {"en":"Group cache entries","zh-Hant":"群組快取筆數","zh-Hans":"组缓存条数"}[lang] in tab.text("group_list")
        assert tab.js("""(() => {
            const c=el('group_list').querySelector('[data-field=cache_entries]');
            c.focus();
            if(document.activeElement!==c || c.labels.length!==1 || c.inputMode!=='numeric' ||
               c.getAttribute('aria-describedby')!=='group_cache_hint') return false;
            for(const value of ['','0','64','1000000']) {
                c.value=value;
                if(settings().upstream_groups[0].cache_entries!==(value===''?undefined:Number(value))) return false;
            }
            c.value='63';
            return true;
        })()""")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "64" in tab.text("notice") and "1000000" in tab.text("notice")
        tab.js("el('group_list').querySelector('[data-field=cache_entries]').value=''")
        assert {"en":"Group response TTL limit","zh-Hant":"群組回覆 TTL 上限","zh-Hans":"组响应 TTL 上限"}[lang] in tab.text("group_list")
        assert "86400" in tab.text("group_ttl_hint")
        assert tab.js("""(() => {
            const field = key => el('group_list').querySelector('[data-field='+key+']');
            field('cache_entries').value='64';
            for(const key of ['cache_ttl_max','response_ttl_max']) {
                const c=field(key);
                c.focus();
                if(document.activeElement!==c || c.labels.length!==1 || c.inputMode!=='numeric' ||
                   c.getAttribute('aria-describedby')!=='group_ttl_hint') return false;
                for(const value of ['1','86400','']) {
                    c.value=value;
                    if(settings().upstream_groups[0][key] !== (value==='' ? undefined : Number(value))) return false;
                }
                for(const value of ['0','86401','1.5','-1']) {
                    c.value=value;
                    try { settings(); return false; } catch (err) { if(!err.message) return false; }
                }
                c.value='';
            }
            field('cache_entries').value='0';
            field('cache_ttl_max').value='1';
            try { settings(); return false; } catch (err) { if(!err.message) return false; }
            field('cache_ttl_max').value='';
            field('cache_entries').value='';
            return true;
        })()""")
        assert {"en":"Restrict group answer IPs","zh-Hant":"限制群組回覆 IP","zh-Hans":"限制组内响应 IP"}[lang] in tab.text("group_list")
        assert tab.js("""(() => {
            const box = el('group_list').querySelector('[data-field=limit_answers]');
            box.focus();
            return document.activeElement===box && box.labels.length===1 && !box.checked &&
              box.getAttribute('role')==='switch' && box.getAttribute('aria-describedby')==='group_ips_hint';
        })()""")
        tab.call("Input.dispatchKeyEvent",type="keyDown",key=" ",code="Space",windowsVirtualKeyCode=32)
        tab.call("Input.dispatchKeyEvent",type="keyUp",key=" ",code="Space",windowsVirtualKeyCode=32)
        assert tab.js("""(() => {
            const field=el('group_list').querySelector('[data-field=answer_allow_ips]');
            field.focus();
            return document.activeElement===field && field.labels.length===1 &&
              field.getAttribute('aria-describedby')==='group_ips_hint';
        })()""")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "64" in tab.text("notice"),tab.text("notice")
        tab.click('[data-field="limit_answers"]')
        assert tab.js("!('answer_allow_ips' in settings().upstream_groups[0])")
        assert "group_ips=allow" in tab.text("route_group_ips")
        assert {"en":"Block selected answer IPs in this group","zh-Hant":"拒絕指定的群組回覆 IP",
                "zh-Hans":"拒绝指定的组内响应 IP"}[lang] in tab.text("group_list")
        assert tab.js("""(() => {
            const box=el('group_list').querySelector('[data-field=deny_answers]');
            box.focus();
            return document.activeElement===box && box.labels.length===1 && !box.checked &&
              box.getAttribute('role')==='switch' && box.getAttribute('aria-describedby')==='group_deny_hint';
        })()""")
        for phase in ("keyDown","keyUp"):
            tab.call("Input.dispatchKeyEvent", type=phase, key=" ", code="Space", windowsVirtualKeyCode=32)
        assert tab.js("""(() => {
            const field=el('group_list').querySelector('[data-field=answer_deny_ips]');
            field.focus();
            return document.activeElement===field && field.labels.length===1 &&
              field.getAttribute('aria-describedby')==='group_deny_hint';
        })()""")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "64" in tab.text("notice"),tab.text("notice")
        tab.click('[data-field="deny_answers"]')
        assert tab.js("!('answer_deny_ips' in settings().upstream_groups[0])")
        assert "group_cname=deny" in tab.text("route_group_cname")
        assert {"en":"Reject selected CNAME targets in this group","zh-Hant":"拒絕指定的群組 CNAME 目標",
                "zh-Hans":"拒绝指定的组内 CNAME 目标"}[lang] in tab.text("group_list")
        assert tab.js("""(() => {
            const box=el('group_list').querySelector('[data-field=deny_cnames]');
            box.focus();
            return document.activeElement===box && box.labels.length===1 && !box.checked &&
              box.getAttribute('role')==='switch' && box.getAttribute('aria-describedby')==='group_cname_hint';
        })()""")
        for phase in ("keyDown","keyUp"):
            tab.call("Input.dispatchKeyEvent", type=phase, key=" ", code="Space", windowsVirtualKeyCode=32)
        assert tab.js("""(() => {
            const field=el('group_list').querySelector('[data-field=answer_deny_cnames]');
            field.focus();
            return document.activeElement===field && field.labels.length===1 &&
              field.getAttribute('aria-describedby')==='group_cname_hint';
        })()""")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert "64" in tab.text("notice"),tab.text("notice")
        assert tab.js("""(() => {
            const field=el('group_list').querySelector('[data-field=answer_deny_cnames]');
            field.value='bad.test';
            const check=(hits,decision,n=1,matched=undefined,count=1)=>describeCnames({route:'group',
              lookup:{group_cname_suffixes:n,upstreams:[{}]},cname_sample:{count,decision,group_matched:hits,matched}});
            const unknown=t("情境資料缺漏或矛盾，無法判定。");
            return settings().upstream_groups[0].answer_deny_cnames[0]==='bad.test' &&
              check(1,'drop').includes('SERVFAIL') && check(0,'no_match')!==unknown &&
              [check(1,'next_batch'),check(1,'drop',1,0),check(1,'drop',65),check(0,'disabled'),
               check(1,'no_match'),check(0,'drop'),check(undefined,'no_match'),check(2,'drop'),
               check(null,'no_match'),check('1','drop')].every(message=>message===unknown);
        })()""")
        tab.click('[data-field="deny_cnames"]')
        assert tab.js("!('answer_deny_cnames' in settings().upstream_groups[0])")
        assert tab.js("""(() => {
            const lookup={answer_deny_check:true,deny_ip_check:false,upstreams:[{}]};
            const test=group_denied=>describeSample({route:'group',lookup,answer_sample:{count:1,decision:'eligible',group_denied}});
            if (!test(0).includes('0 / 1')) return false;
            for (const bad of [undefined,null,'0',-1,1,2]) {
                try { test(bad); return false; } catch {}
            }
            return true;
        })()""")
        assert tab.js("""(() => {
            const lookup={answer_allow_check:true,deny_ip_check:false,upstreams:[{}]};
            const test=outside=>describeSample({route:'group',lookup,answer_sample:{count:1,decision:'eligible',outside}});
            if (!test(0).includes('0 / 1')) return false;
            for (const bad of [undefined,null,'0',-1,1,2]) {
                try { test(bad); return false; } catch {}
            }
            return true;
        })()""")
        custom = '[data-field="custom_retries"]'
        assert tab.js("el('group_list').querySelector('[data-field=custom_retries]').disabled")
        standby = '[data-field="always_standby"]'
        assert tab.js("el('group_list').querySelector('[data-field=always_standby]').disabled")
        assert {"en":"Start all batches together","zh-Hant":"所有批次同步待命","zh-Hans":"所有批次同步待命"}[lang] in tab.text("group_list")
        assert "threshold=250ms" in tab.text("route_timer_options")
        empty = '[data-field="retry_empty_address"]'
        assert tab.js("el('group_list').querySelector('[data-field=retry_empty_address]').disabled")
        assert {"en":"Retry missing A / AAAA answers","zh-Hant":"空位址備援","zh-Hans":"空地址备用"}[lang] in tab.text("group_list")
        assert "NOERROR" in tab.text("empty_address_hint")
        assert tab.js("el('group_list').querySelector('[data-field=retry_address_type]').disabled")
        assert "NOERROR" in tab.text("nodata_hint") and "nodata_retry=" in tab.text("route_nodata_options")
        assert {"en":"Retry missing record types","zh-Hans":"按类型备用","zh-Hant":"按類型備援"}[lang] in tab.text("group_list")
        assert tab.js("el('group_list').querySelector('[data-field=nodata_HTTPS]').disabled")
        tab.click('[data-action="append"]')
        assert tab.js("""(() => {
            const c=el('group_list').querySelector('[data-field=retry_empty_address]');
            c.focus();
            return document.activeElement===c && !c.checked && c.labels.length===1 &&
                c.getAttribute('role')==='switch' && c.getAttribute('aria-describedby')==='empty_address_hint';
        })()""")
        tab.call("Input.dispatchKeyEvent",type="keyDown",key=" ",code="Space",windowsVirtualKeyCode=32)
        tab.call("Input.dispatchKeyEvent",type="keyUp",key=" ",code="Space",windowsVirtualKeyCode=32)
        assert tab.js("settings().upstream_groups[0].retry_empty_address===true")
        assert {"en":"Address types to retry","zh-Hant":"空位址備援類型","zh-Hans":"空地址备用类型"}[lang] in tab.text("group_list")
        assert tab.js("""(() => {
            const s=el('group_list').querySelector('[data-field=retry_address_type]');
            s.focus();
            if (s.disabled || s.labels.length!==1 || s.value!=='both' || document.activeElement!==s ||
                s.getAttribute('aria-describedby')!=='address_scope_hint' ||
                'retry_address_type' in settings().upstream_groups[0]) return false;
            s.value='AAAA';
            s.dispatchEvent(new Event('input',{bubbles:true}));
            return settings().upstream_groups[0].retry_address_type==='AAAA';
        })()""")
        assert tab.js("""(() => {
            const fields = [...el('group_list').querySelectorAll('.nodata-retries input')];
            fields[5].focus();
            return fields.length===9 && document.activeElement===fields[5] && fields.every(c =>
                !c.disabled && !c.checked && c.labels.length===1 && c.getAttribute('role')==='switch' &&
                c.getAttribute('aria-describedby')==='nodata_hint');
        })()""")
        tab.call("Input.dispatchKeyEvent",type="keyDown",key=" ",code="Space",windowsVirtualKeyCode=32)
        tab.call("Input.dispatchKeyEvent",type="keyUp",key=" ",code="Space",windowsVirtualKeyCode=32)
        assert tab.js("settings().upstream_groups[0].retry_nodata_types.join()==='HTTPS'")
        assert tab.js("""(() => {
            const s=el('group_list').querySelector('[data-field=always_standby]');
            s.focus();
            return document.activeElement===s && !s.checked && s.labels.length===1 &&
                s.getAttribute('role')==='switch' && s.getAttribute('aria-describedby')==='group_standby_hint';
        })()""")
        tab.call("Input.dispatchKeyEvent",type="keyDown",key=" ",code="Space",windowsVirtualKeyCode=32)
        tab.call("Input.dispatchKeyEvent",type="keyUp",key=" ",code="Space",windowsVirtualKeyCode=32)
        assert tab.js("settings().upstream_groups[0].always_standby===true")
        tab.click(custom)
        assert {"en":"Customize retry codes","zh-Hans":"自定义备用响应码",
                "zh-Hant":"自訂備援回覆碼"}[lang] in tab.text("group_list")
        assert "NXDOMAIN" in tab.text("group_retry_hint")
        assert tab.js("""(() => {
            const fields = [...el('group_list').querySelectorAll('.group-retries:not(.nodata-retries) input')];
            fields[2].focus();
            return fields.length === 3 && fields[0].checked && fields[1].checked && !fields[2].checked &&
                fields[2] === document.activeElement && fields.every(c => c.labels.length === 1 &&
                c.getAttribute('aria-describedby') === 'group_retry_hint' && c.getAttribute('role') === 'switch');
        })()""")
        tab.call("Input.dispatchKeyEvent", type="keyDown", key=" ", code="Space", windowsVirtualKeyCode=32)
        tab.call("Input.dispatchKeyEvent", type="keyUp", key=" ", code="Space", windowsVirtualKeyCode=32)
        assert tab.js("document.activeElement.checked")
        tab.js("""(() => {const n = el('group_list').querySelector('[data-field=concurrent]');
            n.value='2'; n.dispatchEvent(new Event('input',{bubbles:true}));})()""")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert {"en":"at least two upstream batches","zh-Hans":"至少两批上游",
                "zh-Hant":"至少兩批上游"}[lang] in tab.text("notice"), tab.text("notice")
        tab.click(custom)
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert {"en":"Retrying missing addresses","zh-Hant":"空位址備援","zh-Hans":"空地址备用"}[lang] in tab.text("notice")
        tab.click(empty)
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert {"en":"Retrying missing types","zh-Hant":"按類型備援","zh-Hans":"按类型备用"}[lang] in tab.text("notice")
        tab.click('[data-field="nodata_HTTPS"]')
        print("PASS typed NODATA labels, focus, keyboard and batch reduction",lang)
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert {"en":"Concurrent standby requires","zh-Hant":"同步待命需要","zh-Hans":"同步待命需要"}[lang] in tab.text("notice")
        tab.click(standby)
        assert tab.js("!('always_standby' in settings().upstream_groups[0])")
        assert tab.js("!('retry_empty_address' in settings().upstream_groups[0])")
        assert tab.js("!('retry_address_type' in settings().upstream_groups[0])")
        print("PASS address scope labels, focus, dual default, AAAA selection and removal",lang)
        assert tab.js("!('retry_nodata_types' in settings().upstream_groups[0])")
        assert tab.js("!('retry_rcodes' in settings().upstream_groups[0])")
        tab.click('[data-action="delete"]')
        tab.click("#show_route_test")
        tab.fill("local_transport", "doh3")
        tab.js("el('local_transport').dispatchEvent(new Event('change', {bubbles:true}))")
        assert not tab.js("el('local_path_field').hidden")
        tab.fill("local_doh_path", "/custom/h3")
        tab.fill("test_name", "news.cn")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert "DoH3" in tab.text("test_result") and "/custom" not in tab.text("test_result")
        tab.fill("route_cases", "news.cn A local - via=direct transport=doh3")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert summary + " 1 / 1" in tab.text("batch_result")
        tab.fill("remote_transport", "doh3")
        tab.js("el('remote_transport').dispatchEvent(new Event('change', {bubbles:true}))")
        tab.click("#preview")
        tab.wait("!el('workspace').inert")
        assert {"en":"SOCKS5 cannot carry DoH3", "zh-Hant":"SOCKS5 路徑不支援 DoH3",
                "zh-Hans":"SOCKS5 路径不支持 DoH3"}[lang] in tab.text("notice")
        assert tab.js("el('notice').getAttribute('aria-live') === 'polite' && el('proxy').checked")
        assert not tab.text("batch_result") and tab.js("el('local_doh_path').value") == "/custom/h3"
        tab.fill("remote_transport", "dot")
        tab.js("el('remote_transport').dispatchEvent(new Event('change', {bubbles:true}))")
        tab.fill("local_doh_path", "")
        tab.fill("local_transport", "doq")
        tab.js("el('local_transport').dispatchEvent(new Event('change', {bubbles:true}))")
        assert tab.js("el('local_path_field').hidden")
        tab.fill("remote_dial_ip", "192.0.2.123")
        tab.fill("local_port", "8853")
        tab.fill("local_server_name", "alt.example")
        tab.click("#preview")
        tab.wait("!document.getElementById('workspace').inert")
        assert "alt.example" not in tab.text("notice") and "192.0.2.123" not in tab.text("notice")
        assert {"en":"Loopback DNS port","zh-Hans":"回环 DNS 端口","zh-Hant":"回環 DNS 埠"}[lang] in tab.text("notice")
        candidate = tab.text("after").split()[-1]
        assert len(candidate) == 64 and digest in (None, candidate)
        digest = candidate
        tab.click("[data-view=history]")
        tab.click("#refresh")
        tab.wait("!!document.getElementById('rows').children.length")
        assert stats in tab.text("stats")
        assert tab.js("el('rows').checkVisibility()")
        tab.click("#show_transfers")
        assert tab.js("el('forwards').checkVisibility() && !el('rows').checkVisibility()")
        assert tab.js("!el('comparison').hidden")
        assert "remote-2-" in tab.text("member_warnings") and "secret.detail" not in tab.text("forwards")
        assert all(s in tab.text("forward_rows") for s in ("local-1-", "100%", "3.00 ms"))
        tab.fill("answer_ips","192.0.2.8")
        tab.fill("outcomes","SERVFAIL")
        check_series(tab, tmp, lang)
        assert not tab.js("el('answer_ips').value || el('outcomes').value")
        assert tab.text("version") == draft
        assert not tab.text("forward_rows") and not tab.text("forward_info") and not tab.text("member_warnings")
        assert tab.js("!token && !data && !recent.length && !localStorage.length && !sessionStorage.length"
                      " && !document.getElementById('rules').value && !document.getElementById('after').textContent")
    assert editor.revision == 0 and not list(editor.workspace.glob("draft-*"))
    print("PASS three languages, digest mismatch, rule errors, identical draft hashes, logs and lock")
    return digest


def check_sets(tab, tmp, editor):
    path = tmp / "set.txt"
    tab.click("[data-view=routing]")
    tab.click("#show_set_import")
    root = tab.call("DOM.getDocument", depth=0)["root"]["nodeId"]
    field = tab.call("DOM.querySelector", nodeId=root, selector="#set_file")["nodeId"]

    def choose(content, expected, marker, ok):
        path.write_bytes(content)
        tab.fill("set_hash", expected)
        tab.call("DOM.setFileInputFiles", nodeId=field, files=[str(path)])
        tab.wait("!document.getElementById('workspace').inert && !document.getElementById('set_file').value")
        assert marker in tab.text("set_status"), tab.text("set_status")
        assert tab.js("document.getElementById('set_apply').disabled") != ok

    raw = b"\xef\xbb\xbf# test\r\nExample.test\r\nfull:x.test:@cn\r\nregexp:^cdn\\d+\\.test$\r\n"
    tab.fill("ordered_rules", "local domain:test")
    tab.fill("set_mode", "prepend")
    for target in ("nodata", "refused", "nxdomain"):
        tab.fill("set_target", target)
        entry = b"reply.test\n"
        choose(entry, hashlib.sha256(entry).hexdigest(), "相符", True)
        tab.click("#set_apply")
        assert tab.js("el('ordered_rules').value") == target + " domain:reply.test\nlocal domain:test"
        tab.click("#set_undo")
        assert tab.js("el('ordered_rules').value") == "local domain:test"
    tab.fill("set_target", "remote")
    choose(raw, hashlib.sha256(raw[3:]).hexdigest(), "不符", False)
    choose(b"ok.test\nbad:private.test", "", "2", False)
    assert "private.test" not in tab.text("set_status")
    choose(raw, hashlib.sha256(raw).hexdigest(), "相符", True)
    assert tab.js("document.getElementById('ordered_rules').value") == "local domain:test"
    tab.click("#set_apply")
    entries = tab.js("document.getElementById('ordered_rules').value").splitlines()
    assert entries == ["remote domain:Example.test","remote full:x.test:@cn",
                       r"remote regexp:^cdn\d+\.test$","local domain:test"]
    previous = tmp / "previous.txt"
    previous_field = tab.call("DOM.querySelector", nodeId=root, selector="#set_previous_file")["nodeId"]

    def select_previous(content, expected=""):
        tab.fill("set_mode","update")
        tab.js("document.getElementById('set_mode').dispatchEvent(new Event('change'))")
        previous.write_bytes(content)
        tab.fill("set_previous_hash",expected)
        tab.call("DOM.setFileInputFiles", nodeId=previous_field, files=[str(previous)])

    # Keep independent versions outside drafts. A refresh must not pick a
    # version implicitly, even when several versions have the same timestamp.
    tab.click("#archive summary")
    archive = tab.call("DOM.querySelector", nodeId=root, selector="#archive_file")["nodeId"]
    def store_version(content, source="example-1", matched=True):
        path.write_bytes(content)
        tab.fill("archive_id",source)
        tab.fill("archive_hash",hashlib.sha256(content).hexdigest() if matched else "")
        tab.call("DOM.setFileInputFiles",nodeId=archive,files=[str(path)])
        tab.wait("!document.getElementById('workspace').inert")
        assert "已保存" in tab.text("archive_status"),tab.text("archive_status")
        return tab.js("document.getElementById('archive_to').value")

    prior_id = store_version(raw)
    incoming_id = store_version(b"archive.test\n")
    unverified = store_version(b"archive.test\n",matched=False)
    unrelated = store_version(b"archive.test\n","other")
    tab.click("#archive_list")
    tab.wait("!document.getElementById('workspace').inert")
    tab.fill("set_mode","update")
    tab.js("document.getElementById('set_mode').dispatchEvent(new Event('change'))")
    tab.fill("archive_from",prior_id)
    if hasattr(editor,"api"):
        tab.fill("archive_to",prior_id)
        tab.click("#archive_check")
        tab.wait("!document.getElementById('workspace').inert")
        assert "啟動策略符合 0 處，已儲存草稿符合 0 處" in tab.text("archive_status")
    else:
        assert tab.js("document.getElementById('archive_check').hidden")
    for value, marker in [(unrelated,"同一來源"),(unverified,"核對相符"),(incoming_id,"第 1 筆起取代 3 筆")]:
        tab.fill("archive_to",value)
        tab.click("#archive_preview")
        tab.wait("!document.getElementById('workspace').inert")
        assert marker in tab.text("set_status"),tab.text("set_status")
        assert tab.js("!!pendingSet") == (value==incoming_id)
    tab.click("#set_apply")
    assert tab.js("document.getElementById('ordered_rules').value")=="remote domain:archive.test\nlocal domain:test"
    tab.fill("archive_from",incoming_id)
    tab.fill("archive_to",prior_id)
    tab.click("#archive_preview")
    tab.wait("!document.getElementById('workspace').inert")
    tab.click("#set_apply")
    assert tab.js("document.getElementById('ordered_rules').value").splitlines() == entries
    assert editor.revision==0
    check_layout(tab)
    prefix = ["local full:keep.test"]
    baseline = "\n".join(prefix + entries)
    tab.fill("ordered_rules",baseline)
    replacement = b"new.example\nfull:z.test:@cn"
    digest = hashlib.sha256(replacement).hexdigest()
    tab.fill("set_mode","update")
    choose(replacement,digest,"先選取舊檔",False)
    select_previous(raw,"0"*64)
    choose(replacement,digest,"舊檔 · ",False)
    assert "不符" in tab.text("set_status")
    select_previous(raw.replace(b":@cn",b""))
    choose(replacement,digest,"找不到完整",False)
    select_previous(raw,hashlib.sha256(raw).hexdigest())
    choose(replacement,"f"*64,"不符",False)
    assert tab.js("document.getElementById('ordered_rules').value") == baseline
    choose(replacement,digest,"第 2 筆起取代 3 筆",True)
    assert tab.text("set_status").count("相符，來源真偽未驗證")==2
    tab.click("#set_apply")
    assert tab.js("document.getElementById('ordered_rules').value").splitlines() == prefix + [
        "remote domain:new.example","remote full:z.test:@cn","local domain:test"]
    assert tab.js("!document.getElementById('set_previous_file').value")
    tab.fill("ddns_ttl","5")
    tab.click("#set_undo")
    assert tab.js("document.getElementById('ordered_rules').value")==baseline
    assert tab.js("document.getElementById('ddns_ttl').value")=="5"
    tab.fill("ddns_ttl","")
    tab.fill("ordered_rules","remote domain:dup.test\n"*3)
    select_previous(b"dup.test\ndup.test")
    choose(replacement,digest,"多處符合",False)
    tab.fill("ordered_rules","\n".join(entries))
    tab.fill("set_target", "deny_ips")
    tab.fill("set_mode", "replace")
    choose(b"192.0.2.1/24", "", "1", False)
    choose(b"192.0.2.0/24\n2001:db8::/32", "", "未驗證", True)
    tab.click("#set_apply")
    assert tab.js("document.getElementById('deny_ips').value") == "192.0.2.0/24\n2001:db8::/32"
    select_previous(b"192.0.2.0/24")
    choose(b"192.0.2.1", "", "第 1 筆起取代 1 筆", True)
    assert tab.text("set_status").count("清單未驗證")==2
    tab.click("#set_apply")
    assert tab.js("document.getElementById('deny_ips').value")=="192.0.2.1\n2001:db8::/32"
    tab.fill("deny_ips","192.0.2.2")
    tab.js("document.getElementById('deny_ips').dispatchEvent(new Event('input',{bubbles:true}))")
    assert tab.js("!lastSet && document.getElementById('set_undo').hidden")
    tab.fill("set_target", "hosts")
    tab.fill("set_mode", "append")
    hosts = b"\xef\xbb\xbf192.0.2.7 NAS.home.arpa alt.test\r\n2001:db8::7 nas.home.arpa\r\n"
    choose(hosts, hashlib.sha256(hosts[3:]).hexdigest(), "不符", False)
    choose(b"192.0.2.8 bad.test localhost", "", "1", False)
    assert "bad.test" not in tab.text("set_status")
    choose(hosts, hashlib.sha256(hosts).hexdigest(), "相符", True)
    assert not tab.js("document.getElementById('hosts').value")
    tab.click("#set_apply")
    imported = "nas.home.arpa 192.0.2.7 2001:db8::7\nalt.test 192.0.2.7"
    assert tab.js("document.getElementById('hosts').value") == imported
    choose(b"192.0.2.9 NAS.home.arpa", "", "重複", False)
    assert tab.js("document.getElementById('hosts').value") == imported
    select_previous(hosts, hashlib.sha256(hosts).hexdigest())
    choose(b"192.0.2.9 nas.home.arpa", "", "第 1 筆起取代 2 筆", True)
    tab.click("#set_apply")
    assert tab.js("document.getElementById('hosts').value") == "nas.home.arpa 192.0.2.9"
    tab.click("#set_undo")
    assert tab.js("document.getElementById('hosts').value") == imported
    assert tab.js("document.getElementById('deny_ips').value") == "192.0.2.2"
    print("PASS IP-first hosts digest, normalization, conflict, scoped update and undo")
    tab.click("#show_route_test")
    tab.fill("test_name", "cdn7.test")
    tab.click("#explain")
    tab.wait("!document.getElementById('workspace').inert")
    assert "第 3 行" in tab.text("test_result") and "檢查拒絕 IP" in tab.text("test_result")
    assert "#3 regexp, #4 domain" in tab.text("test_result")
    tab.fill("test_name", "x.test")
    tab.click("#explain")
    tab.wait("!document.getElementById('workspace').inert")
    assert "第 4 行" in tab.text("test_result") and "未套用（最多列 8 條） · #2" in tab.text("test_result")
    tab.fill("ordered_rules", "local wildcard:*.video.test\nremote wildcard:+.video.test")
    tab.fill("test_name", "cdn.video.test")
    tab.click("#explain")
    tab.wait("!document.getElementById('workspace').inert")
    assert "#1 wildcard, #2 wildcard" in tab.text("test_result")
    tab.fill("route_cases", "video.test A remote 2\ncdn.video.test AAAA local 1\na.b.video.test A remote 2")
    tab.click("#verify_routes")
    tab.wait("!document.getElementById('workspace').inert")
    assert "通過 3 / 3" in tab.text("batch_result")
    assert editor.revision == 0 and not list(editor.workspace.glob("draft-*"))
    tab.click("#reset")
    assert not tab.js("document.getElementById('ordered_rules').value")
    tab.click("[data-view=filters]")
    assert tab.js("!pendingSet && !lastSet && !document.getElementById('set_previous_file').value")
    assert not tab.text("archive_status") and not tab.text("archive_to")
    print("PASS local MosDNS list update, old/new digests, ambiguous overlap, targeted undo, order and explain")


def check_import(tab, tmp, editor):
    path = tmp / "rules.txt"
    raw = b"\xef\xbb\xbf||ads.private.example^\r\n@@||ok.ads.private.example^"
    digest = hashlib.sha256(raw).hexdigest()
    tab.click("#show_ad_import")
    tab.fill("sourceId", "sample-01")
    tab.click("#enabled")
    root = tab.call("DOM.getDocument", depth=0)["root"]["nodeId"]
    field = tab.call("DOM.querySelector", nodeId=root, selector="#file")["nodeId"]

    update = tab.call("DOM.querySelector", nodeId=root, selector="#updateFile")["nodeId"]

    def upload(content, expected, marker, *, reject=False, replace=False):
        path.write_bytes(content)
        before = tab.js("document.getElementById('rules').value")
        tab.fill("expectedHash", expected)
        tab.call("DOM.setFileInputFiles", nodeId=update if replace else field, files=[str(path)])
        tab.wait("!document.getElementById('workspace').inert && "
                 "![...document.querySelectorAll('input[type=file]')].some(e => e.value)")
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
    old = b"obsolete.example"
    upload(old, hashlib.sha256(old).hexdigest(), "相符")
    original = tab.js("document.getElementById('rules').value")
    upload(raw, digest, "已存在", reject=True)
    upload(raw, "", "提供新檔", replace=True, reject=True)
    upload(raw, "0" * 64, "不符", replace=True, reject=True)
    upload(raw, digest.upper(), "相符，來源真偽未驗證", replace=True)
    assert "已更新" in tab.text("notice")
    lines = [f"! source sample-01 sha256 {digest}", "||ads.private.example^",
             "@@||ok.ads.private.example^", "! end sample-01"]
    assert tab.js("document.getElementById('rules').value") == "\n".join(lines)
    assert "sample-01" in tab.text("ad_sources") and "註解含摘要" in tab.text("ad_sources")
    assert digest not in tab.text("ad_sources")
    tab.fill("sourceId","other")
    tab.click("#ad_sources button")
    assert tab.js("el('sourceId').value === 'sample-01' && !el('expectedHash').value")
    tab.click("#show_ad_rules")
    tab.fill("ad_search","ADS.private")
    tab.js("el('ad_search').dispatchEvent(new Event('input',{bubbles:true}))")
    for n in (2, 3, 2):
        tab.click("#ad_find")
        assert tab.text("ad_match") == f"第 {n} 行"
        assert tab.js("el('rules').value.slice(el('rules').selectionStart,el('rules').selectionEnd)") == "ads.private"
    tab.click("#open_sources")
    assert tab.js("el('upload').checkVisibility() && !!lastImport")
    assert editor.revision == 0 and not list(editor.workspace.glob("draft-*"))
    tab.click("#preview")
    tab.wait("!document.getElementById('comparison').hidden")
    assert "封鎖 1，例外 1" in tab.text("notice") and "過濾規則 +4/−0" in tab.text("notice")
    assert "private.example" not in tab.text("notice")
    before, after = [tab.text(k).split()[-1] for k in ("before", "after")]
    assert len(before) == len(after) == 64 and before != after
    assert editor.revision == 0 and not list(editor.workspace.glob("draft-*"))
    tab.click("#hashes")
    check_layout(tab)
    assert tab.js("!!lastImport && !document.getElementById('undoImport').hidden")
    tab.click("#undoImport")
    assert tab.js("document.getElementById('rules').value") == original
    assert tab.js("!lastImport && document.getElementById('comparison').hidden"
                  " && document.getElementById('undoImport').hidden && document.getElementById('enabled').checked")
    assert editor.revision == 0 and not tab.text("importStatus")
    upload(raw, digest, "相符", replace=True)
    tab.click("#show_ad_rules")
    tab.js("el('rules').focus()")
    assert tab.js("document.activeElement === el('rules')")
    tab.call("Input.insertText", text="manual.example")
    assert tab.js("el('rules').value.includes('manual.example')")
    assert tab.js("!lastImport && document.getElementById('undoImport').hidden")
    tab.fill("rules", original)
    tab.click("#show_ad_import")
    upload(raw, digest, "相符", replace=True)
    tab.click("#save")
    tab.wait("document.getElementById('notice').textContent.includes('未套用')")
    assert tab.text("after").endswith(after) and editor.revision == 1
    assert tab.js("!lastImport && document.getElementById('undoImport').hidden")
    draft, = editor.workspace.glob("draft-*")
    assert json.loads((draft / "policy.json").read_bytes())["filter"]["rules"] == lines
    tab.click("#preview")
    tab.wait("document.getElementById('notice').textContent.includes('沒有差異')")
    assert tab.text("before").endswith(after) and tab.text("after").endswith(after)
    upload(old, hashlib.sha256(old).hexdigest(), "相符", replace=True)
    assert tab.js("!!lastImport && !localStorage.length && !sessionStorage.length")
    print("PASS raw SHA-256, byte limits, source update, undo, manual edit, preview and isolated save")


class Observed(Handler):
    """Record decisions only. No credentials, query strings or bodies."""
    def send_bytes(self, status, data, kind="application/json"):
        hold = getattr(self.server, "hold", None)
        if hold and self.path == hold[0] and status == 200:
            hold[1].set()
            if not hold[2].wait(8):
                raise TimeoutError("test did not release response")
        super().send_bytes(status, data, kind)

    def send_response(self, code, message=None):
        self.server.events.append((self.command, self.path.partition("?")[0], code,
                                   self.headers.get("Origin"), self.headers.get("Sec-Fetch-Site")))
        super().send_response(code, message)


class Peer(Observed):
    """Separate non-management origin with no script or management credentials."""
    def do_GET(self):
        # Do not inherit the editor's outbound restrictions on the test peer.
        page = b"<!doctype html><title>Peer</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)


def check_csp(tab, peer, url):
    # No bypassCSP, injected event handlers or CSP relaxations. Observe what
    # the actual page policy does with newly inserted elements and a fetch.
    assert tab.js("""(() => {
        window.violations = [];
        addEventListener('securitypolicyviolation', event => {
            if (event.disposition === 'enforce') violations.push(event.effectiveDirective);
        });
        const peer = """ + json.dumps(url) + """;
        const script = document.createElement('script');
        script.textContent = 'window.inlineRan = true';
        document.body.append(script);
        const base = document.createElement('base');
        base.href = peer + '/base/';
        document.head.append(base);
        const image = new Image();
        image.src = peer + '/image';
        document.body.append(image);
        const form = document.createElement('form');
        form.action = peer + '/submit';
        document.body.append(form);
        form.submit();
        return fetch(peer + '/connect').then(() => false, () => true);
    })()""")
    tab.wait("['script-src-elem','connect-src','img-src','base-uri','form-action']"
             ".every(name => window.violations.includes(name))")
    assert tab.js("!window.inlineRan && document.baseURI === location.href")
    assert not peer.events, "CSP probe reached the other origin"
    print("PASS enforced CSP blocked inline script, fetch, image, base and form")


def check_origins(tab, server, origin, peer_url):
    # localhost and 127.0.0.1 are distinct sites. Two ports alone are not.
    native = not hasattr(server, "events")
    workspace = (server if native else server.editor).workspace

    def snapshot():
        return {p.relative_to(workspace):hashlib.sha256(p.read_bytes()).digest() if p.is_file() else None
                for p in workspace.rglob("*")}
    assert len(list(workspace.glob("source-*.kbox"))) == 4
    assert len(list(workspace.glob("draft-*"))) == 1
    before = snapshot()
    if native:
        tab.call("Network.enable")
    alias = peer_url.replace(HOST, "localhost")
    for site, url in (("same-site", peer_url), ("cross-site", alias)):
        tab.go(url + "/")
        tab.statuses.clear()
        start = 0 if native else len(server.events)
        results = tab.js("""(async () => {
            const target = """ + json.dumps(origin) + """;
            const request = options => fetch(target + '/api/save', options)
                .then(r => r.type, () => 'rejected');
            const simple = await request({method:'POST', mode:'no-cors', body:'{}'});
            const json = await request({method:'POST', body:'{}',
                headers:{'Content-Type':'application/json', Authorization:'Bearer dummy'}});
            const frame = document.createElement('iframe');
            frame.src = target + '/';
            document.body.append(frame);
            return [simple, json];
        })()""")
        assert results == ["rejected", "rejected"], (site, results)
        deadline = time.monotonic() + 3
        if native:
            # The Rust server has no test hooks or request log. Count denied
            # responses through Chrome without retaining any request headers.
            while tab.statuses.count(403) < 3 and time.monotonic() < deadline:
                tab.js("document.readyState")
                time.sleep(.03)
            assert tab.statuses.count(403) >= 3, (site, tab.statuses)
            continue
        while len(server.events) < start + 3 and time.monotonic() < deadline:
            time.sleep(.03)
        events = server.events[start:]
        assert events == [
            ("POST", "/api/save", 403, url, site),
            ("OPTIONS", "/api/save", 403, url, site),
            ("GET", "/", 403, None, site)
        ], events
    # Same IP and port with a different Host must not open the management UI.
    if native:
        tab.statuses.clear()
        tab.go(origin.replace(HOST, "localhost") + "/")
        assert 403 in tab.statuses and not tab.js("!!document.getElementById('login')")
        tab.call("Network.disable")
        assert server.revision == 1 and snapshot() == before
        print("PASS native cross-origin denials, preflight, iframe, alias and unchanged draft")
        return
    start = len(server.events)
    tab.go(origin.replace(HOST, "localhost") + "/")
    assert server.events[start][:3] == ("GET", "/", 403), server.events[start:]
    assert server.editor.revision == 1 and snapshot() == before
    print("PASS same-site and cross-site POST, preflight, iframe and Host alias rejected")


def check_lock(tab, server, origin, peer):
    native = not hasattr(server, "editor")
    editor = server if native else server.editor
    tab.click("[data-view=history]")
    tab.click("#refresh")
    tab.wait("document.getElementById('rows').textContent.includes('query.private.example')")
    tab.fill("search", "query.private.example")
    tab.fill("hosts", "unsaved.home.arpa 192.0.2.7")
    tab.fill("response", "refused")
    tab.fill("typed_domain","unsaved.test")
    tab.fill("cname_domains","unsaved.test")
    tab.fill("cname_targets","unsaved.test")
    assert tab.js("!!token && !!data && recent.length > 0 && !!document.getElementById('after').textContent")
    fields = """(() => {
        const get = id => document.getElementById(id);
        return {
            locked: get('workspace').hidden && !get('login').hidden && get('logout').hidden,
            empty: !token && !data && recent.length === 0 && !lastImport && !pendingSet && !lastSet && get('set_undo').hidden && get('undoImport').hidden,
            forms: [...document.querySelectorAll('input,textarea')].every(e =>
                e.type === 'checkbox' ? !e.checked : !e.value),
            choices: [...document.querySelectorAll('select')].every(e => e.id === 'series_query'
                ? e.length === 0 && e.selectedIndex === -1 && !e.value : e.selectedIndex === 0),
            series: !seriesReport && get('series_result').hidden && !get('series_groups').childElementCount
                && !get('series_status').textContent && !get('series_file').files.length,
            editors: !document.querySelector('dialog[open]') && !get('rule_rows').children.length
                && !get('rule_example').textContent && !get('text_title').textContent && !get('rule_count').textContent,
            panels: get('comparison').hidden && !document.querySelector('details[open]'),
            overview: !baseline.length && get('metrics_panel').hidden && !get('overview_rows').children.length
                && ['summary_local','summary_remote','metric_total','saved_state','edit_state','loaded_policy',
                    'active_endpoint','overview_title','overview_hint','policy_detail'].every(id => !get(id).textContent),
            logs: get('report').hidden && !get('rows').children.length && !get('stats').textContent,
            info: get('endpoint').textContent === '本機管理' && get('version').textContent === '策略草稿'
                && ['before','after','hashes','notice','localName','remoteName','importStatus','test_result','process_status','active_result','set_status',
                    'ad_match','ad_sources','log_count','no_forwards','no_live','top','forward_rows','member_warnings']
                .every(id => !get(id).textContent),
            storage: !localStorage.length && !sessionStorage.length && !document.cookie
        };
    })()"""
    immediate = tab.js("(() => {document.getElementById('logout').click();return " + fields + "})()")
    # Lock synchronously before the next task or a potential reload.
    assert all(immediate.values()), immediate
    assert all(tab.js(fields).values())
    login(tab, editor)
    assert tab.js("document.getElementById('rules').value.includes('sample-01')")
    assert not tab.js("document.getElementById('hosts').value")

    # Deliver real, successful HTTP responses after locking, including once
    # after a new login. A previous callback must not populate either page.
    for button, path in (("preview", "/api/preview"), ("refresh", "/api/logs"), ("summary_load", "/api/metrics")):
        if button == "refresh":
            tab.click("[data-view=history]")
        started, resume = threading.Event(), threading.Event()
        if native:
            # Pause delivery of a real successful fetch to the application.
            tab.js("""(() => {
                const original = window.fetch;
                window.held = false;
                window.fetch = async (...args) => {
                    window.fetch = original;
                    const r = await original(...args);
                    if (r.ok) await new Promise(resolve => {
                        window.held = true;
                        window.resume = resolve;
                    });
                    return r;
                };
            })()""")
        else:
            server.hold = path, started, resume
        try:
            tab.js(f"void(window.pending = document.getElementById('{button}').onclick())")
            if native:
                tab.wait("window.held")
            else:
                assert started.wait(4), path
            tab.click("#logout")
            assert all(tab.js(fields).values())
            if button != "preview":
                login(tab, editor)
        finally:
            if native:
                tab.js("window.resume?.()")
            else:
                resume.set()
                server.hold = None
        tab.js("window.pending")
        if button == "preview":
            assert all(tab.js(fields).values())
            login(tab, editor)
        else:
            assert tab.js("el('metrics_panel').hidden && !el('overview_rows').children.length && !el('metric_total').textContent")
            assert tab.js("recent.length === 0 && !document.getElementById('rows').children.length"
                          " && document.getElementById('report').hidden && !!token")
    tab.fill("hosts", "unsaved.home.arpa 192.0.2.7")
    tab.go(peer + "/")
    history = tab.call("Page.getNavigationHistory")
    tab.call("Page.navigateToHistoryEntry", entryId=history["entries"][history["currentIndex"]-1]["id"])
    tab.wait(f"location.href === '{origin}/' && document.readyState === 'complete'")
    restored = tab.js(fields)
    assert all(restored.values()), restored
    print("PASS immediate lock, delayed preview, metrics and logs, re-login, history back, storage checks")


@contextmanager
def loopback_dns_pair():
    # A free UDP port can still be in use by TCP. Hold both sockets until
    # the test ends. Only retry the initial bind, never the test body.
    for attempt in range(16):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp, socket.socket() as tcp:
            udp.bind((HOST, 0))
            try:
                tcp.bind(udp.getsockname())
            except OSError as error:
                if error.errno != errno.EADDRINUSE or attempt == 15:
                    raise
                continue
            yield udp, tcp
            return


def live_lookup(tab, root):
    from native_console import Fixture
    from ipaddress import ip_address
    from loopback import reply, question, frame, read_frame
    root.mkdir(mode=0o700)
    fixture = Fixture(root)
    with loopback_dns_pair() as (udp, tcp):
        tcp.listen()
        tcp.settimeout(4)
        udp.settimeout(3)
        port = udp.getsockname()[1]
        data = json.loads(fixture.source.read_text())
        data["listen_port"] = port
        data["client_tls"]={"dot_port":18530}
        for field in ("cert","key"):
            path=root/("placeholder-"+field)
            path.write_text("mock fixture only")
            path.chmod(0o600)
            data["client_tls"][field]=str(path)
        fixture.source.write_text(json.dumps(data))
        cache=fixture.persistent_core()
        with fixture.running("--cache-dir",cache):
            fixture.api("save",dict(settings={"listen_port":21554},revision=0))
            tab.go(fixture.origin + "/")
            login(tab,fixture)
            assert tab.js("el('summary_load').disabled && el('metrics_panel').hidden")
            assert tab.text("active_endpoint") == f"127.0.0.1:{port}"
            assert tab.text("saved_state") == "已儲存，尚未套用"
            assert tab.text("persistence") == "已啟用"
            tab.click("[data-view=routing]")
            tab.click("#show_connection")
            assert tab.js("document.getElementById('dot_port').value")=="18530"
            tab.fill("doh_port","18530")
            tab.click("#preview")
            tab.wait("document.getElementById('notice').classList.contains('bad')")
            tab.fill("doh_port","18443")
            tab.fill("doq_port","18530")
            tab.click("#preview")
            tab.wait("document.getElementById('notice').textContent.includes('DoQ 埠')")
            tab.click("#save")
            tab.wait("document.getElementById('notice').textContent.includes('未套用')")
            assert fixture.policy["client_tls"]==dict(dot_port=18530,doh_port=18443,doq_port=18530)
            assert fixture.api("status")["active"]["doh_port"] is None
            tab.click("[data-view=runtime]")
            tab.wait("el('process_status').textContent.includes('18443')")
            assert tab.js("el('process_status').querySelectorAll('.different').length >= 3")
            assert tab.js("el('process_status').textContent.includes('DoQ')")
            tab.click("#show_changes")
            assert tab.js("el('plan').checkVisibility()")
            tab.click("#plan")
            tab.wait("!document.getElementById('prepare').disabled")
            assert "DoQ 埠" in tab.text("change_result")
            tab.click("#prepare")
            tab.wait("document.getElementById('change_result').textContent.includes('change-')")
            assert "已重讀核對" in tab.text("change_result")
            assert len(list(fixture.workspace.glob("change-*/manifest.json")))==1
            tab.wait("document.getElementById('cache_state').textContent.includes('沒有快照')")
            tab.click("#show_service")
            assert tab.js("el('skip_snapshot').checkVisibility()")
            tab.click("#skip_snapshot")
            tab.wait("document.getElementById('cache_state').textContent.includes('不儲存快照')")
            assert fixture.api("status")["active"]["cache_next"]=="cold"
            tab.click("#keep_snapshot")
            tab.wait("document.getElementById('cache_state').textContent.includes('正常停止時儲存')")
            assert fixture.api("status")["active"]["cache_next"]=="save"
            tab.click("#show_lookup")
            assert tab.js("el('live_send').checkVisibility()")
            tab.fill("live_name","isolated.example")
            tab.click("#live_send")
            packet, peer = udp.recvfrom(512)
            assert packet[12:] == question("isolated.example")[12:]
            udp.sendto(reply(packet,"192.0.2.123"),peer)
            tab.wait("document.getElementById('live_result').textContent.includes('NOERROR')")
            assert all(x in tab.text("live_result") for x in (str(port),"192.0.2.123","TTL 30"))
            for addr in ("192.0.2.7","2001:db8::7"):
                tab.fill("live_name",addr)
                tab.fill("live_kind","PTR")
                tab.click("#live_send")
                packet,peer=udp.recvfrom(512)
                assert packet[12:] == question(ip_address(addr).reverse_pointer,12)[12:]
                wire = (packet[:2]+b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"+packet[12:] +
                        b"\xc0\x0c\x00\x0c\x00\x01\x00\x00\x00\x00\x00\x0d\x06manual\x04test\x00")
                udp.sendto(wire,peer)
                tab.wait("el('live_result').textContent.includes('manual.test.')")
                assert "TTL 0 s" in tab.text("live_result")
            tab.fill("live_name","isolated.example")
            print("PASS live PTR IPv4/IPv6 wire owners and zero TTL",flush=True)
            for kind,code,rdata,shown in [("TXT",16,b"\x05<b>x!",'<b>x!'), ("MX",15,b"\x00\x0a\xc0\x0c","10 isolated.example."),
                                            ("MX",15,b"\x00\x00\x00","Null MX"),
                                            ("SRV",33,b"\x00\x01\x00\x02\x01\xbb\x03api\x04test\x00","1 2 443 api.test."),
                                            ("NS",2,b"\x02ns\xc0\x0c","ns.isolated.example."),
                                            ("SOA",6,b"\x02ns\xc0\x0c\x03<b>\xc0\x0c"+b"\xff"*4+b"\x00"*16,
                                             "ns.isolated.example. <b>.isolated.example. 4294967295 0 0 0 0"),
                                            ("CAA",257,b"\x80\x05issue<b>\n",'128 issue "<b>\\010"'),
                                            ("SVCB",64,b"\0\0\x03api\x04test\0","0 api.test."),
                                            ("HTTPS",65,b"\0\1\0\0\1\0\4\3<b>\0\3\0\2\1\xbb","1 . alpn=<b> port=443")]:
                tab.fill("live_kind",kind)
                tab.click("#live_send")
                packet, peer = udp.recvfrom(512)
                assert packet[12:] == question("isolated.example",code)[12:]
                wire = (packet[:2]+b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"+packet[12:] +
                        b"\xc0\x0c"+code.to_bytes(2,"big")+bytes([0,1,0,0,0,0,0,len(rdata)])+rdata)
                udp.sendto(wire,peer)
                tab.wait("el('live_result').textContent.includes('TTL 0 s')")
                assert shown in tab.text("live_result") and kind in tab.text("live_result")
                assert tab.js("!el('live_result').children.length")
            assert tab.js("""(() => {
                const row={type:15,value:'0 .',owner:'x.test.',ttl:0};
                const answer={transport:'udp',status:'NOERROR',rcode:0,qtype:15,truncated:false,answer_count:1,answers:[row]};
                return describeAnswer(answer,'X.TEST.').includes('Null MX') &&
                  !describeAnswer(answer,'other.test').includes('Null MX') &&
                  !describeAnswer(answer).includes('Null MX') &&
                  [{truncated:true},{status:'SERVFAIL',rcode:2},{answer_count:2},
                        {answer_count:2,answers:[row,{...row,value:'0 mail.test.'}]},
                        {answer_count:0,answers:[]},{answers:[{...row,value:'0 mail.test.'}]}]
                  .every(overrides=>!describeAnswer({...answer,...overrides},'x.test').includes('Null MX'));
            })()""")
            tab.fill("live_kind","SOA")
            tab.click("#live_send")
            packet,peer = udp.recvfrom(512)
            assert packet[12:] == question("isolated.example",6)[12:]
            data = b"\x02ns\xc0\x0c\x04mail\xc0\x0c"+bytes(20)
            wire = (packet[:2]+b"\x81\x80\x00\x01\x00\x00\x00\x01\x00\x00"+packet[12:]
                    + b"\xc0\x0c\0\6\0\1\0\0\0\x2a\0"+bytes([len(data)])+data)
            udp.sendto(wire,peer)
            tab.wait("el('live_result').textContent.includes('MINIMUM 0')")
            text = tab.text("live_result")
            assert "TTL 42" in text and "NODATA" in text and "較小值 0" in text and "mail" not in text,text
            assert "4294967295" not in text and "alpn=" not in text
            print("PASS live NS/SOA, inert mailbox text and authority-only negative TTL zero",flush=True)
            tab.fill("live_kind","HTTPS")
            # Do not mistake an empty response, truncation or a malformed
            # parameter for a usable service. No automatic TCP retries.
            for flags, data, marker in [(b"\x81\x80", None, "未包含所查的 HTTPS"),
                                        (b"\x83\x80", None, "TRUNCATED"),
                                        (b"\x81\x80", b"\0\1\0\0\3\0\1x", None)]:
                tab.click("#live_send")
                packet, peer = udp.recvfrom(512)
                assert packet[12:] == question("isolated.example",65)[12:]
                wire = packet[:2] + flags + packet[4:]
                if data:
                    wire = wire[:7] + b"\1" + wire[8:] + b"\xc0\x0c\0A\0\1\0\0\0\0\0" + bytes([len(data)]) + data
                udp.sendto(wire, peer)
                tab.wait("!el('workspace').inert")
                result = tab.text("live_result")
                assert "alpn=" not in result and ("未包含" in result) == (flags==b"\x81\x80" and not data)
                if marker:
                    assert marker in result, result
                else:
                    assert tab.js("el('live_result').classList.contains('bad')")
            tab.fill("live_kind","A")
            tab.click("#live_diagnose")
            for kind in (1,28):
                def answer(packet):
                    assert packet[12:] == question("isolated.example",kind)[12:]
                    return reply(packet,"192.0.2.123") if kind==1 else packet[:2]+b"\x81\x80"+packet[4:]
                packet,peer=udp.recvfrom(512)
                udp.sendto(answer(packet),peer)
                conn,_=tcp.accept()
                with conn:
                    conn.settimeout(4)
                    conn.sendall(frame(answer(read_frame(conn))))
            tab.wait("document.getElementById('live_result').textContent.includes('回覆相同')")
            result=tab.text("live_result")
            assert all(s in result for s in ("AAAA","UDP","TCP","0 筆位址","1 筆位址","min TTL 30"))
            assert "192.0." not in result and "isolated.example" not in result
            tab.click("#live_send")
            packet, peer = udp.recvfrom(512)
            tab.click("#logout")
            udp.sendto(reply(packet,"192.0.2.123"),peer)
            time.sleep(.1)
            assert not tab.text("live_result") and not tab.js("document.getElementById('live_name').value")
            assert fixture.revision == 2 and not tab.text("cache_state") and not tab.text("change_result")
    print("PASS live query targets startup port and late answers cannot repopulate locked UI")


def check_log_controls(tab):
    def select(key, value):
        tab.fill(key, value)
        tab.js(f"el('{key}').dispatchEvent(new Event('change',{{bubbles:true}}))")

    tab.click("[data-view=history]")
    assert tab.js("el('report').hidden && !recent.length && el('clear_logs').disabled")
    tab.click("#refresh")
    tab.wait("!el('report').hidden")
    assert tab.js("el('rows').children.length === 4")
    totals = tab.text("stats")
    select("log_result", "failed")
    assert "SERVFAIL" in tab.text("rows") and tab.js("el('rows').children.length === 1")
    select("log_cache","hit")
    assert tab.js("el('log_table').hidden") and "沒有符合" in tab.text("log_count")
    select("log_result","0")
    assert "NOERROR" in tab.text("rows") and tab.js("el('rows').children.length === 1")
    select("log_cache","bypass")
    assert "略過" in tab.text("rows") and "SRV" in tab.text("rows")
    tab.click("#rows .log-rule")
    assert tab.text("rule_example") == "remote full:_sip._tcp.private.example"
    tab.fill("rule_qtype","SRV")
    tab.js("el('rule_qtype').dispatchEvent(new Event('change',{bubbles:true}))")
    assert tab.text("rule_example") == "remote qtype:SRV full:_sip._tcp.private.example"
    tab.click("#rule_cancel")
    select("log_cache","unknown")
    select("log_result","blocked")
    assert "已封鎖" in tab.text("rows")
    tab.fill("search","not-found")
    tab.js("el('search').dispatchEvent(new Event('input',{bubbles:true}))")
    assert not tab.text("rows") and tab.text("stats") == totals
    tab.click("#reset_search")
    assert tab.js("el('rows').children.length === 4 && !el('edit_state').textContent")
    tab.click("#show_transfers")
    assert tab.text("no_forwards") and tab.js("el('forwards').hidden")
    tab.click("#show_queries")
    # A late success must not restore the view the user just cleared.
    tab.js("""(() => {
        const fetch = window.fetch;
        window.fetch = async (...args) => {
            window.fetch = fetch;
            const response = await fetch(...args);
            await new Promise(resolve => {window.finishLog = resolve});
            return response;
        };
        window.logDone = el('refresh').onclick();
    })()""")
    tab.wait("!!window.finishLog")
    tab.click("#clear_logs")
    tab.js("window.finishLog(); window.logDone")
    assert tab.js("!recent.length && el('report').hidden && !el('rows').children.length && !el('stats').textContent")
    tab.click("#refresh")
    tab.wait("el('rows').children.length === 4")
    assert totals == tab.text("stats")
    tab.click("#clear_logs")
    tab.click("[data-view=overview]")
    print("PASS combined log filters, late response discarded and original snapshot still readable")


def overview_cache(tab, root):
    from native_console import Fixture
    from query_metrics import entry
    root.mkdir(mode=0o700)
    f = Fixture(root)
    f.log.write_bytes(entry(1).replace(b"kbox_query", b"kbox_cache_hit") + entry(1)
                      + entry(2).replace(b"kbox_query", b"kbox_cache_miss") + entry(2, code=2)
                      + entry(3,33).replace(b"kbox_query", b"kbox_cache_bypass")
                      + entry(3,33).replace(b"private.example", b"_sip._tcp.private.example")
                      + entry(4, block=True) + entry(4))
    with f.running("--web-log", f.log):
        tab.go(f.origin + "/")
        login(tab, f)
        tab.click("#summary_load")
        tab.wait("!el('summary_load').disabled")
        assert [tab.text("metric_" + k) for k in ("total","blocked","failed","hits")] == ["4","1","1","50.0%"]
        assert tab.text("saved_state") == "與啟動設定一致"
        check_log_controls(tab)
        tab.click("#go_routing")
        tab.click("#rule_add")
        tab.fill("rule_value", "video.example:@tag")
        tab.click("#rule_apply")
        tab.click("#show_connection")
        tab.fill("listen_port", "21553")
        tab.js("el('listen_port').dispatchEvent(new Event('input',{bubbles:true}))")
        assert tab.text("edit_state")
        tab.click("#save")
        tab.wait("el('saved_state').textContent === '已儲存，尚未套用'")
        assert not tab.text("edit_state") and tab.text("active_endpoint") == "127.0.0.1:15353"
        assert tab.text("loaded_policy") == "草稿 1"
        assert f.policy["ordered_rules"] == ["remote domain:video.example:@tag"]
        f.api("save", dict(settings={"listen_port":21554}, revision=1))
        tab.click("[data-view=overview]")
        tab.wait("el('saved_state').textContent === '版本已變更，請重新載入'")
        assert tab.text("loaded_policy") == "草稿 1" and tab.js("el('listen_port').value === '21553'")
        f.log.write_bytes(b"")
        tab.click("#summary_load")
        tab.wait("!el('summary_load').disabled")
        assert tab.js("el('metrics_panel').hidden && el('overview_upstreams').hidden")
        assert tab.text("summary_hint") == "尚無資料"
        tab.click("#logout")
    print("PASS manual overview, cache denominator, draft vs running state")


def check_workspace(tab, editor):
    def resize(width, height):
        tab.call("Emulation.setDeviceMetricsOverride", width=width, height=height,
                 deviceScaleFactor=1, mobile=False)
        tab.js("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))")

    def press(key, code, modifiers=0):
        for phase in ("rawKeyDown", "keyUp"):
            tab.call("Input.dispatchKeyEvent", type=phase, key=key, windowsVirtualKeyCode=code, modifiers=modifiers)

    def focus(key):
        tab.js(f"el('{key}').focus()")
        assert tab.js(f"document.activeElement===el('{key}')")

    def enter(key, value):
        tab.fill(key, value)
        tab.js(f"el('{key}').dispatchEvent(new Event('input',{{bubbles:true}}))")

    resize(1100, 750)
    tab.fill("secret", "invalid-test-key")
    tab.click("#unlock")
    tab.wait("!!el('error').textContent && !el('unlock').disabled")
    assert tab.js("document.activeElement === el('secret') && !token && !el('secret').value")
    login(tab, editor)
    tab.click("#go_routing")
    resize(780, 640)
    assert tab.js("el('rail').offsetWidth === 70")
    tab.click("#toggle_nav")
    assert tab.js("el('rail').offsetWidth === 250")
    resize(1024, 700)
    assert tab.js("el('rail').offsetWidth === 250")
    resize(360, 700)
    tab.click("#toggle_nav")
    assert tab.js("document.activeElement === el('close_nav')")
    press("Tab", 9, 8)
    assert tab.js("document.activeElement === el('theme_dark')")
    press("Tab", 9)
    assert tab.js("document.activeElement === el('close_nav')")
    press("Escape", 27)
    assert tab.js("el('rail').inert && document.activeElement === el('toggle_nav')")
    focus("show_priority")
    for key, code, pane in [("End",35,"route_test"), ("ArrowRight",39,"priority"),
                            ("ArrowLeft",37,"route_test"), ("Home",36,"priority")]:
        press(key, code)
        assert tab.js(f"""(() => {{
          const active = el('show_{pane}'), nav = active.parentElement;
          const box = active.getBoundingClientRect(), bar = nav.getBoundingClientRect();
          return document.activeElement === active && active.getAttribute('aria-selected') === 'true'
             && nav.querySelectorAll('[tabindex="0"]').length === 1 && !el('{pane}').hidden
             && box.left >= bar.left - 1 && box.right <= bar.right + 1;
        }})()"""), pane
    tab.click("#routing .tab-step:last-child")
    assert tab.js("!el('domains').hidden")
    tab.click("#show_connection")
    tab.js("el('pages').scrollTop = 320")
    saved = tab.js("el('pages').scrollTop")
    assert saved > 0
    tab.click("#show_priority")
    assert tab.js("el('pages').scrollTop === 0")
    tab.click("#show_connection")
    assert tab.js("el('pages').scrollTop") == saved
    tab.click("[data-view=filters]")
    tab.click("[data-view=routing]")
    assert tab.js("el('pages').scrollTop") == saved
    tab.click("#show_priority")
    enter("rule_search", "literal")
    tab.click('[aria-controls="rule_search"]')
    assert tab.js("!el('rule_search').value && document.activeElement===el('rule_search')")
    tab.click("[data-view=records]")
    tab.call("Emulation.setEmulatedMedia", features=[{"name":"prefers-reduced-motion","value":"reduce"}])
    tab.click("[data-expand=hosts]")
    assert tab.js("getComputedStyle(el('text_dialog')).animationName === 'none'")
    tab.call("Emulation.setEmulatedMedia", features=[])
    enter("text_value", "Äİ.*\nline two\nlast .*")
    focus("text_value")
    press("f", 70, 2)
    assert tab.js("document.activeElement===el('text_find')")
    enter("text_find", ".*")
    for op,line in [("next",1), ("prev",3), ("next",1)]:
        tab.click("#text_" + op)
        assert tab.text("text_match") == f"第 {line} 行"
        assert tab.js("el('text_value').value.slice(el('text_value').selectionStart,el('text_value').selectionEnd)==='.*'")
    focus("text_find")
    for modifier, line in [(0,3), (0,1), (8,3)]:
        press("Enter", 13, modifier)
        assert tab.text("text_match") == f"第 {line} 行"
        assert tab.js("document.activeElement===el('text_find') && el('text_value').value.endsWith('last .*')")
    press("Escape", 27)
    assert tab.js("el('text_dialog').open && !el('text_find').value && !el('text_match').textContent")
    press("Escape", 27)
    tab.wait("!el('text_dialog').open")
    assert tab.js("!el('text_value').value && !el('edit_state').textContent")
    tab.click("#preview")
    tab.wait("!el('comparison').hidden && !el('workspace').inert")
    tab.click("#toggle_feedback")
    assert tab.js("el('feedback').hidden && el('toggle_feedback').getAttribute('aria-expanded')==='false'")
    tab.click("#toggle_feedback")
    assert tab.js("el('notice').checkVisibility() && el('comparison').checkVisibility()")
    tab.click("[data-view=history]")
    tab.click("#show_logging")
    assert tab.js("!el('log_actions').checkVisibility() && !el('hint').checkVisibility()")
    tab.click("#show_queries")
    assert tab.js("el('log_actions').checkVisibility()")
    for width,height in ((320,600),(667,340),(760,540),(761,540),(1020,710),(1280,800)):
        resize(width,height)
        assert tab.js("el('pages').clientHeight > 90 && document.documentElement.scrollHeight <= innerHeight"), (width,height)
        assert tab.js("el('save').getBoundingClientRect().bottom <= innerHeight && el('save').checkVisibility()")
        if width == 761:
            tab.click("#toggle_nav")  # Narrowest workspace with the full rail.
        issues = tab.js("""(() => {
            const issues = [];
            for (const item of tabs) {
                openView(item, false);
                const page = el(item.dataset.view);
                const selected = page.querySelector('[role=tab][aria-selected=true]');
                for (const button of selected ? page.querySelectorAll('[role=tab]') : [null]) {
                    if (button) button.click();
                    if ([document.documentElement, el('stage'), el('pages')].some(n => n.scrollWidth > n.clientWidth))
                        issues.push(button ? button.id : page.id);
                }
                if (selected) selected.click();
            }
            return issues;
        })()""")
        assert not issues, (width, height, issues)
    tab.click("#logout")
    assert tab.js("!scrollPositions.size && el('feedback').hidden && el('toggle_feedback').hidden")
    login(tab,editor)
    tab.click("#go_routing")
    tab.click("#show_connection")
    assert tab.js("el('pages').scrollTop === 0")
    tab.click("#logout")
    print("PASS compact rail, tab overflow and keyboard, scroll memory, search, feedback and lock")


def exercise(tab, tmp):
    overview_cache(tab, tmp / "summary")
    policy = tmp / "source.json"
    original = (ROOT / "examples/policy.json").read_bytes()
    policy.write_bytes(original)
    log = tmp / "example.log"
    log.write_bytes(b'2026-01-01T01:02:03\tINFO\tdispatch.r0\tkbox_query\t'
                    b'{"uqid":1,"qname":"query.private.example","qtype":1,"rcode":3}\n')
    with log.open("ab") as stream:
        stream.write(b'T\tWARN\tseq\tupstream error\t{"upstream":"kbox_node_remote-2-0011223344556677-1","error":"secret.detail"}\n')
        for phase, elapsed in [("begin","1ms"),("end","4ms")]:
            row = dict(uqid=7,qname="example.test.",qtype=1,elapsed=elapsed)
            if phase == "end":
                row["rcode"] = 0
            stream.write((f"T\tINFO\tseq\tkbox_{phase}_local-1-0123456789abcdef\t"+json.dumps(row)+"\n").encode())
    editor = Editor(policy, BIN, tmp / "drafts", log)
    server, peer = Server(editor), Server(None)
    server.RequestHandlerClass, peer.RequestHandlerClass = Observed, Peer
    server.events, peer.events = [], []
    with serving(server) as origin, serving(peer) as peer_url:
        tab.go(origin + "/")
        check_workspace(tab, editor)
        reference = check_languages(tab, editor, tmp)
        login(tab, editor)
        check_editors(tab, editor)
        check_sets(tab, tmp, editor)
        check_import(tab, tmp, editor)
        check_csp(tab, peer, peer_url)
        check_lock(tab, server, origin, peer_url)
        check_origins(tab, server, origin, peer_url)
    assert policy.read_bytes() == original

    # Run the same real browser flow against the isolated, single-file Rust CLI.
    from native_console import Fixture
    live_lookup(tab, tmp / "live")
    root = tmp / "native"
    root.mkdir(mode=0o700)
    native = Fixture(root)
    native.log.write_bytes(log.read_bytes())
    peer = Server(None)
    peer.RequestHandlerClass, peer.events = Peer, []
    with native.running("--web-log", native.log), serving(peer) as peer_url:
        tab.go(native.origin + "/")
        check_workspace(tab, native)
        assert check_languages(tab, native, root) == reference
        login(tab, native)
        check_editors(tab, native)
        check_sets(tab, root, native)
        check_import(tab, root, native)
        check_csp(tab, peer, peer_url)
        check_lock(tab, native, native.origin, peer_url)
        check_origins(tab, native, native.origin, peer_url)
        tab.go(native.origin + "/")
        login(tab, native)
        tab.click("[data-view=routing]")
        tab.click("#show_connection")
        tab.fill("listen_port", "21553")
        tab.fill("remote_server_name", "new.remote.example")
        tab.fill("local_server_name", "192.0.2.10")
        tab.click("#lanProxy")
        tab.fill("address", "10.1.2.3:1080")
        rules = "remote full:keep.example.cn\nremote regexp:^api\\d+\\.test$\nlocal domain:foo.test:@tag\nlocal domain:cn"
        rules += "\ngray keyword:video\nfallback full:stream.example"
        tab.fill("fallback", "fallback")
        tab.click("#show_domains")
        tab.click("#fallback_settings summary")
        assert tab.js("document.getElementById('fallback_always_standby').checked")
        tab.click("#fallback_always_standby")
        tab.click("#fallback_require_all")
        tab.fill("fallback_threshold_ms", "250")
        tab.fill("local_doh_path", "/group/one")
        tab.fill("local_ips", "192.0.2.0/24")
        tab.fill("ordered_rules", rules)
        tab.click("#remote_secondary_enabled")
        tab.fill("remote_secondary_server_name", "other.example")
        tab.fill("remote_secondary_dial_ip", "198.51.100.21")
        tab.fill("remote_secondary_port", "443")
        tab.fill("remote_secondary_doh_path", "/group/two")
        tab.fill("remote_secondary_idle_timeout","48")
        tab.click("#remote_enable_pipeline")
        tab.fill("remote_idle_timeout","11")
        tab.click("#show_route_test")
        tab.click("[data-view=history]")
        tab.click("#show_logging")
        assert tab.js("el('querylog').checkVisibility()")
        tab.click("#querylog")
        tab.click("#cache_log")
        tab.click("#upstream_log")
        tab.click("[data-view=resolution]")
        tab.fill("cache_entries","256")
        tab.fill("local_cache_entries","0")
        tab.fill("fallback_cache_entries","512")
        tab.click("#suppress_upstream_aaaa")
        tab.click("[data-view=routing]")
        tab.fill("test_name", "stream.example")
        tab.click("#explain")
        tab.wait("!document.getElementById('workspace').inert")
        route = tab.text("test_result")
        for value in ("將記錄快取判定", "轉送統計 remote-2-", "計時回退", "第 6 行", "250 ms", "本地失敗或超過門檻", "SOCKS5", "DoH", "DoT"):
            assert value in route, route
        assert "stream.example" not in route and "group/two" not in route
        assert all(v in route for v in ("DoT 查詢管線","閒置 11 秒","閒置 48 秒")), route
        assert native.revision == 1
        tab.click("#explain_active")
        tab.wait("!document.getElementById('workspace').inert")
        assert "運行中策略" in tab.text("active_result") and "第 6 行" not in tab.text("active_result")
        assert tab.text("test_result") == route
        assert not tab.js("el('active_result').querySelectorAll('button').length")
        tab.fill("test_qtype","AAAA")
        tab.click("#explain")
        tab.wait("!document.getElementById('workspace').inert")
        assert "空答案" in tab.text("test_result") and "停止向上游查詢 AAAA" in tab.text("test_result")
        tab.fill("test_qtype","A")
        assert "計時回退快取筆數 · 512" in route
        # The draft overrides 256 global entries, while the startup policy has no cache.
        case = "stream.example A fallback 6 via=mixed transport=dot+doh ddns=off"
        tab.fill("route_cases", case + " cache=off")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "通過 0 / 1" in tab.text("batch_result")
        assert "快取預期 off，設定為 eligible" in tab.text("batch_result"), tab.text("batch_result")
        tab.fill("route_cases", case + " cache=eligible entries=512 cache_source=route")
        for button in ("verify_routes","verify_active"):
            tab.click("#" + button)
            tab.wait("!document.getElementById('workspace').inert")
        assert "通過 1 / 1" in tab.text("batch_result")
        assert "通過 0 / 1" in tab.text("batch_active")
        assert "快取預期 eligible，設定為 off" in tab.text("batch_active"), tab.text("batch_active")
        assert not tab.js("el('batch_active').querySelectorAll('button').length")
        tab.click("#preview")
        tab.wait("document.getElementById('notice').textContent.includes('優先規則')")
        assert "境外第二上游" in tab.text("notice")
        assert "計時回退快取筆數" in tab.text("notice")
        assert "回退門檻" in tab.text("notice") and "DoH 路徑" in tab.text("notice")
        tab.click("#save")
        tab.wait("document.getElementById('notice').textContent.includes('未套用')")
        tab.click("#logout")
        assert not tab.text("batch_active") and not tab.text("batch_result")
        assert tab.js("""!el('remote_enable_pipeline').checked && !el('remote_idle_timeout').value &&
            !el('remote_secondary_idle_timeout').value && !document.querySelector('[data-explicit-off]')""")
        assert not tab.js("document.getElementById('route_cases').value")
        login(tab, native)
        assert tab.js("document.getElementById('remote_server_name').value") == "new.remote.example"
        assert tab.js("document.getElementById('listen_port').value") == "21553"
        assert tab.js("document.getElementById('local_server_name').value") == "192.0.2.10"
        assert tab.js("document.getElementById('lanProxy').checked")
        assert tab.js("document.getElementById('ordered_rules').value") == rules
        assert tab.js("document.getElementById('fallback').value") == "fallback"
        assert tab.js("document.getElementById('fallback_threshold_ms').value") == "250"
        assert tab.js("el('local_cache_entries').value==='0' && el('fallback_cache_entries').value==='512'")
        tab.fill("fallback_cache_entries","")
        assert tab.js("settings().resolution.fallback_cache_entries===null")
        assert tab.js("document.getElementById('fallback_require_all').checked")
        assert tab.js("document.getElementById('suppress_upstream_aaaa').checked")
        tab.click("[data-view=resolution]")
        tab.click("#suppress_upstream_aaaa")
        tab.click("[data-view=routing]")
        assert not tab.js("document.getElementById('fallback_always_standby').checked")
        assert tab.js("document.getElementById('local_doh_path').value") == "/group/one"
        assert tab.js("document.getElementById('remote_secondary_doh_path').value") == "/group/two"
        assert tab.js("el('remote_enable_pipeline').checked && el('remote_idle_timeout').value==='11'")
        assert tab.js("el('remote_secondary_idle_timeout').value==='48'")
        tab.click("#remote_enable_pipeline")
        tab.fill("remote_idle_timeout","")
        assert tab.js("settings().remote.enable_pipeline===null && settings().remote.idle_timeout===null")
        assert tab.js("document.getElementById('remote_path_field').hidden")
        assert tab.js("document.getElementById('local_ips').value") == "192.0.2.0/24"
        assert tab.js("document.getElementById('remote_secondary_enabled').checked")
        assert tab.js("document.getElementById('remote_secondary_dial_ip').value") == "198.51.100.21"
        assert tab.js("document.getElementById('address').value") == "10.1.2.3:1080"
        tab.click("[data-view=routing]")
        tab.click("#proxy")
        assert tab.js("document.getElementById('lanProxy').disabled && !document.getElementById('lanProxy').checked")
        assert tab.text("endpoint") == "127.0.0.1:15353"
        tab.click("[data-view=runtime]")
        tab.wait("document.getElementById('process_status').textContent.includes('21553')")
        assert all(str(x) in tab.text("process_status") for x in (15353, native.pid, "尚未套用"))
        tab.click("[data-view=routing]")
        assert native.revision == 2 and native.source.read_bytes() == original
        tab.click("#show_groups")
        tab.click("#add_group")
        def group_field(key, value, index=0):
            tab.js(f"""(() => {{
              const field=document.querySelectorAll('#group_list [data-field="{key}"]')[{index}];
              field.value={json.dumps(value)};
              field.dispatchEvent(new Event('input',{{bubbles:true}}));
              field.dispatchEvent(new Event('change',{{bubbles:true}}));
            }})()""")
        group_field("name", "media")
        group_field("threshold_ms", "280")
        group_field("server_name", "first.test")
        group_field("dial_ip", "192.0.2.31")
        tab.click('[data-action="append"]')
        group_field("server_name", "second.test", 1)
        group_field("transport", "dot", 1)
        group_field("port", "853", 1)
        group_field("idle_timeout","12",1)
        tab.js("""(() => {
            const f = el('group_list').querySelectorAll('[data-field=enable_pipeline]')[1];
            if (f.labels.length!==1 || f.getAttribute('aria-describedby')!=='group_connection_hint') throw Error();
            f.click();
        })()""")
        group_field("dial_ip", "192.0.2.32", 1)
        tab.click('[data-field="custom_retries"]')
        tab.click('[data-field="SERVFAIL"]')
        tab.click('[data-field="REFUSED"]')
        assert tab.js("settings().upstream_groups[0].retry_rcodes.length===0")
        tab.click('[data-field="NXDOMAIN"]')
        tab.click('[data-action="down"]')
        tab.fill("fallback", "group:media")
        tab.fill("ordered_rules", "group:media domain:group.test\n" + rules)
        tab.fill("test_name", "play.group.test")
        tab.click("#explain")
        tab.wait("!document.getElementById('workspace').inert")
        assert all(k in tab.text("test_result") for k in ["group:media", "第 2 批", "280", "DoT", "DoH"]), tab.text("test_result")
        assert "DoT 查詢管線" in tab.text("test_result") and "閒置 12 秒" in tab.text("test_result")
        assert "全域快取筆數 · 256" in tab.text("test_result")
        group_field("cache_entries","0")
        assert not tab.text("test_result")
        tab.fill("route_cases","play.group.test A group:media entries=128")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "快取筆數預期 128，設定為 0" in tab.text("batch_result"),tab.text("batch_result")
        group_field("cache_entries","128")
        assert not tab.text("batch_result")
        group_field("cache_ttl_max","5")
        group_field("response_ttl_max","2")
        tab.fill("route_cases","play.group.test A group:media entries=128 cache_ttl=5s ttl=2s")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "通過 1 / 1" in tab.text("batch_result")
        tab.fill("outcomes","NXDOMAIN\nREFUSED")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert "群組快取筆數 · 128" in tab.text("test_result")
        assert "群組寫入 TTL 上限（秒） · 5" in tab.text("test_result")
        assert "NOERROR 快取寫入上限 ≤ 5 s" in tab.text("test_result")
        assert "適用的回覆 TTL 上限 ≤ 2 s" in tab.text("test_result")
        group_field("response_ttl_max","3")
        assert not tab.text("test_result") and not tab.text("batch_result")
        group_field("response_ttl_max","2")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert "NXDOMAIN → 轉往下一批" in tab.text("test_result"), tab.text("test_result")
        tab.click('[data-field="NXDOMAIN"]')
        assert not tab.text("test_result")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert "備援回覆碼未啟用" in tab.text("test_result")
        assert "NXDOMAIN → 保留負面回答" in tab.text("test_result")
        tab.fill("test_qtype","A")
        tab.fill("outcomes","NODATA\nNODATA")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert tab.text("test_result").count("NODATA → 保留負面回答") == 2
        tab.fill("test_qtype","HTTPS")
        tab.click('[data-field="nodata_HTTPS"]')
        assert not tab.text("test_result")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert "缺少 HTTPS 時啟動下一批" in text and "NODATA → 轉往下一批" in text,text
        tab.fill("route_cases","play.group.test HTTPS group:media nodata_retry=off")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "缺少所求類型時備援預期 off，設定為 on" in tab.text("batch_result")
        tab.fill("test_qtype","A")
        tab.click('[data-field="retry_empty_address"]')
        assert not tab.text("test_result")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert "缺少所求位址時啟動下一批" in text and "NODATA → 轉往下一批" in text
        assert text.count("NODATA → 保留負面回答") == 1
        group_field("retry_address_type","AAAA")
        assert not tab.text("test_result")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert "空位址備援類型 · AAAA" in text and "本次查詢不在空位址備援範圍內" in text,text
        assert text.count("NODATA → 保留負面回答")==2 and "NODATA → 轉往下一批" not in text
        tab.fill("route_cases","play.group.test A group:media nodata_retry=off\nplay.group.test AAAA group:media nodata_retry=on")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "通過 2 / 2" in tab.text("batch_result"),tab.text("batch_result")
        group_field("retry_address_type","A")
        assert not tab.text("batch_result")
        tab.click('[data-field="always_standby"]')
        assert not tab.text("test_result") and not tab.text("batch_result")
        tab.fill("route_cases","play.group.test A group:media standby=ondemand threshold=500ms")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "待命模式預期 ondemand，設定為 always" in tab.text("batch_result")
        assert "回退門檻預期 500ms，設定為 280ms" in tab.text("batch_result")
        tab.fill("route_cases","play.group.test A group:media standby=always threshold=280ms")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "通過 1 / 1" in tab.text("batch_result")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert "同步待命" in text and "前一批失敗或超過門檻" not in text and "捨棄本批回答" in text,text
        tab.click('[data-field="limit_answers"]')
        assert not tab.text("test_result")
        group_field("answer_allow_ips","192.0.2.0/24\n2001:db8::/48")
        tab.fill("outcomes","IP=192.0.2.10,198.51.100.7\nIP=192.0.2.11")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert "群組允許範圍外 1 / 2" in text and "群組允許範圍外 0 / 1" in text and "本批回覆遭拒" in text,text
        group_field("answer_allow_ips","192.0.2.0/24\n2001:db8::/32")
        assert not tab.text("test_result")
        tab.click('[data-field="deny_answers"]')
        group_field("answer_deny_ips","192.0.2.10\n2001:db8:1::/48")
        tab.fill("outcomes","IP=192.0.2.10,192.0.2.12\nIP=192.0.2.11")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        text = tab.text("test_result")
        assert "群組拒絕清單命中 1 / 2" in text and "群組拒絕清單命中 0 / 1" in text and "本批回覆遭拒" in text,text
        tab.click('[data-field="deny_cnames"]')
        group_field("answer_deny_cnames","bad.test")
        tab.fill("outcomes","")
        tab.fill("cname_targets","safe.test sub.bad.test")
        tab.click("#explain")
        tab.wait("!el('workspace').inert")
        assert "捨棄首批回答，下一批結果未知" in tab.text("test_result"),tab.text("test_result")
        tab.fill("cname_targets","")
        tab.fill("route_cases","play.group.test A group:media group_ips=allow group_cname=off")
        tab.click("#verify_routes")
        tab.wait("!el('workspace').inert")
        assert "群組 IP 清單預期 allow，設定為 both" in tab.text("batch_result")
        assert "群組 CNAME 清單預期 off，設定為 deny" in tab.text("batch_result")
        group_field("answer_deny_ips","192.0.2.7")
        assert not tab.text("test_result") and not tab.text("batch_result")
        tab.click('[data-field="NXDOMAIN"]')
        tab.fill("outcomes","")
        group_field("path", "direct")
        group_field("transport","doq")
        group_field("transport", "doh3", 1)
        group_field("doh_path", "/backup/h3", 1)
        group_field("idle_timeout","3600",1)
        assert tab.js("!('enable_pipeline' in settings().upstream_groups[0].upstreams[0])")
        assert tab.js("""[...el('group_list').querySelectorAll('[data-field=transport]')].every(
            node => node.getAttribute('aria-describedby') === 'group_udp_hint')""")
        tab.click("#explain")
        tab.wait("!document.getElementById('workspace').inert")
        assert "DoQ" in tab.text("test_result") and "DoH3" in tab.text("test_result")
        tab.click("#save")
        tab.wait("!document.getElementById('workspace').inert")
        assert native.revision == 3 and "上游群組" in tab.text("notice")
        tab.click("#logout")
        assert not tab.js("document.getElementById('group_list').children.length")
        login(tab, native)
        assert tab.js("document.getElementById('fallback').value") == "group:media"
        assert native.policy["upstream_groups"][0]["upstreams"][0]["transport"] == "doq"
        assert native.policy["upstream_groups"][0]["retry_rcodes"] == ["NXDOMAIN"]
        assert native.policy["upstream_groups"][0]["answer_deny_cnames"] == ["bad.test"]
        assert tab.js("settings().upstream_groups[0].answer_deny_cnames[0]==='bad.test'")
        assert native.policy["resolution"]["local_cache_entries"] == 0
        assert "fallback_cache_entries" not in native.policy["resolution"]
        assert native.policy["upstream_groups"][0]["cache_entries"] == 128
        assert tab.js("settings().upstream_groups[0].cache_entries===128")
        assert native.policy["upstream_groups"][0]["cache_ttl_max"] == 5
        assert native.policy["upstream_groups"][0]["response_ttl_max"] == 2
        assert tab.js("settings().upstream_groups[0].cache_ttl_max===5 && settings().upstream_groups[0].response_ttl_max===2")
        assert native.policy["upstream_groups"][0]["retry_empty_address"] is True
        assert native.policy["upstream_groups"][0]["retry_address_type"] == "A"
        assert tab.js("settings().upstream_groups[0].retry_address_type==='A'")
        assert native.policy["upstream_groups"][0]["retry_nodata_types"] == ["HTTPS"]
        assert tab.js("settings().upstream_groups[0].retry_nodata_types.join()==='HTTPS'")
        assert native.policy["upstream_groups"][0]["always_standby"] is True
        assert tab.js("settings().upstream_groups[0].always_standby===true")
        assert native.policy["upstream_groups"][0]["answer_deny_ips"] == ["192.0.2.7"]
        assert tab.js("settings().upstream_groups[0].answer_deny_ips.join()==='192.0.2.7'")
        assert native.policy["upstream_groups"][0]["answer_allow_ips"] == ["192.0.2.0/24","2001:db8::/32"]
        assert tab.js("settings().upstream_groups[0].answer_allow_ips.join()==='192.0.2.0/24,2001:db8::/32'")
        assert tab.js("settings().upstream_groups[0].retry_empty_address===true")
        assert tab.js("settings().upstream_groups[0].retry_rcodes.join() === 'NXDOMAIN'")
        backup = native.policy["upstream_groups"][0]["upstreams"][1]
        assert backup["transport"] == "doh3" and backup["doh_path"] == "/backup/h3"
        assert backup["idle_timeout"] == 3600 and native.policy["upstream_groups"][0]["upstreams"][0]["idle_timeout"] == 12
        assert "enable_pipeline" not in native.policy["remote"] and "idle_timeout" not in native.policy["remote"]
        assert tab.js("""el('group_list').querySelectorAll('[data-field=doh_path]')[1].value""") == "/backup/h3"
        tab.click('[data-action="delete"]')
        tab.click("#save")
        tab.wait("!document.getElementById('workspace').inert")
        assert native.revision == 3 and native.source.read_bytes() == original
        tab.click("#logout")
        print("PASS embedded console matches Python fingerprints, isolated settings save and unlock")
        # Reverse a previously saved update using only the two retained files.
        login(tab, native)
        tab.click("[data-view=routing]")
        tab.click("#show_set_import")
        tab.fill("set_target","group:media")
        saved = native.policy["ordered_rules"]
        old, new = b"group.test\r\n", b"changed.test\nfull:play.test:@cn"
        for revision, previous, incoming in [(4,old,new),(5,new,old)]:
            tab.fill("set_mode","update")
            tab.js("document.getElementById('set_mode').dispatchEvent(new Event('change'))")
            doc = tab.call("DOM.getDocument", depth=0)["root"]["nodeId"]
            for key, content in [("set_previous",previous),("set",incoming)]:
                path = root / (key+".txt")
                path.write_bytes(content)
                tab.fill(key+"_hash",hashlib.sha256(content).hexdigest())
                elem = tab.call("DOM.querySelector",nodeId=doc,selector="#"+key+"_file")["nodeId"]
                tab.call("DOM.setFileInputFiles",nodeId=elem,files=[str(path)])
            tab.wait("!document.getElementById('workspace').inert")
            assert tab.js("!!pendingSet"), tab.text("set_status")
            tab.click("#set_apply")
            assert tab.js("!!lastSet")
            tab.click("#save")
            tab.wait("!document.getElementById('workspace').inert")
            assert native.revision == revision and tab.js("!lastSet && !pendingSet")
            expected = ["group:media domain:changed.test","group:media full:play.test:@cn"] + saved[1:]
            assert native.policy["ordered_rules"] == (saved if revision==5 else expected)
            assert native.source.read_bytes()==original
        tab.click("#logout")
        print("PASS saved group list update and reverse update preserve surrounding rules")
        login(tab,native)
        tab.click("[data-view=runtime]")
        tab.click("#show_changes")
        tab.click("#saved_drafts summary")
        assert tab.js("el('draft_list').checkVisibility()")
        tab.click("#draft_list")
        tab.wait("!document.getElementById('workspace').inert")
        assert "5 份草稿" in tab.text("draft_result")
        old, = [p for p in native.workspace.glob("draft-*")
                if json.loads((p/"policy.json").read_text())["listen_port"]==15353]
        tab.fill("draft_id",old.name)
        tab.fill("ordered_rules","remote full:unsaved.test")
        tab.click("#draft_compare")
        tab.wait("!document.getElementById('workspace').inert")
        # Missing the fallback rules makes this form invalid. Even invalid
        # unsaved edits must survive, as must valid unsaved additions.
        assert not tab.js("!!reviewed") and tab.js("document.getElementById('ordered_rules').value")=="remote full:unsaved.test"
        tab.fill("ordered_rules","remote full:unsaved.test\n"+"\n".join(saved))
        tab.click("#draft_compare")
        tab.wait("!document.getElementById('workspace').inert")
        assert "儲存或捨棄" in tab.text("draft_result"),tab.text("draft_result")
        assert not tab.js("!!reviewed")
        tab.click("#reset")
        tab.click("#draft_compare")
        tab.wait("!document.getElementById('workspace').inert")
        assert "優先規則" in tab.text("draft_result"),tab.text("draft_result")
        assert tab.js("!!reviewed") and native.revision==5
        tab.click("#draft_copy")
        tab.wait("!document.getElementById('workspace').inert")
        assert "未套用" in tab.text("draft_result") and native.revision==6
        assert native.policy["listen_port"]==15353 and native.source.read_bytes()==original
        assert native.policy.get("ordered_rules",[])==[]
        tab.click("#logout")
        assert not tab.text("draft_id") and not tab.text("draft_result") and not tab.js("!!reviewed")
        print("PASS draft review guards unsaved edits, restores a new copy and clears on lock")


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
