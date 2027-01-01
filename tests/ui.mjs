// Run the actual page handlers against the isolated HTTP server. Minimal DOM
// substitutes exercise page state, not layout, browser CORS or CSP enforcement.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";
import {createHash, webcrypto} from "node:crypto";

const {origin, token} = JSON.parse(readFileSync(0, "utf8"));
assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const html = await (await fetch(origin + "/")).text();
const translations = await (await fetch(origin + "/i18n.js")).text();
const script = await (await fetch(origin + "/app.js")).text();
const element = () => ({
  value: "", children: [], dataset: {}, focus() {}, getAttribute(key) { return this[key]; }, classList: {toggle() {}},
  closest() { return null; }, close() {}, removeAttribute(key) { delete this[key]; },
  append(node) { this.children.push(node); },
  replaceChildren() { this.children = []; },
  setAttribute(key, value) { this[key] = value; }
});
const ids = new Map(Array.from(html.matchAll(/\bid="([^"]+)"/g), m => [m[1], {...element(), id:m[1]}]));
function get(id) { assert(ids.has(id), id); return ids.get(id); }
const typeBoxes = Array.from(html.matchAll(/<input id="(bypass_[A-Z]+)" [^>]*value="([A-Z]+)"/g),
  ([,id,value]) => Object.assign(get(id), {type:"checkbox",value,checked:false}));
assert.deepEqual(typeBoxes.map(box => box.value), ["A","AAAA","CNAME","MX","TXT","SRV","SVCB","HTTPS","NS","SOA"]);
get("cache_bypass_types").elements = typeBoxes;
const tabs = Array.from(html.matchAll(/data-view="([^"]+)"/g), m => ({...element(), dataset:{view:m[1]}}));
const show = id => {
  tabs.find(tab => tab.dataset.view === id).onclick();
  assert.equal(get(id).hidden, false);
};
const current = async () => {
  const response = await fetch(origin + "/api/state", {
    method: "POST", headers: {Origin:origin, Authorization:"Bearer " + token, "Content-Type":"application/json"}, body:"{}"
  });
  assert.equal(response.status, 200);
  return (await response.json()).settings;
};
const document = {
  documentElement: {dataset:{}}, createTreeWalker: () => ({nextNode: () => false}),
  getElementById:get, createElement:element,
  querySelectorAll(selector) {
    if (["[placeholder],[aria-label]", ".subnav", "#pages textarea", "[data-expand]", ".clear-find"].includes(selector)) return [];
    if (selector === "#pages input,#pages textarea,#pages select")
      return ["enabled", "rules", "hosts", "address", "fallback"].map(get).concat(typeBoxes);
    if (selector === "nav button") return tabs;
    if (selector === "section") return tabs.map(t => get(t.dataset.view));
    if (selector === "input,textarea") return Array.from(html.matchAll(/<(?:input|textarea) [^>]+>/g), ([tag]) => {
      const field = get(tag.match(/id="([^"]+)"/)[1]);
      field.type = tag.includes('type="checkbox"') ? "checkbox" : "text";
      return field;
    });
    if (selector === "select") return [get("response"), get("fallback")];
    if (selector === "details") return [get("comparison")];
    assert.fail("Unexpected selector " + selector);
  }
};
const context = {
  document, NodeFilter:{SHOW_TEXT:4}, TextDecoder, crypto:webcrypto,
  window: {matchMedia: () => ({matches:false,addEventListener() {}}), addEventListener(name, handler) { this[name] = handler; }},
  fetch(path, opts) {
    assert.match(path, /^\/api\/[a-z]+$/);
    opts.headers.Origin = origin;
    return fetch(origin + path, opts);
  }
};
vm.runInNewContext(translations + "\n" + script, context);
const login = async value => {
  get("secret").value = value;
  await get("login").onsubmit({preventDefault() {}});
  assert.equal(get("secret").value, "");
};
await login("wrong");
assert(get("error").textContent);
await login(token);
assert.equal(get("workspace").hidden, false);
assert.equal(get("overview").hidden, false);
assert.equal(get("metrics_panel").hidden, true);
assert.equal(get("edit_state").textContent, "");
await get("preview").onclick();
assert.match(get("notice").textContent, /離線檢查通過，未儲存.*「初始策略」相比沒有差異/);
assert.equal(get("comparison").hidden, false);
assert.match(get("hashes").textContent, /SHA-256.*[a-f0-9]{12} → [a-f0-9]{12}/);
const digest = id => get(id).textContent.match(/[a-f0-9]{64}$/)[0];
assert.equal(digest("before"), digest("after"));
get("enabled").checked = true;
get("workspace").oninput({target:get("enabled")});
assert.equal(get("comparison").hidden, true);
const upload = async (file, input = "file") => {
  get(input).files = [file];
  await get(input).onchange();
  assert.equal(get("workspace").inert, false);
};
const importStatus = () => get("importStatus").textContent;
const file = new Blob(["||ads.example^\n@@||ok.ads.example^"]);
await upload(file);
assert.match(importStatus(), /未驗證，未提供預期/);
const original = get("rules").value;
assert.equal(original, "! source - unverified\n" + await file.text() + "\n! end -");
await get("preview").onclick();
assert.match(importStatus(), /未驗證，未提供預期/);
assert.match(get("notice").textContent, /封鎖 1，例外 1.*過濾開關、過濾規則 \+4\/−0/);

// Use Node's independent raw byte digest, including the BOM and CRLF.
const raw = "\uFEFF||ads.example^\r\n@@||ok.ads.example^";
const sha256 = data => createHash("sha256").update(data).digest("hex");
const hash = sha256(raw);
const source = "ads-snapshot_1", verified = new Blob([raw]);
const rejected = async (blob, pattern) => {
  await upload(blob);
  assert.match(importStatus(), pattern);
  assert.match(get("notice").textContent, /草稿未變更/);
  assert.equal(get("rules").value, original);
};
for (const [id, expected, error] of [
  ["../private", hash, /來源代號/], ["bad\nname", hash, /來源代號/],
  [source, hash.slice(1), /格式錯誤/], ["", hash + "a", /格式錯誤/],
  [source, "z".repeat(64), /格式錯誤/], ["", "  ", /格式錯誤/],
  [source, "a".repeat(64), /不符/], ["", sha256(await file.text()), /不符/],
  [source, sha256(raw.slice(1)), /不符/], [source, sha256(raw.replace("\r\n", "\n")), /不符/]
]) {
  get("sourceId").value = id;
  get("expectedHash").value = expected;
  await rejected(verified, error);
}
get("expectedHash").value = hash;
context.crypto = undefined;
await rejected(verified, /無法核對/);
context.crypto = webcrypto;
const broken = Buffer.from([0xff]);
get("expectedHash").value = sha256(broken);
await rejected(new Blob([broken]), /UTF-8/);
get("expectedHash").value = "";
await rejected(new Blob([]), /位元組/);
const tooLarge = new Blob(["!" + "清".repeat(1_000_000)]);
assert.equal(tooLarge.size, 3_000_001);
let read = false;
tooLarge.arrayBuffer = () => { read = true; throw Error("must reject before reading"); };
await rejected(tooLarge, /位元組/);
assert.equal(read, false);
assert(!("filter" in await current()), "import must not write server-side policy");
get("sourceId").value = "";
for (const size of [2_999_999, 3_000_000]) {
  // Includes UTF-8 multibyte text so a character count cannot substitute for bytes.
  const input = "!" + "清".repeat(999_999) + "x".repeat(size - 2_999_998);
  const blob = new Blob([input]);
  assert.equal(blob.size, size);
  get("rules").value = "";
  get("expectedHash").value = sha256(input);
  await upload(blob);
  assert.match(importStatus(), /SHA-256 相符，來源真偽未驗證/);
  assert(get("rules").value.includes(input));
}
get("rules").value = "";
get("sourceId").value = source;
get("expectedHash").value = hash.toUpperCase();
await upload(verified);
assert.match(importStatus(), /SHA-256 相符，來源真偽未驗證/);
const annotated = ["! source " + source + " sha256 " + hash, "||ads.example^", "@@||ok.ads.example^", "! end " + source];
assert.deepEqual(get("rules").value.split("\n"), annotated);

// Replacing a named source preserves surrounding text, including a similar
// ID and anonymous imports. Neither path may inject a second pair of markers.
const prefix = original + "\n\nmanual.example\n! source " + source + "a unverified\nother.example\n! end " + source + "a\n";
const suffix = "\n\n@@||keep.example^\n";
const oldBlock = "! source " + source + " unverified\nold.example\n! end " + source;
const priorRules = prefix + oldBlock + suffix;
const updated = prefix + annotated.join("\n") + suffix;
const rules = get("rules");
const refuseUpdate = async (before, id, content, expected, error, input = "updateFile") => {
  rules.value = before;
  get("sourceId").value = id;
  get("expectedHash").value = expected;
  await upload(new Blob([content]), input);
  assert.match(importStatus(), error);
  assert.equal(rules.value, before);
  assert.match(get("notice").textContent, /草稿未變更/);
};
await refuseUpdate(priorRules, "", raw, hash, /填入/);
await refuseUpdate(priorRules, source.toUpperCase(), raw, hash, /找不到/);
await refuseUpdate(priorRules, source, raw, hash, /已存在/, "file");
await refuseUpdate(priorRules, source, raw, "b".repeat(64), /不符/);
await refuseUpdate(priorRules, source, raw, "bad", /格式錯誤/);
await refuseUpdate(updated, source, raw, "", /提供新檔/);
await refuseUpdate(priorRules, source, "! Title\n[Adblock Plus 2.0]\n # comment\n", "", /沒有規則/);
for (const input of ["file", "updateFile"]) {
  await refuseUpdate(priorRules, source, "x.example\r\n ! end " + source, "", /保留/, input);
  await refuseUpdate(priorRules, source, "! source fake unverified\nx.example\n! end fake", "", /保留/, input);
}
for (const bad of [
  oldBlock + "\n" + oldBlock, oldBlock + "\n! end extra", oldBlock + "\n! source open unverified",
  "! source outer unverified\n" + oldBlock + "\n! end outer", oldBlock.replace("unverified", "sha256 broken"),
  oldBlock.replace("! end", "! end wrong"), oldBlock.split("\n").slice(0, 2).join("\n")
]) await refuseUpdate(bad, source, raw, hash, /註解不完整或重複/);
rules.value = priorRules;
get("expectedHash").value = "";
await upload(file, "updateFile");
assert.match(importStatus(), /未驗證，未提供/);
assert.equal(rules.value, priorRules.replace("old.example", await file.text()));
get("expectedHash").value = hash;
await upload(verified, "updateFile");
assert.equal(rules.value, updated);
assert.match(get("notice").textContent, /已更新/);
assert(get("comparison").hidden);
await get("preview").onclick();
assert.match(get("notice").textContent, /離線檢查通過，未儲存/);
assert(!("filter" in await current()));
const undo = get("undoImport");
assert.equal(undo.hidden, false);
get("response").value = "refused";
await upload(file, "updateFile"); // failed digest must leave the last undo usable
assert.match(importStatus(), /不符/);
undo.onclick();
assert.equal(rules.value, priorRules.replace("old.example", await file.text()));
assert.equal(get("response").value, "refused");
assert(undo.hidden && get("comparison").hidden);
assert.equal(importStatus(), "");
undo.onclick();
assert.equal(rules.value, priorRules.replace("old.example", await file.text()));
await upload(verified, "updateFile");
assert.equal(rules.value, updated);
await get("preview").onclick();
assert(!get("comparison").hidden);
undo.onclick();
assert(get("comparison").hidden);
assert.match(get("notice").textContent, /已復原/);

// Drop stale snapshots on input, even if the field is edited back. Also
// guard against a changed value that did not dispatch an input event.
for (const sendInput of [false, true]) {
  rules.value = priorRules;
  await upload(verified, "updateFile");
  assert(!undo.hidden);
  rules.value += "\nmanual-change.example";
  if (sendInput) {
    rules.oninput();
    assert(undo.hidden);
    assert.equal(importStatus(), "");
  }
  undo.onclick();
  assert(undo.hidden && rules.value.endsWith("manual-change.example"));
  if (!sendInput) assert.match(get("notice").textContent, /無法復原/);
  await upload(verified, "updateFile"); // identical block, preserve the edit without adding an undo
  assert(undo.hidden && rules.value.endsWith("manual-change.example"));
  assert.match(get("notice").textContent, /來源內容相同/);
}
get("reset").onclick();
await upload(file);
assert(!undo.hidden);
get("reset").onclick();
assert(undo.hidden && !rules.value);
get("enabled").checked = true;
await upload(new Blob(["||broken.example"]));
await get("save").onclick();
assert.match(get("notice").textContent, /過濾規則/);
assert(!undo.hidden);
undo.onclick();
assert.equal(rules.value, "");
assert.equal(get("count").textContent, "0 個非空白行");
get("sourceId").value = source;
get("expectedHash").value = hash;
await upload(verified);
assert(!undo.hidden);
await get("preview").onclick();
assert.match(get("notice").textContent, /封鎖 1，例外 1.*過濾規則 \+4\/−0/);
assert(!get("notice").textContent.includes(source));
assert.doesNotMatch(get("notice").textContent, /example/);
assert.notEqual(digest("before"), digest("after"));
assert.match(get("after").textContent, /預覽草稿/);
show("routing");
get("proxy").checked = true;
get("proxy").onchange();
assert.equal(get("lanProxy").checked, false);
get("lanProxy").checked = true;
get("address").value = "10.1.2.3:1080";
await get("preview").onclick();
assert.match(get("notice").textContent, /離線檢查通過/);
get("proxy").checked = false;
get("proxy").onchange();
assert(!get("lanProxy").checked && get("lanProxy").disabled);
get("proxy").checked = true;
get("proxy").onchange();
get("address").value = "127.0.0.1:17890";
await get("save").onclick();
assert.match(get("notice").textContent, /已儲存草稿.*未套用.*境外代理/);
assert.doesNotMatch(get("notice").textContent, /example|17890/);
assert.match(get("after").textContent, /已儲存草稿/);
assert(undo.hidden);
const saved = digest("after");
await get("preview").onclick();
assert.equal(digest("before"), saved);
assert.equal(digest("after"), saved);
assert.match(get("notice").textContent, /「草稿 1」相比沒有差異/);
get("rules").value = "||unsupported.example^$client=x";
await get("preview").onclick();
assert.match(get("notice").textContent, /過濾規則 #1/);
assert.equal(get("comparison").hidden, true);
assert.equal(get("workspace").inert, false);
get("reset").onclick();
assert.match(get("rules").value, /ok.ads.example/);
assert.equal(importStatus(), "");
assert.equal(get("expectedHash").value, "");
assert.equal(get("sourceId").value, "");
const legacy = await current();
assert.deepEqual(legacy.filter.rules, annotated);
assert(!("records" in legacy) && !("resolution" in legacy));
show("records");
assert.equal(get("ptr_from_hosts").checked, false);
get("ptr_from_hosts").checked = true;
get("hosts").value = "nas.home.arpa 192.168.1.10 fd00::10";
get("ptr").value = "192.168.1.10 nas.home.arpa";
get("redirects").value = "files.home.arpa nas.home.arpa";
get("private_domains").value = "office.internal";
show("resolution");
get("gray_domains").value = "cdn.example";
get("local_ips").value = "192.0.2.0/24\n2001:db8::/32";
get("remote_ips").value = "198.51.100.0/24";
get("deny_ips").value = "203.0.113.8";
get("cache_entries").value = "0";
get("bypass_TXT").checked = true;
get("bypass_SRV").checked = true;
get("ddns_domains").value = "dynamic.example";
await get("preview").onclick();
assert.match(get("notice").textContent, /ddns_ttl/);
get("ddns_ttl").value = "1.2";
await get("save").onclick();
assert.match(get("notice").textContent, /整數/);
get("ddns_ttl").value = "60";
await get("save").onclick();
assert.match(get("notice").textContent, /未套用/);
assert.match(get("notice").textContent, /固定解析 \+1\/−0.*動態 DNS TTL.*灰名單本地 IP \+2\/−0/);
assert.doesNotMatch(get("notice").textContent, /快取筆數|192\.168/);
const added = await current();
assert.match(get("notice").textContent, /從 Hosts 產生 PTR/);
assert.deepEqual(added.records, {ptr_from_hosts:true, hosts:["nas.home.arpa 192.168.1.10 fd00::10"],
  ptr:["192.168.1.10 nas.home.arpa"], redirects:["files.home.arpa nas.home.arpa"],
  private_domains:["office.internal"]});
assert.deepEqual(added.resolution, {gray_domains:["cdn.example"], local_ips:["192.0.2.0/24","2001:db8::/32"],
  remote_ips:["198.51.100.0/24"], deny_ips:["203.0.113.8"], cache_entries:0,
  ddns_domains:["dynamic.example"], ddns_ttl:60, cache_bypass_types:["TXT","SRV"]});
get("bypass_TXT").checked = false;
get("bypass_SRV").checked = false;
get("local_ips").value = "";
get("hosts").value = "";
get("ptr_from_hosts").checked = false;
get("reset").onclick();
assert.equal(get("ptr_from_hosts").checked, true);
assert.equal(get("hosts").value, added.records.hosts[0]);
assert.equal(get("local_ips").value, added.resolution.local_ips.join("\n"));
assert.equal(get("cache_entries").value, "0");
assert.equal(get("bypass_TXT").checked, true);
assert.equal(get("bypass_SRV").checked, true);
show("filters");
get("response").value = "refused";
await get("save").onclick();
const retained = await current();
assert.deepEqual(retained.records, added.records);
assert.deepEqual(retained.resolution, added.resolution);
show("records");
get("ptr_from_hosts").checked = false;
await get("preview").onclick();
assert.match(get("notice").textContent, /從 Hosts 產生 PTR/);
assert.deepEqual((await current()).records, added.records);
await get("save").onclick();
assert.deepEqual((await current()).records, {...added.records, ptr_from_hosts:false});
show("resolution");
get("ddns_domains").value = "";
get("ddns_ttl").value = "";
get("cache_entries").value = "";
get("bypass_TXT").checked = false;
get("bypass_SRV").checked = false;
await get("save").onclick();
assert.match(get("notice").textContent, /未套用/);
assert.match(get("notice").textContent, /動態 DNS TTL.*動態 DNS 網域 \+0\/−1/);
const cleared = await current();
assert(!("ddns_ttl" in cleared.resolution) && !("cache_entries" in cleared.resolution));
assert.deepEqual(cleared.resolution.ddns_domains, []);
assert.deepEqual(cleared.resolution.cache_bypass_types, []);
assert.deepEqual(cleared.resolution.deny_ips, added.resolution.deny_ips);
show("history");
await get("refresh").onclick();
const ruleLink = get("rows").children[0].children[1].children[0];
assert.equal(ruleLink.textContent, "ads.example");
assert.equal(ruleLink["aria-label"], "為 ads.example 新增優先規則");
assert.equal(context.logDomain("WWW.Example."), "www.example");
for (const bad of ["", ".", "localhost..", "192.0.2.1", "x.test:@tag", "x.test\n", "a\rb", "*.test",
                   "a..b", "-a.test", "a-.test", "K.test", "x".repeat(64)+".test", ("a.".repeat(127))+"a"])
  assert.equal(context.logDomain(bad), "");
get("log_result").value = "failed";
get("log_result").onchange();
assert.equal(get("rows").children.length, 0);
get("reset_search").onclick();
assert.equal(get("rows").children.length, 1);
get("search").value = "unmatched";
get("search").oninput();
assert.equal(get("rows").children.length, 0);

// Finish a simulated slow file read after locking and unlocking. The old
// import must not append rules or overwrite the new page's status.
get("sourceId").value = "";
get("expectedHash").value = "";
await upload(file);
assert(!undo.hidden);
let release;
const delayed = new Promise(resolve => { release = resolve; });
get("file").files = [{size: file.size, arrayBuffer: () => delayed}];
get("bypass_MX").checked = true;
const importing = get("file").onchange();
assert(get("workspace").inert);
get("logout").onclick();
assert(get("workspace").hidden);
assert(typeBoxes.every(box => !box.checked));
assert(undo.hidden);
assert.equal(get("search").value, "");
assert.equal(get("rules").value, "");
assert.equal(get("enabled").checked, false);
assert.equal(get("ptr_from_hosts").checked, false);
await login(token);
const restored = get("rules").value;
assert(restored);
release(await file.arrayBuffer());
await importing;
assert(undo.hidden);
undo.onclick();
assert.equal(get("rules").value, restored);
assert.equal(get("importStatus").textContent, "");
assert.equal(get("notice").textContent, "");
context.window.pagehide();
assert.equal(get("rules").value, "");
assert.equal(get("workspace").hidden, true);
