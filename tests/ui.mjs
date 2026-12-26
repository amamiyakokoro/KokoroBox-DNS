// Run the actual page handlers against the isolated HTTP server. Minimal DOM
// substitutes exercise page state, not layout, browser CORS or CSP enforcement.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const {origin, token} = JSON.parse(readFileSync(0, "utf8"));
assert.match(origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
const html = await (await fetch(origin + "/")).text();
const script = await (await fetch(origin + "/app.js")).text();
const element = () => ({
  value: "", children: [], dataset: {}, classList: {toggle() {}},
  append(node) { this.children.push(node); },
  replaceChildren() { this.children = []; },
  setAttribute(key, value) { this[key] = value; }
});
const ids = new Map(Array.from(html.matchAll(/\bid="([^"]+)"/g), m => [m[1], {...element(), id:m[1]}]));
function get(id) { assert(ids.has(id), id); return ids.get(id); }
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
  getElementById:get, createElement:element,
  querySelectorAll: selector => selector === "nav button" ? tabs : tabs.map(t => get(t.dataset.view))
};
vm.runInNewContext(script, {
  document, TextDecoder,
  fetch(path, opts) {
    assert.match(path, /^\/api\/[a-z]+$/);
    opts.headers.Origin = origin;
    return fetch(origin + path, opts);
  }
});
const login = async value => {
  get("secret").value = value;
  await get("login").onsubmit({preventDefault() {}});
  assert.equal(get("secret").value, "");
};
await login("wrong");
assert(get("error").textContent);
await login(token);
assert.equal(get("workspace").hidden, false);
await get("preview").onclick();
assert.match(get("notice").textContent, /離線檢查通過，未儲存.*「初始政策」相比沒有差異/);
assert.equal(get("comparison").hidden, false);
assert.match(get("hashes").textContent, /SHA-256.*[a-f0-9]{12} → [a-f0-9]{12}/);
const digest = id => get(id).textContent.match(/[a-f0-9]{64}$/)[0];
assert.equal(digest("before"), digest("after"));
get("enabled").checked = true;
get("workspace").oninput({target:get("enabled")});
assert.equal(get("comparison").hidden, true);
const file = new Blob(["||ads.example^\n@@||ok.ads.example^"]);
get("file").files = [file];
await get("file").onchange();
await get("preview").onclick();
assert.match(get("notice").textContent, /封鎖 1，例外 1.*過濾開關、過濾規則 \+2\/−0/);
assert.doesNotMatch(get("notice").textContent, /example/);
assert.notEqual(digest("before"), digest("after"));
assert.match(get("after").textContent, /預覽草稿/);
show("routing");
get("proxy").checked = true;
get("proxy").onchange();
get("address").value = "127.0.0.1:17890";
await get("save").onclick();
assert.match(get("notice").textContent, /已儲存草稿.*未套用.*境外代理/);
assert.doesNotMatch(get("notice").textContent, /example|17890/);
assert.match(get("after").textContent, /已儲存草稿/);
const saved = digest("after");
await get("preview").onclick();
assert.equal(digest("before"), saved);
assert.equal(digest("after"), saved);
assert.match(get("notice").textContent, /「草稿 1」相比沒有差異/);
get("rules").value = "||unsupported.example^$client=x";
await get("preview").onclick();
assert.match(get("notice").textContent, /filter line 1/);
assert.equal(get("comparison").hidden, true);
assert.equal(get("workspace").inert, false);
get("reset").onclick();
assert.match(get("rules").value, /ok.ads.example/);
const legacy = await current();
assert(!("records" in legacy) && !("resolution" in legacy));
show("records");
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
assert.deepEqual(added.records, {hosts:["nas.home.arpa 192.168.1.10 fd00::10"],
  ptr:["192.168.1.10 nas.home.arpa"], redirects:["files.home.arpa nas.home.arpa"],
  private_domains:["office.internal"]});
assert.deepEqual(added.resolution, {gray_domains:["cdn.example"], local_ips:["192.0.2.0/24","2001:db8::/32"],
  remote_ips:["198.51.100.0/24"], deny_ips:["203.0.113.8"], cache_entries:0,
  ddns_domains:["dynamic.example"], ddns_ttl:60});
get("local_ips").value = "";
get("hosts").value = "";
get("reset").onclick();
assert.equal(get("hosts").value, added.records.hosts[0]);
assert.equal(get("local_ips").value, added.resolution.local_ips.join("\n"));
assert.equal(get("cache_entries").value, "0");
show("filters");
get("response").value = "refused";
await get("save").onclick();
const retained = await current();
assert.deepEqual(retained.records, added.records);
assert.deepEqual(retained.resolution, added.resolution);
show("resolution");
get("ddns_domains").value = "";
get("ddns_ttl").value = "";
get("cache_entries").value = "";
await get("save").onclick();
assert.match(get("notice").textContent, /未套用/);
assert.match(get("notice").textContent, /動態 DNS TTL.*動態 DNS 網域 \+0\/−1/);
const cleared = await current();
assert(!("ddns_ttl" in cleared.resolution) && !("cache_entries" in cleared.resolution));
assert.deepEqual(cleared.resolution.ddns_domains, []);
assert.deepEqual(cleared.resolution.deny_ips, added.resolution.deny_ips);
show("history");
await get("refresh").onclick();
assert.equal(get("rows").children[0].children[1].textContent, "ads.example");
get("search").value = "unmatched";
get("search").oninput();
assert.equal(get("rows").children.length, 0);
