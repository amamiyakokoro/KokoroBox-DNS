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
get("enabled").checked = true;
const file = new Blob(["||ads.example^\n@@||ok.ads.example^"]);
get("file").files = [file];
await get("file").onchange();
await get("preview").onclick();
assert.match(get("notice").textContent, /封鎖 1，例外 1/);
tabs[1].onclick();
assert.equal(get("routing").hidden, false);
get("proxy").checked = true;
get("proxy").onchange();
get("address").value = "127.0.0.1:17890";
await get("save").onclick();
assert.match(get("notice").textContent, /未套用/);
get("rules").value = "||unsupported.example^$client=x";
await get("preview").onclick();
assert.match(get("notice").textContent, /filter line 1/);
get("reset").onclick();
assert.match(get("rules").value, /ok.ads.example/);
tabs[2].onclick();
await get("refresh").onclick();
assert.equal(get("rows").children[0].children[1].textContent, "ads.example");
get("search").value = "unmatched";
get("search").oninput();
assert.equal(get("rows").children.length, 0);
