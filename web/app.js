"use strict";
const el = id => document.getElementById(id);
let token = "", data, recent = [], generation = 0;
const note = (text, error = false) => {
  el("comparison").hidden = true;
  el("notice").textContent = text;
  el("notice").classList.toggle("bad", error);
};
async function api(name, body = {}) {
  const r = await fetch("/api/" + name, {
    method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
    headers: {"Content-Type": "application/json", Authorization: "Bearer " + token},
    body: JSON.stringify(body)
  });
  const value = await r.json();
  if (!r.ok) throw Error(value.error || "請求失敗");
  return value;
}
function updateCount() {
  el("count").textContent = el("rules").value.split("\n").filter(x => x.trim()).length + " 個非空白行";
}
const lists = {
  records: ["hosts", "ptr", "redirects", "private_domains"],
  resolution: ["ddns_domains", "deny_ips", "gray_domains", "local_ips", "remote_ips"]
};
const numbers = ["cache_entries", "ddns_ttl"];
function fill() {
  const v = data.settings, f = v.filter || {};
  el("endpoint").textContent = "127.0.0.1:" + data.port;
  el("enabled").checked = f.enabled === true;
  el("sourceId").value = el("expectedHash").value = "";
  el("importStatus").textContent = "";
  el("rules").value = (f.rules || []).join("\n");
  el("response").value = f.response || "nxdomain";
  el("fallback").value = v.default;
  el("proxy").checked = v.remote_path !== "direct";
  el("address").value = v.remote_path.socks5 || "";
  el("address").disabled = !el("proxy").checked;
  el("querylog").checked = v.query_log === true;
  for (const [i, k] of ["local", "remote"].entries()) {
    el(k).value = v[k + "_domains"].join("\n");
    el(k + "Name").textContent = data.servers[i];
  }
  for (const [group, keys] of Object.entries(lists)) {
    for (const key of keys) el(key).value = (v[group]?.[key] || []).join("\n");
  }
  for (const key of numbers) el(key).value = String(v.resolution?.[key] ?? "");
  el("hint").textContent = data.logs ? "按重新整理讀取日誌。" : "未指定日誌來源。";
  el("refresh").disabled = !data.logs;
  el("version").textContent = data.revision ? "草稿 " + data.revision : "初始政策";
  updateCount();
}
function settings() {
  const names = k => el(k).value.split("\n").map(x => x.trim()).filter(Boolean);
  const next = {
    filter: {enabled: el("enabled").checked, rules: el("rules").value ? el("rules").value.split("\n") : [],
             response: el("response").value},
    default: el("fallback").value, local_domains: names("local"), remote_domains: names("remote"),
    remote_path: el("proxy").checked ? {socks5: el("address").value.trim()} : "direct",
    query_log: el("querylog").checked
  };
  for (const [group, keys] of Object.entries(lists)) {
    const values = {...data.settings[group]};
    for (const key of keys) {
      // Preserve original spacing in unchanged records and omit unused defaults.
      if (el(key).value !== (values[key] || []).join("\n")) values[key] = names(key);
    }
    if (group === "resolution") {
      for (const key of numbers) {
        const text = el(key).value.trim();
        if (text === String(values[key] ?? "")) continue;
        if (text && !/^\d+$/.test(text)) throw Error("快取筆數及 TTL 請填寫整數。");
        if (text && !Number.isSafeInteger(Number(text))) throw Error("數值超出範圍。");
        values[key] = text ? Number(text) : null;
      }
    }
    if (Object.keys(values).length) next[group] = values;
  }
  return next;
}
el("login").onsubmit = async e => {
  e.preventDefault();
  const session = ++generation;
  token = el("secret").value.trim();
  el("secret").value = "";
  try {
    const state = await api("state");
    if (session !== generation) return;
    data = state;
    el("error").textContent = "";
    fill();
    el("login").hidden = true;
    el("workspace").hidden = el("logout").hidden = false;
  } catch {
    if (session !== generation) return;
    token = "";
    el("error").textContent = "無法開啟，請檢查金鑰和本機連線。";
  }
};
// Clear the current document synchronously, including hidden panels. A
// response from an earlier session must not repopulate this or a later one.
function lock() {
  ++generation;
  token = "";
  data = undefined;
  recent = [];
  el("workspace").hidden = el("logout").hidden = true;
  el("login").hidden = false;
  el("workspace").inert = false;
  el("address").disabled = el("refresh").disabled = true;
  el("report").hidden = el("comparison").hidden = true;
  el("rows").replaceChildren();
  for (const field of document.querySelectorAll("input,textarea")) {
    if (field.type === "checkbox") field.checked = false;
    else field.value = "";
  }
  for (const field of document.querySelectorAll("select")) field.selectedIndex = 0;
  for (const panel of document.querySelectorAll("details")) panel.open = false;
  for (const id of ["error", "count", "importStatus", "localName", "remoteName", "hint", "stats",
                    "top", "notice", "hashes", "before", "after"]) el(id).textContent = "";
  el("endpoint").textContent = "本機管理";
  el("version").textContent = "政策草稿";
  document.querySelectorAll("nav button")[0].onclick();
}
el("logout").onclick = lock;
window.addEventListener("pagehide", lock);
document.querySelectorAll("nav button").forEach(button => {
  button.onclick = () => {
    document.querySelectorAll("nav button").forEach(b => b.setAttribute("aria-pressed", String(b === button)));
    document.querySelectorAll("section").forEach(s => { s.hidden = s.id !== button.dataset.view; });
  };
});
el("proxy").onchange = () => { el("address").disabled = !el("proxy").checked; };
el("rules").oninput = updateCount;
el("upload").onclick = () => el("file").click();
el("file").onchange = async () => {
  const session = generation;
  const file = el("file").files[0];
  if (!file) return;
  el("file").value = "";
  const source = el("sourceId").value.trim();
  const expected = el("expectedHash").value.toLowerCase();
  const status = el("importStatus");
  el("workspace").inert = true;
  status.textContent = "正在讀取本機清單…";
  status.classList.toggle("bad", false);
  try {
    if (!file.size || file.size > 3_000_000) throw Error("清單需為 1 至 3,000,000 位元組，未匯入。");
    if (source && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(source)) {
      throw Error("來源代號須以英數字開頭，限英數字、底線和連字號，未匯入。");
    }
    if (expected && !/^[a-f0-9]{64}$/.test(expected)) {
      throw Error("預期 SHA-256 格式錯誤，請填入 64 位十六進位字元，未匯入。");
    }
    const bytes = await file.arrayBuffer();
    if (expected) {
      if (!globalThis.crypto?.subtle) throw Error("瀏覽器無法核對 SHA-256，未匯入。");
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      const actual = Array.from(digest, b => b.toString(16).padStart(2, "0")).join("");
      if (actual !== expected) throw Error("SHA-256 不符，未匯入。請重新確認清單來源。");
    }
    // Check the original bytes before BOM removal and textarea line normalization.
    let text = new TextDecoder("utf-8", {fatal:true}).decode(bytes).replace(/\r\n?/g, "\n");
    if (session !== generation) return;
    const label = source || "-";
    const check = expected ? "sha256 " + expected : "unverified";
    text = "! source " + label + " " + check + "\n" + text + "\n! end " + label;
    el("rules").value += (el("rules").value ? "\n" : "") + text;
    updateCount();
    status.textContent = expected ? "最近匯入的原始檔 SHA-256 相符，來源真偽未驗證。"
                                  : "最近匯入的清單未驗證，未提供預期 SHA-256。";
    note("清單已附加至草稿，請檢查差異。");
  } catch (e) {
    if (session !== generation) return;
    status.textContent = e.name === "Error" ? e.message : "無法讀取或核對 UTF-8 清單，未匯入。";
    status.classList.toggle("bad", true);
    note("匯入失敗，草稿未變更。", true);
  } finally { if (session === generation) el("workspace").inert = false; }
};
el("reset").onclick = () => { fill(); note("已還原至" + el("version").textContent + "。"); };
el("workspace").oninput = e => {
  if (e.target.id !== "search" && !el("comparison").hidden) note("草稿已變更，請重新檢查。");
};
const labels = {
  default:"未分類網域", local_domains:"本地網域", remote_domains:"境外網域", remote_path:"境外代理",
  enabled:"過濾開關", rules:"過濾規則", response:"封鎖回應", query_log:"查詢摘要",
  hosts:"固定解析", ptr:"反向解析", redirects:"重新導向", private_domains:"私有網域",
  gray_domains:"灰名單網域", local_ips:"灰名單本地 IP", remote_ips:"灰名單境外 IP",
  deny_ips:"拒絕 IP", ddns_domains:"動態 DNS 網域", ddns_ttl:"動態 DNS TTL", cache_entries:"快取筆數"
};
function showDiff(result, base) {
  const {changes, before_sha256:before, after_sha256:after} = result.diff;
  const changed = changes.map(({field, added, removed}) => {
    const name = labels[field.split(".").pop()];
    if (added === undefined) return name;
    return name + (added || removed ? " +" + added + "/−" + removed : "（順序調整）");
  });
  const summary = "封鎖 " + (result.counts.deny || 0) + "，例外 " + (result.counts.allow || 0);
  const status = result.folder ? "已儲存草稿至 " + result.folder + "，未套用。" : "離線檢查通過，未儲存。";
  const detail = changed.length ? "，已變更 " + changed.join("、") : "沒有差異";
  note(status + summary + "。與「" + base + "」相比" + detail + "。");
  el("hashes").textContent = "可編輯欄位 SHA-256　" + before.slice(0,12) + " → " + after.slice(0,12);
  el("before").textContent = base + "　" + before;
  el("after").textContent = (result.folder ? "已儲存草稿" : "預覽草稿") + "　" + after;
  el("comparison").hidden = false;
}
for (const action of ["preview", "save"]) {
  el(action).onclick = async () => {
    const session = generation;
    note("正在離線檢查草稿…");
    el("workspace").inert = true;
    const base = el("version").textContent;
    try {
      const next = settings();
      const result = await api(action, {revision:data.revision, settings:next});
      if (session !== generation) return;
      if (result.folder) {
        data.settings = next;
        data.revision = result.revision;
        el("version").textContent = "草稿 " + data.revision;
      }
      showDiff(result, base);
    } catch (e) { if (session === generation) note(e.message, true); }
    finally { if (session === generation) el("workspace").inert = false; }
  };
}
function rows() {
  el("rows").replaceChildren();
  for (const r of recent.filter(x => x.name.toLowerCase().includes(el("search").value.toLowerCase()))) {
    const tr = document.createElement("tr");
    const status = r.blocked ? "已封鎖" : ({0:"NOERROR",2:"SERVFAIL",3:"NXDOMAIN",5:"REFUSED"})[r.code] || "其他或錯誤";
    for (const value of [r.time, r.name, ({1:"A",28:"AAAA",12:"PTR",65:"HTTPS"})[r.kind] || r.kind, status]) {
      const td = document.createElement("td");
      td.textContent = value;
      tr.append(td);
    }
    el("rows").append(tr);
  }
}
el("search").oninput = rows;
el("refresh").onclick = async () => {
  const session = generation;
  try {
    const info = await api("logs");
    if (session !== generation) return;
    recent = info.rows;
    el("stats").textContent = "查詢 " + info.total + "　封鎖 " + info.blocked + "　失敗 " + info.failed;
    el("top").textContent = "常見封鎖　" + (info.top.map(([name,n]) => name + " × " + n).join("　") || "尚無資料");
    rows();
    el("hint").textContent = "";
    el("report").hidden = false;
  } catch (e) { if (session === generation) note(e.message, true); }
};
