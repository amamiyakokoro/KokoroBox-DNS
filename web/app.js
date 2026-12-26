"use strict";
const el = id => document.getElementById(id);
let token = "", data, recent = [];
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
  token = el("secret").value.trim();
  el("secret").value = "";
  try {
    data = await api("state");
    fill();
    el("login").hidden = true;
    el("workspace").hidden = el("logout").hidden = false;
  } catch {
    token = "";
    el("error").textContent = "無法開啟，請檢查金鑰和本機連線。";
  }
};
el("logout").onclick = () => location.reload();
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
  const file = el("file").files[0];
  if (!file) return;
  el("file").value = "";
  try {
    if (file.size > 3000000) throw Error("清單超過 3 MB");
    const text = new TextDecoder("utf-8", {fatal:true}).decode(await file.arrayBuffer());
    el("rules").value += (el("rules").value ? "\n" : "") + text;
    updateCount();
    note("清單已附加至草稿，請檢查政策。");
  } catch (e) { note(e.message, true); }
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
    note("正在離線檢查草稿…");
    el("workspace").inert = true;
    const base = el("version").textContent;
    try {
      const next = settings();
      const result = await api(action, {revision:data.revision, settings:next});
      if (result.folder) {
        data.settings = next;
        data.revision = result.revision;
        el("version").textContent = "草稿 " + data.revision;
      }
      showDiff(result, base);
    } catch (e) { note(e.message, true); }
    finally { el("workspace").inert = false; }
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
  try {
    const info = await api("logs");
    recent = info.rows;
    el("stats").textContent = "查詢 " + info.total + "　封鎖 " + info.blocked + "　失敗 " + info.failed;
    el("top").textContent = "常見封鎖　" + (info.top.map(([name,n]) => name + " × " + n).join("　") || "尚無資料");
    rows();
    el("hint").textContent = "";
    el("report").hidden = false;
  } catch (e) { note(e.message, true); }
};
