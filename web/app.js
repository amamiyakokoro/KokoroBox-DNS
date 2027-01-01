"use strict";
const el = id => document.getElementById(id);
let token = "", data, recent = [], generation = 0;
function showFeedback(open) {
  el("feedback").hidden = !open;
  el("toggle_feedback").setAttribute("aria-expanded", String(open));
  if (open) el("feedback").scrollTop = 0;
}
el("toggle_feedback").onclick = () => showFeedback(el("feedback").hidden);
const note = (text, error = false) => {
  el("toggle_feedback").hidden = !text;
  el("toggle_feedback").classList.toggle("bad", error);
  showFeedback(!!text);
  trackEdits();
  el("comparison").hidden = true;
  el("test_result").textContent = "";
  el("batch_result").textContent = "";
  el("notice").textContent = text;
  el("notice").classList.toggle("bad", error);
};
async function api(name, body = {}) {
  const r = await fetch("/api/" + name, {
    method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
    headers: {"X-KokoroBox-Language": language.value, "Content-Type": "application/json", Authorization: "Bearer " + token},
    body: JSON.stringify(body)
  });
  const value = await r.json();
  if (!r.ok) {
    const key = value.error?.trim();
    const errors = new Map([["draft changed, compare again","草稿已變更，請重新比較"],
                            ["saved draft conflicts with web port or TLS files","舊草稿與管理埠或 TLS 檔案衝突"],
                            ["cannot prepare pair","無法建立候選和回退檔，請檢查憑證及目錄"],["no pending config","草稿與啟動設定相同。"],["Request rejected", "請求遭拒"], ["policy too large", "策略檔案過大"],
                            ["invalid JSON", "JSON 無效"]]);
    throw Error(t(errors.get(key) || key || "請求失敗"));
  }
  return value;
}
// Literal matching in the original buffer. Only fold ASCII so offsets remain
// valid even when Unicode lowercasing would insert extra code points.
function textFinder(field, search, result, next, previous) {
  let last = -1;
  function reset() {
    last = -1;
    result.textContent = "";
    next.disabled = !search.value;
    if (previous) previous.disabled = next.disabled;
  }
  function find(backward) {
    if (!search.value) return;
    const fold = s => s.replace(/[A-Z]/g, c => c.toLowerCase());
    const text = field.value, body = fold(text), needle = fold(search.value);
    let index = backward ? body.lastIndexOf(needle, last > 0 ? last - 1 : body.length)
      : body.indexOf(needle, last < 0 ? 0 : last + needle.length);
    if (index < 0) index = backward ? body.lastIndexOf(needle) : body.indexOf(needle);
    if (index < 0) {
      result.textContent = t("找不到相符文字");
      return;
    }
    last = index;
    const line = text.slice(0,index).split("\n").length;
    result.textContent = t("第 {0} 行", line);
    field.focus();
    field.setSelectionRange(index, index + needle.length);
    field.scrollTop = (line - 1) * parseFloat(getComputedStyle(field).lineHeight) - field.clientHeight / 2;
  }
  next.onclick = () => find(false);
  if (previous) previous.onclick = () => find(true);
  search.oninput = reset;
  search.onkeydown = e => {
    if (e.key === "Enter" && !e.isComposing) {
      e.preventDefault();
      find(e.shiftKey);
      // Keep Enter repeatable without editing the selected match.
      search.focus({preventScroll:true});
    }
  };
  return reset;
}
const adSearch = el("ad_search");
const resetFind = textFinder(el("rules"),adSearch,el("ad_match"),el("ad_find"));
for (const clear of document.querySelectorAll(".clear-find")) {
  const search = el(clear.getAttribute("aria-controls"));
  clear.onclick = () => {
    updateField(search, "");
    search.focus();
  };
  search.addEventListener("keydown", e => {
    if (e.key !== "Escape" || e.isComposing || !search.value) return;
    e.preventDefault();
    clear.click();
  });
}
el("open_sources").onclick = () => el("show_ad_import").click();

// A source marker is editable metadata, never evidence of authenticity.
function listSources() {
  const out = el("ad_sources");
  out.replaceChildren();
  if (!data || el("ad_import").hidden) return;
  const ids = new Set(), visible = [];
  try {
    sourceBlock(el("rules").value.split("\n"), null, block => {
      if (block.id === "-") return;
      if (ids.has(block.id)) throw Error(t("來源註解不完整或重複，請先檢查草稿。"));
      ids.add(block.id);
      if (visible.length < 50) visible.push(block);
    });
  } catch (e) {
    out.textContent = e.message;
    return;
  }
  if (!visible.length) out.textContent = t("尚無具名來源。");
  for (const block of visible) {
    const button = document.createElement("button");
    const name = document.createElement("strong"), detail = document.createElement("small");
    name.textContent = block.id;
    detail.textContent = t("第 {0}–{1} 行",block.start + 1,block.end + 1)
      + " · " + t(block.hasDigest ? "註解含摘要" : "未提供摘要");
    button.append(name,detail);
    button.onclick = () => {
      el("sourceId").value = block.id;
      el("expectedHash").value = "";
      el("expectedHash").focus();
    };
    out.append(button);
  }
}

function updateCount() {
  clearTypedStatus();
  resetFind();
  listSources();
  el("count").textContent = t("{0} 個非空白行", el("rules").value.split("\n").filter(x => x.trim()).length);
}
const recordFlags = ["ptr_from_hosts", "ptr_from_local_rr", "disable_hosts"];
const lists = {
  records: ["hosts", "wildcard_hosts", "local_rr", "ptr", "ptr_nxdomain", "redirects", "private_domains"],
  resolution: ["suppress_aaaa_domains", "aaaa_exceptions", "ddns_domains", "ddns_limits", "cache_ttl_limits", "response_ttl_limits", "cache_bypass_domains", "cache_bypass_rules", "deny_ips", "gray_domains", "local_ips", "remote_ips"]
};
const bypassTypes = Array.from(el("cache_bypass_types").elements);
const routeSizes = ["local_cache_entries","remote_cache_entries","gray_cache_entries","fallback_cache_entries"];
const numbers = ["cache_entries", ...routeSizes, "cache_ttl_max", "response_ttl_max", "ddns_ttl", "fallback_threshold_ms"];
const resolutionFlags = {suppress_upstream_aaaa:false, fallback_always_standby:true, fallback_require_all:false, cache_log:false, upstream_log:false};
const hasHttpPath = transport => transport === "doh" || transport === "doh3";
const upstreamFields = ["transport", "server_name", "dial_ip", "port"];
const secondary = ["local_secondary", "remote_secondary"];
function readConnection(server, idle, pipeline) {
  const seconds = idle.value.trim();
  if (server.transport === "dot" && pipeline.checked) server.enable_pipeline = true;
  else if (pipeline.dataset.explicitOff === "true") server.enable_pipeline = false;
  if (!seconds) return;
  if (!/^\d+$/.test(seconds) || Number(seconds) < 1 || Number(seconds) > 3600) {
    throw Error(t("閒置逾時須為 1 至 3600 秒"));
  }
  if (server.transport === "dot" && !server.enable_pipeline) {
    throw Error(t("一般 DoT 請將閒置逾時留白。僅在上游支援時啟用查詢管線"));
  }
  server.idle_timeout = Number(seconds);
}
function fillPipeline(control, server) {
  control.checked = server?.enable_pipeline === true;
  control.dataset.explicitOff = String(server?.enable_pipeline === false);
}
for (const k of secondary) {
  el(k + "_enabled").onchange = () => { el(k + "_fields").hidden = !el(k + "_enabled").checked; };
}
for (const k of ["local", "remote", ...secondary]) {
  el(k + "_transport").onchange = () => {
    el(k + "_path_field").hidden = !hasHttpPath(el(k + "_transport").value);
    el(k + "_pipeline_field").hidden = el(k + "_transport").value !== "dot";
  };
}
// Keep group order and endpoint order explicit. These forms never write to
// the running core. The same settings() drives explain, preview and save.
const groupList = el("group_list");
function groupControl(parent, key, caption, value, options) {
  const label = document.createElement("label");
  label.textContent = t(caption);
  const field = document.createElement(options ? "select" : "input");
  field.autocomplete = "off";
  field.dataset.field = key;
  if (options) for (const [v, text] of options) field.append(new Option(t(text), v));
  field.value = value ?? "";
  label.append(field);
  parent.append(label);
  return field;
}
function groupButton(parent, key, text, run) {
  const button = document.createElement("button");
  button.type = "button";
  button.dataset.action = key;
  button.textContent = t(text);
  button.onclick = () => {
    run();
    refreshGroups();
    note(t("草稿已變更，請重新檢查。"));
  };
  parent.append(button);
}
const retryCodes = ["SERVFAIL","REFUSED","NXDOMAIN"];
function validRetryCodes(codes) {
  return Array.isArray(codes) && codes.every(code => retryCodes.includes(code)) && new Set(codes).size === codes.length;
}
const nodataTypes = ["CNAME","MX","TXT","SRV","SVCB","HTTPS","CAA","NS","SOA"];
function retriesNodata({lookup, qtype}) {
  const types = lookup.retry_nodata_types;
  const families = lookup.retry_address_types;
  if (!Array.isArray(families) || lookup.retry_empty_address !== (families.length > 0) ||
      !families.every(type => type === "A" || type === "AAAA") ||
      new Set(families).size !== families.length || (families.length === 2 && families[0] !== "A")) return null;
  if (!Number.isInteger(qtype) || qtype < 1 || qtype > 65535 ||
      !Array.isArray(types) || new Set(types).size !== types.length ||
      !types.every(type => nodataTypes.includes(type))) return null;
  return (qtype === 1 || qtype === 28 ? families : types).includes(recordTypes[qtype]);
}
function retryFields(row, {retry_rcodes:codes, retry_empty_address:emptyAddress, retry_address_type:family,
                           always_standby:always, retry_nodata_types:types = []}) {
  const toggle = (parent, field, label, checked) => {
    const box = groupControl(parent, field, label);
    box.type = "checkbox";
    box.checked = checked;
    box.setAttribute("role","switch");
    box.setAttribute("aria-describedby","group_retry_hint");
    box.parentElement.className = "switch";
    return box;
  };
  const standby = toggle(row, "always_standby", "所有批次同步待命", always === true);
  standby.setAttribute("aria-describedby","group_standby_hint");
  if (always === false) standby.dataset.explicit = "false";
  const custom = toggle(row, "custom_retries", "自訂備援回覆碼", codes !== undefined);
  const panel = document.createElement("fieldset");
  panel.className = "group-retries";
  const title = document.createElement("legend");
  title.textContent = t("啟動下一批的回覆碼");
  const choices = document.createElement("div");
  choices.className = "group-fields";
  const initial = codes ?? ["SERVFAIL","REFUSED"];
  for (const code of retryCodes) toggle(choices, code, code, initial.includes(code));
  // Preserve an existing order when editing unrelated fields.
  custom.dataset.order = [...initial, ...retryCodes.filter(c => !initial.includes(c))].join(" ");
  const help = document.createElement("p");
  help.textContent = t("全不選會保留所有回覆碼。傳輸失敗、拒絕 IP 和時間門檻仍可啟動備援。");
  panel.append(title, choices, help);
  row.append(panel);
  const empty = toggle(row, "retry_empty_address", "空位址備援", emptyAddress === true);
  empty.setAttribute("aria-describedby","empty_address_hint");
  if (emptyAddress === false) empty.dataset.explicit = "false";
  const scope = groupControl(row, "retry_address_type", "空位址備援類型", family ?? "both",
    [["both","A + AAAA"],["A","A"],["AAAA","AAAA"]]);
  scope.setAttribute("aria-describedby","address_scope_hint");
  const typed = document.createElement("fieldset");
  typed.className = "group-retries nodata-retries";
  typed.dataset.order = [...types, ...nodataTypes.filter(type => !types.includes(type))].join(" ");
  const legend = document.createElement("legend");
  legend.textContent = t("按類型備援");
  const grid = document.createElement("div");
  grid.className = "group-fields";
  for (const type of nodataTypes) {
    const field = toggle(grid,"nodata_" + type,type,types.includes(type));
    field.setAttribute("aria-describedby","nodata_hint");
  }
  typed.append(legend,grid);
  row.append(typed);
}
const groupAnswerLists = [
  {control:"limit_answers", key:"answer_allow_ips", hint:"group_ips_hint", title:"限制群組回覆 IP",
    label:"允許的回覆 IP 或網段", placeholder:"192.0.2.0/24\n2001:db8::/32", error:"群組允許的回覆 IP 須為 1 至 64 筆"},
  {control:"deny_answers", key:"answer_deny_ips", hint:"group_deny_hint", title:"拒絕指定的群組回覆 IP",
    label:"本組拒絕的回覆 IP 或網段", placeholder:"192.0.2.7\n2001:db8:1::/48", error:"群組拒絕的回覆 IP 須為 1 至 64 筆"},
  {control:"deny_cnames", key:"answer_deny_cnames", hint:"group_cname_hint", title:"拒絕指定的群組 CNAME 目標",
    label:"本組拒絕的 CNAME 目標後綴", placeholder:"blocked.example", error:"群組拒絕的 CNAME 後綴須為 1 至 64 筆"}
];
function groupAnswerScope(row, values, {control,key,hint,title,label:text,placeholder}) {
  const enabled = groupControl(row,control,title);
  enabled.type = "checkbox";
  enabled.checked = values !== undefined;
  enabled.setAttribute("role","switch");
  enabled.setAttribute("aria-describedby",hint);
  enabled.parentElement.className = "switch";
  const label = document.createElement("label");
  label.textContent = t(text);
  const field = document.createElement("textarea");
  field.dataset.field = key;
  field.setAttribute("aria-describedby",hint);
  field.autocomplete = "off";
  field.spellcheck = false;
  field.rows = 3;
  field.placeholder = placeholder;
  field.value = (values ?? []).join("\n");
  label.append(field);
  row.append(label);
  enabled.onchange = () => { label.hidden = field.disabled = !enabled.checked; };
  enabled.onchange();
}
const groupPaths = new Map([["remote","沿用境外路徑"],["require_socks5","必須使用 SOCKS5"],["direct","直連"]]);
const groupCaps = [
  ["cache_ttl_max", "群組寫入 TTL 上限（秒）"],
  ["response_ttl_max", "群組回覆 TTL 上限（秒）"]
];
function describeGroup(row) {
  const value = key => row.querySelector('[data-field="' + key + '"]').value.trim();
  const items = row.querySelectorAll(".endpoint");
  const standby = row.querySelector('[data-field="always_standby"]');
  const bypass = groupBypassTypes(row);
  row.querySelector("strong").textContent = value("name") || t("未命名群組");
  row.querySelector("small").textContent = t(groupPaths.get(value("path")) || "無法判定上游路徑")
    + " · " + t("{0} 個上游", items.length)
    + (standby.checked ? " · " + t("同步待命") : "")
    + (value("cache_entries") ? " · " + t("群組快取筆數") + " " + value("cache_entries") : "")
    + (bypass.length ? " · " + t("群組額外略過的快取類型") + " " + bypass.join(", ") : "")
    + groupCaps.map(([key,label]) => value(key) ? " · " + t(label) + " " + value(key) : "").join("")
    + groupAnswerLists.map(({control,title}) =>
      row.querySelector('[data-field="' + control + '"]').checked ? " · " + t(title) : "").join("");
  const n = Number(value("concurrent") || 1);
  const batch = Number.isInteger(n) && n >= 1 && n <= 3;
  const custom = row.querySelector('[data-field="custom_retries"]');
  const empty = row.querySelector('[data-field="retry_empty_address"]');
  row.querySelector(".group-retries legend").textContent = t(standby.checked ? "捨棄本批回答的回覆碼" : "啟動下一批的回覆碼");
  for (const control of [custom,empty,standby,...row.querySelectorAll(".nodata-retries input")]) control.disabled = !control.checked && (!batch || items.length <= n);
  const scope = row.querySelector('[data-field="retry_address_type"]');
  scope.parentElement.hidden = scope.disabled = !empty.checked;
  row.querySelector(".group-retries").hidden = !custom.checked;
  for (const [i, item] of items.entries()) {
    item.querySelector("legend").textContent = t("上游 {0}", i + 1)
      + (batch ? " · " + t("第 {0} 批", Math.floor(i/n) + 1) : "");
    item.querySelector('[data-action="up"]').disabled = !i;
    item.querySelector('[data-action="down"]').disabled = !item.nextElementSibling;
  }
  row.querySelector('[data-action="append"]').disabled = items.length >= 6;
}
function refreshGroups(selected = el("fallback").value) {
  const choice = el("fallback");
  // Keep missing references visible until explicitly changed.
  discardSet();
  clearArchive();
  const importChoice = el("set_target").value;
  el("default_groups").replaceChildren();
  el("set_groups").replaceChildren();
  const targets = new Set();
  for (const row of groupList.children) {
    const name = row.querySelector('[data-field="name"]').value.trim();
    if (name) targets.add("group:" + name);
    describeGroup(row);
  }
  for (const target of targets) {
    el("default_groups").append(new Option(target, target));
    el("set_groups").append(new Option(target, target));
  }
  if (targets.has(importChoice)) el("set_target").value = importChoice;
  if (selected.startsWith("group:") && !targets.has(selected)) {
    el("default_groups").append(new Option(selected + " (?)", selected));
  }
  choice.value = selected;
}
function addEndpoint(list, server = {}) {
  const row = document.createElement("fieldset");
  row.className = "endpoint";
  row.append(document.createElement("legend"));
  const fields = document.createElement("div");
  fields.className = "group-fields";
  const transport = groupControl(fields, "transport", "傳輸協定", server.transport || "doh",
    [["doh", "DoH"], ["doh3", "DoH3"], ["dot", "DoT"], ["doq","DoQ"]]);
  transport.setAttribute("aria-describedby", "group_udp_hint");
  groupControl(fields, "server_name", "TLS 伺服器名稱", server.server_name);
  groupControl(fields, "dial_ip", "固定 IP", server.dial_ip);
  groupControl(fields, "port", "上游埠", server.port ?? 443).inputMode = "numeric";
  const path = groupControl(fields, "doh_path", "DoH 路徑", server.doh_path);
  path.placeholder = "/dns-query";
  const idle = groupControl(fields, "idle_timeout", "連線閒置逾時（秒）", server.idle_timeout);
  idle.inputMode = "numeric";
  idle.placeholder = "1–3600";
  const pipeline = groupControl(fields, "enable_pipeline", "DoT 查詢管線");
  pipeline.type = "checkbox";
  pipeline.setAttribute("role","switch");
  pipeline.parentElement.className = "switch";
  fillPipeline(pipeline, server);
  for (const field of [idle,pipeline]) field.setAttribute("aria-describedby","group_connection_hint");
  transport.onchange = () => {
    path.parentElement.hidden = !hasHttpPath(transport.value);
    pipeline.parentElement.hidden = transport.value !== "dot";
  };
  transport.onchange();
  const buttons = document.createElement("div");
  buttons.className = "group-actions";
  groupButton(buttons, "up", "上移", () => list.insertBefore(row, row.previousElementSibling));
  groupButton(buttons, "down", "下移", () => list.insertBefore(row.nextElementSibling, row));
  groupButton(buttons, "remove", "移除上游", () => row.remove());
  row.append(fields, buttons);
  list.append(row);
}
function groupBypassFields(row, selected = []) {
  const panel = document.createElement("fieldset");
  panel.className = "group-type-bypass";
  const legend = document.createElement("legend");
  legend.textContent = t("群組額外略過的快取類型");
  const grid = document.createElement("div");
  grid.className = "group-fields";
  const names = bypassTypes.map(box => box.value);
  panel.dataset.order = [...selected, ...names.filter(type => !selected.includes(type))].join(" ");
  for (const type of names) {
    const box = groupControl(grid, "skip_" + type, type, type);
    box.type = "checkbox";
    box.checked = selected.includes(type);
    box.setAttribute("role","switch");
    box.setAttribute("aria-describedby","group_bypass_hint");
    box.parentElement.className = "switch";
  }
  panel.append(legend,grid);
  row.append(panel);
}
function groupBypassTypes(row) {
  const panel = row.querySelector(".group-type-bypass");
  const chosen = new Set([...panel.querySelectorAll("input:checked")].map(box => box.value));
  return panel.dataset.order.split(" ").filter(type => chosen.has(type));
}
function addGroup(group = {}) {
  const row = document.createElement("details");
  row.className = "group-row";
  row.open = !group.name;
  const summary = document.createElement("summary");
  summary.append(document.createElement("strong"),document.createElement("small"));
  row.append(summary);
  row.oninput = () => describeGroup(row);
  const fields = document.createElement("div");
  fields.className = "group-fields";
  const name = groupControl(fields, "name", "群組名稱", group.name);
  name.placeholder = "media";
  name.oninput = () => refreshGroups();
  const path = groupControl(fields, "path", "連線路徑", group.path ?? "remote", groupPaths);
  path.setAttribute("aria-describedby","group_path_hint");
  for (const [key, caption, fallback] of [["concurrent", "每批並行數", "1"], ["threshold_ms", "回退門檻（毫秒）", "500"]]) {
    const input = groupControl(fields, key, caption, group[key]);
    input.placeholder = fallback;
    input.inputMode = "numeric";
  }
  const cache = groupControl(fields, "cache_entries", "群組快取筆數", group.cache_entries);
  cache.inputMode = "numeric";
  cache.placeholder = t("沿用全域設定");
  cache.setAttribute("aria-describedby","group_cache_hint");
  for (const [key,label] of groupCaps) {
    const field = groupControl(fields, key, label, group[key]);
    field.inputMode = "numeric";
    field.placeholder = t("沿用全域設定");
    field.setAttribute("aria-describedby","group_ttl_hint");
  }
  const list = document.createElement("div");
  for (const server of group.upstreams || [{}]) addEndpoint(list, server);
  const actions = document.createElement("div");
  actions.className = "group-actions";
  groupButton(actions, "append", "新增上游", () => addEndpoint(list));
  groupButton(actions, "delete", "移除群組", () => row.remove());
  row.append(fields);
  groupBypassFields(row, group.cache_bypass_types);
  retryFields(row, group);
  for (const list of groupAnswerLists) groupAnswerScope(row, group[list.key], list);
  row.append(list, actions);
  groupList.append(row);
  return name;
}
el("add_group").onclick = () => {
  addGroup().focus();
  refreshGroups();
  note(t("草稿已變更，請重新檢查。"));
};
function readGroups() {
  const read = (row, key) => row.querySelector('[data-field="' + key + '"]').value.trim();
  function number(text) {
    if (!/^\d+$/.test(text) || !Number.isSafeInteger(Number(text))) throw Error(t("請填寫整數。"));
    return Number(text);
  }
  return [...groupList.children].map(row => {
    const group = {name:read(row, "name"), path:read(row, "path")};
    for (const key of ["concurrent", "threshold_ms"]) {
      const text = read(row, key);
      if (text) group[key] = number(text);
    }
    const capacity = read(row,"cache_entries");
    if (capacity !== "") {
      const entries = number(capacity);
      if (entries > 1000000 || entries % 64 !== 0) throw Error(t("群組快取筆數須為 0 或 64 的倍數，最多 1000000"));
      group.cache_entries = entries;
    }
    const skip = groupBypassTypes(row);
    if (skip.length) {
      if (!(group.cache_entries ?? Number(el("cache_entries").value))) {
        throw Error(t("設定群組略過類型前，請先啟用該群組的快取"));
      }
      group.cache_bypass_types = skip;
    }
    for (const [key] of groupCaps) {
      const text = read(row, key);
      if (!text) continue;
      const cap = number(text);
      if (cap < 1 || cap > 86400) throw Error(t(key === "cache_ttl_max" ?
        "快取 TTL 上限須為 1 至 86400 秒" : "轉送回覆的 TTL 上限須為 1 至 86400 秒"));
      if (key === "cache_ttl_max" && !(group.cache_entries ?? Number(el("cache_entries").value))) {
        throw Error(t("設定群組快取 TTL 上限前，請先啟用該群組的快取"));
      }
      group[key] = cap;
    }
    group.upstreams = [...row.querySelectorAll(".endpoint")].map(item => {
      const server = {port:number(read(item, "port"))};
      for (const key of ["transport", "server_name", "dial_ip"]) server[key] = read(item, key);
      const path = read(item, "doh_path");
      if (hasHttpPath(server.transport) && path) server.doh_path = path;
      readConnection(server, item.querySelector('[data-field="idle_timeout"]'), item.querySelector('[data-field="enable_pipeline"]'));
      return server;
    });
    const custom = row.querySelector('[data-field="custom_retries"]');
    if (custom.checked) {
      if (group.upstreams.length <= (group.concurrent ?? 1)) throw Error(t("指定備援回覆碼需要至少兩批上游"));
      group.retry_rcodes = custom.dataset.order.split(" ").filter(code =>
        row.querySelector('[data-field="' + code + '"]').checked);
    }
    const empty = row.querySelector('[data-field="retry_empty_address"]');
    if (empty.checked && group.upstreams.length <= (group.concurrent ?? 1))
      throw Error(t("空位址備援需要至少兩批上游"));
    if (empty.checked || empty.dataset.explicit === "false") group.retry_empty_address = empty.checked;
    if (empty.checked) {
      const scope = read(row, "retry_address_type");
      if (!["both","A","AAAA"].includes(scope)) throw Error(t("請選擇空位址備援類型"));
      if (scope !== "both") group.retry_address_type = scope;
    }
    const typed = row.querySelector(".nodata-retries");
    const missing = typed.dataset.order.split(" ").filter(type =>
      typed.querySelector('[data-field="nodata_' + type + '"]').checked);
    if (missing.length) {
      if (group.upstreams.length <= (group.concurrent ?? 1)) throw Error(t("按類型備援需要至少兩批上游"));
      group.retry_nodata_types = missing;
    }
    const standby = row.querySelector('[data-field="always_standby"]');
    if (standby.checked && group.upstreams.length <= (group.concurrent ?? 1))
      throw Error(t("同步待命需要至少兩批上游"));
    if (standby.checked || standby.dataset.explicit === "false") group.always_standby = standby.checked;
    for (const {control,key,error} of groupAnswerLists) {
      if (!row.querySelector('[data-field="' + control + '"]').checked) continue;
      const entries = read(row,key).split("\n").map(line => line.trim()).filter(Boolean);
      if (!entries.length || entries.length > 64) throw Error(t(error));
      group[key] = entries;
    }
    return group;
  });
}
// Subpages only change visibility. All policy fields remain in the same form.
const subnavs = document.querySelectorAll(".subnav");
const panes = new Map(), scrollPositions = new Map();
let currentView = "";
function scrollKey() {
  return panes.get(currentView) || currentView;
}
function rememberScroll() {
  if (data && currentView) scrollPositions.set(scrollKey(), el("pages").scrollTop);
}
function restoreScroll() {
  el("pages").scrollTop = scrollPositions.get(scrollKey()) || 0;
}
function fitTabs(nav) {
  const strip = nav.parentElement;
  if (!strip.clientWidth) return;
  // Measure the contents independently of the space occupied by the arrows.
  const width = nav.lastElementChild.offsetLeft + nav.lastElementChild.offsetWidth + nav.firstElementChild.offsetLeft;
  strip.classList.toggle("overflow", width > strip.clientWidth + 1);
  const selected = nav.querySelector("[aria-selected=true]");
  const start = selected.offsetLeft - 4, end = start + selected.offsetWidth + 8;
  if (start < nav.scrollLeft) nav.scrollLeft = start;
  else if (end > nav.scrollLeft + nav.clientWidth) nav.scrollLeft = end - nav.clientWidth;
}
function selectPanel(nav, selected) {
  const view = nav.closest("section").id;
  if (currentView === view) rememberScroll();
  for (const button of nav.children) {
    const current = selected === button;
    button.setAttribute("aria-selected", String(current));
    button.tabIndex = current ? 0 : -1;
    el(button.getAttribute("aria-controls")).hidden = !current;
  }
  panes.set(view,selected.getAttribute("aria-controls"));
  if (view === "runtime") el("refresh_status").hidden = selected.id === "show_series";
  if (selected.id === "show_priority") drawRules();
  if (selected.id === "show_ad_import") listSources();
  fitTabs(nav);
  if (currentView === view) restoreScroll();
}
for (const nav of subnavs) {
  const items = Array.from(nav.children);
  panes.set(nav.closest("section").id,items[0].getAttribute("aria-controls"));
  function move(step) {
    const active = items.findIndex(item => item.tabIndex === 0);
    const next = items[(active + step + items.length) % items.length];
    selectPanel(nav,next);
    next.focus({preventScroll:true});
  }
  for (const button of items) {
    button.onclick = () => selectPanel(nav,button);
    button.onkeydown = e => {
      if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
      const offset = {ArrowLeft:-1, ArrowRight:1, Home:-items.indexOf(button), End:items.length-1-items.indexOf(button)}[e.key];
      if (offset === undefined) return;
      e.preventDefault();
      move(offset);
    };
  }
  nav.previousElementSibling.onclick = () => move(-1);
  nav.nextElementSibling.onclick = () => move(1);
  new ResizeObserver(() => fitTabs(nav)).observe(nav.parentElement);
}

// Keep the original textarea authoritative, even for unsupported or unfinished
// lines. Only the selected raw line changes. Never parse a regexp as JS.
const source = el("ordered_rules"), finder = el("rule_search"), pageSize = 40;
let rulePage = 0;
function ruleMode(raw) {
  el("rule_browser").hidden = raw;
  el("rule_source").hidden = !raw;
  finder.disabled = el("rule_add").hidden = raw;
  el("mode_text").textContent = t(raw ? "清單模式" : "原文編輯");
  drawRules();
}
el("rule_mode").onclick = () => ruleMode(el("rule_source").hidden);
finder.oninput = () => { rulePage = 0; drawRules(); };
function turnPage(step) {
  rulePage += step;
  drawRules();
  el("pages").scrollTop = 0;
  finder.focus();
}
el("rule_prev").onclick = () => turnPage(-1);
el("rule_next").onclick = () => turnPage(1);

function updateField(field, value) {
  if (field.value === value) return;
  field.value = value;
  field.dispatchEvent(new Event("input", {bubbles:true}));
}
function splitRule(line) {
  if (line === "nxdomain qtype:65") return {action:"nxdomain", kind:"qtype", value:"65"};
  const match = /^(local|remote|gray|fallback|nodata|refused|nxdomain|group:[a-z][a-z0-9-]{0,31}) (?:qtype:(A|AAAA|HTTPS|SVCB|CNAME|MX|TXT|SRV|CAA|NS|SOA) )?(domain|full|keyword|wildcard|regexp):(.+)$/.exec(line);
  if (!match) return null;
  const [,action,qtype,kind,value] = match;
  return {action,qtype,kind,value};
}
function drawRules() {
  const rows = el("rule_rows");
  rows.replaceChildren();
  if (!data || !el("rule_source").hidden) return;
  const lines = source.value.split("\n"), matches = [];
  const search = finder.value.trim().toLowerCase();
  let total = 0;
  for (const [index, line] of lines.entries()) {
    if (!line.trim()) continue;
    total++;
    if (!search || line.toLowerCase().includes(search)) matches.push({index, number:total});
  }
  const size = matches.length, pages = Math.ceil(size / pageSize);
  rulePage = Math.max(0, Math.min(rulePage, pages - 1));
  el("rule_count").textContent = t("{0} / {1} 條規則", size, total);
  el("rule_pager").hidden = pages < 2;
  el("rule_page").textContent = (rulePage + 1) + " / " + pages;
  el("rule_prev").disabled = rulePage === 0;
  el("rule_next").disabled = rulePage + 1 >= pages;
  if (!size) rows.textContent = t(search ? "沒有符合的規則" : "尚無優先規則，可新增規則或匯入清單。");
  const start = rulePage * pageSize;
  for (const {index, number} of matches.slice(start, start + pageSize)) {
    const line = lines[index], parsed = splitRule(line.trim());
    const row = document.createElement("div");
    row.className = "rule-row";
    const edit = document.createElement("button");
    edit.className = "rule-edit";
    const ordinal = document.createElement("span"), info = document.createElement("span");
    const title = document.createElement("strong"), detail = document.createElement("small");
    ordinal.textContent = "#" + number;
    title.textContent = parsed ? parsed.value : line;
    title.title = title.textContent;
    detail.textContent = parsed ? [parsed.qtype,parsed.kind].filter(Boolean).join(" · ") + "  →  " + parsed.action : t("原文編輯");
    info.append(title, detail);
    edit.append(ordinal, info);
    edit.onclick = () => {
      if (parsed) return editRule(index, parsed);
      ruleMode(true);
      const offset = lines.slice(0,index).join("\n").length + (index ? 1 : 0);
      source.focus();
      source.setSelectionRange(offset, offset + line.length);
    };
    row.append(edit);
    for (const step of [-1, 1]) {
      const move = document.createElement("button");
      move.className = "rule-move";
      move.textContent = step < 0 ? "↑" : "↓";
      move.title = t(step < 0 ? "上移" : "下移") + " #" + number;
      move.setAttribute("aria-label", move.title);
      const to = number - 1 + step;
      move.disabled = !!search || !matches[to];
      move.onclick = () => {
        const other = matches[to].index;
        [lines[index], lines[other]] = [lines[other], lines[index]];
        rulePage = Math.floor(to / pageSize);
        updateField(source, lines.join("\n"));
        rows.children[to % pageSize].firstElementChild.focus();
      };
      row.append(move);
    }
    rows.append(row);
  }
}

const ruleDialog = el("rule_dialog"), kind = el("rule_kind"), target = el("rule_target"), pattern = el("rule_value");
const ruleQtype = el("rule_qtype");
const replyLabels = new Map([
  ["nodata", "NODATA · 空回答"], ["refused", "REFUSED · 拒絕查詢"], ["nxdomain", "NXDOMAIN · 網域不存在"]
]);
function rulePreview() {
  const special = kind.value === "qtype";
  pattern.disabled = target.disabled = ruleQtype.disabled = special;
  const incompatible = !special && target.value === "nxdomain" && !!ruleQtype.value;
  el("rule_apply").disabled = incompatible;
  el("rule_conflict").hidden = !incompatible;
  ruleQtype.setAttribute("aria-invalid", String(incompatible));
  const reply = !special && replyLabels.has(target.value);
  el("rule_reply_hint").hidden = !reply;
  if (reply) target.setAttribute("aria-describedby", incompatible ? "rule_reply_hint rule_conflict" : "rule_reply_hint");
  else target.removeAttribute("aria-describedby");
  ruleQtype.setAttribute("aria-describedby", incompatible ? "rule_scope_hint rule_conflict" : "rule_scope_hint");
  el("rule_scope").hidden = special;
  pattern.hidden = target.parentElement.hidden = pattern.labels[0].hidden = special;
  el("rule_example").textContent = special ? "nxdomain qtype:65" :
    target.value + " " + (ruleQtype.value ? "qtype:" + ruleQtype.value + " " : "") + kind.value + ":" + pattern.value;
}
ruleQtype.onchange = kind.onchange = target.onchange = pattern.oninput = rulePreview;
function clearRule() {
  ruleDialog.close();
  target.replaceChildren(document.createElement("option"));
  el("rule_position").value = "";
  el("rule_position").removeAttribute("max");
  ruleQtype.value = pattern.value = el("rule_example").textContent = el("rule_heading").textContent = "";
  el("rule_form").onsubmit = el("rule_delete").onclick = null;
}
el("rule_cancel").onclick = clearRule;
ruleDialog.oncancel = clearRule;
el("rule_add").onclick = () => editRule(-1);
function revealRule(dest) {
  finder.value = "";
  rulePage = Math.floor(dest / pageSize);
  el("go_routing").click();
  ruleMode(false);
  el("show_priority").click();
  const button = el("rule_rows").children[dest % pageSize]?.firstElementChild;
  button?.focus({preventScroll:true});
  button?.scrollIntoView({block:"nearest"});
}
function editRule(index, parsed, fromLog = "") {
  const lines = source.value.split("\n");
  // Positions use the same nonempty line numbers as the policy serializer.
  const slots = [];
  for (const [i, line] of lines.entries()) if (line.trim()) slots.push(i);
  const position = el("rule_position");
  const original = parsed ? slots.indexOf(index) : slots.length;
  position.max = String(slots.length + (parsed ? 0 : 1));
  position.value = fromLog ? "1" : String(original + 1);
  position.disabled = !!parsed && !!finder.value.trim();
  el("rule_heading").textContent = t(parsed ? "編輯規則" : "新增規則");
  el("rule_delete").hidden = !parsed;
  const targets = new Set(["remote","local","gray","fallback"]);
  for (const option of el("default_groups").children) targets.add(option.value);
  for (const action of replyLabels.keys()) targets.add(action);
  const chosen = parsed && parsed.kind !== "qtype" ? parsed.action : "remote";
  targets.add(chosen);
  target.replaceChildren();
  for (const value of targets) target.append(new Option(replyLabels.has(value) ? t(replyLabels.get(value)) : value, value));
  target.value = chosen;
  kind.value = parsed?.kind || (fromLog ? "full" : "domain");
  ruleQtype.value = parsed?.qtype || "";
  pattern.value = parsed?.value || fromLog;
  rulePreview();
  function apply(remove) {
    const dest = position.disabled ? original : position.valueAsNumber - 1;
    if (!remove && (!Number.isInteger(dest) || dest < 0 || dest >= Number(position.max))) return;
    if (remove) lines.splice(index, 1);
    else {
      const next = el("rule_example").textContent;
      if (parsed) {
        // Shift rule text only. Blank lines in the raw buffer stay in place.
        const step = Math.sign(dest - original);
        for (let i = original; i !== dest; i += step) lines[slots[i]] = lines[slots[i + step]];
        lines[slots[dest]] = next;
      } else {
        if (!source.value) lines.length = 0;
        lines.splice(slots[dest] ?? lines.length, 0, next);
        finder.value = "";
      }
      if (!position.disabled) rulePage = Math.floor(dest / pageSize);
    }
    const reveal = !remove && !position.disabled;
    clearRule();
    updateField(source, lines.join("\n"));
    if (fromLog) return revealRule(dest);
    if (reveal) el("rule_rows").children[dest % pageSize]?.scrollIntoView({block:"nearest"});
  }
  el("rule_form").onsubmit = e => { e.preventDefault(); rulePreview(); if (!el("rule_apply").disabled) apply(false); };
  el("rule_delete").onclick = () => apply(true);
  ruleDialog.showModal();
  (pattern.disabled ? kind : pattern).focus();
}

// Enlarged editing is transactional. Cancel leaves even invalid input intact.
const textDialog = el("text_dialog"), buffer = el("text_value");
const textSearch = el("text_find");
const resetTextSearch = textFinder(buffer, textSearch, el("text_match"), el("text_next"), el("text_prev"));
textDialog.onkeydown = e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f" && !e.altKey && !e.isComposing) {
    e.preventDefault();
    textSearch.focus();
    textSearch.select();
  }
};
function clearText() {
  textSearch.value = "";
  resetTextSearch();
  textDialog.close();
  buffer.value = el("text_title").textContent = el("text_count").textContent = "";
  el("text_apply").onclick = null;
}
textDialog.oncancel = el("text_cancel").onclick = clearText;
buffer.oninput = () => {
  resetTextSearch();
  el("text_count").textContent = t("{0} 個非空白行", buffer.value.split("\n").filter(s => s.trim()).length);
};
for (const field of document.querySelectorAll("#pages textarea")) {
  const label = field.labels[0];
  if (!label) continue;
  const expand = document.createElement("button");
  expand.className = "expand";
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox","0 0 24 24");
  svg.setAttribute("aria-hidden","true");
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("d","M14 4h6v6m0-6-7 7M10 20H4v-6m0 6 7-7");
  svg.append(path);
  expand.append(svg);
  expand.onclick = () => {
    el("text_title").textContent = label.textContent;
    buffer.value = field.value;
    buffer.oninput();
    el("text_apply").onclick = () => {
      updateField(field, buffer.value);
      clearText();
    };
    textDialog.showModal();
    buffer.focus();
  };
  expand.dataset.expand = field.id;
  label.after(expand);
}
function resetEditors() {
  finder.value = "";
  rulePage = 0;
  ruleMode(false);
  if (!data) {
    clearRule();
    clearText();
    el("rule_page").textContent = el("rule_count").textContent = "";
    for (const nav of subnavs) selectPanel(nav, nav.firstElementChild);
  }
}

const tlsPorts = ["dot_port","doh_port","doq_port"];
function port(id) {
  const raw = el(id).value.trim();
  if (!/^[0-9]{1,5}$/.test(raw)) throw Error(t("埠號必須為整數。"));
  return Number(raw);
}
function fill() {
  forgetSet();
  el("set_hash").value = "";
  el("test_result").textContent = el("batch_result").textContent = "";
  forgetImport();
  const v = data.settings, f = v.filter || {};

  el("enabled").checked = f.enabled === true;
  el("sourceId").value = el("expectedHash").value = "";
  el("importStatus").textContent = "";
  resetTypedRule();
  el("rules").value = (f.rules || []).join("\n");
  el("cname_domains").value = (f.cname_domains || []).join("\n");
  el("response").value = f.response || "nxdomain";
  groupList.replaceChildren();
  for (const group of v.upstream_groups || []) addGroup(group);
  refreshGroups(v.default);
  el("fallback").value = v.default;
  el("ordered_rules").value = (v.ordered_rules || []).join("\n");
  for (const k of secondary) {
    el(k + "_enabled").checked = !!v[k];
    el(k + "_enabled").onchange();
    for (const field of upstreamFields) {
      el(k + "_" + field).value = String(v[k]?.[field] ?? (field === "transport" ? "doh" : ""));
    }
  }
  el("proxy").checked = v.remote_path !== "direct";
  el("lanProxy").checked = !!v.remote_path.lan_socks5;
  el("lanProxy").disabled = !el("proxy").checked;
  el("address").value = v.remote_path.lan_socks5 || v.remote_path.socks5 || "";
  el("address").disabled = !el("proxy").checked;
  el("querylog").checked = v.query_log === true;
  for (const flag of recordFlags) el(flag).checked = v.records?.[flag] === true;
  el("listen_port").value = String(v.listen_port);
  el("tls_ports").hidden = !v.client_tls;
  el("tls_missing").hidden = !!v.client_tls;
  for (const id of tlsPorts) el(id).value = String(v.client_tls?.[id] ?? "");
  for (const k of ["local", "remote"]) {
    for (const field of upstreamFields) el(k + "_" + field).value = String(v[k][field]);
    el(k).value = v[k + "_domains"].join("\n");
    el(k + "Name").textContent = v[k].server_name;
  }
  for (const [group, keys] of Object.entries(lists)) {
    for (const key of keys) el(key).value = (v[group]?.[key] || []).join("\n");
  }
  for (const k of ["local", "remote", ...secondary]) {
    el(k + "_doh_path").value = v[k]?.doh_path ?? "";
    el(k + "_idle_timeout").value = String(v[k]?.idle_timeout ?? "");
    fillPipeline(el(k + "_enable_pipeline"), v[k]);
    el(k + "_transport").onchange();
  }
  for (const [key, initial] of Object.entries(resolutionFlags)) el(key).checked = v.resolution?.[key] ?? initial;
  for (const box of bypassTypes) box.checked = (v.resolution?.cache_bypass_types || []).includes(box.value);
  for (const key of numbers) el(key).value = String(v.resolution?.[key] ?? "");
  if (el("clear_logs").disabled) {
    logHint();
    el("refresh").disabled = !data.logs;
  }
  adSearch.value = "";
  el("version").textContent = data.revision ? t("草稿 {0}", data.revision) : t("初始策略");
  updateCount();
  resetEditors();
  for (const expand of document.querySelectorAll("[data-expand]")) {
    expand.title = t("放大編輯") + " · " + el(expand.dataset.expand).labels[0].textContent;
    expand.setAttribute("aria-label", expand.title);
  }
  rememberForm();
}
function settings() {
  const names = k => el(k).value.split("\n").map(x => x.trim()).filter(Boolean);
  const next = {
    filter: {enabled: el("enabled").checked, rules: el("rules").value ? el("rules").value.split("\n") : [],
             response: el("response").value},
    default: el("fallback").value, local_domains: names("local"), remote_domains: names("remote"),
    remote_path: el("proxy").checked ? {[el("lanProxy").checked ? "lan_socks5" : "socks5"]: el("address").value.trim()} : "direct",
    query_log: el("querylog").checked
  };
  const targets = names("cname_domains");
  if (targets.length || data.settings.filter?.cname_domains) next.filter.cname_domains = targets;
  if (groupList.children.length || data.settings.upstream_groups) next.upstream_groups = readGroups();
  next.listen_port = port("listen_port");
  if (data.settings.client_tls) {
    next.client_tls = {...data.settings.client_tls};
    for (const id of tlsPorts) {
      if (el(id).value.trim()) next.client_tls[id] = port(id);
      else if (id in next.client_tls) next.client_tls[id] = null;
    }
  }
  if (el("ordered_rules").value || data.settings.ordered_rules) next.ordered_rules = names("ordered_rules");
  for (const k of ["local", "remote", ...secondary]) {
    if (secondary.includes(k) && !el(k + "_enabled").checked) {
      if (data.settings[k]) next[k] = null;
      continue;
    }
    next[k] = {};
    for (const field of upstreamFields) {
      const id = k + "_" + field;
      next[k][field] = field === "port" ? port(id) : el(id).value.trim();
    }
    const path = el(k + "_doh_path").value.trim();
    if (hasHttpPath(next[k].transport) && path) next[k].doh_path = path;
    readConnection(next[k], el(k + "_idle_timeout"), el(k + "_enable_pipeline"));
    // Primary endpoints merge partial patches. Secondaries and groups replace whole objects.
    if (!secondary.includes(k)) for (const field of ["doh_path","idle_timeout","enable_pipeline"]) {
      if (!(field in next[k]) && data.settings[k]?.[field] != null) next[k][field] = null;
    }
  }
  if (next.remote_path === "direct" && next.upstream_groups?.some(g => g.path === "require_socks5")) {
    throw Error(t("群組要求 SOCKS5，請啟用境外代理"));
  }
  if (next.remote_path !== "direct") {
    const viaProxy = [next.remote, next.remote_secondary];
    for (const group of next.upstream_groups || []) {
      if (group.path === "remote" || group.path === "require_socks5") viaProxy.push(...group.upstreams);
    }
    if (viaProxy.some(s => s?.transport === "doh3" || s?.transport === "doq")) {
      throw Error(t("SOCKS5 路徑不支援 DoH3 或 DoQ。請檢查境外上游及沿用境外路徑的群組。"));
    }
  }
  for (const [group, keys] of Object.entries(lists)) {
    const values = {...data.settings[group]};
    for (const key of keys) {
      // Preserve original spacing in unchanged records and omit unused defaults.
      if (el(key).value !== (values[key] || []).join("\n")) {
        values[key] = key === "local_rr" ? el(key).value.split("\n").filter(line => line.trim()) : names(key);
      }
    }
    if (group === "records") {
      for (const flag of recordFlags) {
        if (el(flag).checked !== (values[flag] ?? false)) values[flag] = el(flag).checked;
      }
    }
    if (group === "resolution") {
      // Preserve the order of existing choices, including on unrelated edits.
      const original = values.cache_bypass_types || [];
      if (bypassTypes.some(box => box.checked !== original.includes(box.value))) {
        const chosen = bypassTypes.filter(box => box.checked).map(box => box.value);
        values.cache_bypass_types = original.filter(type => chosen.includes(type))
          .concat(chosen.filter(type => !original.includes(type)));
      }
      for (const [key, initial] of Object.entries(resolutionFlags)) {
        if (el(key).checked !== (values[key] ?? initial)) {
          values[key] = el(key).checked === initial ? null : el(key).checked;
        }
      }
      for (const key of numbers) {
        const text = el(key).value.trim();
        if (text === String(values[key] ?? "")) continue;
        if (text && !/^\d+$/.test(text)) throw Error(t("請填寫整數。"));
        if (text && !Number.isSafeInteger(Number(text))) throw Error(t("數值超出範圍。"));
        if (routeSizes.includes(key) && text && (Number(text) > 1000000 || Number(text) % 64 !== 0))
          throw Error(t("路徑快取筆數須為 0 或 64 的倍數，最多 1000000"));
        if (["cache_ttl_max","response_ttl_max"].includes(key) && text && (Number(text) < 1 || Number(text) > 86400)) {
          throw Error(t(key === "cache_ttl_max" ? "快取 TTL 上限須為 1 至 86400 秒" : "轉送回覆的 TTL 上限須為 1 至 86400 秒"));
        }
        values[key] = text ? Number(text) : null;
      }
    }
    if (Object.keys(values).length) next[group] = values;
  }
  return next;
}
// Compare raw controls, including invalid edits and dynamically added endpoints.
// Diagnostic, import-preview and search fields are not part of a saved draft.
let baseline = [], metricsSequence = 0;
function draftValues() {
  const fields = document.querySelectorAll("#pages input,#pages textarea,#pages select");
  return Array.from(fields)
    .filter(f => f.type !== "file" && !f.closest("#typed_filter,#live_panel,#series,#route_test,#set_import,#saved_drafts")
      && !["sourceId","expectedHash","search","rule_search","ad_search","log_result","log_cache"].includes(f.id))
    .map(f => f.type === "checkbox" ? f.checked : f.value);
}
function trackEdits() {
  if (!data) return;
  const values = draftValues();
  const dirty = values.length !== baseline.length || values.some((value, i) => value !== baseline[i]);
  el("edit_state").textContent = dirty ? t("有未儲存編輯") : "";
  el("edit_state").classList.toggle("warn", dirty);
}
function rememberForm() {
  baseline = draftValues();
  el("edit_state").textContent = "";
  el("edit_state").classList.toggle("warn", false);
  const v = data.settings;
  el("loaded_policy").textContent = el("version").textContent;
  el("policy_detail").textContent = t("預設 {0} · {1} 個群組 · {2} 條優先規則",
    v.default, v.upstream_groups?.length || 0, v.ordered_rules?.length || 0);
  for (const key of ["local","remote"]) {
    el("summary_" + key).textContent = v[key].server_name;
    const transport = {"dot":"DoT","doh":"DoH","doh3":"DoH3","doq":"DoQ"}[v[key].transport];
    const path = key === "remote" && v.remote_path !== "direct" ? "SOCKS5" : t("直連");
    el(key + "_link").textContent = transport + " · " + v[key].port + " · " + path;
  }
}
// A saved revision invalidates the previous comparison until status returns.
function markStatusPending() {
  for (const id of ["policy_state", "saved_state", "process_status"]) {
    el(id).textContent = t("讀取中…");
  }
}
function showService(state) {
  const active = state?.active, stale = active && state.revision !== data.revision;
  el("overview_title").classList.toggle("online", !!active);
  el("core_dot").classList.toggle("online", !!active);
  el("runtime_info").hidden = !active;
  el("overview_title").textContent = active ? t("MosDNS 運行中") : state ? t("獨立編輯器") : t("狀態無法讀取");
  el("overview_hint").textContent = active ? t("PID {0} · 尚未驗證解析就緒", active.pid)
    : state ? t("僅編輯策略，沒有受管 DNS 程序。") : t("請重新讀取服務狀態。");
  el("endpoint").textContent = active ? "127.0.0.1:" + active.listen_port : t("本機管理");
  el("active_endpoint").textContent = active ? el("endpoint").textContent : "";
  el("persistence").textContent = active ? t(active.cache_persistence ? "已啟用" : "未啟用") : "";
  if (active) {
    const s = active.uptime_seconds;
    el("uptime").textContent = t("{0} 時 {1} 分 {2} 秒", Math.floor(s/3600), Math.floor(s/60)%60, s%60);
  } else el("uptime").textContent = "";
  const label = stale ? t("版本已變更，請重新載入") : !state ? t("服務狀態未知") :
    !active ? t("僅供編輯") : state.pending ? t("已儲存，尚未套用") : t("與啟動設定一致");
  for (const id of ["policy_state","saved_state"]) {
    el(id).textContent = label;
    el(id).classList.toggle("warn", !!stale || !state || !!state.pending);
  }
}
function resetMetrics() {
  el("metrics_panel").hidden = el("overview_upstreams").hidden = true;
  el("overview_rows").replaceChildren();
  for (const key of ["total","blocked","failed","hits"]) el("metric_" + key).textContent = "";
  el("hit_detail").textContent = "";
  el("summary_load").disabled = !data?.logs;
  el("summary_hint").textContent = !data ? "" : data.logs ?
    t("手動讀取最近最多 500 筆查詢，不載入網域明細。") : t("未指定日誌來源。");
}
function clearOverview() {
  baseline = [];
  ++metricsSequence;
  resetMetrics();
  for (const id of ["overview_title","overview_hint","active_endpoint","persistence","uptime",
    "edit_state","policy_state","saved_state","loaded_policy","policy_detail","summary_local",
    "summary_remote","local_link","remote_link"]) el(id).textContent = "";
  el("runtime_info").hidden = true;
  el("overview_title").classList.toggle("online", false);
  el("core_dot").classList.toggle("online", false);
}
el("summary_load").onclick = async () => {
  if (!data?.logs) return;
  const session = generation, request = ++metricsSequence;
  resetMetrics();
  el("summary_load").disabled = true;
  el("summary_hint").textContent = t("讀取中…");
  try {
    const info = await api("metrics");
    if (generation !== session || request !== metricsSequence) return;
    const c = info.cache;
    const count = c ? c.hit + c.miss : 0;
    const hits = count ? (100 * c.hit / count).toFixed(1) + "%" : "—";
    for (const key of ["total","blocked","failed"]) el("metric_" + key).textContent = info[key];
    el("metric_hits").textContent = hits;
    el("hit_detail").textContent = count ? t("命中 {0} / {1} · 不含略過及未記錄的查詢", c.hit, count) : t("沒有可計算命中率的快取記錄。");
    el("summary_hint").textContent = info.total ? t("最近最多 500 筆 · 讀取於 {0}", new Date().toLocaleTimeString(language.value)) : t("尚無資料");
    el("metrics_panel").hidden = !info.total;
    const rows = info.upstreams?.rows || [];
    for (const row of rows) addForwardRow("overview_rows", row, true);
    el("overview_upstreams").hidden = !rows.length;
  } catch (e) {
    if (generation !== session || request !== metricsSequence) return;
    resetMetrics();
    el("summary_hint").textContent = e.message;
  } finally {
    if (generation === session && request === metricsSequence) el("summary_load").disabled = false;
  }
};
let statusSequence = 0;
function runtimeComparison(state) {
  const live = state.active, saved = state.saved;
  const out = el("process_status");
  out.replaceChildren();
  const head = document.createElement("div");
  head.className = "process-line";
  const title = document.createElement("strong"), cache = document.createElement("small");
  title.textContent = t("MosDNS · PID {0} · 已運行 {1} 秒", live.pid, live.uptime_seconds);
  cache.textContent = t(live.cache_persistence ? "已啟用快取持久化" : "未啟用快取持久化");
  head.append(title,cache);
  const comparison = document.createElement("div");
  comparison.className = "config-grid";
  comparison.setAttribute("role","table");
  comparison.setAttribute("aria-label",t("服務與策略"));
  function row(label, a, b, header = false) {
    const line = document.createElement("div");
    line.className = header ? "config-head" : a === b ? "same" : "different";
    line.setAttribute("role","row");
    for (const [index, value] of [label,a,b].entries()) {
      const cell = document.createElement("span");
      cell.setAttribute("role", header ? "columnheader" : index ? "cell" : "rowheader");
      cell.textContent = value;
      line.append(cell);
    }
    comparison.append(line);
  }
  row(t("設定項目"), t("運行中策略"), state.revision ? t("草稿 {0}",state.revision) : t("初始策略"), true);
  for (const [key, label] of [["listen_port","UDP/TCP"],["dot_port","DoT"],["doh_port","DoH"],["doq_port","DoQ"]]) {
    const address = cfg => cfg[key] ? "127.0.0.1:" + cfg[key] : "—";
    if (live[key] || saved[key]) row(label,address(live),address(saved));
  }
  for (const [key,label] of [["default","未分類網域"],["groups","上游群組"],["ordered_rules","優先規則"]]) {
    row(t(label),live[key],saved[key]);
  }
  const path = c => c.proxy ? "SOCKS5" : t("直連");
  row(t("境外路徑"),path(live),path(saved));
  row("SHA-256",live.config_sha256,saved.config_sha256);
  const summary = document.createElement("p");
  summary.textContent = t(state.pending ? "草稿與啟動設定不同，尚未套用。" : "草稿與啟動設定相同。");
  if (state.revision !== data.revision) summary.textContent += " " + t("版本已變更，請重新載入");
  out.append(head,summary,comparison);
}
async function loadStatus() {
  const session = generation, id = ++statusSequence;
  const out = el("process_status");
  try {
    const state = await api("status");
    if (session !== generation || id !== statusSequence) return;
    const active = state.active;
    showService(state);
    el("archive_check").hidden = !active;
    el("no_live").textContent = active ? "" : t("獨立編輯器，沒有受管核心。");
    el("live_panel").hidden = el("explain_active").hidden = el("verify_active").hidden = !active;
    el("change_panel").hidden = !active;
    if (state.revision !== data.revision) clearPlan();
    el("cache_plan").hidden = !active?.cache_persistence;
    if (active?.cache_persistence) {
      const cold = active.cache_next === "cold";
      el("skip_snapshot").hidden = cold;
      el("keep_snapshot").hidden = !cold;
      el("cache_state").textContent = t(active.snapshot_loaded ? "本次已讀取快照" : "本次為冷啟動")
        + " · " + t(cold ? "停止時不儲存快照" : "正常停止時儲存快照");
      const snap = active.snapshot;
      if (snap) {
        const reasons = {missing:"沒有快照", forced:"已指定略過快照", invalid:"快照損毀或不相容", future:"快照時間晚於系統時間"};
        const detail = reasons[snap.state] ? t(reasons[snap.state]) :
          t("啟動時可用 {0} 筆，略過 {1} 筆", snap.eligible, snap.skipped);
        el("cache_state").textContent += "\n" + detail +
          (snap.eligible ? " · " + t("當時剩餘 {0}–{1} 秒", snap.min_remaining_secs, snap.max_remaining_secs) : "");
      }
    }
    if (!active) {
      out.textContent = t("獨立編輯器，沒有受管核心。");
      return;
    }
    runtimeComparison(state);
  } catch (e) {
    if (session !== generation || id !== statusSequence) return;
    out.textContent = e.message;
    showService(null);
    el("no_live").textContent = t("狀態無法讀取");
    el("cache_plan").hidden = el("live_panel").hidden = el("change_panel").hidden = true;
    el("archive_check").hidden = el("explain_active").hidden = el("verify_active").hidden = true;
    clearPlan();
  }
}
el("reload_overview").onclick = el("refresh_status").onclick = loadStatus;
async function cacheNext(mode) {
  const session = generation;
  el("workspace").inert = true;
  try {
    await api("cache-next", {mode});
    if (session === generation) await loadStatus();
  } catch (e) {
    if (session === generation) el("cache_state").textContent = e.message;
  } finally {
    if (session === generation) el("workspace").inert = false;
  }
}
el("skip_snapshot").onclick = () => cacheNext("cold");
el("keep_snapshot").onclick = () => cacheNext("save");
const recordTypes = {1:"A", 2:"NS", 5:"CNAME", 6:"SOA", 12:"PTR", 15:"MX", 16:"TXT", 28:"AAAA", 33:"SRV", 64:"SVCB", 65:"HTTPS", 257:"CAA"};
function describeAnswer(result, queryName = "") {
  const lines = [result.transport.toUpperCase() + " · 127.0.0.1:" + result.listen_port +
    " · " + result.status + " (" + result.rcode + ") · " + (result.elapsed_us / 1000).toFixed(2) + " ms"];
  if (result.truncated) lines.push(t("回覆遭截斷，請改用 TCP 重試。"));
  else {
    for (const r of result.answers) {
      lines.push([r.owner, recordTypes[r.type] || "TYPE" + r.type, r.value ?? "…", "TTL " + r.ttl + " s"].join("  "));
    }
    if (result.answer_count > result.answers.length) lines.push(t("只顯示前 64 筆回答。"));
    else if (result.qtype === 15 && result.status === "NOERROR" && result.rcode === 0 &&
             result.truncated === false && result.answer_count === 1 && result.answers.length === 1 &&
             result.answers[0].type === 15 && result.answers[0].value === "0 ." &&
             queryName && result.answers[0].owner?.toLowerCase() === queryName.toLowerCase().replace(/\.$/,"") + ".") {
      lines.push(t("Null MX（0 .）明示不收信。"));
    } else if ([2,6,15,64,65,257].includes(result.qtype) && result.rcode === 0 &&
             !result.answers.some(r => r.type === result.qtype)) {
      lines.push(t("回覆未包含所查的 {0} 記錄。",recordTypes[result.qtype]));
    }
    const negative = result.negative_soa;
    if (negative && result.answer_count === 0 && !result.answers.length &&
        ((result.rcode === 0 && result.status === "NODATA") || (result.rcode === 3 && result.status === "NXDOMAIN")) &&
        [negative.ttl,negative.minimum].every(n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff) &&
        result.soa_ttl === Math.min(negative.ttl, negative.minimum)) {
      lines.push(t("負面回答的 SOA · TTL {0} 秒 · MINIMUM {1} 秒 · 較小值 {2} 秒。實際快取時間未知。",
        negative.ttl,negative.minimum,result.soa_ttl));
    } else if (negative !== undefined || result.soa_ttl != null) {
      lines.push(t("無法從這份回覆判定負快取時間。"));
    }
  }
  return lines.join("\n");
}
function describeDiagnostic(result) {
  const labels = {same:"回覆相同", different:"回覆不同", inconclusive:"無法比較"};
  const lines = ["127.0.0.1:" + result.listen_port];
  for (const item of result.families) {
    lines.push((item.qtype === 1 ? "A" : "AAAA") + " · " + t(labels[item.comparison]));
    for (const protocol of ["udp","tcp"]) {
      const r = item[protocol];
      const fields = [protocol.toUpperCase(), r.status, (r.elapsed_us / 1000).toFixed(2) + " ms"];
      if (r.addresses != null) fields.push(t("{0} 筆位址",r.addresses));
      if (r.min_ttl != null) fields.push("min TTL " + r.min_ttl + " s");
      if (r.soa_ttl != null) fields.push("SOA TTL ≤ " + r.soa_ttl + " s");
      lines.push(fields.join(" · "));
    }
  }
  lines.push(t("只比較回覆內容。相同的回覆仍可能是空答案或拒絕。"));
  return lines.join("\n");
}
// This is a viewer for tools/diagnose_series.py output. It never sends samples
// or re-runs the plan. Even a consistent report cannot authenticate its source.
const seriesGaps = new Map([["missing","缺測"],["incomplete","回覆不完整"],
  ["unconfirmed","雙協定未確認一致"],["unmeasured","未計時"]]);
const seriesFailures = new Map([["unexpected_answer","答案類別不符"],
  ...["invalid","unavailable","truncated","servfail","refused","formerr","notimp","other"]
    .map(key => [key,key.toUpperCase()])]);
const seriesLimits = new Map([["peak_limit","尖峰超限"],["p95_limit","P95 超限"],
  ["insufficient_p95","P95 樣本不足"]]);
const seriesRecovery = new Map([["unknown","復原未明"],["no_breach","未記錄異常"],
  ["insufficient","復原證據不足"],["failing","末輪異常"],["confirmed","第 {0} 輪確認復原"]]);

function parseSeries(text) {
  const check = valid => { if (!valid) throw Error(); };
  const record = obj => obj !== null && typeof obj === "object" && !Array.isArray(obj);
  const shape = (obj, fields) => check(record(obj) && Object.keys(obj).length === fields.length &&
    fields.every(field => Object.hasOwn(obj, field)));
  const count = (n, max, min = 0) => Number.isSafeInteger(n) && n >= min && n <= max;
  const report = JSON.parse(text);
  shape(report, ["rounds","groups","passed"]);
  const {rounds, groups} = report;
  check(count(rounds, 50000, 1) && Array.isArray(groups) && groups.length &&
    groups.length * rounds <= 200000);
  const queries = new Map();
  for (const group of groups) {
    shape(group, ["query_id","qtype","transport","usable","problems","peak_us","p95_us",
      "recovery","violations","passed"]);
    const {query_id:id, qtype, transport, usable, problems, peak_us:peak, p95_us:p95,
      recovery:r, violations, passed} = group;
    check(typeof id === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(id));
    check(["A","AAAA"].includes(qtype) && ["udp","tcp"].includes(transport));
    if (!queries.has(id)) queries.set(id, new Map());
    const rows = queries.get(id), key = qtype + " · " + transport.toUpperCase();
    check(!rows.has(key));
    rows.set(key, group);
    check(count(usable, rounds) && record(problems));
    let gaps = 0, failures = 0;
    for (const [problem, n] of Object.entries(problems)) {
      check(count(n, rounds, 1));
      if (seriesGaps.has(problem)) gaps += n;
      else {
        check(seriesFailures.has(problem));
        failures += n;
      }
    }
    check(usable + gaps + failures === rounds);
    check(usable ? count(peak, Number.MAX_SAFE_INTEGER) : peak === null);
    check(usable >= 20 ? count(p95, peak) : p95 === null);
    check(Array.isArray(violations) && new Set(violations).size === violations.length);
    for (const v of violations) {
      check(seriesLimits.has(v));
      if (v === "peak_limit") check(peak > 0);
      if (v === "p95_limit") check(p95 > 0);
      if (v === "insufficient_p95") check(p95 === null);
    }
    check(passed === (usable === rounds && violations.length === 0));

    shape(r, ["state","last_breach_round","last_gap_round","longest_breach_run","trailing_ok","confirmed_at_round"]);
    const {state,last_breach_round:b,last_gap_round:g,longest_breach_run:run,
      trailing_ok:tail,confirmed_at_round:at} = r;
    const slow = violations.includes("peak_limit");
    check(gaps ? count(g, rounds, gaps) : g === null);
    check(failures || slow ? count(b, rounds, failures + Number(slow)) : b === null);
    check(!b || b !== g);
    check(b ? count(run, Math.min(b, failures + (slow ? usable : 0)), 1) : run === 0);
    check(count(tail, usable) && tail === rounds - Math.max(b ?? 0, g ?? 0));
    if (state === "confirmed") check(b && count(at, rounds, rounds - tail + 2));
    else {
      check(at === null);
      const expected = !b ? (g ? "unknown" : "no_breach") :
        b === rounds ? "failing" : g === rounds ? "unknown" : "insufficient";
      check(state === expected);
    }
  }
  check(report.passed === groups.every(g => g.passed));
  check(Array.from(queries.values()).every(rows => rows.size === 4));
  // The writer emits only ASCII tokens and unsigned integers. Comparing its
  // representation also rejects duplicate JSON keys and rounded fractions.
  check(JSON.stringify(report) === text.replace(/[ \t\n\r]/g, ""));
  return {queries, rounds, failed:groups.filter(g => !g.passed).length,
    short:groups.filter(g => g.p95_us === null).length};
}

let seriesReport, seriesRead = 0;
function clearSeries(message = "") {
  ++seriesRead;
  seriesReport = undefined;
  el("series_result").hidden = true;
  el("series_clear").disabled = true;
  el("series_file").value = "";
  el("series_query").replaceChildren();
  el("series_groups").replaceChildren();
  el("series_status").textContent = message;
  el("series_status").classList.toggle("bad", false);
}
function drawSeries() {
  const list = el("series_groups");
  list.replaceChildren();
  const rows = seriesReport?.queries.get(el("series_query").value);
  if (!rows) return;
  function add(parent, tag, text) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    parent.append(node);
    return node;
  }
  for (const [key, g] of rows) {
    const item = add(list,"article"), title = add(item,"div");
    title.className = "row";
    add(title,"h3",key);
    const verdict = g.passed ? (g.p95_us === null ? "P95 樣本不足" : "符合報告條件，來源未驗證") : "報告未通過";
    add(title,"strong",t(verdict)).classList.toggle("bad", !g.passed);
    const numbers = add(item,"dl"), r = g.recovery;
    function metric(label, value) {
      const pair = add(numbers,"div");
      add(pair,"dt",label);
      add(pair,"dd",value ?? "—");
    }
    metric(t("有效樣本"), g.usable + " / " + seriesReport.rounds);
    metric(t("尖峰"), g.peak_us === null ? t("無測量值") : g.peak_us + " μs");
    metric("P95", g.p95_us === null ? t("樣本不足") : g.p95_us + " μs");
    metric(t("復原紀錄"), t(seriesRecovery.get(r.state),r.confirmed_at_round));
    metric(t("最後異常輪次"),r.last_breach_round);
    metric(t("最後缺證輪次"),r.last_gap_round);
    metric(t("最長連續異常"),r.longest_breach_run);
    metric(t("末段連續合格"),r.trailing_ok);
    const issues = Object.entries(g.problems).map(([problem,n]) =>
      t("{0} × {1}",t(seriesGaps.get(problem) || seriesFailures.get(problem)),n));
    for (const limit of g.violations) issues.push(t(seriesLimits.get(limit)));
    if (issues.length) add(item,"p",issues.join(" · ")).className = "bad";
  }
}
el("series_query").onchange = drawSeries;
el("series_clear").onclick = () => {
  clearSeries(t("已清除本頁報告。"));
  el("series_open").focus();
};
el("series_open").onclick = () => {
  clearSeries();
  el("series_file").click();
};
el("series_file").onchange = async () => {
  const file = el("series_file").files[0];
  clearSeries();
  if (!file || !data) return;
  const request = seriesRead, status = el("series_status");
  el("series_clear").disabled = false;
  status.textContent = t("讀取中…");
  try {
    if (!file.size || file.size > 4 * 1024 * 1024) throw Error();
    const bytes = await file.arrayBuffer();
    if (request !== seriesRead) return;
    if (bytes.byteLength !== file.size) throw Error();
    seriesReport = parseSeries(new TextDecoder("utf-8",{fatal:true}).decode(bytes));
    const {queries,rounds,failed,short} = seriesReport;
    const select = el("series_query");
    for (const id of queries.keys()) {
      const option = document.createElement("option");
      option.value = option.textContent = id;
      select.append(option);
    }
    drawSeries();
    el("series_result").hidden = false;
    status.textContent = t("來源未驗證 · 每組 {0} 輪 · 共 {1} 組 · {2} 組未通過 · {3} 組 P95 樣本不足",
      rounds,queries.size*4,failed,short);
    status.classList.toggle("bad", failed > 0);
  } catch {
    if (request !== seriesRead) return;
    clearSeries(t("無法讀取報告。請確認檔案大小、格式及各組資料是否完整一致。"));
    status.classList.toggle("bad", true);
  }
};

el("live_send").onclick = () => sendLive(false);
el("live_diagnose").onclick = () => sendLive(true);
async function sendLive(diagnose) {
  const session = generation, output = el("live_result");
  el("workspace").inert = true;
  output.classList.toggle("bad", false);
  output.textContent = t("查詢中…");
  try {
    const name = el("live_name").value.trim();
    const result = diagnose ? await api("diagnose", {name}) :
      await api("query", {name, qtype:el("live_kind").value, transport:el("live_transport").value});
    if (session === generation) output.textContent = diagnose ? describeDiagnostic(result) : describeAnswer(result, name);
  } catch (e) {
    if (session === generation) {
      output.classList.toggle("bad", true);
      output.textContent = e.message;
    }
  } finally {
    if (session === generation) el("workspace").inert = false;
  }
}
function unlocking(busy) {
  el("unlock").disabled = el("secret").disabled = language.disabled = busy;
  el("login").setAttribute("aria-busy", String(busy));
}
el("login").onsubmit = async e => {
  e.preventDefault();
  if (el("unlock").disabled) return;
  unlocking(true);
  el("error").textContent = "";
  const session = ++generation;
  token = el("secret").value.trim();
  el("secret").value = "";
  try {
    const state = await api("state");
    if (session !== generation) return;
    data = state;
    resetMetrics();
    el("error").textContent = "";
    fill();
    await loadStatus();
    if (session !== generation) return;
    workspaceVisible(true);
  } catch {
    if (session !== generation) return;
    lock();
    el("error").textContent = t("無法開啟，請檢查金鑰和本機連線。");
  } finally {
    if (session === generation) unlocking(false);
  }
};
// Clear the current document synchronously, including hidden panels. A
// response from an earlier session must not repopulate this or a later one.
function lock() {
  ++generation;
  unlocking(false);
  token = "";
  clearSeries();
  resetTypedRule();
  forgetImport();
  data = undefined;
  clearOverview();
  resetEditors();
  clearLogs();
  el("ad_sources").replaceChildren();
  el("ad_match").textContent = el("no_live").textContent = "";
  resetFind();
  scrollPositions.clear();
  workspaceVisible(false);
  el("workspace").inert = false;
  el("lanProxy").disabled = el("address").disabled = el("refresh").disabled = true;
  el("archive_check").hidden = true;
  el("cache_plan").hidden = el("live_panel").hidden = el("explain_active").hidden = el("verify_active").hidden = true;
  el("change_panel").hidden = true;
  clearPlan();
  resetReview();
  el("draft_id").replaceChildren(document.createElement("option"));
  el("tls_ports").hidden = true;
  el("tls_missing").hidden = false;
  el("keep_snapshot").hidden = true;
  el("skip_snapshot").hidden = false;
  el("report").hidden = el("comparison").hidden = true;
  el("toggle_feedback").hidden = true;
  showFeedback(false);
  groupList.replaceChildren();
  refreshGroups("remote");
  for (const field of document.querySelectorAll("input,textarea")) {
    delete field.dataset.explicitOff;
    if (field.type === "checkbox") field.checked = false;
    else field.value = "";
  }
  for (const field of document.querySelectorAll("select")) {
    if (field !== language) field.selectedIndex = 0;
  }
  forgetSet();
  for (const panel of document.querySelectorAll("details")) panel.open = false;
  for (const id of ["error", "count", "importStatus", "localName", "remoteName", "hint", "stats",
                    "top", "test_result", "active_result", "batch_result", "batch_active", "process_status", "cache_state", "live_result", "notice", "hashes", "before", "after"]) el(id).textContent = "";
  el("endpoint").textContent = t("本機管理");
  el("version").textContent = t("策略草稿");
  el("core_dot").classList.toggle("online", false);
}
el("logout").onclick = lock;
window.addEventListener("pagehide", lock);
// Theme and layout live only in this tab. Navigation never rebuilds form fields.
const shell = el("shell"), narrow = window.matchMedia("(max-width: 760px)");
const tabs = document.querySelectorAll("nav button");
const tablet = window.matchMedia("(min-width: 761px) and (max-width: 1020px)");
// Keep the user's choice within the current width range only.
let compact = tablet.matches;
tablet.addEventListener("change", () => { compact = tablet.matches; drawer(false); });
function drawer(open) {
  const mobile = narrow.matches;
  const shown = mobile && open;
  shell.classList.toggle("compact", compact && !mobile);
  shell.classList.toggle("menu", shown);
  el("rail").inert = mobile && !shown;
  el("stage").inert = shown;
  el("scrim").hidden = !shown;
  el("toggle_nav").setAttribute("aria-expanded", String(mobile ? shown : !compact));
  if (shown) el("close_nav").focus();
  else if (mobile && el("rail").contains(document.activeElement)) el("toggle_nav").focus();
}
function dismiss() {
  drawer(false);
  el("toggle_nav").focus();
}
el("toggle_nav").onclick = () => {
  if (!narrow.matches) compact = !compact;
  drawer(narrow.matches);
};
el("close_nav").onclick = el("scrim").onclick = dismiss;
narrow.addEventListener("change", () => drawer(false));
window.addEventListener("keydown", e => {
  if (el("scrim").hidden || e.isComposing) return;
  if (e.key === "Escape") dismiss();
  if (e.key === "Tab") {
    const first = el("close_nav"), last = el("theme_dark");
    if (document.activeElement === (e.shiftKey ? first : last)) {
      e.preventDefault();
      (e.shiftKey ? last : first).focus();
    }
  }
});
const themes = ["system", "light", "dark"];
for (const mode of themes) {
  const option = el("theme_" + mode);
  option.onclick = () => {
    document.documentElement.dataset.theme = mode;
    for (const value of themes) el("theme_" + value).setAttribute("aria-pressed", String(value === mode));
  };
}
function openView(button, refresh = true) {
  rememberScroll();
  const view = button.dataset.view;
  currentView = view;
  for (const tab of tabs) tab.setAttribute("aria-pressed", String(tab === button));
  for (const page of document.querySelectorAll("section")) page.hidden = page.id !== view;
  el("page_title").textContent = button.getAttribute("aria-label");
  drawer(false);
  restoreScroll();
  if (!shell.hidden) el("page_title").focus({preventScroll:true});
  el("reload_overview").hidden = view !== "overview";
  if (refresh && (view === "overview" || (view === "runtime" && panes.get(view) !== "series"))) loadStatus();
}
for (const tab of tabs) tab.onclick = () => openView(tab);
for (const target of ["routing","runtime","history"]) {
  el("go_" + target).onclick = () => openView(Array.from(tabs).find(b => b.dataset.view === target));
}
function workspaceVisible(show) {
  shell.hidden = el("workspace").hidden = el("logout").hidden = !show;
  el("login").hidden = show;
  el(show ? "rail_options" : "login_options").append(el("appearance"));
  openView(tabs[0], false);
  if (!show) el("secret").focus();
}
el("proxy").onchange = () => {
  el("lanProxy").disabled = el("address").disabled = !el("proxy").checked;
  if (!el("proxy").checked) el("lanProxy").checked = false;
};
// Keep just one unsaved change in this document. An undo touches only rules.
let lastImport;
function forgetImport() {
  lastImport = undefined;
  el("undoImport").hidden = true;
}
function clearTypedStatus() {
  el("typed_status").textContent = "";
  el("typed_domain").removeAttribute("aria-invalid");
}
function resetTypedRule() {
  clearTypedStatus();
  el("typed_domain").value = "";
  el("typed_mode").selectedIndex = el("typed_kind").selectedIndex = 0;
}
el("typed_filter").oninput = clearTypedStatus;
el("typed_add").onclick = () => {
  if (!data || el("workspace").inert) return;
  const field = el("typed_domain"), status = el("typed_status");
  const raw = field.value.trim();
  const domain = logDomain(raw) || serviceDomain(raw);
  const valid = domain.includes(".");
  status.classList.toggle("bad", !valid);
  if (!valid) {
    field.setAttribute("aria-invalid", "true");
    status.textContent = t("請輸入至少兩段的 ASCII 網域，例如 ads.example。");
    field.focus();
    return;
  }
  const prefix = el("typed_mode").value === "allow" ? "@@" : "";
  const rule = prefix + "||" + domain + "^$dnstype=" + el("typed_kind").value;
  const rules = el("rules");
  const line = rules.value && !rules.value.endsWith("\n") ? "\n" : "";
  rules.value += line + rule;
  rules.dispatchEvent(new Event("input", {bubbles:true}));
  field.value = "";
  status.textContent = el("enabled").checked ? t("規則已加入草稿，請檢查差異。") : t("規則已加入草稿。過濾仍未啟用。");
  rules.scrollTop = rules.scrollHeight;
};
el("rules").oninput = () => {
  forgetImport();
  el("importStatus").textContent = "";
  updateCount();
};
el("undoImport").onclick = () => {
  if (!lastImport || el("workspace").inert) return;
  const {before, after} = lastImport;
  forgetImport();
  el("importStatus").textContent = "";
  if (el("rules").value !== after) {
    note(t("規則已變更，無法復原匯入。"), true);
    return;
  }
  el("rules").value = before;
  updateCount();
  note(t("已復原上次匯入，請重新檢查差異。"));
};
el("upload").onclick = () => el("file").click();
el("updateSource").onclick = () => el("updateFile").click();
el("file").onchange = () => importList(el("file"), false);
el("updateFile").onchange = () => importList(el("updateFile"), true);

const sourceId = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const marker = line => /^!\s+(?:source|end)(?:\s|$)/.test(line.trimStart());

// Treat editable comments as delimiters only. Scan the whole draft before
// replacing a span so a second match or a broken boundary cannot be ignored.
function sourceBlock(lines, source, visit) {
  const invalid = () => Error(t("來源註解不完整或重複，請先檢查草稿。"));
  let open, found;
  for (const [index, line] of lines.entries()) {
    if (!marker(line)) continue;
    if (open) {
      if (line !== "! end " + open.id) throw invalid();
      if (visit) visit({...open,end:index});
      if (open.id === source) {
        if (found) throw invalid();
        found = {...open, end:index};
      }
      open = undefined;
    } else {
      const match = /^! source (\S+) (unverified|sha256 [a-fA-F0-9]{64})$/.exec(line);
      if (!match || !(match[1] === "-" || sourceId.test(match[1]))) throw invalid();
      open = {id:match[1], start:index, hasDigest:match[2] !== "unverified"};
    }
  }
  if (open) throw invalid();
  return found;
}

function mergeList(rules, source, expected, text, update) {
  const incoming = text.split("\n");
  if (incoming.some(marker)) throw Error(t("清單包含保留的來源註解，未匯入。"));
  const id = source || "-";
  const check = expected ? "sha256 " + expected : "unverified";
  const block = "! source " + id + " " + check + "\n" + text + "\n! end " + id;
  const lines = rules.split("\n");
  const prior = source && sourceBlock(lines, source);
  if (!update) {
    if (prior) throw Error(t("來源已存在，請使用「選取檔案更新來源」。"));
    return rules ? rules + "\n" + block : block;
  }
  if (!prior) throw Error(t("找不到該來源，請確認代號與大小寫。"));
  if (prior.hasDigest && !expected) throw Error(t("原區塊有摘要，請提供新檔的預期 SHA-256。"));
  if (incoming.every(line => /^(?:$|[!#]|\[Adblock Plus 2\.0\]$)/.test(line.trim()))) {
    throw Error(t("新清單沒有規則，未更新。"));
  }
  lines.splice(prior.start, prior.end - prior.start + 1, block);
  return lines.join("\n");
}

async function importList(input, update) {
  const session = generation;
  const file = input.files[0];
  if (!file) return;
  input.value = "";
  if (!data || el("workspace").inert) return;
  const source = el("sourceId").value.trim();
  const expected = el("expectedHash").value.toLowerCase();
  const status = el("importStatus");
  el("workspace").inert = true;
  status.textContent = t("正在讀取本機清單…");
  status.classList.toggle("bad", false);
  try {
    if (!file.size || file.size > 3_000_000) throw Error(t("清單需為 1 至 3,000,000 位元組，未匯入。"));
    if (update && !source) throw Error(t("請填入要更新的來源代號。"));
    if (source && !sourceId.test(source)) {
      throw Error(t("來源代號須以英數字開頭，限英數字、底線和連字號，未匯入。"));
    }
    if (expected && !/^[a-f0-9]{64}$/.test(expected)) {
      throw Error(t("預期 SHA-256 格式錯誤，請填入 64 位十六進位字元，未匯入。"));
    }
    const bytes = await file.arrayBuffer();
    if (expected) {
      if (!globalThis.crypto?.subtle) throw Error(t("瀏覽器無法核對 SHA-256，未匯入。"));
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      const actual = Array.from(digest, b => b.toString(16).padStart(2, "0")).join("");
      if (actual !== expected) throw Error(t("SHA-256 不符，未匯入。請重新確認清單來源。"));
    }
    // Check the original bytes before BOM removal and textarea line normalization.
    const text = new TextDecoder("utf-8", {fatal:true}).decode(bytes).replace(/\r\n?/g, "\n");
    if (session !== generation) return;
    const before = el("rules").value;
    const after = mergeList(before, source, expected, text, update);
    discardSet();
    if (before !== after) {
      el("rules").value = after;
      lastImport = {before, after};
      el("undoImport").hidden = false;
    }
    updateCount();
    status.textContent = expected ? t("最近匯入的原始檔 SHA-256 相符，來源真偽未驗證。")
                                  : t("最近匯入的清單未驗證，未提供預期 SHA-256。");
    if (before === after) note(t("來源內容相同，草稿未變更。"));
    else note(update ? t("已更新草稿中的來源，請檢查差異。") : t("清單已附加至草稿，請檢查差異。"));
  } catch (e) {
    if (session !== generation) return;
    status.textContent = e.name === "Error" ? e.message : t("無法讀取或核對 UTF-8 清單，未匯入。");
    status.classList.toggle("bad", true);
    note(t("匯入失敗，草稿未變更。"), true);
  } finally { if (session === generation) el("workspace").inert = false; }
}
let pendingSet, lastSet;
function clearPrevious() {
  el("set_previous_file").value = el("set_previous_hash").value = "";
  el("archive_from").disabled = el("set_previous").hidden = el("set_mode").value !== "update";
  if (el("archive_from").disabled) el("archive_from").value = "";
}
function forgetSet() {
  lastSet = undefined;
  el("set_undo").hidden = true;
  clearPrevious();
}
el("set_mode").onchange = el("set_target").onchange = e => {
  if (e.target.id === "set_target") clearArchive();
  discardSet();
  clearPrevious();
};
el("set_undo").onclick = () => {
  if (!lastSet || el("workspace").inert) return;
  const {field, before, after} = lastSet;
  discardSet();
  forgetSet();
  if (el(field).value !== after) return;
  el(field).value = before;
  if (field === source.id) drawRules();
  note(t("已復原上次清單變更，請重新檢查差異。"));
};
function discardSet() {
  pendingSet = undefined;
  el("set_apply").disabled = true;
  el("set_status").textContent = "";
  el("set_file").value = "";
}
// Match complete lines, including the route and any literal :@ suffix.
// Searching from both ends also detects overlapping duplicates.
function replaceBlock(current, prior, incoming) {
  const all = "\n" + current.join("\n") + "\n";
  const block = "\n" + prior.join("\n") + "\n";
  const at = all.indexOf(block);
  if (at < 0) throw Error(t("找不到完整舊清單，未取代。"));
  if (at !== all.lastIndexOf(block)) throw Error(t("舊清單有多處符合，未取代。"));
  const index = all.slice(0, at).split("\n").length - 1;
  return {index, lines:current.slice(0,index).concat(incoming, current.slice(index + prior.length))};
}
function clearArchive() {
  for (const key of ["archive_from", "archive_to"]) {
    el(key).replaceChildren(document.createElement("option"));
  }
  for (const key of ["archive_id", "archive_hash", "archive_file"]) el(key).value = "";
  el("archive_status").textContent = "";
}
async function readText(file) {
  if (!file.size || file.size > 3_000_000) throw Error(t("清單需為 1 至 3,000,000 位元組，未匯入。"));
  return new TextDecoder("utf-8", {fatal:true, ignoreBOM:true}).decode(await file.arrayBuffer());
}
async function loadArchive(file) {
  if (!data || el("workspace").inert) return;
  discardSet();
  const session = generation, target = el("set_target").value;
  const output = el("archive_status");
  el("workspace").inert = true;
  output.textContent = t("正在讀取本機清單…");
  try {
    let saved;
    if (file) {
      const source = el("archive_id").value.trim(), sha256 = el("archive_hash").value.trim();
      const text = await readText(file);
      if (session !== generation) return;
      saved = await api("source-add",{source,target,sha256,text});
      if (session !== generation) return;
      el("archive_hash").value = "";
    }
    const info = await api("sources");
    if (session !== generation) return;
    const versions = info.versions.filter(v => v.target === target);
    for (const field of ["archive_from","archive_to"]) {
      const menu = el(field);
      const selected = field === "archive_to" && saved ? saved.version : menu.value;
      menu.replaceChildren(new Option(t("請選擇版本"), ""));
      for (const v of versions) {
        const label = [v.source, new Date(v.saved_at * 1000).toISOString().slice(0,19)+"Z",
          t(v.matched ? "預期摘要相符" : "未驗證"), v.sha256.slice(0,16)].join(" · ");
        menu.append(new Option(label,v.version));
      }
      if (versions.some(v => v.version === selected)) menu.value = selected;
    }
    output.textContent = (saved ? t("已保存 {0} · {1}", saved.source, saved.sha256) + " " +
      t(saved.matched ? "原始檔 SHA-256 相符，來源真偽未驗證。" : "未提供預期 SHA-256，清單未驗證。") + " " : "")
      + t("目標有 {0} 個版本，工作目錄中有 {1} 個無效標頭。",versions.length,info.invalid);
  } catch (e) {
    if (session === generation) output.textContent = e.message;
  } finally {
    if (session === generation) el("workspace").inert = false;
  }
}
el("archive_file").onchange = () => {
  const file = el("archive_file").files[0];
  el("archive_file").value = "";
  if (file) loadArchive(file);
};
el("archive_list").onclick = () => loadArchive();
el("archive_to").onchange = () => { el("archive_status").textContent = ""; };
el("archive_check").onclick = async () => {
  const session = generation, out = el("archive_status"), version = el("archive_to").value;
  el("workspace").inert = true;
  try {
    if (!version) throw Error(t("請選擇版本"));
    const result = await api("source-status", {version});
    if (session !== generation) return;
    if (result.revision !== data.revision) throw Error(t("草稿已變更，請重新比較"));
    const matches = m => m.position ? t("{0}（第 {1} 筆）",m.matches,m.position) : m.matches;
    out.textContent = t("啟動策略符合 {0} 處，已儲存草稿符合 {1} 處。只核對內容，不代表來源歸屬。", matches(result.active), matches(result.saved));
  } catch (e) {
    if (session === generation) out.textContent = e.message;
  } finally {
    if (session === generation) el("workspace").inert = false;
  }
};
el("archive_preview").onclick = () => previewSet(true);
el("set_file").onchange = () => previewSet(false);
async function previewSet(archived) {
  const file = archived ? el("archive_to").value : el("set_file").files[0];
  discardSet();
  if (!data || el("workspace").inert) return;
  if (!file) {
    if (archived) el("set_status").textContent = t("請選擇版本");
    return;
  }
  const session = generation;
  const status = el("set_status"), target = el("set_target").value;
  const mode = el("set_mode").value, sha256 = el("set_hash").value.trim();
  const ip = ["local_ips","remote_ips","deny_ips"].includes(target);
  const section = target === "hosts" ? "records" : ip ? "resolution" : null;
  const field = section ? target : "ordered_rules";
  const kind = target === "hosts" ? "hosts" : ip ? "ip_set" : "domain_set";
  const before = el(field).value;
  status.classList.toggle("bad", false);
  status.textContent = t("正在讀取本機清單…");
  el("workspace").inert = true;
  const read = async (file, sha256) => {
    const text = archived ? null : await readText(file);
    if (session !== generation) return;
    const result = archived ? await api("source-show",{version:file})
      : await api("import-set", {kind, text, sha256});
    if (archived && result.target !== target) throw Error(t("請選擇同一來源及目標的版本。"));
    if (session !== generation) return;
    const entries = section ? result.entries : result.entries.map(expr => target + " " + expr);
    const digest = result.matched ? t("原始檔 SHA-256 相符，來源真偽未驗證。") : t("未提供預期 SHA-256，清單未驗證。");
    return {entries, digest, source:result.source, matched:result.matched};
  };
  try {
    let prior;
    if (mode === "update") {
      const previous = archived ? el("archive_from").value : el("set_previous_file").files[0];
      if (archived && !previous) throw Error(t("請選擇版本"));
      if (!previous) throw Error(t("請先選取舊檔。"));
      try {
        prior = await read(previous, el("set_previous_hash").value.trim());
      } catch (e) { throw Error(t("舊檔 · {0}", e.message)); }
      if (session !== generation) return;
    }
    const result = await read(file, sha256);
    if (session !== generation) return;
    if (archived && prior && prior.source !== result.source) throw Error(t("請選擇同一來源及目標的版本。"));
    if (archived && prior?.matched && !result.matched) throw Error(t("有預期摘要的版本僅可換成核對相符的版本。"));
    const incoming = result.entries;
    const old = before.split("\n").map(s => s.trim()).filter(Boolean);
    const match = prior && replaceBlock(old, prior.entries, incoming);
    const lines = match ? match.lines : mode === "replace" ? incoming : mode === "prepend" ? incoming.concat(old) : old.concat(incoming);
    const next = settings();
    if (section) next[section] = {...next[section], [field]:lines};
    else next.ordered_rules = lines;
    // Validate the complete result, including group references and combined limits.
    const preview = await api("preview", {revision:data.revision, settings:next});
    if (session !== generation) return;
    const digest = prior ? [t("舊檔 · {0}", prior.digest), t("新檔 · {0}", result.digest),
      t("從第 {0} 筆起取代 {1} 筆。", match.index + 1, prior.entries.length)].join("\n") : result.digest;
    const change = preview.diff.changes.find(c => c.field === (section ? section + "." + field : field));
    const delta = change ? t("與已載入策略相比新增 {0}，移除 {1}。", change.added, change.removed) : t("沒有差異");
    status.textContent = [digest, t("讀取 {0} 筆，欄位原有 {1} 筆，套入後 {2} 筆。", incoming.length, old.length, lines.length),
      delta, ...incoming.slice(0, 4), ...(incoming.length > 4 ? ["…"] : [])].join("\n");
    pendingSet = {field, before, after:lines.join("\n")};
    el("set_apply").disabled = false;
  } catch (e) {
    if (session !== generation) return;
    status.classList.toggle("bad", true);
    status.textContent = e.message;
    note(t("匯入失敗，草稿未變更。"), true);
  } finally {
    if (session === generation) el("workspace").inert = false;
  }
}
el("set_apply").onclick = () => {
  const change = pendingSet;
  discardSet();
  if (!change || change.before !== el(change.field).value) return;
  if (change.before !== change.after) {
    lastSet = change;
    el("set_undo").hidden = false;
  }
  clearPrevious();
  el(change.field).value = change.after;
  if (change.field === source.id) drawRules();
  el("set_hash").value = "";
  note(t("已更新草稿中的來源，請檢查差異。"));
};
el("reset").onclick = () => { fill(); note(t("已還原至{0}。", el("version").textContent)); };
function validGroupTiming(lookup) {
  const steps = lookup.upstreams;
  const eager = lookup.always_standby;
  return typeof eager === "boolean" && Number.isInteger(lookup.threshold_ms) &&
    lookup.threshold_ms >= 1 && lookup.threshold_ms <= 5000 &&
    steps.every((step,i) => step?.batch === i+1 && step.route === "group" &&
      (!i || step.when === (eager ? "always_standby" : "primary_failed_or_threshold")));
}
function describeOutcomes(result) {
  const sample = result.outcome_sample;
  const invalid = () => { throw Error(t("情境資料缺漏或矛盾，無法判定。")); };
  if (result.mode !== "offline" || sample?.assumption !== "cache_miss" || !Array.isArray(sample.batches)) invalid();
  const steps = result.lookup?.upstreams;
  if (sample.final === "not_forwarded" && !result.lookup && !sample.batches.length &&
      ["blocked","loopback","empty","static","static_ptr","refused","nxdomain"].includes(result.route)) {
    return t("未轉送，樣本不適用");
  }
  if (sample.final !== "unknown" || !Array.isArray(steps) || steps.length !== sample.batches.length ||
      steps.length < 1 || steps.length > 6) invalid();
  if (result.route === "group" && steps.length > 1 &&
      (!validGroupTiming(result.lookup) || !validRetryCodes(result.lookup.retry_rcodes) || retriesNodata(result) === null)) invalid();
  const triggers = new Map([["first","首批"],["standby","同步待命"],["after_rejection","本地回答遭拒後"],
    ["conditional","視前一批完成順序而定"],["failure_or_threshold","前一批失敗或達門檻"],
    ["conditional_or_threshold","視前一批完成順序或門檻而定"],
    ["threshold_only","僅在前一批達門檻時可能啟動"],["unknown","觸發條件未知"]]);
  const actions = new Map([["negative_reply","保留負面回答"],["servfail_reply","保留 SERVFAIL 回覆"],
    ["refused_reply","保留 REFUSED 回覆"],["chain_error","中止此執行鏈"],["remote_backup","使用境外備援"],["next_batch","轉往下一批"]]);
  const lines = [t("假設快取未命中。最終回覆與競速未知，未驗證出口或健康狀態。")];
  for (const [i,b] of sample.batches.entries()) {
    const label = t("第 {0} 批", i+1);
    const paths = steps[i]?.parallel;
    if (!steps[i] || !["group","local","remote"].includes(steps[i].route) ||
        (paths !== undefined && !Array.isArray(paths))) invalid();
    if (!Array.isArray(b?.possibilities) || !Number.isInteger(b.members) || b.members < 1 || b.members > 3 ||
        b.members !== (Array.isArray(paths) ? paths.length : 1)) invalid();
    if (i > 0 && result.route === "group" &&
        (result.lookup.always_standby ? b.trigger !== "standby" :
         !["threshold_only","failure_or_threshold","conditional_or_threshold","unknown"].includes(b.trigger))) invalid();
    if (b.trigger === "unreachable" && b.state === "unreachable" && i > 0 && !b.possibilities.length) {
      lines.push(label + " · " + t("前一步已結束，此批不執行"));
      continue;
    }
    if (!triggers.has(b.trigger) || (i === 0) !== (b.trigger === "first")) invalid();
    const heading = label + " · " + t(triggers.get(b.trigger)) + " · ";
    if (b.state === "missing" && i > 0 && !b.possibilities.length) {
      lines.push(heading + t("未提供樣本，結果未知"));
      continue;
    }
    if (!(b.state === "derived" && b.possibilities.length === 1 ||
          b.state === "order_dependent" && b.possibilities.length >= 2 && b.possibilities.length <= b.members)) invalid();
    lines.push(heading + t(b.state === "derived" ? "依假設可推導" : "完成順序未知，可能結果"));
    const seen = new Set();
    const more = i+1 < steps.length;
    const primary = more && ["gray","fallback"].includes(result.route);
    const fast = p => ["IP","NXDOMAIN","NODATA"].includes(p?.result);
    if (b.possibilities.some(fast) && !b.possibilities.every(fast)) invalid();
    for (const p of b.possibilities) {
      const key = p?.result === "IP" ? p.member : p?.result;
      if (seen.has(key)) invalid();
      seen.add(key);
      if (p?.result === "IP") {
        if (![1,28].includes(result.qtype) || !Number.isInteger(p.member) || p.member < 1 || p.member > b.members ||
            !p.checks || p.checks.decision !== p.action || p.action === "not_forwarded") invalid();
        const route = primary ? result.route : steps[i].route;
        const detail = describeSample({...result, route, answer_sample:p.checks}, true, more);
        lines.push("  " + t("成員 {0}",p.member) + " · " + detail);
        continue;
      }
      if (!["NXDOMAIN","NODATA","SERVFAIL","REFUSED","forward_error"].includes(p?.result)) invalid();
      let expected = "negative_reply";
      if (primary && (result.route === "fallback" || p.result !== "forward_error")) expected = "remote_backup";
      else if (more && result.route === "group" &&
          (p.result === "forward_error" || result.lookup.retry_rcodes.includes(p.result) ||
           (p.result === "NODATA" && retriesNodata(result)))) expected = "next_batch";
      else if (p.result === "forward_error") expected = "chain_error";
      else if (p.result === "SERVFAIL") expected = "servfail_reply";
      else if (p.result === "REFUSED") expected = "refused_reply";
      if (p.action !== expected || p.checks !== undefined || p.member !== undefined) invalid();
      lines.push("  " + (p.result === "forward_error" ? t("轉送失敗") : p.result) + " → " + t(actions.get(p.action)));
    }
  }
  return lines.join("\n");
}
function describeSample(result, member = false, more = false) {
  const s = result.answer_sample;
  const invalid = () => { throw Error(t("無法判定回覆 IP 條件")); };
  const decisions = new Map([
    ["not_forwarded","未轉送，樣本不適用"], ["unchecked","此路徑未啟用回覆 IP 檢查"],
    ["eligible","符合首批 IP 條件，未驗證實際回覆"], ["remote_backup","本地回覆不符，改用境外備援"],
    ["next_batch","首批回覆遭拒，進入下一批"], ["drop","捨棄回覆，無後續批次"]
  ]);
  if (member) {
    decisions.set("eligible","符合 IP 條件，未驗證實際回覆");
    decisions.set("next_batch","本批回覆遭拒，進入下一批");
  }
  if (!Number.isInteger(s?.count) || s.count < 1 || s.count > 32 || !decisions.has(s.decision)) invalid();
  const primary = ["gray","fallback"].includes(result.route);
  let restricted = false;
  for (const [flag,key] of [["answer_allow_check","outside"],["answer_deny_check","group_denied"]]) {
    const enabled = result.lookup?.[flag];
    if (enabled === undefined && s[key] === undefined) continue;
    if (enabled !== true || result.route !== "group" || !Number.isInteger(s[key]) ||
        s[key] < 0 || s[key] > s.count) invalid();
    restricted = true;
  }
  if (restricted) {
    if (!Array.isArray(result.lookup.upstreams) || !result.lookup.upstreams.length ||
        result.lookup.deny_ip_check !== (s.denied !== undefined)) invalid();
    const backup = member ? more : result.lookup.upstreams.length > 1;
    if (s.decision !== (s.outside || s.group_denied || s.denied ? (backup ? "next_batch" : "drop") : "eligible")) invalid();
  }
  if ((primary && (!["any","all"].includes(s.require) || s.local === undefined)) ||
      (result.lookup?.deny_ip_check && s.denied === undefined) ||
      (s.decision === "eligible" && ((!primary && !restricted && s.denied !== 0) || s.denied || s.prefer_remote ||
        (primary && (s.local === 0 || (s.require === "all" && s.local !== s.count)))))) invalid();
  if (member) {
    if (result.lookup?.deny_ip_check !== (s.denied !== undefined) ||
        (!primary && [s.local,s.prefer_remote,s.require].some(v => v !== undefined))) invalid();
    const rejected = s.denied || s.prefer_remote || s.local === 0 || (s.require === "all" && s.local !== s.count);
    const expected = primary ? (rejected ? "remote_backup" : "eligible") :
      s.denied || s.outside || s.group_denied ? (more ? "next_batch" : "drop") : s.denied === 0 || restricted ? "eligible" : "unchecked";
    if (s.decision !== expected) invalid();
  }
  const lines = [t("假設回覆 · {0} 筆 IP",s.count) + " · " + t(decisions.get(s.decision))];
  for (const [key,label] of [["local","本地清單命中 {0} / {1}"],["prefer_remote","偏好境外清單命中 {0} / {1}"],
                             ["outside","群組允許範圍外 {0} / {1}"], ["group_denied","群組拒絕清單命中 {0} / {1}"], ["denied","拒絕清單命中 {0} / {1}"]]) {
    if (s[key] === undefined) continue;
    if (!Number.isInteger(s[key]) || s[key] < 0 || s[key] > s.count) invalid();
    lines.push(t(label,s[key],s.count));
  }
  if (result.route === "gray") lines.push(t("要求全部 IP 符合本地清單"));
  return lines.join("\n");
}
function validCnameFilter(check) {
  return Number.isInteger(check?.suffixes) && check.suffixes > 0 && [0,3,5].includes(check.block_rcode);
}
function validGroupCnames(result) {
  const n = result.lookup?.group_cname_suffixes;
  return result.route === "group" && Number.isInteger(n) && n >= 1 && n <= 64;
}
function describeCnames(result) {
  const sample = result.cname_sample, check = result.lookup?.cname_filter;
  const unknown = t("情境資料缺漏或矛盾，無法判定。");
  if (!Number.isInteger(sample?.count) || sample.count < 1 || sample.count > 16) return unknown;
  const hits = sample.group_matched;
  if (result.lookup?.group_cname_suffixes !== undefined) {
    const batches = result.lookup.upstreams;
    if (!validGroupCnames(result) || !Array.isArray(batches) || !batches.length || batches.length > 6 ||
        !Number.isInteger(hits) || hits < 0 || hits > sample.count ||
        (check !== undefined && !validCnameFilter(check))) return unknown;
    if (hits > 0) {
      if (sample.matched !== undefined || sample.decision !== (batches.length > 1 ? "next_batch" : "drop"))
        return unknown;
      return t(batches.length > 1 ? "群組 CNAME 命中 {0} 個目標，捨棄首批回答，下一批結果未知" : "群組 CNAME 命中 {0} 個目標，僅一批，捨棄回答並回 SERVFAIL", hits);
    }
    if (check === undefined) return sample.decision === "no_match" && sample.matched === undefined
      ? t("假設目標均未命中，實際回答未知") : unknown;
  } else if (hits !== undefined) return unknown;
  if (!result.lookup) {
    return sample.decision === "not_forwarded" && sample.matched === undefined &&
      ["blocked","loopback","static","static_ptr","refused","nxdomain","empty"].includes(result.route)
      ? t("未轉送，樣本不適用") : unknown;
  }
  if (!["gray","local","remote","fallback","group"].includes(result.route)) return unknown;
  if (sample.decision === "disabled" && check === undefined && sample.matched === undefined)
    return t("CNAME 目標檢查未啟用");
  if (!validCnameFilter(check) || !Number.isInteger(sample.matched)) return unknown;
  if (sample.decision === "no_match" && sample.matched === 0) return t("假設目標均未命中，實際回答未知");
  if (sample.decision !== "block" || sample.matched < 1 || sample.matched > sample.count) return unknown;
  return t("假設回覆有 {0} 個目標命中，將封鎖整份回覆", sample.matched) + " · " +
    ({0:"NODATA",3:"NXDOMAIN",5:"REFUSED"})[check.block_rcode];
}
function describeRoute(result) {
  const routes = {empty:"空答案", gray:"灰名單", local:"本地上游", remote:"境外上游", fallback:"計時回退",
    blocked:"已封鎖", loopback:"本機回環", static:"固定解析", static_ptr:"反向解析",
    refused:"REFUSED", nxdomain:"NXDOMAIN"};
  const reasons = {suppress_aaaa_domains:"命中 AAAA 停用清單", suppress_upstream_aaaa:"停止向上游查詢 AAAA", suffix:"網域後綴", default:"未分類網域", filter:"過濾規則", ptr_zone:"反查區",
    qtype:"記錄類型", private_zone:"私有網域", unlisted_ptr:"未列出的反查", ptr:"PTR",
    hosts:"Hosts", local_rr:"本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA／NS／SOA", wildcard_hosts:"萬用字元固定解析", localhost:"localhost"};
  const why = result.rule ? t("優先規則第 {0} 行", result.rule) : t(reasons[result.reason] || result.reason || "情境資料缺漏或矛盾，無法判定。");
  const title = result.route === "group"
    ? (result.lookup?.group ? "group:" + result.lookup.group : t("無法判定上游路徑"))
    : t(routes[result.route] || result.route);
  const lines = [title + " · " + why];
  const trace = result.ordered_trace;
  if (trace?.match_count) {
    const rules = trace.matches.map(m => "#" + m.rule + " " + m.kind + (m.qtype ? " · " + m.qtype : "")).join(", ");
    lines.push(t("依序符合 {0} 條，僅首條生效（最多列 8 條） · {1}", trace.match_count, rules));
  }
  if (trace?.tagged_count) {
    lines.push(t("另有 {0} 條僅去掉 :@ 後才符合，未套用（最多列 8 條） · {1}",
      trace.tagged_count, trace.tagged.map(n => "#" + n).join(", ")));
  }
  if (result.redirected) lines.push(t("已套用重新導向"));
  if (result.filter_exception) lines.push(t("已套用過濾例外"));
  if (result.aaaa_exception) lines.push(t("命中 AAAA 例外，沿用正常分流"));
  if (result.rcode !== undefined) lines.push("RCODE " + result.rcode);
  if (result.route === "static_ptr" || result.ptr !== undefined) {
    const {source, ttl} = result.ptr || {};
    const label = new Map([["manual","手動 PTR"],["hosts","從 Hosts 產生 PTR"],["local_rr","從本地 A／AAAA 產生 PTR"]]).get(source);
    if (result.route === "static_ptr" && result.qtype === 12 && label && Number.isInteger(ttl) &&
        (source === "hosts" ? ttl === 60 : ttl >= 0 && ttl <= 86400)) {
      lines.push(t(label) + " · TTL " + ttl + " s");
    } else lines.push(t("情境資料缺漏或矛盾，無法判定。"));
  }
  if (result.reason === "local_rr") {
    const rr = result.local_rr;
    const hasBinding = [64,65].includes(result.qtype) && rr?.count > 0;
    const targets = new Map([["owner","服務目標為自身，尚未測試連線。"],["target","服務目標為指定主機，尚未測試連線。"],
      ["mixed","服務目標含自身與指定主機，尚未測試連線。"]]);
    const hasCaa = result.qtype === 257 && rr?.count > 0;
    const caa = rr?.caa;
    const invalidCaa = hasCaa ? !caa ||
      ![caa.issue, caa.issuewild].every(n => Number.isInteger(n) && n >= 0) ||
      caa.issue + caa.issuewild !== rr.count : caa !== undefined;
    const hasMx = result.qtype === 15 && rr?.count > 0;
    const mx = rr?.mx;
    const nullMx = mx?.mode === "null" && rr.count === 1 &&
      mx.minimum === undefined && mx.preferred === undefined;
    const mailHosts = mx?.mode === "targets" && Number.isInteger(mx.minimum) &&
      mx.minimum >= 0 && mx.minimum <= 65535 && Number.isInteger(mx.preferred) &&
      mx.preferred > 0 && mx.preferred <= rr.count && (mx.minimum < 65535 || mx.preferred === rr.count);
    const invalidMx = hasMx ? !nullMx && !mailHosts : mx !== undefined;
    const soa = rr?.soa;
    const hasSoa = result.qtype === 6 && rr?.count > 0;
    const invalidSoa = hasSoa ? rr.count !== 1 || !soa ||
      ![soa.serial,soa.refresh,soa.retry,soa.expire,soa.minimum].every(n => Number.isInteger(n) && n >= 0 && n <= 4294967295)
      : soa !== undefined;
    if (invalidSoa || invalidMx || invalidCaa || (hasBinding ? (!targets.has(rr.binding) || (rr.binding === "mixed" && rr.count < 2)) : rr?.binding !== undefined)) {
      lines.push(t("情境資料缺漏或矛盾，無法判定。"));
    } else if (rr?.count === 0 && rr.ttl === null) lines.push(t("本地未設定此類型，回覆 NODATA"));
    else if (Number.isInteger(rr?.count) && rr.count >= 1 && rr.count <= 4 &&
             Number.isInteger(rr.ttl) && rr.ttl >= 0 && rr.ttl <= 86400) {
      lines.push(t("本地紀錄 {0} 筆，TTL {1} 秒",rr.count,rr.ttl));
      if (hasSoa) lines.push(t("SOA 序號 {0} · 更新 {1} 秒 · 重試 {2} 秒 · 到期 {3} 秒 · MINIMUM {4} 秒。只回覆此名稱，不設定負面快取時間。",
        soa.serial,soa.refresh,soa.retry,soa.expire,soa.minimum));
      if (result.qtype === 2) lines.push(t("只回覆精確名稱的 NS，不委派子網域，也不測試名稱伺服器。"));
      if (hasMx) lines.push(nullMx ? t("Null MX（0 .）明示不收信。") :
        t("MX 最低優先值為 {0}，首選共 {1} 筆。未測試郵件服務。",mx.minimum,mx.preferred));
      if (hasBinding) lines.push(t(targets.get(rr.binding)));
      if (hasCaa) lines.push(t("CAA 標籤筆數為 issue {0}、issuewild {1}。不判定憑證能否簽發。",caa.issue,caa.issuewild));
      if (result.qtype === 33) {
        if (rr.srv === "targets") lines.push(t("已配置 SRV 目標，尚未測試連線。"));
        else if (rr.srv === "unavailable" && rr.count === 1) lines.push(t("SRV 明確標示服務不可用。"));
        else lines.push(t("情境資料缺漏或矛盾，無法判定。"));
      }
    } else lines.push(t("情境資料缺漏或矛盾，無法判定。"));
  }
  if ((result.route === "blocked" || (result.route === "empty" && result.reason === "ordered")) && result.rcode === 0) lines.push(t("NODATA · 空回答"));
  const lookup = result.lookup;
  if (!lookup && ["local","remote","group","gray","fallback"].includes(result.route)) {
    lines.push(t("無法判定上游路徑"),t("無法判定快取或 DDNS 設定"));
  }
  if (lookup) {
    const cap = lookup.ddns_ttl;
    const capped = Number.isInteger(cap) && cap >= 1 && cap <= 3600;
    const max = lookup.response_ttl_max;
    const suffix = lookup.suffix_ttl_max;
    const hasMax = max !== undefined || lookup.effective_ttl_max !== undefined;
    const listed = lookup.cache_bypass_match;
    const typed = lookup.cache_bypass_type_match;
    const groupType = lookup.group_cache_type;
    const groupHit = groupType === "matched";
    const high = lookup.cache_bypass_high_type;
    const scoped = lookup.cache_bypass_rule_match;
    const storage = lookup.cache_ttl_max;
    const writeSuffix = lookup.cache_suffix_ttl_max;
    const size = lookup.cache_entries;
    const custom = lookup.cache_source === "group";
    const perRoute = lookup.cache_source === "route";
    const builtIn = ["local","remote","gray","fallback"].includes(result.route);
    const groupStorage = lookup.group_cache_ttl_max, groupResponse = lookup.group_response_ttl_max;
    const validGroupCap = n => result.route === "group" && Number.isInteger(n) && n >= 1 && n <= 86400;
    if (!Number.isInteger(size) || size < 0 || size > 1000000 || lookup.cache_enabled !== (size > 0) ||
        (groupStorage !== undefined && (!validGroupCap(groupStorage) || !lookup.cache_enabled ||
          (lookup.cache_eligible && (storage === null || storage > groupStorage)))) ||
        (groupResponse !== undefined && (!validGroupCap(groupResponse) || !hasMax || max > groupResponse)) ||
        ((custom || perRoute) && size % 64 !== 0) ||
        (custom ? result.route !== "group" : perRoute ? !builtIn : lookup.cache_source !== "resolution") ||
        !Number.isInteger(result.qtype) || result.qtype < 1 || result.qtype > 65535 ||
        high !== (lookup.cache_enabled && result.qtype > 255 ? true : undefined) ||
        (result.route === "group" ? !(groupType === "off" ||
          (lookup.cache_enabled && (groupHit || groupType === "unmatched"))) : groupType !== undefined) ||
        (groupHit && !bypassTypes.some(box => box.value === recordTypes[result.qtype])) ||
        [listed,typed,scoped].some(hit => hit !== undefined && (!lookup.cache_enabled || typeof hit !== "boolean")) ||
        (storage !== null && (!lookup.cache_eligible || !Number.isInteger(storage) || storage < 1 || storage > 86400)) ||
        (writeSuffix !== undefined && (!lookup.cache_eligible ||
          (writeSuffix !== null && (!Number.isInteger(writeSuffix) || writeSuffix < 1 ||
            writeSuffix > 86400 || storage === null || storage > writeSuffix)))) ||
        (suffix != null && (!Number.isInteger(suffix) || suffix < 1 || suffix > 86400 || !hasMax || max > suffix)) ||
        (hasMax && (!Number.isInteger(max) || max < 1 || max > 86400 ||
        lookup.effective_ttl_max !== (capped ? Math.min(cap, max) : max))) ||
        typeof lookup.cache_enabled !== "boolean" || typeof lookup.ddns_enabled !== "boolean" ||
        (cap !== null && (!capped || !lookup.ddns_enabled)) ||
        lookup.cache_eligible !== (lookup.cache_enabled && !capped && !listed && !typed && !groupHit && !scoped && !high)) {
      lines.push(t("無法判定快取或 DDNS 設定"));
    } else {
      if (!lookup.cache_enabled) lines.push(t("未啟用路徑快取"));
      else if (lookup.cache_eligible) lines.push(t("符合快取條件"));
      else {
        if (high) lines.push(t("類型編號大於 255，略過 MosDNS 快取"));
        if (typed) lines.push(t("查詢類型命中，略過 MosDNS 快取"));
        if (listed) lines.push(t("清單命中，略過 MosDNS 快取"));
        if (capped) lines.push(t("動態 DNS 略過快取"));
      }
      if (groupHit) lines.push(t("群組類型命中，略過 MosDNS 快取"));
      if (groupType === "unmatched") lines.push(t("群組略過類型未命中"));
      if (scoped !== undefined) lines.push(t(scoped ? "網域與類型同時命中，略過 MosDNS 快取" : "網域與類型快取規則未命中"));
      const sizeLabel = perRoute ? labels[result.route + "_cache_entries"] : custom ? "群組快取筆數" : "全域快取筆數";
      lines.push(t(sizeLabel) + " · " + size);
      if (size > 0 && size < 64) lines.push(t("此設定無法限制快取筆數，請改用 64 或更大值。"));
      lines.push(capped ? t("動態 DNS TTL") + " ≤ " + cap + " s" :
        t(lookup.ddns_enabled ? "DDNS 規則未命中" : "DDNS 未啟用"));
      for (const [key,label] of groupCaps) {
        const configured = lookup["group_" + key];
        if (configured !== undefined) lines.push(t(label) + " · " + configured);
      }
      if (writeSuffix !== undefined) lines.push(writeSuffix === null ?
        t("網域快取寫入規則未命中") : t("分網域快取寫入 TTL 上限") + " ≤ " + writeSuffix + " s");
      if (storage !== null) lines.push(t("NOERROR 快取寫入上限") + " ≤ " + storage + " s");
      if (suffix !== undefined) lines.push(suffix === null ? t("網域回覆 TTL 規則未命中") : t("分網域回覆 TTL 上限") + " ≤ " + suffix + " s");
      if (hasMax) lines.push(t("適用的回覆 TTL 上限") + " ≤ " + lookup.effective_ttl_max + " s");
    }
    if (lookup.cache_log) lines.push(t("將記錄快取判定"));
    const endpoint = s => {
      const transport = new Map([["doh","DoH"],["doh3","DoH3"],["dot","DoT"],["doq","DoQ"]]).get(s?.transport);
      if (!transport || !["socks5","direct"].includes(s.path) ||
          (s.path === "socks5" && ["doq","doh3"].includes(s.transport))) return t("無法判定上游路徑");
      const parts = [transport, s.path === "socks5" ? "SOCKS5" : t("直連")];
      if ("enable_pipeline" in s) {
        if (s.transport !== "dot" || s.enable_pipeline !== true) return t("無法判定上游路徑");
        parts.push(t("DoT 查詢管線"));
      }
      if ("idle_timeout" in s) {
        if (!Number.isInteger(s.idle_timeout) || s.idle_timeout < 1 || s.idle_timeout > 3600 ||
            (s.transport === "dot" && !s.enable_pipeline)) return t("無法判定上游路徑");
        parts.push(t("閒置 {0} 秒",s.idle_timeout));
      }
      return parts.join(" / ");
    };
    const when = {cache_miss:"快取未命中", always_standby:"同步查詢境外備援",
      primary_failed_or_threshold:"本地失敗或超過門檻", local_answer_rejected:"本地答案未通過"};
    const steps = Array.isArray(lookup.upstreams) ? lookup.upstreams : [];
    if (!steps.length) lines.push(t("無法判定上游路徑"));
    if (result.route === "group" && steps.length) {
      const mode = lookup.group_path;
      const via = (steps[0]?.parallel ?? steps)[0]?.path;
      const consistent = groupPaths.has(mode) && ["direct","socks5"].includes(via) &&
        (mode === "remote" || via === (mode === "direct" ? "direct" : "socks5")) &&
        steps.every((step,i) => {
          const nodes = step?.parallel ?? [step];
          return step?.batch === i+1 && Array.isArray(nodes) && nodes.length > 0 &&
            nodes.every(node => node?.path === via && endpoint(node) !== t("無法判定上游路徑"));
        });
      lines.push(t(consistent ? groupPaths.get(mode) : "無法判定上游路徑"));
    }
    const timingKnown = result.route !== "group" || steps.length < 2 || validGroupTiming(lookup);
    for (const step of steps) {
      if (!step || typeof step !== "object" || (!step.batch && !["local","remote"].includes(step.route)) ||
          ("parallel" in step && (!Array.isArray(step.parallel) || !step.parallel.length))) {
        lines.push(t("無法判定上游路徑"));
        continue;
      }
      const trigger = step.batch > 1 ? (lookup.always_standby ? "同步待命" : "前一批失敗或超過門檻") : when[step.when];
      const paths = (step.parallel || [step]).map(endpoint).join(" + ");
      const label = step.batch ? t("第 {0} 批", step.batch) : t(routes[step.route]);
      lines.push(label + " · " + paths + (timingKnown && trigger ? " · " + t(trigger) : ""));
      if (step.observation) lines.push(t("轉送統計 {0}", step.observation));
    }
    if (!timingKnown) lines.push(t("情境資料缺漏或矛盾，無法判定。"));
    else if (result.route === "group" && steps.length > 1) {
      const codes = lookup.retry_rcodes;
      if (!validRetryCodes(codes)) lines.push(t("情境資料缺漏或矛盾，無法判定。"));
      else lines.push(codes.length ? t(lookup.always_standby ? "捨棄本批回答的回覆碼" : "啟動下一批的回覆碼") + " · " + codes.join(", ") : t("備援回覆碼未啟用"));
      const retry = retriesNodata(result);
      if (retry === null) lines.push(t("情境資料缺漏或矛盾，無法判定。"));
      else if ([1,28].includes(result.qtype)) {
        if (lookup.retry_empty_address) lines.push(t("空位址備援類型") + " · " + lookup.retry_address_types.join(" + "));
        lines.push(t(retry ? (lookup.always_standby ? "缺少所求位址時捨棄本批回答" : "缺少所求位址時啟動下一批")
          : lookup.retry_empty_address ? "本次查詢不在空位址備援範圍內" : "空位址備援未啟用"));
      } else if (retry) {
        lines.push(t(lookup.always_standby ? "缺少 {0} 時捨棄本批回答" : "缺少 {0} 時啟動下一批",recordTypes[result.qtype]));
      } else lines.push(t("本次查詢未啟用按類型備援"));
    }
    if (timingKnown && lookup.threshold_ms) lines.push(t("回退門檻（毫秒）") + " " + lookup.threshold_ms);
    if (lookup.fallback) {
      const fb = lookup.fallback;
      lines.push(fb.threshold_ms + " ms · " + t(fb.primary_match === "all_local_ips" ? "要求全部 IP 符合本地清單" : "任一 IP 命中即可"));
    }
    if (lookup.answer_allow_check !== undefined) lines.push(result.route === "group" && lookup.answer_allow_check === true
      ? t("限制群組回覆 IP") : t("無法判定回覆 IP 條件"));
    if (lookup.answer_deny_check !== undefined) lines.push(result.route === "group" && lookup.answer_deny_check === true
      ? t("拒絕指定的群組回覆 IP") : t("無法判定回覆 IP 條件"));
    if (lookup.group_cname_suffixes !== undefined) lines.push(validGroupCnames(result)
      ? t("本組拒絕 {0} 個 CNAME 後綴，未提供目標時無法判定命中",lookup.group_cname_suffixes) : t("情境資料缺漏或矛盾，無法判定。"));
    if (lookup.deny_ip_check) lines.push(t("檢查拒絕 IP"));
    if (lookup.cname_filter !== undefined) lines.push(validCnameFilter(lookup.cname_filter)
      ? t("選定回答後檢查 CNAME 目標，含快取命中") : t("情境資料缺漏或矛盾，無法判定。"));
  }
  return lines.join("\n");
}
el("verify_routes").onclick = () => explain(false, true);
el("verify_active").onclick = () => explain(true, true);
el("explain").onclick = () => explain(false);
el("explain_active").onclick = () => explain(true);
// Result ordinals refer to a particular unsaved form, not a saved revision
// alone. Check raw values too, including edits that did not fire input.
function routeGuard(active, batch, output) {
  const session = generation, revision = data.revision;
  const query = () => batch ? [el("route_cases").value] : [el("test_name").value, el("test_qtype").value, el("answer_ips").value, el("outcomes").value, el("cname_targets").value];
  const fields = () => active ? query() : query().concat(draftValues());
  const original = fields();
  return node => {
    if (session !== generation || !output.contains(node)) return false;
    const current = fields();
    if ((active || data.revision === revision) && current.length === original.length &&
        current.every((value, i) => value === original[i])) return true;
    output.textContent = t("輸入已變更，請重新試算。");
    return false;
  };
}
function routeLinks(output, result, batch, valid) {
  const links = document.createElement("span");
  links.className = "route-links";
  const seen = new Set();
  function link(number, label) {
    if (!Number.isInteger(number) || number < 1 || seen.has(number)) return;
    seen.add(number);
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = t(label,number);
    button.onclick = () => { if (valid(button)) revealRule(number - 1); };
    links.append(button);
  }
  if (batch) {
    for (const failure of result.failures) link(failure.rule, "定位規則 #{0}");
  } else {
    link(result.rule, "定位生效規則 #{0}");
    for (const m of result.ordered_trace?.matches || []) link(m.rule, "後續符合 #{0}");
    for (const n of result.ordered_trace?.tagged || []) link(n, "未套用標記 #{0}");
  }
  if (seen.size) output.append(links);
}
let routeRequest = 0;
async function explain(active, batch = false) {
  const session = generation, request = ++routeRequest;
  const output = batch ? el(active ? "batch_active" : "batch_result") : el(active ? "active_result" : "test_result");
  el("workspace").inert = true;
  output.classList.toggle("bad", false);
  // Clearing a result or starting another check detaches its pending marker.
  const pending = document.createElement("span");
  pending.textContent = t("正在離線檢查草稿…");
  output.replaceChildren(pending);
  const valid = routeGuard(active, batch, output);
  try {
    const action = batch ? "route-check" : "explain";
    const query = batch ? {cases:el("route_cases").value} : {name:el("test_name").value.trim(), qtype:el("test_qtype").value};
    if (!batch && el("answer_ips").value) query.answer_ips = el("answer_ips").value;
    if (!batch && el("cname_targets").value) {
      if (query.answer_ips || el("outcomes").value) throw Error(t("每次只能提供一種回覆樣本"));
      query.cname_targets = el("cname_targets").value;
    }
    if (!batch && el("outcomes").value) {
      if (query.answer_ips) throw Error(t("回覆 IP 與故障情境只能填一項。"));
      query.outcomes = el("outcomes").value;
    }
    const result = active ? await api(action + "-active",query)
      : await api(action, {revision:data.revision, settings:settings(), ...query});
    if (!valid(pending)) return;
    const title = t(active ? "運行中策略" : "策略草稿");
    if (batch) {
      output.classList.toggle("bad", result.failures.length > 0);
      output.textContent = [title + " · " + t("通過 {0} / {1}",result.passed,result.total),
        ...result.failures.map(r => t("第 {0} 行預測為 {1}，規則 {2}",r.line,r.route,r.rule ?? "-") +
          (r.soa_mismatch === true ? " · " + t("本地 SOA 資料不符或缺少回答") : "") +
          (r.soa_serial_mismatch === true ? " · " + t("本地 SOA 序號不符或缺少回答") : "") +
          (r.ns_mismatch === true ? " · " + t("本地 NS 集合不符或沒有本地 NS 回答") : "") +
          (r.mx_mismatch === true ? " · " + t("本地 MX 集合不符或沒有本地 MX 回答") : "") +
          (r.caa_mismatch === true ? " · " + t("本地 CAA 集合不符或沒有本地 CAA 回答") : "") +
          (r.expected_binding && r.expected_binding !== r.binding ? " · " + t("服務目標預期 {0}，設定為 {1}",r.expected_binding,r.binding) : "") +
          (r.expected_srv && r.expected_srv !== r.srv ? " · " + t("SRV 預期 {0}，設定為 {1}",r.expected_srv,r.srv) : "") +
          (r.ptr_target_mismatch === true ? " · " + t("反查目標不符或沒有靜態反查") : "") +
          (r.expected_ptr_source && r.expected_ptr_source !== r.ptr_source ? " · " + t("反查來源預期 {0}，設定為 {1}",r.expected_ptr_source,r.ptr_source) : "") +
          (r.expected_ptr_ttl && r.expected_ptr_ttl !== r.ptr_ttl ? " · " + t("反查 TTL 預期 {0}，設定為 {1}",r.expected_ptr_ttl,r.ptr_ttl) : "") +
          (r.expected_local_count !== undefined && r.expected_local_count !== r.local_count ? " · " + t("本地筆數預期 {0}，設定為 {1}",r.expected_local_count,r.local_count) : "") +
          (r.expected_local_rr && r.expected_local_rr !== r.local_rr ? " · " + t("本地紀錄預期 {0}，設定為 {1}",r.expected_local_rr,r.local_rr) : "") +
          (r.expected_group_cname && r.expected_group_cname !== r.group_cname ? " · " + t("群組 CNAME 清單預期 {0}，設定為 {1}",r.expected_group_cname,r.group_cname) : "") +
          (r.expected_group_ips && r.expected_group_ips !== r.group_ips ? " · " + t("群組 IP 清單預期 {0}，設定為 {1}",r.expected_group_ips,r.group_ips) : "") +
          (r.expected_group_path && r.expected_group_path !== r.group_path ? " · " + t("群組路徑預期 {0}，設定為 {1}",r.expected_group_path,r.group_path) : "") +
          (r.expected_nodata_retry && r.expected_nodata_retry !== r.nodata_retry ? " · " + t("缺少所求類型時備援預期 {0}，設定為 {1}",r.expected_nodata_retry,r.nodata_retry) : "") +
          (r.expected_standby && r.expected_standby !== r.standby ? " · " + t("待命模式預期 {0}，設定為 {1}",r.expected_standby,r.standby) : "") +
          (r.expected_threshold && r.expected_threshold !== r.threshold ? " · " + t("回退門檻預期 {0}，設定為 {1}",r.expected_threshold,r.threshold) : "") +
          (r.expected_via && r.expected_via !== r.via ? " · " + t("預期 {0}，設定為 {1}",r.expected_via,r.via) : "") +
          (r.expected_transport && r.expected_transport !== r.transport ? " · " + t("上游協定預期 {0}，設定為 {1}",r.expected_transport,r.transport) : "") +
          (r.expected_cache_source && r.expected_cache_source !== r.cache_source ? " · " + t("快取筆數來源預期 {0}，設定為 {1}",r.expected_cache_source,r.cache_source) : "") +
          (r.expected_entries !== undefined && r.expected_entries !== r.entries ? " · " + t("快取筆數預期 {0}，設定為 {1}",r.expected_entries,r.entries) : "") +
          (r.expected_group_cache_type && r.expected_group_cache_type !== r.group_cache_type ? " · " + t("群組略過類型預期 {0}，設定為 {1}",r.expected_group_cache_type,r.group_cache_type) : "") +
          (r.expected_cache_rule && r.expected_cache_rule !== r.cache_rule ? " · " + t("網域與類型快取規則預期 {0}，設定為 {1}",r.expected_cache_rule,r.cache_rule) : "") +
          (r.expected_cache && r.expected_cache !== r.cache ? " · " + t("快取預期 {0}，設定為 {1}",r.expected_cache,r.cache) : "") +
          (r.expected_cache_ttl && r.expected_cache_ttl !== r.cache_ttl ? " · " + t("快取 TTL 上限預期 {0}，設定為 {1}",r.expected_cache_ttl,r.cache_ttl) : "") +
          (r.expected_cache_suffix_ttl && r.expected_cache_suffix_ttl !== r.cache_suffix_ttl ? " · " + t("網域寫入 TTL 預期 {0}，設定為 {1}",r.expected_cache_suffix_ttl,r.cache_suffix_ttl) : "") +
          (r.expected_suffix_ttl && r.expected_suffix_ttl !== r.suffix_ttl ? " · " + t("網域回覆 TTL 預期 {0}，設定為 {1}",r.expected_suffix_ttl,r.suffix_ttl) : "") +
          (r.expected_ttl && r.expected_ttl !== r.ttl ? " · " + t("回覆 TTL 上限預期 {0}，設定為 {1}",r.expected_ttl,r.ttl) : "") +
          (r.expected_ddns && r.expected_ddns !== r.ddns ? " · " + t("DDNS 預期 {0}，設定為 {1}",r.expected_ddns,r.ddns) : ""))].join("\n");
    } else {
      const sample = query.cname_targets ? "\n" + describeCnames(result) :
        query.outcomes ? "\n" + describeOutcomes(result) :
        query.answer_ips ? "\n" + describeSample(result) : "";
      output.textContent = title + "\n" + describeRoute(result) + sample;
    }
    if (!active) routeLinks(output, result, batch, valid);
  } catch (e) {
    if (valid(pending)) {
      output.classList.toggle("bad", true);
      output.textContent = e.message;
    }
  } finally {
    if (session === generation && request === routeRequest) el("workspace").inert = false;
  }
};
el("workspace").oninput = e => {
  if (e.target.id.startsWith("series_") || e.target.id.startsWith("typed_")) return;
  if (e.target.id === "enabled") clearTypedStatus();
  if ([finder,adSearch,logQuery,logResult,logCache].includes(e.target)) return;
  if (e.target === source) drawRules();
  trackEdits();
  if (e.target.id === "route_cases") {
    el("batch_result").textContent = el("batch_active").textContent = "";
    return;
  }
  if (e.target.id.startsWith("live_")) {
    el("live_result").textContent = "";
    return;
  }
  if (e.target.id !== "set_file" && pendingSet) discardSet();
  if (lastSet && e.target.id === lastSet.field) forgetSet();
  el("test_result").textContent = "";
  if (["test_name", "test_qtype", "answer_ips", "outcomes", "cname_targets"].includes(e.target.id)) {
    el("active_result").textContent = "";
    return;
  }
  el("batch_result").textContent = "";
  if (e.target.id !== "search" && !el("comparison").hidden) note(t("草稿已變更，請重新檢查。"));
};
const labels = {
  upstream_groups:"上游群組",
  idle_timeout:"連線閒置逾時（秒）", enable_pipeline:"DoT 查詢管線",
  doh_path:"DoH 路徑", fallback_threshold_ms:"回退門檻（毫秒）",
  fallback_always_standby:"同步查詢境外備援", fallback_require_all:"要求全部 IP 符合本地清單",
  dot_port:"DoT 埠", doh_port:"DoH 埠", doq_port:"DoQ 埠",
  listen_port:"回環 DNS 埠", transport:"傳輸協定", server_name:"TLS 伺服器名稱", dial_ip:"固定 IP", port:"上游埠",
  local_secondary:"本地第二上游", remote_secondary:"境外第二上游", ordered_rules:"優先規則",
  default:"未分類網域", local_domains:"本地網域", remote_domains:"境外網域", remote_path:"境外代理",
  enabled:"過濾開關", cname_domains:"封鎖的 CNAME 目標", rules:"過濾規則", response:"封鎖回應", query_log:"查詢摘要",
  ptr_nxdomain:"反查 NXDOMAIN 後綴", hosts:"固定解析", local_rr:"本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA／NS／SOA", wildcard_hosts:"萬用字元固定解析", disable_hosts:"停用固定解析", ptr:"反向解析", ptr_from_hosts:"從 Hosts 產生 PTR", ptr_from_local_rr:"從本地 A／AAAA 產生 PTR", redirects:"重新導向", private_domains:"私有網域",
  local_cache_entries:"本地快取筆數", remote_cache_entries:"境外快取筆數", gray_cache_entries:"灰名單快取筆數", fallback_cache_entries:"計時回退快取筆數",
  gray_domains:"灰名單網域", local_ips:"灰名單本地 IP", remote_ips:"灰名單境外 IP",
  suppress_upstream_aaaa:"停止向上游查詢 AAAA", suppress_aaaa_domains:"停止 AAAA 的網域", aaaa_exceptions:"AAAA 例外網域",
  deny_ips:"拒絕 IP", ddns_domains:"動態 DNS 網域", ddns_limits:"分網域 DDNS 上限", cache_ttl_limits:"分網域快取寫入 TTL 上限", response_ttl_limits:"分網域回覆 TTL 上限", cache_bypass_domains:"略過 MosDNS 快取的網域", cache_bypass_rules:"按網域和類型略過快取", cache_bypass_types:"略過 MosDNS 快取的查詢類型", ddns_ttl:"動態 DNS TTL", response_ttl_max:"轉送回覆的 TTL 上限（秒）", cache_ttl_max:"MosDNS 快取 TTL 上限（秒）", cache_entries:"快取筆數", cache_log:"記錄快取分支", upstream_log:"記錄上游轉送"
};
let reviewed;
function resetReview() {
  reviewed = undefined;
  el("draft_copy").disabled = true;
  el("draft_result").textContent = "";
}
el("draft_id").onchange = resetReview;
async function savedDraft(action) {
  const session = generation, choice = el("draft_id"), out = el("draft_result");
  const id = choice.value, confirmation = reviewed;
  resetReview();
  el("workspace").inert = true;
  let copied = false;
  try {
    if (action === "drafts") {
      const result = await api(action);
      if (session !== generation) return;
      choice.replaceChildren(new Option(t("選擇舊草稿"), ""));
      for (const row of result.drafts) {
        choice.append(new Option(new Date(row.saved_at*1000).toISOString() + " · " + row.id,row.id));
      }
      out.textContent = t("找到 {0} 份草稿，請選擇後核對。", result.drafts.length);
      return;
    }
    if (!id) throw Error(t("選擇舊草稿"));
    const current = await api("preview", {revision:data.revision, settings:settings()});
    if (session !== generation) return;
    if (current.diff.changes.length || pendingSet) throw Error(t("請先儲存或捨棄表單中的變更。"));
    if (action === "draft-plan") {
      const result = await api(action, {id});
      if (session !== generation) return;
      if (result.revision !== data.revision) throw Error(t("草稿已變更，請重新比較"));
      const changes = describeChanges(result.diff.changes);
      out.textContent = [id, changes.join(t("、")) || t("沒有差異"), "SHA-256 " + result.policy_sha256].join("\n");
      reviewed = {id, revision:result.revision, policy_sha256:result.policy_sha256};
      el("draft_copy").disabled = false;
      return;
    }
    if (confirmation?.id !== id) throw Error(t("草稿已變更，請重新比較"));
    const result = await api(action, confirmation);
    if (session !== generation) return;
    copied = true;
    const fresh = await api("state");
    if (session !== generation) return;
    if (fresh.revision !== result.revision) throw Error();
    data = fresh;
    clearPlan();
    fill();
    markStatusPending();
    out.textContent = t("已儲存草稿至 {0}，未套用。", result.folder);
    note(out.textContent);
    await loadStatus();
  } catch (e) {
    if (session === generation) out.textContent = copied ? t("已另存草稿，但無法重讀表單，請重新載入。") : e.message;
  } finally {
    if (session === generation) el("workspace").inert = false;
  }
}
el("draft_list").onclick = () => savedDraft("drafts");
el("draft_compare").onclick = () => savedDraft("draft-plan");
el("draft_copy").onclick = () => savedDraft("draft-restore");

function clearPlan() {
  el("prepare").disabled = true;
  el("change_result").textContent = "";
}
for (const action of ["plan","prepare"]) {
  el(action).onclick = async () => {
    const session = generation, out = el("change_result");
    el("workspace").inert = true;
    clearPlan();
    try {
      const result = await api(action, action === "plan" ? {} : {revision:data.revision});
      if (session !== generation) return;
      if (result.revision !== data.revision) throw Error(t("版本已變更，請重新載入"));
      const changes = describeChanges(result.diff.changes);
      out.textContent = [
        t("草稿 {0}", result.revision) + " · " + (changes.join(t("、")) || t("沒有差異")),
        "rollback · " + result.active_sha256,
        "candidate · " + result.saved_sha256,
        result.folder ? t("已重讀核對，另存至 {0}，未套用。",result.folder) : ""
      ].join("\n");
      el("prepare").disabled = !result.pending || !!result.folder;
    } catch (e) {
      if (session === generation) out.textContent = e.message;
    } finally {
      if (session === generation) el("workspace").inert = false;
    }
  };
}
function describeChanges(changes) {
  return changes.map(({field, added, removed}) => {
    const [section, key] = field.split(".");
    const prefix = section === "local" ? t("本地上游") : section === "remote" ? t("境外上游") : "";
    const name = (prefix ? prefix + " · " : "") + t(labels[key || section]);
    if (added === undefined) return name;
    return name + (added || removed ? " +" + added + "/−" + removed : t("（順序調整）"));
  });
}
function showDiff(result, base) {
  const {changes, before_sha256:before, after_sha256:after} = result.diff;
  const changed = describeChanges(changes);
  const status = result.folder ? t("已儲存草稿至 {0}，未套用。", result.folder) : t("離線檢查通過，未儲存。");
  const detail = changed.length ? t("，已變更 {0}", changed.join(t("、"))) : t("沒有差異");
  const typed = prefix => Object.entries(result.counts).reduce((sum,[key,n]) =>
    key.startsWith(prefix + "_") ? sum + n : sum, 0);
  const blocks = typed("deny"), exceptions = typed("allow");
  const cname = result.counts.cname_targets ? " " + t("CNAME 目標後綴 {0} 個。", result.counts.cname_targets) : "";
  const extra = blocks || exceptions ? " " + t("另按類型計算，封鎖 {0}，例外 {1}。", blocks, exceptions) : "";
  note(status + t("封鎖 {0}，例外 {1}。與「{2}」相比{3}。", result.counts.deny || 0, result.counts.allow || 0, base, detail) + extra + cname);
  el("hashes").textContent = t("可編輯欄位 SHA-256") + "　" + before.slice(0,12) + " → " + after.slice(0,12);
  el("before").textContent = base + "　" + before;
  el("after").textContent = (result.folder ? t("已儲存草稿") : t("預覽草稿")) + "　" + after;
  el("comparison").hidden = false;
}
for (const action of ["preview", "save"]) {
  el(action).onclick = async () => {
    const session = generation;
    note(t("正在離線檢查草稿…"));
    el("workspace").inert = true;
    const base = el("version").textContent;
    try {
      const next = settings();
      const result = await api(action, {revision:data.revision, settings:next});
      if (session !== generation) return;
      if (result.folder) {
        forgetImport();
        discardSet();
        forgetSet();
        el("archive_status").textContent = "";
        data.settings = next;
        for (const k of ["local","remote"]) el(k + "Name").textContent = next[k].server_name;
        clearPlan();
        resetReview();
        data.revision = result.revision;
        el("version").textContent = t("草稿 {0}", data.revision);
        rememberForm();
        markStatusPending();
        loadStatus();
      }
      showDiff(result, base);
    } catch (e) { if (session === generation) note(e.message, true); }
    finally { if (session === generation) el("workspace").inert = false; }
  };
}
function forwardStats(info) {
  const body = el("forward_rows");
  body.replaceChildren();
  const warnings = info?.member_errors || [];
  el("forwards").hidden = !info || !(info.rows.length || info.incomplete || warnings.length);
  el("member_hint").hidden = !warnings.length;
  el("member_warnings").replaceChildren();
  for (const w of warnings) {
    const li = document.createElement("li");
    li.textContent = w.id + " · " + t("第 {0} 個成員收到 {1} 次轉送警告", w.member, w.warnings);
    el("member_warnings").append(li);
  }
  el("forward_info").textContent = info ? t("最近最多 500 次。NOERROR 和 NXDOMAIN 算成功，耗時含失敗。未配對或無效紀錄 {0}。", info.incomplete)
    + (info.window_full ? " " + t("可能已截斷") : "") : "";
  for (const row of info?.rows || []) addForwardRow("forward_rows", row, false);
}
function addForwardRow(target, r, compact) {
  const ms = us => (us / 1000).toFixed(2) + " ms";
  const cells = [r.id, r.width === 1 ? t("單節點") : t("並行 × {0}",r.width), r.attempts,
    r.success_pct + "%", ms(r.mean_us), ms(r.p95_us)];
  if (!compact) cells.push(r.failed, r.servfail, r.refused, r.errors, r.other_rcode);
  const tr = document.createElement("tr");
  for (const value of cells) {
    const td = document.createElement("td");
    td.textContent = value;
    tr.append(td);
  }
  el(target).append(tr);
}
const logResult = el("log_result"), logCache = el("log_cache"), logQuery = el("search");
let logRequest = 0;
// Log text is untrusted. Only prefill complete ASCII hostnames, never a
// pattern, rule fragment or the truncated tail of a long log entry.
function serviceDomain(raw) {
  const match = /^_([a-z0-9-]{1,62})\._(tcp|udp)\.(.+)$/i.exec(raw);
  if (!match || match[1].startsWith("-") || match[1].endsWith("-")) return "";
  const zone = logDomain(match[3]);
  if (!zone.includes(".") || /(^|\.)(localhost|in-addr\.arpa|ip6\.arpa)$/.test(zone)) return "";
  const name = "_" + match[1].toLowerCase() + "._" + match[2].toLowerCase() + "." + zone;
  return name.length <= 253 ? name : "";
}
function logDomain(raw) {
  const name = raw.endsWith(".") ? raw.slice(0,-1) : raw;
  if (name.length > 253 || !/[a-zA-Z]/.test(name) || /[^a-zA-Z0-9.-]/.test(name)) return "";
  if (name.split(".").some(s => !s || s.length > 63 || s.startsWith("-") || s.endsWith("-"))) return "";
  return name.toLowerCase();
}
function rows() {
  const body = el("rows"), search = logQuery.value.toLowerCase();
  body.replaceChildren();
  let count = 0;
  for (const r of recent) {
    const failed = r.code == null || r.code === 2;
    const result = logResult.value;
    if (result && !(result === "blocked" ? r.blocked : result === "failed" ? failed : String(r.code) === result)) continue;
    if (logCache.value && logCache.value !== r.cache) continue;
    if (!r.name.toLowerCase().includes(search)) continue;
    count++;
    const tr = document.createElement("tr");
    const status = ({0:"NOERROR",2:"SERVFAIL",3:"NXDOMAIN",5:"REFUSED"})[r.code] || t("其他或錯誤");
    const cache = {hit:"命中",miss:"未命中",bypass:"略過",unknown:"未記錄"};
    tr.dataset.tone = failed ? "failed" : r.blocked ? "blocked" : r.code === 0 ? "ok" : "other";
    for (const value of [r.time,r.name,recordTypes[r.kind] || r.kind,
      r.blocked ? t("已封鎖") + " · " + status : status,t(cache[r.cache] || "未記錄")]) {
      const td = document.createElement("td");
      const name = tr.children.length === 1 && (logDomain(r.name) || serviceDomain(r.name));
      if (name) {
        const add = document.createElement("button");
        add.type = "button";
        add.className = "log-rule";
        add.textContent = value;
        add.title = t("為 {0} 新增優先規則",name);
        add.setAttribute("aria-label", add.title);
        add.onclick = () => editRule(-1, null, name);
        td.append(add);
      } else td.textContent = value;
      tr.append(td);
    }
    body.append(tr);
  }
  el("log_count").textContent = count ? t("顯示 {0} / {1} 筆",count,recent.length)
    : t(recent.length ? "沒有符合的查詢" : "尚無資料");
  el("log_table").hidden = !count;
  el("log_table").scrollTop = 0;
}
logQuery.oninput = logResult.onchange = logCache.onchange = rows;
function resetSearch() {
  logQuery.value = logResult.value = logCache.value = "";
}
el("reset_search").onclick = () => { resetSearch(); rows(); };
function logHint() {
  el("hint").textContent = !data ? "" : data.logs ? t("按重新整理讀取日誌。") : t("未指定日誌來源。");
  el("hint").classList.toggle("bad",false);
}
function clearLogs() {
  ++logRequest;
  recent = [];
  resetSearch();
  el("report").hidden = true;
  el("clear_logs").disabled = true;
  el("refresh").disabled = !data?.logs;
  el("rows").replaceChildren();
  for (const id of ["stats","top","log_count","no_forwards"]) el(id).textContent = "";
  forwardStats();
  logHint();
}
el("clear_logs").onclick = clearLogs;
el("refresh").onclick = async () => {
  const session = generation, request = ++logRequest;
  el("clear_logs").disabled = false;
  el("refresh").disabled = true;
  el("hint").classList.toggle("bad",false);
  el("hint").textContent = t("讀取中…");
  try {
    const info = await api("logs");
    if (session !== generation || request !== logRequest) return;
    recent = info.rows;
    forwardStats(info.upstreams);
    el("no_forwards").textContent = el("forwards").hidden ? t("尚無上游轉送紀錄。") : "";
    const stats = el("stats");
    stats.replaceChildren();
    const totals = document.createElement("strong");
    totals.textContent = t("查詢 {0}　封鎖 {1}　失敗 {2}", info.total, info.blocked, info.failed);
    stats.append(totals);
    const c = info.cache;
    if (c) {
      const cache = document.createElement("small");
      cache.textContent = t("快取命中 {0}　未命中 {1}　略過 {2}　未記錄 {3}",c.hit,c.miss,c.bypass,c.unknown);
      stats.append(cache);
    }
    el("top").textContent = t("常見封鎖") + "　" + (info.top.map(([name,n]) => name + " × " + n).join("　") || t("尚無資料"));
    rows();
    el("hint").textContent = t("最近最多 500 筆 · 讀取於 {0}", new Date().toLocaleTimeString(language.value));
    el("report").hidden = false;
  } catch (e) {
    if (session !== generation || request !== logRequest) return;
    clearLogs();
    el("hint").classList.toggle("bad",true);
    el("hint").textContent = e.message;
  } finally {
    if (session === generation && request === logRequest) el("refresh").disabled = false;
  }
};
