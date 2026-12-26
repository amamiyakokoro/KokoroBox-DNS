"use strict";
// The page is authored in Traditional Chinese. Only capture original UI
// text before unlocking. Never scan field values, DNS answers or drafts.
const messages = new Map([
  ["KokoroBox DNS · 本機管理", ["KokoroBox DNS · Local admin","KokoroBox DNS · 本地管理"]],
  ["本機管理", ["Local admin","本地管理"]],
  ["鎖定", ["Lock","锁定"]],
  ["開啟管理介面", ["Open local admin","打开管理界面"]],
  ["輸入啟動終端顯示的管理金鑰", ["Enter the key shown in the terminal","输入启动终端显示的管理密钥"]],
  ["解鎖", ["Unlock","解锁"]],
  ["工作區", ["Workspace","工作区"]],
  ["廣告過濾", ["Ad filtering","广告过滤"]],
  ["分流與代理", ["Routing and proxy","分流与代理"]],
  ["本地紀錄", ["Local records","本地记录"]],
  ["解析策略", ["Resolution policy","解析策略"]],
  ["查詢紀錄", ["Query log","查询日志"]],
  ["啟用過濾", ["Enable filtering","启用过滤"]],
  ["DNS 過濾規則", ["DNS filter rules","DNS 过滤规则"]],
  ["來源內容相同，草稿未變更。", ["Identical source block. The draft is unchanged.","来源内容相同，草稿未更改。"]],
  ["復原上次匯入", ["Undo last import","撤销上次导入"]],
  ["已復原上次匯入，請重新檢查差異。", ["Last import undone. Review the changes again.","已撤销上次导入，请重新检查差异。"]],
  ["規則已變更，無法復原匯入。", ["The rules have changed. Cannot undo the import.","规则已更改，无法撤销导入。"]],
  ["匯入文字清單", ["Import text file","导入文本清单"]],
  ["清單來源更新與 SHA-256 核對", ["Update a list or check SHA-256","清单来源更新与 SHA-256 核对"]],
  ["選取檔案更新來源", ["Choose file to update source","选择文件更新来源"]],
  ["更新會替換指定代號的整個區塊，包含其中的手動編輯。請先確認起訖註解。", ["Updating replaces the entire block for this ID, including manual edits inside it. Check both markers first.","更新会替换指定代号的整个区块，包括其中的手动编辑。请先确认起止注释。"]],
  ["請填入要更新的來源代號。", ["Enter the source ID to update.","请填写要更新的来源代号。"]],
  ["來源註解不完整或重複，請先檢查草稿。", ["Check the draft for malformed or duplicate source markers.","来源注释不完整或重复，请先检查草稿。"]],
  ["找不到該來源，請確認代號與大小寫。", ["Source not found. Check the ID and its capitalization.","找不到该来源，请确认代号与大小写。"]],
  ["來源已存在，請使用「選取檔案更新來源」。", ["Source already exists. Use “Choose file to update source”.","来源已存在，请使用“选择文件更新来源”。"]],
  ["原區塊有摘要，請提供新檔的預期 SHA-256。", ["This block has a digest. Supply the new file’s expected SHA-256.","原区块有摘要，请提供新文件的预期 SHA-256。"]],
  ["清單包含保留的來源註解，未匯入。", ["The file contains reserved source markers. Nothing imported.","清单包含保留的来源注释，未导入。"]],
  ["新清單沒有規則，未更新。", ["No rules in the new list. Nothing updated.","新清单没有规则，未更新。"]],
  ["已更新草稿中的來源，請檢查差異。", ["Source updated in the draft. Review the changes.","已更新草稿中的来源，请检查差异。"]],
  ["從可信管道另行取得原始檔摘要，填入後再匯入。沒有預期摘要時，清單將以未驗證狀態加入。", ["Get the digest separately from a trusted source. Without an expected digest the import is marked unverified.","从可信渠道另行获取原始文件摘要，填入后再导入。未提供摘要的清单会标记为未验证。"]],
  ["來源代號（選填）", ["Source ID (optional)","来源代号（可选）"]],
  ["例如 ads-2026-01", ["e.g. ads-2026-01","例如 ads-2026-01"]],
  ["預期 SHA-256", ["Expected SHA-256","预期 SHA-256"]],
  ["64 位十六進位字元", ["64 hexadecimal characters","64 位十六进制字符"]],
  ["上限 3,000,000 位元組。摘要相符只表示原始檔與預期一致，不能證明來源真偽。匯入註解可以編輯。", ["Maximum 3,000,000 bytes. A match confirms the original bytes match the expected digest. It cannot authenticate the source. Import comments are editable.","上限 3,000,000 字节。摘要相符只表示原始文件与预期一致，不能证明来源真伪。导入注释可以编辑。"]],
  ["封鎖回應", ["Blocking response","拦截响应"]],
  ["NXDOMAIN · 網域不存在", ["NXDOMAIN · Domain does not exist","NXDOMAIN · 域名不存在"]],
  ["REFUSED · 拒絕查詢", ["REFUSED · Query refused","REFUSED · 拒绝查询"]],
  ["規則格式", ["Rule syntax","规则格式"]],
  ["封鎖網域和子網域", ["Block the domain and its subdomains","拦截域名和子域名"]],
  ["例外優先，仍依原政策分流", ["Exceptions take priority and follow normal routing","例外优先，仍按原策略分流"]],
  ["只封鎖完整名稱，亦可直接填網域", ["Block an exact name. Bare domains also work.","仅拦截完整名称，也可直接填写域名"]],
  ["本地網域", ["Local domains","本地域名"]],
  ["境外網域", ["Remote domains","境外域名"]],
  ["未分類網域", ["Unclassified domains","未分类域名"]],
  ["境外上游", ["Remote upstream","境外上游"]],
  ["本地上游", ["Local upstream","本地上游"]],
  ["境外經 SOCKS5", ["Remote via SOCKS5","境外经 SOCKS5"]],
  ["本機代理位址", ["Local proxy address","本地代理地址"]],
  ["127.0.0.1:連接埠", ["127.0.0.1:port","127.0.0.1:端口"]],
  ["依 CLI 實際狀態填寫。關閉代理將明確改用直連加密上游。", ["Check the CLI status for the address. Turning off the proxy connects directly to the encrypted upstream.","请根据 CLI 的实际状态填写。关闭代理会改为直连加密上游。"]],
  ["每行一個網域後綴，請勿加入重疊項目。", ["Enter one domain suffix per line. Avoid overlaps.","每行一个域名后缀，请勿添加重叠项。"]],
  ["固定解析 · Hosts", ["Static hosts","固定解析 · Hosts"]],
  ["每行填寫完整主機名，再以空格分隔一個或多個 IP。", ["Enter one hostname per line followed by space-separated IPs.","每行填写完整主机名，再以空格分隔一个或多个 IP。"]],
  ["反向解析 · PTR", ["Reverse records · PTR","反向解析 · PTR"]],
  ["每行填寫一個 IP 和主機名。未知位址的反查將被拒絕。", ["Enter one IP and hostname per line. Reverse lookups for unknown addresses are refused.","每行填写一个 IP 和主机名。未知地址的反查将被拒绝。"]],
  ["從 Hosts 產生 PTR", ["Generate PTR from hosts","从 Hosts 生成 PTR"]],
  ["共用 IP 請明列 PTR，手動設定優先。反查可能顯示已封鎖的主機名稱。", ["Set a PTR for each shared IP. Explicit entries take priority. Reverse lookups can reveal blocked hostnames.","共用 IP 请明确指定 PTR，手动设置优先。反查可能显示已拦截的主机名。"]],
  ["網域重新導向", ["Domain redirects","域名重定向"]],
  ["每行填寫來源與目標。涉及私有網域時，目標須有固定解析。", ["Enter one source and target per line. Private redirects must target static hosts.","每行填写来源与目标。涉及私有域名时，目标须有固定解析。"]],
  ["其他私有網域", ["Additional private domains","其他私有域名"]],
  ["每行一個後綴，未定義的名稱不送往上游。已包含 home.arpa 和 local。", ["One suffix per line. Unknown names stay local. Includes home.arpa and local.","每行一个后缀，未定义的名称不发送至上游。已包含 home.arpa 和 local。"]],
  ["灰名單網域", ["Gray list domains","灰名单域名"]],
  ["每行一個後綴，A／AAAA 先查本地上游。需要隱藏的網域請放在境外分流。", ["One suffix per line. A and AAAA go to the local upstream first. Use remote routing for names you want to keep from the local resolver.","每行一个后缀，A／AAAA 先查本地上游。需要隐藏的域名请放在境外分流。"]],
  ["灰名單可接受的本地 IP", ["Accepted local IPs","灰名单可接受的本地 IP"]],
  ["使用灰名單時必填。每行填一個 IP 或 CIDR，清單外的回應會向境外重查。", ["Required for gray lists. One IP or CIDR per line. Out-of-range answers trigger a remote lookup.","使用灰名单时必填。每行填写一个 IP 或 CIDR，清单外的响应会向境外重查。"]],
  ["灰名單優先境外 IP", ["IPs preferring remote resolution","灰名单优先境外 IP"]],
  ["僅用於灰名單。命中任一位址會向境外重查。", ["Gray lists only. Any match triggers a remote lookup.","仅用于灰名单。命中任一地址会向境外重查。"]],
  ["拒絕的回應 IP", ["Denied response IPs","拒绝的响应 IP"]],
  ["所有上游適用。每行填一個 IP 或 CIDR。", ["All upstreams. One IP or CIDR per line.","适用于所有上游。每行填写一个 IP 或 CIDR。"]],
  ["動態 DNS 網域", ["Dynamic DNS domains","动态 DNS 域名"]],
  ["每行一個後綴，略過快取。指定網域時須一併設定 TTL 上限。", ["One suffix per line. Bypasses the MosDNS cache. Set a TTL cap when using this list.","每行一个后缀，跳过缓存。指定域名时须设置 TTL 上限。"]],
  ["動態 DNS 的 TTL 上限（秒）", ["Dynamic DNS TTL cap (seconds)","动态 DNS 的 TTL 上限（秒）"]],
  ["每條路徑的快取筆數", ["Cache entries per route","每条路径的缓存条数"]],
  ["上限 1000000，留白或 0 停用", ["Max 1000000. Blank or 0 disables caching","上限 1000000，留空或 0 停用"]],
  ["重新整理", ["Refresh","刷新"]],
  ["政策中啟用查詢摘要", ["Enable query summaries in policy","在策略中启用查询摘要"]],
  ["核心輸出可能含客戶端 IP 與網域。此處只在手動讀取時顯示指定日誌末端最多 500 筆，不顯示 IP。", ["Core logs may contain client IPs and domains. Refresh manually to read up to 500 recent entries without client IPs.","核心输出可能含客户端 IP 与域名。仅在手动读取时显示指定日志末尾最多 500 条，不显示 IP。"]],
  ["搜尋查詢網域", ["Search queried domains","搜索查询域名"]],
  ["搜尋網域", ["Search domains","搜索域名"]],
  ["時間", ["Time","时间"]],
  ["網域", ["Domain","域名"]],
  ["類型", ["Type","类型"]],
  ["結果", ["Result","结果"]],
  ["政策草稿", ["Policy draft","策略草稿"]],
  ["草稿不代表服務現況。儲存會建立新目錄，不會重載服務。", ["Drafts are separate from the live service. Saving creates a new folder without reloading DNS.","草稿不代表服务现状。保存会创建新目录，不会重载服务。"]],
  ["捨棄編輯", ["Discard edits","放弃编辑"]],
  ["檢查差異", ["Preview changes","检查差异"]],
  ["儲存草稿", ["Save draft","保存草稿"]],
  ["請求失敗", ["Request failed","请求失败"]],
  ["{0} 個非空白行", ["Nonempty lines · {0}","{0} 个非空白行"]],
  ["按重新整理讀取日誌。", ["Refresh to read the log.","点击刷新读取日志。"]],
  ["未指定日誌來源。", ["No log source configured.","未指定日志来源。"]],
  ["草稿 {0}", ["Draft {0}","草稿 {0}"]],
  ["初始政策", ["Original policy","初始策略"]],
  ["快取筆數及 TTL 請填寫整數。", ["Enter whole numbers for the cache size and TTL.","缓存条数和 TTL 请填写整数。"]],
  ["數值超出範圍。", ["Value out of range.","数值超出范围。"]],
  ["無法開啟，請檢查金鑰和本機連線。", ["Check the key and local connection.","无法打开，请检查密钥和本地连接。"]],
  ["正在讀取本機清單…", ["Reading local list…","正在读取本地清单…"]],
  ["清單需為 1 至 3,000,000 位元組，未匯入。", ["Import failed. Choose a file of 1 to 3,000,000 bytes.","清单须为 1 至 3,000,000 字节，未导入。"]],
  ["來源代號須以英數字開頭，限英數字、底線和連字號，未匯入。", ["Import failed. Start the ID with a letter or digit and use only ASCII letters, digits, underscores and hyphens.","来源代号须以字母或数字开头，仅限英文字母、数字、下划线和连字符，未导入。"]],
  ["預期 SHA-256 格式錯誤，請填入 64 位十六進位字元，未匯入。", ["Import failed. Enter a SHA-256 digest of 64 hexadecimal characters.","预期 SHA-256 格式错误，请填写 64 位十六进制字符，未导入。"]],
  ["瀏覽器無法核對 SHA-256，未匯入。", ["Import failed. This browser cannot verify SHA-256.","浏览器无法核对 SHA-256，未导入。"]],
  ["SHA-256 不符，未匯入。請重新確認清單來源。", ["SHA-256 mismatch. Nothing imported. Check the list source.","SHA-256 不符，未导入。请重新确认清单来源。"]],
  ["最近匯入的原始檔 SHA-256 相符，來源真偽未驗證。", ["The original file matches the expected SHA-256. Source authenticity is unverified.","最近导入的原始文件 SHA-256 相符，来源真伪未验证。"]],
  ["最近匯入的清單未驗證，未提供預期 SHA-256。", ["List unverified. No expected SHA-256 was supplied.","最近导入的清单未验证，未提供预期 SHA-256。"]],
  ["清單已附加至草稿，請檢查差異。", ["List appended to the draft. Review the changes.","清单已附加至草稿，请检查差异。"]],
  ["無法讀取或核對 UTF-8 清單，未匯入。", ["Unable to read or verify this UTF-8 list. Nothing imported.","无法读取或核对 UTF-8 清单，未导入。"]],
  ["匯入失敗，草稿未變更。", ["Import failed. Draft unchanged.","导入失败，草稿未更改。"]],
  ["已還原至{0}。", ["Restored {0}.","已还原至{0}。"]],
  ["草稿已變更，請重新檢查。", ["Draft changed. Preview again.","草稿已更改，请重新检查。"]],
  ["境外代理", ["Remote proxy","境外代理"]],
  ["過濾開關", ["Filtering","过滤开关"]],
  ["過濾規則", ["Filter rules","过滤规则"]],
  ["查詢摘要", ["Query summaries","查询摘要"]],
  ["固定解析", ["Static hosts","固定解析"]],
  ["反向解析", ["Reverse records","反向解析"]],
  ["重新導向", ["Redirects","重定向"]],
  ["私有網域", ["Private domains","私有域名"]],
  ["灰名單本地 IP", ["Gray list local IPs","灰名单本地 IP"]],
  ["灰名單境外 IP", ["Gray list remote IPs","灰名单境外 IP"]],
  ["拒絕 IP", ["Denied IPs","拒绝 IP"]],
  ["動態 DNS TTL", ["Dynamic DNS TTL","动态 DNS TTL"]],
  ["快取筆數", ["Cache size","缓存条数"]],
  ["（順序調整）", [" (reordered)","（顺序调整）"]],
  ["已儲存草稿至 {0}，未套用。", ["Draft saved to {0}. No live changes. ","草稿已保存到 {0}，未应用。"]],
  ["離線檢查通過，未儲存。", ["Offline check passed. Nothing saved. ","离线检查通过，未保存。"]],
  ["封鎖 {0}，例外 {1}。與「{2}」相比{3}。", ["Block rules {0}, exceptions {1}. Compared with {2}{3}.","拦截 {0}，例外 {1}。与「{2}」相比{3}。"]],
  ["，已變更 {0}", [", changed fields include {0}","，已更改 {0}"]],
  ["、", [", ","、"]],
  ["沒有差異", [", no changes","没有差异"]],
  ["可編輯欄位 SHA-256", ["Editable fields SHA-256","可编辑字段 SHA-256"]],
  ["已儲存草稿", ["Saved draft","已保存草稿"]],
  ["預覽草稿", ["Draft preview","预览草稿"]],
  ["正在離線檢查草稿…", ["Checking draft offline…","正在离线检查草稿…"]],
  ["已封鎖", ["Blocked","已拦截"]],
  ["其他或錯誤", ["Other or error","其他或错误"]],
  ["查詢 {0}　封鎖 {1}　失敗 {2}", ["Queries {0} · Blocked {1} · Failed {2}","查询 {0}　拦截 {1}　失败 {2}"]],
  ["常見封鎖", ["Most blocked","常见拦截"]],
  ["尚無資料", ["No data yet","暂无数据"]],
  ["政策欄位或格式不正確", ["Invalid policy fields or format","策略字段或格式不正确"]],
  ["網域後綴重疊，請檢查分流與私有網域", ["Overlapping suffixes. Check routing and private domains.","域名后缀重叠，请检查分流与私有域名"]],
  ["未指定日誌檔案", ["No log file configured","未指定日志文件"]],
  ["版本已變更，請重新載入", ["The revision changed. Reload the page.","版本已更改，请重新加载"]],
  ["請求遭拒", ["請求遭拒","请求被拒绝"]],
  ["政策檔案過大", ["Policy too large","策略过大"]],
  ["JSON 無效", ["Invalid JSON","JSON 无效"]],
]);
const language = document.getElementById("language");
function t(key, ...args) {
  const index = {"en":0, "zh-Hans":1}[language.value];
  const text = messages.get(key)?.[index] ?? key;
  return text.replace(/\{(\d+)\}/g, (match, i) => args[i] ?? match);
}

function setupLanguage() {
  const labels = [];
  const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const node = walker.currentNode;
    const key = node.data.trim();
    if (["endpoint", "version"].includes(node.parentElement.id)) continue;
    if (messages.has(key)) labels.push(() => { node.data = t(key); });
  }
  for (const field of document.querySelectorAll("[placeholder],[aria-label]")) {
    for (const attr of ["placeholder", "aria-label"]) {
      const key = field.getAttribute(attr);
      if (messages.has(key)) labels.push(() => field.setAttribute(attr, t(key)));
    }
  }
  language.onchange = () => {
    document.documentElement.lang = language.value;
    document.getElementById("error").textContent = "";
    for (const update of labels) update();
    // Locking replaces these two original text nodes.
    document.getElementById("endpoint").textContent = t("本機管理");
    document.getElementById("version").textContent = t("政策草稿");
  };
  language.value = "zh-Hant";
}
setupLanguage();
