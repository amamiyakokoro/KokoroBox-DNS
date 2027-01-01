mod bundle;
mod change;
mod client_tls;
mod console;
mod console_http;
mod diagnostics;
mod doctor;
mod editor;
mod explain;
mod filter;
mod management;
mod networks;
mod persistence;
mod policy;
mod proxy;
mod query;
mod records;
mod resolution;
mod sets;
mod sources;
mod upstream_stats;

use diagnostics::Language;
use policy::{Policy, RemotePath};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "kokorobox-dns --version
kokorobox-dns --help [en|zh-Hant|zh-Hans]
kokorobox-dns --lang en|zh-Hant|zh-Hans COMMAND ...
kokorobox-dns check POLICY.json [CONFIG.json]
kokorobox-dns doctor POLICY.json [--wait SECONDS]
kokorobox-dns cache-check POLICY.json CONFIG.json [/absolute/path/to/mosdns] DIR
kokorobox-dns cache-next SESSION.json cold|save
kokorobox-dns check-change DIR [NAME QTYPE]
kokorobox-dns check-change DIR --routes < CASES.txt
kokorobox-dns drafts DIR
kokorobox-dns draft-check DIR ID
kokorobox-dns draft-plan SESSION.json ID
kokorobox-dns draft-restore SESSION.json ID REVISION POLICY_SHA256
kokorobox-dns plan SESSION.json
kokorobox-dns prepare SESSION.json REVISION
kokorobox-dns metrics SESSION.json
kokorobox-dns upstream-stats < LOG_WINDOW
kokorobox-dns query SESSION.json NAME A|AAAA|CNAME|PTR|MX|TXT|SRV|SVCB|HTTPS|CAA|NS|SOA udp|tcp
kokorobox-dns diagnose SESSION.json NAME
kokorobox-dns status SESSION.json [NAME QTYPE]
kokorobox-dns status SESSION.json NAME A|AAAA --answer-ips < IPS.txt
kokorobox-dns status SESSION.json NAME QTYPE --outcomes < BATCHES.txt
kokorobox-dns status SESSION.json NAME QTYPE --cname-targets < TARGETS.txt
kokorobox-dns explain POLICY.json NAME QTYPE
kokorobox-dns explain POLICY.json NAME A|AAAA --answer-ips < IPS.txt
kokorobox-dns explain POLICY.json NAME QTYPE --outcomes < BATCHES.txt
kokorobox-dns explain POLICY.json NAME QTYPE --cname-targets < TARGETS.txt
kokorobox-dns route-check POLICY.json < CASES.txt
kokorobox-dns import-set domain_set|ip_set|hosts [SHA256] < FILE
kokorobox-dns source-add DIR ID TARGET [SHA256] < FILE
kokorobox-dns sources DIR
kokorobox-dns source-show DIR VERSION
kokorobox-dns source-status SESSION.json VERSION
kokorobox-dns source-plan SESSION.json FROM TO
kokorobox-dns source-restore SESSION.json FROM TO REVISION
kokorobox-dns render POLICY.json CONFIG.json
kokorobox-dns web POLICY.json [--web-port PORT] [--web-dir DIR] [--web-log FILE]
kokorobox-dns agh /absolute/AdGuardHome.yaml /absolute/work-dir [--check-config]
kokorobox-dns run POLICY.json CONFIG.json [/absolute/path/to/trusted/mosdns] [--no-web | WEB_OPTIONS] [--cache-dir DIR [--cold-start]]";

fn help(lang: Language) -> String {
    let text = match lang {
        Language::En => {
            "check validates a policy offline and optionally compares a generated configuration.
cache-check inspects a stopped instance's snapshot offline without consuming it. Use the same --proxy override as run.
cache-next controls the next snapshot on shutdown. --cold-start skips restore on this run.
draft-plan reviews a saved pair. draft-restore creates a new draft without applying it.
check-change verifies both pairs offline. --routes checks rollback and candidate expectations (OLD [RULE] => NEW [RULE]).
plan compares startup and saved policy. prepare writes candidate and rollback files without applying them.
metrics summarizes queries, cache and forwards from --web-log. upstream-stats reads up to 512 KiB on stdin.
diagnose sends four live A/AAAA queries over UDP and TCP. Inspect each result.
query sends one real lookup to the managed DNS listener. It may contact upstreams.
NS shows nameservers. SOA shows primary, mailbox, serial, refresh, retry, expire and minimum.
CAA shows flags, tag and quoted value. Types above 255 bypass the MosDNS cache.
SVCB and HTTPS show advertised targets and service hints only. No service connection is tested.
status shows the managed child and saved draft, or predicts a route using the startup policy.
doctor sends localhost A and AAAA queries over UDP and TCP to the policy's loopback listener.
--wait retries startup connection refusals and timeouts for 1 to 60 seconds.
source-status locates a version in startup and saved policies. source-plan and source-restore replace a unique block in a new draft.
source-add archives a local list in a private workspace. sources lists versions. source-show verifies and prints the entries.
import-set checks a local text list from stdin and prints JSON. No policy is changed.
Ordered replies use nodata (route empty), refused or nxdomain (all types only).
route-check compares up to 32 offline cases (NAME QTYPE ROUTE [RULE|-] [via=direct|socks5|mixed|none] [transport=SET]). A mismatch exits nonzero.
transport=SET requires the exact configured set (doh, doh3, dot, doq joined with +, or none). No handshake or egress test.
Use group_cname=deny|off|none to check group CNAME target rejection.
Use group_ips=allow|deny|both|off|none to check group answer IP lists.
Use group_path=direct|remote|require_socks5|none to check the group policy. require_socks5 rejects --proxy off.
Use local_rr=0s..86400s|nodata|none to check local A/AAAA/TXT/MX/SRV/HTTPS/SVCB/CAA/NS/SOA record TTLs or missing types.
Use local_count=0..4|none to count local_rr records for the requested type.
PTR accepts an IPv4/IPv6 address or a reverse name. Manual entries use IP HOST [ttl=SECONDS].
Use ptr_target=HOST with static_ptr to check the target without printing either name.
Use ptr_source=manual|hosts|local_rr|none and ptr_ttl=0s..86400s|none for static PTRs.
Use soa_serial=42 or soa=ns.test:admin.site.test:42:3600:600:86400:0 for a local SOA serial or full record.
Use ns=ns1.test,ns2.test to verify the entire local NS set without testing delegation.
Use mx=null for a single MX 0 . or mx=10:mail.test,20:backup.test to verify the entire local MX set.
Use caa=0:issue:ca.test,128:issuewild:; to compare the full local CAA set without printing issuers.
Use binding=owner|target|mixed|none to check local HTTPS/SVCB ServiceMode targets.
Use srv=targets|unavailable|none to check local SRV data.
Use group_cache_type=matched|unmatched|off|none for additional group cache_bypass_types (none outside groups).
Use cache_rule=matched|unmatched|off|none to check domain and type cache bypass rules.
Use cache_suffix_ttl=1s..86400s|unmatched|off|none for cache_ttl_limits on eligible lookups.
Use suffix_ttl=1s..86400s|unmatched|off|none for response_ttl_limits without forcing cache bypass.
ddns= checks the lowest matching cap across ddns_limits and ddns_domains.
Optional cache=eligible|bypass|off|none and ddns=1s..3600s|unmatched|off|none check configuration only.
Use cache_source=resolution|route|group|none to check where cache size is set.
Use entries=0..1000000|none for the configured cache size, not current occupancy.
Use nodata_retry=on|off|none for missing-type retries in multi-batch groups.
Set retry_address_type to A or AAAA to narrow retry_empty_address=true.
Use standby=always|ondemand|none and threshold=1ms..5000ms|none for timed backups.
Use cache_ttl=1s..86400s|off|none for the NOERROR cache write cap.
Group and global TTL caps use the lower value for each stage.
Use ttl=1s..86400s|off|none for the effective forwarded response cap.
--cname-targets tests 1..16 whitespace-separated CNAME targets in the first selected answer on a cache miss, assuming other checks pass. No lookups or chain validation.
--outcomes simulates a cache miss. One line per batch, one IP=..., NXDOMAIN, NODATA, SERVFAIL, REFUSED or TIMEOUT per member. No live results.
--answer-ips tests a hypothetical first answer against IP rules (1..32 whitespace-separated IPs, no DNS). Cannot share stdin with --proxy on.
explain predicts one IN query offline. It does not observe a live route or a cache hit.
render creates a new file. run starts MosDNS and the embedded console on 127.0.0.1 (random port).
web opens just the editor. Use --web-port, --web-dir or --web-log independently. --no-web disables the console.
run and cache-check default to bundled MosDNS. agh runs bundled AdGuard Home separately.
run --cache-dir DIR opts into positive cache snapshots in a private absolute directory (0700).

For check, cache-check, explain, render and run, append --proxy on|off|IP:PORT to override the remote route only.
DoH3 and DoQ require direct UDP, including parallel and backup endpoints.
on reads kokorobox status --json from stdin. off selects direct TLS.
Use the same override when rendering, checking and running."
        }
        Language::Hant => {
            "check 離線檢查策略，可同時比對已產生的設定。
cache-check 離線檢查已停止實例的快照，不消耗檔案。代理覆寫請與 run 一致。
cache-next 指定停止時是否保留快照。--cold-start 讓本次啟動略過舊快照。
draft-plan 比較已儲存的設定配對。draft-restore 另存新草稿，不套用。
check-change 離線核對兩組檔案。--routes 批次驗收回退與候選路徑（舊路徑 [項次] => 新路徑 [項次]）。
plan 比較啟動策略與已儲存草稿。prepare 只產生候選和回退檔，不套用。
metrics 彙整 --web-log 中的查詢、快取與轉送。upstream-stats 從標準輸入讀取最多 512 KiB。
diagnose 透過 UDP、TCP 實際查詢 A 和 AAAA，共四次。請核對各項結果。
query 對受管 DNS 執行一次實際查詢，可能連到上游。
NS 顯示名稱伺服器。SOA 顯示主伺服器、信箱、序號、刷新、重試、到期與最小值。
CAA 顯示旗標、標籤與引號內的值。類型編號大於 255 時略過 MosDNS 快取。
SVCB 與 HTTPS 只顯示回覆中的目標與服務提示，不測試服務連線。
status 顯示受管程序及已儲存草稿，或依啟動策略試算分流。
doctor 透過 UDP 和 TCP 向策略指定的回環監聽埠查詢 localhost 的 A 和 AAAA 記錄。
--wait 可設定 1 至 60 秒的等候時間，啟動期間連線被拒或逾時會重試。
source-status 定位啟動及已儲存策略中的版本內容。source-plan 比較後可用 source-restore 僅替換唯一區段，另存新草稿。
source-add 保存清單到私有工作目錄。sources 列出版本。source-show 核對並輸出內容。
import-set 從標準輸入核對本機清單，輸出 JSON，不變更策略。
優先規則可用 nodata（路徑 empty）、refused 或 nxdomain（僅所有類型）。
route-check 離線核對至多 32 筆 NAME QTYPE ROUTE [RULE|-] [via=direct|socks5|mixed|none] [transport=SET]，不符時退出碼非零。
transport=SET 核對設定的完整協定集合（doh、doh3、dot、doq 以 + 連接，或 none）。不驗證握手或實際出口。
用 group_cname=deny|off|none 核對群組 CNAME 目標拒絕設定。
用 group_ips=allow|deny|both|off|none 核對群組回覆 IP 清單。
用 group_path=direct|remote|require_socks5|none 核對群組路徑。require_socks5 拒絕 --proxy off。
用 local_rr=0s..86400s|nodata|none 核對本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA／NS／SOA 的 TTL 或缺少的類型。
用 local_count=0..4|none 核對 local_rr 中所查類型的筆數。
PTR 可填 IPv4／IPv6 位址或反向名稱。手動格式為 IP HOST [ttl=SECONDS]。
用 static_ptr 和 ptr_target=HOST 核對目標，結果不列出主機名。
用 ptr_source=manual|hosts|local_rr|none 及 ptr_ttl=0s..86400s|none 核對靜態反查。
用 soa_serial=42 或 soa=ns.test:admin.site.test:42:3600:600:86400:0 核對本地 SOA 序號或完整紀錄。
用 ns=ns1.test,ns2.test 核對完整的本地 NS 集合，不測試委派。
用 mx=null 核對唯一的 MX 0 .，或用 mx=10:mail.test,20:backup.test 核對完整本地 MX 集合。
用 caa=0:issue:ca.test,128:issuewild:; 核對完整本地 CAA 集合，報告隱去簽發者。
用 binding=owner|target|mixed|none 核對本地 HTTPS／SVCB 服務目標。
用 srv=targets|unavailable|none 核對本地 SRV 資料。
用 group_cache_type=matched|unmatched|off|none 核對群組另設的 cache_bypass_types，未走群組填 none。
用 cache_rule=matched|unmatched|off|none 核對網域與類型快取規則。
用 cache_suffix_ttl=1s..86400s|unmatched|off|none 核對可快取查詢的網域寫入上限。
用 suffix_ttl=1s..86400s|unmatched|off|none 核對 response_ttl_limits，不強制略過快取。
ddns= 核對 ddns_limits 和 ddns_domains 命中的最短上限。
可加 cache=eligible|bypass|off|none 與 ddns=1s..3600s|unmatched|off|none，只核對快取及秒數設定。
用 cache_source=resolution|route|group|none 核對快取筆數來源。
用 entries=0..1000000|none 核對設定的快取筆數，無法推算當前用量。
多批群組可核對 nodata_retry=on|off|none（缺少所求類型時備援）。
開啟 retry_empty_address 後，可用 retry_address_type 限定 A 或 AAAA。
計時備援可核對 standby=always|ondemand|none 和 threshold=1ms..5000ms|none。
可用 cache_ttl=1s..86400s|off|none 核對 NOERROR 快取寫入上限。
寫入與回覆各取群組和全域 TTL 上限的較小值。
可用 ttl=1s..86400s|off|none 核對轉送回覆適用的上限。
--cname-targets 以空白分隔的 1 至 16 個 CNAME 目標試算快取未命中且其他檢查通過時的首批選定回覆。不查 DNS 或驗證別名鏈。
--outcomes 假設快取未命中。每批一行，每個成員填 IP=...、NXDOMAIN、NODATA、SERVFAIL、REFUSED 或 TIMEOUT。僅供試算。
--answer-ips 以 1 至 32 個空白分隔的 IP 試算首批回覆，不查 DNS。無法與 --proxy on 共用標準輸入。
explain 離線預測單筆 IN 查詢的處理方式，無法確認實際出口或快取命中。
render 建立新檔。run 核對兩份檔案後，啟動 MosDNS 與回環管理頁（隨機埠）。可用 --no-web 關閉管理頁。web 只開啟編輯器。
run 和 cache-check 預設使用隨附的 MosDNS。agh 獨立啟動隨附的 AdGuard Home。
run 可用 --cache-dir DIR 將正向快取儲存到私人目錄（絕對路徑，0700）。

check、cache-check、explain、render 和 run 可在末尾加上 --proxy on|off|IP:PORT，只覆寫境外路徑。
DoH3 和 DoQ 僅支援 UDP 直連，並行和備援端點也受此限制。
on 從標準輸入讀取 kokorobox status --json。off 使用 TLS 直連。
產生、檢查和執行時請使用相同的代理選項。"
        }
        Language::Hans => {
            "check 离线检查策略，可同时比对已生成的配置。
cache-check 离线检查已停止实例的快照，不消耗文件。代理覆盖请与 run 一致。
cache-next 指定停止时是否保留快照。--cold-start 让本次启动跳过旧快照。
draft-plan 比较已保存的配置配对。draft-restore 另存新草稿，不应用。
check-change 离线核对两组文件。--routes 批量验收回退与候选路径（旧路径 [序号] => 新路径 [序号]）。
plan 比较启动策略与已保存草稿。prepare 只生成候选和回退文件，不应用。
metrics 汇总 --web-log 中的查询、缓存和转发。upstream-stats 从标准输入读取最多 512 KiB。
diagnose 通过 UDP、TCP 实际查询 A 和 AAAA，共四次。请核对各项结果。
query 对受管 DNS 执行一次实际查询，可能连接上游。
NS 显示名称服务器。SOA 显示主服务器、邮箱、序列号、刷新、重试、过期和最小值。
CAA 显示标志、标签和引号内的值。类型编号大于 255 时跳过 MosDNS 缓存。
SVCB 和 HTTPS 只显示响应中的目标和服务提示，不测试服务连接。
status 显示受管进程及已保存草稿，或按启动策略试算分流。
doctor 通过 UDP 和 TCP 向策略指定的回环监听端口查询 localhost 的 A 和 AAAA 记录。
--wait 可设置 1 至 60 秒的等待时间，启动期间连接被拒或超时会重试。
source-status 定位启动及已保存策略中的版本内容。source-plan 比较后可用 source-restore 仅替换唯一区段，另存新草稿。
source-add 保存列表到私有工作目录。sources 列出版本。source-show 核对并输出内容。
import-set 从标准输入核对本机列表，输出 JSON，不更改策略。
优先规则可用 nodata（路径 empty）、refused 或 nxdomain（仅所有类型）。
route-check 离线核对最多 32 条 NAME QTYPE ROUTE [RULE|-] [via=direct|socks5|mixed|none] [transport=SET]，不符时退出码非零。
transport=SET 核对配置的完整协议集合（doh、doh3、dot、doq 以 + 连接，或 none）。不验证握手或实际出口。
用 group_cname=deny|off|none 核对组内 CNAME 目标拒绝设置。
用 group_ips=allow|deny|both|off|none 核对组响应 IP 列表。
用 group_path=direct|remote|require_socks5|none 核对组路径。require_socks5 拒绝 --proxy off。
用 local_rr=0s..86400s|nodata|none 核对本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA／NS／SOA 的 TTL 或缺少的类型。
用 local_count=0..4|none 核对 local_rr 中所查类型的条数。
PTR 可填 IPv4／IPv6 地址或反向名称。手动格式为 IP HOST [ttl=SECONDS]。
用 static_ptr 和 ptr_target=HOST 核对目标，结果不列出主机名。
用 ptr_source=manual|hosts|local_rr|none 及 ptr_ttl=0s..86400s|none 核对静态反查。
用 soa_serial=42 或 soa=ns.test:admin.site.test:42:3600:600:86400:0 核对本地 SOA 序号或完整记录。
用 ns=ns1.test,ns2.test 核对完整的本地 NS 集合，不测试委派。
用 mx=null 核对唯一的 MX 0 .，或用 mx=10:mail.test,20:backup.test 核对完整本地 MX 集合。
用 caa=0:issue:ca.test,128:issuewild:; 核对完整本地 CAA 集合，报告隐去签发者。
用 binding=owner|target|mixed|none 核对本地 HTTPS／SVCB 服务目标。
用 srv=targets|unavailable|none 核对本地 SRV 数据。
用 group_cache_type=matched|unmatched|off|none 核对组内另设的 cache_bypass_types，未走组填 none。
用 cache_rule=matched|unmatched|off|none 核对域名与类型缓存规则。
用 cache_suffix_ttl=1s..86400s|unmatched|off|none 核对可缓存查询的域名写入上限。
用 suffix_ttl=1s..86400s|unmatched|off|none 核对 response_ttl_limits，不强制跳过缓存。
ddns= 核对 ddns_limits 和 ddns_domains 命中的最短上限。
可加 cache=eligible|bypass|off|none 与 ddns=1s..3600s|unmatched|off|none，只核对缓存及秒数配置。
用 cache_source=resolution|route|group|none 核对缓存条数来源。
用 entries=0..1000000|none 核对设置的缓存条数，无法推算当前用量。
多批组可核对 nodata_retry=on|off|none（缺少所求类型时备用）。
开启 retry_empty_address 后，可用 retry_address_type 限定 A 或 AAAA。
计时备用可核对 standby=always|ondemand|none 和 threshold=1ms..5000ms|none。
可用 cache_ttl=1s..86400s|off|none 核对 NOERROR 缓存写入上限。
写入与响应各取组和全局 TTL 上限的较小值。
可用 ttl=1s..86400s|off|none 核对转发响应适用的上限。
--cname-targets 用空白分隔的 1 至 16 个 CNAME 目标试算缓存未命中且其他检查通过时的首批选定响应。不查 DNS 或验证别名链。
--outcomes 假设缓存未命中。每批一行，每个成员填 IP=...、NXDOMAIN、NODATA、SERVFAIL、REFUSED 或 TIMEOUT。仅供试算。
--answer-ips 用 1 至 32 个空白分隔的 IP 试算首批响应，不查 DNS。无法与 --proxy on 共用标准输入。
explain 离线预测单条 IN 查询的处理方式，无法确认实际出口或缓存命中。
render 创建新文件。run 核对两个文件后，启动 MosDNS 与回环管理页（随机端口）。可用 --no-web 关闭管理页。web 只打开编辑器。
run 和 cache-check 默认使用随附的 MosDNS。agh 独立启动随附的 AdGuard Home。
run 可用 --cache-dir DIR 将正向缓存保存到私有目录（绝对路径，0700）。

check、cache-check、explain、render 和 run 可在末尾加上 --proxy on|off|IP:PORT，仅覆盖境外路径。
DoH3 和 DoQ 仅支持 UDP 直连，并行和备用端点也受此限制。
on 从标准输入读取 kokorobox status --json。off 使用 TLS 直连。
生成、检查和运行时请使用相同的代理选项。"
        }
    };
    format!("{USAGE}\n\n{text}")
}

fn load_policy(policy: &str, via: Option<RemotePath>) -> Result<Policy, String> {
    let bytes = fs::read(policy).map_err(|e| format!("read policy: {e}"))?;
    let mut policy: Policy = serde_json::from_slice(&bytes).map_err(|e| format!("policy: {e}"))?;
    if let Some(path) = via {
        policy.remote_path = path;
    }
    Ok(policy)
}

fn compile(policy: &str, via: Option<RemotePath>) -> Result<Vec<u8>, String> {
    compile_model(&load_policy(policy, via)?)
}

fn compile_model(policy: &Policy) -> Result<Vec<u8>, String> {
    let output = policy.compile()?;
    if let Some(tls) = &policy.client_tls {
        tls.check_files()?;
    }
    let mut config = serde_json::to_vec_pretty(&output).map_err(|e| e.to_string())?;
    config.push(b'\n');
    Ok(config)
}

fn config_path(path: &str) -> Result<&Path, String> {
    let path = Path::new(path);
    // Viper selects the configuration decoder from the filename.
    if path.extension().is_some_and(|ext| ext == "json") {
        Ok(path)
    } else {
        Err("MosDNS configuration filename must end in .json".into())
    }
}

fn verify(policy: &str, config: &str, via: Option<RemotePath>) -> Result<(), String> {
    verify_output(config, &compile(policy, via)?)
}

fn verify_output(config: &str, expected: &[u8]) -> Result<(), String> {
    let path = config_path(config)?;
    let meta = path
        .symlink_metadata()
        .map_err(|e| format!("inspect config: {e}"))?;
    if !meta.is_file() {
        return Err("expected an existing regular config file (no symlinks)".into());
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err("config must not be writable by group or others".into());
    }
    if fs::read(path).map_err(|e| format!("read config: {e}"))? != expected {
        return Err("config differs from policy output; render a fresh file".into());
    }
    Ok(())
}

fn render(policy: &str, config: &str, via: Option<RemotePath>) -> Result<(), String> {
    let bytes = compile(policy, via)?;
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(config_path(config)?)
        .map_err(|e| format!("create config: {e}"))?;
    write_config(file, &bytes).map_err(|e| format!("write config: {e}"))
}

fn write_config(mut file: fs::File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

fn read_sample(flag: &str) -> Result<String, &'static str> {
    use std::io::Read;
    let (limit, error) = match flag {
        "--cname-targets" => (explain::CNAME_LIMIT, explain::INVALID_CNAME),
        "--outcomes" => (explain::outcomes::LIMIT, explain::outcomes::INVALID),
        "--answer-ips" => (explain::ANSWER_LIMIT, explain::INVALID_ANSWER),
        _ => return Err("invalid sample flag"),
    };
    let mut text = String::new();
    io::stdin()
        .take(limit as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|_| error)?;
    if text.len() > limit {
        return Err(error);
    }
    Ok(text)
}

fn read_cases() -> Result<String, &'static str> {
    use std::io::Read;
    let mut text = String::new();
    io::stdin()
        .take(explain::checks::MAX as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|_| "expected UTF-8 route cases")?;
    if text.len() > explain::checks::MAX {
        return Err(explain::checks::LIMIT);
    }
    Ok(text)
}

fn execute(args: &[String], lang: Language) -> Result<(), String> {
    let (args, via) = match args {
        [rest @ .., flag, value]
            if flag == "--proxy"
                && matches!(
                    rest.first().map(String::as_str),
                    Some("check" | "cache-check" | "explain" | "render" | "run")
                ) =>
        {
            if value == "on"
                && matches!(rest, [cmd, _, _, _, opt] if cmd == "explain" && opt == "--answer-ips")
            {
                return Err("--answer-ips and --proxy on both require stdin".into());
            }
            if value == "on"
                && matches!(rest, [cmd, _, _, _, opt] if cmd == "explain" && opt == "--outcomes")
            {
                return Err("--outcomes and --proxy on both require stdin".into());
            }
            if value == "on"
                && matches!(rest, [cmd, _, _, _, opt] if cmd == "explain" && opt == "--cname-targets")
            {
                return Err("--cname-targets and --proxy on both require stdin".into());
            }
            (rest, Some(proxy::parse(value)?))
        }
        _ => (args, None),
    };
    match args {
        [flag] if flag == "--version" || flag == "-V" => {
            println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        }
        [flag, rest @ ..] if matches!(flag.as_str(), "--help" | "-h") && rest.len() <= 1 => {
            let selected = rest
                .first()
                .map(|s| Language::parse(s))
                .transpose()?
                .unwrap_or(lang);
            println!("{}", help(selected));
        }
        [cmd, file, name] if cmd == "diagnose" => {
            management::print(file, cmd, serde_json::json!({"name":name}))?
        }
        [cmd, file, name, kind, transport] if cmd == "query" => management::print(
            file,
            "query",
            serde_json::json!({"name":name,"qtype":kind,"transport":transport}),
        )?,
        [cmd, config, work, flags @ ..] if cmd == "agh" => {
            let check = match flags {
                [] => false,
                [flag] if flag == "--check-config" => true,
                _ => return Err(help(lang)),
            };
            bundle::agh(config, work, check)?;
        }
        [cmd, policy, config, args @ ..] if cmd == "cache-check" => {
            let (core, dir) = match args {
                [dir] => (bundle::mosdns(None)?, dir),
                [core, dir] => (bundle::mosdns(Some(core))?, dir),
                _ => return Err(help(lang)),
            };
            let verified = compile(policy, via).map_err(|_| "cannot load policy, run check")?;
            verify_output(config, &verified)?;
            let report = persistence::inspect(Path::new(dir), &core, &verified)
                .map_err(|e| format!("cache: {e}"))?;
            println!("{}", serde_json::json!(report));
            if !report.valid() {
                return Err("cache snapshot unavailable".into());
            }
        }
        [cmd, file, mode] if cmd == "cache-next" && matches!(mode.as_str(), "cold" | "save") => {
            management::print(file, "cache-next", serde_json::json!({"mode":mode}))?
        }
        [cmd, file, version] if cmd == "source-status" => {
            management::print(file, cmd, serde_json::json!({"version":version}))?
        }
        [cmd, file, from, to] if cmd == "source-plan" => {
            management::print(file, cmd, serde_json::json!({"from":from,"to":to}))?
        }
        [cmd, file, from, to, rev] if cmd == "source-restore" => {
            let revision = rev.parse::<u64>().map_err(|_| "invalid draft revision")?;
            management::print(
                file,
                cmd,
                serde_json::json!({"from":from,"to":to,"revision":revision}),
            )?
        }
        [cmd, dir] if cmd == "drafts" => println!("{}", editor::history::list(Path::new(dir))?),
        [cmd, dir, id] if cmd == "draft-check" => {
            println!("{}", editor::history::check(Path::new(dir), id)?)
        }
        [cmd, file, id] if cmd == "draft-plan" => {
            management::print(file, cmd, serde_json::json!({"id":id}))?
        }
        [cmd, file, id, revision, hash] if cmd == "draft-restore" => {
            let revision = revision
                .parse::<u64>()
                .map_err(|_| "invalid draft revision")?;
            management::print(
                file,
                cmd,
                serde_json::json!({"id":id,"revision":revision,"policy_sha256":hash}),
            )?
        }
        [cmd, folder, rest @ ..] if cmd == "check-change" => {
            let query = match rest {
                [] => None,
                [flag] if flag == "--routes" => Some(change::Probe::Routes(read_cases()?)),
                [name, kind] => Some(change::Probe::One(name, kind)),
                _ => return Err(help(lang)),
            };
            let report = change::verify(Path::new(folder), None, query)?;
            println!("{report}");
            if report["routes_passed"] == false {
                return Err("route expectations failed".into());
            }
        }
        [cmd, file] if cmd == "plan" => management::print(file, "plan", serde_json::json!({}))?,
        [cmd, file, revision] if cmd == "prepare" => {
            let revision = revision
                .parse::<u64>()
                .map_err(|_| "invalid draft revision")?;
            management::print(file, "prepare", serde_json::json!({"revision":revision}))?
        }
        [cmd] if cmd == "upstream-stats" => {
            use std::io::Read;
            let mut bytes = Vec::new();
            io::stdin()
                .take(upstream_stats::LIMIT as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            if bytes.len() > upstream_stats::LIMIT {
                return Err("log window exceeds 512 KiB".into());
            }
            println!("{}", upstream_stats::summarize(&bytes));
        }
        [cmd, file] if cmd == "metrics" => {
            management::print(file, "metrics", serde_json::json!({}))?
        }
        [cmd, file] if cmd == "status" => management::print(file, "status", serde_json::json!({}))?,
        [cmd, file, name, kind, flag] if cmd == "status" && flag == "--cname-targets" => {
            management::print(
                file,
                "explain-active",
                serde_json::json!({"name":name,"qtype":kind,"cname_targets":read_sample(flag)?}),
            )?
        }
        [cmd, file, name, kind, flag] if cmd == "status" && flag == "--outcomes" => {
            management::print(
                file,
                "explain-active",
                serde_json::json!({"name":name,"qtype":kind,"outcomes":read_sample(flag)?}),
            )?
        }
        [cmd, file, name, kind, flag] if cmd == "status" && flag == "--answer-ips" => {
            management::print(
                file,
                "explain-active",
                serde_json::json!({"name":name,"qtype":kind,"answer_ips":read_sample(flag)?}),
            )?
        }
        [cmd, file, name, kind] if cmd == "status" => management::print(
            file,
            "explain-active",
            serde_json::json!({"name":name,"qtype":kind}),
        )?,
        [cmd, policy, rest @ ..] if cmd == "doctor" => {
            let wait = match rest {
                [] => None,
                [flag, seconds] if flag == "--wait" => {
                    let seconds = seconds
                        .parse::<u64>()
                        .ok()
                        .filter(|n| {
                            (1..=60).contains(n) && seconds.bytes().all(|c| c.is_ascii_digit())
                        })
                        .ok_or("--wait expects 1..60 seconds")?;
                    Some(std::time::Duration::from_secs(seconds))
                }
                _ => return Err(help(lang)),
            };
            let policy = load_policy(policy, None)?;
            policy.compile()?;
            println!("{}", doctor::probe(policy.listen_port, wait)?);
        }
        [cmd, dir] if cmd == "sources" => println!("{}", sources::list(Path::new(dir))?),
        [cmd, dir, version] if cmd == "source-show" => {
            println!("{}", sources::show(Path::new(dir), version)?)
        }
        [cmd, dir, id, target, rest @ ..] if cmd == "source-add" && rest.len() <= 1 => {
            use std::io::Read;
            let mut bytes = Vec::new();
            io::stdin()
                .take((sets::MAX + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            println!(
                "{}",
                sources::add(
                    Path::new(dir),
                    id,
                    target,
                    &bytes,
                    rest.first().map_or("", String::as_str)
                )?
            );
        }
        [cmd, kind, rest @ ..] if cmd == "import-set" && rest.len() <= 1 => {
            use std::io::Read;
            let mut bytes = Vec::new();
            io::stdin()
                .take((sets::MAX + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| e.to_string())?;
            let expected = rest.first().map_or("", String::as_str);
            println!("{}", sets::parse(kind, &bytes, expected)?);
        }
        [cmd, policy] if cmd == "route-check" => {
            let policy = load_policy(policy, None).map_err(|_| "cannot load policy, run check")?;
            let report = explain::checks::check(&policy, &read_cases()?)?;
            println!("{report}");
            if report["total"] != report["passed"] {
                return Err("route expectations failed".into());
            }
        }
        [cmd, policy, name, kind, flag] if cmd == "explain" && flag == "--cname-targets" => {
            let policy = load_policy(policy, via).map_err(|_| "cannot load policy, run check")?;
            println!(
                "{}",
                explain::predict_cnames(&policy, name, kind, &read_sample(flag)?)?
            );
        }
        [cmd, policy, name, kind, flag] if cmd == "explain" && flag == "--outcomes" => {
            let policy = load_policy(policy, via).map_err(|_| "cannot load policy, run check")?;
            println!(
                "{}",
                explain::outcomes::predict(&policy, name, kind, &read_sample(flag)?)?
            );
        }
        [cmd, policy, name, kind, flag] if cmd == "explain" && flag == "--answer-ips" => {
            let policy = load_policy(policy, via).map_err(|_| "cannot load policy, run check")?;
            println!(
                "{}",
                explain::predict_sample(&policy, name, kind, Some(&read_sample(flag)?))?
            );
        }
        [cmd, policy, name, kind] if cmd == "explain" => {
            let policy = load_policy(policy, via).map_err(|_| "cannot load policy, run check")?;
            println!("{}", explain::predict(&policy, name, kind)?);
        }
        [cmd, policy] if cmd == "check" => {
            compile(policy, via)?;
            println!("{}", lang.message("OK: policy (offline)"));
        }
        [cmd, policy, config] if cmd == "check" => {
            verify(policy, config, via)?;
            println!(
                "{}",
                lang.message("OK: policy and generated config match (offline)")
            );
        }
        [cmd, policy, config] if cmd == "render" => render(policy, config, via)?,
        [cmd, policy, options @ ..] if cmd == "web" => {
            console::launch(policy, None, None, options)?;
        }
        [cmd, policy, config, args @ ..] if cmd == "run" => {
            let (core, options) = match args {
                [path, rest @ ..] if !path.starts_with("--") => (bundle::mosdns(Some(path))?, rest),
                _ => (bundle::mosdns(None)?, args),
            };
            console::launch(policy, Some((config, &core)), via, options)?;
        }
        _ => return Err(help(lang)),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let (lang, command) = match args.as_slice() {
        [flag, tag, rest @ ..] if flag == "--lang" => match Language::parse(tag) {
            Ok(lang) => (lang, rest),
            Err(_) => {
                eprintln!("--lang expects en, zh-Hant or zh-Hans");
                return ExitCode::FAILURE;
            }
        },
        rest => (Language::En, rest),
    };
    match execute(command, lang) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", lang.message(&e));
            ExitCode::FAILURE
        }
    }
}
