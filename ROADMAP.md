# KokoroBox DNS 開發路線圖

以兩台 Linux 主機的分流、廣告過濾及管理需求為基準。以下區分已發行版本、開發中的功能與隔離驗證。可重現命令見 [使用指南](docs/guide.zh-Hant.md#測試)。

| 階段 | 已實作與證據 | 下一個完成條件 |
|---|---|---|
| 1 · 獨立服務 | [策略與入口](src/policy.rs)、[客戶端 TLS](src/client_tls.rs)、[代理選擇](src/proxy.rs)。外部 MosDNS v5 處理回環 UDP／TCP、本地 DoT／DoH／DoQ。DoT／DoH、[直連 DoH3](docs/guide.zh-Hant.md#直連-doh3-上游) 和[直連 DoQ 上游](docs/guide.zh-Hant.md#直連-doq-上游)使用固定 IP 與 TLS 名稱，DoH 也可驗證 IP。可選 CLI 的本機 SOCKS5 或明確啟用區網代理。 | P0 [隔離 Linux 上游驗證](docs/guide.zh-Hant.md#隔離-linux-上游驗證) 已通過。實際出口仍需與正式代理分開驗收。 |
| 2 · 主機策略 | [本地資料](src/records.rs)、[IP 清單](src/networks.rs)、[回應與快取](src/resolution.rs)、[廣告過濾](src/filter.rs)。精確 hosts、單跳別名、明列 PTR、選用的 Hosts 與本地 A／AAAA 靜態反查、私有區、灰名單、IP 拒絕、分支快取及 DDNS 上限。 | [離線樣本比對](tools/compare_answers.py) 和[獨立驗收清單](docs/guide.zh-Hant.md#按驗收清單比對) 已用合成資料驗證。P0 仍需取得各台授權樣本，檢查每台例外、前端重寫、CNAME、快取與動態私有反查差異。 |
| 3 · 診斷和變更 | [doctor](src/doctor.rs) 主動驗證四種回環查詢，支援 `--wait` 限時等候。[啟動測試](tests/readiness.py) 涵蓋 TCP 延遲、共用時限、無效回覆及預設單輪模式。[內嵌管理頁](src/console.rs) 隨 `run` 啟停，亦可單獨 `web`。[編輯器](src/editor.rs) 提供[離線差異預覽](docs/guide.zh-Hant.md#本機-web-管理)、可編輯欄位摘要、回環 DNS 埠與兩組加密上游表單及獨立草稿，保留原檔。支援[本機清單的 SHA-256 核對](docs/guide.zh-Hant.md#本機清單的-sha-256-核對)、按代號更新單一來源及復原最近一次未儲存的匯入。[隔離回退演練](docs/guide.zh-Hant.md#隔離回退演練) 已通過 mock 和 macOS 真實核心測試。 | P1 已在隔離 Linux arm64 通過受信任上游回退與未知 CA 拒絕。正式出口及現場回退仍需另行驗收。尚無自動回退。 |
| 4 · AGH 並存與遷移 | [Web 介面](web/index.html) 編輯過濾、分流、紀錄和解析策略，提供選用的短期查詢統計。[隔離 AGH 串接驗證](docs/guide.zh-Hant.md#隔離-agh-串接驗證) 已通過。 | P0 隔離前端快取、DDNS 及中斷測試已通過。雙層快取已用合成資料驗證。仍需另驗兩台 Linux 的實際策略及代理出口。保留 AGH 的每客戶端規則、動態反查、完整過濾語法與長期統計。 |
| 5 · 後續管理 | [命令入口](src/main.rs) 提供 check、render、run、doctor 與 [explain 離線策略解釋](docs/guide.zh-Hant.md#離線解釋查詢策略)。提供[離線查詢指標](docs/guide.zh-Hant.md#離線查詢指標)，只輸出固定分類的計數及讀取狀態。 [CLI 測試](tests/cli.rs) 涵蓋英文、繁中和簡中說明與離線代理覆寫。 | P2 [CLI 診斷](src/diagnostics.rs) 和 [Web 管理](web/i18n.js) 已支援英文、繁中和簡中。系統和外部核心的原始錯誤可能仍為英文。已提供 [systemd 範本](packaging/systemd/kokorobox-dns@.service) 及[版本切換說明](docs/guide.zh-Hant.md#linux-服務託管範本)。仍需驗證實際託管和規劃高可用性。 |

## Web 管理介面重構

- 第一階段已完成解鎖頁、Desktop 風格導覽與外觀切換，保留三語及原有六個操作頁。
- 第二階段已加入[概覽與草稿狀態](docs/guide.zh-Hant.md#本機-web-管理)。只用既有管理 API，服務狀態與手動查詢摘要分開讀取。[瀏覽器測試](tests/browser.py) 覆蓋兩個編輯器、受管程序、過期版本、鎖定及窄螢幕。
- 第三階段已完成[優先規則、上游群組及長表單編輯](docs/guide.zh-Hant.md#編輯規則與長清單)。保留原文及現有策略格式，提供分頁搜尋、排序、具名群組選擇、批次提示與放大編輯。瀏覽器回歸包括跨頁移動、正規式與標記保留、分流試算、儲存及鎖定清除。
- 第四階段已重整[廣告過濾、查詢紀錄及運行狀態](docs/guide.zh-Hant.md#過濾查詢與運行狀態)。支援原文搜尋及來源定位、查詢結果和快取組合篩選、僅清除當頁快照、啟動與已儲存策略並排比對。沿用既有管理 API。隔離測試涵蓋來源異常、清除後延遲回應、草稿復原、重啟快取及實際查詢入口。
- 第五階段已對照 Desktop 的側欄、分段選擇、搜尋欄與文字檢視器，調整[響應式布局及鍵盤操作](docs/guide.zh-Hant.md#本機-web-管理)。[Chrome 測試](tests/browser.py) 在兩種編輯器檢查 7 個頁面、19 個子分頁、320 到 1280 像素的視窗、鍵盤焦點、搜尋與鎖定。Safari、Firefox 與觸控裝置仍待實測。

## MosDNS 管理範圍

目前由 KokoroBox 編譯策略、監督自己的核心程序，並在 Web 編輯和[試算未儲存的分流](docs/guide.zh-Hant.md#試算草稿分流)。試算共用 CLI 的離線規則判斷，涵蓋轉址、例外、命中順序和可能的上游。管理頁可預覽和儲存草稿，未提供自動套用。既有 MosDNS YAML、任意外掛和外部核心程序尚無法直接接管。

| 優先順序 | 主要缺口 | 驗收方向 |
|---|---|---|
| P0 | 真實代理出口、正式規則與 AGH 並存 | 先平行核對代表性 A／AAAA、負面回覆、反查、尖峰延遲及故障復原。 |
| P1 | [本地 SOA 記錄](docs/guide.zh-Hant.md#本地-soa-記錄)（0.4.0 之後的開發版）可為精確名稱設定序號與四種計時值。 | CLI、雙 Web 可核對序號或完整資料。[雙核心回環](tests/agh.py) 驗證 UDP／TCP、同名 Hosts 和 NS、轉址、過濾及子網域的上游負面回答。未提供權威區、區域同步或自動負快取設定。 |
| P1 | [本地 NS 記錄](docs/guide.zh-Hant.md#本地-ns-記錄)（0.4.0 之後的開發版）為精確名稱設定多個名稱伺服器和 TTL，保留子網域原有的分流。 | CLI 與雙 Web 用 `ns=` 驗收完整目標集合。[雙核心回環](tests/agh.py) 核對 UDP／TCP、Hosts、轉址、過濾、私有區及子網域 SOCKS5 路徑。不提供權威委派或區域傳送。 |
| P1 | [按群組和類型略過快取](docs/guide.zh-Hant.md#按群組和類型略過快取)（0.4.0 之後的開發版）可讓指定群組的 TXT 每次回源，其他群組維持快取。 | CLI 與雙 Web 分別核對群組命中及最終快取資格。[雙核心回環](tests/agh.py) 驗證正負回答、TTL、DDNS、重疊計數及 AGH 獨立快取。未驗證正式流量。 |
| P1 | [Null MX 與郵件主機優先值](docs/guide.zh-Hant.md#null-mx-與郵件主機優先值)（0.4.0 之後的開發版）支援明確不收信、首選筆數和完整 MX 集合驗收。 | CLI、雙 Web 可分辨 Null MX、一般主機和空答案。[雙核心回環](tests/agh.py) 核對 UDP／TCP、Hosts、過濾、快取與 SOCKS5 備援。未測試郵件投遞。 |
| P1 | [本地 CAA 記錄](docs/guide.zh-Hant.md#本地-caa-記錄)（0.4.0 之後的開發版）用精確名稱回覆 `issue` 和 `issuewild`，可與 Hosts 並存。 | CLI 和雙 Web 可驗收完整集合，報告隱去簽發者。[雙核心測試](tests/agh.py) 核對 UDP／TCP、空簽發者、TTL、同名位址與零上游連線。未驗證公開 DNS 或憑證簽發。 |
| P1 | [手動 PTR 與位址反查](docs/guide.zh-Hant.md#手動-ptr-與位址反查)（0.4.0 之後的開發版）每筆可設 0–86400 秒，舊格式沿用 60 秒。 | CLI 與 Web 可輸入 IPv4／IPv6 試算或查詢，批次驗收可核對目標且結果隱去名稱。[雙核心測試](tests/agh.py) 覆蓋 UDP／TCP、手動優先及 AGH 私有反查轉送開關，未驗證現場快取。 |
| P1 | [查詢 NS 與 SOA 記錄](docs/guide.zh-Hant.md#查詢-ns-與-soa-記錄)（0.4.0 之後的開發版）顯示名稱伺服器與區域序號，分列空答案的 SOA TTL 和 MINIMUM。 | CLI、Web 支援手動查詢，兩套編輯器可設定分流、過濾、略過快取和缺少類型備援。[雙核心測試](tests/agh.py)核對 NS 命中、SOA 更新、UDP／TCP 與加密上游。不驗證委派鏈或區域同步。 |
| P1 | [分開設定 A 與 AAAA 空位址備援](docs/guide.zh-Hant.md#分開設定-a-與-aaaa-空位址備援)（0.4.0 之後的開發版）可限制具名群組只在一種位址缺失時補查。既有開關保留雙棧預設。 | CLI 與雙 Web 以 `nodata_retry=` 分別驗收。[雙核心測試](tests/agh.py)比對 UDP／TCP、兩個經 SOCKS5 的加密上游、快取及末批空回答。待命、逾時等條件仍可啟動備援。 |
| P1 | [本地 HTTPS 與 SVCB 服務記錄](docs/guide.zh-Hant.md#本地-https-與-svcb-服務記錄)（0.4.0 之後的開發版）以 MosDNS 回覆 ServiceMode 優先值、目標、ALPN 與連接埠。 | CLI 與雙 Web 可用 `binding=` 核對目標類別。[雙核心回環](tests/agh.py)核對 UDP／TCP、同名 Hosts、缺失類型與過濾。不含 AliasMode、ECH 或服務連通性驗證。 |
| P1 | [分網域快取寫入 TTL 上限](docs/guide.zh-Hant.md#分網域快取寫入-ttl-上限)（0.4.0 之後的開發版）按後綴縮短 MosDNS 保存時間，疊加全域及群組限制。 | CLI 與雙 Web 以 `cache_suffix_ttl=` 核對。[雙核心回環](tests/agh.py) 比對 AGH 到期後的 A／AAAA 回源、負面快取、灰名單及計時回退。[快照](tests/persistence.py) 驗證收緊後舊資料失效。未驗證正式流量及長期負載。 |
| P1 | [按類型備援](docs/guide.zh-Hant.md#按類型備援)（0.4.0 之後的開發版）具名群組可為九種非位址類型選擇在 NOERROR 缺少所求紀錄時換批。 | CLI 和雙 Web 支援 `nodata_retry=` 與故障試算。[雙核心回環](tests/agh.py) 驗證七種類型、CNAME 鏈、末批、代理及兩層快取。未驗證正式解析器或實際出口。 |
| P1 | [內建路徑快取筆數](docs/guide.zh-Hant.md#內建路徑快取筆數)（0.4.0 之後的開發版）本地、境外、灰名單和計時回退可分別繼承、停用或指定容量。 | CLI 與雙 Web 用 `cache_source=` 核對來源。[雙核心回環](tests/agh.py) 核對獨立快取、DDNS、TTL 和統計，[重啟](tests/persistence.py) 驗證單路徑恢復與改容量後舊快照失效。未驗證正式負載與記憶體佔用。 |
| P1 | [CAA 查詢與快取隔離](docs/guide.zh-Hant.md#查詢-caa-記錄與快取隔離)（0.4.0 之後的開發版）可按類型分流、過濾、試算與查詢。QTYPE 大於 255 時略過 MosDNS 快取。 | [雙核心回環](tests/agh.py) 驗證同名 A／CAA、UDP／TCP、分流、TTL 和快取統計。[三語 Web](tests/browser.py) 核對手動查詢及試算。未驗證正式憑證簽發或公網解析。 |
| P1 | [按群組拒絕 CNAME 目標](docs/guide.zh-Hant.md#按群組拒絕-cname-目標)（0.4.0 之後的開發版）在寫入快取前捨棄命中的回答並使用備援，保留全域過濾順序。 | CLI、雙 Web 支援目標試算與 `group_cname=`。[雙核心回環](tests/agh.py) 核對中間目標、A／AAAA 備援、雙層快取、並行單批、末批 SERVFAIL 與恢復。未驗證正式清單或真實出口。 |
| P1 | [分網域回覆 TTL 上限](docs/guide.zh-Hant.md#分網域回覆-ttl-上限)（0.4.0 之後的開發版）可縮短指定後綴的下游 TTL，保留原本的 MosDNS 快取資格及寫入上限。 | CLI、雙 Web 與批次驗收區分 `suffix_ttl=`、`ttl=` 和 `cache_ttl=`。[雙核心回環](tests/agh.py) 核對 AGH 到期後 MosDNS 仍命中 A／AAAA、DDNS 回源、群組與灰名單。未驗證正式客戶端快取。 |
| P1 | [查詢 HTTPS 與 SVCB 記錄](docs/guide.zh-Hant.md#查詢-https-與-svcb-記錄)（0.4.0 之後的開發版）CLI 和受管 Web 可檢視別名、ALPN、連接埠和雙棧位址提示。 | [雙核心回環](tests/agh.py) 核對同名分流、UDP／TCP、直連 DoT、代理 DoH、TTL 上限、空答案與拒絕。[瀏覽器測試](tests/browser.py) 區分截斷、缺少記錄和格式錯誤。未測試提示所指的服務或實際出口。 |
| P1 | [優先規則直接回覆](docs/guide.zh-Hant.md#優先規則直接回覆)（0.4.0 之後的開發版）按名稱回空答案、REFUSED 或 NXDOMAIN，前兩者可限記錄類型。 | CLI、雙 Web、試算定位、批次驗收及本機清單版本共用規則。[雙核心回環](tests/agh.py) 核對 UDP／TCP、轉址、舊 HTTPS 特例、AGH 重寫、無轉送與同名 A 快取。未驗證正式客戶端的負快取或重試行為。 |
| P1 | [按網域和類型略過快取](docs/guide.zh-Hant.md#按網域和類型略過快取)（0.4.0 之後的開發版）只對指定後綴的特定查詢類型略過 MosDNS 快取。 | CLI、雙 Web 支援 `cache_rule=`，另以 `cache=` 驗收合併結果。[雙核心回環](tests/agh.py) 核對 TXT 負回答更新、同名 AAAA、灰名單、SOCKS5 群組、重疊計數及 AGH 獨立命中。未驗證正式流量。 |
| P1 | [分網域 DDNS 上限](docs/guide.zh-Hant.md#分網域-ddns-上限)（0.4.0 之後的開發版）後綴可分別指定秒數，重疊取最短上限，略過 MosDNS 快取。 | CLI、雙 Web 以 `ddns=`、`ttl=` 核對。[快取核心回環](tests/trusted.py) 覆蓋雙棧、灰名單、SOCKS5 群組與負回答更新。[AGH](tests/agh.py) 仍可獨立快取，正式環境未驗證。 |
| P1 | [從本地位址產生 PTR](docs/guide.zh-Hant.md#從本地位址產生-ptr)（0.4.0 之後的開發版）可沿用 A／AAAA 的 TTL，明列反查優先，共用位址需明確指定名稱。 | CLI 和雙 Web 可驗收反查來源與秒數。[MosDNS](tests/trusted.py) 驗證 IPv4／IPv6、零 TTL 與拒絕路徑。[AGH](tests/agh.py) 對照關閉及指定私有反查後端，前端可能攔截重複交易。尚未驗證現場設定。 |
| P1 | [本地位址與 TTL](docs/guide.zh-Hant.md#本地位址與-ttl)（0.4.0 之後的開發版）支援精確 A／AAAA 多位址、分別設定 TTL 和按類型驗收筆數。 | CLI、雙 Web 支援 `local_rr=` 和 `local_count=`。[MosDNS 回環](tests/trusted.py) 核對零 TTL、別名、反查與缺少類型不轉發。[雙核心](tests/agh.py) 核對 AGH 過濾與重寫優先序。 |
| P1 | [群組 TTL 上限](docs/guide.zh-Hant.md#群組-ttl-上限)（0.4.0 之後的開發版）按組縮短 NOERROR 快取寫入或轉送回覆期限。 | CLI 與雙 Web 支援 `cache_ttl=`、`ttl=`。[回環](tests/trusted.py) 驗證 DDNS、略過與到期。[雙核心](tests/agh.py) 分辨 AGH 和 MosDNS 命中。[快照](tests/persistence.py) 驗證收緊上限後拒絕舊快照。 |
| P1 | [按群組拒絕回覆 IP](docs/guide.zh-Hant.md#按群組拒絕回覆-ip)（0.4.0 之後的開發版）可拒絕個別 IP 或網段，與全域拒絕及群組允許清單併用。 | 雙 Web、CLI、假設回覆與批次 `group_ips=` 核對。[核心測試](tests/trusted.py) 涵蓋混合 A／AAAA、並行、代理、備援和末批失敗。[AGH 測試](tests/agh.py) 分別核對前後端快取。 |
| P1 | [本地 SRV 服務探索](docs/guide.zh-Hant.md#本地-srv-服務探索)（0.4.0 之後的開發版）支援多目標與明確不可用，分流、過濾、快取可指定 SRV。 | CLI、雙 Web 與批次試算以 `srv=` 區分設定。[回環測試](tests/trusted.py) 核對 UDP／TCP、私有區、同名 A 快取與 SOCKS5。[AGH 測試](tests/agh.py) 核對前端攔截及放行。不驗證服務連通性。 |
| P1 | [本地 TXT 及 MX](docs/guide.zh-Hant.md#本地-txt-及-mx)（0.4.0 之後的開發版）支援明列 TTL、多筆回答及精確 Hosts 共存。 | CLI、雙 Web 草稿、試算與受管手動查詢。[MosDNS 回環](tests/trusted.py) 核對正向紀錄、轉址和缺少類型不轉送。[AGH 串接](tests/agh.py) 核對前端過濾。未涵蓋完整權威區域或動態更新。 |
| P1 | [群組強制使用 SOCKS5](docs/guide.zh-Hant.md#群組強制使用-socks5)（0.4.0 之後的開發版）拒絕因停用代理而改用直連。 | CLI 和雙 Web 支援 `require_socks5`。批次可分別核對 `group_path=` 與 `via=`。[回環代理](tests/trusted.py) 核對並行與備援對端，[AGH](tests/agh.py) 核對代理中斷及本地對照。真實出口與長期穩定性另驗。 |
| P1 | [按查詢類型略過後端快取](docs/guide.zh-Hant.md#按查詢類型略過後端快取)（0.4.0 之後的開發版）可讓同名 TXT 重新查詢、A 繼續快取。 | CLI、雙 Web、單筆及批次試算支援十種查詢類型。[MosDNS 測試](tests/trusted.py) 覆蓋群組、灰名單、備援和寫入上限。[雙核心測試](tests/agh.py) 覆蓋負面回答、重疊計數和 AGH 獨立快取。未驗證正式出口或長期負載。 |
| P1 | [群組同步待命](docs/guide.zh-Hant.md#群組同步待命)（0.4.0 之後的開發版）可選擇提前查詢所有備援批次，預設按需啟動。 | CLI 與雙 Web 支援情境試算和 `standby=`、`threshold=` 核對。[回環測試](tests/trusted.py) 區分提前查詢與採用答案，涵蓋三批、並行、SOCKS5 和中斷。[雙核心驗證](tests/agh.py) 核對快取與 AAAA 停止。未驗證正式延遲、額外流量與上游容量。 |
| P1 | [限制後端快取 TTL](docs/guide.zh-Hant.md#限制後端快取-ttl)（0.4.0 之後的開發版）可對 NOERROR 設定寫入前的上限，與回覆上限分開管理。 | CLI、雙 Web 與批次試算支援 `cache_ttl=`。[回環測試](tests/trusted.py) 核對灰名單、備援、群組、略過和負面回答。[AGH](tests/agh.py) 與[快照](tests/persistence.py) 核對到期回源。NXDOMAIN 和 SERVFAIL 的固定期限仍由核心決定。未驗證正式負載及客戶端。 |
| P1 | [群組快取筆數](docs/guide.zh-Hant.md#群組快取筆數)（0.4.0 之後的開發版）可繼承、獨立啟用或停用每組 MosDNS 快取，CLI 與雙 Web 支援 `entries=` 驗收。 | [回環測試](tests/trusted.py) 核對 DDNS、略過與計數。[雙層快取](tests/agh.py) 區分 AGH 到期與回源。[快照測試](tests/persistence.py) 核對群組重啟、容量變更與 64 分片邊界。未驗證實際記憶體與正式負載。 |
| P1 | [限制群組回覆 IP](docs/guide.zh-Hant.md#限制群組回覆-ip)（0.4.0 之後的開發版）可指定每組允許的 IPv4／IPv6 網段，捨棄含範圍外位址的整份回答。 | CLI、兩套 Web 編輯器及故障試算共用策略。[核心驗證](tests/trusted.py) 涵蓋直連並行、SOCKS5、混合答案、全域拒絕、末批失敗與恢復。[AGH 串接](tests/agh.py) 核對備援快取。未驗證正式網段或出口，無法證明回覆真偽。 |
| P1 | [按網域和記錄類型分流](docs/guide.zh-Hant.md#按網域和記錄類型分流)（0.4.0 之後的開發版）可在優先規則限定十一種查詢類型，支援具名群組。 | CLI、雙 Web 編輯器、試算定位及批次驗收共用規則。[MosDNS 測試](tests/trusted.py) 核對 UDP／TCP、轉址、直連及 SOCKS5 實收查詢。[AGH 測試](tests/agh.py) 核對同名 A／AAAA 與快取隔離。未驗證正式清單與代理出口。 |
| P1 | [按網域控制 AAAA](docs/guide.zh-Hant.md#按網域控制-aaaa)（0.4.0 之後的開發版）可選全域或指定後綴停用，保留雙棧例外。 | CLI、雙 Web 編輯器、草稿和批次試算共用編譯規則。[MosDNS 回環案例](tests/trusted.py) 核對轉址、過濾、快取、直連及 SOCKS5 實收查詢。[AGH 串接](tests/agh.py) 核對停用先於群組備援、例外維持正常分流。未驗證現場客戶端快取和 IPv6 網路。 |
| P1 | [空位址備援](docs/guide.zh-Hant.md#空位址備援)（0.4.0 之後的開發版）可逐群組選擇在非末批缺少所求 A／AAAA 時重試，預設關閉。 | CLI、兩套 Web 編輯器與並行試算共用策略。[MosDNS 案例](tests/trusted.py) 涵蓋主批、並行、SOCKS5、別名、末批與拒絕 IP。[AGH 案例](tests/agh.py) 核對兩層快取和最終 CNAME 封鎖。未驗證正式上游過濾、出口與長期影響。 |
| P1 | [過濾上游 CNAME 目標](docs/guide.zh-Hant.md#過濾上游-cname-目標)（0.4.0 之後的開發版）支援獨立後綴清單、CLI 與雙 Web 的假設目標試算。 | [MosDNS 回環案例](tests/trusted.py) 涵蓋多段別名、灰名單、計時回退、具名群組、DDNS、UDP／TCP 快取與三種回覆。[AGH 串接](tests/agh.py) 檢查 NODATA 和封鎖計數。僅檢查選定回答中的 CNAME 目標，未驗證別名鏈、正式清單與用戶端快取。 |
| P1 | [依記錄類型過濾](docs/guide.zh-Hant.md#依記錄類型過濾)（0.4.0 之後的開發版）可按網域與查詢類型封鎖或放行，支援 NODATA。 | CLI、兩套 Web 編輯器與批次試算共用策略。[MosDNS 回環案例](tests/trusted.py) 核對指定類型、例外與三種回覆。[AGH 串接案例](tests/agh.py) 檢查前端優先順序、同名快取及後端計數。尚未驗證正式清單和客戶端，未支援完整 AGH 語法。 |
| P1 | [上游連線設定](docs/guide.zh-Hant.md#上游連線設定)（0.4.0 之後的開發版）可逐端點設定閒置秒數與 DoT 查詢管線。 | CLI、雙 Web 編輯器與試算已涵蓋主、並行及備援成員。一般 DoT 的自訂閒置值會被拒絕。[測試端](tests/fixture_controls.py) 已在回環驗證兩筆 DoT 查詢亂序回覆。[Linux ARM64 隔離測試](tests/trusted.py) 已用鎖定的 MosDNS v5.3.4 驗證直連和 SOCKS5，UDP／TCP 兩筆查詢共用一條 DoT 連線、反序回覆正確、閒置 2 秒設定通過關閉時窗檢查。仍須另測實際上游支援及長時間重用。 |
| P1 | [按網域略過後端快取](docs/guide.zh-Hant.md#按網域略過後端快取)（0.4.0 之後的開發版）與 DDNS 的 TTL 設定分開。 | CLI、雙 Web 編輯器、批次試算與快取統計共用判斷。已用 Linux ARM64 雙核心回環核對負面回答更新、DDNS 重疊、後綴邊界和前端快取期限。未變更 AGH 的快取設定。 |
| P1 | [轉送回覆 TTL 上限](docs/guide.zh-Hant.md#轉送回覆-ttl-上限)（0.4.0 之後的開發版）可限制下游 TTL，與 DDNS 取較小值。 | CLI、雙 Web 編輯器與批次試算支援。Linux ARM64 真實核心回環已驗證快取命中、灰名單、DDNS、AAAA、零值、短 TTL 和固定解析。[雙核心對照](tests/agh.py) 已驗證 AGH v1.0.3 前端到期後，僅前端快取會回源刷新，雙層快取仍可能命中後端。未驗證正式客戶端。 |
| P1 | [按回覆碼啟動群組備援](docs/guide.zh-Hant.md#按回覆碼啟動群組備援)（0.4.0 之後的開發版）可選 SERVFAIL、REFUSED、NXDOMAIN，保留原預設。 | 兩套 Web 編輯器、CLI 和故障試算共用設定。[真實核心回環測試](tests/trusted.py) 核對兩批上游、末批負面回答、快取、拒絕 IP、傳輸失敗與 SOCKS5 中斷。不能據此驗證答案真偽或正式出口。 |
| P1 | [具名上游群組](docs/guide.zh-Hant.md#具名上游群組) 已可按規則或預設選組、分批並行及按需備援，保留原雙組策略。 | [隔離測試](tests/trusted.py) 已驗證多批故障、負面回答、快取、DDNS 和 SOCKS5。[上游轉送統計](docs/guide.zh-Hant.md#上游轉送統計) 可選擇記錄單節點或整批成功率、平均耗時、P95 和故障。Rocky 私有回環驗證兩種加密傳輸、快取、代理故障及並行批次。並行成員的轉送警告獨立計數。在 Rocky 雙 DoH 先停一個再停兩個測試端點，確認單端故障時批次仍成功。仍缺並行成員個別的成功率和延遲、實際網路驗收。 |
| P1 | [本機 domain_set／ip_set 匯入](docs/guide.zh-Hant.md#匯入本機-mosdns-清單) 已支援 CLI、Web、原始檔 SHA-256、行號回報、草稿預覽及指定群組。 | 已用合成清單驗證 19,920 筆網域（含 147 條正規式和 1,260 筆標記）與 92,349 個 IP 網段的本機匯入和預覽，Rocky 用小型合成清單驗證查詢。Web 可對照兩份原檔更新唯一匹配的清單區段，保留前後規則，支援單步復原與反向更新。仍須重驗現場檔案及各來源的更新復原。 |
| P1 | 服務運行狀態與調整 | [運行狀態](docs/guide.zh-Hant.md#運行狀態與啟動策略) 已區分啟動策略、已儲存及未儲存草稿，CLI 和 Web 可用啟動策略試算，另提供[實際 DNS 查詢](docs/guide.zh-Hant.md#實際-dns-查詢)核對回覆、TTL 及耗時。[快取分支統計](docs/guide.zh-Hant.md#觀察快取命中) 可選擇記錄命中、未命中和 DDNS 略過，支援 Web、CLI 與離線統計。[重啟快取](docs/guide.zh-Hant.md#開發版的快取持久化) 可指定本次冷啟動或取消下次存檔。[即時清除](docs/guide.zh-Hant.md#即時清除快取的限制) 受限於 v5.3.4 共用且未驗證身分的核心 API，維持停用。已支援[跨工作階段復原草稿](docs/guide.zh-Hant.md#跨工作階段復原草稿)，先重驗舊配對和比較，確認後另存新草稿。已支援[另存候選與回退檔](docs/guide.zh-Hant.md#準備候選與回退檔)、[重讀驗證和雙版本試算](docs/guide.zh-Hant.md#核對變更目錄)。`check-change --routes` 可同時驗收回退與候選的共同預期和計畫內分流變更，任一側不符即失敗。[隔離演練](tests/tls_draft.py) 依序啟動候選和回退版本，尚未提供線上套用與回退。Web 已可編輯[本地加密入口](docs/guide.zh-Hant.md#本地客戶端的加密入口)的草稿埠，保留預先配置的憑證。TLS 憑證和快取持久化目錄仍需由主機管理。 |

## 驗證及遷移關卡

開發版已加入 [DoH IP 身分與明確選用的區網 SOCKS5](docs/guide.zh-Hant.md#開發版的-ip-doh-與區網代理)，未包含在 0.1.1 發行檔。[策略測試](src/policy_tests.rs) 覆蓋位址範圍、埠衝突與 TLS 設定。[測試上游](tests/trusted.py) 已在只啟用回環的 Linux x86_64 網路命名空間核對 IP SAN 正反例。區網代理無路由時，UDP／TCP 均回 SERVFAIL，受控上游未觀察到直連或轉送至本地，UDP 計數符合預期。同組雙上游、單端和雙端故障、[有序分流](docs/guide.zh-Hant.md#開發版的優先規則)、HTTPS 記錄阻擋與選用的 gray 預設路徑已通過受控測試。保留現有簡單後綴的重疊檢查。

[原生管理頁測試](tests/native_console.py) 與[共用 HTTP 測試](tests/web.py) 核對 UI 資源、預覽、摘要、跨後端讀寫、埠衝突及權限。Chrome 159 已對兩種後端驗證匯入、鎖定、返回、跨站拒絕與 CSP。Rust 使用本身的策略編譯器，舊版可用 `--bin` 另選工具。保留 [Python 入口](web/server.py)，待跨版本流程與 Linux 實際運行確認後再評估移除。

0.3.0 加入[完整 Linux x86_64 封裝](packaging/release.py)。`run`、`cache-check` 預設解析隨包 MosDNS，`agh` 可用獨立設定啟動隨包前端。0.2.0 原發行包不變。已用官方 amd64 快取及兩份固定提交的原始碼離線驗證封裝。[0.4.0 建置](https://github.com/amamiyakokoro/KokoroBox-DNS/actions/runs/52102065756) 已通過 Rocky 8.10 容器啟動、雙核心串接及隔離回退測試。長期穩定性與重新開機仍須另驗。

[獨立上游核心](docs/guide.zh-Hant.md#獨立上游核心) 共用[版本鎖檔](packaging/cores.lock.json)。[離線測試](tests/cores.py) 檢查格式、來源限制、平台、大小、摘要與現有檔案比對。已重新核驗兩份 ARM64 快取及 Linux x86_64 執行中的 MosDNS v5.3.4。現場 AGH 未按鎖檔核驗。

Rocky 8.10 x86_64 測試準備已加入 `--version` 及[獨立合成策略](packaging/rocky-smoke.json)。[CLI 測試](tests/cli.rs) 離線核對版本、回環位址與五種查詢路徑。[手動發行流程](.github/workflows/release.yml) 預設僅編譯與測試。核准上游後才產生包含兩個核心及原始碼的完整候選包。建立未公開草稿須另行授權兩核心的[隔離測試](packaging/test_upstreams.sh)並通過。已離線測試封裝、雜湊、版本、核心測試授權與標籤拒絕條件。已在 Rocky 8.10 驗證 0.1.1 發行包摘要、musl 執行檔、回環 UDP／TCP 就緒及內嵌管理頁權限。該版本須轉接才可測試上述兩種入口。首次以開發版 GNU 建置每組各選一個端點，曾有 SERVFAIL。第二輪每組均配置兩個端點，載入可轉換的分流與 IP 清單。補齊 PTR 後，公開樣本與後端的回覆碼全數相同，一個名稱在兩種傳輸的記錄集合仍有差異。另用無外網命名空間驗證大型合成草稿的預覽、重排、儲存及原策略持續運行。

**下階段以先替代後端、保留 AGH 為目標**。參考 [Rocky 遷移條件](docs/ROCKY.md#migration-gates)。以下項目均須在正式切換前評估。

早期 [Rocky 回環驗證](docs/ROCKY.md#development-rehearsal) 已涵蓋 19,920 筆名稱表達式、TYPE65、92,349 個 IP 網段與 87 個反查後綴。1,260 條帶標記的名稱及 147 條正規式均保留，檔案與內嵌的隔離樣本相符。後端公開樣本 UDP、TCP 各 10 組的回覆碼與記錄集合相符，TTL 有差異。兩個本地上游的白名單樣本可得到不同的 A 記錄。無外網測試另通過常備回退及獨立 AGH 前端 A → B → A。該輪僅進行平行測試。

**後端驗收進度**　[2053 觀察工具](tools/port_observer.py) 在 180 秒、61 次取樣中只看到回環 UDP，尚無法排除低頻客戶端。[公開代理驗證](docs/ROCKY.md#public-proxy-checks) 有兩組有效的 Cloudflare DNS 與同代理 HTTPS 出口比對，均一致，另一次 DNS 未取得有效出口。兩個端點單獨測試各有一次 SERVFAIL，雙端本輪均成功。另一次短間隔及閒置後複測 36 次均通過，不能據此排除偶發故障。

[快取與 TTL 測試](tests/cache_load.py) 於無外網 Linux x86_64 隔離環境使用既有 AGH v0.107.72 及 MosDNS v5.3.4。每輪 640 次合成查詢，核對冷熱、上下層命中、A/AAAA、TTL、DDNS、代理故障和過期。另測前端與雙層負面快取，普通 NXDOMAIN 在雙層下可長於短 SOA，應對需要即時刷新的名稱明確選擇快取策略。短批次無法代表正式容量。

- P0 [優先規則試算](docs/guide.zh-Hant.md#離線解釋查詢策略) 已列出優先命中、後續符合條件的規則及僅去掉 `:@` 才會符合的字面項目，保留原標記。CLI 和 Web [批次驗收分流](docs/guide.zh-Hant.md#批次驗收分流) 可用同一組樣本核對路徑、具名群組與優先規則位置，支援草稿與啟動策略。仍需依授權樣本複核清單來源的標記意圖、正規式邊界與分流例外。延長不同時段的客戶端觀察、上游及快取壽命驗證。
- P0 [計時回退](docs/guide.zh-Hant.md#計時回退) 已支援逐條指定 gray／fallback、調整門檻、按需啟動備援及全部 IP 比對。每個 DoH 端點可指定路徑。Web 與離線解釋已同步。[隔離測試](tests/trusted.py) 在 Rocky x86_64 GNU 開發版和 MosDNS v5.3.4 觀察兩組 DoH 與 SOCKS5，驗證 250 ms 按需回退、快速命中不查境外、混合 A／AAAA 及中斷。正式策略仍須確認雙路查詢的隱私與混合 IP 接受條件。補驗另一個端點的最終出口、長時穩定性、尖峰延遲及恢復，核對非回環客戶端與正式 AGH 快取、前端封鎖和反查。
- P0 [負面回答與故障試算](docs/guide.zh-Hant.md#負面回答與故障試算) 已支援 CLI、雙 Web 編輯器及啟動策略。0.4.0 依 MosDNS v5.3.4 逐成員混合試算 IP、NXDOMAIN、NODATA、SERVFAIL、REFUSED 與逾時，區分缺測、條件式觸發及不可抵達的備援。[合成對照](tests/native_console.py) 枚舉 258 組並行輸入及 1,374 種完成順序。未模擬整體截止或實際競速，正式回覆與出口仍待驗收。
- P0 [離線試算回覆 IP](docs/guide.zh-Hant.md#離線試算回覆-ip) 已支援 CLI、兩套 Web 編輯器及受管啟動策略。以合成 A／AAAA 首批樣本核對灰名單、計時回退、拒絕清單與群組備援，涵蓋混合命中、嚴格模式、非轉送及未啟用。[測試](src/explain.rs) 只驗證編譯後規則，實際競速、出口與污染情況仍待現場驗收。
- P0 [批次核對上游方式](docs/guide.zh-Hant.md#批次驗收分流) 支援 CLI、Web 草稿、啟動策略及變更目錄的雙版本檢查。可區分全部直連、全部 SOCKS5、混合和不轉送，缺少必要資料時拒絕。僅驗證策略可能的轉送路徑，實際出口需另測。
- P1 開發版可逐端點選用[直連 DoH3](docs/guide.zh-Hant.md#直連-doh3-上游)。CLI、Web、單筆和批次試算區分普通 DoH 與 DoH3。[合成配置測試](src/policy_tests.rs) 涵蓋主上游、並行和後續備援，沿用 SOCKS5 的路徑拒絕 DoH3。尚待隔離驗證真實核心的 HTTP/3、錯誤憑證、UDP 故障時的連線和出口。
- P0 [批次核對加密協定](docs/guide.zh-Hant.md#批次驗收分流) 使用 `transport=` 核對編譯後的完整集合，涵蓋並行和備援，拒絕缺漏或未知協定。CLI、雙版本檢查和 Web 共用判斷。未驗證握手、憑證或實際出口。
- P0 [批次核對快取與 DDNS](docs/guide.zh-Hant.md#批次核對快取與-ddns) 可區分停用、可用、略過及不轉送，核對 DDNS 後綴是否命中及 TTL 秒數上限。合成驗證涵蓋優先規則、轉址、雙版本及上下限。[合成雙核心測試](tests/agh.py) 已核對實際命中、TTL 和 AGH 快取。正式策略仍待另驗。
- P0 [離線查詢耗時驗收](docs/guide.zh-Hant.md#查詢耗時驗收) 可為候選 DNS 訂定絕對耗時和相對基準的增量上限。合成樣本驗證 UDP、TCP 分開比較、缺測、臨界值和錯誤並存。現場尖峰及長期分布仍需獨立採樣。
- P0 [雙層快取重啟演練](tests/cache_load.py) 涵蓋後端停止、前端冷啟動、快照剩餘 TTL、DDNS 及每批 512 筆的短時間負載。另可用 `--expiry-cycles` 低頻輪換一般與 DDNS 的 A／AAAA，交替查詢 UDP／TCP，逐輪核對 TTL、內容和回源次數。[服務範本演練](tests/service.py) 加入 UDP 埠衝突、殘留檢查與 A 版本復原。僅使用私有測試資料，仍待長時間負載、實際服務管理與切換驗收。
- P0 [候選包離線檢查](packaging/release.py) 在解包前核對版本、提交、資源、鎖檔、內外摘要與靜態 ELF。另以[雙端點測試](tests/trusted.py) 分別將兩個 DoH 接受的連線與 SOCKS5 轉送來源配對，逐步中斷上游與代理。回環證據僅適用於受控端點，正式出口仍待核對。
- P0 重驗新版 musl 成品及對應的 AGH 版本，使用代表性策略、快取和權限測試切換及回退。保留兩個現有服務，直到另行授權。
- P0 [雙棧回覆診斷](docs/guide.zh-Hant.md#雙棧回覆診斷) 提供受管實例的 CLI 與 Web 手動檢查。分開比較 A、AAAA 的 UDP／TCP 回覆及 TTL，保留各項失敗，不讀寫系統 DNS 或自動修復。實際出口與正式策略仍待授權。
- P0 [多輪診斷驗收](docs/guide.zh-Hant.md#多輪診斷驗收) 可離線按查詢代號、類型及傳輸統計尖峰、P95 和異常。合成測試涵蓋亂序、缺輪、錯誤、精度與樣本不足，回環測試核對 Rust 診斷格式。尚未量測正式長期健康。
- P0 [連續異常與復原](docs/guide.zh-Hant.md#連續異常與復原) 逐組按輪次驗收，缺測中斷連續證據，復原不抵銷異常。已用[合成資料](tests/diagnose_series.py)測試反序、再失敗、復原不足及超時限。[回環測試](tests/native_console.py) 以三輪 Rust CLI 報告核對無效回覆後的復原。尚無正式故障復原時間與原因的證據。
- P0 [Web 離線診斷報告](docs/guide.zh-Hant.md#在-web-檢閱離線診斷報告) 可手動讀取多輪驗收結果，按操作者代號檢閱各組缺測、錯誤、尖峰及復原紀錄。[瀏覽器測試](tests/browser.py) 涵蓋三語、鍵盤、異常檔、重選、延遲回覆及鎖定。僅核對報告欄位，無法證明來源或長期健康。
- P1 [草稿試算定位](docs/guide.zh-Hant.md#試算草稿分流) 可從單筆命中、後續符合、標記及批次失敗跳到未儲存清單。按非空項次跨頁定位，表單變更或舊請求回覆時拒絕使用過期項次。運行中結果不跳轉草稿。兩套編輯器共用合成瀏覽器測試。
- P1 [從查詢紀錄新增優先規則](docs/guide.zh-Hant.md#本機-web-管理) 參照 Desktop 的日誌規則操作和 CLI 的插入位置。兩套 Web 編輯器共用本機草稿，預設精確比對，可調整目標與順位。未接入雲端規則、程序條件或自動同步。
- P1 [萬用字元固定解析](docs/guide.zh-Hant.md#本地紀錄與私有網域) 支援 Desktop 自訂 Hosts 的單層子網域子集，提供獨立欄位、雙棧位址、精確項目優先及試算，不衍生 PTR。仍不讀取系統 Hosts。
- P1 參照 Desktop 的 nameserver-policy，支援 `wildcard:` 優先分流、清單匯入、CLI／Web 試算及批次核對。測試涵蓋整層星號、子網域、包含自身的後綴、順序與私有區保護。未直接接管 Mihomo 策略。
- P1 [手動匯入 Hosts](docs/guide.zh-Hant.md#匯入本機-mosdns-清單) 可從 IP 在前的文字檔建立雙棧固定解析，支援 CLI、Web 差異預覽、摘要核對和來源版本復原。與 Desktop 的 `use-system-hosts` 有別，沒有讀取主機設定或自動同步。
- P1 對應 Desktop 的 `use-hosts`，可在[本地紀錄](docs/guide.zh-Hant.md#本地紀錄與私有網域)停用自訂 Hosts 並保留內容，CLI、Web 與分流試算共用策略。合成資料驗證私有名稱保護、手動及衍生 PTR，公開名稱可重新走原有上游。
- P1 參照 Desktop DNS 的 IPv6 選項，獨立服務已可[停止向上游查詢 AAAA](docs/guide.zh-Hant.md#控制上游-aaaa-查詢)。預設保留雙棧，保留本地解析與過濾優先序，CLI 和 Web 試算共用策略。未修改 Mihomo 或作業系統的 IPv6 設定。
- P1 已完成開發版[選用快取持久化](docs/guide.zh-Hant.md#開發版的快取持久化)。[隔離驗證](tests/persistence.py) 使用 Rocky Linux x86_64 GNU 開發版、獨立 MosDNS v5.3.4 與合成 DoH。UDP／TCP 及 A／AAAA 跨重啟命中，30 秒 A 記錄兩次重啟實測剩 27、25 秒。過期、DDNS、負面回覆、損毀及拒絕 IP 策略變更均重新處理。上游停止時有效項仍命中，過期和未命中皆回 SERVFAIL。已測目錄鎖、管理頁生命週期及設定不變。[離線檢查快照](docs/guide.zh-Hant.md#離線檢查快照) 可在不消耗快照的情況下統計可用筆數與剩餘 TTL。CLI 和 Web 另顯示啟動當時的統計和冷啟動原因。重編碼可拆分超過 1 MiB 的區塊，並核對每路輸出上限。已補 16 MiB 邊界與部分寫入後模擬空間不足的測試，另有 1,024 筆本地 DoT 合成資料的停止計時與逐筆重啟命中驗證。待驗接近容量上限的關機耗時、實際磁碟耗盡、斷電、musl 和 AGH 雙層跨重啟行為。
- P1 已提供手動清單更新與復原。[清單來源版本](docs/guide.zh-Hant.md#保存本機清單版本) 支援 CLI 與兩套 Web 編輯器共用私有目錄、跨工作階段取回原檔、重驗、預覽及反向更新。[清單定位與局部復原](docs/guide.zh-Hant.md#核對與切換單一清單) 可比較啟動與已儲存策略的匹配位置，CLI 先預覽再另存唯一區段。不能由內容推定來源歸屬，尚未安排自動更新。若要淘汰 AGH，再單獨驗收過濾相容性、歷史日誌、統計和客戶端服務。

1. [回環測試](tests/loopback.py) 和 [代理測試](tests/proxy.py) 分別檢查本地加密入口、不可接受的上游憑證、代理斷線與錯誤路徑。macOS 的系統信任未接受測試 CA。[隔離腳本](tests/linux_arm64.sh) 在 Linux arm64 使用短效 CA 完成受信任 DoT／DoH、未知 CA、錯誤主機名、上游與代理中斷驗證，保持 TLS 驗證開啟。腳本可用 `--cached` 重用兩個指定版本的官方壓縮檔，每次核驗檔案大小及 SHA-256，測後只清理臨時副本。[離線快取測試](tests/release_cache.py) 以隔離資料驗證缺檔、符號連結、長度差一位元組及等長錯檔均遭拒絕。
2. [進階測試](tests/advanced.py) 以真實核心的本地答案驗證客戶端，另以固定回覆檢查策略。已於隔離 Linux arm64 實測 UDP／TCP 的 Hosts 衍生 IPv4／IPv6 PTR、共用位址明列優先及未知 PTR 拒絕。[真實加密上游測試](tests/trusted.py) 另核對 A 查詢、灰名單重查、拒絕 IP、快取和 DDNS，觀察兩條路徑的名稱、TLS SNI、SOCKS5 連線與 UDP 數量。隔離 Linux 的 DoT 和 DoH 已通過直連／SOCKS5 的 AAAA、同一回覆混合位址、NXDOMAIN 與 NODATA 命中測試。透過 SOCKS5 另驗證負快取到期，需注意 [NXDOMAIN 固定 30 秒](docs/guide.zh-Hant.md#隔離-linux-上游驗證)。未驗證正式網路的快取行為。IP 所屬區域或上游速度都不能證實答案真偽。
3. [Web 測試](tests/web.py) 和 [前端互動測試](tests/ui.mjs) 使用臨時 HTTP 伺服器和模擬 DOM。驗證草稿欄位變動、清單順序和重複筆數、摘要範圍、版本衝突與輸入拒絕。本機清單測過原始位元組摘要相符、不符、缺失、錯誤格式及大小邊界。具名更新已測舊規則移除與其他來源保留。區塊邊界不明、新檔夾帶來源標記或更新有摘要的區塊卻未提供新摘要時均遭拒絕。單步復原已測預覽、失敗、相同內容、手動編輯、重設、儲存及鎖定。未驗證發布者，未實作自動更新。預覽及儲存均不啟動核心。[真實瀏覽器回環測試](docs/guide.zh-Hant.md#真實瀏覽器回環測試) 已用 Chrome 159 驗證檔案輸入、原始摘要、預覽與儲存隔離、圖示及 360／1100 像素頁寬。已實測 CSP 強制事件、同站不同來源與跨站的 POST、預檢及 iframe 拒絕、Host 別名拒絕。修正歷史導覽還原隱藏欄位，已驗鎖定當下與返回後的資料清除、延遲預覽和查詢回應隔離。延遲檔案讀取由 Node 模擬。三種語言已測版面、Hosts 產生 PTR 開關、錯誤與摘要顯示、鎖定和預覽雜湊一致性。HTTP 測試另比對三語儲存的策略與核心設定。其他瀏覽器、當機復原及密碼管理工具仍未驗證。
4. [AGH v1.0.3 測試](tests/agh.py) 以合成策略驗證 UDP／TCP 前端封鎖、例外與重寫、後端分流、代理與後端中斷。對照後端摘要、上游連線及 UDP 計數，未在受控端觀察到其他成功路徑。分別測試關閉快取、僅啟用前端快取與兩層同時啟用。雙層模式下，短 SOA 的一般 NXDOMAIN 在第 3 秒仍由後端快取回答，第 31 秒取得新記錄。DDNS 子網域的 NXDOMAIN 與一般 NODATA 在第 3 秒已重新查詢上游。已觀察 A／AAAA 分離、短 TTL 與負快取到期、代理與後端停止時的有效快取及新查詢。未擷取完整流量。
5. [合成樣本測試](tests/compare_answers.py) 涵蓋正規化、缺漏、TTL 增長、路徑缺證、輸入拒絕與輸出隱私。嚴格模式會攔下兩側都缺少路徑或都填入未觀測代號的樣本。以 `--plan` 檢查雙方均漏測的 UDP／TCP 案例，以及候選的預期路徑、回覆碼及 TTL 上限。含 CNAME 的答案會核對各筆 owner 與目標，缺少 owner 時阻止清單驗收。選填 `expected_answers` 可攔下基準與候選共同答錯的靜態記錄、PTR、別名和空答案，已用合成樣本驗證。各主機建立獨立測試策略與去識別查詢集，使用 [嚴格路徑比對](docs/guide.zh-Hant.md#遷移前離線比對)，先於未占用的回環埠比較直接查詢和經測試前端的結果。覆蓋命中、例外、未知名稱、受保護區、失敗重試、代理退出、快取過期及統計隱私。動態記錄可加 `require_answer` 驗收最終記錄，另可用 `min_ttl` 檢查冷快取下限。合成樣本已測兩邊都只有別名、鏈尾不符、循環及 TTL 邊界。[負回覆的 SOA 驗收](docs/guide.zh-Hant.md#負回覆的-soa-驗收) 另查 NXDOMAIN／NODATA 的雙側證據、負 TTL 增長與上限。實際快取存留仍須定時查詢。未釐清的外洩或降級必須阻止切換。
6. [回退測試](tests/loopback.py) 用 mock 重新啟動兩份臨時草稿 A → B → A，核對實際讀入的設定摘要和 UDP／TCP 回覆，拒絕錯配版本。[真實核心回退](tests/rollback.py) 另驗證 macOS 上的版本錯配與權限拒絕、doctor、別名和封鎖切換、DoT／DoH／DoQ 回環入口，以及 SOCKS5 和直連上游的握手及不可信憑證拒絕。Linux arm64 另測 A 經 SOCKS5 到 DoH、B 直連 DoT、再恢復 A。信任臨時 CA 時以實收查詢及回覆確認出口，不信任時兩種傳輸均回 SERVFAIL。已將 explain 的封鎖、別名及預設分流預測與本輪實際行為核對。[聚合指標測試](tests/query_metrics.py) 驗證輸出最小化及視窗限制，另用真實回退過程的合成查詢確認計數。未執行現有服務切換。保留原服務、策略及設定的可用副本。另獲部署授權後才逐台切換。若有異常，依預演流程復原原入口與原策略，重新驗證 UDP／TCP、加密查詢及出口。Web 儲存不會執行切換或回退。
7. [服務範本測試](tests/service.py) 涵蓋靜態約定及無外網 Linux 的非特權命令演練。以唯讀策略和各版獨立的管理目錄核對啟動摘要、工作階段清理、草稿不套用、錯配拒絕、限時就緒、A → B → A 的 UDP／TCP 本地記錄。另以 systemd 239 和佔位執行檔通過靜態驗證。未啟動 systemd，未驗證實際帳號權限、沙箱、重試與開機行為。
