# KokoroBox DNS 開發路線圖

以兩台 Linux 主機的分流、廣告過濾及管理需求為基準。以下狀態針對本倉庫原始碼及隔離測試，沒有接管實機。可重現命令見 [使用指南](docs/guide.zh-Hant.md#測試)。

| 階段 | 已實作與證據 | 下一個完成條件 |
|---|---|---|
| 1 · 獨立服務 | [政策與入口](src/policy.rs)、[客戶端 TLS](src/client_tls.rs)、[代理選擇](src/proxy.rs)。外部 MosDNS v5 處理回環 UDP／TCP、本地 DoT／DoH／DoQ。DoT／DoH 上游使用固定 IP 與 TLS 名稱。可選 CLI 的本機 SOCKS5。 | P0 [隔離 Linux 上游驗證](docs/guide.zh-Hant.md#隔離-linux-上游驗證) 已通過。實際出口仍需與正式代理分開驗收。 |
| 2 · 主機政策 | [本地資料](src/records.rs)、[IP 清單](src/networks.rs)、[回應與快取](src/resolution.rs)、[廣告過濾](src/filter.rs)。精確 hosts、單跳別名、明列 PTR、選用的 Hosts 靜態反查、私有區、灰名單、IP 拒絕、分支快取及 DDNS 上限。 | [離線樣本比對](tools/compare_answers.py) 和[獨立驗收清單](docs/guide.zh-Hant.md#按驗收清單比對) 已用合成資料驗證。P0 仍需取得各台授權樣本，檢查每台例外、前端重寫、CNAME、快取與動態私有反查差異。 |
| 3 · 診斷和變更 | [doctor](src/doctor.rs) 主動驗證四種回環查詢。[Web 管理](web/server.py) 提供[離線差異預覽](docs/guide.zh-Hant.md#本機-web-管理)、可編輯欄位摘要及獨立草稿，保留原檔。支援[本機清單的 SHA-256 核對](docs/guide.zh-Hant.md#本機清單的-sha-256-核對)與來源註解。[隔離回退演練](docs/guide.zh-Hant.md#隔離回退演練) 已通過 mock 和 macOS 真實核心測試。 | P1 已在隔離 Linux arm64 通過受信任上游回退與未知 CA 拒絕。正式出口及現場回退仍需另行驗收。尚無自動回退。 |
| 4 · AGH 並存與遷移 | [Web 介面](web/index.html) 編輯過濾、分流、紀錄和解析政策，提供選用的短期查詢統計。[隔離 AGH 串接驗證](docs/guide.zh-Hant.md#隔離-agh-串接驗證) 已通過。 | P0 隔離前端快取、DDNS 及中斷測試已通過。雙層快取已用合成資料驗證。仍需另驗兩台 Linux 的實際政策及代理出口。保留 AGH 的每客戶端規則、動態反查、完整過濾語法與長期統計。 |
| 5 · 後續管理 | [命令入口](src/main.rs) 提供 check、render、run、doctor 與 [explain 離線政策解釋](docs/guide.zh-Hant.md#離線解釋查詢政策)。提供[離線查詢指標](docs/guide.zh-Hant.md#離線查詢指標)，只輸出固定分類的計數及讀取狀態。 [CLI 測試](tests/cli.rs) 涵蓋英文、繁中和簡中說明與離線代理覆寫。 | P2 [CLI 診斷](src/diagnostics.rs) 和 [Web 管理](web/i18n.js) 已支援英文、繁中和簡中。系統和外部核心的原始錯誤可能仍為英文。服務託管與高可用性需另行規劃。 |

## 驗證及遷移關卡

1. [回環測試](tests/loopback.py) 和 [代理測試](tests/proxy.py) 分別檢查本地加密入口、不可接受的上游憑證、代理斷線與錯誤路徑。macOS 的系統信任未接受測試 CA。[隔離腳本](tests/linux_arm64.sh) 在 Linux arm64 使用短效 CA 完成受信任 DoT／DoH、未知 CA、錯誤主機名、上游與代理中斷驗證，保持 TLS 驗證開啟。腳本可用 `--cached` 重用兩個指定版本的官方壓縮檔，每次核驗檔案大小及 SHA-256，測後只清理臨時副本。[離線快取測試](tests/release_cache.py) 以隔離資料驗證缺檔、符號連結、長度差一位元組及等長錯檔均遭拒絕。
2. [進階測試](tests/advanced.py) 以真實核心的本地答案驗證客戶端，另以固定回覆檢查政策。已於隔離 Linux arm64 實測 UDP／TCP 的 Hosts 衍生 IPv4／IPv6 PTR、共用位址明列優先及未知 PTR 拒絕。[真實加密上游測試](tests/trusted.py) 另核對 A 查詢、灰名單重查、拒絕 IP、快取和 DDNS，觀察兩條路徑的名稱、TLS SNI、SOCKS5 連線與 UDP 數量。隔離 Linux 的 DoT 和 DoH 已通過直連／SOCKS5 的 AAAA、同一回覆混合位址、NXDOMAIN 與 NODATA 命中測試。透過 SOCKS5 另驗證負快取到期，需注意 [NXDOMAIN 固定 30 秒](docs/guide.zh-Hant.md#隔離-linux-上游驗證)。未驗證正式網路的快取行為。IP 所屬區域或上游速度都不能證實答案真偽。
3. [Web 測試](tests/web.py) 和 [前端互動測試](tests/ui.mjs) 使用臨時 HTTP 伺服器和模擬 DOM。驗證草稿欄位變動、清單順序和重複筆數、摘要範圍、版本衝突與輸入拒絕。本機清單測過原始位元組摘要相符、不符、缺失、錯誤格式及大小邊界。未驗證發布者或實作自動更新。預覽及儲存均不啟動核心。[真實瀏覽器回環測試](docs/guide.zh-Hant.md#真實瀏覽器回環測試) 已用 Chrome 159 驗證檔案輸入、原始摘要、預覽與儲存隔離、圖示及 360／1100 像素頁寬。已實測 CSP 強制事件、同站不同來源與跨站的 POST、預檢及 iframe 拒絕、Host 別名拒絕。修正歷史導覽還原隱藏欄位，已驗鎖定當下與返回後的資料清除、延遲預覽和查詢回應隔離。延遲檔案讀取由 Node 模擬。三種語言已測版面、Hosts 產生 PTR 開關、錯誤與摘要顯示、鎖定和預覽雜湊一致性。HTTP 測試另比對三語儲存的政策與核心設定。其他瀏覽器、當機復原及密碼管理工具仍未驗證。
4. [AGH v1.0.3 測試](tests/agh.py) 以合成政策驗證 UDP／TCP 前端封鎖、例外與重寫、後端分流、代理與後端中斷。對照後端摘要、上游連線及 UDP 計數，未在受控端觀察到其他成功路徑。分別測試關閉快取、僅啟用前端快取與兩層同時啟用。雙層模式下，短 SOA 的一般 NXDOMAIN 在第 3 秒仍由後端快取回答，第 31 秒取得新記錄。DDNS 子網域的 NXDOMAIN 與一般 NODATA 在第 3 秒已重新查詢上游。已觀察 A／AAAA 分離、短 TTL 與負快取到期、代理與後端停止時的有效快取及新查詢。未擷取完整流量。
5. [合成樣本測試](tests/compare_answers.py) 涵蓋正規化、缺漏、TTL 增長、路徑缺證、輸入拒絕與輸出隱私。嚴格模式會攔下兩側都缺少路徑或都填入未觀測代號的樣本。以 `--plan` 檢查雙方均漏測的 UDP／TCP 案例，以及候選的預期路徑、回覆碼及 TTL 上限。含 CNAME 的答案會核對各筆 owner 與目標，缺少 owner 時阻止清單驗收。選填 `expected_answers` 可攔下基準與候選共同答錯的靜態記錄、PTR、別名和空答案，已用合成樣本驗證。各主機建立獨立測試政策與去識別查詢集，使用 [嚴格路徑比對](docs/guide.zh-Hant.md#遷移前離線比對)，先於未占用的回環埠比較直接查詢和經測試前端的結果。覆蓋命中、例外、未知名稱、受保護區、失敗重試、代理退出、快取過期及統計隱私。未釐清的外洩或降級必須阻止切換。
6. [回退測試](tests/loopback.py) 用 mock 重新啟動兩份臨時草稿 A → B → A，核對實際讀入的設定摘要和 UDP／TCP 回覆，拒絕錯配版本。[真實核心回退](tests/rollback.py) 另驗證 macOS 上的版本錯配與權限拒絕、doctor、別名和封鎖切換、DoT／DoH／DoQ 回環入口，以及 SOCKS5 和直連上游的握手及不可信憑證拒絕。Linux arm64 另測 A 經 SOCKS5 到 DoH、B 直連 DoT、再恢復 A。信任臨時 CA 時以實收查詢及回覆確認出口，不信任時兩種傳輸均回 SERVFAIL。已將 explain 的封鎖、別名及預設分流預測與本輪實際行為核對。[聚合指標測試](tests/query_metrics.py) 驗證輸出最小化及視窗限制，另用真實回退過程的合成查詢確認計數。未執行現有服務切換。保留原服務、政策及設定的可用副本。另獲部署授權後才逐台切換。若有異常，依預演流程復原原入口與原政策，重新驗證 UDP／TCP、加密查詢及出口。Web 儲存不會執行切換或回退。
