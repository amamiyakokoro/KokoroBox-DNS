# KokoroBox DNS 開發路線圖

以兩台 Linux 主機的分流、廣告過濾及管理需求為基準。以下狀態針對本倉庫原始碼及隔離測試，沒有接管實機。可重現命令見 [README](README.md#測試)。

| 階段 | 已實作與證據 | 下一個完成條件 |
|---|---|---|
| 1 · 獨立服務 | [政策與入口](src/policy.rs)、[客戶端 TLS](src/client_tls.rs)、[代理選擇](src/proxy.rs)。外部 MosDNS v5 處理回環 UDP／TCP、本地 DoT／DoH／DoQ。DoT／DoH 上游使用固定 IP 與 TLS 名稱。可選 CLI 的本機 SOCKS5。 | P0 [隔離 Linux 上游驗證](README.md#隔離-linux-上游驗證) 已通過。實際出口仍需與正式代理分開驗收。 |
| 2 · 主機政策 | [本地資料](src/records.rs)、[IP 清單](src/networks.rs)、[回應與快取](src/resolution.rs)、[廣告過濾](src/filter.rs)。精確 hosts、單跳別名、明列 PTR、私有區、灰名單、IP 拒絕、分支快取及 DDNS 上限。 | [離線樣本比對](tools/compare_answers.py) 已用合成資料驗證。P0 仍需取得各台授權樣本，檢查每台例外、前端重寫、CNAME、快取與動態私有反查差異。 |
| 3 · 診斷和變更 | [doctor](src/doctor.rs) 主動驗證四種回環查詢。[Web 管理](web/server.py) 產生可比對的獨立版本，保留原檔。 | P1 增加離線差異預覽、規則來源和更新完整性檢查。先演練以舊版本重新檢查與明確重啟，再考慮自動回退。 |
| 4 · AGH 並存與遷移 | [Web 介面](web/index.html) 編輯過濾、分流、紀錄和解析政策，提供選用的短期查詢統計。[隔離 AGH 串接驗證](README.md#隔離-agh-串接驗證) 已通過。 | P0 需另驗兩台 Linux 的實際前端快取、規則及代理出口。保留 AGH 的每客戶端規則、動態反查、完整過濾語法與長期統計。 |
| 5 · 後續管理 | [命令入口](src/main.rs) 提供 check、render、run、doctor。 | P2 視需求增加政策解釋、去識別指標和多語系。服務託管與高可用性需另行規劃。 |

## 驗證及遷移關卡

1. [回環測試](tests/loopback.py) 和 [代理測試](tests/proxy.py) 分別檢查本地加密入口、不可接受的上游憑證、代理斷線與錯誤路徑。macOS 的系統信任未接受測試 CA。[隔離腳本](tests/linux_arm64.sh) 在 Linux arm64 使用短效 CA 完成受信任 DoT／DoH、未知 CA、錯誤主機名、上游與代理中斷驗證，保持 TLS 驗證開啟。
2. [進階測試](tests/advanced.py) 以真實核心的本地答案驗證客戶端，另以固定回覆檢查政策。[真實加密上游測試](tests/trusted.py) 另核對 A 查詢、灰名單重查、拒絕 IP、快取和 DDNS，觀察兩條路徑的名稱、TLS SNI、SOCKS5 連線與 UDP 數量。隔離 Linux 的 DoT 和 DoH 已通過直連／SOCKS5 的 AAAA、同一回覆混合位址、NXDOMAIN 與 NODATA 命中測試。透過 SOCKS5 另驗證負快取到期，需注意 [NXDOMAIN 固定 30 秒](README.md#隔離-linux-上游驗證)。未驗證正式網路的快取行為。IP 所屬區域或上游速度都不能證實答案真偽。
3. [Web 測試](tests/web.py) 和 [前端互動測試](tests/ui.mjs) 使用臨時 HTTP 伺服器和模擬 DOM。另需在真實瀏覽器確認圖示、窄螢幕、CSP、跨站請求及鎖定後的資料清除。
4. [AGH v1.0.3 測試](tests/agh.py) 以合成政策驗證 UDP／TCP 前端封鎖、例外與重寫、後端分流、代理與後端中斷。對照後端摘要、上游連線及 UDP 計數，未在受控端觀察到其他成功路徑。前端快取關閉，未擷取完整流量。
5. [合成樣本測試](tests/compare_answers.py) 涵蓋正規化、缺漏、TTL 增長、路徑缺證、輸入拒絕與輸出隱私。嚴格模式會攔下兩側都缺少路徑或都填入未觀測代號的樣本。各主機建立獨立測試政策與去識別查詢集，使用 [嚴格路徑比對](README.md#遷移前離線比對)，先於未占用的回環埠比較直接查詢和經測試前端的結果。覆蓋命中、例外、未知名稱、受保護區、失敗重試、代理退出、快取過期及統計隱私。未釐清的外洩或降級必須阻止切換。
6. 保留原服務、政策及設定的可用副本。另獲部署授權後才逐台切換。若有異常，依預演流程復原原入口與原政策，重新驗證 UDP／TCP、加密查詢及出口。Web 儲存不會執行切換或回退。
