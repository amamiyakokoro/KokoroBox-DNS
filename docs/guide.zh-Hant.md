# KokoroBox DNS 使用指南


面向 Linux 無頭環境的獨立 DNS 服務。Rust 工具檢查分流策略、產生固定的 MosDNS 設定，再以前景模式執行隨包或明確指定的 MosDNS v5。MosDNS 負責回環 UDP／TCP、可選的本地 DoT／DoH／DoQ 監聽、分流及加密上游。支援選用 KokoroBox CLI 代理、DNS 廣告過濾、查詢摘要及[本機 Web 管理](#本機-web-管理)。無需代理訂閱即可獨立使用。各階段的完成條件與缺口見 [開發路線圖](../ROADMAP.md)。

**驗證狀態**　已用官方 MosDNS v5.3.4 macOS arm64 核心驗證設定載入、本地加密查詢及上游憑證不受信任時的拒絕行為。[隔離 Linux arm64 測試](#隔離-linux-上游驗證) 已通過受信任 DoT／DoH 的直連和 SOCKS5 轉發、憑證錯誤與中斷案例。另以[測試用 AdGuard Home 前端](#隔離-agh-串接驗證)確認過濾、重寫與故障行為。已在一台 Linux x86_64 主機以少量公開樣本進行回環對照。分流、封鎖和反查仍有差異，請勿直接取代現有 DNS。

## 元件邊界

```text
測試客戶端或 AdGuard Home
        │ UDP / TCP，127.0.0.1:15353（示例）
        │ 可選 DoT / DoH / DoQ，127.0.0.1 的其他埠
        ▼
  MosDNS v5
        ├─ local  ──────────────► DoH、DoH3、DoT 或 DoQ
        └─ remote ─┬─ direct ───► DoH、DoH3、DoT 或 DoQ
                   └─ SOCKS5 ───► DoH 或 DoT
```

- AdGuard Home 保留前端過濾、用戶端識別、日誌、統計與私有反查。不要讓前端的備用上游、平行查詢或重寫繞過嚴格策略。前端快取也會影響實際答案。
- Mihomo 或其他 SOCKS5 服務只提供可選的本機出口。這裡不接管 TUN、路由、訂閱、節點、系統 DNS 或任何服務管理器。代理節點的 bootstrap 不可依賴此 DNS 鏈。
- 僅監聽 IPv4 回環高埠。相同網路命名空間的其他程序也能查詢。容器的 loopback 可能與主機不同。未開啟 MosDNS 管理 API，無公開監聽或自動安裝功能。

## 獨立上游核心

[核心鎖檔](../packaging/cores.lock.json) 隨每個 DNS 提交審查。Linux amd64 和 arm64 各自記錄官方壓縮檔 URL、大小及 SHA-256，另記錄上游版本、原始碼 commit 和授權檔 Git blob。這是相容性基線。沒有分叉、執行期更新、隱式下載或自動切換程序。

| 固定版本 | 核心邊界 | 對應上游樹與授權 |
|---|---|---|
| [MosDNS v5.3.4](https://github.com/IrineSistiana/mosdns/releases/tag/v5.3.4) | DNS 查詢必需。`run` 和 `cache-check` 預設使用 `cores/mosdns`。 | [b732318](https://github.com/IrineSistiana/mosdns/tree/b7323188bab1ea742538aeccb31b692bc4967d1b) · [GPLv3](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/LICENSE) |
| [AdGuard Home v1.0.3](https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.3) | 選用的獨立前端。`agh` 以指定設定獨立執行 `cores/AdGuardHome`。 | [7c3f460](https://github.com/AdguardTeam/AdGuardHome/tree/7c3f460f922741e5482748d1cfa09d2bee9623f1) · [GPLv3](https://github.com/AdguardTeam/AdGuardHome/blob/7c3f460f922741e5482748d1cfa09d2bee9623f1/LICENSE.txt) |

離線核驗已獲准取得的官方封存檔，可加 `--compare` 逐位元組比對指定的既有二進位。Python 3.10+ 標準庫即可，不會執行核心。若只核驗壓縮檔，省略 `--compare` 及其參數。需在有相應工具的可信環境完成，不要求在 Rocky 安裝 Python。核對成功不代表執行中的服務使用該檔。若只有版本字串或發行版重新打包的二進位，無法據此認定與官方位元組相同。

```sh
python3 -B packaging/verify_cores.py mosdns linux-amd64 "$MOSDNS_ZIP" --compare "$MOSDNS_FILE"
python3 -B packaging/verify_cores.py adguardhome linux-amd64 "$AGH_TGZ" --compare "$AGH_FILE"
```

0.3.1 的完整 Linux x86_64 套件包含兩個未修改的官方執行檔。已發布的 0.2.0 壓縮檔仍使用原流程。解包後請保留整個目錄。程式會從實際執行檔的位置尋找 `cores/`，依編譯時內嵌的鎖檔核對平台及 SHA-256。缺少核心、目錄或檔案可由群組或其他人寫入、符號連結、無執行位或摘要不符時拒絕使用。請由可信帳號保護整個套件和上層目錄，避免檢查後檔案被替換。不要只複製 CLI。沒有透過 PATH 尋找替代程式或執行期下載。

```sh
# 從解包目錄執行。runtime 內先備妥私人策略、AGH 設定及獨立工作目錄。
./kokorobox-dns render runtime/policy.json runtime/mosdns.json
./kokorobox-dns run runtime/policy.json runtime/mosdns.json
# 在另一個終端使用同一套件。若不需要 AGH，省略以下兩行。
./kokorobox-dns agh "$PWD/runtime/AdGuardHome.yaml" "$PWD/runtime/agh" --check-config
./kokorobox-dns agh "$PWD/runtime/AdGuardHome.yaml" "$PWD/runtime/agh"
```

`run` 只啟動 DNS 後端及自己的管理頁。`agh` 需要已存在的設定檔與工作目錄，兩者均用絕對路徑。它以 exec 交給隨包 AGH，傳入 `-c`、`-w` 和 `--no-check-update`，可加 `--check-config` 做上游配置檢查。各程序分別管理生命週期。AGH 仍依自身設定處理 DNS、Web、帳號、清單更新與資料寫入。先備份設定，檢查所有監聽位址、管理認證和埠衝突。將 AGH 上游指向 `127.0.0.1:<listen_port>`，審核 bootstrap、備援和反查以免繞行或回圈。不要與正在執行的 AGH 共用可寫目錄。沒有自動接管、安裝或啟用 AGH。

停止實例後可執行 `cache-check POLICY.json CONFIG.json DIR`。它和 `run` 都保留舊式明確指定 MosDNS 絕對路徑的用法，這種覆寫必須自行核驗二進位。鎖檔的原始檔及執行檔摘要可驗證一致性，無法單獨證明發布者身分或證明官方二進位完全由該原始碼產生。

## Linux x86_64 發行準備

[Actions 工作流程](../.github/workflows/release.yml) 只接受手動觸發。版本來自 Cargo，套件版本與發行標籤都使用相同的三段數字（不加 v）。不會因推送分支或標籤發行。只有經過核對的草稿才能另行發布。

1. 審查並核准將完整候選提交推到預設分支 `main` 後，在該分支手動執行工作流程。`expected_commit` 必須是該次 main 的完整 40 位 SHA。預設 `test_upstreams=false`、`create_draft=false`，只編譯和測試 CLI，不產出缺少核心的發行包。勾選 `test_upstreams` 才會取得鎖定的四份上游檔案、建立完整包並在整合測試成功後保存 14 天的 Actions artifact。
2. 僅在授權執行時，GitHub 的 Ubuntu 24.04 runner 需取得固定版本的 Actions、Rust 1.98.1 與 musl target、Cargo.lock 指定的 crates 及固定摘要的 [Rocky 8 amd64 映像](https://raw.githubusercontent.com/docker-library/repo-info/master/repos/rockylinux/remote/8.md)。使用 runner 的 gcc、binutils、Python 3、Ruby、Bash、Docker 等工具，無需在部署主機安裝 Rust。未驗證遠端依賴可用性及儲存庫 Actions 權限。
3. 測試並編譯 `x86_64-unknown-linux-musl` 基線 CPU，避免依賴建置機的動態 glibc。[封裝程式](../packaging/release.py) 以 readelf 檢查 64 位元 x86 ELF，拒絕 INTERP、NEEDED 或 GLIBC 版本依賴。封裝後在無外網、非 root、唯讀 Rocky 容器核對 OS 版本、CLI 版本及 render、check、explain，並以空工具搜尋路徑測試 `web` 的頁面及正常結束。另在 runner 用解包的單一執行檔跑 `tests/native_console.py`。容器共用 runner 核心，無法代替現場驗收。
4. 預期檔案為 `kokorobox-dns-<版本>-linux-x86_64-musl.tar.gz` 及 `SHA256SUMS`。從該次可信執行摘要獨立取得壓縮檔 SHA-256。包內另有執行檔等各檔摘要、BUILDINFO、授權、合成策略和說明。管理頁隨執行檔提供，附上 `cores.lock.json` 和選用的離線 `verify_cores.py`，另含 `cores/`、`licenses/`、`sources/` 和 systemd 範本。不含 Python 編輯器、主機資料或實際 AGH 設定。摘要比對無法認證發布者。封裝固定檔案順序、時間戳、權限及擁有者。相同輸入在本機重封裝已核對一致，尚未證實不同環境的工具鏈、二進位或壓縮結果相同。
5. 如另獲建立標籤及 Release 草稿的授權，先核對既有標籤或由維護者另建標籤指向同一提交，再於 main 以同一 SHA、`test_upstreams=true` 及 `create_draft=true` 執行。缺少核心測試授權時拒絕建立草稿。獨立的寫入工作只驗證重建包和遠端標籤，執行 [gh release create](https://cli.github.com/manual/gh_release_create) 的 `--verify-tag --draft --prerelease`。不修改標籤或覆寫舊資產。公開前另行確認最終 SHA、校驗值、標籤及對應完整原始碼並人工審核。未公開草稿的存取受限。
6. 按 [Rocky 核驗手冊](ROCKY.md) 使用獨立目錄與已核驗的隨包 MosDNS v5.3.4。先核實空閒回環埠，只查詢新程序。保留原 AGH 53 和 MosDNS 2053。這輪不切換服務、不接入線上流量。真實上游、代理與正式策略需另行驗收。

只有另行授權勾選 `test_upstreams` 才會在 Actions 使用[整合測試腳本](../packaging/test_upstreams.sh)，取得鎖定的 Linux amd64 官方壓縮檔及固定摘要的 [Python 測試映像](https://raw.githubusercontent.com/docker-library/repo-info/master/repos/python/remote/3.12-bookworm.md)。封裝前核對大小、SHA-256、架構、源碼提交與授權檔 Git blob，將同一套解包後的 CLI 與核心送入非 root、無外網容器，執行進階策略、受信任上游與 AGH 合成案例。任何失敗會阻止後續草稿。更新版本時先以候選鎖檔跑此關卡，另重驗 ARM64，再審核升版。本輪主機回環測試未重新執行 Actions。

本機離線測試 `python3 -B tests/release.py -v` 使用 Python、Ruby YAML、Bash 和 sha256sum，需先有 `target/` 工作目錄。只使用合成資料，不會執行 GitHub CLI、拉取映像或啟動服務。

## 離線建置及檢查

使用已備妥的 Rust 1.85+、Cargo 及鎖定版本的本機依賴快取。以下命令從倉庫根目錄執行。缺少快取時 Cargo 會失敗，不會下載依賴。

```sh
cargo build --locked --offline
bin=./target/debug/kokorobox-dns
"$bin" --help zh-Hant
"$bin" check examples/policy.json
mkdir -m 700 runtime
"$bin" render examples/policy.json runtime/example.json
"$bin" check examples/policy.json runtime/example.json
```

`--help` 和 `-h` 可指定英文 `en`（預設）、繁體中文 `zh-Hant`、簡體中文 `zh-Hans`，例如 `kokorobox-dns -h zh-Hant`。在命令前加上 `--lang zh-Hant` 或 `--lang zh-Hans` 可切換當次的說明、check 結果及應用程式診斷，例如 `kokorobox-dns --lang zh-Hant check examples/policy.json`。預設英文，保留 `--help 語言` 語法。系統與外部核心的原始錯誤可能仍為英文。語言不改變設定內容、JSON 輸出、代理選擇或系統偏好。Web 解鎖頁另有語言選單。

[策略範例](../examples/policy.json) 使用保留的示例網域和文件用 IP，僅供產生及檢查設定。沒有指定真實解析供應商。不要直接拿範例連線。先在私有目錄準備自己的 `runtime/policy.json`。

| 欄位 | 接受值及行為 |
|---|---|
| `listen_port` | 1024–65535，TCP 與 UDP 必須都可用。測試時選未占用的高埠。 |
| `local_domains`、`remote_domains` | JSON 字串陣列，可為空。每項匹配自身及完整子網域標籤，忽略大小寫。使用 ASCII 或已轉換的 Punycode，不帶末尾點、萬用字元或 MosDNS 指令。例如 `example.org` 會命中 `a.example.org`，不命中 `notexample.org`。 |
| `default` | 必填，只處理未命中的名稱。可用 `"local"`、`"remote"`，開發版另可明確選 `"gray"`、`"fallback"` 或 `"group:名稱"`。若未知網域也應避免送至本地，選 `"remote"`。 |
| `local`、`remote` | 各指定一個 TLS 上游，兩條路徑都必須提供。 |
| `local_secondary`、`remote_secondary` | 開發版可各加一個並行端點，欄位與對應的主上游相同。省略或填 null 即停用。 |
| `transport` | `"dot"`、`"doh"` 或開發版的直連 `"doh3"`、`"doq"`。DoH 預設使用 HTTPS 的 `/dns-query`，不開啟 HTTP/3。 |
| `doh_path` | 選用，僅 DoH 和 DoH3。每個主、第二上游可獨立設定，如 `/group/dns-query`。以 `/` 開頭，最多 1024 個 ASCII 字元，限英數及 `/-._~`，不可使用空的中間路徑段、`.`、`..`、參數或片段。以明文保存在策略與產生檔，請勿填入機密。 |
| `server_name` | 憑證使用的完整 DNS 主機名，不含協定、埠、路徑或帳密。開發版 DoH 和 DoH3 另支援與 `dial_ip` 相同的 IP。 |
| `dial_ip`、`port` | 必填的可信 IPv4／IPv6 位址和數值埠，不能用主機名、0 埠或 53 埠。一般 DoH 使用 443，DoT 使用 853。 |
| `remote_path` | 明確選 `"direct"` 或 `{"socks5":"127.0.0.1:7890"}`。開發版另提供 `lan_socks5`。local 永遠不指定 SOCKS5。 |

### 上游連線設定

**僅限 0.4.0 之後的開發版**。發行版 0.4.0 不接受這兩個新欄位。若要沿用舊策略，省略兩者即可。範例中的位址只供離線試算。

```json
{
  "transport": "dot",
  "server_name": "resolver.example",
  "dial_ip": "192.0.2.20",
  "port": 853,
  "enable_pipeline": true,
  "idle_timeout": 20
}
```

在「分流與代理 → 監聽與上游」或「上游群組」設定每個端點。主上游、第二上游與各批備援成員各自獨立。可先預覽變更，再另存草稿。清空秒數可恢復核心預設。若同時停用 DoT 管線，也要清空自訂秒數。儲存不會改動執行中的服務。

| 欄位 | 行為 |
|---|---|
| `idle_timeout` | 本專案接受 1–3600 的整數秒。適用於 DoH、DoH3、DoQ 和已啟用管線的 DoT。控制連線閒置時間，與單次查詢期限及備援等待毫秒數分開。 |
| `enable_pipeline` | 預設關閉。僅 DoT 可設為 `true`，允許同一條 TLS 連線有多筆尚未收到回覆的查詢。須先確認伺服器支援。此選項不會啟動額外上游，失敗時核心不會自動切回一般 DoT。原有群組備援仍按策略執行。 |

鎖定的 [MosDNS v5.3.4 轉送外掛](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/executable/forward/forward.go#L142-L159) 將秒數交給傳輸層。[一般 DoT 連線重用分支](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/pkg/upstream/upstream.go#L382-L407) 沒有傳入自訂閒置值，因此編譯時拒絕這個組合。管線 DoT 的預設值為 10 秒，DoH、DoH3、DoQ 為 30 秒。實際關閉時機也受對端與傳輸狀態影響。啟用管線不會放寬 TLS 驗證，DoH3 和 DoQ 仍拒絕 SOCKS5。

將範例放入策略的 `remote` 後，用 `explain POLICY.json other.test A` 檢查 `lookup.upstreams` 的傳輸、路徑及顯式連線設定。Web 單筆試算和 `status SESSION.json other.test A` 也能檢查各端點。這些欄位只表示編譯結果，無法證明上游支援、實際共用連線或效能改善。

[本機測試端](../tests/fixture_controls.py) 以單一 TLS 連線接收兩筆查詢後反序回覆，分別測試直連和模擬 SOCKS5。此控制測試不執行 MosDNS。另備有以下可選測試，須在只開啟回環的隔離 Linux 環境執行，使用已建置的 `target/debug/kokorobox-dns` 及已核驗核心。它會比對同一條 DoT 連線上的兩筆答案、代理連線與閒置關閉時窗。Linux ARM64 已以鎖定的 MosDNS v5.3.4 通過直連和 SOCKS5 兩組測試。每組以 UDP 及 TCP 各送一筆查詢，確認同一條 TLS 連線、SNI、亂序答案和代理對端。閒置設定為 2 秒，0.5 秒內連線仍開啟，之後 4 秒內觀察到對端關閉。此時窗無法證明精確到秒或長期穩定性。完整 `trusted.py` 也會執行這兩組案例。

```sh
python3 -B tests/trusted.py --core /absolute/path/to/mosdns --openssl /usr/bin/openssl --pipeline-only
```

### 直連 DoH3 上游

開發版可在 Web 的「監聽與上游」或「上游群組」選 DoH3，指定 DNS over HTTPS 使用 HTTP/3。以下是保留位址的離線範例。

```json
{"transport":"doh3","server_name":"resolver.example","dial_ip":"192.0.2.10","port":443,"doh_path":"/dns-query"}
```

- `doh3` 會產生 `h3://resolver.example:443/dns-query`、固定的 `dial_addr` 和 `insecure_skip_verify: false`。省略路徑時使用 `/dns-query`。既有 `doh` 仍產生 `https://`。這只影響上游，沒有新增用戶端監聽。
- [MosDNS v5.3.4 的協定選擇](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/pkg/upstream/upstream.go#L148-L156)及[傳輸實作](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/pkg/upstream/upstream.go#L412-L448)使用獨立的 QUIC／UDP 路徑，未經 TCP 的 SOCKS5 撥號。需要代理的分支請選 DoH 或 DoT。代理由 `remote_path` 和適用的 `--proxy` 覆寫決定。只要該分支的主、並行或任一備援端點選了 DoH3，整份設定就會被拒絕。群組 `path: "remote"` 沿用境外路徑，`path: "direct"` 和本地分支獨立直連。
- 此選項明確指定 HTTP/3，與 Desktop 的「偏好 HTTP/3」有別。編譯器不會自行加入普通 DoH、明文或其他直連路徑。使用者另行配置的並行節點、群組備援和計時回退仍可能使用其他協定。若要求只用 DoH3，請逐一檢查所有可能端點。
- 將範例替換到 [範例策略](../examples/policy.json) 的 `local`，即可在分流試算輸入 `news.cn A local - via=direct transport=doh3`。若並行使用普通 DoH，應改為 `transport=doh+doh3`。這只驗證配置，不會發出 DNS 查詢。實際 QUIC 連線、憑證驗證、失敗時的網路行為與出口均尚待隔離實測。

### 直連 DoQ 上游

開發版支援將本地、境外、第二上游或具名群組端點設成 DNS over QUIC。Web 的傳輸協定可選 DoQ。需要可達的 UDP 埠、固定 IP 與憑證相符的主機名稱。例如以下保留位址須換成自己的受信任服務。

```json
{"transport":"doq","server_name":"resolver.example","dial_ip":"192.0.2.10","port":853}
```

編譯為 MosDNS `quic://`，不接受 `doh_path`、IP 型憑證名稱或關閉驗證。使用 SOCKS5 的分支若含 DoQ，連同備援端點都在檢查時拒絕。請在該分支選 DoT 或 DoH。上游無法連線時，只依明確設定的備援或分流處理。試算會顯示 DoQ 及直連，不能據此確認握手成功。

### 開發版的 IP DoH 與區網代理

以下兩個擴充自 0.2.0 起提供。可各自選用。下列是策略片段，位址僅供示例。

```json
{
  "local": {"transport":"doh","server_name":"192.0.2.10","dial_ip":"192.0.2.10","port":443},
  "remote_path": {"lan_socks5":"10.1.2.3:1080"}
}
```

- DoH 和 DoH3 的 `server_name` 可直接填 IPv4 或 IPv6，必須與固定 IP 相符。核心仍須驗證信任鏈與憑證 IP SAN。只有 DNS 名稱的憑證不適用。DoT 仍需 DNS 名稱。同組兩個端點須使用不同的 IP 與埠組合。
- 僅在已信任並隔離的網段才啟用 `lan_socks5`，或在 Web 草稿中開啟「境外經 SOCKS5」與「信任區網代理」。只接受 RFC1918 私有 IPv4 和 1024–65535 的埠。沒有代理身分驗證或代理層加密，區網可觀察目的 IP、連線中繼資料或干擾代理。上游仍須通過 TLS 驗證。代理中斷時不得依靠直連備援。
- 原有 `socks5` 和 `--proxy on|IP:PORT` 保持回環限制。CLI 覆寫優先於策略，`--proxy off` 會改用直連。開發版含[強制代理群組](#群組強制使用-socks5)時會拒絕關閉代理。舊版無法讀取這些新草稿，請保留先前版本的策略和輸出。

### 編輯規則與長清單

在「分流與代理 → 優先規則」可切換清單和原文編輯。兩者共用同一個表單欄位。新增或點選一條規則，選擇分流目標、比對類型和內容，再按「加入表單」。開發版可[按網域和記錄類型分流](#按網域和記錄類型分流)。比對類型中的 `qtype · 65` 保留原本的 HTTPS 封鎖。無法拆成欄位的行會直接選取原文，方便修正。

- **排序**　新規則預設排在最後。指定優先位置 1 可插到最前面，也可以按箭頭調整順序。編號從 1 開始，忽略空白行。清單每頁最多 40 條，搜尋依原文比對，不會改變實際次序。篩選期間不能移動既有規則，清除搜尋後即可排序。
- **群組**　在「上游群組」展開一組，調整端點順序或每批並行數即可看到分批編號。群組更名不會改寫既有引用。需要修改未分類路徑、SOCKS5 或計時回退時，請開啟「網域與代理」。
- **長文字**　按欄名旁的放大按鈕，可編輯規則原文、Hosts、IP 清單、過濾規則或批次試算資料。取消或按 Escape 會捨棄視窗內的修改。「加入表單」後，原有清單匯入的復原限制與直接輸入相同。
- **驗證**　切換到「分流試算」核對代表性名稱，再按「檢查差異」驗證完整策略。加入表單不會儲存草稿，儲存草稿也不會變更正在運行的服務。

本地紀錄分為固定解析、反向解析、重新導向與私有區。解析策略分為灰名單與 IP、快取與 DDNS。切換分頁時保留輸入，鎖定則清除尚未儲存的內容。

### 開發版的優先規則

`ordered_rules` 是由上往下比對的字串陣列。以下片段可加入範例策略，並按需求移除原來的簡單後綴。舊版不能使用這些新欄位。

```json
{
  "ordered_rules": [
    "local full:keep.example.cn",
    "local keyword:trusted",
    "nxdomain qtype:65",
    "remote domain:gray.example.cn",
    "local domain:cn",
    "remote domain:example"
  ],
  "default": "gray",
  "resolution": {"local_ips": ["192.0.2.0/24", "2001:db8::/32"]}
}
```

先執行既有 PTR、保留名稱、靜態紀錄、私有區、過濾與重新導向保護，再對最終名稱套用優先規則，第一條命中即停止分流。接著才用原有後綴清單，最後使用 `default`。因此上例的精確白名單可先於 HTTPS 類型封鎖，灰名單強制境外也先於國內父網域。需要強制境外的名稱應排在可能命中的本地規則之前。使用 `explain` 檢視名稱規則的 `rule`（從 1 開始）及路徑，類型封鎖會顯示 `reason=qtype`。

- `local`、`remote`、`gray`、`fallback` 或 `group:名稱` 後加一個空格，再填 `domain:`（含自身與子網域）、`full:`（精確）或 `keyword:`（不分 ASCII 大小寫的子字串，可跨標籤）。關鍵字限英數、點和連字號，須含英數。相鄰且動作及記錄類型限制相同的規則合成一組，最多 256 組，避免為每條清單項目產生外掛。
- 在優先規則或匯入的 `domain_set` 明列 `wildcard:`。例如 `remote wildcard:*.video.example` 只匹配一層，`local wildcard:api.*.example` 的星號也只能代表一個完整標籤。`wildcard:.video.example` 包含任意深度的子網域，`wildcard:+.video.example` 再包含自身。依原順序首次命中，精確例外請放前面。試算保留原行號和 `wildcard` 類型。此為 KokoroBox 語法，不直接匯入 Mihomo YAML。拒絕全星號、部分標籤星號、標記及裸的 `*.example`。除 `+.` 轉為後綴外，其餘產生的正規式與手寫規則共用下述上限。
- 特例 `nxdomain qtype:65` 僅拒絕 HTTPS 記錄查詢，不會禁止 DoH 傳輸。此行單獨計為一組。不接受任意 MosDNS 指令或檔案引用。開發版另有 `regexp:` 子集，保留模式大小寫和跳脫。例如 Web 單行填 `remote regexp:^cdn[0-9]+\.example$`，JSON 字串中的反斜線需雙寫。限 256 條、每條最多 512 個可見 ASCII 字元，另限制編譯大小和巢狀深度。拒絕匹配空字串、反向參照、先行斷言及部分跨引擎不一致的寫法。離線檢查使用 Rust regex，實際匹配由 MosDNS 負責。仍應核對兩者對代表性名稱的判定。
- 對帶有 `:@` 的 domain、full 以及 regexp 保留完整字串。它可能是清單來源的標記，但移除會改變匹配範圍。不把它解讀成篩選指令，也不自動補入去標記後的名稱。
- **選擇 gray 預設值會先向本地透露未分類 A／AAAA 名稱**，必須提供 `resolution.local_ips`。本地回答通過下述全部位址檢查才會採用，否則循序向境外重查。其他類型走境外。若要重現計時備援，另選下列模式。

#### 優先規則直接回覆

**0.4.0 之後的開發版**。若只想對特定網域停用 HTTPS 記錄，仍讓 A、AAAA 走正常上游，可在「分流與代理 → 優先規則」新增一行，分流目標選 NODATA，限定記錄類型選 HTTPS。以下片段可合併到 [範例策略](../examples/policy.json) 的副本。

```json
{
  "ordered_rules": [
    "local full:keep.video.test",
    "nodata qtype:HTTPS domain:video.test",
    "refused qtype:TXT full:cdn.video.test",
    "nxdomain domain:gone.test",
    "remote domain:video.test"
  ]
}
```

| 動作 | MosDNS 回覆 | 使用範圍 |
|---|---|---|
| `nodata` | `reject 0`，NOERROR，不提供要求的記錄 | 可限定類型。沒有保證附帶 SOA 或特定負快取時間。 |
| `refused` | `reject 5`，REFUSED | 可限定類型。客戶端可能改問其他解析器。 |
| `nxdomain` | `reject 3`，NXDOMAIN | 名稱不存在可能影響同名的所有類型，只接受不限定類型的名稱規則。原有單獨一行 `nxdomain qtype:65` 仍保留原行為。 |

三種動作共用名稱條件及第一條命中的順序，不能設為 `default`。PTR、私有區、固定紀錄、過濾和停用 AAAA 仍優先。重新導向後依目標名稱比對，回答中可能保留 CNAME。命中後不進入 MosDNS 上游或快取流程，不計為廣告過濾命中。前置 AGH 的重寫、過濾與快取仍可能先回覆。

用 Web「分流試算」或把下列內容交給 `kokorobox-dns route-check POLICY.json` 的標準輸入。案例內的數字是優先規則行號。單筆 `explain` 會顯示 `reason=ordered`、`rule` 和 `rcode`。結果只反映編譯後的策略，儲存草稿不會套用到運行中的服務。

```text
keep.video.test HTTPS local 1
cdn.video.test HTTPS empty 2 via=none cache=none
cdn.video.test TXT refused 3 via=none cache=none
x.gone.test AAAA nxdomain 4 via=none cache=none
cdn.video.test A remote 5
```

#### 按網域和記錄類型分流

**0.4.0 之後的開發版**。同一名稱的 A 和 AAAA 可以使用不同的解析器。例如將以下片段加入 [範例策略](../examples/policy.json) 的副本，讓影片服務的 A 使用本地上游，AAAA 交給境外上游，並只為指定主機放行原本會被後續規則拒絕的 HTTPS 查詢。

```json
{
  "ordered_rules": [
    "local qtype:A domain:video.test",
    "remote qtype:AAAA domain:video.test",
    "remote qtype:HTTPS full:cdn.video.test",
    "nxdomain qtype:65",
    "local domain:video.test"
  ]
}
```

在 Web「分流與代理 → 優先規則」新增或編輯一行，選擇「限定記錄類型」並核對預覽。保留「所有類型」會沿用舊格式。上方較寬的規則仍可能先命中，請把例外排在通用規則之前。加入表單與儲存草稿都不會變更運行中的 DNS。

- 格式為 `動作 qtype:類型 名稱條件`。每行只選一個大寫的 A、AAAA、CNAME、MX、TXT、SRV、SVCB、HTTPS、CAA、NS 或 SOA。適用於 `local`、`remote`、`gray`、`fallback`、`nodata`、`refused` 和具名群組，例如 `group:media qtype:AAAA wildcard:*.video.test`。群組須先定義。支援既有五種名稱條件，必須同時符合名稱和查詢類型。
- 比對單筆 IN 問題，轉址後採用目標名稱。PTR、本地紀錄、私有區、廣告過濾及 AAAA 停用仍優先。`qtype:CNAME` 只選擇查詢類型，回覆別名另見 [CNAME 目標過濾](#過濾上游-cname-目標)。`HTTPS` 指記錄類型，傳輸方式仍由上游決定。
- 不接受缺少名稱條件的轉送、數字類型、PTR 或多種類型的組合。原有 `nxdomain qtype:65` 是獨立的 HTTPS 封鎖特例。匯入 `domain_set` 仍會產生不限定類型的規則。敏感名稱要逐類型核對未命中時會走的路徑。

可在 Web「分流試算」或 `kokorobox-dns route-check POLICY.json` 的標準輸入核對下列案例。

```text
cdn.video.test A local 1 via=direct transport=doh
cdn.video.test AAAA remote 2 via=socks5 transport=dot
cdn.video.test HTTPS remote 3
other.video.test HTTPS nxdomain 4 via=none
cdn.video.test TXT local 5
```

`explain` 的 `ordered_trace.matches` 在限定類型的項目加上 `qtype`。類型不符的行不列入命中或標記提示，後面規則的編號不會提前。離線試算不發查詢，不能證明實際出口、快取或網路健康。

### 匯入本機 MosDNS 清單

在「分流與代理 → 清單匯入」選擇目標、加入位置和本機文字檔。可先填入從可信管道取得的 SHA-256。程式按原始檔案位元組核對，包含 UTF-8 BOM 與 CRLF。摘要不符或格式錯誤時拒絕匯入。沒有預期值會標示未驗證，摘要相符也不能證明來源真偽。

1. 網域清單選本地、境外、灰名單、計時回退、已建立的具名群組或[直接回覆](#優先規則直接回覆)。匯入的規則套用於所有類型。每筆加上對應動作，寫入優先規則。原本的簡單後綴欄位不受影響。上方規則優先，通常應先保留既有例外。
2. IP 清單可選 `local_ips`、`remote_ips` 或 `deny_ips`。前兩項需要已設定灰名單或回退，可先在表單加入相關路徑再選檔。
3. 可附加、插入最前方、只更新舊清單區段，或取代整個目標欄位。**對網域使用取代會移除全部既有優先規則**，包含其他群組與類型規則。選檔後會檢查整份候選策略，顯示變更數量和最多四筆樣本。確認後按「加入表單」，再用試算、差異預覽和儲存草稿。儲存前可重設整份表單，會一併放棄其他未儲存變更。
4. 單檔 1–3,000,000 位元組，UTF-8，每行一筆，略過空白及 `#` 後的註解。Web 的 JSON 請求與策略仍各限 4 MiB，含轉義及其他欄位。不支援的項目會整份拒絕，列出前十個出錯行號。沒有遠端訂閱、自動下載或排程替換。

**更新與復原**　在 Web 選「只更新舊清單區段」，先選上次匯入的原始檔，再選新檔。兩檔各自核對選填的 SHA-256。以解析後的完整連續項目定位，包含動作、順序、重複項及 `:@` 標記。無匹配或有多個匹配（含重疊）時拒絕更新。唯一匹配只代表內容相符，沒有保存來源歸屬。請檢查預覽中的位置、替換筆數和分流結果，再加入表單。

「復原上次清單變更」只還原最後一次變動的欄位，其他未儲存編輯會保留。手動更改該欄位、重設、儲存或鎖定後無法單步復原。請自行保留兩份原檔與可信摘要。儲存後可對調新舊檔再次預覽，仍須符合唯一匹配與整份策略驗證。反向更新產生新草稿，沒有自動回退服務。

| 類型 | 支援範圍 |
|---|---|
| `domain_set` | [MosDNS 文字清單](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/pkg/matcher/domain/load_helper.go) 的無前綴網域轉為 `domain:`。支援優先規則已接受的 `domain:`、`full:`、`keyword:` 與 `regexp:` 子集，保留順序、重複項、模式大小寫及原有 `:@` 標記。不解析 YAML、檔案引用或任意外掛。 |
| `hosts` | 選擇「Hosts 檔（IP 在前）」，每行一個 IPv4 或 IPv6，後接一或多個主機名，寫入 `records.hosts`。支援來源版本與區段更新。 |
| `ip_set` | IPv4、IPv6、網段起點對齊的 CIDR。策略保留原始順序，編譯時依既有邏輯合併網段。 |

CLI 也可從標準輸入讀取本機檔案。以下命令只輸出轉換結果，不會改寫策略或啟動服務。

```sh
"$bin" import-set domain_set < domains.txt
"$bin" import-set ip_set "$TRUSTED_SHA256" < networks.txt
"$bin" import-set hosts "$TRUSTED_SHA256" < hosts.txt
```

輸出 JSON 的 `entries` 包含實際清單內容，請避免公開輸出。`sha256` 是原始檔摘要，`matched` 僅在提供且符合預期值時為 true。網域項目還需在寫入 `ordered_rules` 時加上分流動作，完整策略請再執行 `check`。Rust 和 Python 管理頁共用此解析器，Python 入口須配合新版 CLI。

**Hosts 轉換**　只處理手動選取或經標準輸入提供的檔案。舉例來說，以下兩行會產生 `nas.home.arpa 192.0.2.7 2001:db8::7` 和 `backup.test 192.0.2.7` 兩筆獨立記錄，沒有 CNAME。

```text
192.0.2.7 NAS.home.arpa backup.test
2001:db8::7 nas.home.arpa
```

名稱轉小寫，位址正規化，依首次出現順序合併同名記錄及略過重複位址。展開後的各行含換行合計上限 3,000,000 位元組。請只提供預備匯入的主機記錄。保留名稱（如 localhost）、萬用字元、未指定位址及錯誤格式會拒絕整份清單。回環 IP 用於固定解析，不會轉成廣告封鎖規則。與既有名稱重複或啟用衍生 PTR 時共用 IP 未指定反查，均會在整份策略檢查時拒絕。匯入不會改動停用開關，也不會持續讀取或同步系統 Hosts。

### 保存本機清單版本

在「分流與代理 → 清單匯入」選好目標，再展開「本機清單版本」。填入來源代號（1 至 64 個英數、底線或連字號，開頭限英數），選填可信 SHA-256，按「選檔並保存版本」。這一步立即保存原始清單，**不會更新表單或策略**。一般選檔預覽仍不存檔。

使用相同私有工作目錄重開管理頁，選目標、重新讀取版本。可附加已保存的版本。若要換版或復原，請選「只更新舊清單區段」，選擇現在的版本與要使用的版本，按「預覽所選版本」。兩者必須有相同代號與目標。已核對預期摘要的版本不能用未核對的版本進行這種替換。確認區段和差異後再加入表單、儲存新草稿。管理頁不會自動選擇哪一份是現行版本，也不會啟動或重載核心。請自行確認唯一匹配區段確實來自該清單。

CLI 可在服務停止時使用。DIR 是已存在、由自己擁有的私有目錄（0700），可沿用 `--web-dir`。TARGET 為 `local`、`remote`、`gray`、`fallback`、`nodata`、`refused`、`nxdomain`、`group:名稱`、`hosts` 或 `local_ips`、`remote_ips`、`deny_ips`。存檔時檢查清單語法，與具名群組及其餘策略的相容性由整份預覽檢查。

```sh
dir=runtime/policy.web
kokorobox-dns source-add "$dir" media remote "$TRUSTED_SHA256" < domains.txt
kokorobox-dns sources "$dir"
kokorobox-dns source-show "$dir" "$VERSION"
```

`sources` 只讀標頭及檔案資訊。清單以檔案修改時間排序，時間不作為身分依據。`version` 是標頭摘要，與原始檔 `sha256` 不同。`source-show` 及 Web 讀取時重新核對原始位元組摘要、解析語法和筆數。輸出包含實際項目。`matched` 僅表示保存時與提供的預期值相符，未提供時仍為 false，不能證明來源真偽。

比對預期 SHA-256 時會保留原檔換行。若原檔為 CRLF，請勿用轉成 LF 後的摘要，否則保存會失敗。`tests/source_versions.py` 用同一組原始位元組測試兩個版本依序讀回 A、B、A，並驗證相同長度的內容損毀也會被拒絕。

原檔（含註解）以明文保存在私有 `source-<version>.kbox`，不含原檔路徑。相同代號、目標、原檔和核對狀態重複保存共用一份，拒絕覆蓋損毀檔。檔案系統須支援硬連結。請分開保管不同策略的目錄，不要公開或混用。尚無自動下載、到期清理或跨主機同步。

### 核對與切換單一清單

在 `run` 的「本機清單版本」選取要使用的版本，按「核對啟動與已儲存策略」。此操作只讀工作目錄與記憶中的策略，不包含未儲存編輯。沒有重新查詢 DNS，也無法從內容相同的項目推斷實際來源。舊 Python 編輯器沒有受管核心，仍可使用版本預覽與反向更新。

```sh
session=runtime/policy.web/session.json
kokorobox-dns source-status "$session" "$FROM"
kokorobox-dns source-plan "$session" "$FROM" "$TO"
# 使用剛才 source-plan 回傳的 revision
kokorobox-dns source-restore "$session" "$FROM" "$TO" "$REVISION"
```

- FROM 和 TO 取自 `sources` 的完整 `version` 值。`source-status` 比對完整連續區段，保留動作、重複項與標記。結果 `active` 與 `saved` 各有匹配數 `matches`。只有唯一匹配才有從 1 起算的 `position`。獨立 Rust `web` 的 `active` 為 null。
- `source-plan` 只對已儲存策略試算。原版本必須唯一匹配。來源代號與目標要相同，禁止從已核對的版本降為未核對。請核對 `matched` 和 `diff`，並確認這正是要替換的區段。
- `source-restore` 重新核對兩份檔案與完整策略，另存新草稿。只修改指定區段，不切換服務。重新開啟工作階段、儲存其他草稿或改用另一個 `source-plan`／`draft-plan` 後應重新比較。反向替換亦須唯一匹配，若替換後產生重複區段，請改用已保留的整份歷史草稿。

### 具名上游群組

原有 `local`、`remote` 及各自的第二上游維持不變。需要按網域指定不同解析器時，加入 `upstream_groups`，再以 `group:名稱` 作為優先規則的動作或 `default`。例如在原策略加入以下欄位，保留更優先的境外例外。

```json
{
  "ordered_rules": ["remote full:private.video.example", "group:media domain:video.example"],
  "upstream_groups": [{
    "name": "media", "path": "remote", "concurrent": 2, "threshold_ms": 250,
    "upstreams": [
      {"transport":"doh","server_name":"a.example","dial_ip":"192.0.2.11","port":443},
      {"transport":"dot","server_name":"b.example","dial_ip":"192.0.2.12","port":853},
      {"transport":"doh","server_name":"c.example","dial_ip":"192.0.2.13","port":443,"doh_path":"/team/dns"}
    ]
  }]
}
```

- 最多 16 組，名稱為 1–32 個小寫 ASCII 英數或連字號，第一字須為字母。每組 1–6 個加密端點，沿用原有的 TLS、固定 IP、DoH 路徑及埠檢查。同組不可重複 IP 與埠的組合。
- `path` 必填。`remote` 沿用策略的 `remote_path` 及 `--proxy` 覆寫，可能為直連或 SOCKS5。`direct` 一律直連。開發版的 `require_socks5` 僅接受有效的 SOCKS5 設定。同組的所有批次使用相同路徑，不會因代理故障改走直連。
- `concurrent` 預設 1，最多 3 且不可超過端點數。上例同時向前兩個端點查詢，失敗或超過 250 毫秒才啟動第三個。[MosDNS forward](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/forward/forward.go#L232-L299) 在每批內選擇結果，同批端點無先後保證，競速不能驗證答案。`threshold_ms` 預設 500，範圍 1–5000，每批分別計時。開啟下一批後，前一批仍可能先回覆，整體仍受核心查詢期限限制。
- 預設在非末批傳輸失敗、批次回傳 SERVFAIL、REFUSED 或命中 `deny_ips` 時可提前觸發下一批。預設保留 NXDOMAIN、NODATA。最終回覆仍受拒絕 IP 檢查。每組沿用 DDNS 繞過，可設[群組 TTL 上限](#群組-ttl-上限)，並按全域設定或[群組快取筆數](#群組快取筆數)各自分配快取，設定多組時請留意記憶體。
- Web「分流與代理 → 上游群組」可新增、移除與調整端點順序。更名或刪除請同步修改優先規則及未分類網域的選擇。未定義的引用會阻止儲存。試算和 CLI `explain` 的 `route` 為 `group`，`lookup.group` 顯示代號，`lookup.upstreams` 按批次列出可能路徑，不顯示端點地址。

#### 群組強制使用 SOCKS5

**0.4.0 之後的開發版**。某些查詢必須交給代理時，先在 Web「分流與代理」設定境外 SOCKS5，再於「上游群組 → 連線路徑」選「必須使用 SOCKS5」。將群組指定給優先規則或未分類網域。先用試算核對規則順序，再預覽並儲存草稿。儲存不會更改運行中的服務。

例如將上例的 `media` 群組改為 `"path": "require_socks5"`，並沿用已確認的 `remote_path`。可用回環 `socks5` 或明確信任的區網 `lan_socks5`。所有批次都須使用 DoT 或 DoH，包含並行及備援節點。DoH3 和 DoQ 會被拒絕，不會自動切換協定。

| 群組 path | 有效境外設定為 SOCKS5 | 境外設定直連或使用 `--proxy off` |
|---|---|---|
| `direct` | 直連 | 直連 |
| `remote` | 經代理 | 直連 |
| `require_socks5` | 經代理 | 拒絕整份策略 |

- 檢查所有已定義群組，即使沒有規則引用。CLI 在套用 `--proxy` 後核對。若原檔為直連，可用有效的 `--proxy on` 狀態或指定回環端點。產生、檢查、啟動要使用相同選項。Web 也會拒絕只關閉代理的草稿。0.4.0 無法讀取此模式，請為回退保留舊策略。
- `lookup.group_path` 表示命中的群組模式。`via=socks5` 核對各節點當前設定的轉送方式。即使現在兩種模式都經代理，`group_path=require_socks5` 仍能識別誤改為 `remote`。CLI 的批次試算使用策略檔本身，不接受代理覆寫。
- 此限制只保護選到該群組的回源。更高優先級的規則、其他群組和 AGH 的路徑須另行核對。代理中斷時新查詢無法回源會收到 SERVFAIL，已有快取可能仍能回答。指定代理不會鎖定代理位址或保證代理自身的出口。試算無法驗證代理連線、TLS 或實際出口。

上例的第一條規則仍走一般境外路徑。假設策略本身已啟用 SOCKS5，可用以下兩筆試算確認差異。

```text
play.video.example A group:media 2 group_path=require_socks5 via=socks5 transport=doh+dot
private.video.example AAAA remote 1 group_path=none via=socks5
```

[核心隔離測試](../tests/trusted.py) 以回環代理比對兩個上游的連線來源，涵蓋並行、DoT 失敗後轉 DoH 及代理中斷。[AGH 測試](../tests/agh.py) 以未快取的 UDP／TCP 查詢對照代理中斷前後及本地路徑。

#### 群組同步待命

**0.4.0 之後的開發版，預設關閉。** 若主上游偶爾變慢，而備援也需要較長握手時間，可以在 Web「分流與代理 → 上游群組」開啟「所有批次同步待命」。只有各批次都適合接收查詢名稱，且可接受額外流量時才開啟。勾選後預覽差異並另存草稿，運行中的核心不變。0.4.0 不接受新欄位。

在上例的 `media` 群組內加入 `"always_standby": true`。只接受布林值。省略或設為 `false` 時沿用舊的按需模式。開啟時須有至少兩批上游。若移除端點或調整 `concurrent` 後只剩一批，須先關閉開關才能儲存。

| 模式 | 查詢時機 | 門檻的作用 |
|---|---|---|
| 按需 `ondemand` | 先查第一批 | 前一批失敗、回答被捨棄或達門檻時才啟動下一批。 |
| 同步待命 `always` | 回源時所有批次都開始查詢，包含多層備援 | 備援可以先取得答案，等候主批結果或門檻。主批失敗或回答遭捨棄可提前採用備援。 |

- `concurrent` 只控制每批的成員數。上例啟用同步待命後，即使第一批兩個成員都很快，第三個端點仍可能已收到名稱。當群組有六個端點時，單次回源可能觸及全部六個。快取命中和提前封鎖不會啟動新批次。代理、快取、回覆碼、空位址和 IP 檢查仍沿用群組設定。
- [MosDNS v5.3.4 fallback](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/executable/sequence/fallback/fallback.go#L108-L175) 在每一層獨立計時。主批完成也會喚醒等待中的備援。兩者時間接近時不能保證哪一批勝出。門檻不等於總查詢逾時，競速也無法證明答案正確。
- 單筆試算列出 `lookup.always_standby`、`threshold_ms` 和備援批次的 `when`。同步待命為 `always_standby`，按需為 `primary_failed_or_threshold`。在故障情境中，所有同步備援的 `trigger` 為 `standby`。缺少樣本時仍顯示 `missing`，最終答案未知。這些資訊只反映策略，不代表實際收到查詢或節省時間。

對上例加入開關後，可在 Web 分流試算或 `route-check` 核對。第二行的高優先規則走單一路徑。

```text
play.video.example A group:media 2 standby=always threshold=250ms via=socks5
private.video.example AAAA remote 1 standby=none threshold=none
```

#### 群組 TTL 上限

**0.4.0 之後的開發版。** 若服務位址常變，可以只縮短該群組的快取時間。若只希望用戶端更早向後端查詢，可單設回覆上限。在 Web「分流與代理 → 上游群組」展開群組，編輯寫入與回覆上限。留白沿用全域值。儲存只產生草稿，不會清除既有快取或重啟服務。0.4.0 不接受新欄位。

| `upstream_groups[]` 選填欄位 | 適用位置 |
|---|---|
| `cache_ttl_max` | 只限制[符合快取條件的 NOERROR 記錄](#限制後端快取-ttl)。群組須已啟用快取，可沿用全域筆數。DDNS、略過網域和略過類型不套用。 |
| `response_ttl_max` | 限制轉送回覆，包含命中、停用與略過快取。與 DDNS 取較短期限，不會改寫已存記錄的期限。 |

兩者各接受 1 至 86400 整數秒，拒絕 0、`null`、小數和字串。每一欄分別與 `resolution` 的同名上限取較小值，兩邊都省略時該步驟不設限。群組的所有批次共用設定。較短與零 TTL 不會延長。寫入上限會先縮短記錄本身，所以實際回覆也可能更短。NXDOMAIN、SERVFAIL 仍有核心的獨立快取規則。AGH 和用戶端各有自己的快取。

例如在上述 `media` 群組加入 `"cache_entries": 128, "cache_ttl_max": 15, "response_ttl_max": 2`。若全域寫入上限為 10 秒、回覆為 5 秒，且未命中 DDNS 或略過規則，可在 Web 或 CLI `route-check` 驗收。第二行的高優先規則仍走境外路徑，假設全域快取已啟用。

```text
play.video.example A group:media 2 cache=eligible cache_ttl=10s ttl=2s
private.video.example AAAA remote 1 cache_ttl=10s ttl=5s
```

`explain` 在 `lookup` 內以 `group_cache_ttl_max` 和 `group_response_ttl_max` 顯示群組明訂值。`cache_ttl_max` 是適用的寫入上限，不適用時為 `null`，批次用 `cache_ttl=off`。`response_ttl_max` 是合併後的一般回覆上限，`ttl=` 另計 DDNS。試算只核對配置，無法證明命中或預測剩餘時間。[雙核心測試](../tests/agh.py) 在 AGH 到期後改查舊值或新值，並核對後端和上游請求次數。[快照測試](../tests/persistence.py) 確認收緊寫入上限後拒絕舊快照。

#### 內建路徑快取筆數

**0.4.0 之後的開發版**。在 Web「解析策略 → 快取與 DDNS」分別設定本地、境外、灰名單與計時回退的 MosDNS 快取。例如要讓本地查詢每次回源，同時減少經代理的境外重查，可在 `examples/policy.json` 加入下列頂層欄位。範例只供離線試算。

```json
{
  "ordered_rules": ["gray domain:gray.test", "fallback domain:backup.test"],
  "resolution": {
    "local_ips": ["192.0.2.0/24"],
    "cache_entries": 128,
    "local_cache_entries": 0,
    "remote_cache_entries": 512,
    "gray_cache_entries": 64,
    "fallback_cache_entries": 0
  }
}
```

- 留白或省略時沿用 `resolution.cache_entries`。填 `0` 只停用該路徑，填 64 至 1000000 的 64 倍數可單獨啟用。策略檔不接受 `null` 或字串。舊的全域值仍相容，請留意下節的分片限制。
- 本地與境外分別有自己的快取。灰名單和計時回退各自快取最終選出的答案，不沿用兩端的容量。兩者須有對應的預設路徑或優先規則，灰名單也可由 `gray_domains` 啟用。沒有對應路徑時連明確的 0 都會拒絕。具名群組仍只繼承全域值或使用群組自己的設定。
- 各分支的容量分開計算。至少一個編譯出的分支啟用快取才能設 `cache_ttl_max` 或 `cache_log`，後者還需 `query_log`。DDNS、查詢類型略過規則和下游 TTL 上限照常適用。AGH 與客戶端仍可獨立快取。
- Web 另存草稿不會改變運行服務。變更容量使編譯結果改變時，重啟不會載入舊快照。

在「分流試算」或 `route-check` 貼入以下案例。`cache_source` 可區分設定來源，即使指定值和全域值恰好相等。`entries` 核對設定筆數，實際佔用、命中與淘汰仍需另外觀察。

```text
x.cn A local cache_source=route entries=0 cache=off
x.test AAAA remote cache_source=route entries=512 cache=eligible
gray.test A gray 1 cache_source=route entries=64
backup.test A fallback 2 cache_source=route entries=0
```

#### 按群組和類型略過快取

**0.4.0 之後的開發版**。若只有驗證用的上游群組需要每次重查 TXT，可在「分流與代理 → 上游群組」展開該群組，於「群組額外略過的快取類型」勾選 TXT。取消所有勾選會移除群組清單，仍保留全域規則。儲存草稿不會重載服務。

將以下欄位合併到 `examples/policy.json`。這個範例讓所有群組略過 AAAA，只有 `verify` 額外略過 TXT。

```json
{
  "resolution": {"cache_entries": 128, "cache_ttl_max": 10, "cache_bypass_types": ["AAAA"]},
  "upstream_groups": [{
    "name": "verify",
    "path": "remote",
    "cache_bypass_types": ["TXT"],
    "response_ttl_max": 20,
    "upstreams": [{"transport": "dot", "server_name": "remote-resolver.example", "dial_ip": "198.51.100.20", "port": 853}]
  }],
  "ordered_rules": ["group:verify domain:verify.test"]
}
```

- 群組繼承或自訂的快取筆數須大於零。類型採用[全域清單](#按查詢類型略過後端快取)的十種大寫名稱。群組欄位可省略，填寫時拒絕空陣列、重複項、未知值及 `null`。
- 依重寫後選定的群組及問題的 QTYPE 判斷，涵蓋主、並行和備援上游。命中後略過 MosDNS 快取讀寫及寫入 TTL 上限，包括負面回答。DDNS 和回覆 TTL 上限仍適用。多項條件重疊只計一次略過。
- `explain` 的 `lookup.group_cache_type` 只反映群組清單。`lookup.cache_bypass_type_match` 仍只反映全域類型清單。使用下列 `route-check` 或 Web 批次試算同時檢查兩者的合併效果。

```text
x.verify.test TXT group:verify group_cache_type=matched cache=bypass cache_ttl=off ttl=20s
x.verify.test A group:verify group_cache_type=unmatched cache=eligible cache_ttl=10s
x.verify.test AAAA group:verify group_cache_type=unmatched cache=bypass
other.test TXT remote group_cache_type=none cache=eligible
localhost A loopback group_cache_type=none cache=none
```

試算只核對編譯後的設定，不會送出 DNS 查詢。符合快取資格不代表命中。AGH 和客戶端各有獨立快取，即使 MosDNS 已略過，使用者仍可能收到先前的答案。

#### 群組快取筆數

**0.4.0 之後的開發版**。可讓經代理的群組保留較多回答，讓需要立即取得最新結果的群組直接回源。在 Web「分流與代理 → 上游群組」展開群組，編輯「群組快取筆數」。預覽差異並另存草稿，不會重載服務或清除運行中的快取。

| `upstream_groups[]` 的 `cache_entries` | 效果 |
|---|---|
| 省略，Web 留白 | 沿用 `resolution.cache_entries`。舊策略編譯結果不變。 |
| `0` | 不建立該組的 MosDNS 快取，仍套用 DDNS 及回覆 TTL 上限。 |
| `64` 至 `1000000` 的 64 倍數 | 每組建立一份快取，同組的並行和備援批次共用。全域為 0 也能單獨啟用。 |

只接受整數，拒絕 `null`、字串、負數和超界值。在上例的 `media` 群組內加入 `"cache_entries": 4096`，全域設為 0，保留原有優先規則。可將以下三行貼入「分流試算」或傳給 `route-check POLICY.json` 的標準輸入。

```text
play.video.example A group:media 2 cache=eligible entries=4096
private.video.example AAAA remote 1 cache=off entries=0
localhost A loopback cache=none entries=none
```

- 具名群組在 `explain` 的 `lookup.cache_source` 為 `group` 或 `resolution`，`cache_entries` 是設定值。命中 DDNS、略過網域或查詢類型時，已啟用的分支仍報 `cache=bypass`，容量不變。已停用的分支報 `cache=off`，不寫入命中、未命中或略過標記。前端 AGH 和客戶端仍可獨立快取。
- **注意舊版小容量。** MosDNS v5.3.4 的[快取實作](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/pkg/concurrent_map/map.go) 將設定值除以 64 後取整，分別限制每個分片。全域設定為 1–63 時分片上限為 0，不依筆數淘汰，TTL 仍有效。沿用舊值的試算會顯示 `cache_size_warning=below_shard_count`。建議全域也選 64 的倍數。分片分布不均可讓部分記錄提早被淘汰，設定值無法預測用量或命中率。
- 只有群組啟用時仍可選用 `cache_log`（需要 `query_log`）與 [重啟快照](#開發版的快取持久化)。變更容量使編譯設定不同時，舊快照整份不再相容，下一次啟動會冷啟動。請勿用 0.4.0 讀取帶有群組新欄位的策略。

#### 限制群組回覆 IP

**0.4.0 之後的開發版，預設關閉**。如果服務只應解析到指定網段，可以為它建立專用上游群組，讓其他網域維持原本的解析方式。適合位址範圍已知且穩定的服務。使用 CDN 或位址經常變動時，過窄的清單可能拒絕正常回答。

在 Web「分流與代理 → 上游群組」展開群組，開啟「限制群組回覆 IP」，每行填一個允許的位址或網段。可先試算和預覽差異。關閉再儲存會從新草稿移除清單，不會改變運行中的 DNS。也可在上例的 `media` 群組物件加入下列欄位。

```json
"answer_allow_ips": ["192.0.2.0/24", "2001:db8::/48"]
```

- 可用於單批或多批。省略欄位即停用，啟用時限 1–64 筆，限制補集展開大小。拒絕空陣列、`null`、非網路起點的 CIDR、IPv4 映射 IPv6 寫法和同時涵蓋全部 IPv4 與 IPv6 的清單。只列 IPv4 時，原生 IPv6 位址也會被拒絕，反之亦然。
- [MosDNS v5.3.4 的 resp_ip](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/matcher/resp_ip/resp_ip.go#L49-L64) 逐筆檢查選定回覆 Answer 區的 A 和 AAAA，包含 CNAME 後的位址。KokoroBox 用允許網段的補集比對，任何一筆超出範圍就捨棄整份回覆。全域 `resolution.deny_ips` 仍可拒絕範圍內的位址。沒有 A 或 AAAA 的回答沿用回覆碼與空位址備援設定。
- 非末批可提前啟動下一批，查詢名稱會交給其他上游。並行時只檢查核心選中的回答，不等待同批其他成員覆核。最後選中的回答若違規，在寫入 MosDNS 快取前捨棄並回 SERVFAIL。AGH 已有的快取、重寫及本機固定解析不經此檢查。
- 不檢查 Authority、Additional、HTTPS／SVCB 的 IP 提示或別名歸屬。映射位址受 MosDNS 的位址表示方式限制。允許網段無法證明答案真偽、出口或連線健康。

以 `media` 的兩批設定，在 Web「分流試算」的「並行與備援情境」輸入以下兩行樣本，或用 CLI 離線核對。

```sh
printf 'IP=192.0.2.7,198.51.100.8 TIMEOUT\nIP=192.0.2.9\n' |
  kokorobox-dns explain POLICY.json play.video.example A --outcomes
```

啟用的群組顯示 `lookup.answer_allow_check=true`。首批混合回答有一筆超出範圍，`checks.outside=1`，判定 `next_batch`。假設備援回傳範例中的允許位址，則為 `eligible`。單筆 `--answer-ips` 也會顯示 `answer_sample.outside`。試算只提供筆數，不回顯輸入位址，不預測實際競速。

#### 按群組拒絕 CNAME 目標

**0.4.0 之後的開發版，預設關閉**。若特定解析器把查詢導向不希望使用的別名，可在「分流與代理 → 上游群組」展開該組，開啟「拒絕指定的群組 CNAME 目標」，每行填一個網域。例如在兩批上游的 `media` 群組加上以下欄位。

```json
"answer_deny_cnames": ["redirect.example", "tracker.example"]
```

- 清單限 1–64 筆，每筆至少兩段 ASCII 標籤，不加尾點或萬用字元。比對網域本身和子網域，忽略大小寫。拒絕重複值、空陣列及 `null`。省略欄位即可停用，Web 關閉並儲存會從草稿移除此欄位。
- MosDNS 在快取未命中或略過快取時，檢查每批選定回答的 Answer 區。任一 CNAME 目標命中（含中間目標），或違反回覆 IP 條件，即捨棄整份回答。非末批可改查下一批，末批仍命中則回 SERVFAIL。被拒絕的回答不寫入後端快取。並行上游只檢查該批選定的回答，無法指定同批另一份答案。計時門檻或同步待命可能已讓備援收到查詢。
- 不需開啟廣告過濾。若另設[全域 CNAME 過濾](#過濾上游-cname-目標)，它在選定最終答案後才檢查，含後端快取命中，封鎖時不再觸發備援。群組清單不重查快取命中，不影響 AGH 既有快取或其他群組。直接查詢目標名稱仍須另設分流或過濾規則。
- 在分流試算輸入假設的 CNAME 目標，或執行下列離線試算。假設快取未命中、首批選定回答通過其他檢查。範例中 `lookup.group_cname_suffixes` 為 2，`cname_sample.group_matched` 為 1。兩批時得到 `next_batch`，只剩一批時得到 `drop`。遭捨棄的樣本沒有全域 `matched`。未命中群組清單時，才試算全域清單。

```sh
printf 'cdn.example img.tracker.example end.example\n' |
  kokorobox-dns explain POLICY.json play.video.example A --cname-targets
```

批次驗收可填 `play.video.example A group:media group_cname=deny`。IP 與故障情境樣本不含別名資訊，無法據此判定目標是否命中。試算不查 DNS、不預測備援結果、實際出口或健康狀態。目標比對不驗證別名鏈、DNSSEC 或回答真偽，也不檢查 DNAME、HTTPS／SVCB 或其他區段。

#### 按群組拒絕回覆 IP

**0.4.0 之後的開發版，預設關閉**。例如境外群組不應回覆內網位址，但辦公室群組需要解析相同網段，可只在境外群組設定 `answer_deny_ips`。在「分流與代理 → 上游群組」展開該組，開啟「拒絕指定的群組回覆 IP」，每行填一個 IP 或 CIDR。關閉後儲存會移除這份清單。儲存只產生草稿，不會改變運行中的服務。

例如在前述 `media` 群組加入以下欄位，從允許的網段排除特定位址及子網。也可只填拒絕清單。

```json
"answer_allow_ips": ["192.0.2.0/24", "2001:db8::/32"],
"answer_deny_ips": ["192.0.2.7", "2001:db8:1::/48"]
```

- 省略 `answer_deny_ips` 即停用。啟用時限 1–64 筆 IPv4、IPv6 或 CIDR，拒絕空陣列、`null`、主機位元非零及映射位址。僅拒絕 IPv4 不會一併拒絕 IPv6。若兩個位址族都填入整段拒絕，該組的位址回答都會被捨棄。
- 全域 `resolution.deny_ips` 和本組拒絕清單任一命中，或超出本組允許範圍，均捨棄整份回答。只檢查選定回答的 Answer 區 A／AAAA，包括 CNAME 後的位址。無位址的回答仍依原回覆碼及空位址條件處理。未檢查 HTTPS／SVCB 提示、Authority、Additional 或 DNSSEC。
- 非末批可啟動備援，並行時不等待同批其他答案覆核。末批若仍違規，回 SERVFAIL，拒絕的回答不寫入 MosDNS 快取。此限制不處理其他群組、本地紀錄或 AGH 既有快取及重寫。IP 清單無法證明答案真偽或代理出口。
- 在「分流試算」輸入假設回覆 IP，或用 CLI 試算下面的兩批。第一批的混合回答有一筆命中本組拒絕清單，另一成員逾時，因而進入下一批。第二批符合 IP 條件。這些結果不代表實際回覆、延遲或競速順序。

```sh
printf 'IP=192.0.2.7,192.0.2.8 TIMEOUT\nIP=192.0.2.9\n' |
  kokorobox-dns explain POLICY.json play.video.example A --outcomes
```

啟用時 `lookup.answer_deny_check=true`。樣本的 `group_denied` 是本組拒絕命中筆數，`denied` 是全域拒絕命中筆數，`outside` 是本組允許範圍外的筆數。各欄獨立計數，不能直接相加。同一清單內的重疊網段不會讓同一筆回答重複計數。停用時省略對應欄位。

Web 批次試算與 `route-check` 可核對清單開關。下例假設使用上述兩份清單和前述優先規則。

```text
play.video.example A group:media 2 group_ips=both
private.video.example AAAA remote 1 group_ips=none
```

#### 按回覆碼啟動群組備援

**0.4.0 之後的開發版**。在 Web「分流與代理 → 上游群組」選擇至少有兩批的群組，開啟「自訂備援回覆碼」。試算草稿、檢查差異再儲存。這不會套用到運行中的服務。若調整並行數或刪除上游後只剩一批，請先關閉自訂開關，否則驗證會拒絕。

| 群組的 `retry_rcodes` | 非末批選中回覆後的行為 |
|---|---|
| 省略，或關閉自訂 | 維持原有 SERVFAIL、REFUSED 備援。 |
| `["SERVFAIL"]` | 只有 SERVFAIL 會因回覆碼啟動下一批。可用於需要保留上游 REFUSED 的群組。 |
| `["SERVFAIL", "REFUSED", "NXDOMAIN"]` | 在預設條件外，也會捨棄非末批的 NXDOMAIN，改查下一批。 |
| `[]` | 不依回覆碼換批。仍可因傳輸失敗、拒絕 IP 或時間門檻啟動備援。 |

陣列會**取代**預設條件。只接受表中的三種大寫代號，不可重複，順序不代表優先級。單批群組、`null`、數字及其他代號會被拒絕。NODATA 是 NOERROR 的一種回答，沒有獨立回覆碼。規則不改變末批的回覆碼處理，也不影響其他群組、一般雙上游、灰名單或計時回退。

例如在上方 `media` 群組內加入 `"retry_rcodes": ["SERVFAIL", "NXDOMAIN"]`。可在 Web「分流試算」的「並行與備援情境」輸入相同的兩行樣本，或在本機執行：

```sh
printf 'NXDOMAIN SERVFAIL\nREFUSED\n' | kokorobox-dns explain POLICY.json play.video.example A --outcomes
```

若此名稱由範例群組處理，試算在 `lookup.retry_rcodes` 列出非末批的規則。在這組假設下首批選中 NXDOMAIN，動作為 `next_batch`。末批 REFUSED 可以保留。若首批改成 `NXDOMAIN IP=192.0.2.1`，沒有完成順序就不能確定哪個答案先被選中。實際門檻可能先到，試算無法證明下一批是否收到查詢或哪一批勝出。

**何時要保留 NXDOMAIN**　不存在的名稱和上游過濾都可能得到 NXDOMAIN。換批會把查詢名稱交給其他解析器，可能改變封鎖結果。只在各批均可接收這些查詢時啟用。已捨棄的答案不會在備援故障時取回。同批並行先依 MosDNS 的 forward 行為選出答案，這個選項不會等待同批其他成員覆核。快取命中時不重新轉送。回覆碼和競速都不能證明是否遭到 DNS 污染。

[真實核心回環案例](../tests/trusted.py) 以合成資料檢查經 SOCKS5 的 DoH 主批和 DoT 備援、快取命中、末批 AAAA 的 NXDOMAIN、無回覆碼條件時的拒絕 IP 與傳輸故障，以及直接並行兩個 DoH 上游的備援。未使用正式策略或公網解析器。

#### 空位址備援

**0.4.0 之後的開發版，預設關閉**。當特定解析器經常漏回 A 或 AAAA 時，可在「分流與代理 → 上游群組」為至少有兩批上游的群組開啟「空位址備援」。也可在上例的 `media` 物件加上 `"retry_empty_address": true`。只接受布林值，省略或設為 `false` 時沿用原本的編譯結果。儲存草稿不會重載 DNS。

- MosDNS v5.3.4 先從同批選出回覆。若是[選定的 A 或 AAAA 查詢](#分開設定-a-與-aaaa-空位址備援)、回覆碼為 NOERROR，而且 Answer 區沒有與問題類型及類別相同的記錄，便捨棄該回覆，交由下一批處理。末批不再套用此條件，仍受全域 IP、群組回覆 IP 和 CNAME 過濾限制。備援失敗時不恢復已捨棄的答案。
- 此判斷涵蓋 NODATA、沒有 SOA 的空回答和只帶 CNAME 的位址回覆。`has_wanted_ans` 不驗證記錄擁有者或別名鏈。已有所求位址時，即使同時含 CNAME，也不因這個開關換批。最終的 CNAME 目標封鎖和本機過濾所產生的空回答不會觸發這項備援。
- 條件獨立於 `retry_rcodes`，後者設為 `[]` 仍可使用空位址備援。其他查詢類型及 NXDOMAIN 不因這個開關換批。原有時間門檻、傳輸錯誤和 IP 拒絕仍適用。快取命中不重新選批。
- **只在所有批次都適合接收查詢時啟用。** 合法缺少某一族位址和上游主動封鎖都可能得到空回答。重試可能繞過該上游的過濾、增加查詢量或洩露名稱，不能藉此判定污染。

以 `media` 群組的兩批配置，將下列樣本輸入 Web「並行與備援情境」，或在 CLI 執行：

```sh
printf 'NODATA SERVFAIL\nNODATA\n' | kokorobox-dns explain POLICY.json play.video.example AAAA --outcomes
```

多批群組的 `lookup.retry_empty_address` 表示群組設定。上述情境中，開啟後首批 NODATA 觸發 `next_batch`，末批保留 `negative_reply`。若改為 `NODATA IP=2001:db8::1`，同批完成順序未知，不能預測誰先回覆。實際門檻可能讓後續批次提前啟動。試算不發 DNS 查詢，也不驗證出口或健康狀態。

#### 分開設定 A 與 AAAA 空位址備援

**0.4.0 之後的開發版**。例如第一批上游偶爾漏回 IPv4，但對沒有 IPv6 的網站回覆空答案符合預期。可在「分流與代理 → 上游群組」開啟「空位址備援」，將「空位址備援類型」設為 A。AAAA 空回答便不會單獨觸發備援。若只要補查 IPv6，選 AAAA。儲存只更新草稿。

將下列欄位併入[具名上游群組](#具名上游群組)範例的 `media` 物件。群組依 `concurrent` 分批後須有至少兩批。

```json
{
  "retry_empty_address": true,
  "retry_address_type": "A"
}
```

- `retry_empty_address` 預設關閉。開啟後省略 `retry_address_type` 會沿用 A 與 AAAA 同時啟用的舊行為。Web 選「A + AAAA」或關閉開關再儲存，會從草稿移除限定欄位。若手動填寫，僅接受大寫 `"A"` 或 `"AAAA"`，拒絕 `null`、陣列、`"both"` 或未開啟開關便限定類型的設定。舊版不認得新欄位，回退請保留原策略。
- 只檢查非末批選定的 NOERROR 回覆。只有 CNAME 而缺少所求位址也符合條件。它不抑制另一種查詢，也不改變 NXDOMAIN 或[其他記錄類型的備援](#按類型備援)。若要完全停止轉送 AAAA，請另見[按網域控制 AAAA](#按網域控制-aaaa)。
- **未選定的類型仍可能送往第二批。** 同步待命、時間門檻、傳輸錯誤、回覆碼與 IP 或 CNAME 拒絕各自生效。請確認備援端點均可接收查詢。快取命中、AGH 攔截或本地回答則可能完全不進入群組。
- `explain` 對多批群組提供 `lookup.retry_address_types`，有效值為 `[]`、`["A"]`、`["AAAA"]`、`["A","AAAA"]`。原有的 `lookup.retry_empty_address` 只顯示總開關。單看總開關不能判定本次是否觸發。CLI 和 Web 的 `nodata_retry=` 按本次查詢類型驗收。下列第三行命中先前的例外規則。

```text
play.video.example A group:media 2 nodata_retry=on
play.video.example AAAA group:media 2 nodata_retry=off
private.video.example A remote 1 nodata_retry=none
```

在「並行與備援情境」首行填 `NODATA NODATA`、第二行填 `NODATA`。對上述群組，A 的首批應轉往下一批，AAAA 的首批保留負面回答，兩者末批都保留空答案。試算不發送封包，不預測競速結果或真實網路狀況。[隔離測試](../tests/agh.py)使用無外網的 MosDNS 與 AGH，從兩個合成加密上游的查詢紀錄核對按需備援行為。

#### 按類型備援

**0.4.0 之後的開發版，預設關閉。** 如果首批解析器經常漏回 HTTPS 記錄，可在 Web「分流與代理 → 上游群組 → 按類型備援」勾選 HTTPS。先試算、預覽，再另存草稿。儲存不會更動運行中的服務。回退至 0.4.0 時請使用原策略。

- 在[具名上游群組](#具名上游群組)的 `media` 物件加上 `"retry_nodata_types": ["HTTPS", "SVCB"]`。至少需要兩批，按 `concurrent` 分批。可選 CNAME、MX、TXT、SRV、SVCB、HTTPS、CAA、NS、SOA，須大寫且不可重複。全不選時省略欄位，策略檔拒絕空陣列及 `null`。A 和 AAAA 仍由[空位址備援](#空位址備援)獨立控制。
- 在每個非末批，MosDNS 選出的回答必須是 NOERROR、查詢類型已勾選且 Answer 中缺少所求類型和類別，才會因這個條件捨棄回答。例如只回 CNAME 的 TXT 查詢可以換批，含 CNAME 及 TXT 時則不會。核心的 `has_wanted_ans` 不核對記錄擁有者、別名鏈或 SOA。末批保留空回答，仍執行既有過濾。備援失敗不會取回已捨棄的回答。
- NXDOMAIN、SERVFAIL 與 REFUSED 由 `retry_rcodes` 控制。上游傳輸失敗、回覆防護、時間門檻及同步待命仍獨立生效。同一批中較慢的成員不會因新條件重新參選。快取命中及本機直接回覆不觸發換批。
- **空回答可能合法，亦可能是上游的過濾結果。** 只在願意讓其他批次收到名稱時啟用。此條件無法判定污染，也不驗證記錄內容。

在 Web 分流試算或 CLI `route-check` 貼入以下三筆。多批群組的 `nodata_retry=on` 或 `off` 核對該次查詢是否啟用缺少所求類型時的備援，包含 A／AAAA 開關。單批群組及其他路徑用 `none`。也可在 `check-change DIR --routes` 核對兩個版本。

```text
play.video.example HTTPS group:media 2 nodata_retry=on
play.video.example TXT group:media 2 nodata_retry=off
private.video.example HTTPS remote 1 nodata_retry=none
```

```sh
printf 'NODATA SERVFAIL\nNODATA\n' | kokorobox-dns explain POLICY.json play.video.example HTTPS --outcomes
```

`lookup.retry_nodata_types` 列出額外類型，未啟用時為空陣列。上述首批樣本會觸發 `next_batch`，末批保留 `negative_reply`。若首批改成 `NODATA NXDOMAIN`，預設保留 NXDOMAIN，完成順序影響結果。試算假設快取未命中，不預測競速、實際出口或長期健康。

### 計時回退

使用 `"default":"fallback"` 讓未分類名稱走雙路回退，或只在指定規則使用回退。以下片段保留境外預設路徑。兩種 IP 判斷路徑都需要 `resolution.local_ips`。

```json
{
  "default": "remote",
  "ordered_rules": ["remote full:private.example", "gray keyword:cdn", "fallback domain:example"],
  "resolution": {
    "local_ips": ["192.0.2.0/24", "2001:db8::/48"],
    "fallback_threshold_ms": 250,
    "fallback_always_standby": false,
    "fallback_require_all": true
  }
}
```

[核心的 fallback 外掛](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/sequence/fallback/fallback.go#L108-L165) 以本地為主路徑，境外為備援。所有 fallback 規則共用下列設定，Web 可在「分流與代理」展開「計時回退設定」。

| `resolution` 欄位 | 預設 | 效果 |
|---|---|---|
| `fallback_threshold_ms` | 500 | 1–5000 毫秒。門檻決定何時可以採用或啟動備援，不保證總回應時間。 |
| `fallback_always_standby` | true | 預設兩組上游都收到名稱。改為 false 後，本地失敗、回覆被捨棄或超過門檻時才啟動境外查詢。 |
| `fallback_require_all` | false | 預設任一本地 IP 命中即可接受整組答案。改為 true 後，Answer 中的 A／AAAA 必須至少有一筆且全部屬於本地清單。 |

命中 `remote_ips` 或 `deny_ips` 仍會捨棄本地答案。沒有位址的回答也會觸發回退。最終答案仍受 `deny_ips` 限制。需保密的名稱請在更寬的規則前指定 remote。gray 和 fallback 各有獨立快取。舊策略未指定新欄位時沿用原回退語意。同時使用 fallback 和灰名單或 `remote_ips` 時，因 IP 集合改在引用前建立，舊產生檔可能需要重新 render。請用新檔名並先 check。

原有簡單欄位中的本地、境外、灰名單、私有區及保留後綴之間不允許重複或父子重疊。例如已有 `cn` 時，不能再加入 `example.cn`。未指定進階欄位的策略沿用原行為。

### 運行狀態與啟動策略

開發版 `run` 在 Web「運行狀態 → 服務與策略」顯示受管 MosDNS 的 PID、已運行秒數、回環埠、快取持久化開關、預設路徑與規則數。進入頁面或按「重新讀取」更新。獨立 `web` 與 Python 編輯器沒有受管核心。`--no-web` 不建立管理工作階段。

```sh
session=runtime/policy.web/session.json
kokorobox-dns status "$session"
kokorobox-dns status "$session" www.example.org AAAA
```

同一使用者以私有 session 檔連到管理頁，取得 JSON。請保密該檔，勿傳送金鑰。第二個命令與 Web「試算運行中策略」都使用啟動時通過核對的策略，包含 `--proxy` 覆寫，無須重讀原檔。「試算」仍讀取目前表單，可對照兩個結果。兩者都不查 DNS。

`pending` 比較啟動與最後儲存的編譯設定 SHA-256，排除快取暫存路徑，不包含未儲存的編輯。儲存相同設定只增加版本。狀態來自監督程序，不會讀回核心內部狀態、驗證服務可用性或套用草稿。請用 `doctor` 另驗就緒。

### 跨工作階段復原草稿

在「運行狀態 → 變更與草稿 → 歷史草稿」列出同一私有工作目錄內的 `draft-*`。選擇後按「比較舊草稿」，核對與目前已儲存策略的差異及原始策略摘要。若表單有未儲存的策略變更，先儲存或捨棄。按「確認另存為新草稿」才會增加新目錄與版本。原始策略、舊草稿、啟動策略和運行中的 DNS 均不變。重開工具仍以命令指定的策略起始，不自動採用最新草稿。

```sh
dir=runtime/policy.web
kokorobox-dns drafts "$dir"
kokorobox-dns draft-check "$dir" "$ID"
kokorobox-dns draft-plan "$dir/session.json" "$ID"
# 使用剛才比較回傳的 revision 和 policy_sha256
kokorobox-dns draft-restore "$dir/session.json" "$ID" "$REVISION" "$POLICY_SHA256"
```

- 前兩個命令可離線使用。`drafts` 只列目錄，時間來自目錄修改時間。ID 是完整目錄名稱，不能傳入路徑。`draft-check` 重新讀取策略、核對 TLS 檔案條件、編譯並逐位元組比對核心設定。只接受目前版本可重現的檔案配對。這是內部一致性檢查，無法驗證檔案來源。
- 後兩個命令使用同一個 Rust `web` 或 `run` 工作階段。僅接受最近一次比較的草稿、策略摘要和目前版本號。重新啟動、改選其他草稿比較或儲存後請重新比較。CLI 看不到其他瀏覽器未儲存的表單。兩套 Web 編輯器可讀取彼此建立的草稿，舊 Python 編輯器需搭配新版 CLI。
- 歷史草稿若有管理埠衝突、變更了 TLS 憑證或私鑰路徑，或配對缺失、無法重編譯，一律拒絕復原。復原整份策略包含上游與代理設定，請先檢查差異。它不復原憑證內容、執行參數、快取或清單版本檔。

### 準備候選與回退檔

開發版 `run` 的「運行狀態 → 變更與草稿」提供「比較已儲存的變更」和「另存候選與回退檔」。先儲存並檢查草稿，再比較啟動策略與最後儲存的版本。未儲存的表單不參與比較。CLI 可使用同一個私有工作階段。

```sh
session=runtime/policy.web/session.json
kokorobox-dns plan "$session"
# 假設上一步回傳 revision 3，確認該版本的差異後再執行
kokorobox-dns prepare "$session" 3
```

- `plan` 唯讀列出差異欄位、清單變動筆數及摘要。清單內容相同但順序改變會顯示新增與移除均為零。編譯結果相同時 `pending` 為 false，不會產生變更目錄。
- `prepare` 拒絕過時版本，重新編譯記憶體中的兩份策略，核對啟動與已儲存的設定摘要。成功才在工作階段目錄新增 `change-*/`。其中 `candidate/` 是最後儲存的草稿，`rollback/` 是實例啟動時的有效策略，含啟動時的代理覆寫。兩份各有 `policy.json` 和 `mosdns.json`。不從舊草稿重新讀取，不更改版本或原檔。
- `manifest.json` 包含版本及各檔原始位元組的 SHA-256。摘要用於比對，無法驗證來源。請保護整個目錄，檔案可能含內部網域、代理位址和憑證路徑。沒有複製金鑰、憑證、核心、快取或服務參數。
- 匯出前會重讀兩組檔案核對。若為同一埠，只能在隔離環境依序驗收。準備動作不啟動、重載、套用或切換服務。尚無自動回退，憑證、上游或代理改變也不會隨設定回復。

### 核對變更目錄

即使原本的 `run` 已結束，仍可用當時的工具離線重驗。下列路徑請換成 `prepare` 回傳的目錄。

```sh
kokorobox-dns check-change runtime/policy.web/change-EXAMPLE
kokorobox-dns check-change runtime/policy.web/change-EXAMPLE www.example.org AAAA
```

工具檢查兩份策略與兩份核心設定的原始檔 SHA-256，重新編譯並逐位元組比對設定，也會檢查引用的 TLS 檔案是否符合檔案條件。缺檔、檔案為符號連結、摘要不符或重新編譯結果不符都會失敗。僅用於自己的可信變更目錄，若有人連同清單一起替換檔案，內部一致不能證明真偽。

加上名稱與記錄類型時，JSON 的 `candidate.prediction` 與 `rollback.prediction` 分別列出同一查詢的預測路徑。不透過網路查詢，不確認實際回覆或快取狀態，也不會切換服務。Web 匯出採用相同的重讀驗證，沒有提供任意路徑讀取功能。

要一次核對兩份設定，使用 `check-change DIR --routes`。沿用[批次驗收分流](#批次驗收分流)的上限與語法。沒有箭頭的項目同時約束兩份策略。有意變更時，以 `=>` 分隔回退版本（左）與候選版本（右）的預期。兩側可以分別指定規則項次、上游方式及協定。例如 `site.test A remote via=socks5 transport=dot => local 1 via=direct transport=doh`。以下為合成情境，假設候選新增一筆 Hosts 記錄。

```sh
kokorobox-dns check-change runtime/policy.web/change-EXAMPLE --routes <<'CASES'
localhost A loopback -
extra.home.arpa A refused - => static -
CASES
```

`verified` 表示檔案配對檢查通過。另看 `routes_passed` 確認兩側預期都通過。任何一側不符時退出碼非零，`rollback.routes` 與 `candidate.routes` 分別指出失敗行。樣本格式錯誤或任一份檔案驗證失敗時不輸出部分結果。這個 CLI 操作不需要運行管理服務，也不改變檔案或埠。

### 實際 DNS 查詢

在開發版 `run` 的「運行狀態 → 實際查詢」輸入名稱、類型和傳輸協定，按「送出查詢」才送出一筆實際 DNS 請求。只送到啟動策略的 127.0.0.1 UDP 或 TCP 埠，略過 AGH。這可能聯絡上游、改變快取並留下查詢日誌。若只想檢查規則，請用試算。CLI 同樣使用私有管理工作階段。

```sh
kokorobox-dns query runtime/policy.web/session.json localhost A udp
kokorobox-dns query runtime/policy.web/session.json localhost AAAA tcp
```

支援 A、AAAA、CNAME 和反向名稱 PTR。開發版可[直接輸入 IP 查 PTR](#手動-ptr-與位址反查)，另支援 TXT、MX、SRV、[NS 與 SOA](#查詢-ns-與-soa-記錄)、[CAA](#查詢-caa-記錄與快取隔離)、[HTTPS 與 SVCB](#查詢-https-與-svcb-記錄)。SRV 顯示優先值、權重、連接埠及目標名稱。TXT 保留每段的雙引號邊界，非可列印位元組以反斜線和三位十進位數表示。MX 顯示優先值和郵件主機名。輸出 RCODE、回答數、最多 64 筆回答的名稱與 TTL、回環交換時間（JSON 為微秒）；其他 RR 僅列類型及 TTL。收到 SERVFAIL 或 NXDOMAIN 仍會輸出 JSON，判斷時要讀 `status` 與 `rcode`。空 NOERROR 含權威 SOA 時標為 NODATA，`soa_ttl` 取 SOA TTL 與 MINIMUM 較小者。這個值無法保證核心實際保留多久。

不使用系統解析器或額外代理，無 EDNS，單次時限約兩秒。UDP 截斷時明示 TRUNCATED，請自行用 TCP 重查。傳輸失敗不改走其他路徑。查詢結果不能證明實際勝出的上游、代理出口、快取命中或 DNSSEC 驗證。

#### 查詢 NS 與 SOA 記錄

**0.4.0 之後的開發版**。要對照名稱伺服器或檢查區域更新，可在受管實例的「運行狀態 → 實際查詢」選 NS（2）或 SOA（6），填入區域名稱，手動選 UDP 或 TCP。以下命令各送出一次查詢，請使用受控測試名稱。

```sh
kokorobox-dns query "$session" split.test NS udp
kokorobox-dns query "$session" split.test SOA tcp
```

- NS 顯示 Answer 中的名稱伺服器。SOA 的 `value` 依序為主伺服器、管理信箱的 DNS 名稱、無號序號、REFRESH、RETRY、EXPIRE 和 MINIMUM。最後四項以秒計，記錄本身的 TTL 另列。信箱標籤內的點以 `\046` 顯示。分享實際回答前請遮蔽內部名稱與信箱。
- 例如 `ns.split.test. hostmaster.split.test. 2026010101 3600 600 86400 0` 的序號是 2026010101。MINIMUM 為 0 不代表 SOA 記錄本身的 TTL 為 0。查到序號無法證明所有伺服器已同步。
- 完整的空答案若為 NODATA 或 NXDOMAIN 且 Authority 有一筆 IN SOA，會加上 `negative_soa`，只列 `ttl` 與 `minimum`。既有 `soa_ttl` 是兩者較小值。缺少 SOA 時不補 0，重複或格式錯誤會拒絕解析。截斷時請自行改用 TCP。Authority 裡的 SOA 不算 SOA 查詢的正面答案。
- 可把這兩個數值用於[負回覆的 SOA 驗收](#負回覆的-soa-驗收)，請遵守樣本的數值範圍。查詢輸出與比對樣本格式不同。觀測值無法推算 MosDNS 或 AGH 實際快取多久。
- 查詢只送往受管回環入口。工具不追查父區委派、不連向回覆中列出的主機，也不讀取整個區域。沒有查到 Answer 不代表沒有委派。可另行編輯[本地 NS](#本地-ns-記錄) 和 [SOA 記錄](#本地-soa-記錄)。未提供權威區域託管或 DNSSEC 驗證。

**按類型分流與略過快取**　將以下範例合併至 `examples/policy.json` 的副本。NS 沿用本地上游並可快取，SOA 走境外且每次略過後端快取。前置 AGH 仍可獨立快取。若想在多批群組補查缺少的類型，可另設 `"retry_nodata_types": ["NS", "SOA"]`。這可能增加查詢或改變過濾結果。

```json
{
  "ordered_rules": ["local qtype:NS domain:split.test", "remote qtype:SOA domain:split.test"],
  "resolution": {"cache_entries": 128, "cache_bypass_rules": ["SOA split.test"]},
  "filter": {"enabled": true, "response": "nodata", "rules": ["||blocked.split.test^$dnstype=NS|SOA"]}
}
```

以下案例可貼入兩套 Web 編輯器或 CLI `route-check` 離線驗收。試算不查詢 DNS，也不會套用草稿。實際查詢限受管服務。

```text
split.test NS local 1 cache=eligible
split.test SOA remote 2 cache=bypass cache_rule=matched
split.test A remote - cache=eligible
blocked.split.test NS blocked via=none
blocked.split.test SOA blocked via=none
```

#### 查詢 CAA 記錄與快取隔離

**0.4.0 之後的開發版**。可在「運行狀態 → 實際查詢」選 CAA（257），檢查指定名稱回覆中的憑證授權記錄。例如 `0 issue "ca.test"` 依序顯示旗標、標籤及引號內的值。保留未知標籤、空值和旗標，控制位元組以反斜線和三位十進位數表示。遇到標籤為空、含非英數字或長度不足，查詢工具拒絕解析。截斷或未見 CAA 記錄不能推斷誰能簽發憑證。工具不自動查上層網域、追蹤別名、開啟回報網址或驗證 DNSSEC。

- 「優先規則」可用 `remote qtype:CAA full:split.test`，保留其他記錄原路徑。「廣告過濾」支援 `||blocked.test^$dnstype=CAA` 與例外。啟用過濾時仍先於優先規則。若僅想對 CAA 回空答案，使用 `nodata qtype:CAA full:blocked.test`，避免讓 NXDOMAIN 影響同名的其他記錄。
- 以下第一行離線試算，後兩行會向指定受管實例各發送一次手動查詢。請使用受控測試名稱。Python 獨立編輯器支援草稿與試算，實際查詢限受管服務。

```sh
kokorobox-dns explain POLICY.json split.test CAA
kokorobox-dns query "$session" split.test CAA udp
kokorobox-dns query "$session" split.test CAA tcp
```

**快取行為變更**　固定版 [MosDNS v5.3.4 的快取鍵](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/executable/cache/utils.go) 未保留完整的 16 位元查詢類型。為隔離同名的不同記錄，所有路徑只允許編號 1–255 進入後端快取。CAA 及其他高編號類型略過讀寫與快取寫入 TTL 上限，仍套用回覆 TTL 上限，可能增加上游查詢量。AGH 和客戶端仍可自行快取。

啟用快取的路徑會在試算中顯示 `lookup.cache_bypass_high_type=true`，與其他略過條件重疊時只記一次略過。未啟用快取則為 `cache=off`，未轉送為 `cache=none`。例如已開啟兩條路徑的快取、預設本地，且只有上述 CAA 轉送規則時，可用以下批次驗收。

```text
split.test CAA remote 1 cache=bypass cache_ttl=off
split.test A local - cache=eligible
```

**升級注意**　可沿用原策略檔。有啟用快取時，舊版產生的核心設定與新編譯結果不同。請用新版 `render` 產生新檔，再用 `check` 核對，保留舊版與原配對供回退。產生設定摘要改變後舊快照不會重用。試算與儲存草稿不會套用到運行中的實例。

#### 查詢 HTTPS 與 SVCB 記錄

**0.4.0 之後的開發版**。若要確認[優先規則直接回覆](#優先規則直接回覆)有沒有保留同名的其他類型，可先用 `status` 離線試算啟動策略。再於受管測試實例的「運行狀態 → 實際查詢」手動選 HTTPS（65）或 SVCB（64），或使用下列命令。請換成受控測試名稱。後兩行會發送 DNS 查詢。

```sh
session=runtime/policy.web/session.json
kokorobox-dns status "$session" service.test HTTPS
kokorobox-dns query "$session" service.test HTTPS udp
kokorobox-dns query "$session" service.test SVCB tcp
```

HTTPS 在此表示記錄類型。查詢仍使用所選的 UDP 或 TCP，實際上游由分流策略決定。CLI 和 Web 僅查詢受管 MosDNS，前置 AGH 的改寫或快取可能讓客戶端看到不同結果。獨立編輯器無受管實例，不能發送實際查詢。

- 回答沿用 JSON 的 `answers[].value`。例如 `0 api.test.` 表示別名模式，只列目標，不追查別名。正優先值為服務模式，例如 `1 . alpn=h2,h3 port=443 ipv4hint=192.0.2.5 ipv6hint=2001:db8::5`。服務模式的 `.` 表示記錄擁有者本身。
- `mandatory` 列必要參數的編號。ALPN 內的分隔符與不可列印位元組以反斜線和三位十進位數顯示。ECH 及其他未解碼參數只列長度，例如 `ech=128B`、`key7=12B`。這是診斷摘要，無法還原原始記錄，也未確認客戶端支援必要參數。
- 若完整回覆是 NOERROR，但沒有要求的記錄，Web 會提示缺少該類型。只剩 CNAME 也可能發生此情況。沒有 SOA 時不推斷負快取期限。截斷、顯示上限或錯誤回覆均不據此判定缺少記錄。
- 參數鍵重複或亂序、目標壓縮、服務模式的必要參數缺失或位址提示長度異常會回報無效。服務提示不等於 A／AAAA 回答。工具不連接目標，也不驗證 HTTPS、QUIC、ECH、實際代理出口或服務可用性。

### 雙棧回覆診斷

在 `run` 的「運行狀態 → 實際查詢」填入名稱，按「比較 A／AAAA（UDP、TCP 共四次查詢）」。也可在受管測試實例執行下列命令。

```sh
kokorobox-dns diagnose runtime/policy.web/session.json localhost
```

操作只使用啟動時的回環 DNS 埠。依序各查一次 A UDP、A TCP、AAAA UDP、AAAA TCP，每次約兩秒上限，單次失敗仍繼續。它不讀取系統 DNS、不接受自訂目的地，也不使用草稿埠。僅在明確要求時送出，鎖定管理頁會清空結果，不會撤銷已送出的診斷。非本地名稱可能送到上游並寫入快取或查詢日誌。命令列參數也可能留在歷史紀錄。

JSON 的 `families` 分開列出 A 和 AAAA 的 `udp`、`tcp` 與 `comparison`。回報狀態、回環時間、位址記錄筆數、位址最短 TTL 及可用的 SOA 負 TTL，省略名稱及答案位址。無回覆或傳輸失敗標示 `UNAVAILABLE`，封包解析失敗標示 `INVALID`。CLI 退出碼 0 只表示取得診斷報告。

- `same` 表示兩種傳輸的狀態及支援的答案相符，可能同為空答案、NXDOMAIN 或 REFUSED。AAAA 停止轉送時應核對位址筆數與狀態。
- `different` 表示狀態或答案有差異。比較包含記錄擁有者、CNAME 目標、位址及重複筆數，忽略順序、名稱大小寫及 TTL 差異。
- `inconclusive` 表示資料不足，例如傳輸或解析失敗、截斷、超過 64 筆、含其他類型或兩側同為 SERVFAIL。

比較限於上述欄位。兩次查詢可能共用快取，無法據此推定真實出口、答案正確性或污染。若要核對特定位址請使用單筆 `query`。若只需試算請用 `explain`。

### 多輪診斷驗收

[離線工具](../tools/diagnose_series.py) 只讀兩個本機 JSON 檔，使用 Python 3.10+。它不發送查詢、不排程，也不讀取執行中的策略。第一份檔案是獨立的預期。例如下列設定要求 20 輪，逐組驗收尖峰及 P95。

```json
{"rounds":20,"queries":{"q1":{"A":"address","AAAA":"nodata"}},"max_us":500000,"max_p95_us":250000}
```

第二份檔案是陣列。每筆填入 `query_id`（如 `q1`）、`round`（從 1 開始的整數）及 `report`（完整的 `diagnose` JSON 物件）。同一代號只用於同一查詢名稱、實例和測試條件。報告沒有查詢名稱或時間，工具無法核實採樣者的標記、間隔及重播。不要填入真實名稱、金鑰或個資。每檔最多 16 MiB，輪數乘查詢數乘兩種查詢類型最多 100,000。

```sh
python3 -B tools/diagnose_series.py plan.json samples.json
python3 -B tests/diagnose_series.py -v
```

- 按代號、A／AAAA、UDP／TCP 分組，依數字輪次處理。拒絕重複輪次、計畫外樣本、混用埠或重複類型。漏輪、漏類型或漏協定記為 `missing`。
- `address` 要求 NOERROR 且有對應位址，`empty` 要求 NOERROR 且沒有答案及 SOA，`nodata` 要求 NODATA 和 SOA，`nxdomain` 要求 NXDOMAIN。兩端需符合預期且 `comparison` 為 `same`。若宣稱一致但答案或位址筆數矛盾則拒絕輸入，TTL 可以不同。無法確認一致的另一端記為 `unconfirmed`。失敗、截斷、不完整、未量測均不進入耗時統計。有效回覆明列的整數 0 微秒可計入，詳見[查詢耗時驗收](#查詢耗時驗收)。
- `peak_us` 是組內最大有效耗時，沒有樣本時為 `null`。`p95_us` 取由小到大第 ⌈0.95 × 有效筆數⌉ 筆，少於 20 筆時這個排名只會得到最大值，因此回報 `null`。選填的 `max_us` 及 `max_p95_us` 允許等於上限。要求 P95 但樣本不足會回報 `insufficient_p95`。
- 退出碼 0 表示全數符合指定條件，1 表示缺測、異常或超限，2 表示輸入無效。即使尚可統計部分耗時，缺測或錯誤仍阻止通過。只輸出去識別代號、分組及統計，不證明實際出口、答案真偽或長期健康。

#### 連續異常與復原

每組的 `recovery` 依輪次 1 到 `rounds` 判斷。預設須在最後一次異常之後連續符合預期至少兩輪。可在計畫頂層填 `"recovery_rounds": 3` 等整數，範圍為 2 到總輪數。只計算輪次，不推算中斷或復原秒數。

- 明確失敗（如 SERVFAIL、UNAVAILABLE、INVALID、截斷）、答案類別不符或單筆超過 `max_us` 算一次異常。`last_breach_round` 和 `longest_breach_run` 記錄最後異常輪次及最長連續異常次數。P95 是整組統計，獨立驗收。
- 缺輪、未計時、不完整或無法確認一致的回覆會中斷連續計數，記入 `last_gap_round`。`trailing_ok` 是從末輪回算的連續合格次數。
- 全程合格為 `no_breach`。只有資料缺口而無明確異常，或末輪缺證，為 `unknown`。末輪異常為 `failing`。已觀察異常、但末段合格輪數不足為 `insufficient`。
- 只有先觀察到異常且末段連續合格達標，才標為 `confirmed`。`confirmed_at_round` 是末段首次湊足所需證據的輪次，其餘狀態為 `null`。例如第 2 輪失敗、第 3 輪合格、第 4 輪缺測，則第 5、6 輪都合格才能按預設於第 6 輪確認。若末輪又失敗，先前的確認不再有效。即使確認復原，含異常的整組仍然不通過。

#### 在 Web 檢閱離線診斷報告

先用既有的合成或去識別樣本產生報告，保留命令退出碼。退出碼 1 產生的報告也能開啟，退出碼 2 的錯誤訊息無法匯入。

```sh
python3 -B tools/diagnose_series.py plan.json samples.json > report.json
```

1. 在「運行狀態 → 離線診斷」按「選取報告」，選擇上述工具直接輸出的 UTF-8 JSON，最多 4 MiB。原始樣本、計畫及單次 `diagnose` 輸出不適用。兩套管理頁共用此功能，瀏覽器不需執行 Python。
2. 先看整份報告的未通過及 P95 樣本不足組數，再選擇操作者提供的查詢代號。每個代號應有 A、AAAA 各兩種傳輸。可在分頁列用方向鍵或 Home、End 切換，並用鍵盤操作選檔、代號選單和清除按鈕。
3. 分組列出有效筆數、尖峰、P95、異常原因與復原紀錄。有效的 0 微秒會照實顯示。未測量不顯示耗時，樣本少於 20 筆仍標明 P95 不足。復原不會取消先前的未通過結果。
4. 「清除報告」、重選檔案、鎖定或離開頁面會清空檢視。重選後即使取消、讀取失敗或舊讀取稍後完成，也不會恢復舊資料。原檔與草稿都保持不變。

檢視器只在本機記憶體解析所選報告，不上傳、不保存至瀏覽器儲存空間、不採樣或排程，也不改變服務狀態。它檢查格式、重複鍵、組合、筆數、耗時與復原欄位的一致性。報告沒有原始樣本、策略或完整門檻，無法重算驗收、確認代號對應的查詢名稱、來源、順序、採樣間隔或實際出口。即使欄位一致也可能是合成或經修改的資料，不能據此判定正式服務健康。

### 試算草稿分流

在 Web「分流與代理 → 分流試算」，填入名稱、選擇記錄類型後按「試算」。使用目前整份表單，包含尚未儲存的優先規則、Hosts、過濾、上游和代理變更。試算不增加草稿版本，也不送出 DNS 查詢。修改表單後請重新試算。

在草稿試算結果按「定位生效規則」會打開優先規則清單、清除規則搜尋條件並聚焦對應項次。可分別查看後續符合和未套用標記，這些項目未參與本次決策。批次驗收只提供失敗案例實際命中的規則，同一項次只列一次。定位按非空行計數，保留原文空行與未儲存編輯，不會套用變更。運行中策略與草稿可能不同，因此運行中結果不提供定位。

編輯、重排、移除規則或修改試算輸入後，舊定位會清除或要求重新試算。等待回覆時修改表單也會使舊結果失效。

以上方範例測試 `private.example`、`cdn.example`、`video.example` 的 A 記錄，依序預期命中第 1、2、3 條規則。若同時出現靜態或過濾規則，請先確認這些較早命中的條件。計時回退會顯示門檻及混合答案條件。上游列出可能使用的傳輸和觸發條件，無法據此判定實際出口、延遲或快取命中。

內建管理頁在記憶體執行。舊 Python 編輯器需要搭配支援該策略的 CLI，會暫存候選策略，透過命令列呼叫 `explain` 後清理。查詢名稱可能短暫出現在本機程序參數中。

### 離線解釋查詢策略

```sh
bin=./target/debug/kokorobox-dns
"$bin" explain examples/advanced.json cdn.gray.example AAAA
"$bin" explain examples/advanced.json files.home.arpa A
"$bin" explain examples/advanced.json 5.2.0.192.in-addr.arpa PTR
"$bin" explain examples/advanced.json remote.example HTTPS --proxy off
```

[explain](../src/explain.rs) 先編譯策略，依產生的 dispatch 順序預測單筆 IN 查詢。名稱沿用策略的 ASCII 規則，可帶一個尾點。查詢類型接受 A、AAAA、PTR、CNAME、MX、TXT、SRV、SVCB、HTTPS、CAA、NS、SOA 或 1–65535 的十進位編號。

- JSON 固定標示 `mode: offline`。`route` 和 `reason` 分別指出處理路徑及原因，另列 `redirected`、`filter_exception` 和明確拒絕時的 `rcode`。靜態路徑不保證該記錄類型有答案。
- CLI 和 Web 的試算在進入優先規則後才產生 `ordered_trace`。如果有匹配或標記提示，`matches` 依順序列出符合條件的規則編號與類型，只有第一條決定結果。`rule` 是從 1 起算的 `ordered_rules` 項次，包含 `nxdomain qtype:65`。轉址後以目標比對。提早命中過濾或本地答案時不掃描後續優先規則。
- `tagged` 只指出哪些 `full:` 或 `domain:` 項目在假設移除第一個 `:@` 起的標記後才會符合，方便複核清單意圖。預測與核心仍使用完整規則，絕不改寫正規式。`matches` 和 `tagged` 各列前 8 項，總數見 `match_count` 和 `tagged_count`。這是單筆樣本分析，不代表規則對所有查詢都被遮蔽。
- 計時回退的 `lookup.fallback` 包含 `threshold_ms`、`always_standby` 和 `primary_match`。境外備援的 `when` 為 `always_standby` 或 `primary_failed_or_threshold`。
- 需轉送時，`lookup` 列出快取資格、DDNS TTL 上限、拒絕 IP 檢查及可能上游的協定和代理方式。灰名單 A／AAAA 的第二條 `local_answer_rejected` 表示本地回覆未通過接受條件才重查，本地連線失敗仍會失敗。其他灰名單類型直接使用境外路徑。
- 不查 DNS、不讀取 TLS 檔案、不測試連線或快取，也看不到 AGH 前端。請另以 `check` 檢查策略和設定。預測結果不能當成遷移樣本中的實測 `route`。輸出省略查詢名稱、上游及代理位址，但命令列參數可能出現在 shell 歷史或程序清單。

### 離線試算回覆 IP

開發版可在「分流與代理 → 分流試算」填寫「首批回覆 IP」，然後按「試算」核對未儲存的策略。受管實例也可按「試算運行中策略」核對啟動版本。留白沿用原本的路徑預測。此欄只在手動試算時送到本機管理端，不加入策略、草稿或批次驗收。鎖定時會清空。

CLI 在原有單筆指令後加上 `--answer-ips`，從標準輸入讀取樣本。例如以下指令只使用[範例策略](../examples/advanced.json)與文件用位址，無需啟動服務。

```sh
printf '%s\n' '192.0.2.1 192.0.2.128' |
  ./target/debug/kokorobox-dns explain examples/advanced.json cdn.gray.example A --answer-ips
```

兩筆都在本地網段，其中一筆也符合偏好境外清單。輸出的 `answer_sample` 為 `{"count":2,"decision":"remote_backup","denied":0,"local":2,"prefer_remote":1,"require":"all"}`。數字表示命中的回答筆數。每個位置在同一份清單至多計一次，跨清單可同時命中。未參與判斷的清單省略欄位，零表示已核對但沒有命中。

| `decision` | 對首批樣本的判斷 |
|---|---|
| `eligible` | 符合這條路徑的 IP 條件。灰名單要求全部命中本地清單，計時回退依 `require` 要求任一或全部命中。 |
| `remote_backup` | 灰名單或計時回退的本地回答未達條件，或有位址命中 `remote_ips` 或 `deny_ips`。境外備援能否回覆仍未知。 |
| `next_batch` | 具名群組首批回答命中拒絕清單或超出群組允許範圍，仍有下一批可用。 |
| `drop` | 回答命中拒絕清單或超出群組允許範圍，該路徑沒有後續批次。 |
| `unchecked` | 這條轉送路徑沒有啟用回覆 IP 檢查。 |
| `not_forwarded` | 本機處理或阻擋，樣本不適用。 |

- 限 1–32 個 IPv4（A）或 IPv6（AAAA）位址，以 ASCII 空白分隔，總長最多 2048 位元組。拒絕混合位址族、IPv4 映射 IPv6、CIDR 和空樣本。回報不含樣本 IP。CLI 查詢名稱與手動輸入的指令仍可能出現在本機歷史紀錄。
- `status SESSION.json NAME A --answer-ips` 使用同樣的輸入，經本機管理 API 試算啟動策略。可改用 AAAA。檔案模式的 `explain` 可在最後加 `--proxy off` 或明確回環代理位址。`--proxy on` 也需要標準輸入，無法併用。
- 僅假設快取未命中，首批回傳正向 IN／NOERROR 回覆，Answer 中的位址均與查詢類型相符。依已編譯的 IP 集合和 [MosDNS 回覆比對](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/matcher/resp_ip/resp_ip.go#L49-L64)試算。IP 模式不發 DNS 查詢，也不推算負面回覆、競速或後續上游的實際答案。結果無法證明回覆真偽、代理出口或服務健康。

### 負面回答與故障試算

0.4.0 開發版可試算快取未命中時，正向 IP、負面回答或單一上游錯誤如何影響下一步。範例使用 [advanced.json](../examples/advanced.json) 的灰名單。第一行代表本地上游，第二行代表境外備援。

```sh
printf '%s\n' 'SERVFAIL' 'NODATA' |
  ./target/debug/kokorobox-dns explain examples/advanced.json cdn.gray.example A --outcomes
```

本地 SERVFAIL 屬於收到的 DNS 回覆，沒有通過灰名單檢查。第二批標為 `after_rejection`，假設境外回傳 NODATA，該分支保留負面回答。若把第一行改為 `TIMEOUT`，應刪除第二行。單節點本地轉送報錯會中止灰名單序列，第二批標為 `unreachable`。

**輸入**

- CLI 使用 `explain POLICY.json NAME QTYPE --outcomes`，受管實例可用 `status SESSION.json NAME QTYPE --outcomes` 透過本機管理 API 試算啟動策略。兩者均從標準輸入讀取，不可同時使用 `--answer-ips` 或 `--proxy on`。檔案模式仍可在最後明確指定回環代理位址或 `--proxy off`。
- Web 在「分流與代理 → 分流試算」填寫「並行與備援情境」，與「首批回覆 IP」擇一。可先留白按「試算」查看路徑和每批成員數。樣本僅隨手動試算送至管理端，不寫入草稿。變更樣本會清除先前結果，鎖定時清空輸入。
- 每批一行，按設定順序為每個並行成員填一個大寫代號，以空白分隔。例如首批兩個上游並行可填 `SERVFAIL TIMEOUT`。最多 6 行、每行 1–3 個成員、合計 512 位元組。可從尾端省略後續批次。空白行、成員缺漏、額外批次、無法抵達的灰名單備援樣本和未知代號均拒絕。優先規則、過濾、轉址、固定解析及停用上游 AAAA 先決定路徑。本機直接處理時回報 `not_forwarded`，樣本不適用。
- `IP=192.0.2.1,192.0.2.2` 代表一個成員的 NOERROR 回覆。每個成員可填 1–32 個符合 A 或 AAAA 的位址，半形逗號前後不加空白。拒絕空項、混用位址族、IPv4 映射 IPv6、網段及其他查詢類型的 IP 樣本。
- `NXDOMAIN`、`NODATA`、`SERVFAIL`、`REFUSED` 假設收到可解析且 Answer 不含 A／AAAA 位址的 DNS 回覆。NODATA 指 NOERROR 但沒有要求類型的答案。`TIMEOUT` 指單一成員以逾時錯誤完成。假設轉送收到各項必要結果前，整筆查詢尚未被取消。不模擬整體截止、部分封包或 CNAME 鏈。

例如本地有兩個並行成員，灰名單只接受 `192.0.2.0/24`，沒有其他 IP 限制。第一行填 `IP=192.0.2.1 NXDOMAIN`，第二行填 `REFUSED`。若 IP 回覆先到，本地條件符合。若 NXDOMAIN 先到，才會走境外並可能保留 REFUSED。`member` 從每批的 1 起算，指向假設的 IP 成員。`checks` 只列條件與筆數，不回顯位址。

**如何判讀**

`outcome_sample.batches` 的 `members` 是配置的節點數。`state=derived` 表示假設該批執行，可推導單一分支。`order_dependent` 會列出不同完成順序下的 `possibilities`。缺少後續資料時顯示 `missing`，再後面的觸發條件可能為 `unknown`。每批觸發條件都以進入前一批為前提。

| 路徑 | 有條件的處理方式 |
|---|---|
| 同批並行 | IP、NXDOMAIN 和 NODATA 中先完成者結束此批，之後才檢查 IP。若遭拒，不再等待同批其餘回答。若只有 SERVFAIL、REFUSED 或成員逾時，取最後完成者的回覆或 `forward_error`。輸入順序不代表完成順序。 |
| 一般轉送或末批 | 保留負面回答、SERVFAIL 或 REFUSED。IP 回覆仍須通過已啟用的拒絕清單與群組允許範圍檢查。轉送錯誤會中止這條執行鏈，不據此推測客戶端收到的 RCODE。 |
| 灰名單 A／AAAA | 本地負面、失敗回覆或 IP 不符轉境外，轉送錯誤則中止。只有部分順序會重查時，備援標為 `conditional`。其他查詢類型只走境外。 |
| 計時回退 | 主回覆無位址、IP 不合條件或主轉送錯誤均使備援可用。同步待命為 `standby`。與灰名單相同，境外備援僅套用拒絕清單，不重做本地 IP 判斷。 |
| 具名群組非末批 | 預設 SERVFAIL、REFUSED 觸發換批，開發版可用 [retry_rcodes](#按回覆碼啟動群組備援) 調整。IP 命中拒絕清單、超出群組允許範圍或轉送錯誤仍可觸發下一批。預設保留 NODATA。開發版可對 A／AAAA 另啟用[空位址備援](#空位址備援)，對其他支援的類型啟用[按類型備援](#按類型備援)。 |

計時回退和具名群組在按需模式下都可能先達門檻。若前一批所有可能結果都觸發重試，標為 `failure_or_threshold`。若僅部分觸發，標為 `conditional_or_threshold`。若全部保留，僅可能由門檻啟動下一批，標為 `threshold_only`。這些條件無法判定備援是否真的啟動或勝出。

依據鎖定的 MosDNS v5.3.4 [並行轉送](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/executable/forward/forward.go#L265-L319)、[序列錯誤處理](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/executable/sequence/chain.go#L71-L85)和[計時備援](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/executable/sequence/fallback/fallback.go#L110-L187)，搭配本專案編譯的[分流](../src/resolution.rs)及[群組](../src/groups.rs)規則。凡需轉送，`final` 一律保留 `unknown`。命令正常結束只代表情境可分析。全程不查 DNS，不驗證實際競速、快取、憑證、代理出口或服務健康。

### 批次驗收分流

`route-check` 以一份策略離線核對多筆預期，適合在更新清單前後或準備候選與回退設定時重跑。Web 在「分流與代理 → 分流試算」貼上同一段純文字。「驗收草稿」讀取尚未儲存的表單，`run` 另可選「驗收運行中策略」使用啟動時的策略。兩者都不向 DNS 發出查詢。鎖定時清除輸入與結果。

```sh
./target/debug/kokorobox-dns route-check examples/policy.json <<'CASES'
# NAME QTYPE ROUTE [RULE|-] [via=direct|socks5|mixed|none] [transport=SET] [standby=MODE] [threshold=MS] [cache=MODE] [entries=COUNT] [cache_ttl=CAP] [cache_suffix_ttl=CAP] [ddns=CAP] [suffix_ttl=CAP] [ttl=CAP]
www.example.cn A local - via=direct transport=doh
example.test AAAA remote via=socks5 cache=off ddns=off
missing.home.arpa A refused - via=none cache=none ddns=none
CASES
```

- 每行一筆，以空白分隔，接受 UTF-8，忽略空行及整行 `#` 註解。每批 1 至 32 筆，含註解最多 16,384 位元組。名稱與類型沿用 `explain`，路徑是 `local`、`remote`、`gray`、`fallback`、`group:代號`、`static`、`static_ptr`、`loopback`、`blocked`、`empty`、`refused` 或 `nxdomain`。過濾封鎖用 `blocked`，即使實際回覆是 NXDOMAIN。
- 省略項次時不檢查規則位置。數字要求命中該優先規則（從 1 起算），`-` 要求沒有優先規則命中。例如 `video.test A group:media 3` 會核對群組與位置。簡單後綴和預設路徑都可符合 `-`。
- `ptr_source=manual|hosts|local_rr|none` 核對靜態反查來源。`ptr_ttl=0s..86400s|none` 核對 PTR 自身的 TTL，須帶秒數單位。`none` 表示未走靜態反查。`static_ptr` 可加 `ptr_target=nas.home.arpa` 核對目標。參閱[手動 PTR 與位址反查](#手動-ptr-與位址反查)。
- `soa_serial=42` 或 `soa=ns.test:admin.site.test:42:3600:600:86400:0` 核對[本地 SOA](#本地-soa-記錄) 的序號或完整資料，只用於預期為 `SOA static` 的案例。
- `ns=ns1.test,ns2.test` 核對[本地 NS 記錄](#本地-ns-記錄)的完整目標集合，只用於預期為 `NS static` 的案例。
- `mx=null` 核對唯一的 Null MX。一般郵件主機用 `mx=10:mail.test,20:backup.test` 核對完整集合，限預期為 `MX static` 的案例。參閱 [Null MX 與郵件主機優先值](#null-mx-與郵件主機優先值)。
- `local_count=` 核對 `records.local_rr` 中所查類型的配置筆數。1–4 表示有紀錄，0 表示名稱已匹配但該類型沒有紀錄，`none` 表示未使用這條路徑（含 Hosts）。不計轉址的 CNAME，不核對位址內容。
- `local_rr=` 核對[本地 A／AAAA](#本地位址與-ttl)、[本地 TXT／MX](#本地-txt-及-mx)、[SRV](#本地-srv-服務探索)、[HTTPS 與 SVCB](#本地-https-與-svcb-服務記錄)、[CAA](#本地-caa-記錄)、[NS](#本地-ns-記錄) 或 [SOA](#本地-soa-記錄) 使用的秒數（`0s` 至 `86400s`），或填 `nodata` 核對這條本地路徑缺少所查類型。其他路徑用 `none`。與轉送的 `ttl=` 分開，後者在本地路徑填 `none`。
- 可加 `via=` 核對編譯後所有可能的上游方式，包括快取未命中、並行節點、按需回退及具名群組後續批次。`direct` 表示全部直連，`socks5` 表示全部經 SOCKS5，`mixed` 表示兩種都可能，`none` 限明確不轉送的本地處理，例如固定解析、過濾或拒絕。在本地直連且境外使用代理時，灰名單 A／AAAA 為 `mixed`，灰名單 TXT 則為 `socks5`。若境外改為直連，兩者都變為 `direct`。
- `group_cname=` 核對[群組 CNAME 拒絕清單](#按群組拒絕-cname-目標)。啟用填 `deny`，群組未啟用填 `off`，未選用群組填 `none`。不核對清單內容或全域過濾。
- `group_ips=` 核對[群組回覆 IP 清單](#按群組拒絕回覆-ip)的啟用狀態。只啟用允許或拒絕清單分別填 `allow` 或 `deny`，同時啟用填 `both`，選中群組但兩者都停用填 `off`，未選用群組填 `none`。不包含全域拒絕清單，也不核對網段內容。
- `group_path=` 核對具名群組的 `direct`、`remote` 或 `require_socks5` 模式。未選用群組填 `none`，包含一般境外轉送。指定後，失敗項列出 `expected_group_path` 和 `group_path`。
- 未填 `via=` 的舊樣本維持原本判定。若有指定且案例失敗，報告另列 `expected_via` 和 `via`。未知方式、缺少必要的上游設定或無法判讀的轉送資料都會拒絕整批。此處只核對配置，不建立連線，也不代表每個上游都曾收到查詢。
- `transport=` 核對所有可能上游的完整加密協定集合。用 `+` 連接小寫 `doh`、`doh3`、`dot`、`doq`，順序不限。只在明確不轉送時使用 `none`。例如 `gray.example A gray transport=doh+dot` 同時要求兩種協定，僅有 DoH 或另含 DoQ 都不通過。相同協定的多個節點只計一次。涵蓋並行及後續備援，無法據此辨認節點、先後順序或驗證 TLS 握手。失敗時 `expected_transport` 與 `transport` 按字母排序。
- 具名選項可獨立使用、順序不限，應放在規則項次之後。重複選項、重複協定、空值或未知內容會拒絕整批。省略選項不檢查該項預期。
- 完整批次輸出 JSON 的 `total`、`passed` 和 `failures`。失敗項記錄輸入行號（含註解及空行）、預測路徑、規則及原因。報告可能包含群組代號，省略查詢名稱。全部通過才以 0 結束。任何格式錯誤會拒絕整批且不輸出局部報告。
- CLI 依策略檔本身試算，不接受 `--proxy` 覆寫。驗收僅比較分流決策，無法保證實際出口、上游答案、快取、TTL 或 AGH 行為。實際查詢結果另用 [遷移前離線比對](#遷移前離線比對) 核對。

#### 批次核對計時備援

可搭配 [nodata_retry=on、off 或 none](#按類型備援) 檢查群組的空回答處理。

`standby=always` 核對同步待命，`standby=ondemand` 核對按需啟動。`threshold=250ms` 核對每層門檻，接受 1–5000 的整數加小寫 ms，不加前導零。兩者可獨立使用，適用於多批群組和內建 `fallback`。灰名單、單批群組、一般轉送和本機處理沒有計時備援，使用 `standby=none threshold=none`。單批內有多個並行端點也屬於此類。

`check-change DIR --routes` 可用 `play.video.example A group:media standby=ondemand => group:media standby=always` 指定預期變更。失敗項列出 `expected_standby`、`standby` 或 `expected_threshold`、`threshold`。多層回退鏈缺漏或互相矛盾時不接受試算結果。

#### 批次核對快取與 DDNS

`route-check`、`check-change DIR --routes` 兩側及 Web「分流試算」都可選填以下條件。以 `examples/advanced.json` 為例。

```sh
./target/debug/kokorobox-dns route-check examples/advanced.json <<'CASES'
x.dyn.example A remote cache=bypass ddns=20s
gray.example AAAA gray transport=doh+dot cache=eligible ddns=unmatched
files.home.arpa A static cache=none ddns=none
CASES
```

| 預期 | 編譯後的意義 |
|---|---|
| `cache=eligible` | 所選路徑有快取，此名稱符合使用資格。是否命中仍未知。 |
| `cache=bypass` | 路徑已啟用快取，查詢命中 DDNS、略過網域或查詢類型。 |
| `group_cache_type=matched`、`unmatched`、`off`、`none` | [群組類型清單](#按群組和類型略過快取)依序表示命中、未命中、該群組未設定、未走群組。其他條件也可能觸發略過，請另用 `cache=` 核對最終快取資格。 |
| `cache_rule=matched`、`unmatched` | [網域和類型規則](#按網域和類型略過快取)啟用時，核對是否有一條規則同時符合兩項條件。未命中仍可能因 DDNS 或其他清單而略過。 |
| `cache_rule=off`、`none` | `off` 表示沒有這類規則或所選路徑停用快取，`none` 表示不進入上游查詢。 |
| `cache=off` | 轉送路徑未啟用快取。依路徑、群組覆寫或全域值判斷，DDNS 上限仍可生效。 |
| `cache_source=route` | 開發版核對容量來源。`route` 為內建路徑指定，`group` 為具名群組指定，`resolution` 為沿用全域，`none` 為不轉送。 |
| `entries=128` | 開發版核對編譯後設定的快取筆數。轉送時接受 0–1000000 的十進位整數，不加前導零。略過快取也可核對。 |
| `cache_suffix_ttl=30s`、`unmatched`、`off` | 核對[分網域快取寫入 TTL 上限](#分網域快取寫入-ttl-上限)。`unmatched` 表示已設定但未命中，`off` 表示未設定、停用或略過快取。 |
| `cache_ttl=60s` | 開發版核對 NOERROR 回覆進入 MosDNS 快取前的 TTL 上限。接受 1 至 86400 的整數加小寫 s，不加前導零。 |
| `cache_ttl=off` | 此次轉送沒有寫入上限，包含快取停用、略過或未配置上限。可加 `cache=` 區分。 |
| `ddns=20s` | 命中 DDNS 規則，指定的 TTL 上限須恰為 20 秒。使用 1 至 3600 的十進位整數加小寫 s，不加前導零。 |
| `ddns=unmatched` | 已啟用 DDNS，該名稱未匹配後綴。 |
| `ddns=off` | 轉送路徑未配置 DDNS。 |
| `suffix_ttl=30s`、`unmatched`、`off` | 核對[分網域回覆 TTL 上限](#分網域回覆-ttl-上限)。可指定 1 至 86400 秒、已設定但未命中、未設定。 |
| `ttl=10s` | 開發版核對轉送回覆適用的上限，取全域、群組、網域和命中 DDNS 規則的最小值。接受 1 至 86400 的整數加小寫 s，不加前導零。 |
| `ttl=off` | 已選轉送路徑，該名稱沒有一般回覆或 DDNS 上限。寫入上限另以 `cache_ttl=` 核對。 |
| `cache=none`、`entries=none`、`cache_ttl=none`、`cache_suffix_ttl=none`、`ddns=none`、`suffix_ttl=none`、`ttl=none` | 明確不進入上游查詢，例如固定解析、過濾封鎖或拒絕。 |

沿用編譯後的順序，先判斷本地處理、重新導向及優先規則，按實際選中的路徑和轉址後名稱檢查。快取判斷在並行及備援之前。同一路徑內不按個別上游重算。失敗列出所指定的 `expected_cache`、`cache`、`expected_entries`、`entries`、`expected_cache_ttl`、`cache_ttl`、`expected_cache_suffix_ttl`、`cache_suffix_ttl`、`expected_ddns`、`ddns`、`expected_suffix_ttl`、`suffix_ttl` 或 `expected_ttl`、`ttl`。單筆 `explain` 的 `lookup` 另列 `cache_enabled`、`cache_eligible`、`ddns_enabled` 和以秒計的 `ddns_ttl`。`ddns_ttl` 為 `null` 代表此查詢不套用 DDNS 上限。缺少必要欄位、衝突或無效設定會拒絕驗收。

設定上限不允許 0 秒。實際 DNS 記錄的 TTL 可以是 0 秒，缺測仍屬未知。這些檢查不送出查詢，無法證明 TLS 握手、實際代理出口、快取讀寫、DDNS 更新或客戶端收到的 TTL。AGH 的前端快取另行驗證。

### 限制後端快取 TTL

**0.4.0 之後的開發版**。若 AGH 快取到期後仍拿到 MosDNS 的舊位址，可在「解析策略 → 快取與 DDNS」設定「MosDNS 快取 TTL 上限（秒）」。留白沿用原有行為。至少一條路徑須啟用全域或群組快取。變更只會另存草稿，不會清除目前快取或重啟服務。0.4.0 無法讀取新欄位。

將下列設定合併至 `examples/policy.json` 的測試副本。假設上游正向回答 TTL 為 300 秒，後端最多保存 60 秒，回覆給 AGH 或客戶端最多 10 秒。10 秒後重查仍可能命中後端，60 秒到期後的下一次查詢才會重新向上游取值。沒有定時刷新。

```json
{
  "resolution": {
    "cache_entries": 4096,
    "cache_ttl_max": 60,
    "response_ttl_max": 10,
    "cache_bypass_domains": ["fresh.test"]
  }
}
```

可用 `route-check` 或 Web「分流試算」核對下列三筆。

```text
example.test A remote cache=eligible cache_ttl=60s ttl=10s
fresh.test AAAA remote cache=bypass cache_ttl=off ttl=10s
localhost A loopback cache=none cache_ttl=none ttl=none
```

- `resolution.cache_ttl_max` 接受 1 至 86400 整數秒。只縮短符合快取條件的 NOERROR 回覆，含帶 SOA 的 NODATA。較短與零 TTL 不延長。MosDNS 按修改後的記錄決定是否保存及何時淘汰。命中不會重設效期。跨重啟只還原[符合快照條件](#開發版的快取持久化)的有效回答。
- 適用於本地、境外、灰名單、計時回退、具名群組。DDNS、略過清單、停用快取的路徑和本地固定記錄不套用。依 [MosDNS v5.3.4 的快取規則](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/executable/cache/utils.go#L173-L195)，NXDOMAIN 與 SERVFAIL 仍可能分別保存 30 和 5 秒。
- 寫入前會縮短記錄本身，客戶端看到的 TTL 也可能變短。`explain` 的 `lookup.cache_ttl_max` 顯示此路徑對新 NOERROR 回答的上限，不適用時為 `null`。`ttl=` 和 `lookup.effective_ttl_max` 只描述後續一般回覆與 DDNS 的限制。試算不知道實際回覆碼、儲存結果或剩餘秒數。AGH 和客戶端可另設快取規則。
- [雙核心回環案例](../tests/agh.py) 比較上游 30 秒記錄只限制回覆為 3 秒，以及同時將寫入限制為 3 秒的差異。以 AGH 到期後的 A／AAAA 內容和實際上游查詢次數辨別來源。

#### 分網域快取寫入 TTL 上限

**0.4.0 之後的開發版**。若某個服務經常變更位址，但仍希望短時間內重用答案，可在「解析策略 → 快取與 DDNS → 分網域快取寫入 TTL 上限」每行填一個後綴、空格和秒數。例如將以下欄位合併到 `examples/policy.json` 的測試副本。

```json
{
  "resolution": {
    "cache_entries": 512,
    "cache_ttl_max": 120,
    "cache_ttl_limits": ["media.test 60", "api.media.test 15"],
    "response_ttl_max": 5,
    "ddns_limits": ["dyn.media.test 3"]
  }
}
```

若 `api.media.test` 上游回覆 A 的 TTL 為 300 秒，MosDNS 最多快取 15 秒，回給客戶端最多 5 秒。假設 AGH 也只存 5 秒，第 6 秒重查仍可命中 MosDNS。後端到期後的下一次查詢才會回源。需要每次回源時可用[分網域 DDNS 上限](#分網域-ddns-上限)。

- `resolution.cache_ttl_limits` 至多 256 行、32 種不同秒數。接受 1 至 86400 的十進位整數，不加單位或前導零。網域至少兩段，不加尾點，忽略大小寫，不接受重複後綴。留白、空陣列或省略沿用原行為。非空清單需要至少一個已啟用快取的分支。
- 轉址後按實際查詢名稱比對後綴及子網域。所有命中後綴與全域、群組寫入上限取最小值。僅縮短可快取的 NOERROR 記錄，包含帶 SOA 的 NODATA。零 TTL 不會被延長。NXDOMAIN、SERVFAIL、DDNS、CAA 等高編號類型以及其他略過快取的查詢不套用。
- 預覽及儲存草稿不會清除現有快取。改變編譯結果後，下一次啟動不會沿用舊快照。AGH 和客戶端仍可能有自己的快取。回退至 0.4.0 時請使用原策略。

在 Web 分流試算、`route-check` 或 `check-change DIR --routes` 核對下列案例。

```text
api.media.test A remote cache=eligible cache_suffix_ttl=15s cache_ttl=15s ttl=5s
video.media.test AAAA remote cache_suffix_ttl=60s cache_ttl=60s
other.test TXT remote cache_suffix_ttl=unmatched cache_ttl=120s
dyn.media.test A remote cache=bypass cache_suffix_ttl=off cache_ttl=off ddns=3s
localhost A loopback cache_suffix_ttl=none cache_ttl=none
```

`explain` 的 `lookup.cache_suffix_ttl_max` 顯示後綴規則的最短秒數，未命中為 `null`，未設定或查詢不適用時省略。`lookup.cache_ttl_max` 是合併後的寫入上限。試算只核對編譯結果，不會查詢上游或推測剩餘時間。[雙核心測試](../tests/agh.py) 以相同下游 TTL 比較後端刷新與快取命中，[快照測試](../tests/persistence.py) 核對規則收緊後的恢復行為。

### 分網域 DDNS 上限

**0.4.0 之後的開發版**。在 Web「解析策略 → 快取與 DDNS → 分網域 DDNS 上限」每行填一個網域後綴、空格和整數秒數。可單獨使用，也可保留原來共用上限的網域清單。以下片段可合併至 `examples/policy.json` 的副本。

```json
{
  "resolution": {
    "cache_entries": 256,
    "response_ttl_max": 60,
    "ddns_domains": ["dyn.example"],
    "ddns_ttl": 30,
    "ddns_limits": ["vpn.dyn.example 5", "nas.example 120"]
  }
}
```

- 後綴包含自身和子網域，至少兩個標籤，不加萬用字元或尾點。秒數為 1–3600，不加單位或前導零。新清單最多 256 行，連同共用上限最多 32 種秒數。新清單內或與共用清單完全重複的後綴會被拒絕，忽略大小寫。
- 轉址後按目標名稱比對。父子規則同時命中時取最短上限，順序不影響結果。若要讓子網域保留更久，請縮小父規則範圍。所有命中項目都略過 MosDNS 路徑快取，仍會套用更短的全域或群組回覆上限。上游原有的短 TTL 或零秒不會延長。本地紀錄與過濾先處理。
- 省略 `ddns_limits` 或填空陣列沿用舊行為。舊版不認得新欄位。預覽和儲存只更新草稿。試算不發查詢，不能證明實際回覆或快取命中。

用 Web 批次試算或 `route-check` 核對。欄位 `ddns=` 表示命中的最短 DDNS 上限，`ttl=` 另計一般回覆上限。

```text
x.vpn.dyn.example AAAA remote cache=bypass ddns=5s ttl=5s
notvpn.dyn.example A remote cache=bypass ddns=30s ttl=30s
nas.example A remote cache=bypass ddns=120s ttl=60s
other.example A remote cache=eligible ddns=unmatched ttl=60s
```

在無外網的 MosDNS v5.3.4 和 AGH v1.0.3 回環測試中，設定 2 秒 DDNS 上限後，更換合成上游答案，直查後端立即取得新位址。AGH 在前端快取到期前仍回舊位址，到期後才重新查詢。若要求快速更新，請分開驗收前端、後端與客戶端的快取行為。

### 轉送回覆 TTL 上限

**0.4.0 之後的開發版**。在 Web「解析策略 → 快取與 DDNS」填入上限，或把下列欄位合併至既有的 `resolution`。預設留白。需要恢復舊行為時清空欄位並另存草稿。儲存不會套用至正在運行的核心。0.4.0 不支援新欄位。

```json
{
  "resolution": {
    "response_ttl_max": 10,
    "cache_entries": 128,
    "ddns_domains": ["dyn.example"],
    "ddns_ttl": 20
  }
}
```

- `response_ttl_max` 接受 1 至 86400 的整數秒。這是一日以內的管理限制。MosDNS v5.3.4 的 `ttl 0-0` 不會強制清零，因此本專案拒絕 0。上游原有的零值與較短 TTL 都會保留。
- 本地與境外上游、灰名單、計時回退及具名群組的回覆在快取查找和拒絕 IP 檢查後套用上限。快取命中也適用。未改變核心內部保存時間、負面快取規則或 DDNS 略過快取的行為。需要經常回源時可指定 DDNS，或單獨略過後端快取。
- 依鎖定核心的 `pkg/dnsutils` 和 `plugin/executable/ttl`，限制轉送回覆中各區段的記錄 TTL，跳過 OPT，未改寫 SOA 內的 MINIMUM。固定解析、PTR、封鎖及轉送步驟以外新增的記錄不適用。AGH 和客戶端另有快取策略。
- 上例在 `examples/policy.json` 的預設分流下，可用 `x.dyn.example A remote cache=bypass ddns=20s ttl=10s` 和 `other.test AAAA remote cache=eligible ddns=unmatched ttl=10s` 試算。啟用一般上限後，`lookup.response_ttl_max` 是合併群組、全域和命中網域後的上限，`lookup.effective_ttl_max` 是這次選中路徑的較低上限。實際 TTL 可能更短。
- [Linux 隔離測試](../tests/trusted.py) 以本地 DoT 和經 SOCKS5 的 DoH 產生合成回答。30 秒的 A 記錄限制為 2 秒，等候 2.3 秒再用 TCP 重查，核心仍命中且未重查上游。DDNS 則重新查詢並取得新位址。測試也涵蓋灰名單、AAAA、固定解析及原始 0、1、2 秒的邊界。

#### 分網域回覆 TTL 上限

**0.4.0 之後的開發版**。若只想讓 AGH 或客戶端較早重查某個服務，同時保留 MosDNS 快取，可在「解析策略 → 快取與 DDNS → 分網域回覆 TTL 上限」每行填一個網域後綴、空格和秒數。若要縮短 MosDNS 保存時間，請用[分網域快取寫入 TTL 上限](#分網域快取寫入-ttl-上限)。若要求每次回源，請用[分網域 DDNS 上限](#分網域-ddns-上限)。這些設定都不會清除 AGH 已保存的答案。

以下片段可加入 [範例策略](../examples/policy.json) 的副本。

```json
{
  "resolution": {
    "cache_entries": 512,
    "cache_ttl_max": 120,
    "response_ttl_max": 60,
    "response_ttl_limits": ["video.example 30", "api.video.example 5"],
    "ddns_limits": ["dyn.video.example 2"]
  }
}
```

可把下列案例貼到「分流試算」或交給 `kokorobox-dns route-check POLICY.json` 的標準輸入。

```text
video.example A remote cache=eligible cache_ttl=120s suffix_ttl=30s ttl=30s
cdn.api.video.example AAAA remote cache=eligible suffix_ttl=5s ttl=5s
dyn.video.example A remote cache=bypass cache_ttl=off suffix_ttl=30s ddns=2s ttl=2s
notvideo.example A remote cache=eligible suffix_ttl=unmatched ttl=60s
localhost A loopback cache=none suffix_ttl=none ttl=none
```

- 選填，省略或清空即停用。最多 256 行、32 種秒數。後綴至少兩段，忽略大小寫，不可重複。秒數為 1 至 86400 的十進位整數，不加前導零。實際 TTL 為 0 或低於上限時不會被提高。
- 轉址後以目標名稱比對，包含後綴本身和子網域。重疊取所有命中值的最小值，與排列順序無關。另與全域、群組及 DDNS 上限取較短期限。此設定只在轉送路徑取答後套用，命中快取也適用。固定記錄、靜態 PTR、優先規則直接回覆不受影響。
- `lookup.suffix_ttl_max` 顯示命中的網域上限秒數，未命中為 `null`，未設定或不轉送時省略。試算無法證明實際快取命中或回覆剩餘秒數。
- [隔離測試](../tests/agh.py) 將 A、AAAA 的上游 TTL 設為 60 秒，後端寫入上限 20 秒，網域回覆上限 2 秒。更換合成上游位址並等候 2.3 秒後，AGH 重新詢問 MosDNS，仍取得舊位址。上游各只收到一次查詢。另以 DDNS 對照確認第二次查詢取得新位址。

#### 與 AGH 前端快取並用

[雙核心測試](../tests/agh.py) 在無外網的 Linux ARM64 環境使用 MosDNS v5.3.4 和 AGH v1.0.3。AGH 開啟 4 MiB 快取、最低 TTL 為 0、關閉過期回覆。後端將原始 30 秒的轉送回覆限制為 3 秒，首次查詢後即變更測試上游的 A 和 AAAA。以 UDP 計數辨識 AGH 是否送到後端，以 DoH 測試端的實收問題辨識是否回源。

| 查詢 | 僅 AGH 快取 | AGH 和 MosDNS 都快取 |
|---|---|---|
| 立即以另一種傳輸重查 | AGH 命中舊位址 | AGH 命中舊位址 |
| 約 3.4 秒後重查 A、AAAA | AGH 轉送，回源取得新位址 | AGH 轉送，MosDNS 仍命中舊位址，沒有回源 |
| DDNS 另限 1 秒，約 1.3 秒後重查 | 回源更新 | 回源更新 |
| 原始 TTL 為 0，立即重查 | 回源更新 | 回源更新 |

所以調低回覆上限不能保證上游變動在同樣秒數內可見。AGH 設定不同或另有客戶端快取時，需要單獨驗證。

### 按網域和類型略過快取

**0.4.0 之後的開發版**。若只想讓憑證驗證使用的 TXT 每次都向上游重查，可在 Web「解析策略 → 快取與 DDNS → 按網域和類型略過快取」輸入 `TXT _acme-challenge.example.org`。無需再勾選全域 TXT，否則所有網域的 TXT 都會略過。也可將以下片段合併至 `examples/policy.json` 的副本。

```json
{
  "resolution": {
    "cache_entries": 256,
    "cache_ttl_max": 60,
    "cache_bypass_rules": ["TXT _acme-challenge.example.org", "AAAA edge.example.org"]
  }
}
```

- 每行填大寫查詢類型、一個空格和後綴，最多 256 行。類型可用 A、AAAA、CNAME、MX、TXT、SRV、SVCB、HTTPS、NS、SOA。後綴至少兩段，包含自身與子網域，可用 `_acme-challenge` 等底線開頭的標籤。不加星號、前導點或尾點。同一類型與後綴組合不可重複，網域不分大小寫。
- 依轉址後名稱和問題的 QTYPE 比對。同一行兩項都符合才命中，多行之間任一命中即略過。既有網域清單、全域查詢類型或 DDNS 仍能獨立觸發略過。重疊只計一次。靜態回答、過濾、分流與代理順序不變。
- 已啟用快取的路徑若命中，不讀寫 MosDNS 快取，也不套用寫入上限，包含 NXDOMAIN 和 NODATA。一般回覆上限與 DDNS 上限仍有效。略過不會清空舊資料，也不會清除 AGH、用戶端或上游快取。
- Web 與 CLI 的 `explain` 在路徑啟用快取且有此清單時顯示 `lookup.cache_bypass_rule_match`。批次試算以 `cache_rule=` 核對本清單，另以 `cache=` 核對所有原因合併後的結果。一旦結果不符，報告包含 `expected_cache_rule` 及 `cache_rule`。試算只檢查設定。省略或空清單沿用原有行為，正式 0.4.0 不認得新欄位。儲存草稿不套用至運行服務。

```text
_acme-challenge.example.org TXT remote cache_rule=matched cache=bypass cache_ttl=off
_acme-challenge.example.org A remote cache_rule=unmatched cache=eligible cache_ttl=60s
other.example.org TXT remote cache_rule=unmatched cache=eligible
x.edge.example.org AAAA remote cache_rule=matched cache=bypass
notedge.example.org AAAA remote cache_rule=unmatched cache=eligible
localhost A loopback cache_rule=none cache=none
```

[隔離雙核心測試](../tests/agh.py) 中，將合成上游的 TXT 從 NXDOMAIN 改為有效答案後，直查 MosDNS 立即取得新值。同名 AAAA 和另一網域的 TXT 仍命中快取。另一次測試透過 AGH 先取得 TXT，後端更新後 AGH 仍回覆舊值。需要即時更新時，請分開檢查每一層。

### 按查詢類型略過後端快取

若只想為指定上游群組增加略過條件，請參閱[按群組和類型略過快取](#按群組和類型略過快取)。

**0.4.0 之後的開發版**。例如在網域驗證期間，希望 TXT 變更能立即由 MosDNS 向上游重查，同名的 A 和 AAAA 仍沿用快取。在 Web「解析策略 → 快取與 DDNS → 略過 MosDNS 快取的查詢類型」選取 TXT，或合併以下設定到策略。儲存只產生草稿，運行中的設定不變。

```json
{
  "resolution": {
    "cache_entries": 128,
    "cache_ttl_max": 60,
    "cache_bypass_types": ["TXT"]
  }
}
```

- [CAA 等高編號類型](#查詢-caa-記錄與快取隔離)自動略過快取，無需加入類型或網域與類型清單。
- 可選 `A`、`AAAA`、`CNAME`、`MX`、`TXT`、`SRV`、`SVCB`、`HTTPS`、`NS`、`SOA`，須使用大寫且不可重複。省略或空陣列保留原行為。比對問題的 QTYPE，例如 A 回覆中含 CNAME 仍按 A 判斷。PTR 另走本地處理。
- 套用於所有網域及已啟用快取的路徑，包含具名群組、灰名單和備援。只要命中類型、網域或 DDNS 其中一項，便跳過 MosDNS 的快取讀寫和 `cache_ttl_max`，含負面回答。重疊只計一次略過。DDNS 和一般回覆 TTL 上限仍有效。本地紀錄、攔截、分流及上游選擇的優先順序不變。
- `explain` 在有類型清單且該路徑啟用快取時回傳 `lookup.cache_bypass_type_match`。該路徑停用快取時仍為 `cache=off`，沒有上游查找時為 `cache=none`。以 `examples/policy.json` 合併上例，可作以下離線批次試算。

```text
verify.example TXT remote cache=bypass cache_ttl=off
verify.example A remote cache=eligible cache_ttl=60s
verify.example AAAA remote cache=eligible cache_ttl=60s
```

此設定會增加所選類型的上游查詢量。試算只核對編譯後的條件。AGH、用戶端和上游仍可能持有舊答案。[雙核心測試](../tests/agh.py) 分別查詢 AGH 和後端，對照同名 A 快取、TXT 變更、NXDOMAIN 轉正及前端保留舊值的情境。

### 按網域略過後端快取

**0.4.0 之後的開發版**。在 Web「解析策略 → 快取與 DDNS → 略過 MosDNS 快取的網域」每行填一個後綴，或在策略的 `resolution` 中設定。可先試算、檢視差異再儲存草稿，不會即時套用或清空運行中的快取。

```json
{
  "resolution": {
    "cache_entries": 128,
    "cache_bypass_domains": ["fresh.example"]
  }
}
```

- 省略或空陣列維持既有行為。接受至少兩段的 ASCII 網域後綴，忽略大小寫，包含自身與各層子網域。不加星號、前導點或尾點。所選路徑的快取筆數為 0 時保留清單但該路徑不使用，試算顯示 `cache=off`。
- 先處理本地紀錄、私有區、過濾及分流，依轉址後的名稱判斷。命中時不讀寫該路徑的 MosDNS 快取，包含負面回答。上游順序、代理和故障處理不變。清單本身不改 TTL，同時命中 DDNS 仍限制 TTL，若另設一般上限則取較小者。
- 若只需調整用戶端可保留多久，可單用 `response_ttl_max`。若某些名稱還需要後端每次回源，可搭配此清單。AGH 或客戶端仍可命中自己的快取。這兩種設定都不能清除前端已有資料。
- 啟用清單和快取後，`explain` 的 `lookup.cache_bypass_match` 顯示後綴是否命中，`cache_eligible` 則同時考慮 DDNS 和查詢類型。以 `examples/policy.json` 合併上例後，可用下列批次試算確認邊界。試算不會送出 DNS 查詢。

```text
fresh.example A remote cache=bypass ddns=off ttl=off
x.fresh.example AAAA remote cache=bypass ddns=off ttl=off
notfresh.example A remote cache=eligible ddns=off ttl=off
```

[雙核心隔離驗證](../tests/agh.py) 直接向後端重查命中的名稱，原始 30 秒 TTL 未改寫，第二次即取得新位址。AAAA 的 NXDOMAIN 亦能立即更新。經 AGH 查詢另一個 2 秒 TTL 的名稱時，立即重查命中前端，約 2.3 秒後才回源更新。摘要記錄 10 次略過、1 次命中、1 次未命中及 1 次未標記的就緒查詢，其中重疊 DDNS 規則未重複計數。

### 本地紀錄與私有網域

[完整範例](../examples/advanced.json) 使用文件保留位址，僅供離線檢查。可執行 `./target/debug/kokorobox-dns check examples/advanced.json`。新增的 `records` 與 `resolution` 都是最外層的選填物件，字串陣列每項一行，不能填入路徑或 MosDNS 指令。

| `records` 欄位 | 語法與處理 |
|---|---|
| `hosts` | `nas.home.arpa 192.0.2.5 2001:db8::5`。精確匹配，僅接受一筆主機名配一個或多個位址。未設定的記錄類型回空答案，不轉發。 |
| `local_rr` | 開發版支援[自訂 TTL 的 A／AAAA](#本地位址與-ttl)、[TXT 及 MX](#本地-txt-及-mx)、[SRV](#本地-srv-服務探索)、[HTTPS 與 SVCB](#本地-https-與-svcb-服務記錄)、[CAA](#本地-caa-記錄)、[NS](#本地-ns-記錄)、[SOA](#本地-soa-記錄)。TXT、MX、HTTPS、SVCB、CAA、NS 及 SOA 可與同名的精確 Hosts 並存。 |
| `wildcard_hosts` | `*.lab.home.arpa 192.0.2.7 2001:db8::7`。僅限最左側一個完整標籤，固定後綴至少兩段，不能重複，最多 256 筆。 |
| `ptr` | `192.0.2.5 nas.home.arpa`。IPv4／IPv6 位址各自明列，TTL 預設 60 秒。開發版可在行尾加 `ttl=300`。找不到本地記錄時預設回 REFUSED。 |
| `ptr_nxdomain` | 開發版選填反向區後綴陣列，例如 `["127.in-addr.arpa","ip6.arpa"]`。靜態 PTR 優先，命中此區的其餘 PTR 回 NXDOMAIN。未命中仍拒絕，不向上游轉發。 |
| `disable_hosts` | 選填布林值，預設 `false`。設為 `true` 暫停固定解析及其衍生 PTR，保留記錄、手動 PTR 和私有區保護。 |
| `ptr_from_local_rr` | 開發版選填布林值，預設 `false`。從 `local_rr` 的精確 A／AAAA 產生靜態 PTR，沿用位址的 TTL。 |
| `ptr_from_hosts` | 選填布林值，預設 `false`。開啟後從 `hosts` 的每個 IPv4／IPv6 位址產生靜態 PTR。明列的 `ptr` 優先，別名不參與。 |
| `redirects` | `files.home.arpa nas.home.arpa`。單次精確改寫，回覆含 CNAME。來源不可與精確 Hosts 或 `local_rr` 同名。禁止串接與循環。來源或目標涉及私有區時，目標須有啟用的精確紀錄。 |
| `private_domains` | 額外保護的後綴，如 `office.example`。內建 `local`、`home.arpa`、`in-addr.arpa`、`ip6.arpa`。區內未指定的名稱回 REFUSED。 |

#### 手動 PTR 與位址反查

**0.4.0 之後的開發版**。在 Web「本地紀錄 → 反向解析」每行填一個單播位址和主機名。行尾可選填 `ttl=N`，N 為 0–86400 的十進位整數秒，不加正負號、前導零或單位。省略時沿用 60 秒。0 會原樣回覆。每個 IP 只能明列一次，IPv6 不同寫法仍視為同一位址。手動值只控制反查，優先於兩種自動來源，不改正查 TTL。

```json
{
  "records": {
    "ptr": [
      "192.0.2.7 nas.home.arpa ttl=0",
      "2001:db8::7 node.home.arpa ttl=86400",
      "192.0.2.8 old.home.arpa"
    ],
    "ptr_nxdomain": ["2.0.192.in-addr.arpa"]
  }
}
```

在「試算草稿分流」、批次驗收或 CLI `explain`、`route-check` 選 PTR，可直接輸入 IPv4 或 IPv6。程式在本機轉成反向名稱，也接受原有反向名稱。位址不加方括號、區域代號或埠，不接受 IPv4 映射 IPv6。試算不送封包。

```text
192.0.2.7 PTR static_ptr ptr_target=nas.home.arpa ptr_source=manual ptr_ttl=0s via=none
2001:db8::7 PTR static_ptr ptr_target=node.home.arpa ptr_ttl=86400s
8.2.0.192.in-addr.arpa PTR static_ptr ptr_ttl=60s ptr_target=old.home.arpa
192.0.2.9 PTR nxdomain ptr_ttl=none
2001:db8::8 PTR refused via=none
```

`ptr_target` 限預期為 `static_ptr` 的 PTR 案例，可核對手動或衍生的單一主機名，忽略大小寫和一個尾點。目標不符或沒有靜態反查時回報 `ptr_target_mismatch=true`。試算結果不列出目標名稱，輸入和草稿仍含原文。試算只檢查編譯結果，無法證明運行中的服務或 AGH 已採用設定。

「運行狀態 → 實際查詢」及下列指令會向啟動策略的回環監聽埠送出請求，直接顯示回覆名稱和 TTL。輸入的 IP 只用於組合問題，不會連線到該位址。此路徑略過 AGH，另需核對前端的私有反查轉送與快取。

```sh
kokorobox-dns query runtime/policy.web/session.json 192.0.2.7 PTR udp
kokorobox-dns query runtime/policy.web/session.json 2001:db8::7 PTR tcp
```

#### 從本地位址產生 PTR

**0.4.0 之後的開發版**。若希望正查與反查一起維護，在 Web「本地紀錄 → 反向解析」勾選「從本地 A／AAAA 產生 PTR」，或在下節範例的 `records` 內加入 `"ptr_from_local_rr": true`。此開關預設關閉，與 `ptr_from_hosts` 分開控制。

- 每個位址各產生一筆 PTR。手動 `ptr` 優先，預設 60 秒。精確 Hosts 衍生的 PTR 固定 60 秒，`local_rr` 衍生的 PTR 則沿用各自的 0–86400 秒。停用 Hosts 不影響後者。別名、萬用字元、TXT、MX、SRV、HTTPS 和 SVCB 不參與。
- 若啟用的來源中有多個名稱共用同一 IP，請以 `ptr` 指定反查名稱，否則策略檢查失敗。靜態反查先於 `ptr_nxdomain` 和過濾。即使正查遭封鎖，反查仍可能顯示該名稱。
- 在下節範例開啟此選項後，可用 `route-check` 或 Web 批次試算核對下列三筆。第一筆有明列反查，第二筆沿用 A 的零秒，第三筆沒有靜態反查。

```text
11.2.0.192.in-addr.arpa PTR static_ptr ptr_source=manual ptr_ttl=60s
12.2.0.192.in-addr.arpa PTR static_ptr ptr_source=local_rr ptr_ttl=0s
13.2.0.192.in-addr.arpa PTR refused ptr_source=none ptr_ttl=none
```

試算對照策略和編譯結果，不顯示反查目標，也不能證明前端實際回覆。回環實測中，AGH v1.0.3 關閉私有反查轉送時直接回 NXDOMAIN。將 `dns.use_private_ptr_resolvers` 開啟且 `dns.local_ptr_upstreams` 明列隔離後端後，獨立的 UDP、TCP 查詢都取得 PTR。若剛用 UDP 查完同一名稱，立即沿用同一交易 ID 改查 TCP，曾在 AGH 收到 NXDOMAIN，未觀察到後端轉送。排查時請用獨立交易分別核對前後端。儲存草稿不會修改 AGH 或運行中的 DNS。

#### 本地位址與 TTL

**0.4.0 之後的開發版**。若同一個服務的 IPv4 經常變更、IPv6 相對穩定，可為兩種位址設定不同的保留時間。在 Web「本地紀錄 → 固定解析 → 本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA」每行填一筆，或將以下內容合併至策略。預覽與儲存只影響草稿。

```json
{
  "records": {
    "local_rr": [
      "app.home.arpa 0 A 192.0.2.11",
      "app.home.arpa 0 A 192.0.2.12",
      "app.home.arpa 300 AAAA 2001:db8::11",
      "v4.home.arpa 60 A 192.0.2.15"
    ],
    "ptr": ["192.0.2.11 app.home.arpa"]
  }
}
```

- 格式為完整主機名、TTL、大寫類型和一個單播位址，欄位間用一個空格。名稱至少兩段，省略尾點，不含底線或萬用字元。A 用 IPv4，AAAA 用 IPv6，不接受 IPv4 映射位址。TTL 為 0–86400 整數秒。同名同類型最多四筆，TTL 須一致，位址正規化後不可重複。
- `hosts` 和 `local_rr` 的 A／AAAA 不可共用名稱，即使暫停 Hosts 或分別填了不同位址類型。從 Hosts 搬移時，請在同一草稿移除原列並補齊兩種位址。停用 Hosts 不會停用 `local_rr`。若原本使用 `ptr_from_hosts`，搬移後可選用 `ptr_from_local_rr`，或用 `ptr` 明列需要保留的反查。
- 私有區保護、原名與轉址目標過濾仍優先。精確名稱缺少所查類型時回空答案，不從萬用字元或上游補查。停用上游 AAAA、轉送快取和上游 TTL 上限不影響本地位址。AGH 可另行攔截、重寫或快取。
- 在 Web 分流試算或 `route-check` 核對以下案例。第一行的 0 秒是有效 TTL，第三行的 0 筆代表缺少 AAAA。筆數與 TTL 都符合仍可能填錯位址。請用受管實例的手動查詢核對實際內容。

```text
app.home.arpa A static local_rr=0s local_count=2 via=none
app.home.arpa AAAA static local_rr=300s local_count=1
v4.home.arpa AAAA static local_rr=nodata local_count=0
11.2.0.192.in-addr.arpa PTR static_ptr local_rr=none local_count=none
```

[核心測試](../tests/trusted.py) 以 UDP 和 TCP 查詢多筆位址、別名、PTR 與缺少類型，並檢查合成上游沒有收到本地查詢。[雙核心測試](../tests/agh.py) 在前端快取關閉時核對 0 和 86400 秒的回覆及 AGH 過濾與重寫優先序。這些測試無法保證其他前端或用戶端的快取期限。

#### 本地 SOA 記錄

**0.4.0 之後的開發版**。若內網工具會向解析器查詢某個名稱的 SOA，可設定固定回答，並在更換策略前核對序號。Web「本地紀錄 → 固定解析」可逐行編輯 `local_rr`。儲存只會建立草稿。以下範例可合併到 `examples/policy.json` 的副本做離線試算。

```json
{
  "records": {
    "hosts": ["office.home.arpa 192.0.2.10", "ns1.home.arpa 192.0.2.11"],
    "local_rr": [
      "office.home.arpa 60 NS ns1.home.arpa",
      "office.home.arpa 60 SOA ns1.home.arpa admin.office.home.arpa 42 3600 600 86400 0"
    ]
  }
}
```

每個名稱只接受一筆 SOA，欄位用單一空格分隔。

| 欄位 | 範例與限制 |
|---|---|
| 名稱、TTL、類型 | `office.home.arpa 60 SOA`。精確名稱，TTL 可為 0–86400 秒。 |
| 主伺服器 MNAME | `ns1.home.arpa`。至少兩段的 ASCII 主機名，省略尾點，不接受 IP 或策略中的轉址來源。 |
| 信箱 RNAME | `admin.office.home.arpa` 代表信箱 `admin@office.home.arpa`。首段保留大小寫，後接至少兩段的網域，省略尾點。只接受簡單主機名格式，不接受 @ 或跳脫字元。 |
| SERIAL | `42`。由操作者指定，不自動遞增。 |
| REFRESH、RETRY、EXPIRE、MINIMUM | `3600 600 86400 0`，單位為秒。這四項及序號都須是 0–4294967295 的十進位整數。零值有效。 |

Web 批次試算與 CLI `route-check` 可用以下五行核對。每行可選 `soa_serial=` 比對序號，或用 `soa=` 依上表順序比對七個資料欄位，另以 `local_rr=` 核對記錄 TTL。缺少本地 SOA 時，預期序號為零也會失敗。單筆試算只列筆數、TTL、序號與計時值。批次差異以 `soa_serial_mismatch` 或 `soa_mismatch` 標示，均不回顯主伺服器與信箱。

```text
office.home.arpa SOA static soa_serial=42 local_rr=60s local_count=1 cache=none
office.home.arpa SOA static soa=ns1.home.arpa:admin.office.home.arpa:42:3600:600:86400:0
office.home.arpa NS static ns=ns1.home.arpa
office.home.arpa A static local_rr=none
child.office.home.arpa SOA refused
```

**影響範圍**　精確名稱未配置的類型在本地回空答案，請另外保留所需的 A／AAAA 或 Hosts。子網域沿用原有分流與私有區規則。這筆 SOA 僅用於 Answer，不會自動加入負面回覆的 Authority。MINIMUM 不會設定 MosDNS 或 AGH 的快取時間。沒有區域傳送、同步、授權委派或自動刷新。

試算不會送出查詢。「運行狀態 → 實際查詢」會顯示完整的 SOA，包括信箱，請勿放入機密。[雙核心測試](../tests/agh.py) 在 AGH 關閉快取的隔離環境核對 UDP／TCP、TTL 和欄位邊界，並區分本地空答案與[上游的負面 SOA](#查詢-ns-與-soa-記錄)。若 UDP 回覆被截斷，請以 TCP 重查。

#### 本地 NS 記錄

**0.4.0 之後的開發版**。如果內網工具查詢 `office.home.arpa` 的 NS，可讓 MosDNS 直接回覆指定的名稱伺服器。在 Web「本地紀錄 → 固定解析」把以下 `local_rr` 的內容逐行填入本地記錄欄位，兩筆主機位址則填入固定解析。儲存只建立草稿。若要從 CLI 離線試算，可將下列欄位合併到 `examples/policy.json` 的副本。

```json
{
  "records": {
    "hosts": ["ns1.home.arpa 192.0.2.1", "ns2.home.arpa 192.0.2.2"],
    "local_rr": [
      "office.home.arpa 60 NS ns1.home.arpa",
      "office.home.arpa 60 NS ns2.home.arpa",
      "office.home.arpa 0 A 192.0.2.10"
    ]
  }
}
```

- 每行填查詢名稱、TTL 秒數、`NS` 和一個目標，欄位以單一空格分開。兩個名稱都使用至少兩段的 ASCII 主機名，不加尾點。目標不可填 IP、萬用字元或策略中已知的轉址來源。每個名稱最多四筆 NS，大小寫不同視為同一目標，不可重複，TTL 必須相同且為 0–86400 的整數。
- 過濾仍可先攔截。精確 Hosts 可與 NS 並存，停用 Hosts 不會停用 NS。**只填 NS 會使同名未列出的類型在本地回空答案**。要保留同名位址，請一併配置 A／AAAA 或精確 Hosts。
- 這只提供精確名稱的 Answer。子網域仍依既有私有區、過濾和分流規則處理，不會改向上述主機查詢。目標位址需另外配置或解析。沒有自動補入的 glue 記錄、權威委派、SOA 自動產生或區域傳送，也不探測目標服務。

在 Web 批次試算或 CLI `route-check` 核對下列案例。目標順序不限，缺少、多出或替換任一目標都會失敗。單筆試算顯示筆數和 TTL，批次不符時回報 `ns_mismatch`，兩者均不列出目標。試算不會送出 DNS 查詢。

```text
office.home.arpa NS static ns=ns2.home.arpa,ns1.home.arpa local_rr=60s local_count=2 cache=none
office.home.arpa A static local_rr=0s local_count=1
office.home.arpa SOA static local_rr=nodata local_count=0
ns1.home.arpa A static local_rr=none
child.office.home.arpa NS refused
```

「運行狀態 → 實際查詢」會顯示真實回答中的目標。若 UDP 回覆被截斷，請用 TCP 重查。[雙核心回環測試](../tests/agh.py) 使用 MosDNS v5.3.4 和 AGH v1.0.3，關閉 AGH 快取，比對 UDP／TCP 及未委派子網域的轉送。實際前端仍可能快取或改寫回答。

#### 本地 CAA 記錄

**0.4.0 之後的開發版**。要在內網模擬簽發者設定，可在 Web「本地紀錄 → 固定解析」的本地記錄欄位加入以下 `local_rr` 各行。儲存只建立草稿。此處只回答精確名稱的 DNS 查詢，不發布公用記錄、不查父網域、不判定憑證能否簽發。

```json
{
  "records": {
    "hosts": ["office.home.arpa 192.0.2.9"],
    "local_rr": [
      "office.home.arpa 0 CAA 0 issue ca.test",
      "office.home.arpa 0 CAA 128 issuewild ;",
      "lab.home.arpa 86400 CAA 0 issue ;"
    ]
  }
}
```

- 每行依序填名稱、TTL 秒數、`CAA`、旗標（`0` 或 `128`）、小寫標籤（`issue` 或 `issuewild`）和簽發者。欄位以單一空格分隔。名稱和簽發者網域使用至少兩段的 ASCII 主機名，省略尾點。空簽發者填單獨的 `;`，由編譯器加引號。這是一筆有值的記錄，與 NODATA 有別。不支援參數、`iodef`、自訂標籤或其他旗標。
- 同名最多四筆 CAA，共用 0–86400 秒的 TTL。同標籤不可重複指定同一簽發者，也不可混用空簽發者與網域。不同標籤各自設定。試算的 `issue` 與 `issuewild` 筆數均包含空簽發者。
- 過濾可先攔截查詢。精確 Hosts 仍可回答 A／AAAA，停用 Hosts 不會停用 CAA。若只填 CAA，其他未配置類型在本地回覆空答案，**不會再向上游查同名位址**。如需保留同名網站的解析，請一併設定本地位址。轉送用的 TTL 上限與快取不套用到本地回答。

以下五行可用於 Web 批次試算或 CLI `route-check`。只有預期 `CAA static` 才能加 `caa=`。用冒號分隔旗標、標籤、簽發者，多筆以逗號分隔，不加空格。逐筆比對完整集合，忽略排列和網域大小寫。缺少、多出或不符都回報 `caa_mismatch=true`。試算結果不列簽發者名稱，輸入、策略、核心設定與實際查詢仍可見原始資料。

```text
office.home.arpa CAA static caa=128:issuewild:;,0:issue:ca.test local_rr=0s local_count=2 via=none
office.home.arpa A static local_rr=none
lab.home.arpa CAA static caa=0:issue:; local_rr=86400s local_count=1
lab.home.arpa A static local_rr=nodata
unknown.home.arpa CAA refused
```

[雙核心回環測試](../tests/agh.py) 以 MosDNS v5.3.4 和關閉前端快取的 AGH v1.0.3 比對 UDP／TCP 回覆。實際前端仍可能過濾、改寫或快取記錄。「運行狀態 → 實際查詢」直接查詢受管後端，詳見[查詢 CAA 記錄與快取隔離](#查詢-caa-記錄與快取隔離)。

#### 本地 HTTPS 與 SVCB 服務記錄

**0.4.0 之後的開發版**。要讓支援服務探索的用戶端取得非標準連接埠或可用協定，可在「本地紀錄 → 固定解析 → 本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA」每行填一筆，或合併下例。儲存草稿不會套用到執行中的服務。

```json
{
  "records": {
    "hosts": ["office.home.arpa 192.0.2.7 2001:db8::7"],
    "local_rr": [
      "office.home.arpa 0 HTTPS 1 . alpn=h2,h3 port=8443",
      "office.home.arpa 0 HTTPS 2 spare.home.arpa port=65535",
      "_dns.home.arpa 60 SVCB 1 ns.home.arpa alpn=dot,doq port=853",
      "edge.test 30 HTTPS 1 ."
    ]
  }
}
```

- 每列依序為名稱、TTL 秒數（0–86400）、大寫類型、優先值、服務目標及選填參數。欄位間用一個空格。同名同類型最多四筆，TTL 須一致，正規化後不可重複。
- 僅支援 ServiceMode。優先值與選填的 `port` 均為 1–65535 的十進位整數，不加正號或前導零。較小優先值較優先，用戶端決定如何選擇。目標 `.` 代表記錄本身。名稱含底線時必須指定主機。名稱及指定主機至少兩段，省略尾點。
- `alpn` 與 `port` 各至多一次，順序不限。ALPN 用逗號分隔 1–8 個不同的協定識別碼，區分大小寫，每個限 1–32 個 ASCII 英數字或 `-./`，不加引號。不接受優先值 0 的 AliasMode、位址提示、ECH、其他參數或任意區域檔語法。
- 過濾、私有區保護及轉址仍然適用。可與精確 Hosts 同名。停用 Hosts 仍保留這些服務記錄。精確名稱缺少所查類型時回空答案，不向萬用字元或上游補查。AGH 可能先攔截或快取。請另行設定並核對服務主機的 A／AAAA。
- Web 與 CLI 試算只顯示目標類別、筆數和 TTL。批次用 `binding=owner` 核對全為 `.`，`target` 核對全為明列主機，`mixed` 核對兩者並存。明列與原名相同的主機也算 `target`。`none` 只表示這次查詢沒有本地服務記錄答案，請搭配路徑及 `local_rr=` 區分空答案、其他類型與轉送。

```text
office.home.arpa HTTPS static binding=mixed local_rr=0s local_count=2 via=none
office.home.arpa SVCB static binding=none local_rr=nodata
office.home.arpa A static binding=none local_rr=none
_dns.home.arpa SVCB static binding=target local_rr=60s
edge.test HTTPS static binding=owner local_rr=30s
```

試算不發出查詢。要確認 DNS 回覆的實際參數，請在受控實例[手動查詢 HTTPS 與 SVCB](#查詢-https-與-svcb-記錄)。提供記錄不會開啟服務埠或改變 MosDNS 的上游。DNS 回答無法證明目標可用、TLS 憑證有效或用戶端採用了這些參數。

#### 本地 SRV 服務探索

**0.4.0 之後的開發版**。服務探索可以讓用戶端從 DNS 取得一組主機和連接埠。在「本地紀錄 → 固定解析 → 本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA」每行填入一筆，或合併以下策略。儲存草稿不會套用到執行中的服務。

```json
{
  "records": {
    "hosts": ["one.home.arpa 192.0.2.10", "two.home.arpa 192.0.2.11"],
    "local_rr": [
      "_sip._tcp.home.arpa 60 SRV 10 5 5060 one.home.arpa",
      "_sip._tcp.home.arpa 60 SRV 20 0 5061 two.home.arpa",
      "_sip._udp.home.arpa 0 SRV 0 0 0 ."
    ]
  }
}
```

- 名稱採 `_服務._tcp.網域` 或 `_服務._udp.網域`，網域至少兩段。名稱及一般目標省略尾點。各欄用一個空格分隔，TTL 為 0–86400 秒。同名最多四筆不同的 SRV，TTL 須一致。可另設同名 TXT。
- `SRV` 後依序為優先值、權重、連接埠及目標。前兩者為 0–65535，埠為 1–65535。用戶端優先考慮較小的優先值，同優先值才依權重選擇。不要依賴回覆順序。目標應有自己的 A 或 AAAA，請另行配置並核對。編譯器只檢查格式，不會查詢或連線驗證目標。
- 單獨使用 `0 0 0 .` 明確標示服務不可用。這是一筆 SRV 回答，不能和同名服務目標混用。精確名稱上缺少所查類型時回空答案，不送往上游。私有區未列出的名稱仍受原有防護。AGH 若先行過濾或快取，可能看不到最新的本地答案。
- 對轉送的查詢可用 `remote qtype:SRV full:_sip._tcp.video.test`、`||_sip._tcp.video.test^$dnstype=SRV` 及 `"cache_bypass_types": ["SRV"]` 分別做分流、過濾和略過快取。過濾仍先於本地紀錄及分流。SRV 指向的主機名稱不繼承原查詢的分流或快取選項。
- Web 試算及 CLI `explain` 只顯示筆數、TTL 和目標設定狀態，不列出目標。批次的 `srv=targets` 要求配置目標，`srv=unavailable` 要求明確停用，`srv=none` 表示無本地 SRV 資料，請同時核對路徑。以下案例使用上方策略。

```text
_sip._tcp.home.arpa SRV static local_rr=60s srv=targets via=none
_sip._udp.home.arpa 33 static local_rr=0s srv=unavailable
_sip._tcp.home.arpa AAAA static local_rr=nodata srv=none
```

若已啟動此策略，可在「運行狀態」手動查詢 SRV，或執行 `kokorobox-dns query runtime/policy.web/session.json _sip._tcp.home.arpa SRV tcp`。查詢會顯示實際目標。此功能不做連線探測、自動故障切換、mDNS 廣播或完整 DNS-SD 瀏覽。

#### Null MX 與郵件主機優先值

**0.4.0 之後的開發版**。要保留內網站台的位址，同時明示該名稱不收信，可在 Web「本地紀錄 → 固定解析」為站台加入一筆 `MX 0 .`。保留同名 Hosts 或本地 A／AAAA。只設定 MX 的精確名稱對缺少的其他類型回空答案，不再向上游補查。儲存草稿不會套用至運行中的服務。

```json
{
  "records": {
    "hosts": ["office.home.arpa 192.0.2.9"],
    "local_rr": [
      "office.home.arpa 0 MX 0 .",
      "team.home.arpa 300 MX 10 mail.test",
      "team.home.arpa 300 MX 10 relay.test",
      "team.home.arpa 300 MX 100 backup.test",
      "info.home.arpa 60 TXT local"
    ]
  }
}
```

- `MX 0 .` 是一筆 Null MX，須為該名稱唯一的 MX。可與同名 TXT 等其他類型共存。`MX 0 mail.test` 則指定了一台一般郵件主機。TTL 仍可設為 0–86400 秒，同名 MX 使用相同 TTL。
- 在 Web 試算或 CLI `explain` 選 MX。Null MX 會顯示 `local_rr.mx.mode="null"`。一般 MX 顯示 `mode="targets"`、最低優先值 `minimum` 與該值的記錄筆數 `preferred`。上例的 team 有兩筆並列首選，沒有指定兩者的先後，也沒有測試投遞。
- Web 批次試算與 CLI `route-check` 可用 `mx=null` 或列出全部優先值和主機。名稱省略尾點，排列與大小寫不影響比對。缺少、多出、主機或優先值不符都回報 `mx_mismatch=true`。試算報告不列出郵件主機名，輸入、策略、草稿與實際查詢仍可見原文。

```text
office.home.arpa MX static mx=null local_count=1 local_rr=0s via=none
office.home.arpa A static local_rr=none
team.home.arpa MX static mx=100:backup.test,10:relay.test,10:MAIL.test local_count=3 local_rr=300s
info.home.arpa MX static local_rr=nodata local_count=0
unknown.home.arpa MX refused
```

「運行狀態 → 實際查詢」只在成功、未截斷且唯一答案為所查名稱的 `0 .` 時加上 Null MX 提示。空答案不代表網域明示不收信。試算的 `local_rr=nodata` 表示本地名稱缺少該類型。實測 MosDNS v5.3.4 回覆沒有 SOA 時，查詢 JSON 顯示 `NOERROR` 和 `answer_count=0`。

[雙核心測試](../tests/agh.py) 用獨立回環的 MosDNS 與 AGH v1.0.3（前端快取關閉）核對本地回覆。另以啟用 `retry_nodata_types=["MX"]` 的群組查合成上游，主批回 Null MX 時不因缺記錄而備援，零筆答案時才查第二批。測試沒有連線到郵件主機，也未變更公開 DNS。

#### 本地 TXT 及 MX

**0.4.0 之後的開發版**。在「本地紀錄 → 固定解析 → 本地 A／AAAA／TXT／MX／SRV／HTTPS／SVCB／CAA」每行輸入一筆，或將下例合併至策略。Web 儲存只產生草稿，必須另外啟用新設定才會改變查詢結果。省略或清空清單可保留原本的解析行為。

```json
{
  "records": {
    "hosts": ["mail.home.arpa 192.0.2.9"],
    "local_rr": [
      "office.home.arpa 300 MX 10 mail.home.arpa",
      "office.home.arpa 0 TXT v=spf1 -all",
      "_dmarc.office.home.arpa 60 TXT v=DMARC1; p=reject"
    ]
  }
}
```

- 欄位間使用單一空格。名稱至少兩段，省略結尾的點。TXT 名稱可在標籤開頭加底線。TTL 為 0–86400 秒，同名同類型須一致，最多四筆，內容不可重複。
- `TXT` 後填 1–255 位元組的可列印 ASCII，不加引號，不能含雙引號、反斜線或首尾空白。保留內部空格和大小寫。請勿填入機密，策略、核心設定、草稿和實際查詢都能讀到資料。
- 一般 `MX` 後填 0–65535 的優先值和完整郵件主機名。數字較小者優先。不收信的名稱可配置 [Null MX](#null-mx-與郵件主機優先值)。主機位址可另用 Hosts 設定。這些本地紀錄不會發布至公用 DNS，也不支援完整區域檔語法。
- 採用 MosDNS v5.3.4 的 [arbitrary](https://github.com/IrineSistiana/mosdns/blob/b7323188bab1ea742538aeccb31b692bc4967d1b/plugin/executable/arbitrary/arbitrary.go) 回答。私有區保護、原名和轉址目標的過濾仍優先。精確名稱可同時有 Hosts、TXT 和 MX。缺少的類型回空答案，不用萬用字元或上游補查。PTR 仍由反查規則處理。停用 Hosts 不停用 TXT／MX。
- 本地回答不套用轉送快取或 TTL 上限。AGH 仍可攔截或快取。AGH v1.0.3 在本次測試設定中對攔截的 A 回 NXDOMAIN，對攔截的 TXT、MX 回 NODATA。因此從前端收到空答案時，請同時核對 AGH 過濾規則。試算的 `local_rr.count` 與 `local_rr.ttl` 只涵蓋目標類型，不含轉址的 CNAME。MosDNS 轉址後若目標遭封鎖，NXDOMAIN 回覆也可能含原名的 CNAME，不能只看回答筆數判斷成功。空答案預測為 `nodata`，實際查詢若沒有 SOA，會顯示 NOERROR 和零筆回答。大回覆可能截斷，請用 TCP 再查。

以 Web 批次試算或 `route-check` 核對，這些案例不會送出 DNS 封包。

```text
office.home.arpa TXT static local_rr=0s via=none
office.home.arpa MX static local_rr=300s
office.home.arpa AAAA static local_rr=nodata
mail.home.arpa A static local_rr=none
```

#### 固定解析與反查

**萬用字元固定解析**　在 Web「本地紀錄」單獨填寫，或在策略設定 `"wildcard_hosts": ["*.lab.home.arpa 192.0.2.7"]`。`pc.lab.home.arpa` 命中，但 `lab.home.arpa` 與 `deep.pc.lab.home.arpa` 仍會被私有區拒絕。公開區域未命中的名稱按原策略處理。父區的萬用字元不會替另行保護的私有區根名稱建立例外。

過濾和轉址照常執行。精確 Hosts 先於萬用字元，即使只設定 IPv4，查 AAAA 也只回空答案，不向萬用字元或上游補查。萬用字元不產生 PTR，也不能當作私有轉址要求的精確目標。`disable_hosts` 同時停用兩種固定解析。試算顯示 `route=static`、`reason=wildcard_hosts`。IP 在前的匯入檔仍僅接受精確名稱。

例如下列設定會讓 IPv6 的反查指向 `nas.home.arpa`，共用的 IPv4 則依明列記錄指向 `storage.home.arpa`。開啟此功能後，同一位址對應多個主機時必須填寫 `ptr`，否則檢查失敗。啟用前請確認允許本機客戶端反查這些名稱，包括過濾規則涵蓋的名稱。

```json
{
  "records": {
    "hosts": ["nas.home.arpa 192.0.2.5 2001:db8::5", "backup.home.arpa 192.0.2.5"],
    "ptr_from_hosts": true,
    "ptr": ["192.0.2.5 storage.home.arpa"]
  }
}
```

在 Web「本地紀錄」勾選「停用固定解析」可保留清單，切換前先用 `explain` 或試算檢查路徑。非私有名稱可能改由上游解析，內網名稱請先列入私有區。停用時仍核對 Hosts 格式，依賴固定目標的私有轉址會使驗證失敗。重新啟用時會重驗共用 IP 的衍生 PTR 衝突。儲存草稿不影響運行中的服務。

反查在產生設定時固定，不讀系統 hosts、DHCP 租約或其他 DNS 服務。更改策略後需要重新產生、檢查並明確啟動新設定。動態私有反查仍交由前端處理。

先處理 PTR、localhost 與私有區保護，再檢查廣告規則。若有轉址，原名和目標都須通過過濾。其後依目標查 hosts、分流、快取及套用上游 TTL 策略。靜態記錄由管理者信任，無上游 IP 檢查。未列出的內網後綴與單標籤名稱可能走預設分流，請明列或先由前端處理。

### 控制上游 AAAA 查詢

預設沿用雙棧解析。在 Web「解析策略」勾選「停止向上游查詢 AAAA」，或在策略的 `resolution` 加入 `"suppress_upstream_aaaa": true`。只在明確啟動新策略後生效。IPv4 專用網路可用此選項減少不需要的轉送。

localhost、私有區、過濾、轉址及 Hosts 仍優先處理。其餘 IN AAAA 在優先規則、分流快取及任何上游之前停止，回 NOERROR 且不產生 AAAA 答案。轉址仍可能帶有別名。`explain` 的預測路徑為 `empty`，原因為 `suppress_upstream_aaaa`。例如用 `example.test AAAA empty -` 驗收。未開啟或明確設為 false 都保留舊設定輸出。

這個選項不調整系統 IPv6、上游撥號位址、IPv6 PTR 或 HTTPS／SVCB 內的提示，也不清除 AGH 及用戶端既有快取。即使停止 AAAA，其他查詢仍可能傳回 IPv6 資訊。

#### 按網域控制 AAAA

**0.4.0 之後的開發版**。例如只有某個服務的 IPv6 連線不穩，想讓該服務使用 IPv4，但保留其部分子網域的雙棧解析。到「解析策略」關閉「停止向上游查詢 AAAA」全域開關，在「停止 AAAA 的網域」填入 `v4.test`，在「AAAA 例外網域」填入 `dual.v4.test`。以下是對應的策略片段。

```json
{
  "resolution": {
    "suppress_aaaa_domains": ["v4.test"],
    "aaaa_exceptions": ["dual.v4.test"]
  }
}
```

- **只停用指定範圍**　全域開關關閉或省略時，`v4.test` 和 `shop.v4.test` 的 AAAA 回空答案，`notv4.test` 不受影響。`dual.v4.test` 及其子網域沿用正常分流。兩份清單都留白則維持雙棧。
- **全域停用，保留少數例外**　開啟 `suppress_upstream_aaaa`，清空 `suppress_aaaa_domains`，只填 `aaaa_exceptions`。例外只略過 AAAA 限制，不會繞過私有區、過濾、固定解析或後續 IP 檢查，也不保證能取得 IPv6 位址。
- **輸入限制**　每行一個至少兩段的 ASCII 網域，含子網域，忽略大小寫，編譯時去重。不接受尾點、萬用字元或 IP。指定模式下，例外必須位於停用範圍內，不可覆蓋整條停用後綴。若同時開啟全域並填入停用清單，預覽與儲存都會拒絕。
- **處理順序**　轉址時比對改寫後的目標。命中停用條件時在分流和快取之前結束，不會觸發群組空位址備援。A 及其他類型照原策略處理。若已有 `$dnstype=AAAA` 封鎖，須另外檢查過濾例外。儲存草稿不會套用至運行中的服務。

套用上述片段至 [範例策略](../examples/policy.json) 的副本後，可在 Web「分流試算」或 `kokorobox-dns route-check POLICY.json` 的標準輸入檢查以下案例。

```text
shop.v4.test AAAA empty - via=none cache=none
shop.v4.test A remote - via=socks5
dual.v4.test AAAA remote - via=socks5
notv4.test AAAA remote - via=socks5
```

`explain` 以 `reason=suppress_aaaa_domains` 區分清單停用，原全域停用仍顯示 `suppress_upstream_aaaa`。確實命中例外並繼續時加上 `aaaa_exception=true`。離線試算不發出查詢，無法確認前置 AGH 或客戶端是否已經快取答案。

### 回應 IP、灰名單與快取

| `resolution` 欄位 | 語意 |
|---|---|
| `deny_ips` | 任一上游最終 Answer 區的 A／AAAA 命中時，捨棄整包並回 SERVFAIL，不把該答案存入快取。 |
| `gray_domains` | 明確同意先向本地查詢 A／AAAA 的後綴。其他類型走境外路徑，前置保護仍適用。 |
| `local_ips`、`remote_ips` | 適用於灰名單、gray 及 fallback 預設路徑。前者必填，後者可選，重疊時優先向境外重查。接受單一 IP 或網路位址對齊的 IPv4／IPv6 CIDR。IPv4 請直接用點分十進位。 |
| `cache_ttl_limits` | 開發版選填[分網域快取寫入 TTL 上限](#分網域快取寫入-ttl-上限)，例如 `["api.example 15"]`。 |
| `cache_ttl_max` | 選填 1 至 86400 秒。[限制後端快取 TTL](#限制後端快取-ttl)，僅適用於可快取的 NOERROR 回覆。 |
| `local_cache_entries`、`remote_cache_entries`、`gray_cache_entries`、`fallback_cache_entries` | 開發版可分別指定[內建路徑快取筆數](#內建路徑快取筆數)。 |
| `cache_entries` | 各分支的預設快取筆數，0 或省略為停用，最多 1,000,000 筆／分支。建議正數用 64 的倍數，詳見[群組覆寫及小容量限制](#群組快取筆數)。預設不寫入磁碟，不使用過期答覆。核心也可能快取負面結果。 |
| `cache_bypass_rules` | 開發版選填[網域和類型快取規則](#按網域和類型略過快取)，例如 `["TXT verify.example"]`。 |
| `ddns_limits` | 開發版選填後綴和 TTL 秒數清單，與共用清單重疊取最短值。詳見[分網域 DDNS 上限](#分網域-ddns-上限)。 |
| `ddns_domains`、`ddns_ttl` | 動態網域後綴與 1–3600 秒上限需一起提供。跳過本服務的路由快取，只縮短較長的上游 TTL。客戶端或前端仍可另行快取。 |

**灰名單會向本地上游透露查詢名稱。** 需保密的名稱請在優先規則最前方指定 remote，或確認 `remote_domains` 未被更早的規則覆蓋。灰名單僅在本地回覆 NOERROR、有要求的記錄類型，且 Answer 內全部 A／AAAA 都屬於 `local_ips`、都未命中 `remote_ips` 或 `deny_ips` 時採用。其餘回覆（含混合 IP、空答案和 NXDOMAIN）丟棄後由境外重新查詢，境外結果仍套用 `deny_ips`。本地 TLS 失敗時停止，不以境外重查掩蓋連線錯誤。境外失敗也不回用已丟棄的答案。

核心的 [resp_ip](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/matcher/resp_ip/resp_ip.go) 是任一位址命中，因此編譯器計算本地清單的補集，依 [netlist 的映射方式](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/pkg/matcher/netlist/list.go) 排除 IPv6 範圍中的 IPv4 映射區。IPv4 映射位址按 IPv4 策略判斷。大量零散位址會增加產生檔大小，請先檢查實際資源用量。

### 即時清除快取的限制

**尚未支援即時清除。** MosDNS v5.3.4 [快取外掛](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/cache/cache.go#L299-L318)提供 `GET /plugins/<tag>/flush`，同時註冊匯出和匯入。該動作只清一個外掛實例，無法原子清除所有路由或防止進行中的請求重新填入。它使用[共用 HTTP 服務](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/coremain/mosdns.go#L60-L80)及[管理路由](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/coremain/mosdns.go#L153-L180)，沒有只限監督程序使用的認證或私有通道。只綁回環仍可從其他本機程序直接存取，KokoroBox 的管理金鑰不能保護另一個 HTTP 服務。因此產生的設定不啟用核心 API，也沒有即時清除按鈕。冷啟動和略過快照都不會改變運行中的快取。

在 Rocky 8.10 的一次性無外網命名空間中，單獨啟動 v5.3.4 測試核心並明確開啟其 HTTP 服務。只放入合成 localhost 記錄，無金鑰的清除請求讓快取筆數從 1 變成 0，下一次查詢又回到 1。此驗證僅限獨立測試核心，未接觸正式執行個體。

### 開發版的快取持久化

預設只用記憶體。需要跨重啟保留快取時，先在策略設定 `"resolution": {"cache_entries": 4096}`（如已有其他欄位請合併），按一般流程產生並核對設定。再為每個實例準備專用空目錄，由執行帳號擁有，權限 0700，使用無符號連結的絕對路徑。範例假設已完成 render 且目前目錄可信。

```sh
mkdir -m 700 runtime/cache
"$bin" run runtime/policy.json runtime/mosdns.json /absolute/path/to/mosdns \
  --cache-dir "$(pwd -P)/runtime/cache"
```

- `--cache-dir` 只供 `run`，可搭配管理頁或 `--no-web`。代理覆寫仍須放最後。Web 草稿不能指定寫入路徑。停用時省略此選項，磁碟上的舊快照會保留。要確保冷啟動，可改用新的空目錄。
- **本次強制冷啟動**　在 `run` 的 `--cache-dir DIR` 後加 `--cold-start`。舊快照通過檔案安全檢查後即消耗，不會載入。即使接著核心啟動失敗也不會復原。正常結束仍會寫入新的快照。適用於有管理介面或 `--no-web` 的實例。
- **安排下次冷啟動**　已啟用持久化的受管實例可在 Web「運行狀態 → 服務與策略」按「下次冷啟動」，或用 `kokorobox-dns cache-next runtime/policy.web/session.json cold`。該次停止前可用 `save` 取消。只影響本程序正常停止時是否寫入快照，不會停止服務、清空現有記憶體或變更草稿。操作完成後再停止，請勿同時操作。下次啟動回到預設儲存。狀態欄位 `snapshot_loaded` 表示讀入有效快照，可能完全沒有剩餘有效記錄。`cache_next` 表示正常停止時計畫，不能保證寫檔成功。
- 每條路由各有獨立快取。只保留未過期、沒有截斷且僅含同類 IN A 或 AAAA 答案的回覆。跳過 CNAME、額外區段、零 TTL、NXDOMAIN、NODATA、SERVFAIL 和其他類型。DDNS 繼續繞過快取並受 TTL 上限約束。運行中的負面快取仍由核心控制，v5.3.4 的 NXDOMAIN 可保留 30 秒，SERVFAIL 可保留 5 秒。AGH 與客戶端有各自的快取。
- [MosDNS v5.3.4 的寫檔程式](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/cache/cache.go#L348-L364) 保留絕對期限，省略了 [格式](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/cache/dump.proto) 中的原始存入秒數。[命中處理](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/cache/utils.go) 需要這個值。程式以到期秒數減去最短 TTL 還原，存取快照時均檢查期限，停機也扣時，秒級取整可能提早失效。保持 `lazy_cache_ttl: 0`。上游中斷時僅在有效期內命中，失效後走原分流和錯誤策略。
- 目錄使用互斥鎖。啟動時消耗 `kokorobox-cache-v1`，在私人 `runtime-*` 目錄中產生核心設定副本及分路檔案。監督程序收到停止信號且核心正常結束後才以原子改名發布下一份快照。改名前若寫入失敗，不會發布半份快照，也不會退回已消耗的舊版。改名後若目錄同步失敗，檔案可能已存在，仍無法保證斷電後保留。收到儲存或同步警告時，用 `cache-check` 核對，並預備冷啟動。每份快照最多 16 MiB，每條路由的壓縮檔與解壓資料各限 16 MiB，單一區塊上限 1 MiB。補回存入時間後若區塊超過上限，會依原順序分成小區塊。單筆過大或重編碼後整條路由超限會放棄整份快照，避免產生無法重讀的檔案。這些檢查不限制核心運行中暫存檔的成長。
- SHA-256 涵蓋核心檔案、已核對的產生設定及快照內容。摘要不符、資料損毀或系統時間早於存檔秒數會放棄快照。目錄不安全、檔案為連結、權限異常或鎖定失敗時拒絕啟動。仍需正確系統時間、可信本機帳號與檔案系統。無法識別所有時鐘偏移、同帳號竄改或外部代理設定變更。更換信任環境請使用新空目錄。
- 快照和執行中核心的原始檔案未加密，可包含查詢名稱、地址和設定，原始檔案也可能含負面答案。請勿上傳、納入備份或放進 Web 目錄。異常終止後只在確認實例及子程序都已退出時，檢查並移除該實例遺留的 `runtime-*` 私人子目錄。程序不會載入這些殘留檔。

可在只有回環網卡的 Linux 測試環境執行 `python3 -B tests/persistence.py --core /absolute/path/to/mosdns --openssl /usr/bin/openssl`。測試使用已建置的 `target/debug/kokorobox-dns`、臨時 CA 和本地 DoH、DoT，不需要正式策略或 AGH。另以 1,024 個合成名稱逐筆填入，量測從要求停止到監督程序結束並確認快照存在的耗時，再交替透過 UDP、TCP 逐筆驗證重啟命中及上游請求總數。結果只反映當次測試環境。

### 離線檢查快照

停止的實例可用下列命令檢查下次重啟可用的記錄。使用與 `run` 相同的策略、產生設定、受信任核心、快取目錄及末尾的 `--proxy` 覆寫。檢查會短暫獨占同一把鎖，不啟動核心、不查詢 DNS，也不消耗快照。請避免與啟動同時操作。

```sh
"$bin" cache-check runtime/policy.json runtime/mosdns.json /absolute/path/to/mosdns "$(pwd -P)/runtime/cache"
```

- JSON 的 `state` 為 `ready`（有可用記錄）或 `empty`（格式相容但沒有可用記錄）時退出碼為 0。`eligible` 和 `skipped` 分別統計各路由快照中通過和略過的快取項目，單筆含多個 IP 仍算一筆。儲存時已排除的記錄不再計數。`min_remaining_secs`、`max_remaining_secs` 是當時剩餘有效秒數的範圍，無可用記錄時為 null。
- `missing`、`invalid`（損毀或核心、設定不匹配）、`future`（快照時間較晚）會輸出狀態並以 1 結束。設定核對、權限或鎖定失敗會報錯且不輸出報告。檢查不能證明檔案來源可信。
- 開啟持久化的受管實例可在 Web 運行狀態或 `status` 的 `active.snapshot` 查看啟動時的同類統計。若有快照但指定略過則顯示 `forced`。數字不隨時間更新，檢查與啟動之間仍會過期，實際命中請另以查詢及分支統計核對。

### 本地客戶端的加密入口

在策略最外層加入下列 `client_tls` 欄位即可個別開啟需要的協定。省略整個欄位時只監聽原有 UDP／TCP，啟用後原有回環埠仍保留。名稱及埠僅供示例。

```json
{
  "client_tls": {
    "cert": "/private/path/server-chain.pem",
    "key": "/private/path/server-key.pem",
    "dot_port": 18530,
    "doh_port": 18443,
    "doq_port": 18530
  }
}
```

開發版的 Web「分流與代理」→「監聽與上游」→「本地加密入口」可修改既有 `client_tls` 的三個埠。初次設定須在主機配置憑證、私鑰與至少一個入口。Web 僅讀寫埠欄位，鎖定後清除表單。留白停用個別協定，至少保留一個。全部停用須在策略移除整個區段。

試算和差異預覽會檢查埠衝突，分流策略仍由所有入口共用。草稿只保留原有憑證及金鑰路徑，管理 API 不傳回路徑，也不接受路徑變更。儲存不開啟新埠。用 `check` 核對新檔案配對，透過 `status` 比對啟動埠與草稿埠。實際綁定、憑證內容及用戶端信任須另外驗證。

[入口隔離測試](../tests/tls_draft.py) 可在只有回環的 Linux 測試命名空間執行 `python3 -B tests/tls_draft.py --core /absolute/path/to/mosdns --openssl /usr/bin/openssl`。測試經管理 API 建立草稿，獨立啟動新配對，檢查 DoT、DoH GET／POST、錯誤名稱及 DoQ UDP 埠。另一個隔離的受管實例會以 DoQ 存取上述入口，驗證正確名稱、名稱不符及未知 CA。若 OpenSSL 支援 QUIC，另以獨立用戶端查詢。

| 客戶端入口 | 連線目的地 | 協定及核心插件 |
|---|---|---|
| DoT | `127.0.0.1:18530` TCP | [tcp_server](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/server/tcp_server/tcp_server.go#L76-L101) 加 TLS |
| DoH | `127.0.0.1:18443` TCP | [http_server](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/server/http_server/http_server.go#L74-L128) 加 HTTPS，固定 `/dns-query`，支援 GET、POST |
| DoQ | `127.0.0.1:18530` UDP | [quic_server](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/server/quic_server/quic_server.go#L77-L125)，ALPN 為 `doq` |

- 至少指定一個高埠，省略不需要的埠。DoT 和 DoH 必須使用不同 TCP 埠。DoQ 可共用其埠號，使用 UDP。三者均不能與 `listen_port` 相同。
- 共用一組 PEM 伺服器憑證鏈及對應私鑰。兩個檔案都要是可讀、非空、非符號連結的絕對路徑。憑證不可由群組或其他使用者寫入，私鑰只允許檔案擁有者存取，建議 0600。使用私有目錄，勿將私鑰加入 Git。設定只保存路徑。離線檢查不解析 PEM、不比對金鑰或檢查到期日。核心載入憑證後仍需用客戶端驗證。
- 例如憑證 SAN 為 `dns.example`，客戶端應指定連線 IP `127.0.0.1`，保留驗證主機名與 SNI `dns.example`，DoH URL 使用 `https://dns.example:18443/dns-query`。只在客戶端指定可信 CA，勿停用憑證驗證。避免讓此主機名依賴同一解析服務做 bootstrap。
- 所有入口共用同一策略。依 [RFC 6761 §6.3](https://www.rfc-editor.org/rfc/rfc6761.html#section-6.3)，`localhost` 和其子網域保留給本地解析，A 回應 `127.0.0.1`，AAAA 回應 `::1`，不送往上游。策略清單不接受覆蓋這個後綴。
- 直接連入這些入口會繞過 AdGuard Home 的過濾和客戶端統計。需要這些功能時，仍由 AGH 接收用戶端查詢。加密入口不會改變 `local`、`remote`、`remote_path` 的上游選擇。沒有用戶端憑證認證、憑證申請或自動續期。DoQ 上游須獨立配置，僅支援直連。

## KokoroBox CLI 快捷代理

在 Linux 以一般使用者執行。CLI 的 Mihomo 在 IPv4 回環提供 HTTP／SOCKS 混合代理，預設值 7890 可以改變。使用 [CLI 的一般使用者狀態介面](https://github.com/amamiyakokoro/KokoroBox-CLI/blob/dev/docs/shell.md) 時，DNS 不需讀取控制器密鑰或匯入 shell 變數。

```sh
bin=./target/debug/kokorobox-dns
policy=runtime/policy.json

# on 從本次 CLI 狀態讀取實際埠
kokorobox status --json | "$bin" render "$policy" runtime/via-cli.json --proxy on
kokorobox status --json | "$bin" check "$policy" runtime/via-cli.json --proxy on
kokorobox status --json | "$bin" run "$policy" runtime/via-cli.json /absolute/path/to/trusted/mosdns --proxy on

# 明確指定已核實的回環代理，7890 僅供示例
"$bin" render "$policy" runtime/manual.json --proxy 127.0.0.1:7890

# 無強制代理群組時可明確關閉代理，境外仍使用加密 DNS
"$bin" render "$policy" runtime/direct.json --proxy off
```

- `check`、`render`、`run` 及 `explain` 均支援此參數。未指定時使用策略的 `remote_path`。覆寫影響 remote 及使用境外路徑的群組，local 和 `direct` 群組保持原路徑。若要所有回源都經代理，須檢查未分類網域、各優先規則和各群組，避免命中本地、直連、灰名單或先查本地的回退路徑。
- 使用相同選項產生、檢查和啟動。設定不同時拒絕啟動，請另存新檔。沒有背景自動切換或重載。若需持久保存位址，修改策略的 `remote_path` 或用 Web 儲存新版本。
- `on` 只接受可信管線傳入的 `limited=true`、運行中、已監聽且不要求認證的狀態。缺資料、空輸入、過大、管理員格式、錯誤埠或需要認證均拒絕，不猜測 7890。狀態是時間點快照，DNS 無法證明輸入資料來源或代理身分。手動模式僅做離線位址檢查。
- 只使用 [MosDNS 的無認證 SOCKS5 TCP 路徑](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/pkg/upstream/upstream.go#L213-L238)。中斷時不替 remote 選擇 direct 或 local。代理目標為指定的數字 IP，保留 TLS 名稱或 IP 身分驗證。DNS 監聽、TCP 加密入口或本機上游目標與代理位址衝突時拒絕配置。Mihomo 本身仍須獨立解析代理節點，並確認 TUN 未重複接管上游。CLI 的 rule／global／direct 決策可能令實際出口不同，不能只憑 SOCKS5 連通就保證境外出口。

### 管理並行上游與優先規則

在管理頁的「分流與代理」可逐行編輯優先規則。將要優先保留的例外排在較寬的條件之前，先預覽再保存。順序改變也會改變摘要。選擇「監聽與上游」可分別啟用本地或境外第二上游，填入協定、TLS 身分、固定 IP、埠及選用的 DoH 路徑。取消勾選並儲存會在新草稿停用該端點。灰名單預設路徑使用「解析策略」的 IP 清單。儲存不會套用到運行中的服務。

## DNS 過濾與 AdGuard Home 邊界

策略最外層可選欄位如下。預設不開啟過濾及查詢摘要。未內建第三方封鎖資料，請使用自行核實的清單。[範例清單](../examples/filters.txt) 僅含測試名稱。

```json
{
  "filter": {
    "enabled": true,
    "response": "nxdomain",
    "rules": ["||ads.example^", "@@||allowed.ads.example^", "0.0.0.0 pixel.example", "metrics.example"]
  },
  "query_log": false
}
```

1. **封鎖與例外**　保留名稱和 PTR 先處理，其次是過濾，再做上游分流。支援 [AdGuard DNS 語法](https://adguard-dns.io/kb/general/dns-filtering-syntax/) 的子集。`||domain.example^` 包含子網域，`@@||domain.example^` 例外優先，例外仍須走原分流。純網域只匹配該名稱。hosts 封鎖行可用 `0.0.0.0`、`127.0.0.1`、`::`、`::1` 加單一網域。支援空白行、以 ! 或 # 開始的註解。每個字串只放一行。網域須有至少兩個標籤。拒絕不支援的語法並回報行號。封鎖預設回 NXDOMAIN，也可設 `"refused"` 或開發版的 `"nodata"`。自訂轉址會額外檢查目標名稱。上游回覆中的別名可另設 [CNAME 目標清單](#過濾上游-cname-目標)。
2. **查詢摘要與統計**　開啟 `query_log` 後，MosDNS 輸出 `kbox_query` 和額外的 `kbox_block` 命中標記。Web 以查詢 ID、類型和結果合併同一核心的標記，將轉址後的命中計入原始名稱，顯示最近查詢、封鎖數、錯誤數和常見封鎖網域。這是有限視窗的近似統計，切檔、截斷或混用多個進程可能漏算。預設不建立日誌檔。若自行保存輸出，請用私有目錄、0600 權限與短保留期限。原始輸出可能含客戶端 IP、網域和錯誤，即使沒有查詢摘要，核心警告仍可能包含敏感資料。
3. **保留 AGH**　不支援完整 Adblock 修飾符、正規式、任意記錄重寫、完整 CNAME 鏈驗證、清單訂閱更新、每客戶端策略、安全搜尋、家長控制、DHCP 或長期統計。無法封鎖與內容共用主機名的站內廣告。若保留 AGH，請明確選定各規則的管理位置，後端例外無法撤銷前端的封鎖。

### 依記錄類型過濾

**0.4.0 之後的開發版**。例如只攔截一個網域的 HTTPS 與 SVCB 查詢，保留 A、AAAA，並讓指定子網域可以查 HTTPS。在「廣告過濾 → 過濾規則 → 依記錄類型新增規則」填入網域，選擇記錄類型及封鎖或例外，附加到草稿。每次加入一種，也能直接編輯文字。確認「啟用過濾」和「封鎖回應」，用分流試算及預覽檢查後再儲存。新增規則不會自動啟用過濾或套用草稿。

```json
{
  "filter": {
    "enabled": true,
    "response": "nodata",
    "rules": [
      "||media.example^$dnstype=HTTPS|SVCB",
      "@@||ok.media.example^$dnstype=HTTPS"
    ]
  }
}
```

- `$dnstype=` 限用於以上兩種後綴格式，包含名稱本身與子網域。接受大寫 A、AAAA、CNAME、MX、TXT、SRV、SVCB、HTTPS、CAA、NS、SOA，以 `|` 分隔。空值、重複、數字、反選、其他修飾符或套在純網域與 Hosts 行都會被拒絕。關閉過濾時仍驗證語法。PTR 依原本的反查策略處理。
- 同一名稱與類型只要有符合的例外，即可略過當次過濾，包括沒有指定類型的封鎖。未指定類型的例外也適用於指定類型的封鎖。例外不會跳過其他分流規則，轉址目標會再次過濾。`$dnstype=CNAME` 只看問題中的查詢類型。要檢查其他類型回覆中的 CNAME，請使用下一節的目標清單。預覽分列通用及限定類型的編譯項目數。多類型規則每類各計一次，同一類型的重複項目只計一次。
- `filter.response` 適用於**所有封鎖**。建議選 `nodata`，由 MosDNS 回 NOERROR（RCODE 0）且不提供所求記錄，轉址可能保留 CNAME。預設 `nxdomain` 代表整個名稱不存在，下游快取可能影響其他類型。`refused` 代表拒絕查詢。請另行核對實際用戶端的快取及重試行為。
- 可將範例的 `filter` 加入 [範例策略](../examples/policy.json)，在 Web 或 `kokorobox-dns route-check POLICY.json` 的標準輸入使用以下案例。另用 `kokorobox-dns explain POLICY.json media.example HTTPS` 檢查 `blocked` 與 `rcode: 0`。試算僅檢查後端設定，不發 DNS 查詢。AGH 的前端封鎖或快取可能先行回答。

```text
media.example HTTPS blocked via=none
media.example A remote
media.example AAAA remote
ok.media.example HTTPS remote
ok.media.example SVCB blocked via=none
```

[核心隔離測試](../tests/trusted.py) 涵蓋 UDP／TCP 的三種封鎖回應、轉址、類型例外及受控加密上游的實收查詢。[雙核心測試](../tests/agh.py) 另核對 AGH 前端優先、同名 AAAA 被擋後 A 仍可快取、指定子網域放行及後端封鎖計數。

### 過濾上游 CNAME 目標

**0.4.0 之後的開發版，預設關閉**。例如查詢 `shop.example` 的 A 記錄，回覆經過 `cdn.tracker.example` 再指向其他名稱。要保留原本的查詢分流，同時攔下含此目標的回答，可在「廣告過濾 → 過濾規則 → 封鎖的 CNAME 目標」每行填一個網域，啟用過濾並預覽草稿。以下是策略片段。

```json
{
  "filter": {
    "enabled": true,
    "rules": [],
    "cname_domains": ["tracker.example"],
    "response": "nodata"
  }
}
```

- `cname_domains` 比對名稱本身與子網域，忽略大小寫並在編譯時去重。使用至少兩段的 ASCII 網域，不加尾點、萬用字元或過濾修飾符。停用時仍驗證格式。省略或清空陣列即可停用此項，儲存草稿不會重載服務。
- MosDNS v5.3.4 檢查選定回覆 Answer 區內**任一筆 CNAME 的目標**，包括中間目標。命中時用 `filter.response` 封鎖整份回覆，不因這次封鎖另試備援。查詢名稱的 `@@` 例外只略過查詢過濾。直接查詢清單中的名稱如需一併封鎖，另加 `rules`。
- 檢查在上游選擇、IP 判斷和快取取答之後，TTL 調整之前。未命中快取時，查詢已送往上游。原始回覆可能留在 MosDNS 記憶體，每次取出都會再檢查。快取持久化略過含 CNAME 的回覆。前置 AGH 可先從自己的快取回答或封鎖。
- 本地靜態回答與本地轉址自行加上的 CNAME 不受此項過濾。轉址後若有轉送，仍檢查實際取得的上游回答。此功能不追查鏈是否完整、連通或可信，不檢查 DNAME、HTTPS／SVCB、Authority 或 Additional，也不驗證 DNSSEC。

在「分流試算 → 假設回覆中的 CNAME 目標」輸入樣本，或使用以下指令。使用 `status SESSION.json` 取代 `explain POLICY.json` 可向本機管理介面試算啟動時的策略。

```sh
printf 'safe.test cdn.tracker.example end.test\n' | kokorobox-dns explain POLICY.json shop.example A --cname-targets
```

樣本限 1 至 16 個以空白分隔的目標，共 4096 位元組以內，可帶一個尾點。不可與 `--answer-ips`、`--outcomes` 或 `--proxy on` 共用標準輸入。`route` 仍顯示查詢的分流，`lookup.cname_filter` 列出啟用的後綴數量與封鎖回覆碼。若啟用[群組拒絕清單](#按群組拒絕-cname-目標)，首批回答命中時 `cname_sample.decision` 先回報 `next_batch` 或 `drop`。其餘情況分為全域命中 `block`、樣本未命中 `no_match`、停用 `disabled` 和未轉送 `not_forwarded`。試算只根據提供的目標判斷，不發 DNS 查詢，無法確認實際回答、競速或快取命中。

### 上游轉送統計

在「查詢紀錄 → 紀錄設定」開啟查詢摘要及「記錄上游轉送」，對應 `"query_log": true` 與 `"resolution": {"upstream_log": true}`。預設關閉，儲存草稿不影響運行中的 DNS。另行使用新設定啟動後，每次實際轉送多寫兩行摘要，可能含客戶端 IP 和轉址後的網域。請使用單一核心的私有日誌並限制保留時間。沒有額外查詢、常駐探測或核心管理 HTTP。

用 `--web-log` 指定日誌後，在 Web 手動重新整理，或讀取 `metrics` 的 `upstreams` 欄位。也可將單一日誌末端交給同版本的 CLI 離線分析。

```sh
kokorobox-dns metrics runtime/policy.web/session.json
tail -c 524288 /path/to/private.log | kokorobox-dns upstream-stats
```

- `local`、`remote`、`g2b1` 分別代表本地、境外、第 2 個具名群組第 1 批。後接批次寬度及轉送設定的短摘要。用運行策略試算的 `observation` 核對代號，避免混用不同端點或代理設定。摘要僅供識別。
- 每次呼叫 [forward](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/forward/forward.go#L222-L300) 算一次。寬度 1 可歸屬單一節點。並行時只量整批，無法判定勝出者、各成員的成功率或延遲。備援、灰名單重查分開計算，快取命中不增加轉送次數。
- 並行時 `member_errors` 另列 [MosDNS 轉送警告](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/forward/forward.go#L254-L269)。`member` 從 1 開始，依該批上游的設定順序編號。例如寬度 2 的第 2 批中，成員 1 對應群組第 3 個端點。警告只統計日誌視窗內最近 500 筆符合代號的交換錯誤，不輸出錯誤文字。它可能晚於勝出回答或落在不完整的批次中。不可將警告加到批次失敗數，亦不可用「嘗試次數減警告數」推算成員的成功率。SERVFAIL 等 DNS 回覆不一定產生交換警告。
- `success_pct` 為 NOERROR（含空答案）與 NXDOMAIN 佔完整樣本的百分比。另列 SERVFAIL、REFUSED、其他回覆碼及核心轉送錯誤。後續 IP 拒絕和最終客戶端結果可能不同。成功不表示答案可信。
- 使用 [query_summary](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/query_summary/query_summary.go) 在轉送前後配對查詢編號、名稱、類型和批次。以兩次累計耗時差計算平均與最近秩 P95（微秒），包含失敗與記錄開銷，不含先前批次等待。最多取末端 512 KiB 內最近 500 次完整轉送，與 500 筆查詢分開計算。`incomplete` 標示未配對或無效樣本，`window_full` 表示可能截斷。切檔、跨程序、缺行及日誌格式變更可能影響結果。

### 觀察快取命中

開發版可在「解析策略」設定正數的快取筆數，並在「查詢紀錄 → 紀錄設定」同時開啟「策略中啟用查詢摘要」與「記錄快取分支」。對應的 JSON 為 `"query_log": true` 及 `"resolution": {"cache_entries": 128, "cache_log": true}`。預設不增加標記。儲存後仍須另行使用新的設定配對啟動。每次經過快取分支會多寫一筆摘要，可能含轉址後的名稱及客戶端資料。

使用 `run --web-log` 指定已存在、由自己保存該核心輸出的私有檔案。Web 按「重新整理」讀取，或執行 `kokorobox-dns metrics runtime/policy.web/session.json` 取得不含查詢名稱的 JSON 計數。指標只代表該日誌末端的視窗，最多 512 KiB、500 筆。不要混用多個程序的日誌。

| cache | 核心判定 |
|---|---|
| hit | 快取外掛已產生回應，含負面快取 |
| miss | 快取分支需要繼續查詢，結果未必會被儲存 |
| bypass | DDNS、網域或查詢類型略過後端快取，同時命中只計一次 |
| unknown | 不經快取、未啟用、舊日誌、遺失或重複標記 |

以查詢 ID 和類型配對 `kbox_cache_*` 與外層 `kbox_query`。拒絕 IP 時外層可能改寫 RCODE。命中率只用 hit 除以 hit 加 miss，兩者都是零時沒有可用樣本。此計數不涵蓋 AGH、客戶端或上游的快取。離線試算只提示將記錄判定或略過快取。

### 離線查詢指標

```sh
python3 -B tools/query_metrics.py /absolute/path/to/private.log
python3 -B tests/query_metrics.py -v
```

[統計工具](../tools/query_metrics.py) 使用 Python 3.10+ 標準庫，只讀指定的一般檔案，拒絕符號連結。沿用 Web 的 `kbox_query` 和 `kbox_block` 配對，讀取末尾最多 512 KiB 和最近 500 筆可辨識查詢。不啟動 Web、不查詢 DNS、不開啟日誌功能。請使用已妥善保管的單一核心日誌。

- JSON 只包含固定欄位。除 `total`、`blocked` 和 `failed`，另按查詢類型 `qtype` 和回覆碼 `rcode` 分類計數。失敗包括 SERVFAIL 和缺失或非整數的回覆碼。其他類型或回覆碼合併統計，不輸出任意標籤。達到任一視窗上限時 `window_full` 為 true，不能據此確定遺漏多少筆。
- 結束碼 0 表示讀到可辨識查詢。空檔 `empty` 或沒有可辨識查詢的 `no_queries` 回傳 1，輸入錯誤回傳 2。格式錯誤的記錄可能被略過，視窗截斷可能使封鎖標記無法配對。小樣本的計數仍可能透露使用習慣。工具不修改或清除原始日誌。
- 以[真實核心的回退演練](../tests/rollback.py) 比對三次重啟的臨時日誌，確認每次的封鎖數、失敗數與封鎖回應切換。輸出未包含查詢名稱、回環位址或原始 TLS 錯誤。

## 本機 Web 管理

0.3.1 沿用 Desktop 圖示與側欄設計。解鎖前可選語言，外觀可在跟隨系統、淺色與深色間切換。寬螢幕以標題旁的按鈕收合側欄，窄螢幕以同一按鈕開啟導覽，點選頁面、遮罩或按 Escape 關閉。切換頁面及外觀保留表單，鎖定則清除這次工作階段的資料。偏好僅保留在當前頁面。

| 操作 | Web 管理頁 |
| --- | --- |
| 導覽 | 視窗寬度 761–1020 像素時預設顯示圖示，可手動展開。760 像素以下使用抽屜，開啟時 Tab 在導覽內循環。 |
| 切換分頁 | 分頁維持單列，空間不足時用兩側箭頭或水平捲動。焦點在分頁標題時，方向鍵左右切換，Home 和 End 前往首尾。切頁會保留各頁的捲動位置，鎖定時清除。 |
| 尋找文字 | 在放大編輯器按 ⌘F 或 Ctrl+F，輸入原文後按 Enter 尋找下一筆，Shift+Enter 回到上一筆。只忽略 ASCII 英文字母大小寫。搜尋欄有文字時按 Escape 先清空，再按一次取消編輯。 |
| 檢查差異 | 以底部資訊按鈕收合或展開操作訊息，下一次有訊息時自動展開。儲存只建立草稿，沒有重載服務。 |

解鎖後先開啟「概覽」，原有六個操作頁仍在側欄。[編輯規則與長清單](#編輯規則與長清單)時可在分頁間切換，既有草稿格式不變。

- **服務**　「更新狀態」讀取受管程序、UDP/TCP 監聽設定、運行時間及快取持久化狀態。這是當次快照，沒有執行查詢或測試上游。獨立編輯器沒有受管程序，讀取失敗時顯示狀態未知。
- **策略**　概覽列出載入的初始策略或草稿，包括預設分流、具名群組和優先規則數、本地與境外主上游。底部另列與啟動設定的比較及表單未儲存提示。切頁或更新狀態不會套用設定。其他分頁儲存新版本後，更新狀態會提示重新載入，請先保留未儲存的編輯。
- **最近查詢**　指定 `--web-log` 後按「讀取摘要」才讀取最近最多 500 筆查詢的彙總，不載入查詢網域。失敗計入 SERVFAIL 或沒有回應碼的查詢。快取命中率為命中數除以命中加未命中數，排除略過及未知，無分母顯示「—」。上游統計來自同一日誌尾端的轉送記錄，並行轉送以整批計算。查看網域需到「查詢紀錄」另行讀取。

日常 `run` 自動提供 KokoroBox DNS 自己的管理頁。Rust 直接內嵌 [HTML](../web/index.html)、[樣式](../web/style.css)、[操作](../web/app.js)、[翻譯](../web/i18n.js) 和[圖示](../web/icon.png)，不需 Python、額外的 Web 檔案或 AGH。AGH 仍是選用的獨立 DNS 過濾前端，不會由此啟動或管理。

如只需編輯器，可從可信目錄執行以下命令，不會啟動 DNS。請用私有終端讀取 `session.json` 的 `url` 和 `token`，複製金鑰到解鎖頁。勿分享輸出。

```sh
./target/debug/kokorobox-dns web examples/policy.json --web-dir "$PWD/drafts"
# 另一個私有終端
cat drafts/session.json
```

- 解鎖前可選繁體中文（預設）、English 或简体中文。鎖定後可重新選擇。選擇只保留在當前頁面，不寫入瀏覽器儲存空間、網址、策略或草稿。預覽與儲存依當次請求的語言顯示規則驗證錯誤，原始日誌資料、DNS 回應碼與部分底層錯誤保留原文。
- 只綁定 `127.0.0.1`。預設隨機埠，`--web-port` 可指定 0 或 1024–65535。埠占用或與 DNS、加密 TCP 入口、本機 SOCKS5 或上游衝突時拒絕啟動，沒有自動改埠或降級。需要停用管理頁時，`run` 可單獨使用 `--no-web`，不可和其他管理選項併用。`--proxy` 仍放在最後，覆寫值會反映在草稿。
- 預設將策略副檔名換成 `.web` 作為工作目錄，例如 `runtime/policy.web/session.json`。可用 `--web-dir DIR` 指定可信父目錄下的私有目錄，由目前帳戶持有，權限 0700。只接受一般策略檔，最大 4 MiB。拒絕符號連結。工作目錄不可讓其他人置換。工作階段檔權限 0600，終端只提示網址與檔案位置。金鑰不放網址、Cookie 或瀏覽器儲存空間。
- 正常停止會清除工作階段，保留草稿。若強制終止留下 `session.json`，下次會拒絕覆寫。先確認原程序和核心都已停止，再由擁有者清理該工作階段檔。不要移除同目錄的草稿。
- 鎖定或離開頁面時，同步清除當頁金鑰、編輯內容、查詢結果、搜尋和差異摘要，未儲存的變更會遺失。重新解鎖後只載入伺服器保留的策略或草稿。鎖定不影響其他分頁、不撤銷伺服器金鑰，也無法撤回已送出的儲存請求。停止並重新啟動管理程式才會輪換金鑰。
- 可匯入本機 UTF-8 文字清單、編輯例外和封鎖模式、切換代理、設定本地／境外後綴及預設分流、編輯查詢摘要開關。「本地紀錄」和「解析策略」可編輯上述 `records` 和 `resolution` 全部欄位。灰名單與 IP 每行一項。可在「本地紀錄」分別開啟「從 Hosts 產生 PTR」與「從本地 A／AAAA 產生 PTR」。預覽會標示兩個開關的變更，保留手動填寫的反查記錄。關閉與未設定在差異摘要中視為相同。預覽呼叫 Rust 檢查，儲存只在私有工作區建立獨立 `draft-*/policy.json` 及 `mosdns.json`。不覆寫來源、不變更服務、不重啟或重載核心。需另行審核及明確啟動才會套用。重新開啟可指定該版本的 policy.json。
- 「檢查差異」以管理程式啟動時讀入的策略或最近儲存的草稿為基準，列出變更欄位、清單增減筆數與純排序變動。重複項逐筆計數。預覽不保留檔案，「儲存草稿」會重新檢查，版本過期時拒絕寫入。比較結果不包含清單內容。服務目前使用的設定可能不同。
- 在「分流與代理 → 監聽與上游」，編輯草稿中的回環 DNS 埠與兩個上游的 DoT／DoH／直連 DoH3／直連 DoQ、TLS 名稱、固定 IP 和埠。概覽保留啟動時的 DNS 埠，不隨草稿變動。用戶端 TLS 金鑰路徑不開放編輯。
- 點開 SHA-256 可看完整摘要。範圍僅含可編輯欄位，填入預設值後略去過濾規則空白行，保留註解及清單順序。以鍵排序、無額外空白的 UTF-8 JSON 計算，細節見 [projection 及 fingerprint](../web/server.py)。新版表單包含 DNS 監聽埠及上游，舊 API 請求省略這三個欄位時保留舊摘要範圍。不涵蓋 TLS 檔案及實際核心設定，不能據此驗證完整策略或來源可信度。
- 只有啟動時指定 `--web-log /absolute/path/to/private.log` 才能手動讀取查詢。需提供已存在的可信一般檔案，管理頁不會自動擷取核心輸出。讀取最多尾端 512 KiB，顯示最近 500 筆，不傳出原始錯誤或獨立客戶端 IP 欄位。網域及時間本身仍屬敏感資料。Web 不提供任意檔案瀏覽、日誌路徑修改、私鑰讀取或服務命令。
- HTTP 僅適用同機受信任環境，不要轉發至 LAN、公開網路或共用反向代理。靜態頁面不包含策略，所有資料及儲存 API 只接受同源 JSON POST、精確 Host 與 Origin、當次 Bearer 金鑰，不允許 CORS。即使在回環，其他本機程序仍可連線，非瀏覽器客戶端可以偽造標頭。此設計仰賴金鑰保密，不防同帳戶惡意程式、終端側錄、惡意瀏覽器外掛或資源耗盡。無多人權限控管或自動逾時。[Python http.server](https://docs.python.org/3/library/http.server.html) 適合此處的本機測試，不應作公開管理伺服器。

### 過濾、查詢與運行狀態

- **廣告過濾**　在「過濾規則」搜尋原文或註解，按「下一筆」逐次選取，搜尋忽略 ASCII 大小寫，抵達末尾後從頭繼續。搜尋不會修改草稿或取消匯入復原。「清單來源」依表單中成對的可編輯註解列出前 50 個具名來源及行號。選取來源會填入代號並清空預期摘要。可直接輸入未列出的代號。格式損毀或代號重複時，請先檢查原文。註解含摘要不代表現在的內容已核驗。
- **從查詢新增分流規則**　按「查詢紀錄」中的網域開啟規則編輯器。預設使用精確名稱 `full`、境外上游、第一順位。可改用後綴 `domain`、其他上游或具名群組，確認位置再按「加入表單」。取消保留原文。加入後會定位到新規則，只更改未儲存的表單。清除日誌畫面不會撤銷已加入的規則。私有區、固定解析和過濾仍優先，請先試算再儲存。含非標準字元的名稱只顯示文字。
- **查詢紀錄**　按「重新整理」才讀取指定日誌。網域搜尋可搭配結果與快取篩選。封鎖標記和 DNS 回碼可能重疊，例如同一筆紀錄可同時符合「已封鎖」及 NXDOMAIN。「查詢失敗」含 SERVFAIL 或缺少回碼。顯示筆數隨篩選變動，總數、常見封鎖與「上游轉送」仍依整批資料計算。按「重設篩選」顯示全部，按「清除畫面」會移除此頁的明細、轉送統計與篩選條件，忽略未完成的讀取，不會刪除日誌或變更概覽。「紀錄設定」中的開關只修改草稿。
- **運行狀態**　「服務與策略」並列啟動設定與最後儲存的策略，標示不同的埠、預設分流、群組數、優先規則數、代理路徑及設定摘要。計數相同仍可能有內容變更，請在「變更與草稿」比較或另存候選與回退檔。切換到「實際查詢」不會自動發送 DNS 請求。獨立編輯器仍能管理歷史草稿，沒有受管核心時無法執行實際查詢。

### 舊編輯器與相容範圍

[Python 3.10+ 獨立入口](../web/server.py) 暫留作對照。原指令為 `python3 -B web/server.py examples/policy.json --bin "$PWD/target/debug/kokorobox-dns" --workspace "$PWD/drafts"`，可加 `--port` 及 `--log`。它從磁碟提供同一組資源，限互動終端並直接列印金鑰。Rust 內嵌建置當下的資源，變更後需重新建置。兩者勿共用運行中的工作目錄。

兩邊使用相同的 JSON 策略和四個 POST API。Python 透過 `--bin` 呼叫指定版本的 check／render，Rust 使用內建編譯器，無法獨立改選另一個版本。相同版本的合成案例已核對預覽、摘要、策略內容和 MosDNS 輸出。草稿目錄名稱、策略 JSON 鍵順序、低階錯誤文字及 HTTP 限制可能不同。不保證跨版本等價，故保留舊入口。管理埠和工作目錄由啟動參數控制。用戶端 TLS 檔案與監聽設定會保留，不能由網頁修改。

### 本機清單的 SHA-256 核對

在「廣告過濾 → 清單來源」，輸入自行從可信管道取得的預期摘要，再選取本機檔案。來源代號可留空，或使用 1–64 個 ASCII 英數字、底線與連字號，以英數字開頭。不要填入識別資訊。匯入不下載清單，也不會自動儲存或套用。

- 檔案限 1 到 3,000,000 位元組。預期摘要須為 64 位十六進位字元，大小寫皆可。瀏覽器以 Web Crypto 對原始位元組計算 SHA-256，包含 BOM 和原始換行，核對完成後才解碼 UTF-8、統一換行及附加註解。摘要格式錯誤、摘要不符、要求核對時無法使用 Web Crypto、解碼失敗或檔案大小超限，都會保留原草稿。
- 未填摘要仍可手動匯入，畫面明示「未驗證」。每次匯入會加入 `! source` 與 `! end` 註解，保留來源代號（缺省為 `-`）和相符的摘要或 `unverified` 標記。最近匯入結果只描述當時的原始檔。摘要相符不能證明發布者身分、規則安全或後續編輯的完整性。註解可以改寫，程式不會據此判定可信。
- 首次使用「匯入文字清單」附加規則。日後要更新，請填入相同的來源代號（區分大小寫）和新檔預期摘要，按「選取檔案更新來源」。只替換這對註解之間的內容及註解本身，保留前後規則與其他來源。請將要保留的自訂規則寫在區塊外。原區塊有摘要時，更新必須提供預期摘要。無摘要的區塊也可更新為另一份未驗證清單。
- 具名來源不能重複附加。更新要求唯一的具名區塊。匿名、找不到代號、目標重複、區塊巢狀或起訖不配對、僅有空行或註解和標頭的新檔都會阻止更新。新檔中的 `! source` 和 `! end` 為保留註解，匯入前請先檢查。手改註解可能改變替換範圍，不能用註解認證區塊。
- 「復原上次匯入」僅還原最近一次改動規則的附加或更新，其他欄位維持原狀。復原後請重新檢查差異。相同區塊或匯入失敗不新增復原紀錄。預覽及儲存失敗仍可復原。手動修改規則、重設、儲存成功或鎖定時會清除這份瀏覽器記憶體中的紀錄。已儲存的版本仍需另行選用，不會切換服務。
- 「檢查差異」及儲存使用的是可編輯欄位摘要。兩者仍須通過 Rust 策略檢查，以及管理 API 和策略 JSON 各 4 MiB 的大小限制。文字轉為 JSON 後可能變大。

## 啟動自己核實的核心

以下是開發建置或舊版的明確覆寫方式。完整包請參閱[獨立上游核心](#獨立上游核心)。

以官方 [MosDNS v5.3.4](https://github.com/IrineSistiana/mosdns/releases/tag/v5.3.4) 的插件及命令介面為參照。需要含 [標準插件](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/enabled_plugins.go) 的核心。使用前自行核實來源、版本、架構及完整性。工具不搜尋 PATH、不驗證二進位簽章或版本，也不會替你取得核心。

以下只適用於已準備好可信核心與自訂策略的隔離環境。請使用無特權帳號，並控制策略、核心、設定檔及其父目錄的寫入權限。

```sh
bin=./target/debug/kokorobox-dns
"$bin" render runtime/policy.json runtime/mosdns.json
"$bin" check runtime/policy.json runtime/mosdns.json
"$bin" run runtime/policy.json runtime/mosdns.json /absolute/path/to/trusted/mosdns
```

- `render` 僅建立新檔案，權限上限為 0600。輸出使用 Viper 可辨識的 `.json` 副檔名。若策略改變，使用新檔名重新產生。輸出不引用外部規則檔。
- `check` 單參數時只檢查策略，雙參數時重新編譯並逐位元組比對設定，手動改動空白也會失敗。拒絕符號連結、非常規設定檔與群組或其他人可寫的設定檔。未檢查埠占用、連線、憑證、核心相容性或上游可信度。
- `run` 先執行相同比對，再啟動並監督子程序 [mosdns start -c CONFIG.json](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/coremain/run.go#L110-L158)。核心結束時管理頁隨之關閉。收到 INT、TERM 或 HUP 時要求子程序停止，預設等候約兩秒，啟用 `--cache-dir` 時等候約八秒，之後仍未退出則強制終止。只有未啟用持久化的 `--no-web` 會以 Unix exec 直接替換原程序。用 Ctrl+C 結束前景測試。核心會再次開啟該路徑，檢查與開檔間不能允許其他程序置換檔案。
- 在另一個終端對已啟動的測試實例執行 `./target/debug/kokorobox-dns doctor runtime/policy.json`。檢查策略結構後，只向策略的 `127.0.0.1:listen_port` 查詢 localhost，驗證 UDP／TCP 各自的 A 和 AAAA、交易 ID、狀態與記錄內容。四項都成功時輸出 JSON，失敗結束碼非零。它不驗證執行中核心身分、實際載入的設定、金鑰檔、加密入口、代理或上游。
- 啟動後可用 `./target/debug/kokorobox-dns doctor runtime/policy.json --wait 8` 等候服務就緒。不指定 `--wait` 時只檢查一輪。秒數為 1 至 60 的十進位整數。讀取並檢查策略後，所有查詢與重試共用同一時限。連線被拒或逾時才重試，每次間隔約 100 毫秒，重新檢查四項。收到錯誤答案會立即失敗。成功只輸出一份與原本相同的 JSON，失敗時結束碼非零。策略讀取和程序排程時間不在網路時限保證內。
- 驗證時將測試查詢明確送往選定的回環埠，分別測 UDP 和 TCP，不要改動系統解析器。例如已有 dig 且有受控測試區域時，可執行 `dig @127.0.0.1 -p 15353 a.lab.test A` 及相同命令加 `+tcp`。請換成自己測試環境的名稱與埠。

### Linux 服務託管範本

[systemd 範本](../packaging/systemd/kokorobox-dns@.service) 供已規劃好 Linux 帳號、權限及回退程序的管理者審閱。倉庫不會安裝、啟用或切換服務。Web 儲存的草稿也不會被範本自動讀取。

| 項目 | 範本約定 |
|---|---|
| 執行身分 | 專用的非特權使用者及群組 `kokorobox-dns`，只用回環高埠。 |
| 執行檔 | 完整套件放在 `/opt/kokorobox-dns/`，保留 CLI 與 `cores/` 的相對位置。服務帳號不得修改程式、策略或其父目錄。 |
| 管理 | `StateDirectory` 提供 `/var/lib/kokorobox-dns-%i`（0700）存放工作階段與草稿，策略目錄維持唯讀。 |
| 版本 | 例如 `kokorobox-dns@blue.service` 使用 `/etc/kokorobox-dns/blue/` 中的 `policy.json` 和 `mosdns.json`。一個版本一個目錄。只使用可信管理者指定的簡短英數代號。 |
| 檔案 | 兩份 JSON 需能由服務帳號讀取，可由管理者持有並授予專用群組唯讀權。TLS 檔案使用絕對路徑，私鑰需由服務帳號讀取且群組及其他人無權限，例如由服務帳號持有且模式為 0400。不要放在家目錄或臨時目錄。 |
| 代理 | 依策略指定的 `remote_path`，不讀 stdin 或執行代理控制命令。以相同策略產生設定，避免使用啟動時無法重現的 `--proxy` 覆寫。 |

**啟動與失敗處理**　先以 `check` 核對設定，接著由 `run` 再次核對並以前景方式交給核心。啟動後執行 `doctor policy.json --wait 8`。整體啟動時限 20 秒，停止時限 10 秒。失敗後隔 3 秒重試同一版本，限制每 60 秒內啟動 3 次。就緒檢查僅在啟動時執行。另一個正在使用相同埠的程序也可能給出正確的 localhost 回覆，切換前務必確認舊程序已退出。

**日誌與權限**　範本關閉標準輸出和錯誤輸出，避免把查詢和策略細節持久寫入日誌。這也會捨棄診斷以及查詢統計來源，管理員應在受控終端獨立檢查。服務管理器仍可能記錄啟停狀態。範本保護主機檔案系統和家目錄，但保留上游所需網路。策略仍負責選擇出口。參考 [systemd.service](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html) 和 [systemd.exec](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)。

**版本切換**　取得現場授權後，先核驗新舊目錄、核心、憑證和代理依賴，確認兩版本不會同時搶占相同埠。手動停止舊實例後再啟動新實例，並重新驗證前端、TLS 入口以及未快取名稱的實際出口。失敗時先停止新實例及其重試，再明確啟動保留的舊實例。此流程有短暫中斷，不會自動回退或同步兩台主機。

**驗證範圍**　`python3 -B tests/service.py` 只檢查範本約定。非特權帳號可在只有回環介面的私有 Linux 環境加上 `--core /absolute/path/to/mosdns`，使用已核驗核心及已建置的開發版。測試將範本的執行檔及管理目錄替換為隔離路徑，在唯讀策略目錄執行 A → B → A，驗證就緒、啟動設定摘要、版本專屬答案與檔案錯配拒絕。A 的 Web 草稿留在專屬管理目錄，不改變當前答案，切換至 B 及回到 A 時均不自動套用。正常停止後工作階段檔消失。另以 Rocky Linux 8 的 systemd 239 在無外網容器內執行 `systemd-analyze verify`，以佔位程式滿足執行檔路徑檢查。尚未由 systemd 實際啟動，帳號權限、沙箱、重啟限制、開機順序及正式主機仍待驗收。

### 隔離回退演練

離線建置後執行 `python3 -B tests/loopback.py`。這個預設模式只啟停倉庫內的 mock。它在臨時目錄以 Web 編輯器建立封鎖回應不同的兩份草稿 A、B，依序啟動 A、B、A。每次都重新 `check` 同一版本的策略與輸出，再明確 `run`，核對 mock 實際讀入的設定摘要及同一回環埠的 UDP／TCP 回覆。另測試混用 A 策略與 B 設定時，兩個命令都拒絕。回退後管理程式的最新草稿仍為 B。原檔及兩個版本均保留至測試結束。

mock 只驗證檔案配對和前景程序切換，回覆固定答案。另可使用[真實核心回退測試](../tests/rollback.py)。請先核驗核心和 OpenSSL，兩者都需指定絕對路徑。可選的 `--doq` 需要 OpenSSL 支援 `s_client -quic`。

```sh
python3 -B tests/rollback.py --core "$core" --openssl "$openssl" --doq
```

- 已核對 [MosDNS v5.3.4 Darwin arm64 官方 ZIP](https://github.com/IrineSistiana/mosdns/releases/expanded_assets/v5.3.4) 的 SHA-256 `5aab6391ef1735ee35ee3c6f6b4e1518d38c2643ca4cb6fb4d537c7f617dd1f5`。在 macOS arm64 完成含 DoQ 和不含 DoQ 的兩輪測試。每輪只啟停臨時前景核心。A、B 分別使用不同的 hosts、封鎖回應及預設分流。
- 每次重啟前核對策略與設定，另讀取 `explain` 對封鎖、別名及預設路徑的預測。啟動後獨立執行 `doctor`，以 UDP／TCP 確認 CNAME、A 和封鎖回應。另以信任臨時伺服器憑證的用戶端檢查 DoT、DoH GET／POST 及選用的 DoQ 回覆。錯配設定、與 A 衝突的代理覆寫、私鑰權限過寬皆被拒絕。
- 預設測試刻意不讓核心信任上游憑證。依 SNI、SOCKS5 數字目標、連線來源及核心錯誤確認 A 嘗試經測試代理連到 DoH，B 直連 DoT，回退後恢復 A。兩種用戶端傳輸都收到 SERVFAIL，測試上游未收到 DNS 內容。這是憑證拒絕的對照組。
- [Linux arm64 隔離腳本](../tests/linux_arm64.sh) 依序執行預設組與 `--trusted`。後者要求 Linux 僅回環介面啟用，只給測試子程序指定兩個臨時 CA，不改系統信任。三次啟動的 UDP／TCP 查詢都收到預期的 A 記錄，依序為測試 SOCKS5 → DoH、直連 DoT、測試 SOCKS5 → DoH。每次核對兩端實收的名稱、位址、SNI、代理連線、UDP 計數與日誌摘要，未選中的上游沒有收到測試查詢。
- Linux 回退測試涵蓋本地 DoT 和 DoH GET／POST，未測該環境的 DoQ。兩組均未驗證正式代理、正式出口、服務管理或無中斷切換。

演練時保留舊版本的完整檔案、依賴、代理選項及信任條件，先核對舊版本，再停止自有測試程序、明確啟動舊版本並重新驗收。切換會短暫中斷。若舊版本檢查失敗，請中止切換。Web 沒有重啟或自動回退權限。

## 防污染能力及限制

1. **傳輸與 bootstrap**　上游只接受 DoH／DoT。設定將憑證名稱保留在 `addr`，另以 `dial_addr` 指定已知 IP 和埠，保持 TLS 驗證開啟。沒有額外的明文 bootstrap 查詢。從可信渠道確認 IP，若供應商換址需更新策略。這沒有釘選憑證或公鑰。參考 [MosDNS 上游連線](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/pkg/upstream/upstream.go#L213-L238)。
2. **分流與 fallback**　一般分流按最終名稱決定單一路徑，gray 路徑依回覆循序重查，fallback 可選雙路常備或按需回退。每組預設一個上游，新增第二個後由 MosDNS 在同組並行查詢，兩個端點均可能收到查詢，沒有固定先後順序。所有境外端點共用同一代理策略。`explain` 的 `parallel` 顯示可能的傳輸與路徑。明確指定的本地或境外路徑沒有故障時的跨路徑備援，全程不使用明文降級或系統 DNS 備援。上游競速只能選快速回應，無法驗證答案。NXDOMAIN 等合法協定回應也可能是錯誤資料。代理或 TLS 故障時預期解析失敗，依 [核心錯誤處理](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/pkg/server_handler/entry_handler.go#L100-L116) 可能收到 SERVFAIL，客戶端也可能先逾時。
3. **信任界線**　TLS 降低上游傳輸被偽造或竄改的風險。仍需信任本機、CA、上游及策略來源。IP 清單只檢查 Answer 內的 A／AAAA，無法證明 IP 正確或排除清單內的偽造答案。未自行驗證 DNSSEC、CNAME 鏈、其他區段或 HTTPS／SVCB hints。不能防止惡意上游、阻斷、客戶端繞過服務或本機回環流量遭觀察。核心錯誤日誌可能包含查詢名稱。
4. **代理出口**　MosDNS v5.3.4 的 SOCKS5 路徑採無帳密 TCP。需要認證的入口不相容，勿停用既有認證。連上代理不保證最終走指定節點，代理可能選 DIRECT，TUN 也可能攔截直連。以受控上游紀錄、代理記錄及隔離環境的流量觀察驗證實際出口與失敗時無外洩。
5. **後續範圍**　尚未加入動態私有反查、遠端清單自動更新與版本回退、服務自動安裝或高可用性。目前不適合直接替代兩台主機的完整策略。

### 遷移前離線比對

[比對工具](../tools/compare_answers.py) 用 Python 3.10+ 讀取同一主機的兩份去識別 JSON 樣本，不查 DNS、不讀服務設定。請為每台主機分開收集基準與候選結果，使用穩定、無識別資訊的代號，並保留一致的位址或名稱對應。以下是單一輸入檔的合成範例。

```json
{
  "host_id": "site-a",
  "rows": [
    {"case_id":"c1","transport":"udp","qtype":"A","rcode":0,"route":"remote",
     "answers":[{"type":"A","value":"192.0.2.1","ttl":30}]},
    {"case_id":"c2","transport":"tcp","qtype":"AAAA","rcode":3,"route":"blocked","answers":[]}
  ]
}
```

```sh
python3 -B tools/compare_answers.py --require-route baseline.json candidate.json
python3 -B tests/compare_answers.py -v
```

- 只讀一般 UTF-8 JSON 檔，每檔上限 16 MiB。不可使用符號連結。主機、案例和路徑代號使用 1–64 個 ASCII 英數字、底線或連字號，首字必須為英數字。案例代號會出現在差異報告中。
- 依 `case_id`、`transport`（udp 或 tcp）及 `qtype` 比對。支援 A、AAAA、PTR、CNAME。忽略記錄排列、網域大小寫、尾點與等價的 IPv6 拼法。回報缺件、多出、回覆碼、答案、TTL 增長及路徑差異。預設允許 TTL 降低。冷快取採樣可在驗收清單加上下限。
- 結束碼 0 表示所比對的欄位一致，1 表示有差異，2 表示輸入錯誤，包括跨主機、重複鍵和空樣本。未觀測時請省略 `route`。任一側缺少此欄位，或使用保留代號 `unknown`、`route_unknown`、`unobserved`、`unchecked`（不分大小寫）時，都計入 `route_unchecked`，使用 `--require-route` 才會把它記為差異。遷移驗收請開啟此選項。
- 工具只比較提供的值，請用實際觀測結果填入 `route`。無法驗證路徑真偽、未提供的記錄、完整 CNAME 鏈、完整 SOA 內容或未收錄的查詢。報告不列出主機代號、路徑值、答案或輸入路徑。請保護原始樣本，勿加入版本控制。

### 按驗收清單比對

若基準和候選同時漏掉一筆查詢，單純比對兩份樣本無法發現。可在採樣前為每台主機獨立制定 `plan.json`，每個案例指定預期回覆碼和 UDP、TCP 各自應觀測到的路徑。請將直接查詢及經前端查詢分成不同案例代號。需要驗證快取時，事先安排冷、熱快取的查詢順序。

```json
{
  "host_id": "site-a",
  "cases": [
    {"case_id":"direct-ddns","qtype":"A","rcode":0,"routes":{"udp":"remote","tcp":"remote"},
     "require_answer":true,"min_ttl":1,"max_ttl":20},
    {"case_id":"front-block","qtype":"AAAA","rcode":3,"routes":{"udp":"blocked","tcp":"blocked"},
     "expected_answers":[]},
    {"case_id":"static-ptr","qtype":"PTR","rcode":0,"routes":{"udp":"static","tcp":"static"},
     "expected_answers":[{"type":"PTR","value":"nas.home.arpa"}]}
  ]
}
```

```sh
python3 -B tools/compare_answers.py --plan plan.json baseline.json candidate.json
```

- 答案可加去識別的記錄所屬名稱，例如 `{"type":"CNAME","owner":"alias.test","value":"edge.test","ttl":20}`。比對會保留所屬名稱與目標的對應，忽略大小寫和末尾點。使用 `--plan` 時，任一側含 CNAME 的答案必須在每筆記錄都填入 `owner`，否則回報 `owner_unknown`。兩邊都未提供名稱的舊樣本仍可做一般比對。這只比較已提供的關係，無法確認整條鏈是否完整。
- 每個案例預期兩種傳輸，範例共六筆。`--plan` 自動要求路徑證據，保留原有的逐筆比對。候選的回覆碼與路徑須符合清單，選填的 `min_ttl` 與 `max_ttl` 限制每筆答案（含 CNAME）的 TTL，包含兩端，限 0 到 2147483647 的整數秒。低於下限回報 `ttl_below_min`，高於上限回報 `ttl_limit`。下限適合冷快取，熱快取可能接近到期。空答案的 SOA 另見下節。同樣的錯誤即使出現在兩份樣本中也會被標記。沒有清單時維持既有格式。
- 會變動的 DDNS 或 CDN 可以設定 `require_answer: true`，限 `rcode: 0` 且未指定 `expected_answers`。候選須有查詢類型的答案。查 A、AAAA 或 PTR 時，只有 CNAME、鏈斷開、循環或類型不符均回報 `answer_required`。查 CNAME 時，連通的別名本身即符合。即使兩邊都缺最終記錄也能攔下。仍會比對兩邊的實際記錄，無法驗證位址真偽。
- 選填 `expected_answers` 可獨立指定 UDP／TCP 共用的完整答案集合，適用於固定解析、前端重寫、PTR 及空答案。省略時維持基準比對，適合會變動的答案。填入 `[]` 則必須沒有答案，可配合 `rcode: 0` 驗收 NODATA。兩份樣本即使同樣錯誤，候選多出、缺少或答錯指定記錄仍會回報 `unexpected_answers`。報告不輸出預期或實際答案。
- 每筆預期記錄包含 `type`、`value` 及與樣本一致的選填 `owner`，不填 `ttl`，TTL 上限仍用 `max_ttl`。含 CNAME 時所有記錄均須明列 owner，且別名須形成一條無循環的鏈。若有最終記錄，其類型須與查詢相符，owner 須為鏈尾。清單未收錄原始查詢名，無法核實鏈起點或外部資料來源。僅使用已獨立確認且與樣本一致去識別的預期值。
- `planned` 是預期筆數，`missing_both` 是兩份都缺的筆數。未列入清單、漏測、路徑或回覆碼不符、TTL 超限均回傳 1。跨主機、重複案例、空清單或缺少任一預期路徑會回傳 2。清單本身不提供實際路徑證據，也不能判定上游答案真偽。

### 查詢耗時驗收

樣本的每筆 `rows` 可附 `elapsed_us`，單位與 CLI `query` 回報的微秒一致。在 `--plan` 的案例中可選填下列欄位，分別核對同一案例、查詢類型和傳輸協議，兩個限制都包含等號。

- `max_elapsed_us` 限制候選耗時，超出回報 `elapsed_limit`。基準也很慢時仍能攔下。
- `max_increase_us` 限制候選比基準多花的時間，超出回報 `elapsed_increase`。填 0 表示不允許變慢。

例如在案例加入 `"max_elapsed_us": 250000, "max_increase_us": 50000`，表示 UDP、TCP 各自最多 250 毫秒，且各自最多比基準慢 50 毫秒。三個數值均須為 0 至 9007199254740991 的整數。缺少必要耗時會回報 `candidate_elapsed_missing` 或 `baseline_elapsed_missing`，不會當作 0。耗時驗收僅接受 NOERROR 和 NXDOMAIN。即使原本期望 SERVFAIL 或 REFUSED，該回覆也不能證明滿足耗時要求，依使用的測量值回報 `candidate_elapsed_error` 或 `baseline_elapsed_error`。缺少整筆查詢仍依原規則報錯。未指定限制時，耗時差異不影響既有判定，報告不列出原始耗時。

[CLI 計時](../src/query.rs) 以 `Instant` 量度回環 DNS 傳送至收包的時間，包含 TCP 建連，不含其後的封包解碼。`as_micros()` 捨去不足一微秒的部分，因此有效回覆可明列整數 `0`。微秒是輸出單位，系統時鐘的實際解析度未必達一微秒。缺欄代表未量測，`null`、小數與布林值為無效輸入。`diagnose` 的 INVALID 或 UNAVAILABLE 也可能有等候耗時，但沒有可驗收的 DNS 回覆碼，不能當成有效樣本。

請將冷啟動與熱快取分開編號，一次取樣用一個案例代號。這是逐筆檢查，無法從單次比對推算長期 P95 或判定逾時原因。不要將沒有 DNS 回覆的逾時填成成功或零耗時。

### 負回覆的 SOA 驗收

對有 SOA 的 NXDOMAIN（`rcode: 3`）或 NODATA（`rcode: 0`），可在基準及候選的空答案樣本加入 `negative_soa`。抄錄 Authority 中 SOA 記錄的 TTL 與 MINIMUM，兩者均為 0 至 2147483647 的整數秒。不要帶入網域、郵件地址或序號。範例為一筆 UDP 樣本，TCP 需另記。

```json
{"case_id":"ddns-nx","transport":"udp","qtype":"AAAA","rcode":3,"route":"remote",
 "answers":[],"negative_soa":{"ttl":5,"minimum":2}}
```

以下是對應的驗收清單案例。設定 `max_negative_ttl` 即要求空答案，可明列 `expected_answers: []`。不可同時要求正答案或設定答案的 `min_ttl`、`max_ttl`。

```json
{"case_id":"ddns-nx","qtype":"AAAA","rcode":3,"routes":{"udp":"remote","tcp":"remote"},
 "max_negative_ttl":2}
```

- 工具取兩個 SOA 欄位較小值做比較。範例結果為 2 秒。候選比基準更長回報 `negative_ttl`，超出計畫上限回報 `negative_ttl_limit`。報告不列出原始數值。
- 任一側提供 SOA，或指定上限時，兩側都須提供 SOA，缺少時分別回報 `baseline_soa_missing` 和 `candidate_soa_missing`。未觀測請省略欄位，勿填 0 代替。兩邊都沒提供且未指定上限時跳過此檢查。沒有 SOA 的合成封鎖可維持原來的空答案驗收。
- 僅支援 Answer 為空的案例。這個比較無法推算實際快取存留時間。先前[隔離測試](#隔離-linux-上游驗證)觀察到短 SOA 下 MosDNS 仍可快取 NXDOMAIN 30 秒。驗收時仍需分開測量冷、熱及到期後查詢與上游命中。

## 測試

執行 `kokorobox-dns --version` 核對 Cargo 套件版本。這不會檢查外部核心或判定檔案來源。[Rocky 測試策略](../packaging/rocky-smoke.json) 僅供隔離測試。埠號 31553–31555 是示例，先確認本機未使用。31553 只在回環提供查詢，另外兩個是未啟用的回環上游佔位。只使用本地記錄、封鎖與私有區案例。

```sh
cargo fmt -- --check
cargo test --locked --offline
cargo clippy --locked --offline --all-targets -- -D warnings
cargo build --locked --offline
python3 -B tests/loopback.py
python3 -B tests/readiness.py -v
python3 -B tests/service.py
python3 -B tests/web.py -v
python3 -B tests/native_console.py -v
```

Rust 測試檢查產生的插件、路由與拒絕條件。預設 Python 測試只使用標準庫和倉庫內的 mock，於 `target/` 下建立暫存檔，使用隨機 IPv4 回環高埠，測試後停止子程序。mock 依監聽設定回覆固定 A 記錄，驗證前景啟動、參數、UDP／TCP 封包及錯誤處理，不模擬 MosDNS 的分流或 TLS。

[原生測試](../tests/native_console.py) 在獨立目錄以空的工具搜尋路徑、替身核心及複製的單一執行檔驗證啟停、資源內容、進階草稿雙向讀取和權限。Web 測試分別啟動兩個臨時回環 HTTP 伺服器，驗證請求來源、金鑰、路徑、輸入大小、日誌最小化、版本隔離、差異摘要、預覽與儲存結果一致性。若已有 Node 20+，亦以簡化 DOM 執行實際 JavaScript 和 API 互動，以 Node Web Crypto 及獨立算出的預期值測試原始清單、BOM／CRLF、大小邊界與匯入失敗，這組模擬測試不涵蓋真實瀏覽器呈現或 CSP 執行。

### 真實瀏覽器回環測試

已建置 Rust 工具且本機有可信的 Chrome 時，可以從倉庫根目錄執行下列測試。只需 Python 標準庫和瀏覽器本身，不需下載清單或安裝 WebDriver。

```sh
python3 -B tests/browser.py --chrome "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
```

[瀏覽器測試](../tests/browser.py) 使用獨立的 headless Chrome、臨時設定檔和匿名程序管道，不開除錯埠，不使用日常瀏覽資料。關閉背景連線與擴充套件，僅對測試程序設定非回環名稱解析失敗及指向保留但不接受連線的回環代理。這些是瀏覽器層限制，未使用作業系統網路命名空間。測試只存取回環，Rust 的 `run` 使用替身子程序，不啟動 DNS。Python 在伺服器端暫停回應，Rust 在瀏覽器收到成功回應後延遲交給畫面，以驗證鎖定期間的回應隔離。管理金鑰、合成策略、日誌、清單和草稿都只供本輪測試使用。

- macOS Chrome 159.0.8154.113 通過檔案輸入、Web Crypto 原始位元組核對、未提供與格式錯誤、BOM／換行差異，以及 0、2,999,999、3,000,000、3,000,001 位元組邊界測試。另測具名來源重複附加、更新缺少新摘要和摘要不符均遭拒，以及成功更新後舊規則移除。另驗證預覽後復原、手動編輯與儲存時取消復原、鎖定時清除暫存內容。預覽不留檔案，明確儲存只建立一份獨立草稿，核對變更數量和摘要。
- 管理頁面實際觸發 Chrome 的 CSP 強制攔截事件，涵蓋行內腳本、跨來源連線和圖片、修改 base 及表單提交。測試端未收到上述探測流量。
- 另一個臨時回環埠提供獨立頁面，分別透過 `127.0.0.1`（同站不同來源）與 `localhost`（跨站）發起請求。對照 Chrome 產生的 Origin、Sec-Fetch-Site 和伺服器結果。簡單 POST 有到達並被拒絕，帶 Authorization 的 JSON 請求在 OPTIONS 預檢收到 403 後沒有送出 POST。兩種頁面均無法讀取結果，也沒有新增草稿。iframe 的 GET 及以 localhost 別名直接開啟管理頁均收到 403。iframe 已被伺服器拒絕，未單獨證明 frame-ancestors 或 X-Frame-Options 的效果。
- 修正 Chrome 返回上一頁時曾將規則、代理位址和未儲存的 hosts 還原到隱藏表單的問題。檢查點擊鎖定當下及歷史導覽返回後的表單、當頁工作階段、查詢結果、搜尋與差異文字。檢查 localStorage、sessionStorage 和可見 Cookie 均為空。刻意延遲成功的預覽和查詢回應，在鎖定或再次登入後才放行，舊資料未重新顯示。延遲讀檔另由 Node 模擬測試。沒有測試清除程序記憶體、系統快照、瀏覽器當機復原或密碼管理工具的能力。
- 確認 512 像素圖示解碼成功，五個分頁在 360 與 1100 CSS 像素寬度下沒有整頁水平溢出。未檢查所有裝置、視覺細節或其他瀏覽器。

### 可選的真實核心測試

先核實核心來源、平台及版本，並把壓縮檔 SHA-256 與 [GitHub 官方 release API](https://api.github.com/repos/IrineSistiana/mosdns/releases/tags/v5.3.4) 的資產摘要比對。測試使用本機已備妥的 OpenSSL、Python 標準庫及回環高埠，無需安裝憑證。測試專用的伺服器憑證、金鑰和設定在結束時清除。下列 loopback.py 的兩個上游只提供本機 DoT，且透過獨立 Python TLS 客戶端先確認可回覆。

```sh
core=/absolute/path/to/trusted/mosdns
openssl=/absolute/path/to/trusted/openssl

# Linux 正向測試。以子程序的 SSL_CERT_FILE 提供測試信任。
python3 -B tests/loopback.py --core "$core" --openssl "$openssl"

# 上游憑證不受信任時的測試，同時測試本地加密入口
python3 -B tests/loopback.py --core "$core" --openssl "$openssl" --untrusted-ca --client-tls

# 以 CLI 狀態樣本和臨時 SOCKS5 轉送，核對數字 IP、DoT 握手和斷線時的失敗路徑
python3 -B tests/proxy.py --core "$core" --openssl "$openssl"

# 真實核心的本地記錄及健康檢查，再用核心內的固定回覆測試解析策略
python3 -B tests/advanced.py --core "$core"
```

- `--client-tls` 可加在任一模式。需要 OpenSSL 支援 `req -addext` 和 `s_client -quic`。客戶端以獨立的測試憑證驗證 DoT、DoH HTTP/1.1 GET／POST、DoQ，測試錯誤主機名、localhost A／AAAA、保留名稱及兩條上游路徑。
- `--untrusted-ca` 刻意不把上游測試憑證交給核心信任。檢查 UDP／TCP 的兩種預設策略、上游收到的 TLS SNI 和目標埠、核心的未知 CA 錯誤及 SERVFAIL，並驗證未配置的 PTR 和 `.local` 被拒絕。另查灰名單 A／AAAA 與 TXT，確認前者遇到不可信憑證停在本地，後者只嘗試境外上游。此測試不會放寬任何 TLS 驗證，也不能證實受信任上游可成功轉發。
- `advanced.py` 先用 `run` 啟動經比對的原始輸出，驗證本地記錄、轉址、過濾、統計與 `doctor`。第二輪僅在測試副本中將兩個 forward 換成核心內的固定答案，直接啟動測試核心。以回覆和各路查詢次數確認混合位址、境外重查、拒絕 IP、快取和 DDNS 上限。此輪沒有網路上游，不提供受信任 TLS 成功轉發的證據。
- **實測**　在 macOS arm64 使用官方 v5.3.4 和 OpenSSL 4.0.3，拒絕不可信憑證、代理與進階策略三項測試通過。另驗證真實核心運行時另存關閉過濾的草稿，原策略、設定與有效封鎖行為保持不變。此平台上的 DoT 正向測試在上游回報 `x509: certificate signed by unknown authority`，未能取得正常上游答案。[Go 的 Darwin 實作](https://go.dev/src/crypto/x509/root_darwin.go) 依賴系統信任，[使用 SSL_CERT_FILE 的 Unix 實作](https://go.dev/src/crypto/x509/root_unix.go) 不含 Darwin。未變更鑰匙圈或系統信任。
- Linux arm64 另通過上述 DoT 正向、錯誤主機名、未知 CA、代理和進階策略測試。該次 Linux 測試未開啟 `--client-tls`。

### 隔離 Linux 上游驗證

這組測試用暫時的根 CA 簽發帶 SAN 的伺服器憑證，只對測試核心子程序設定 `SSL_CERT_FILE` 和空的 `SSL_CERT_DIR`。不匯入系統信任。上游、客戶端和無驗證 SOCKS5 轉送器都只使用 `127.0.0.1` 隨機高埠。每次透過本倉庫的 `render`、`check`、`run` 啟動真實核心，代理開關採用模擬的一般使用者 CLI 狀態及 `--proxy on`／`off`。

**從有本機 Docker 的主機重跑**　使用已在運行的本機引擎、預先備妥的可信 Linux arm64 映像、Python 3、Bash、tar 和 Cargo 快取。測過的 `rust:1.85-bookworm` 映像內有 Rust 1.85.1、Python 3.11.2 及 OpenSSL 3.0.15。請先從 [官方 v5.3.4 資產頁](https://github.com/IrineSistiana/mosdns/releases/expanded_assets/v5.3.4) 確認 ZIP 來源及摘要。從倉庫根目錄執行下列命令。

```sh
bash tests/linux_arm64.sh /absolute/path/to/mosdns-linux-arm64.zip rust:1.85-bookworm
```

[隔離腳本](../tests/linux_arm64.sh) 固定核對該版 Linux ARM64 ZIP 的 SHA-256 `82d80a1a21606fca0bc6b65ac6f90d30cff6bb4a19a6ab6a246cf247dbb78bc0`，解出指定核心後再核對二進位摘要。不完整的 ZIP 會在執行核心前遭拒。只使用既有映像與離線依賴，以 `--network=none`、`--pull=never`、非特權 UID、唯讀根檔案系統及暫存記憶體執行。無主機目錄掛載，未發布埠。腳本不啟停 Docker、不下載核心或映像，結束時移除容器和本次暫存副本。使用者提供的 ZIP 仍由使用者保管。

**重用已核驗的官方壓縮檔**

```sh
# 離線測試缺失、符號連結、長度錯誤與等長錯檔。AGH 測項需有 MosDNS 壓縮檔
python3 -B tests/release_cache.py -v
# 只驗證兩份壓縮檔與執行檔，不需要 Docker，不啟動核心
bash tests/linux_arm64.sh --cached --verify-only --cached
# 僅 MosDNS
bash tests/linux_arm64.sh --cached rust:1.85-bookworm
# 加測 AdGuard Home
bash tests/linux_arm64.sh --cached rust:1.85-bookworm --cached
```

第一個 `--cached` 讀取 `target/verified-releases/v5.3.4-mosdns-linux-arm64.zip`，第三個讀取 `target/verified-releases/v1.0.3-AdGuardHome_linux_arm64.tar.gz`。兩個位置也可以分別傳入原始檔路徑。只有省略第三個參數才跳過 AGH。明確要求的檔案缺失、為符號連結或摘要不符時停止，沒有自動下載。每次都重驗官方壓縮檔大小（[MosDNS](https://github.com/IrineSistiana/mosdns/releases/tag/v5.3.4) 6,591,859 位元組、[AGH](https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.3) 11,733,598 位元組）、壓縮檔與執行檔 SHA-256。比對摘要只能確認位元組一致，沒有獨立驗證發布者簽章。快取只保留原始壓縮檔，位於 Git 忽略的私有目錄。清除整個 `target`（例如 `cargo clean`）會一併移除快取。

**在已隔離的 Linux 環境直接重跑**　先完成離線建置。需獨立網路命名空間，只有回環介面啟用，IPv4 路由表為空，且沒有其他 UDP 流量。MosDNS 測試允許系統列出停用的隧道介面。請先自行核驗原始核心檔。[控制測試](../tests/fixture_controls.py) 只測試憑證、上游和轉送器，可單獨在 macOS 執行。

```sh
python3 -B tests/fixture_controls.py --openssl "$openssl"
python3 -B tests/trusted.py --core "$core" --openssl "$openssl" --expiry
```

Linux arm64 官方 v5.3.4 的 [整合測試](../tests/trusted.py) 通過 14 組路徑案例、2 組策略案例與 4 組雙棧及負快取案例。每項路徑檢查均包含 UDP 和 TCP 客戶端。

| 案例 | DoT 及 DoH 實測結果 |
|---|---|
| 直連、SOCKS5 正向查詢 | 回覆指定的 A 記錄。核對 TLS SNI、查詢名稱和代理的數字 IP 目標。代理出站來源埠與境外上游收到的每條 TCP 連線一致。 |
| 錯誤主機名、未知 CA | 兩條路徑均有對應的 x509 錯誤，回 SERVFAIL，沒有向失敗的上游送出 DNS 內容。 |
| 上游停止、代理中斷 | 先成功查詢，再中斷連線，改查新名稱。均回 SERVFAIL，未在受控端觀察到改走直連或本地預設上游。本地查詢仍成功。 |
| 分流策略 | 灰名單本地接受或經代理重查，確認路由快取命中、拒絕 IP 不入快取、DDNS 更新與 TTL 上限。本地上游停止時本地與灰名單均失敗，境外仍成功。 |
| 雙棧、混合回覆 | 直連和 SOCKS5 核對同一名稱 A 與 AAAA 分開快取。灰名單其中一個位址在本地範圍外時重查，任一最終位址命中拒絕清單即捨棄整包。以修正後同名重查確認拒絕結果未被快取。 |
| 負快取 | NXDOMAIN 與 NODATA（NOERROR、答案為空）使用含 SOA 的回覆。立即跨 UDP／TCP 重查時無額外上游請求。灰名單收到本地負回覆仍向境外重查。 |

`--expiry` 另對兩種協定的 SOCKS5 路徑各等候約 31 秒，隔離腳本已啟用。測試上游的 SOA TTL 和 MINIMUM 同為 2 秒，第一次負回應後立即把上游改成正向答案。第 3 秒 NODATA 已恢復，NXDOMAIN 仍命中負快取。第 31 秒 NXDOMAIN 才在本次探測中取得新答案。這與 [MosDNS v5.3.4 的 NXDOMAIN 固定 30 秒規則](https://github.com/IrineSistiana/mosdns/blob/v5.3.4/plugin/executable/cache/utils.go#L173-L185) 一致。需快速恢復的動態名稱請規劃 `ddns_domains`，並另行確認前端快取行為。

測試比對各端的實際連線及名稱，並在成對查詢前後核對 Linux `/proc/net/snmp` 的 UDP 送出計數，預期只有回環客戶端的一問一答。這份證據限於受控路徑與測試期間，無完整封包擷取，也無法證明其他網路環境不會洩漏。上游 DoH 實際使用 HTTP/1.1 GET。控制測試另涵蓋 POST。另在 Linux x86_64 上以開發版實測 IP DoH 及區網 SOCKS5，逐組取樣時曾出現 SERVFAIL。未驗證 MosDNS 上游 POST、HTTP/2、實際代理出口、真實 Mihomo／TUN 或兩台 Linux 主機及其 AGH 設定的完整遷移。TLS 與策略測試無法證實上游答案必然正確。

### 隔離 AGH 串接驗證

可選用 [AdGuard Home v1.0.3 官方 Linux arm64 發行檔](https://github.com/AdguardTeam/AdGuardHome/releases/expanded_assets/v1.0.3)。沿用上述 Linux 測試條件，第三個參數為已核驗的原始壓縮檔。省略時跳過 AGH。腳本比對發行檔 SHA-256 `87ccc0d235f4d6b1746ca173d4df9e6badda0a03ff91c499c4bf6d2df78cee45`，只取指定執行檔，再檢查二進位摘要及顯示版本。摘要可確認檔案與指定發行檔相符，未獨立驗證簽署者。

```sh
bash tests/linux_arm64.sh /absolute/path/to/mosdns-linux-arm64.zip rust:1.85-bookworm /absolute/path/to/AdGuardHome_linux_arm64.tar.gz
```

[串接測試](../tests/agh.py) 在同一個無外網容器內建立臨時 AGH 策略，先執行 `--check-config`，再以前景方式啟動。檢查 UDP、TCP 與管理 HTTP 僅監聽 `127.0.0.1` 的臨時埠。唯一上游與 bootstrap 都指向同一數字回環位址的 MosDNS，未配置備援。三輪都關閉訂閱更新、私有反查、查詢日誌、統計與 DHCP。第一輪關閉兩層快取，第二輪只啟用 AGH 快取，第三輪同時啟用兩層快取。此測試沒有管理帳號，請勿將設定用於其他環境。

- UDP 與 TCP 用戶端均驗證前端廣告封鎖、例外、重寫，以及後端封鎖、私有 hosts、本地 DoT、經 SOCKS5 測試代理的境外 DoH 和 A／AAAA 回覆。用後端臨時查詢摘要、兩端上游收到的名稱及連線核對各層處理位置。
- 關閉代理後，新境外查詢回 SERVFAIL，受控上游未收到直連，本地 DoT 繼續運作。停止後端但保留前端時，新查詢回 SERVFAIL，前端封鎖與重寫仍生效。每次轉送失敗時 Linux UDP `NoPorts` 增加兩次，符合 [dnsproxy 遇到連線錯誤重試一次](https://github.com/AdguardTeam/dnsproxy/blob/v0.87.1/upstream/plain.go#L127-L142) 的行為。
- 第二輪使用 4 MiB 前端快取，關閉過期回覆（`cache_optimistic`），最低 TTL 為 0。以 UDP 送出數和上游查詢紀錄區分命中與重新轉送。同名 A 和 AAAA 分開快取，可跨 UDP／TCP 命中。上游 TTL 60 秒的 DDNS 記錄經策略限制到 2 秒，與普通 2 秒 A 記錄都在 3 秒後取得新位址。SOA TTL 和 MINIMUM 都為 2 秒的 NXDOMAIN 與 NODATA 也先命中，3 秒後取得新 AAAA。此輪 MosDNS 快取關閉。
- 第三輪另啟用 MosDNS 每條路徑 128 筆快取。一般名稱的 NXDOMAIN 在第 3 秒仍未更新。UDP 計數顯示 AGH 已重新轉送，DoH 上游沒有收到新查詢。第 31 秒再查才取得新 AAAA。相同條件下，NODATA 和列入 `ddns_domains` 的子網域 NXDOMAIN 在第 3 秒就重新查詢了上游並取得新 AAAA。這些是離散採樣時間。DDNS 繞過後端快取，前端仍可在有效期內回覆舊答案。
- 測試代理中斷後，A 尚未到期時仍可命中，到期後回 SERVFAIL。後端停止後，尚有效的 AAAA 仍可使用，全新名稱回 SERVFAIL。驗收出口或回退時請另用未快取的名稱，對照上游實收查詢，勿只依據一次成功回覆。
- 計數只描述隔離命名空間內的觀測結果，未逐包擷取。仍需另驗現用 AGH 的快取、客戶端例外、過濾清單、私有反查、日誌與統計，以及正式代理和實際網路出口。

## 授權

網站標誌與分頁圖示沿用 KokoroBox Desktop 的 `resources/icon.png`（來源版本 `3af0a71e7c0b78ff08061579d3cdb8a5fb111e4d`，與其 `build/icon.png` 相同），以 [web/icon.png](../web/icon.png) 提供本機副本。

本倉庫採用 [GPL-3.0-only](../LICENSE)。發行包以獨立執行檔形式附上兩個 GPLv3 核心，保留各自的授權檔和對應提交的上游原始碼快照。發布前仍需核對完整對應原始碼、內嵌資源、建置腳本、第三方依賴與授權聲明的可取得性。若原始碼封存檔重產後摘要不同，必須重新審核，不可略過驗證。
