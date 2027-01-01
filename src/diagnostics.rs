//! Keep machine output and the default English diagnostics stable. Localize
//! only application messages, never substitute text inside user input.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Language {
    En,
    Hant,
    Hans,
}

impl Language {
    pub fn parse(tag: &str) -> Result<Self, &'static str> {
        match tag.to_ascii_lowercase().as_str() {
            "en" => Ok(Self::En),
            "zh-hant" => Ok(Self::Hant),
            "zh-hans" => Ok(Self::Hans),
            _ => Err("expected help language en, zh-Hant or zh-Hans"),
        }
    }

    fn pick(self, hant: &'static str, hans: &'static str) -> &'static str {
        if self == Self::Hans {
            hans
        } else {
            hant
        }
    }

    fn phrase(self, key: &str) -> Option<&'static str> {
        let (hant, hans) = match key {
            "OK: policy (offline)" => ("策略檢查通過（離線）", "策略检查通过（离线）"),
            "OK: policy and generated config match (offline)" => (
                "策略與產生的設定相符（離線）",
                "策略与生成的配置一致（离线）",
            ),
            "expected help language en, zh-Hant or zh-Hans" => (
                "請指定 en、zh-Hant 或 zh-Hans",
                "请指定 en、zh-Hant 或 zh-Hans",
            ),
            "cache snapshot unavailable" => ("快照無法使用","快照不可用"),
            "cache" => ("快取持久化失敗", "缓存持久化失败"),
            "incompatible source versions"=>("來源或目標不符，或缺少預期摘要核對","来源或目标不符，或缺少预期摘要核对"),
            "source block absent or ambiguous"=>("清單區段不存在或有多處符合","列表区段不存在或有多处匹配"),
            "invalid or damaged source version"=>("來源版本無效或已損毀","来源版本无效或已损坏"),
            "cannot store source version"=>("無法保存清單版本","无法保存列表版本"),
            "invalid source ID or target"=>("來源代號或匯入目標無效","来源代号或导入目标无效"),
            "upstream_log requires query_log" => ("記錄上游轉送需先啟用查詢摘要","记录上游转发需要先启用查询摘要"),
            "log window exceeds 512 KiB" => ("日誌超過 512 KiB","日志超过 512 KiB"),
            "cache_log requires query_log and cache_entries > 0" => ("請先啟用查詢摘要，並設定正數的快取筆數","请先启用查询摘要，并设置正数的缓存条数"),
            "--cold-start requires --cache-dir" => ("--cold-start 需要 --cache-dir","--cold-start 需要 --cache-dir"),
            "invalid change manifest or directory" => ("候選與回退檔目錄或清單無效","候选与回退文件目录或清单无效"),
            "change files differ from manifest or policy" => ("候選或回退檔與摘要或策略不符，請檢查檔案及憑證","候选或回退文件与摘要或策略不符，请检查文件及证书"),
            "invalid or mismatched saved draft"=>("舊草稿無效或與核心設定不符","旧草稿无效或与核心配置不符"),
            "draft changed, compare again"=>("草稿已變更，請重新比較","草稿已更改，请重新比较"),
            "saved draft conflicts with web port or TLS files"=>("舊草稿與管理埠或 TLS 檔案衝突","旧草稿与管理端口或 TLS 文件冲突"),
            "cannot restore draft"=>("無法另存舊草稿","无法另存旧草稿"),
            "invalid draft revision" => ("草稿版本號無效","草稿版本号无效"),
            "no pending config" => ("草稿與啟動設定相同。","草稿与启动配置相同。"),
            "cannot prepare pair" => ("無法建立候選和回退檔，請檢查憑證及目錄","无法建立候选和回退文件，请检查证书及目录"),
            "cache persistence required" => ("需要啟用快取持久化","需要启用缓存持久化"),
            "invalid DNS query" => ("請檢查查詢類型及傳輸協定","请检查查询类型和传输协议"),
            "DNS listener unavailable or timed out" => ("DNS 未回應或逾時","DNS 未响应或超时"),
            "invalid DNS reply" => ("DNS 回覆無效","DNS 响应无效"),
            "management request failed, check the private session.json, run mode and query arguments" => ("管理請求失敗，請檢查私有 session.json、運行模式及查詢參數","管理请求失败，请检查私有 session.json、运行模式及查询参数"),
            "read policy" => ("無法讀取策略", "无法读取策略"),
            "inspect config" => ("無法檢查設定檔", "无法检查配置文件"),
            "read config" => ("無法讀取設定檔", "无法读取配置文件"),
            "create config" => ("無法建立設定檔", "无法创建配置文件"),
            "write config" => ("無法寫入設定檔", "无法写入配置文件"),
            "exec MosDNS" => ("無法啟動 MosDNS", "无法启动 MosDNS"),
            "MosDNS configuration filename must end in .json" => (
                "MosDNS 設定檔名須以 .json 結尾",
                "MosDNS 配置文件名须以 .json 结尾",
            ),
            "expected an existing regular config file (no symlinks)" => (
                "設定檔須為現有的一般檔案，不可使用符號連結",
                "配置文件须为现有的普通文件，不可使用符号链接",
            ),
            "config must not be writable by group or others" => (
                "群組和其他人不可有設定檔寫入權限",
                "用户组和其他人不可有配置文件写入权限",
            ),
            "config differs from policy output; render a fresh file" => (
                "設定與策略不符，請用 render 建立新檔",
                "配置与策略不符，请用 render 创建新文件",
            ),
            "bundled core missing or invalid; verify and restore the complete package" => (
                "隨附核心遺失或無效，請核驗並還原完整套件",
                "随附核心缺失或无效，请核验并还原完整软件包",
            ),
            "supply absolute paths to an existing AGH config and work directory" => (
                "請提供現有 AGH 設定檔及工作目錄的絕對路徑",
                "请提供现有 AGH 配置文件和工作目录的绝对路径",
            ),
            "supply an absolute path to a trusted MosDNS v5 executable" => (
                "請提供受信任 MosDNS v5 執行檔的絕對路徑",
                "请提供受信任 MosDNS v5 可执行文件的绝对路径",
            ),
            "cannot load policy, run check" => {
                ("無法載入策略，請執行 check", "无法加载策略，请执行 check")
            }
            "invalid policy, run check" => ("策略無效，請執行 check", "策略无效，请执行 check"),
            "invalid route case at line" => ("無效的分流樣本行號","无效的分流样本行号"),
            "expected 1..32 route cases within 16384 bytes" => ("請輸入 1 至 32 筆分流樣本，限 16384 位元組","请输入 1 至 32 条分流样本，限 16384 字节"),
            "route expectations failed" => ("分流與預期不符","分流与预期不符"),
            "expected UTF-8 route cases" => ("請使用 UTF-8 分流樣本","请使用 UTF-8 分流样本"),
            "invalid CNAME suffix" => ("請填寫至少兩段的 CNAME 目標網域","请填写至少两段的 CNAME 目标域名"),
            crate::explain::INVALID_CNAME => ("請輸入 1 至 16 個 CNAME 目標，限 4096 位元組","请输入 1 至 16 个 CNAME 目标，限 4096 字节"),
            crate::explain::SAMPLE_CONFLICT => ("每次只能提供一種回覆樣本","每次只能提供一种响应样本"),
            "--cname-targets and --proxy on both require stdin" => ("--cname-targets 和 --proxy on 都需要標準輸入，無法併用","--cname-targets 和 --proxy on 都需要标准输入，无法同时使用"),
            crate::explain::outcomes::INVALID => ("請輸入 1 至 6 批，限 512 位元組。每個成員填 IP=...、NXDOMAIN、NODATA、SERVFAIL、REFUSED 或 TIMEOUT","请输入 1 至 6 批，限 512 字节。每个成员填 IP=...、NXDOMAIN、NODATA、SERVFAIL、REFUSED 或 TIMEOUT"),
            crate::explain::outcomes::CONFLICT => ("情境與分流路徑或回覆 IP 衝突，請核對批次及成員數","情境与分流路径或响应 IP 冲突，请核对批次及成员数"),
            "--outcomes and --proxy on both require stdin" => ("--outcomes 和 --proxy on 都需要標準輸入，無法併用","--outcomes 和 --proxy on 都需要标准输入，无法同时使用"),
            crate::explain::INVALID_ANSWER => ("請輸入 1 至 32 個與 A 或 AAAA 相符的回覆 IP，限 2048 位元組","请输入 1 至 32 个与 A 或 AAAA 匹配的响应 IP，限 2048 字节"),
            "--answer-ips and --proxy on both require stdin" => ("--answer-ips 和 --proxy on 都需要標準輸入，無法併用","--answer-ips 和 --proxy on 都需要标准输入，无法同时使用"),
            "invalid query name" => ("查詢名稱無效", "查询名称无效"),
            "expected A, AAAA, CNAME, PTR, MX, TXT, SRV, SVCB, HTTPS, CAA, NS, SOA or 1..65535" => (
                "查詢類型須為 A、AAAA、CNAME、PTR、MX、TXT、SRV、SVCB、HTTPS、CAA、NS、SOA 或 1..65535",
                "查询类型须为 A、AAAA、CNAME、PTR、MX、TXT、SRV、SVCB、HTTPS、CAA、NS、SOA 或 1..65535",
            ),
            "missing plugins" => ("缺少外掛清單", "缺少插件清单"),
            "missing tag" => ("缺少外掛標籤", "缺少插件标签"),
            "unsupported compiled policy" => ("不支援此策略的編譯結果", "不支持此策略的编译结果"),
            "expected an unprivileged DNS port" => {
                ("DNS 連接埠須為 1024..65535", "DNS 端口须为 1024..65535")
            }
            "--wait expects 1..60 seconds" => (
                "--wait 須為 1 至 60 秒的整數",
                "--wait 须为 1 至 60 秒的整数",
            ),
            "DNS readiness timeout" => ("等候 DNS 就緒逾時", "等待 DNS 就绪超时"),
            "invalid reply" => ("回覆無效", "响应无效"),
            "CLI status too large" => ("CLI 狀態資料過大", "CLI 状态数据过大"),
            "expected ordinary-user kokorobox status --json on stdin" => (
                "請從標準輸入提供一般使用者的 kokorobox status --json",
                "请从标准输入提供普通用户的 kokorobox status --json",
            ),
            "no verified running CLI listener" => {
                ("無法確認 CLI 代理正在監聽", "无法确认 CLI 代理正在监听")
            }
            "MosDNS v5.3.4 does not support SOCKS5 authentication" => (
                "MosDNS v5.3.4 不支援 SOCKS5 認證",
                "MosDNS v5.3.4 不支持 SOCKS5 认证",
            ),
            "invalid mixed port" => ("混合代理連接埠無效", "混合代理端口无效"),
            "pipe kokorobox status --json into --proxy on" => (
                "請將 kokorobox status --json 的輸出傳給 --proxy on",
                "请将 kokorobox status --json 的输出传给 --proxy on",
            ),
            "expected --proxy on, off or loopback IP:port" => (
                "--proxy 須為 on、off 或回環 IP:連接埠",
                "--proxy 须为 on、off 或回环 IP:端口",
            ),
            "listen_port must be 1024..65535" => (
                "listen_port 須為 1024..65535",
                "listen_port 须为 1024..65535",
            ),
            "socks5 must use a distinct loopback port >= 1024" => (
                "socks5 須使用不衝突的回環連接埠，最小為 1024",
                "socks5 须使用不冲突的回环端口，最小为 1024",
            ),
            "expected reverse DNS suffix" => ("請填寫反向 DNS 後綴", "请填写反向 DNS 后缀"),
            "invalid default route or group" => ("預設路徑或群組無效", "默认路径或组无效"),
            "invalid or duplicate upstream group name" => {
                ("上游群組名稱無效或重複", "上游组名称无效或重复")
            }
            "too many upstream groups" => ("上游群組最多 16 組", "上游组最多 16 组"),
            "invalid group retry_rcodes" => (
                "備援回覆碼只接受 SERVFAIL、REFUSED、NXDOMAIN，且不可重複",
                "备用响应码只接受 SERVFAIL、REFUSED、NXDOMAIN，且不可重复",
            ),
            "answer_allow_ips requires 1..64 entries" => (
                "群組允許的回覆 IP 須為 1 至 64 筆",
                "组内允许的响应 IP 须为 1 至 64 条",
            ),
            "answer_deny_cnames requires 1..64 entries" => ("群組拒絕的 CNAME 後綴須為 1 至 64 筆","组内拒绝的 CNAME 后缀须为 1 至 64 条"),
            "invalid or duplicate CNAME suffix" => ("CNAME 後綴無效或重複","CNAME 后缀无效或重复"),
            "answer_deny_cnames requires a list of suffixes" => ("answer_deny_cnames 須為後綴清單","answer_deny_cnames 须为后缀列表"),
            "answer_deny_ips requires 1..64 entries" => (
                "群組拒絕的回覆 IP 須為 1 至 64 筆",
                "组内拒绝的响应 IP 须为 1 至 64 条",
            ),
            "answer_allow_ips cannot cover all addresses" => (
                "群組允許的回覆 IP 不可涵蓋全部位址",
                "组内允许的响应 IP 不可涵盖全部地址",
            ),
            "require_socks5 needs an enabled remote SOCKS5 proxy" => (
                "群組要求 SOCKS5，請啟用境外代理",
                "组要求 SOCKS5，请启用境外代理",
            ),
            "always_standby requires a backup batch" => (
                "同步待命需要至少兩批上游",
                "同步待命需要至少两批上游",
            ),
            "invalid group retry_nodata_types" => (
                "請指定不重複的 CNAME、MX、TXT、SRV、SVCB、HTTPS、CAA、NS 或 SOA",
                "请指定不重复的 CNAME、MX、TXT、SRV、SVCB、HTTPS、CAA、NS 或 SOA",
            ),
            "retry_nodata_types requires a backup batch" => (
                "按類型備援需要至少兩批上游",
                "按类型备用需要至少两批上游",
            ),
            "retry_address_type requires A or AAAA and enabled retry_empty_address" => (
                "請先開啟空位址備援，並指定 A 或 AAAA",
                "请先开启空地址备用，并指定 A 或 AAAA",
            ),
            "retry_empty_address requires a backup batch" => (
                "空位址備援需要至少兩批上游",
                "空地址备用需要至少两批上游",
            ),
            "retry_rcodes requires a backup batch" => (
                "指定備援回覆碼需要至少兩批上游",
                "指定备用响应码需要至少两批上游",
            ),
            "invalid group size, concurrency or threshold" => (
                "請檢查上游數量、並行數與回退門檻",
                "请检查上游数量、并发数与回退阈值",
            ),
            "A requires IPv4 and AAAA requires IPv6" => (
                "A 須填 IPv4，AAAA 須填 IPv6",
                "A 须填 IPv4，AAAA 须填 IPv6",
            ),
            "local address conflicts with exact Hosts name" => (
                "本地 A／AAAA 與精確 Hosts 同名，請將該名稱的位址集中在一處",
                "本地 A／AAAA 与精确 Hosts 同名，请将该名称的地址集中在一处",
            ),
            "expected HTTPS/SVCB service priority, target and optional alpn or port" => (
                "HTTPS／SVCB 須填服務優先值與目標，可選填 alpn 和 port",
                "HTTPS／SVCB 须填服务优先级和目标，可选填 alpn 和 port",
            ),
            "expected CAA 0 or 128, issue or issuewild, and issuer domain or ;" => (
                "CAA 請填 0 或 128、issue 或 issuewild，以及簽發者網域或分號",
                "CAA 请填 0 或 128、issue 或 issuewild，以及签发者域名或分号",
            ),
            "duplicate or conflicting CAA issuer for the same tag" => (
                "同標籤的 CAA 簽發者重複或與空值衝突",
                "同标签的 CAA 签发者重复或与空值冲突",
            ),
            "expected name TTL and A, AAAA, TXT, MX, SRV, HTTPS, SVCB, CAA, NS or SOA data" => (
                "請填寫名稱、TTL（0–86400 秒）與 A、AAAA、TXT、MX、SRV、HTTPS、SVCB、CAA、NS 或 SOA 資料",
                "请填写名称、TTL（0–86400 秒）与 A、AAAA、TXT、MX、SRV、HTTPS、SVCB、CAA、NS 或 SOA 数据",
            ),
            "expected _service._tcp or _service._udp, priority weight port host or 0 0 0 ." => (
                "SRV 名稱須以 _服務._tcp 或 _服務._udp 開頭，資料為優先值、權重、連接埠及主機名，或 0 0 0 .",
                "SRV 名称须以 _服务._tcp 或 _服务._udp 开头，数据为优先级、权重、端口及主机名，或 0 0 0 .",
            ),
            "expected SOA primary, mailbox name and five decimal integers in 0..4294967295" => (
                "SOA 須填主伺服器、DNS 格式信箱及五個 0–4294967295 的十進位整數",
                "SOA 须填主服务器、DNS 格式邮箱及五个 0–4294967295 的十进制整数",
            ),
            "expected one SOA per name" => ("同名只能有一筆 SOA","同名只能有一条 SOA"),
            "SOA primary cannot be a redirect source" => ("SOA 主伺服器不可為轉址來源","SOA 主服务器不可为重定向来源"),
            "expected NS target hostname without a trailing dot" => (
                "NS 目標須為不含尾點的完整主機名",
                "NS 目标须为不含尾点的完整主机名",
            ),
            "NS target cannot be a redirect source" => (
                "NS 目標不可為轉址來源",
                "NS 目标不可为重定向来源",
            ),
            "expected MX preference 0..65535 and hostname or 0 ." => (
                "MX 請填優先值（0–65535）和郵件主機名，或填 0 . 表示不收信",
                "MX 请填优先级（0–65535）和邮件主机名，或填 0 . 表示不收信",
            ),
            "null MX must be the only MX for this name" => (
                "Null MX 必須是該名稱唯一的 MX 記錄",
                "Null MX 必须是该名称唯一的 MX 记录",
            ),
            "unavailable SRV must be the only SRV for this name" => (
                "已標示服務不可用，不能再加同名 SRV",
                "已标明服务不可用，不能再加同名 SRV",
            ),
            "expected up to four distinct records with one TTL per name and type" => (
                "同名同類型最多四筆，內容不可重複，TTL 須一致",
                "同名同类型最多四条，内容不可重复，TTL 须一致",
            ),
            "expanded hosts exceed 3000000 bytes" => ("展開後的 Hosts 超過 3000000 位元組","展开后的 Hosts 超过 3000000 字节"),
            "expected domain_set, ip_set or hosts" => ("請指定 domain_set、ip_set 或 hosts","请指定 domain_set、ip_set 或 hosts"),
            "unsupported set lines" => ("不支援的清單行號", "不支持的列表行号"),
            "invalid expected SHA-256" => ("預期 SHA-256 格式錯誤", "预期 SHA-256 格式错误"),
            "set SHA-256 mismatch" => ("清單 SHA-256 不符", "列表 SHA-256 不符"),
            "expected UTF-8 set" => ("清單須為 UTF-8", "列表须为 UTF-8"),
            "set must contain 1..3000000 bytes" => {
                ("清單須為 1 至 3000000 位元組", "列表须为 1 至 3000000 字节")
            }
            "set has no entries" => ("清單沒有規則", "列表没有规则"),
            "use nodata or refused for a specific type" => (
                "限定記錄類型時請用 nodata 或 refused",
                "限定记录类型时请用 nodata 或 refused",
            ),
            "invalid ordered rule" => ("優先規則的動作或條件無效", "优先规则的动作或条件无效"),
            "too many ordered rule groups" => {
                ("優先規則分組超過 256 組", "优先规则分组超过 256 组")
            }
            "invalid, reserved or duplicate suffix" => {
                ("網域後綴無效、保留或重複", "域名后缀无效、保留或重复")
            }
            "IP identity requires DoH or DoH3 and the same dial_ip" => (
                "以 IP 驗證憑證時須使用 DoH 或 DoH3 且與 dial_ip 相同",
                "以 IP 验证证书时须使用 DoH 或 DoH3 且与 dial_ip 相同",
            ),
            "lan_socks5 requires a distinct RFC1918 IPv4 endpoint on port >= 1024" => (
                "lan_socks5 須使用不衝突的 RFC1918 私有 IPv4 位址及 1024 以上連接埠",
                "lan_socks5 须使用不冲突的 RFC1918 私有 IPv4 地址及 1024 以上端口",
            ),
            "expected a DNS hostname for TLS verification" => (
                "請指定用於 TLS 驗證的 DNS 主機名稱",
                "请指定用于 TLS 验证的 DNS 主机名",
            ),
            "duplicate upstream socket" => (
                "同組上游不可重複使用相同 IP 與埠",
                "同组上游不可重复使用相同 IP 和端口",
            ),
            "enable_pipeline requires DoT" => ("只有 DoT 上游可啟用查詢管線","只有 DoT 上游可启用查询流水线"),
            "idle_timeout must be in 1..3600 seconds" => ("閒置逾時須為 1 至 3600 秒","空闲超时须为 1 至 3600 秒"),
            "DoT idle_timeout requires enable_pipeline" => ("一般 DoT 請將閒置逾時留白。僅在上游支援時啟用查詢管線","普通 DoT 请将空闲超时留空。仅在上游支持时启用查询流水线"),
            "DoH3 requires a direct route" => ("DoH3 上游僅支援直連，不能使用 SOCKS5","DoH3 上游仅支持直连，不能使用 SOCKS5"),
            "DoQ requires a direct route" => ("DoQ 上游僅支援直連，不能使用 SOCKS5","DoQ 上游仅支持直连，不能使用 SOCKS5"),
            "invalid or conflicting dial address" => ("連線位址無效或衝突", "连接地址无效或冲突"),
            "expected a nonempty regular file with safe permissions" => (
                "請提供權限安全且非空的一般檔案",
                "请提供权限安全且非空的普通文件",
            ),
            "client_tls requires distinct absolute cert and key paths" => (
                "client_tls 的 cert 與 key 須為不同的絕對路徑",
                "client_tls 的 cert 与 key 须为不同的绝对路径",
            ),
            "client_tls requires at least one listener" => (
                "client_tls 至少須啟用一個監聽埠",
                "client_tls 至少须启用一个监听端口",
            ),
            "DoH and DoT cannot share a TCP port" => (
                "DoH 與 DoT 不可共用 TCP 連接埠",
                "DoH 和 DoT 不可共用 TCP 端口",
            ),
            "invalid or conflicting port" => ("連接埠無效或衝突", "端口无效或冲突"),
            "route cache entries must be 0 or a multiple of 64 up to 1000000" => (
                "路徑快取筆數須為 0 或 64 的倍數，最多 1000000",
                "路径缓存条数须为 0 或 64 的倍数，最多 1000000",
            ),
            "gray_cache_entries requires a gray route" => (
                "設定灰名單快取筆數前請先啟用灰名單路徑",
                "设置灰名单缓存条数前请先启用灰名单路径",
            ),
            "fallback_cache_entries requires a fallback route" => (
                "設定計時回退快取筆數前請先啟用計時回退路徑",
                "设置定时回退缓存条数前请先启用定时回退路径",
            ),
            "group cache_entries must be 0 or a multiple of 64 up to 1000000" => (
                "群組快取筆數須為 0 或 64 的倍數，最多 1000000",
                "组缓存条数须为 0 或 64 的倍数，最多 1000000",
            ),
            "--cache-dir requires cache_entries > 0 on at least one route" => (
                "--cache-dir 需要至少一條路徑的 cache_entries 大於 0",
                "--cache-dir 需要至少一条路径的 cache_entries 大于 0",
            ),
            "cache_entries exceeds 1000000 per route" => (
                "每條路徑的 cache_entries 不得超過 1000000",
                "每条路径的 cache_entries 不得超过 1000000",
            ),
            "invalid AAAA suffix" => ("AAAA 後綴須為至少兩段的有效網域","AAAA 后缀须为至少两段的有效域名"),
            "choose global or scoped AAAA suppression" => ("請關閉全域 AAAA 開關或清空指定網域","请关闭全局 AAAA 开关或清空指定域名"),
            "AAAA exception outside suppression scope" => ("AAAA 例外須位於停用範圍內","AAAA 例外须位于停用范围内"),
            "AAAA exception masks a suppression suffix" => ("AAAA 例外不可涵蓋整個指定後綴","AAAA 例外不可覆盖整个指定后缀"),
            "expected unique query type and suffix" => (
                "請填入大寫查詢類型、空格和有效網域後綴，組合不可重複",
                "请填入大写查询类型、空格和有效域名后缀，组合不可重复",
            ),
            "cache_bypass_rules allows at most 256 rows" => ("網域與類型快取規則最多 256 筆","域名与类型缓存规则最多 256 条"),
            "cache_bypass_types requires unique A, AAAA, CNAME, MX, TXT, SRV, SVCB, HTTPS, NS or SOA names" => (
                "略過快取的類型限 A、AAAA、CNAME、MX、TXT、SRV、SVCB、HTTPS、NS 或 SOA，不可重複",
                "跳过缓存的类型限 A、AAAA、CNAME、MX、TXT、SRV、SVCB、HTTPS、NS 或 SOA，不可重复",
            ),
            "cache_bypass_domains requires valid domain suffixes" => (
                "略過快取清單須使用有效網域後綴",
                "跳过缓存列表须使用有效域名后缀",
            ),
            "cache_ttl_max must be in 1..86400 seconds" => (
                "快取 TTL 上限須為 1 至 86400 秒",
                "缓存 TTL 上限须为 1 至 86400 秒",
            ),
            "invalid group cache_bypass_types" => (
                "群組 cache_bypass_types 須為非空、不重複的可快取類型清單",
                "组 cache_bypass_types 须为非空、不重复的可缓存类型列表",
            ),
            "group cache_bypass_types requires an enabled group cache" => (
                "設定群組略過類型前，請先啟用該群組的快取",
                "设置组跳过类型前，请先启用该组的缓存",
            ),
            "group cache_ttl_max requires an enabled group cache" => (
                "設定群組快取 TTL 上限前，請先啟用該群組的快取",
                "设置组缓存 TTL 上限前，请先启用该组的缓存",
            ),
            "cache_ttl_limits requires an enabled cache" => ("設定分網域快取寫入上限前，請先啟用快取","设置分域名缓存写入上限前，请先启用缓存"),
            "cache_ttl_max requires an enabled cache" => (
                "設定快取 TTL 上限前，請先啟用全域或群組快取",
                "设置缓存 TTL 上限前，请先启用全局或组缓存",
            ),
            "response_ttl_max must be in 1..86400 seconds" => (
                "轉送回覆的 TTL 上限須為 1 至 86400 秒",
                "转发响应的 TTL 上限须为 1 至 86400 秒",
            ),
            "cache_ttl_limits requires a list of strings" => ("分網域快取寫入 TTL 須為文字清單","分域名缓存写入 TTL 须为文本列表"),
            "response_ttl_limits requires a list of strings" => ("分網域回覆 TTL 須為文字清單","分域名响应 TTL 须为文本列表"),
            "cache_ttl_limits allows at most 256 rows" => ("分網域快取寫入 TTL 最多 256 筆","分域名缓存写入 TTL 最多 256 条"),
            "response_ttl_limits allows at most 256 rows" => ("分網域回覆 TTL 最多 256 筆","分域名响应 TTL 最多 256 条"),
            "cache_ttl_limits allows at most 32 distinct TTLs" => ("分網域快取寫入 TTL 最多 32 種秒數","分域名缓存写入 TTL 最多 32 种秒数"),
            "response_ttl_limits allows at most 32 distinct TTLs" => ("分網域回覆 TTL 最多 32 種秒數","分域名响应 TTL 最多 32 种秒数"),
            "expected unique suffix and 1..86400 seconds" => ("請填入不重複的網域後綴、空格和 1–86400 整數秒","请填入不重复的域名后缀、空格和 1–86400 整数秒"),
            "expected unique suffix and 1..3600 seconds" => (
                "請填入不重複的網域後綴、空格和 1–3600 整數秒",
                "请填入不重复的域名后缀、空格和 1–3600 整数秒",
            ),
            "DDNS allows at most 32 distinct TTLs" => ("DDNS 最多可用 32 種秒數","DDNS 最多可用 32 种秒数"),
            "ddns_limits allows at most 256 rows" => ("分網域 DDNS 上限最多 256 筆","分域名 DDNS 上限最多 256 条"),
            "ddns_limits duplicates a ddns_domains suffix" => ("分網域 DDNS 後綴與共用清單重複","分域名 DDNS 后缀与共用列表重复"),
            "DDNS requires valid domain suffixes and ddns_ttl in 1..3600" => (
                "DDNS 須指定有效網域後綴和 1..3600 的 ddns_ttl",
                "DDNS 须指定有效域名后缀和 1..3600 的 ddns_ttl",
            ),
            "invalid DoH path or non-DoH transport" => (
                "請檢查路徑，僅 DoH 和 DoH3 支援路徑",
                "请检查路径，仅 DoH 和 DoH3 支持路径",
            ),
            "fallback_threshold_ms must be in 1..5000" => {
                ("回退門檻須為 1–5000 毫秒", "回退阈值须为 1–5000 毫秒")
            }
            "fallback requires local_ips" => ("回退須指定 local_ips", "回退须指定 local_ips"),
            "local_ips and remote_ips require gray or fallback" => (
                "使用 local_ips 或 remote_ips 須啟用 gray 或 fallback",
                "使用 local_ips 或 remote_ips 须启用 gray 或 fallback",
            ),
            "gray route requires local_ips" => (
                "使用 gray 路徑須指定 local_ips",
                "使用 gray 路径须指定 local_ips",
            ),
            "strict local_ips cannot cover all addresses" => (
                "嚴格比對時 local_ips 不可涵蓋所有位址",
                "严格匹配时 local_ips 不可覆盖所有地址",
            ),
            "invalid IP address" => ("IP 位址無效", "IP 地址无效"),
            "use IPv4 notation for mapped addresses" => {
                ("映射位址請使用 IPv4 格式", "映射地址请使用 IPv4 格式")
            }
            "invalid prefix length" => ("前綴長度無效", "前缀长度无效"),
            "CIDR has host bits set" => ("CIDR 的主機位元須為零", "CIDR 的主机位须为零"),
            "invalid or duplicate dnstype" => ("dnstype 查詢類型無效或重複", "dnstype 查询类型无效或重复"),
            "missing ^" => ("缺少結尾的 ^", "缺少结尾的 ^"),
            "missing hostname" => ("缺少主機名稱", "缺少主机名"),
            "expected one hostname" => ("請填寫單一主機名稱", "请填写单个主机名"),
            "unsupported DNS filter syntax or invalid domain" => (
                "不支援的 DNS 過濾語法或無效網域",
                "不支持的 DNS 过滤语法或无效域名",
            ),
            "unexpected newline" => ("不可包含換行字元", "不可包含换行符"),
            "invalid or reserved host name" => ("主機名稱無效或已保留", "主机名无效或已保留"),
            "expected a unicast address" => ("請提供單播位址", "请提供单播地址"),
            "expected one record" => ("每行須填寫一筆記錄", "每行须填写一条记录"),
            "expected IP hostname and optional ttl=0..86400" => (
                "請填寫 IP 和主機名稱，選填 ttl=0 至 ttl=86400（整數秒，不加前導零）",
                "请填写 IP 和主机名，选填 ttl=0 至 ttl=86400（整数秒，不加前导零）",
            ),
            "duplicate reverse address" => ("反查位址重複", "反查地址重复"),
            "shared address requires an explicit PTR" => (
                "多個主機共用位址，請在 records.ptr 明列反查名稱",
                "多个主机共用地址，请在 records.ptr 明确指定反查名称",
            ),
            "expected *.example.test and unicast addresses" => ("請使用 *.example.test 和單播位址，後綴不得重複，最多 256 筆","请使用 *.example.test 和单播地址，后缀不得重复，最多 256 条"),
            "duplicate host" => ("主機名稱重複", "主机名重复"),
            "expected source and destination" => ("請填寫來源與目標", "请填写来源和目标"),
            "private alias requires a static destination" => {
                ("私有別名的目標須有固定解析", "私有别名的目标须有固定解析")
            }
            "duplicate source" => ("來源重複", "来源重复"),
            "redirect chains and cycles are not supported" => {
                ("不支援連續或循環重新導向", "不支持连续或循环重定向")
            }
            _ => return None,
        };
        Some(self.pick(hant, hans))
    }

    pub fn message(self, message: &str) -> String {
        if self == Self::En || message.starts_with("kokorobox-dns ") {
            return message.into();
        }
        if let Some(text) = self.phrase(message) {
            return text.into();
        }
        // These two diagnostics can contain private field values or domains.
        if message.starts_with("policy: ") {
            return self
                .pick("策略欄位或 JSON 格式不正確", "策略字段或 JSON 格式不正确")
                .into();
        }
        if message.starts_with("overlapping suffixes: ") {
            return self
                .pick(
                    "網域後綴重疊，請檢查分流與私有網域",
                    "域名后缀重叠，请检查分流与私有域名",
                )
                .into();
        }
        // Retain indices in nested validations and system details on I/O errors.
        if let Some((key, detail)) = message.split_once(": ") {
            if let Some(label) = self.phrase(key) {
                return format!("{label}（{detail}）");
            }
            if let Some((location, reason)) = message.rsplit_once(": ") {
                if let Some(text) = self.phrase(reason) {
                    if let Some(line) = location.strip_prefix("filter line ") {
                        let label = self.pick("過濾規則", "过滤规则");
                        return format!("{label} #{line}  {text}");
                    }
                    return format!("{location}  {text}");
                }
            }
        }
        let label = self.pick("操作失敗", "操作失败");
        format!("{label}（{message}）")
    }
}

#[cfg(test)]
mod tests {
    use super::Language::*;
    #[test]
    fn nested_context_and_private_values() {
        let error = "deny_ips: IP list[2]: invalid prefix length";
        assert_eq!(En.message(error), error);
        assert_eq!(Hant.message(error), "deny_ips: IP list[2]  前綴長度無效");
        assert!(Hans
            .message("client_tls.key: expected a nonempty regular file with safe permissions")
            .contains("权限"));
        for lang in [Hant, Hans] {
            for e in [
                "policy: unknown field private",
                "overlapping suffixes: private.test and test",
            ] {
                assert!(!lang.message(e).contains("private"));
            }
        }
    }
}
