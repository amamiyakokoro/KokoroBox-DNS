#[path = "groups.rs"]
mod groups;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub listen_port: u16,
    #[serde(default)]
    pub(crate) records: crate::records::Records,
    #[serde(default)]
    pub(crate) resolution: crate::resolution::Resolution,
    filter: Option<crate::filter::Filter>,
    #[serde(default)]
    query_log: bool,
    pub client_tls: Option<crate::client_tls::ClientTls>,
    default: String,
    #[serde(default)]
    upstream_groups: Vec<groups::Group>,
    #[serde(default)]
    pub(crate) ordered_rules: Vec<String>,
    local_domains: Vec<String>,
    remote_domains: Vec<String>,
    local: Upstream,
    remote: Upstream,
    local_secondary: Option<Upstream>,
    remote_secondary: Option<Upstream>,
    pub remote_path: RemotePath,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Clone, Copy)]
pub enum RemotePath {
    Direct,
    Socks5(SocketAddr),
    #[serde(rename = "lan_socks5")]
    LanSocks5(SocketAddr),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    transport: Transport,
    doh_path: Option<String>,
    idle_timeout: Option<u16>,
    #[serde(default)]
    enable_pipeline: bool,
    server_name: String,
    dial_ip: IpAddr,
    port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Transport {
    Doh,
    Doh3,
    Dot,
    Doq,
}

pub(crate) fn valid_name(name: &str) -> bool {
    name.len() <= 253
        && name.bytes().any(|b| b.is_ascii_alphabetic())
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub(crate) const PRIVATE: [&str; 4] = ["local", "home.arpa", "in-addr.arpa", "ip6.arpa"];

fn validate_domains(
    local: &[String],
    remote: &[String],
    gray: &[String],
    private: &[String],
) -> Result<(), String> {
    let mut names = HashSet::from(PRIVATE.map(String::from));
    names.insert(String::from("localhost"));
    for (key, list) in [
        ("local_domains", local),
        ("remote_domains", remote),
        ("gray_domains", gray),
        ("private_domains", private),
    ] {
        for (i, name) in list.iter().enumerate() {
            if !valid_name(name) || !names.insert(name.to_ascii_lowercase()) {
                return Err(format!("{key}[{i}]: invalid, reserved or duplicate suffix"));
            }
        }
    }
    // A suffix includes the apex and every child label. Refuse ambiguous policies.
    for name in &names {
        let mut rest = name.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if names.contains(parent) {
                return Err(format!("overlapping suffixes: {name} and {parent}"));
            }
            rest = parent;
        }
    }
    Ok(())
}

impl Upstream {
    fn socket(&self) -> SocketAddr {
        SocketAddr::new(self.dial_ip, self.port)
    }

    fn plugin(
        &self,
        secondary: Option<&Self>,
        tag: &str,
        listen: SocketAddr,
        proxy: Option<SocketAddr>,
    ) -> Result<Value, String> {
        let mut upstreams = vec![self.endpoint(tag, listen, proxy)?];
        if let Some(other) = secondary {
            if other.socket() == self.socket() {
                return Err(format!("{tag}: duplicate upstream socket"));
            }
            upstreams.push(other.endpoint(&format!("{tag}_secondary"), listen, proxy)?);
        }
        Ok(json!({"tag":tag, "type":"forward",
            "args":{"concurrent":upstreams.len(), "upstreams":upstreams}}))
    }

    fn endpoint(
        &self,
        tag: &str,
        listen: SocketAddr,
        proxy: Option<SocketAddr>,
    ) -> Result<Value, String> {
        let host = self.server_name.to_ascii_lowercase();
        let ip = self.dial_ip;
        // For an IP-literal DoH URL the IP is also the TLS identity. Never
        // infer an identity from dial_ip or relax certificate verification.
        let host = match host.parse::<IpAddr>() {
            Ok(id) if matches!(self.transport, Transport::Doh | Transport::Doh3) && id == ip => {
                if ip.is_ipv6() {
                    format!("[{ip}]")
                } else {
                    ip.to_string()
                }
            }
            Ok(_) => {
                return Err(format!(
                    "{tag}: IP identity requires DoH or DoH3 and the same dial_ip"
                ))
            }
            Err(_) if valid_name(&host) && host.contains('.') => host,
            Err(_) => {
                return Err(format!(
                    "{tag}: expected a DNS hostname for TLS verification"
                ))
            }
        };
        let port = self.port;
        let dial = SocketAddr::new(ip, port);
        if ip.is_unspecified()
            || ip.is_multicast()
            || ip.to_canonical() != ip
            || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            || port == 0
            || port == 53
            || dial == listen
            || Some(dial) == proxy
        {
            return Err(format!("{tag}: invalid or conflicting dial address"));
        }
        let path = self.doh_path.as_deref().unwrap_or("/dns-query");
        if self.doh_path.is_some()
            && (!matches!(self.transport, Transport::Doh | Transport::Doh3)
                || !path.starts_with('/')
                || path.len() > 1024
                || path.contains("//")
                || path.split('/').any(|s| matches!(s, "." | ".."))
                || !path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b)))
        {
            return Err(format!("{tag}: invalid DoH path or non-DoH transport"));
        }
        let addr = match self.transport {
            Transport::Doh => format!("https://{host}:{port}{path}"),
            // MosDNS v5.3.4 maps h3 to HTTPS over QUIC. Its UDP dialer
            // does not implement SOCKS5, so never emit a proxied h3 URI.
            Transport::Doh3 if proxy.is_some() => {
                return Err(format!("{tag}: DoH3 requires a direct route"))
            }
            Transport::Doh3 => format!("h3://{host}:{port}{path}"),
            Transport::Dot => format!("tls://{host}:{port}"),
            Transport::Doq if proxy.is_some() => {
                return Err(format!("{tag}: DoQ requires a direct route"))
            }
            Transport::Doq => format!("quic://{host}:{port}"),
        };
        let mut upstream = json!({
            "addr": addr, "dial_addr": dial.to_string(), "insecure_skip_verify": false
        });
        // v5.3.4 applies IdleTimeout to DoT only in the pipeline branch.
        // Never silently enable a protocol feature to satisfy a timeout.
        if self.enable_pipeline {
            if !matches!(self.transport, Transport::Dot) {
                return Err(format!("{tag}: enable_pipeline requires DoT"));
            }
            upstream["enable_pipeline"] = json!(true);
        }
        if let Some(seconds) = self.idle_timeout {
            if !(1..=3600).contains(&seconds) {
                return Err(format!("{tag}: idle_timeout must be in 1..3600 seconds"));
            }
            if matches!(self.transport, Transport::Dot) && !self.enable_pipeline {
                return Err(format!("{tag}: DoT idle_timeout requires enable_pipeline"));
            }
            upstream["idle_timeout"] = json!(seconds);
        }
        if let Some(proxy) = proxy {
            upstream["socks5"] = json!(proxy.to_string());
        }
        Ok(upstream)
    }
}

pub(crate) fn suffixes(names: &[impl AsRef<str>]) -> Vec<String> {
    names
        .iter()
        .map(|s| format!("domain:{}", s.as_ref().to_ascii_lowercase()))
        .collect()
}

// Restrict both matchers to an ASCII subset. Never case-fold the pattern:
// escapes, character classes and case-sensitive literals carry meaning.
pub(crate) fn domain_regex(pattern: &str) -> Option<regex::bytes::Regex> {
    if pattern.len() > 512
        || !pattern.bytes().all(|b| b.is_ascii_graphic())
        || ["&&", "--", "~~", "[:", "[[", "#"]
            .iter()
            .any(|s| pattern.contains(s))
    {
        return None;
    }
    let mut chars = pattern.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                let (_, esc) = chars.next()?;
                if !r".-+*?()[]{}^$|\dDwWsSbB".contains(esc) {
                    return None;
                }
            }
            '(' if pattern[i..].starts_with("(?")
                && !["(?:", "(?i)", "(?i:"]
                    .iter()
                    .any(|s| pattern[i..].starts_with(s)) =>
            {
                return None
            }
            '{' => {
                let (counts, _) = pattern[i + 1..].split_once('}')?;
                if counts
                    .split(',')
                    .any(|n| !n.is_empty() && n.parse::<u16>().map_or(true, |n| n > 1000))
                {
                    return None;
                }
            }
            _ => (),
        }
    }
    let re = regex::bytes::RegexBuilder::new(pattern)
        .unicode(false)
        .size_limit(128 * 1024)
        .nest_limit(64)
        .build()
        .ok()?;
    (!re.is_match(b"")).then_some(re)
}

fn literal_domain(value: &str) -> bool {
    let mut fields = value.split(":@");
    let name = fields.next().unwrap_or_default();
    value.len() <= 253
        && (valid_name(name) || crate::records::service_owner(name))
        && fields.all(|tag| {
            !tag.is_empty()
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._!-".contains(&b))
        })
}

// Desktop-style patterns are opt-in. Never reinterpret literal MosDNS sets.
pub(crate) fn wildcard_expression(value: &str) -> Option<String> {
    let value = value.to_ascii_lowercase();
    if let Some(suffix) = value.strip_prefix("+.") {
        return valid_name(suffix).then(|| format!("domain:{suffix}"));
    }
    let pattern = if let Some(suffix) = value.strip_prefix('.') {
        if !valid_name(suffix) {
            return None;
        }
        format!(r"^([^.]+\.)+{}$", regex::escape(suffix))
    } else {
        if !value.contains('*') || !valid_name(&value.replace('*', "x")) {
            return None;
        }
        let mut labels = Vec::new();
        for label in value.split('.') {
            labels.push(if label == "*" {
                "[^.]+".to_owned()
            } else if label.contains('*') {
                return None;
            } else {
                regex::escape(label)
            });
        }
        if labels.iter().all(|l| l == "[^.]+") {
            return None;
        }
        format!(r"^{}$", labels.join(r"\."))
    };
    Some(format!("regexp:{pattern}"))
}

pub(crate) fn compile_expression(expr: &str, count: &mut usize) -> Option<String> {
    let expanded;
    let expr = if let Some(value) = expr.strip_prefix("wildcard:") {
        expanded = wildcard_expression(value)?;
        expanded.as_str()
    } else {
        expr
    };
    let valid = match expr.split_once(':') {
        Some(("domain" | "full", name)) => literal_domain(name),
        Some(("regexp", pattern)) => {
            *count += 1;
            *count <= 256 && domain_regex(pattern).is_some()
        }
        Some(("keyword", word)) => {
            (1..=253).contains(&word.len())
                && word.bytes().any(|b| b.is_ascii_alphanumeric())
                && word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        }
        _ => false,
    };
    valid.then(|| {
        if expr.starts_with("regexp:") || expr.contains(":@") {
            expr.to_string()
        } else {
            expr.to_ascii_lowercase()
        }
    })
}

// Shared by the filter grammar and the optional ordered-rule qualifier.
// PTR has a separate local-only dispatch before either stage.
pub(crate) fn record_type(token: &str) -> Option<u16> {
    match token {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "SVCB" => Some(64),
        "HTTPS" => Some(65),
        "CAA" => Some(257),
        _ => None,
    }
}

pub(crate) fn qualified_expression(expr: &str) -> Option<(Option<&str>, &str)> {
    if let Some(rest) = expr.strip_prefix("qtype:") {
        let (kind, matcher) = rest.split_once(' ')?;
        record_type(kind)?;
        Some((Some(kind), matcher))
    } else {
        Some((None, expr))
    }
}

// Terminal responses belong to ordered rules only, never the default route.
pub(crate) fn ordered_reply(verb: &str) -> Option<&'static str> {
    match verb {
        "nodata" => Some("reject 0"),
        "nxdomain" => Some("reject 3"),
        "refused" => Some("reject 5"),
        _ => None,
    }
}

// Consecutive expressions with the same action and type are one set. Never merge
// across an intervening action: overlaps use first-match, not longest-suffix.
fn ordered(
    lines: &[String],
    groups_by_name: &HashSet<&str>,
    plugins: &mut Vec<Value>,
    rules: &mut Vec<Value>,
) -> Result<(), String> {
    let mut start = 0;
    let mut groups = 0;
    let mut regex_count = 0;
    while start < lines.len() {
        groups += 1;
        if groups > 256 {
            return Err("too many ordered rule groups".into());
        }
        if lines[start] == "nxdomain qtype:65" {
            rules.push(json!({"matches":["qtype 65"], "exec":"reject 3"}));
            start += 1;
            continue;
        }
        let invalid = || format!("ordered_rules[{start}]: invalid ordered rule");
        let (verb, first) = lines[start].split_once(' ').ok_or_else(invalid)?;
        let (kind, _) = qualified_expression(first).ok_or_else(invalid)?;
        // NXDOMAIN describes an absent name, not an absent record type.
        // Keep the historical type-65 special case above, without widening it.
        if verb == "nxdomain" && kind.is_some() {
            return Err(format!(
                "ordered_rules[{start}]: use nodata or refused for a specific type"
            ));
        }
        let action = ordered_reply(verb)
            .map(str::to_owned)
            .or_else(|| groups::target(verb, groups_by_name))
            .ok_or_else(invalid)?;
        let prefix = format!("{verb} ");
        let tag = format!("priority_{}", start + 1);
        let mut exps = Vec::new();
        while let Some(rest) = lines.get(start).and_then(|s| s.strip_prefix(&prefix)) {
            if verb == "nxdomain" && rest == "qtype:65" {
                break;
            }
            let (next, expr) = qualified_expression(rest)
                .ok_or_else(|| format!("ordered_rules[{start}]: invalid ordered rule"))?;
            if next != kind {
                break;
            }
            exps.push(
                compile_expression(expr, &mut regex_count)
                    .ok_or_else(|| format!("ordered_rules[{start}]: invalid ordered rule"))?,
            );
            start += 1;
        }
        plugins.push(json!({"tag":tag,"type":"domain_set","args":{"exps":exps}}));
        let mut conditions = vec![format!("qname ${tag}")];
        if let Some(code) = kind.and_then(record_type) {
            conditions.push(format!("qtype {code}"));
        }
        rules.push(json!({"matches":conditions,"exec":action}));
    }
    Ok(())
}

pub(crate) fn group_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

// Shared by the compiler and the compiled-route verifier. Capacity is
// replaceable, while a group may only tighten either global TTL ceiling.
pub(crate) struct RouteCache {
    pub group_types: Vec<u16>,
    pub entries: u32,
    pub source: &'static str,
    pub storage: Option<u32>,
    pub response: Option<u32>,
    pub group_storage: Option<u32>,
    pub group_response: Option<u32>,
}

impl RouteCache {
    // A group can only add bypasses. One canonical qtype matcher controls
    // reads, write TTLs and metrics, even when both lists select a type.
    pub fn combined_types(&self, mut global: Vec<u16>) -> Vec<u16> {
        global.extend_from_slice(&self.group_types);
        global.sort_unstable();
        global.dedup();
        global
    }
}

impl Policy {
    pub fn cache_bypass_types(&self) -> Option<Vec<u16>> {
        self.resolution.bypass_types()
    }

    pub fn has_cache_bypass_list(&self) -> bool {
        !self.resolution.cache_bypass_domains.is_empty()
    }

    pub fn route_cache(&self, route: &str) -> Option<RouteCache> {
        // Gray and timed fallback cache the selected answer once. They
        // never inherit settings from an individual forwarding leg.
        let (size, group) = match route {
            "local" => (self.resolution.local_cache_entries, None),
            "remote" => (self.resolution.remote_cache_entries, None),
            "gray" => (self.resolution.gray_cache_entries, None),
            "fallback" => (self.resolution.fallback_cache_entries, None),
            _ => {
                let name = route.strip_prefix("group_")?;
                let g = self.upstream_groups.iter().find(|g| g.name == name)?;
                (g.cache_entries, Some(g))
            }
        };
        let entries = size.unwrap_or(self.resolution.cache_entries);
        let group_storage = group.and_then(|g| g.cache_ttl_max);
        let group_response = group.and_then(|g| g.response_ttl_max);
        Some(RouteCache {
            group_types: group
                .map(|g| g.cache_bypass_types.clone())
                .unwrap_or_default(),
            entries,
            source: match (size, group) {
                (None, _) => "resolution",
                (_, Some(_)) => "group",
                _ => "route",
            },
            storage: group_storage
                .into_iter()
                .chain(self.resolution.cache_ttl_max)
                .min()
                .filter(|_| entries > 0),
            response: group_response
                .into_iter()
                .chain(self.resolution.response_ttl_max)
                .min(),
            group_storage,
            group_response,
        })
    }

    pub fn checks_cname(&self) -> bool {
        self.filter
            .as_ref()
            .is_some_and(crate::filter::Filter::checks_cname)
    }

    pub fn compile(&self) -> Result<Value, String> {
        if self.listen_port < 1024 {
            return Err("listen_port must be 1024..65535".into());
        }
        let listen = SocketAddr::from(([127, 0, 0, 1], self.listen_port));
        let names = groups::validate(&self.upstream_groups)?;
        let default =
            groups::target(&self.default, &names).ok_or("invalid default route or group")?;
        let endpoints = [
            Some(&self.local),
            Some(&self.remote),
            self.local_secondary.as_ref(),
            self.remote_secondary.as_ref(),
        ]
        .into_iter()
        .flatten()
        .chain(self.upstream_groups.iter().flat_map(|g| &g.upstreams));
        let (mut reserved, mut quic) = (Vec::new(), Vec::new());
        for endpoint in endpoints {
            if matches!(endpoint.transport, Transport::Doq | Transport::Doh3) {
                quic.push(endpoint.socket());
            } else {
                reserved.push(endpoint.socket());
            }
        }
        let proxy = match self.remote_path {
            RemotePath::Direct => None,
            RemotePath::Socks5(addr) | RemotePath::LanSocks5(addr) => {
                let lan = matches!(self.remote_path, RemotePath::LanSocks5(_));
                let allowed = if lan {
                    matches!(addr.ip(), IpAddr::V4(v4) if v4.is_private())
                } else {
                    addr.ip().is_loopback()
                };
                if !allowed
                    || addr.port() < 1024
                    || addr == listen
                    || reserved.contains(&addr)
                    || quic.contains(&addr)
                {
                    return Err(if lan {
                        "lan_socks5 requires a distinct RFC1918 IPv4 endpoint on port >= 1024"
                    } else {
                        "socks5 must use a distinct loopback port >= 1024"
                    }
                    .into());
                }
                Some(addr)
            }
        };
        validate_domains(
            &self.local_domains,
            &self.remote_domains,
            &self.resolution.gray_domains,
            &self.records.private_domains,
        )?;
        let mut plugins = Vec::new();
        let observe = self.resolution.upstream_log;
        crate::upstream_stats::append(
            &mut plugins,
            self.local
                .plugin(self.local_secondary.as_ref(), "local_tls", listen, None)?,
            observe.then_some("local"),
        );
        crate::upstream_stats::append(
            &mut plugins,
            self.remote
                .plugin(self.remote_secondary.as_ref(), "remote_tls", listen, proxy)?,
            observe.then_some("remote"),
        );
        plugins.extend([
            // RFC 6761 §6.3: localhost and its children never leave the host.
            json!({"tag":"loopback_hosts","type":"hosts",
                "args":{"entries":["domain:localhost 127.0.0.1 ::1"]}}),
            json!({"tag":"loopback_route","type":"sequence","args":[{"exec":"$loopback_hosts"}]}),
        ]);
        // goto replaces the current chain. Even an empty answer cannot fall
        // through into the next route or a different trust boundary.
        let mut rules = Vec::new();
        if self.query_log {
            rules.push(json!({"exec":"query_summary kbox_query"}));
        }
        let hosts = self.records.prepare_hosts(&mut plugins, &mut rules)?;
        rules.push(json!({"matches":["qtype 12"],"exec":"reject 5"}));
        rules.push(json!({"matches":["qname domain:localhost"],"exec":"goto loopback_route"}));
        let mut filter_rules = Vec::new();
        if let Some(filter) = &self.filter {
            filter.append(&mut plugins, &mut filter_rules, self.query_log)?;
        }
        self.records
            .append(&mut plugins, &mut rules, &filter_rules, hosts)?;
        // Preserve local answers, privacy guards and both filter passes. Stop
        // before any forwarding decision, including cache and group lookups.
        self.resolution.append_aaaa(&mut plugins, &mut rules)?;
        let targeted = |prefix: &str| {
            self.ordered_rules
                .iter()
                .any(|rule| rule.starts_with(prefix))
        };
        let gray =
            self.default == "gray" || targeted("gray ") || !self.resolution.gray_domains.is_empty();
        let fallback = self.default == "fallback" || targeted("fallback ");
        let cache_for = |route: &str| self.route_cache(route).ok_or("invalid cache route");
        let local_cache = cache_for("local")?;
        let remote_cache = cache_for("remote")?;
        let gray_cache = cache_for("gray")?;
        let fallback_cache = cache_for("fallback")?;
        // Count actual compiled caches, including groups that inherit a
        // positive default when every built-in path overrides it to zero.
        let any_cache = local_cache.entries > 0
            || remote_cache.entries > 0
            || (gray && gray_cache.entries > 0)
            || (fallback && fallback_cache.entries > 0)
            || self
                .upstream_groups
                .iter()
                .any(|g| g.cache_entries.unwrap_or(self.resolution.cache_entries) > 0);
        let ttl_steps =
            self.resolution
                .prepare(&mut plugins, gray, fallback, self.query_log, any_cache)?;
        if fallback {
            self.resolution.route(
                "fallback",
                &mut plugins,
                self.checks_cname(),
                Vec::new(),
                fallback_cache,
                &ttl_steps,
            );
        }
        let mut simple = Vec::new();
        for (name, domains, cache) in [
            ("local", &self.local_domains, local_cache),
            ("remote", &self.remote_domains, remote_cache),
            ("gray", &self.resolution.gray_domains, gray_cache),
        ] {
            if name == "gray" && !gray {
                continue;
            }
            let chain = format!("{name}_route");
            self.resolution.route(
                name,
                &mut plugins,
                self.checks_cname(),
                Vec::new(),
                cache,
                &ttl_steps,
            );
            if !domains.is_empty() {
                let set = format!("{name}_domains");
                plugins
                    .push(json!({"tag":set,"type":"domain_set","args":{"exps":suffixes(domains)}}));
                simple.push(
                    json!({"matches":[format!("qname ${set}")],"exec":format!("goto {chain}")}),
                );
            }
        }
        for (i, group) in self.upstream_groups.iter().enumerate() {
            let guards = group
                .append(
                    &mut plugins,
                    listen,
                    proxy,
                    self.resolution.has_deny_ips(),
                    observe.then_some(i + 1),
                )
                .map_err(|e| format!("upstream_groups[{i}]: {e}"))?;
            let name = format!("group_{}", group.name);
            let cache = cache_for(&name)?;
            if !cache.group_types.is_empty() && cache.entries == 0 {
                return Err(format!("upstream_groups[{i}]: group cache_bypass_types requires an enabled group cache"));
            }
            if cache.group_storage.is_some() && cache.entries == 0 {
                return Err(format!(
                    "upstream_groups[{i}]: group cache_ttl_max requires an enabled group cache"
                ));
            }
            self.resolution.route(
                &name,
                &mut plugins,
                self.checks_cname(),
                guards,
                cache,
                &ttl_steps,
            );
        }
        ordered(&self.ordered_rules, &names, &mut plugins, &mut rules)?;
        rules.extend(simple);
        rules.push(json!({"exec":default}));
        plugins.push(json!({"tag":"dispatch","type":"sequence","args":rules}));
        for kind in ["udp_server", "tcp_server"] {
            plugins.push(json!({"tag":kind, "type":kind,
                "args":{"listen":listen.to_string(),"entry":"dispatch"}}));
        }
        if let Some(tls) = &self.client_tls {
            reserved.extend(proxy);
            tls.append(&mut plugins, self.listen_port, &reserved, &quic)?;
        }
        Ok(json!({"plugins":plugins}))
    }
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;
