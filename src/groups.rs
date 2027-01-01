//! Every forward queries all members of one batch. MosDNS randomizes the
//! starting point, so a shorter concurrency would lose deterministic priority.
use super::{json, Deserialize, HashSet, SocketAddr, Upstream, Value};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Path {
    Direct,
    Remote,
    #[serde(rename = "require_socks5")]
    RequireSocks5,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Group {
    pub name: String,
    path: Path,
    concurrent: Option<usize>,
    threshold_ms: Option<u16>,
    #[serde(default)]
    always_standby: bool,
    #[serde(default, deserialize_with = "explicit")]
    pub(super) cache_entries: Option<u32>,
    #[serde(default, deserialize_with = "read_group_bypass")]
    pub(super) cache_bypass_types: Vec<u16>,
    #[serde(default, deserialize_with = "explicit")]
    pub(super) cache_ttl_max: Option<u32>,
    #[serde(default, deserialize_with = "explicit")]
    pub(super) response_ttl_max: Option<u32>,
    #[serde(default, deserialize_with = "explicit")]
    retry_rcodes: Option<Vec<String>>,
    #[serde(default)]
    retry_empty_address: bool,
    #[serde(default, deserialize_with = "explicit")]
    retry_address_type: Option<String>,
    #[serde(default, deserialize_with = "explicit")]
    retry_nodata_types: Option<Vec<String>>,
    #[serde(default, deserialize_with = "explicit")]
    answer_allow_ips: Option<Vec<String>>,
    #[serde(default, deserialize_with = "explicit")]
    answer_deny_ips: Option<Vec<String>>,
    #[serde(default, deserialize_with = "read_cnames")]
    answer_deny_cnames: Option<Vec<String>>,
    pub upstreams: Vec<Upstream>,
}

// Omission preserves v0.4.0. An explicit empty list disables RCODE retries.
// Reject null rather than silently restoring defaults.
fn explicit<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn read_group_bypass<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Vec<u16>, D::Error> {
    Vec::<String>::deserialize(input)
        .ok()
        .and_then(|names| crate::resolution::selectable_types(&names))
        .filter(|types| !types.is_empty())
        .ok_or_else(|| serde::de::Error::custom("invalid group cache_bypass_types"))
}

fn read_cnames<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::<String>::deserialize(input)
        .map(Some)
        .map_err(|_| serde::de::Error::custom("answer_deny_cnames requires a list of suffixes"))
}

pub(super) fn target(action: &str, names: &HashSet<&str>) -> Option<String> {
    let route = match action {
        "local" | "remote" | "gray" | "fallback" => action.to_owned(),
        _ => {
            let id = action.strip_prefix("group:")?;
            if !names.contains(id) {
                return None;
            }
            format!("group_{id}")
        }
    };
    Some(format!("goto {route}_route"))
}

pub(crate) struct GroupPlan {
    pub path: &'static str,
    pub widths: Vec<usize>,
    pub threshold: u16,
    pub standby: bool,
    pub answer_allow: bool,
    pub answer_deny: bool,
    pub deny_cnames: Option<Vec<String>>,
    pub address_types: &'static [&'static str],
    pub address_guard: Option<Value>,
    pub nodata_types: Vec<String>,
    pub nodata_guard: Option<Value>,
}

impl super::Policy {
    pub(crate) fn group_plan(&self, name: &str) -> Option<GroupPlan> {
        let group = self.upstream_groups.iter().find(|g| g.name == name)?;
        let width = group.concurrent.unwrap_or(1);
        let nodata_guard = group.nodata_guard().ok()?;
        let (address_types, address_guard) = group.address_retry().ok()?;
        (width > 0).then(|| GroupPlan {
            address_types,
            address_guard,
            nodata_types: group.retry_nodata_types.clone().unwrap_or_default(),
            nodata_guard,
            path: match group.path {
                Path::Direct => "direct",
                Path::Remote => "remote",
                Path::RequireSocks5 => "require_socks5",
            },
            widths: group
                .upstreams
                .chunks(width)
                .map(|batch| batch.len())
                .collect(),
            threshold: group.threshold_ms.unwrap_or(500),
            standby: group.always_standby,
            answer_allow: group.answer_allow_ips.is_some(),
            answer_deny: group.answer_deny_ips.is_some(),
            deny_cnames: group.answer_deny_cnames.as_deref().map(super::suffixes),
        })
    }
}

fn missing_guard(types: &str) -> Value {
    json!({"matches":[format!("qtype {types}"),"rcode 0","!has_wanted_ans"],"exec":"drop_resp"})
}

impl Group {
    // A scope only narrows an enabled switch. Never infer opt-in from a selector.
    fn address_retry(&self) -> Result<(&'static [&'static str], Option<Value>), &'static str> {
        match (self.retry_empty_address, self.retry_address_type.as_deref()) {
            (false, None) => Ok((&[], None)),
            (true, None) => Ok((&["A", "AAAA"], Some(missing_guard("1 28")))),
            (true, Some("A")) => Ok((&["A"], Some(missing_guard("1")))),
            (true, Some("AAAA")) => Ok((&["AAAA"], Some(missing_guard("28")))),
            _ => Err("retry_address_type requires A or AAAA and enabled retry_empty_address"),
        }
    }

    // Address retries have their own existing switch. Keep its compiled
    // sequence unchanged when no additional types are configured.
    fn nodata_guard(&self) -> Result<Option<Value>, &'static str> {
        let Some(names) = &self.retry_nodata_types else {
            return Ok(None);
        };
        let invalid = "invalid group retry_nodata_types";
        if names.is_empty() {
            return Err(invalid);
        }
        let mut codes = Vec::new();
        for name in names {
            let code = super::record_type(name).ok_or(invalid)?;
            if matches!(code, 1 | 28) || codes.contains(&code) {
                return Err(invalid);
            }
            codes.push(code);
        }
        codes.sort_unstable();
        let types = codes
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        Ok(Some(missing_guard(&types)))
    }

    pub(super) fn append(
        &self,
        plugins: &mut Vec<Value>,
        listen: SocketAddr,
        proxy: Option<SocketAddr>,
        deny: bool,
        observed_group: Option<usize>,
    ) -> Result<Vec<Value>, String> {
        let width = self.concurrent.unwrap_or(1);
        let threshold = self.threshold_ms.unwrap_or(500);
        if !(1..=6).contains(&self.upstreams.len())
            || !(1..=3).contains(&width)
            || width > self.upstreams.len()
            || !(1..=5000).contains(&threshold)
        {
            return Err("invalid group size, concurrency or threshold".into());
        }
        // v5.3.4 divides size across 64 shards. A zero per-shard limit
        // disables eviction, so never send sizes 1..63 for new overrides.
        if self
            .cache_entries
            .is_some_and(|n| n > 1_000_000 || n % 64 != 0)
        {
            return Err("group cache_entries must be 0 or a multiple of 64 up to 1000000".into());
        }
        for (key, cap) in [
            ("cache_ttl_max", self.cache_ttl_max),
            ("response_ttl_max", self.response_ttl_max),
        ] {
            if cap.is_some_and(|n| !(1..=86_400).contains(&n)) {
                return Err(format!("{key} must be in 1..86400 seconds"));
            }
        }
        if self.always_standby && self.upstreams.len() <= width {
            return Err("always_standby requires a backup batch".into());
        }
        let (_, address_guard) = self.address_retry()?;
        if address_guard.is_some() && self.upstreams.len() <= width {
            return Err("retry_empty_address requires a backup batch".into());
        }
        let nodata_guard = self.nodata_guard()?;
        if nodata_guard.is_some() && self.upstreams.len() <= width {
            return Err("retry_nodata_types requires a backup batch".into());
        }
        let mut retries = vec![2, 5];
        if let Some(names) = &self.retry_rcodes {
            if self.upstreams.len() <= width {
                return Err("retry_rcodes requires a backup batch".into());
            }
            retries.clear();
            for name in names {
                let code = match name.as_str() {
                    "SERVFAIL" => 2,
                    "REFUSED" => 5,
                    "NXDOMAIN" => 3,
                    _ => return Err("invalid group retry_rcodes".into()),
                };
                if retries.contains(&code) {
                    return Err("invalid group retry_rcodes".into());
                }
                retries.push(code);
            }
        }
        let proxy = match self.path {
            Path::RequireSocks5 if proxy.is_none() => {
                return Err("require_socks5 needs an enabled remote SOCKS5 proxy".into());
            }
            Path::Remote | Path::RequireSocks5 => proxy,
            Path::Direct => None,
        };
        let base = format!("group_{}", self.name);
        // resp_ip matches ANY A/AAAA in Answer. Test the complement so a
        // mixed reply cannot pass on the strength of one allowed address.
        let mut sets = Vec::new();
        if let Some(allowed) = &self.answer_allow_ips {
            if !(1..=64).contains(&allowed.len()) {
                return Err("answer_allow_ips requires 1..64 entries".into());
            }
            let outside = crate::networks::cidrs(allowed, true)
                .map_err(|e| format!("answer_allow_ips: {e}"))?;
            if outside.is_empty() {
                return Err("answer_allow_ips cannot cover all addresses".into());
            }
            let tag = format!("{base}_outside");
            plugins.push(json!({"tag":tag,"type":"ip_set","args":{"ips":outside}}));
            sets.push(format!("${tag}"));
        }
        if let Some(denied) = &self.answer_deny_ips {
            if !(1..=64).contains(&denied.len()) {
                return Err("answer_deny_ips requires 1..64 entries".into());
            }
            let blocks = crate::networks::cidrs(denied, false)
                .map_err(|e| format!("answer_deny_ips: {e}"))?;
            let tag = format!("{base}_denied");
            plugins.push(json!({"tag":tag,"type":"ip_set","args":{"ips":blocks}}));
            sets.push(format!("${tag}"));
        }
        // MosDNS combines multiple resp_ip sets with OR. Keep both exclusions
        // in the same guard in every batch and before a final answer is cached.
        let mut guards = Vec::new();
        if !sets.is_empty() {
            guards.push(
                json!({"matches":[format!("resp_ip {}", sets.join(" "))],"exec":"drop_resp"}),
            );
        }
        // Separate predicates: a rejected IP OR any denied CNAME invalidates
        // the selected batch answer. A single matches array would require both.
        if let Some(names) = &self.answer_deny_cnames {
            if !(1..=64).contains(&names.len()) {
                return Err("answer_deny_cnames requires 1..64 entries".into());
            }
            let mut seen = HashSet::new();
            for (i, name) in names.iter().enumerate() {
                if !super::valid_name(name)
                    || !name.contains('.')
                    || !seen.insert(name.to_ascii_lowercase())
                {
                    return Err(format!(
                        "answer_deny_cnames[{i}]: invalid or duplicate CNAME suffix"
                    ));
                }
            }
            let tag = format!("{base}_denied_cnames");
            plugins.push(
                json!({"tag":tag,"type":"domain_set","args":{"exps":super::suffixes(names)}}),
            );
            guards.push(json!({"matches":[format!("cname ${tag}")],"exec":"drop_resp"}));
        }
        let mut sockets = HashSet::new();
        let mut endpoints = Vec::new();
        for (i, server) in self.upstreams.iter().enumerate() {
            if !sockets.insert(server.socket()) {
                return Err("duplicate upstream socket".into());
            }
            endpoints.push(server.endpoint(&format!("upstreams[{i}]"), listen, proxy)?);
        }
        // Declare each backup before the fallback that refers to it.
        let batches = endpoints.chunks(width);
        let count = batches.len();
        for (i, batch) in batches.enumerate().rev() {
            let id = format!("{base}_batch{i}");
            let tag = if i == 0 {
                format!("{base}_tls")
            } else {
                format!("{id}_next")
            };
            let slot = observed_group.map(|g| format!("g{g}b{}", i + 1));
            crate::upstream_stats::append(
                plugins,
                json!({"tag":format!("{id}_tls"),"type":"forward",
                "args":{"concurrent":batch.len(),"upstreams":batch}}),
                slot.as_deref(),
            );
            let mut steps = vec![json!({"exec":format!("${id}_tls")})];
            if i + 1 == count {
                plugins.push(json!({"tag":tag,"type":"sequence","args":steps}));
                continue;
            }
            // Apply only to the reply selected by forward. Never drop the last batch here.
            for code in &retries {
                steps.push(json!({"matches":[format!("rcode {code}")],"exec":"drop_resp"}));
            }
            // NOERROR alone also matches positive answers. Only discard a
            // selected address reply with no RR of the requested type/class.
            if let Some(guard) = &address_guard {
                steps.push(guard.clone());
            }
            if let Some(guard) = &nodata_guard {
                steps.push(guard.clone());
            }
            if deny {
                steps.push(json!({"matches":["resp_ip $unsafe_ips"],"exec":"drop_resp"}));
            }
            steps.extend_from_slice(&guards);
            plugins.push(json!({"tag":id,"type":"sequence","args":steps}));
            plugins.push(json!({"tag":tag,"type":"fallback","args":{"primary":id,
                "secondary":format!("{base}_batch{}_next",i+1),
                "threshold":threshold,"always_standby":self.always_standby}}));
        }
        // The route also checks the final selection inside its cache continuation.
        Ok(guards)
    }
}

pub(super) fn validate(groups: &[Group]) -> Result<HashSet<&str>, String> {
    let mut names = HashSet::new();
    if groups.len() > 16 {
        return Err("too many upstream groups".into());
    }
    for group in groups {
        let name = group.name.as_str();
        if !super::group_name(name) || !names.insert(name) {
            return Err("invalid or duplicate upstream group name".into());
        }
    }
    Ok(names)
}
