//! Optional post-routing policies. Remote never re-enters the local route.
use crate::{
    networks::cidrs,
    policy::{suffixes, valid_name},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Resolution {
    suppress_upstream_aaaa: bool,
    suppress_aaaa_domains: Vec<String>,
    aaaa_exceptions: Vec<String>,
    pub cache_entries: u32,
    #[serde(deserialize_with = "read_route_size")]
    pub local_cache_entries: Option<u32>,
    #[serde(deserialize_with = "read_route_size")]
    pub remote_cache_entries: Option<u32>,
    #[serde(deserialize_with = "read_route_size")]
    pub gray_cache_entries: Option<u32>,
    #[serde(deserialize_with = "read_route_size")]
    pub fallback_cache_entries: Option<u32>,
    cache_log: bool,
    pub upstream_log: bool,
    fallback_threshold_ms: Option<u16>,
    fallback_always_standby: Option<bool>,
    fallback_require_all: bool,
    pub response_ttl_max: Option<u32>,
    #[serde(deserialize_with = "read_response_limits")]
    response_ttl_limits: Vec<String>,
    pub cache_ttl_max: Option<u32>,
    #[serde(deserialize_with = "read_cache_limits")]
    cache_ttl_limits: Vec<String>,
    ddns_ttl: Option<u32>,
    ddns_domains: Vec<String>,
    ddns_limits: Vec<String>,
    pub cache_bypass_domains: Vec<String>,
    cache_bypass_types: Vec<String>,
    #[serde(deserialize_with = "read_bypass_rules")]
    cache_bypass_rules: Vec<String>,
    deny_ips: Vec<String>,
    pub gray_domains: Vec<String>,
    local_ips: Vec<String>,
    remote_ips: Vec<String>,
}

// Missing inherits the global setting. Policy null is never an implicit
// reset. MosDNS v5.3.4 divides capacity over 64 independent shards.
fn read_route_size<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<u32>, D::Error> {
    let n = u32::deserialize(input)
        .ok()
        .filter(|n| *n <= 1_000_000 && n % 64 == 0)
        .ok_or_else(|| {
            serde::de::Error::custom(
                "route cache entries must be 0 or a multiple of 64 up to 1000000",
            )
        })?;
    Ok(Some(n))
}

// A malformed scalar in place of the list would otherwise be quoted
// verbatim by serde in the CLI error, including the submitted hostname.
fn read_bypass_rules<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Vec<String>, D::Error> {
    Vec::<String>::deserialize(input)
        .map_err(|_| serde::de::Error::custom("cache_bypass_rules requires a list of strings"))
}

fn read_cache_limits<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Vec<String>, D::Error> {
    Vec::<String>::deserialize(input)
        .map_err(|_| serde::de::Error::custom("cache_ttl_limits requires a list of strings"))
}

fn read_response_limits<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Vec<String>, D::Error> {
    Vec::<String>::deserialize(input)
        .map_err(|_| serde::de::Error::custom("response_ttl_limits requires a list of strings"))
}

fn ip_set(plugins: &mut Vec<Value>, name: &str, ips: Vec<String>) {
    if !ips.is_empty() {
        plugins.push(json!({"tag":name,"type":"ip_set","args":{"ips":ips}}));
    }
}

// Reserved for our per-query, in-core cache decision. No socket or packet marks.
const BYPASS_MARK: &str = "mark 1";

// MosDNS v5.3.4 cache keys retain only the low byte of QTYPE.
// The qtype matcher accepts an explicit set of integers, not ranges.
// Only let 1..=255 enter the cache or its storage TTL path.
pub(crate) static CACHE_QTYPES: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    use std::fmt::Write;
    let mut expr = String::from("qtype");
    for n in 1..=u8::MAX {
        write!(expr, " {n}").unwrap();
    }
    expr
});

pub(crate) fn cache_guards(bypass: &[String]) -> Vec<String> {
    bypass
        .iter()
        .map(|expr| format!("!{expr}"))
        .chain(std::iter::once(CACHE_QTYPES.clone()))
        .collect()
}

// The optional bypass controls only apply to types that can enter the cache.
fn selectable_type(name: &str) -> Option<u16> {
    crate::policy::record_type(name).filter(|&n| n <= u8::MAX.into())
}

pub(crate) fn selectable_types(names: &[String]) -> Option<Vec<u16>> {
    let mut types = BTreeSet::new();
    for token in names {
        if !types.insert(selectable_type(token)?) {
            return None;
        }
    }
    Some(types.into_iter().collect())
}

// Each matcher is an independent reason to skip the cache.
pub(crate) fn bypass_matchers(
    ddns: bool,
    listed: bool,
    types: &[u16],
    scoped: bool,
) -> Vec<String> {
    let names = match (ddns, listed) {
        (true, true) => Some("qname $dynamic_names $uncached_names"),
        (true, false) => Some("qname $dynamic_names"),
        (false, true) => Some("qname $uncached_names"),
        (false, false) => None,
    };
    let mut tests: Vec<String> = names.into_iter().map(str::to_owned).collect();
    if !types.is_empty() {
        let codes = types
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        tests.push(format!("qtype {codes}"));
    }
    if scoped {
        tests.push(BYPASS_MARK.to_owned());
    }
    tests
}

#[derive(Default)]
pub(crate) struct SuffixPlan {
    pub sets: Vec<Value>,
    pub steps: Vec<Value>,
}

// All three kinds of limit use the same grammar, but only DDNS bypasses storage.
fn parse_limits(
    rows: &[String],
    field: &str,
    max: u32,
    by_ttl: &mut BTreeMap<u32, Vec<String>>,
) -> Result<BTreeSet<String>, String> {
    if rows.len() > 256 {
        return Err(format!("{field} allows at most 256 rows"));
    }
    let mut seen = BTreeSet::new();
    for (i, line) in rows.iter().enumerate() {
        let invalid =
            || format!("resolution.{field}[{i}]: expected unique suffix and 1..{max} seconds");
        let (name, value) = line.split_once(' ').ok_or_else(invalid)?;
        let ttl = value.parse::<u32>().map_err(|_| invalid())?;
        if !valid_name(name)
            || !name.contains('.')
            || !(1..=max).contains(&ttl)
            || ttl.to_string() != value
            || !seen.insert(name.to_ascii_lowercase())
        {
            return Err(invalid());
        }
        by_ttl
            .entry(ttl)
            .or_default()
            .push(format!("domain:{}", name.to_ascii_lowercase()));
    }
    Ok(seen)
}

fn ttl_plan(rows: &[String], field: &str, prefix: &str) -> Result<SuffixPlan, String> {
    let mut by_ttl = BTreeMap::new();
    parse_limits(rows, field, 86400, &mut by_ttl)?;
    if by_ttl.len() > 32 {
        return Err(format!("{field} allows at most 32 distinct TTLs"));
    }
    let mut plan = SuffixPlan::default();
    for (ttl, names) in by_ttl {
        let tag = format!("{prefix}_{ttl}");
        plan.sets
            .push(json!({"tag":tag,"type":"domain_set","args":{"exps":names}}));
        plan.steps
            .push(json!({"matches":[format!("qname ${tag}")],"exec":format!("ttl 0-{ttl}")}));
    }
    Ok(plan)
}

pub(crate) const CACHE_LIMITS: &str = "cache_suffix_limits";

impl Resolution {
    pub(crate) fn response_plan(&self) -> Result<SuffixPlan, String> {
        ttl_plan(
            &self.response_ttl_limits,
            "response_ttl_limits",
            "response_ttl",
        )
    }

    pub(crate) fn storage_plan(&self) -> Result<SuffixPlan, String> {
        ttl_plan(&self.cache_ttl_limits, "cache_ttl_limits", "cache_ttl")
    }

    pub(crate) fn scoped_bypass(&self) -> Result<SuffixPlan, String> {
        if self.cache_bypass_rules.len() > 256 {
            return Err("cache_bypass_rules allows at most 256 rows".into());
        }
        let mut by_type = BTreeMap::<u16, BTreeSet<String>>::new();
        for (i, row) in self.cache_bypass_rules.iter().enumerate() {
            let invalid = || {
                format!("resolution.cache_bypass_rules[{i}]: expected unique query type and suffix")
            };
            let (kind, suffix) = row.split_once(' ').ok_or_else(invalid)?;
            let code = selectable_type(kind).ok_or_else(invalid)?;
            let suffix = suffix.to_ascii_lowercase();
            if !crate::records::valid_rr_owner(&suffix)
                || !by_type
                    .entry(code)
                    .or_default()
                    .insert(format!("domain:{suffix}"))
            {
                return Err(invalid());
            }
        }
        // Mark only the conjunction. Negating the two tests separately
        // would bypass every query matching either the name or the type.
        let mut plan = SuffixPlan::default();
        for (code, names) in by_type {
            let tag = format!("uncached_type_{code}");
            plan.sets
                .push(json!({"tag":tag,"type":"domain_set","args":{"exps":names}}));
            plan.steps.push(json!({"matches":[format!("qtype {code}"),format!("qname ${tag}")],"exec":BYPASS_MARK}));
        }
        Ok(plan)
    }

    // The cache guard needs one union. The response path needs one ceiling
    // per distinct TTL. Overlapping suffixes only shorten, never extend, TTLs.
    pub(crate) fn ddns_plan(&self) -> Result<SuffixPlan, String> {
        if self.ddns_domains.is_empty() != self.ddns_ttl.is_none()
            || self.ddns_ttl.is_some_and(|n| !(1..=3600).contains(&n))
            || self
                .ddns_domains
                .iter()
                .any(|s| !valid_name(s) || !s.contains('.'))
        {
            return Err("DDNS requires valid domain suffixes and ddns_ttl in 1..3600".into());
        }
        let mut by_ttl = BTreeMap::new();
        if let Some(ttl) = self.ddns_ttl {
            by_ttl.insert(ttl, suffixes(&self.ddns_domains));
        }
        let seen = parse_limits(&self.ddns_limits, "ddns_limits", 3600, &mut by_ttl)?;
        if by_ttl.len() > 32 {
            return Err("DDNS allows at most 32 distinct TTLs".into());
        }
        if !seen.is_empty()
            && self
                .ddns_domains
                .iter()
                .any(|s| seen.contains(&s.to_ascii_lowercase()))
        {
            return Err("ddns_limits duplicates a ddns_domains suffix".into());
        }
        let mut plan = SuffixPlan::default();
        if by_ttl.is_empty() {
            return Ok(plan);
        }
        let union: Vec<_> = by_ttl.values().flatten().collect();
        plan.sets
            .push(json!({"tag":"dynamic_names","type":"domain_set","args":{"exps":union}}));
        let multiple = by_ttl.len() > 1;
        for (ttl, names) in by_ttl {
            let tag = if multiple {
                let tag = format!("dynamic_ttl_{ttl}");
                plan.sets
                    .push(json!({"tag":tag,"type":"domain_set","args":{"exps":names}}));
                tag
            } else {
                "dynamic_names".to_owned()
            };
            plan.steps
                .push(json!({"matches":[format!("qname ${tag}")],"exec":format!("ttl 0-{ttl}")}));
        }
        Ok(plan)
    }

    pub fn bypass_types(&self) -> Option<Vec<u16>> {
        selectable_types(&self.cache_bypass_types)
    }

    // Local data and both query-filter passes have already run. An exception
    // skips just this stop, leaving the normal dispatch order intact.
    pub fn append_aaaa(
        &self,
        plugins: &mut Vec<Value>,
        rules: &mut Vec<Value>,
    ) -> Result<(), String> {
        fn domains(field: &str, lines: &[String]) -> Result<BTreeSet<String>, String> {
            lines
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    if !valid_name(name) || !name.contains('.') {
                        return Err(format!("resolution.{field}[{i}]: invalid AAAA suffix"));
                    }
                    Ok(name.to_ascii_lowercase())
                })
                .collect()
        }
        fn covered(set: &BTreeSet<String>, name: &str) -> bool {
            set.contains(name)
                || name
                    .match_indices('.')
                    .any(|(i, _)| set.contains(&name[i + 1..]))
        }
        let scope = domains("suppress_aaaa_domains", &self.suppress_aaaa_domains)?;
        let exceptions = domains("aaaa_exceptions", &self.aaaa_exceptions)?;
        if self.suppress_upstream_aaaa && !scope.is_empty() {
            return Err("choose global or scoped AAAA suppression".into());
        }
        if !self.suppress_upstream_aaaa {
            if exceptions.iter().any(|name| !covered(&scope, name)) {
                return Err("AAAA exception outside suppression scope".into());
            }
            if scope.iter().any(|name| covered(&exceptions, name)) {
                return Err("AAAA exception masks a suppression suffix".into());
            }
            if scope.is_empty() {
                return Ok(());
            }
        }
        let mut matches = vec!["qtype 28"];
        for (tag, names, condition) in [
            ("aaaa_suppressed", scope, "qname $aaaa_suppressed"),
            ("aaaa_exceptions", exceptions, "!qname $aaaa_exceptions"),
        ] {
            if !names.is_empty() {
                let exps: Vec<_> = names.iter().map(|s| format!("domain:{s}")).collect();
                plugins.push(json!({"tag":tag,"type":"domain_set","args":{"exps":exps}}));
                matches.push(condition);
            }
        }
        rules.push(json!({"matches":matches,"exec":"reject 0"}));
        Ok(())
    }

    pub fn has_deny_ips(&self) -> bool {
        !self.deny_ips.is_empty()
    }

    pub fn prepare(
        &self,
        plugins: &mut Vec<Value>,
        gray: bool,
        fallback: bool,
        query_log: bool,
        any_cache: bool,
    ) -> Result<Vec<Value>, String> {
        if self
            .fallback_threshold_ms
            .is_some_and(|ms| !(1..=5000).contains(&ms))
        {
            return Err("fallback_threshold_ms must be in 1..5000".into());
        }
        if self.upstream_log && !query_log {
            return Err("upstream_log requires query_log".into());
        }
        if !gray && self.gray_cache_entries.is_some() {
            return Err("gray_cache_entries requires a gray route".into());
        }
        if !fallback && self.fallback_cache_entries.is_some() {
            return Err("fallback_cache_entries requires a fallback route".into());
        }
        if self.cache_log && (!query_log || !any_cache) {
            return Err("cache_log requires query_log and cache_entries > 0".into());
        }
        if let Some(max) = self.cache_ttl_max {
            if !(1..=86_400).contains(&max) {
                return Err("cache_ttl_max must be in 1..86400 seconds".into());
            }
            if !any_cache {
                return Err("cache_ttl_max requires an enabled cache".into());
            }
        }
        if self.cache_entries > 1_000_000 {
            return Err("cache_entries exceeds 1000000 per route".into());
        }
        if self
            .response_ttl_max
            .is_some_and(|n| !(1..=86_400).contains(&n))
        {
            return Err("response_ttl_max must be in 1..86400 seconds".into());
        }
        let ddns = self.ddns_plan()?;
        if self
            .cache_bypass_domains
            .iter()
            .any(|s| !valid_name(s) || !s.contains('.'))
        {
            return Err("cache_bypass_domains requires valid domain suffixes".into());
        }
        if self.bypass_types().is_none() {
            return Err(
                "cache_bypass_types requires unique A, AAAA, CNAME, MX, TXT, SRV, SVCB, HTTPS, NS or SOA names"
                    .into(),
            );
        }
        if any_cache && !self.cache_bypass_domains.is_empty() {
            plugins.push(json!({"tag":"uncached_names","type":"domain_set",
                "args":{"exps":suffixes(&self.cache_bypass_domains)}}));
        }
        let scoped = self.scoped_bypass()?;
        if any_cache && !scoped.steps.is_empty() {
            plugins.extend(scoped.sets);
            plugins.push(json!({"tag":"scoped_bypass","type":"sequence","args":scoped.steps}));
        }
        plugins.extend(ddns.sets);
        let response = self.response_plan()?;
        plugins.extend(response.sets);
        let storage = self.storage_plan()?;
        if !storage.steps.is_empty() {
            if !any_cache {
                return Err("cache_ttl_limits requires an enabled cache".into());
            }
            plugins.extend(storage.sets);
            plugins.push(json!({"tag":CACHE_LIMITS,"type":"sequence","args":storage.steps}));
        }
        ip_set(
            plugins,
            "unsafe_ips",
            cidrs(&self.deny_ips, false).map_err(|e| format!("deny_ips: {e}"))?,
        );
        if !gray && !fallback && (!self.remote_ips.is_empty() || !self.local_ips.is_empty()) {
            return Err("local_ips and remote_ips require gray or fallback".into());
        }
        if fallback && self.local_ips.is_empty() {
            return Err("fallback requires local_ips".into());
        }
        if gray || (fallback && self.fallback_require_all) {
            if self.local_ips.is_empty() && gray {
                return Err("gray route requires local_ips".into());
            }
            // resp_ip is existential, so reject ANY address outside the allowed union.
            let outside = cidrs(&self.local_ips, true).map_err(|e| format!("local_ips: {e}"))?;
            if outside.is_empty() {
                return Err("strict local_ips cannot cover all addresses".into());
            }
            ip_set(plugins, "outside_local", outside);
        }
        if gray || fallback {
            ip_set(
                plugins,
                "prefer_remote",
                cidrs(&self.remote_ips, false).map_err(|e| format!("remote_ips: {e}"))?,
            );
        }
        if fallback {
            // Always require a positive local match. The optional complement
            // check also rejects mixed replies, without accepting empty ones.
            ip_set(
                plugins,
                "fallback_local",
                cidrs(&self.local_ips, false).map_err(|e| format!("local_ips: {e}"))?,
            );
            let mut primary = vec![
                json!({"exec":"$local_tls"}),
                json!({"matches":["!resp_ip $fallback_local"],"exec":"drop_resp"}),
            ];
            if self.fallback_require_all {
                primary.push(json!({"matches":["resp_ip $outside_local"],"exec":"drop_resp"}));
            }
            for (set, ips) in [
                ("prefer_remote", &self.remote_ips),
                ("unsafe_ips", &self.deny_ips),
            ] {
                if !ips.is_empty() {
                    primary.push(json!({"matches":[format!("resp_ip ${set}")],"exec":"drop_resp"}));
                }
            }
            plugins.push(json!({"tag":"fallback_primary","type":"sequence","args":primary}));
            plugins.push(json!({"tag":"fallback_secondary","type":"sequence","args":[{"exec":"$remote_tls"}]}));
            plugins.push(json!({"tag":"standby","type":"fallback","args":{
                "primary":"fallback_primary","secondary":"fallback_secondary",
                "threshold":self.fallback_threshold_ms.unwrap_or(500),
                "always_standby":self.fallback_always_standby.unwrap_or(true)}}));
        }
        let mut limits = ddns.steps;
        limits.extend(response.steps);
        Ok(limits)
    }

    pub fn route(
        &self,
        name: &str,
        plugins: &mut Vec<Value>,
        check_cname: bool,
        group_guards: Vec<Value>,
        cache: crate::policy::RouteCache,
        ttl_steps: &[Value],
    ) {
        let cache_entries = cache.entries;
        let mut steps = Vec::new();
        let scoped = cache_entries > 0 && !self.cache_bypass_rules.is_empty();
        let bypass = bypass_matchers(
            !self.ddns_domains.is_empty() || !self.ddns_limits.is_empty(),
            !self.cache_bypass_domains.is_empty(),
            &cache.combined_types(self.bypass_types().expect("validated in prepare")),
            scoped,
        );
        let guards = cache_guards(&bypass);
        if cache_entries > 0 {
            if scoped {
                steps.push(json!({"exec":"$scoped_bypass"}));
            }
            let cache = format!("{name}_cache");
            plugins.push(json!({"tag":cache,"type":"cache",
                "args":{"size":cache_entries,"lazy_cache_ttl":0}}));
            steps.push(json!({"exec":format!("${cache}"),"matches":guards}));
            // Observe the response before any forwarding. A miss only means
            // the continuation needs a lookup, not that a record will be stored.
            if self.cache_log {
                steps.push(json!({"matches":["has_resp"],"exec":"query_summary kbox_cache_hit"}));
                let mut miss = vec!["!has_resp".to_owned()];
                // Exclude earlier reasons so an overlap produces just one event.
                for (i, expr) in bypass.iter().enumerate() {
                    let mut matches = guards[..i].to_vec();
                    matches.push(expr.clone());
                    steps.push(json!({"matches":matches,"exec":"query_summary kbox_cache_bypass"}));
                }
                // Count a high type only if no earlier bypass reason fired.
                let mut high = guards[..bypass.len()].to_vec();
                high.push(format!("!{}", *CACHE_QTYPES));
                steps.push(json!({"matches":high,"exec":"query_summary kbox_cache_bypass"}));
                miss.extend(guards.iter().cloned());
                steps.push(json!({"matches":miss,"exec":"query_summary kbox_cache_miss"}));
            }
            // MosDNS cache runs its continuation even on hits.
            steps.push(json!({"matches":["has_resp"],"exec":"accept"}));
        }

        // MosDNS saves the reply when the cache continuation returns.
        // Cap fresh NOERROR records here, before gray can accept a local
        // answer. Bypassed names must retain their own downstream policy.
        let mut storage_caps = Vec::new();
        if cache_entries > 0 && (cache.storage.is_some() || !self.cache_ttl_limits.is_empty()) {
            let mut conditions = vec!["rcode 0".to_string()];
            conditions.extend(guards);
            if let Some(max) = cache.storage {
                storage_caps.push(json!({"matches":conditions, "exec":format!("ttl 0-{max}")}));
            }
            if !self.cache_ttl_limits.is_empty() {
                storage_caps.push(json!({"matches":conditions,"exec":format!("${CACHE_LIMITS}")}));
            }
        }
        if name == "fallback" {
            steps.push(json!({"exec":"$standby"}));
        } else if name == "gray" {
            // No race: only explicitly opted-in A/AAAA routes go to local first.
            steps.push(json!({"matches":["qtype 1 28"],"exec":"$local_tls"}));
            steps.extend_from_slice(&storage_caps);
            let mut checks = vec![
                "qtype 1 28",
                "rcode 0",
                "has_wanted_ans",
                "!resp_ip $outside_local",
            ];
            if !self.remote_ips.is_empty() {
                checks.push("!resp_ip $prefer_remote");
            }
            if !self.deny_ips.is_empty() {
                checks.push("!resp_ip $unsafe_ips");
            }
            steps.push(json!({"matches":checks,"exec":"accept"}));
            steps.push(json!({"exec":"drop_resp"}));
            steps.push(json!({"exec":"$remote_tls"}));
        } else {
            steps.push(json!({"exec":format!("${name}_tls")}));
        }
        let capped = !storage_caps.is_empty();
        steps.extend(storage_caps);
        if !self.deny_ips.is_empty() {
            // Drop inside the cache continuation. Only the outer chain creates SERVFAIL.
            steps.push(json!({"matches":["resp_ip $unsafe_ips"],"exec":"drop_resp"}));
        }

        let restricted = !group_guards.is_empty();
        steps.extend(group_guards);
        if check_cname
            || capped
            || restricted
            || !ttl_steps.is_empty()
            || cache.response.is_some()
            || !self.deny_ips.is_empty()
        {
            let lookup = format!("{name}_lookup");
            plugins.push(json!({"tag":lookup,"type":"sequence","args":steps}));
            steps = vec![
                json!({"exec":format!("${lookup}")}),
                json!({"matches":["!has_resp"],"exec":"reject 2"}),
            ];
            // Run once on the selected answer, even after an inner accept
            // (cache hit or gray local answer). Never retry a policy block.
            if check_cname {
                steps.push(json!({"matches":["cname $cname_targets"],"exec":"goto blocked"}));
            }
            steps.extend_from_slice(ttl_steps);
            // Keep the client cap outside the cache continuation. Both cache
            // hits and misses are clamped, without shortening stored entries.
            if let Some(max) = cache.response {
                steps.push(json!({"exec":format!("ttl 0-{max}")}));
            }
        }
        plugins.push(json!({"tag":format!("{name}_route"),"type":"sequence","args":steps}));
    }
}
