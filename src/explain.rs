//! Predict the path of one IN query using only our own compiled dispatch.
//! Neither the caller nor a MosDNS configuration can supply arbitrary actions.
use crate::policy::{valid_name, Policy, RemotePath};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[path = "route_checks.rs"]
pub mod checks;
#[path = "outcomes.rs"]
pub mod outcomes;

struct Plugins<'a> {
    policy: &'a Policy,
    ordered: &'a [String],
    check_cname: bool,
    ddns: crate::resolution::SuffixPlan,
    response: crate::resolution::SuffixPlan,
    storage: crate::resolution::SuffixPlan,
    scoped: crate::resolution::SuffixPlan,
    ptrs: std::cell::OnceCell<Option<crate::records::PtrIndex>>,
    tags: BTreeMap<&'a str, &'a Value>,
    regex: BTreeMap<&'a str, regex::bytes::Regex>,
}

impl<'a> Plugins<'a> {
    // Share the compiled dispatch and its bounded regexp set across all cases.
    fn load(compiled: &'a Value, policy: &'a Policy) -> Result<Self, &'static str> {
        let mut tags = BTreeMap::new();
        let mut regex = BTreeMap::new();
        for plugin in compiled["plugins"].as_array().ok_or("missing plugins")? {
            let tag = plugin["tag"].as_str().ok_or("missing tag")?;
            let args = &plugin["args"];
            tags.insert(tag, args);
            if tag.starts_with("priority_") || matches!(tag, "private_owners" | "wildcard_names") {
                for expr in args["exps"].as_array().ok_or("missing expressions")? {
                    if let Some(pattern) = expr.as_str().and_then(|s| s.strip_prefix("regexp:")) {
                        if regex.contains_key(pattern) {
                            continue;
                        }
                        regex.insert(
                            pattern,
                            crate::policy::domain_regex(pattern)
                                .ok_or("invalid policy, run check")?,
                        );
                    }
                }
            }
        }
        let ddns = policy
            .resolution
            .ddns_plan()
            .map_err(|_| "invalid DDNS policy")?;
        for set in &ddns.sets {
            let tag = set["tag"].as_str().ok_or("invalid DDNS set")?;
            if tags.get(tag).copied() != Some(&set["args"]) {
                return Err("inconsistent DDNS suffixes");
            }
        }
        let response = policy
            .resolution
            .response_plan()
            .map_err(|_| "invalid response TTL policy")?;
        for set in &response.sets {
            let tag = set["tag"].as_str().ok_or("invalid response TTL set")?;
            if tags.get(tag).copied() != Some(&set["args"]) {
                return Err("inconsistent response TTL suffixes");
            }
        }
        let storage = policy
            .resolution
            .storage_plan()
            .map_err(|_| "invalid cache TTL policy")?;
        let seq = tags.get(crate::resolution::CACHE_LIMITS);
        if (storage.steps.is_empty() && seq.is_some())
            || (!storage.steps.is_empty() && seq.and_then(|v| v.as_array()) != Some(&storage.steps))
        {
            return Err("inconsistent cache TTL sequence");
        }
        for set in &storage.sets {
            let tag = set["tag"].as_str().ok_or("invalid cache TTL set")?;
            if tags.get(tag).copied() != Some(&set["args"]) {
                return Err("inconsistent cache TTL suffixes");
            }
        }
        let scoped = policy
            .resolution
            .scoped_bypass()
            .map_err(|_| "invalid cache bypass rules")?;
        Ok(Self {
            scoped,
            storage,
            response,
            ddns,
            policy,
            tags,
            regex,
            ordered: &policy.ordered_rules,
            check_cname: policy.checks_cname(),
            ptrs: Default::default(),
        })
    }
}

fn qtype(text: &str) -> Option<u16> {
    match text.to_ascii_uppercase().as_str() {
        "PTR" => Some(12),
        s if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok().filter(|n| *n > 0),
        s => crate::policy::record_type(s),
    }
}

fn matcher(p: &Plugins, name: &str, pattern: &str) -> Option<bool> {
    match pattern.split_once(':')? {
        ("regexp", pattern) => Some(p.regex.get(pattern)?.is_match(name.as_bytes())),
        ("keyword", word) => Some(name.contains(word)),
        ("full", exact) => Some(name == exact),
        ("domain", suffix) => {
            Some(name == suffix || name.strip_suffix(suffix).is_some_and(|p| p.ends_with('.')))
        }
        _ => None,
    }
}

fn matches_name(p: &Plugins, name: &str, expr: &str) -> Option<bool> {
    let mut hit = false;
    for token in expr.split_ascii_whitespace() {
        if let Some(tag) = token.strip_prefix('$') {
            let expressions = p.tags.get(tag)?["exps"].as_array()?;
            for pattern in expressions {
                if matcher(p, name, pattern.as_str()?)? {
                    hit = true;
                    break;
                }
            }
        } else {
            hit |= matcher(p, name, token)?;
        }
    }
    Some(hit)
}

fn upstream(p: &Plugins, route: &str, when: &str, mode: &str) -> Option<Value> {
    // Verify every compiled endpoint against the effective policy, including
    // the proxy address. Never expose that address in the explanation.
    let expected_proxy = match (mode, p.policy.remote_path) {
        ("direct", _) | ("remote", RemotePath::Direct) => None,
        ("require_socks5" | "remote", RemotePath::Socks5(addr) | RemotePath::LanSocks5(addr)) => {
            Some(json!(addr.to_string()))
        }
        _ => return None,
    };
    let key = format!("{route}_tls");
    let call = p.tags.get(key.as_str())?;
    let wire = p.tags.get(format!("{key}_wire").as_str());
    let forward = wire.unwrap_or(call);
    let servers = forward["upstreams"].as_array()?;
    if !(1..=3).contains(&servers.len()) || forward["concurrent"].as_u64()? != servers.len() as u64
    {
        return None;
    }
    let describe = |server: &Value| -> Option<Value> {
        if server.get("socks5") != expected_proxy.as_ref() {
            return None;
        }
        let transport = match server["addr"].as_str()?.split_once(':')?.0 {
            "tls" => "dot",
            "quic" if server.get("socks5").is_none() => "doq",
            "https" => "doh",
            "h3" if server.get("socks5").is_none() => "doh3",
            _ => return None,
        };
        let path = if server.get("socks5").is_some() {
            "socks5"
        } else {
            "direct"
        };
        let mut node = json!({"transport":transport,"path":path});
        if let Some(enabled) = server.get("enable_pipeline") {
            if transport != "dot" || enabled != true {
                return None;
            }
            node["enable_pipeline"] = json!(true);
        }
        if let Some(value) = server.get("idle_timeout") {
            if !(1..=3600).contains(&value.as_u64()?)
                || (transport == "dot" && node["enable_pipeline"] != true)
            {
                return None;
            }
            node["idle_timeout"] = value.clone();
        }
        Some(node)
    };
    let mut step = json!({"route":route, "when":when});
    if wire.is_some() {
        step["observation"] = json!(call[1]["exec"]
            .as_str()?
            .strip_prefix("query_summary kbox_end_")?);
    }
    if servers.len() == 1 {
        step.as_object_mut()?
            .extend(describe(&servers[0])?.as_object()?.clone());
    } else {
        step["parallel"] = Value::Array(servers.iter().map(describe).collect::<Option<Vec<_>>>()?);
    }
    Some(step)
}

struct CachePlan {
    settings: crate::policy::RouteCache,
    ddns_enabled: bool,
    listed: bool,
    type_match: Option<bool>,
    rule_match: Option<bool>,
    ttl: Option<u32>,
    suffix_ttl: Option<u32>,
    cache_suffix_ttl: Option<u32>,
}

fn matching_cap(p: &Plugins, name: &str, steps: &[Value]) -> Option<Option<u32>> {
    let mut ttl: Option<u32> = None;
    for step in steps {
        let expr = step["matches"][0].as_str()?.strip_prefix("qname ")?;
        if matches_name(p, name, expr)? {
            let seconds = step["exec"]
                .as_str()?
                .strip_prefix("ttl 0-")?
                .parse::<u32>()
                .ok()?;
            ttl = Some(ttl.map_or(seconds, |prev| prev.min(seconds)));
        }
    }
    Some(ttl)
}

fn cache_plan(p: &Plugins, route: &str, name: &str, kind: u16) -> Option<CachePlan> {
    let ddns_enabled = p.tags.contains_key("dynamic_names");
    let settings = p.policy.route_cache(route)?;
    let entries = settings.entries;
    let has_list = entries > 0 && p.tags.contains_key("uncached_names");
    if entries > 0 && p.policy.has_cache_bypass_list() != has_list {
        return None;
    }
    let listed = has_list && matches_name(p, name, "$uncached_names")?;
    let types = p.policy.cache_bypass_types()?;
    let type_match = (entries > 0 && !types.is_empty()).then(|| types.contains(&kind));
    let scoped = entries > 0 && !p.scoped.steps.is_empty();
    let guards = crate::resolution::cache_guards(&crate::resolution::bypass_matchers(
        ddns_enabled,
        has_list,
        &settings.combined_types(types),
        scoped,
    ));
    let dynamic = ddns_enabled && matches_name(p, name, "$dynamic_names")?;
    let outer = p.tags.get(format!("{route}_route").as_str())?.as_array()?;
    // A write cap outside the cache continuation would affect only
    // outgoing replies, including hits. Never report it as a storage cap.
    let call = format!("${}", crate::resolution::CACHE_LIMITS);
    if outer.iter().any(|s| s["exec"] == call) {
        return None;
    }
    let outer = if let Some(max) = settings.response {
        let (cap, rest) = outer.split_last()?;
        if cap != &json!({"exec":format!("ttl 0-{max}")}) {
            return None;
        }
        rest
    } else {
        outer.as_slice()
    };
    // Verify the full tail, even for a name that matches none of the limits.
    let caps = &p.ddns.steps;
    let after_ddns = outer.len().checked_sub(p.response.steps.len())?;
    let split = after_ddns.checked_sub(caps.len())?;
    // An early accept or a changed guard must not make a valid-looking
    // cap unreachable. The optional CNAME guard is checked in lookup().
    if (ddns_enabled || !p.response.steps.is_empty())
        && (split != 2 + usize::from(p.check_cname)
            || outer[0] != json!({"exec":format!("${route}_lookup")})
            || outer[1] != json!({"matches":["!has_resp"],"exec":"reject 2"}))
    {
        return None;
    }
    if ddns_enabled == caps.is_empty()
        || &outer[split..after_ddns] != caps.as_slice()
        || &outer[after_ddns..] != p.response.steps.as_slice()
        || outer[..split]
            .iter()
            .any(|s| s["exec"].as_str().is_some_and(|v| v.starts_with("ttl ")))
    {
        return None;
    }
    let ttl = matching_cap(p, name, &outer[split..after_ddns])?;
    let suffix_ttl = matching_cap(p, name, &outer[after_ddns..])?;
    if dynamic != ttl.is_some() {
        return None;
    }
    // A missing or inconsistent cache call is not evidence of an intentional bypass.
    let lookup_tag = format!("{route}_lookup");
    let chain = match p.tags.get(lookup_tag.as_str()) {
        Some(inner) if outer.first()?["exec"] == format!("${lookup_tag}") => {
            inner.as_array()?.as_slice()
        }
        None if !ddns_enabled && p.response.steps.is_empty() && settings.response.is_none() => {
            outer
        }
        _ => return None,
    };
    let (rule_match, chain) = if scoped {
        let (call, rest) = chain.split_first()?;
        if call != &json!({"exec":"$scoped_bypass"})
            || p.tags.get("scoped_bypass")?.as_array()? != &p.scoped.steps
        {
            return None;
        }
        for set in &p.scoped.sets {
            if p.tags.get(set["tag"].as_str()?).copied() != Some(&set["args"]) {
                return None;
            }
        }
        let tag = format!("uncached_type_{kind}");
        let hit = p.scoped.sets.iter().any(|set| set["tag"] == tag)
            && matches_name(p, name, &format!("${tag}"))?;
        (Some(hit), rest)
    } else {
        (None, chain)
    };
    let first_step = chain.first()?;
    // Only count TTL rules inside the cache continuation. Both possible
    // gray answers must be covered, including the early local accept.
    let by_name = entries > 0 && !p.storage.steps.is_empty();
    let mut caps = chain.iter().enumerate().filter(|(_, s)| {
        s["exec"]
            .as_str()
            .is_some_and(|v| v.starts_with("ttl ") || v == call)
    });
    if settings.storage.is_some() || by_name {
        let mut conditions = vec!["rcode 0".to_owned()];
        conditions.extend(guards.iter().cloned());
        let mut expected = Vec::new();
        if let Some(seconds) = settings.storage {
            expected.push(json!({"matches":conditions,"exec":format!("ttl 0-{seconds}")}));
        }
        if by_name {
            expected.push(json!({"matches":conditions,"exec":call}));
        }
        let sources = match route {
            "gray" => vec!["$local_tls".to_string(), "$remote_tls".to_string()],
            "fallback" => vec!["$standby".to_string()],
            _ => vec![format!("${route}_tls")],
        };
        for source in sources {
            let pos = chain.iter().position(|s| s["exec"] == source)?;
            for (offset, step) in expected.iter().enumerate() {
                if caps.next()? != (pos + 1 + offset, step) {
                    return None;
                }
            }
        }
    }
    if caps.next().is_some() {
        return None;
    }
    let cache_suffix_ttl = matching_cap(p, name, &p.storage.steps)?;
    let cache_tag = format!("{route}_cache");
    match p.tags.get(cache_tag.as_str()) {
        Some(args) => {
            if entries == 0
                || args["size"] != entries
                || args["lazy_cache_ttl"] != 0
                || first_step["exec"] != format!("${cache_tag}")
                || first_step["matches"] != json!(guards)
            {
                return None;
            }
        }
        None => {
            let forward = match route {
                "fallback" => "$standby".to_string(),
                "gray" => "$local_tls".to_string(),
                _ => format!("${route}_tls"),
            };
            if entries != 0 || first_step["exec"] != forward {
                return None;
            }
        }
    }
    Some(CachePlan {
        settings,
        ddns_enabled,
        listed,
        type_match,
        rule_match,
        ttl,
        suffix_ttl,
        cache_suffix_ttl,
    })
}

fn retries_nodata(lookup: &Value, kind: u16) -> Option<bool> {
    let enabled = lookup["retry_empty_address"].as_bool()?;
    let addresses = lookup["retry_address_types"].as_array()?;
    if enabled == addresses.is_empty() {
        return None;
    }
    let address_retry = match addresses.as_slice() {
        [] => false,
        [a] if a == "A" => kind == 1,
        [a] if a == "AAAA" => kind == 28,
        [a, b] if a == "A" && b == "AAAA" => matches!(kind, 1 | 28),
        _ => return None,
    };
    let mut seen = Vec::new();
    for name in lookup["retry_nodata_types"].as_array()? {
        let code = crate::policy::record_type(name.as_str()?)?;
        if matches!(code, 1 | 28) || seen.contains(&code) {
            return None;
        }
        seen.push(code);
    }
    Some(address_retry || seen.contains(&kind))
}

// Read the retry controls from the compiled batch sequences. Never
// infer a trigger from a bare rcode 0 or a different group's settings.
fn group_retries(
    p: &Plugins,
    route: &str,
    count: usize,
    guards: &[Value],
    missing_guards: [Option<&Value>; 2],
) -> Option<Vec<&'static str>> {
    let mut expected = None;
    for i in 0..count - 1 {
        let tag = format!("{route}_batch{i}");
        let seq = p.tags.get(tag.as_str())?.as_array()?;
        let (forward, mut filters) = seq.split_first()?;
        if forward["exec"] != format!("${tag}_tls") {
            return None;
        }
        filters = filters.strip_suffix(guards)?;
        if p.tags.contains_key("unsafe_ips") {
            let (deny, rest) = filters.split_last()?;
            if deny != &json!({"matches":["resp_ip $unsafe_ips"],"exec":"drop_resp"}) {
                return None;
            }
            filters = rest;
        }
        for guard in missing_guards.into_iter().rev().flatten() {
            filters = filters.strip_suffix(std::slice::from_ref(guard))?;
        }
        let mut codes = Vec::new();
        for step in filters {
            let [rule] = step["matches"].as_array()?.as_slice() else {
                return None;
            };
            let code = match rule.as_str()? {
                "rcode 2" => "SERVFAIL",
                "rcode 5" => "REFUSED",
                "rcode 3" => "NXDOMAIN",
                _ => return None,
            };
            if step["exec"] != "drop_resp" || codes.contains(&code) {
                return None;
            }
            codes.push(code);
        }
        if expected.as_ref().is_some_and(|previous| previous != &codes) {
            return None;
        }
        expected = Some(codes);
    }
    expected
}

fn block_rcode(p: &Plugins) -> Option<u8> {
    let reject = p.tags.get("blocked")?.as_array()?.last()?;
    match reject["exec"].as_str()? {
        "reject 0" => Some(0),
        "reject 3" => Some(3),
        "reject 5" => Some(5),
        _ => None,
    }
}

fn lookup(p: &Plugins, route: &str, name: &str, kind: u16) -> Option<Value> {
    let CachePlan {
        settings,
        ddns_enabled,
        listed,
        type_match,
        rule_match,
        ttl,
        suffix_ttl,
        cache_suffix_ttl,
    } = cache_plan(p, route, name, kind)?;
    let entries = settings.entries;
    let cache_enabled = entries > 0;
    let high_type = cache_enabled && kind > u8::MAX.into();
    let group_hit = settings.group_types.contains(&kind);
    let bypass = high_type
        || group_hit
        || ttl.is_some()
        || listed
        || type_match == Some(true)
        || rule_match == Some(true);
    let cache = !bypass && cache_enabled;
    let first = if cache { "cache_miss" } else { "lookup" };
    let group_plan = route
        .strip_prefix("group_")
        .and_then(|name| p.policy.group_plan(name));
    let steps = match route {
        "fallback" => vec![
            upstream(p, "local", first, "direct")?,
            upstream(
                p,
                "remote",
                if p.tags.get("standby")?["always_standby"].as_bool()? {
                    "always_standby"
                } else {
                    "primary_failed_or_threshold"
                },
                "remote",
            )?,
        ],
        "gray" if matches!(kind, 1 | 28) => vec![
            upstream(p, "local", first, "direct")?,
            upstream(p, "remote", "local_answer_rejected", "remote")?,
        ],
        "gray" | "remote" => vec![upstream(p, "remote", first, "remote")?],
        "local" => vec![upstream(p, "local", first, "direct")?],
        r if r.starts_with("group_") => {
            let plan = group_plan.as_ref()?;
            let (threshold, standby) = (plan.threshold, plan.standby);
            let mut batches = Vec::new();
            for (i, &width) in plan.widths.iter().enumerate() {
                // Check every nested fallback link, not only the first timer.
                let tag = if i == 0 {
                    format!("{r}_tls")
                } else {
                    format!("{r}_batch{i}_next")
                };
                let link = p.tags.get(tag.as_str())?;
                let expected = if i + 1 == plan.widths.len() {
                    json!([{"exec":format!("${r}_batch{i}_tls")}])
                } else {
                    json!({"primary":format!("{r}_batch{i}"),"secondary":format!("{r}_batch{}_next",i+1),
                        "threshold":threshold,"always_standby":standby})
                };
                if **link != expected {
                    return None;
                }
                let mut step = upstream(
                    p,
                    &format!("{r}_batch{i}"),
                    if i == 0 {
                        first
                    } else if standby {
                        "always_standby"
                    } else {
                        "primary_failed_or_threshold"
                    },
                    plan.path,
                )?;
                if step["parallel"].as_array().map_or(1, Vec::len) != width {
                    return None;
                }
                step["route"] = json!("group");
                step["batch"] = json!(i + 1);
                batches.push(step);
            }
            if batches.is_empty() {
                return None;
            }
            batches
        }
        _ => return None,
    };
    let mut info = json!({"cache_enabled":cache_enabled,"cache_eligible":cache,
                "ddns_enabled":ddns_enabled,"ddns_ttl":ttl,
                "deny_ip_check":p.tags.contains_key("unsafe_ips"),"upstreams":steps});
    if p.check_cname {
        // Require the guard on the returned answer, outside the cache and
        // before TTL rewriting. A missing step cannot mean a safe answer.
        let outer = p.tags.get(format!("{route}_route").as_str())?.as_array()?;
        let targets = p.tags.get("cname_targets")?["exps"].as_array()?;
        if outer.get(2)? != &json!({"matches":["cname $cname_targets"],"exec":"goto blocked"})
            || !p.tags.contains_key(format!("{route}_lookup").as_str())
            || targets.is_empty()
        {
            return None;
        }
        info["cname_filter"] = json!({"suffixes":targets.len(),"block_rcode":block_rcode(p)?});
    }
    if let Some(max) = settings.group_storage {
        info["group_cache_ttl_max"] = json!(max);
    }
    if let Some(max) = settings.group_response {
        info["group_response_ttl_max"] = json!(max);
    }
    if cache && !p.storage.steps.is_empty() {
        info["cache_suffix_ttl_max"] = json!(cache_suffix_ttl);
    }
    info["cache_ttl_max"] = json!(settings
        .storage
        .into_iter()
        .chain(cache_suffix_ttl)
        .min()
        .filter(|_| cache));
    info["cache_entries"] = json!(entries);
    info["cache_source"] = json!(settings.source);
    if (1..64).contains(&entries) {
        info["cache_size_warning"] = json!("below_shard_count");
    }
    if high_type {
        info["cache_bypass_high_type"] = json!(true);
    }
    if let Some(hit) = rule_match {
        info["cache_bypass_rule_match"] = json!(hit);
    }
    if let Some(hit) = type_match {
        info["cache_bypass_type_match"] = json!(hit);
    }
    if cache_enabled && p.tags.contains_key("uncached_names") {
        info["cache_bypass_match"] = json!(listed);
    }
    if !p.response.steps.is_empty() {
        info["suffix_ttl_max"] = json!(suffix_ttl);
    }
    if let Some(max) = settings.response.into_iter().chain(suffix_ttl).min() {
        info["response_ttl_max"] = json!(max);
        info["effective_ttl_max"] = json!(ttl.unwrap_or(max).min(max));
    }
    if ["lookup", "route"].iter().any(|suffix| {
        p.tags
            .get(format!("{route}_{suffix}").as_str())
            .and_then(|steps| steps.as_array())
            .is_some_and(|steps| {
                steps
                    .iter()
                    .any(|s| s["exec"] == "query_summary kbox_cache_hit")
            })
    }) {
        info["cache_log"] = json!(if bypass { "bypass" } else { "lookup" });
    }
    if let Some(group) = route.strip_prefix("group_") {
        info["group"] = json!(group);
        let plan = group_plan?;
        info["group_path"] = json!(plan.path);
        info["group_cache_type"] = json!(if settings.group_types.is_empty() {
            "off"
        } else if group_hit {
            "matched"
        } else {
            "unmatched"
        });
        let mut sets = Vec::new();
        for (enabled, suffix, flag) in [
            (plan.answer_allow, "outside", "answer_allow_check"),
            (plan.answer_deny, "denied", "answer_deny_check"),
        ] {
            let tag = format!("{route}_{suffix}");
            if enabled != p.tags.contains_key(tag.as_str()) {
                return None;
            }
            if enabled {
                if p.tags.get(tag.as_str())?["ips"].as_array()?.is_empty() {
                    return None;
                }
                sets.push(format!("${tag}"));
                info[flag] = json!(true);
            }
        }
        let mut guards = Vec::new();
        if !sets.is_empty() {
            guards.push(
                json!({"matches":[format!("resp_ip {}", sets.join(" "))],"exec":"drop_resp"}),
            );
        }
        let tag = format!("{route}_denied_cnames");
        if let Some(names) = plan.deny_cnames {
            if names.is_empty() || **p.tags.get(tag.as_str())? != json!({"exps":names}) {
                return None;
            }
            info["group_cname_suffixes"] = json!(names.len());
            guards.push(json!({"matches":[format!("cname ${tag}")],"exec":"drop_resp"}));
        } else if p.tags.contains_key(tag.as_str()) {
            return None;
        }
        if !guards.is_empty() {
            let steps = p.tags.get(format!("{route}_lookup").as_str())?.as_array()?;
            let outer = p.tags.get(format!("{route}_route").as_str())?.as_array()?;
            if !steps.ends_with(&guards)
                || outer.get(1)? != &json!({"matches":["!has_resp"],"exec":"reject 2"})
            {
                return None;
            }
        }
        let count = info["upstreams"].as_array()?.len();
        if count > 1 {
            let root = p.tags.get(format!("{route}_tls").as_str())?;
            info["threshold_ms"] = root.get("threshold")?.clone();
            info["always_standby"] = root.get("always_standby")?.clone();
            let codes = group_retries(
                p,
                route,
                count,
                &guards,
                [plan.address_guard.as_ref(), plan.nodata_guard.as_ref()],
            )?;
            info["retry_address_types"] = json!(plan.address_types);
            info["retry_nodata_types"] = json!(plan.nodata_types);
            info["retry_rcodes"] = json!(codes);
            info["retry_empty_address"] = json!(!plan.address_types.is_empty());
        }
    }
    if route == "fallback" {
        let strict = p
            .tags
            .get("fallback_primary")?
            .as_array()?
            .iter()
            .any(|step| step["matches"][0] == "resp_ip $outside_local");
        info["fallback"] = json!({"threshold_ms":p.tags.get("standby")?["threshold"],
            "always_standby":p.tags.get("standby")?["always_standby"],
            "primary_match":if strict { "all_local_ips" } else { "any_local_ip" },
            "prefer_remote_check":p.tags.contains_key("prefer_remote")});
    }
    Some(info)
}

// Inspect only the compiled priority section. Later matches are counterfactual
// for this query, not actions that MosDNS will execute.
fn ordered_trace(p: &Plugins, name: &str, kind: u16, report: &mut Value) -> Option<()> {
    const LIMIT: usize = 8;
    let mut matches = Vec::new();
    let mut tagged = Vec::new();
    let mut hits = 0;
    let mut hints = 0;
    let mut line = 0usize;
    let mut hit = |number: usize, ty: &str, constraint: Option<&str>| {
        hits += 1;
        if matches.len() < LIMIT {
            let mut item = json!({"rule":number,"kind":ty});
            if let Some(t) = constraint {
                item["qtype"] = json!(t);
            }
            matches.push(item);
        }
    };
    for step in p.tags.get("dispatch")?.as_array()? {
        let Some(test) = step["matches"][0].as_str() else {
            continue;
        };
        if test == "qtype 65" && step["exec"] == "reject 3" {
            if p.ordered.get(line)? != "nxdomain qtype:65" {
                return None;
            }
            line += 1;
            if kind == 65 {
                hit(line, "qtype", None);
            }
        } else if let Some(tag) = test.strip_prefix("qname $priority_") {
            if tag.parse::<usize>().ok()? != line + 1 {
                return None;
            }
            let code = match step["matches"].as_array()?.as_slice() {
                [_] => None,
                [_, test] => Some(test.as_str()?.strip_prefix("qtype ")?.parse::<u16>().ok()?),
                _ => return None,
            };
            for expr in p.tags.get(format!("priority_{tag}").as_str())?["exps"].as_array()? {
                // Count skipped expressions too, so jumps keep their original line.
                line += 1;
                let (verb, original) = p.ordered.get(line - 1)?.split_once(' ')?;
                let action = step["exec"].as_str()?;
                if crate::policy::ordered_reply(verb)
                    != action.starts_with("reject ").then_some(action)
                {
                    return None;
                }
                let (constraint, original) = crate::policy::qualified_expression(original)?;
                if constraint.and_then(crate::policy::record_type) != code {
                    return None;
                }
                if code.is_some_and(|required| required != kind) {
                    continue;
                }
                let pattern = expr.as_str()?;
                let ty = pattern.split_once(':')?.0;
                if matcher(p, name, pattern)? {
                    // Report the user's expression type, not its generated matcher.
                    hit(
                        line,
                        if original.starts_with("wildcard:") {
                            "wildcard"
                        } else {
                            ty
                        },
                        constraint,
                    );
                } else if matches!(ty, "full" | "domain") {
                    // Never reinterpret a regexp or feed a possible tag into dispatch.
                    if let Some((bare, _)) = pattern.split_once(":@") {
                        if matcher(p, name, &bare.to_ascii_lowercase())? {
                            hints += 1;
                            if tagged.len() < LIMIT {
                                tagged.push(line);
                            }
                        }
                    }
                }
            }
        }
    }
    if line != p.ordered.len() {
        return None;
    }
    if let Some(first) = matches.first() {
        report["rule"] = first["rule"].clone();
    }
    if hits + hints > 0 {
        report["ordered_trace"] = json!({"matches":matches,"match_count":hits,
                                         "tagged":tagged,"tagged_count":hints});
    }
    Some(())
}

// Follow dispatch in compiler order, including both passes through the filter.
// An unknown condition or terminal action invalidates the prediction.
fn dispatch(p: &Plugins, query: &str, kind: u16) -> Option<Value> {
    dispatch_collect(p, query, kind, &mut BTreeSet::new())
}

// Keep literal SOA, NS, MX and CAA rows out of JSON, including failed batch checks.
fn dispatch_collect(
    p: &Plugins,
    query: &str,
    kind: u16,
    exact_rows: &mut BTreeSet<String>,
) -> Option<Value> {
    let mut name = query;
    let mut ptr = None;
    let expected_ptr = if kind == 12 {
        p.ptrs
            .get_or_init(|| {
                let rules = match p.tags.get("static_ptr") {
                    Some(args) => args["rules"].as_array()?.as_slice(),
                    None => &[],
                };
                p.policy.records.ptr_index(rules)
            })
            .as_ref()?
            .get(query)
    } else {
        None
    };
    let mut exception = false;
    let mut aaaa_exception = false;
    'step: for step in p.tags.get("dispatch")?.as_array()? {
        if let Some(conditions) = step.get("matches") {
            for condition in conditions.as_array()? {
                let cond = condition.as_str()?;
                let positive = cond.strip_prefix('!').unwrap_or(cond);
                let hit = if let Some(types) = positive.strip_prefix("qtype ") {
                    let mut found = false;
                    for token in types.split_ascii_whitespace() {
                        found |= token.parse::<u16>().ok()? == kind;
                    }
                    found
                } else if positive == "has_resp" {
                    ptr.is_some()
                } else {
                    let hit = matches_name(p, name, positive.strip_prefix("qname ")?)?;
                    // The type and deny predicates have already matched.
                    exception |= hit && cond.starts_with("!qname $allow");
                    aaaa_exception |= hit && cond == "!qname $aaaa_exceptions";
                    hit
                };
                let matched = hit != cond.starts_with('!');
                if !matched {
                    continue 'step;
                }
            }
        }
        let mut report = json!({"mode":"offline","qtype":kind,"redirected":name != query,
            "filter_exception":exception});
        let action = step["exec"].as_str()?;
        let priority = step["matches"][0]
            .as_str()
            .is_some_and(|s| s.starts_with("qname $priority_"));
        let (route, reason) = match action {
            "reject 0" | "reject 3" | "reject 5" if priority => {
                let (route, rcode) = match action {
                    "reject 0" => ("empty", 0),
                    "reject 3" => ("nxdomain", 3),
                    _ => ("refused", 5),
                };
                report["rcode"] = json!(rcode);
                (route, "ordered")
            }
            "query_summary kbox_query" => continue,
            "$static_ptr" if kind == 12 => {
                p.tags.get("static_ptr")?;
                ptr = expected_ptr;
                continue;
            }
            "accept" if ptr.is_some() => {
                let record = ptr?;
                report["ptr"] = json!({"source":record.source,"ttl":record.ttl});
                ("static_ptr", "ptr")
            }
            "reject 0" if kind == 28 => {
                report["rcode"] = json!(0);
                (
                    "empty",
                    if p.tags.contains_key("aaaa_suppressed") {
                        "suppress_aaaa_domains"
                    } else {
                        "suppress_upstream_aaaa"
                    },
                )
            }
            "reject 3" => {
                report["rcode"] = json!(3);
                ("nxdomain", if kind == 12 { "ptr_zone" } else { "qtype" })
            }
            "reject 5" => {
                report["rcode"] = json!(5);
                let reason = if kind == 12 {
                    "unlisted_ptr"
                } else {
                    "private_zone"
                };
                ("refused", reason)
            }
            "goto loopback_route" => ("loopback", "localhost"),
            "goto local_rr_route" => {
                let chain = p.tags.get("local_rr_route")?;
                if **chain
                    != json!([{"exec":"$local_rr"},{"matches":["!has_resp"],"exec":"reject 0"}])
                {
                    return None;
                }
                let mut found = false;
                let mut count = 0;
                let mut ttl = None;
                let mut local_soa = None;
                let mut srv = None;
                let mut binding = None;
                let mut binding_values = std::collections::BTreeSet::new();
                let mut addresses = std::collections::BTreeSet::new();
                let owner = format!("{name}.");
                for rr in p.tags.get("local_rr")?["rules"].as_array()? {
                    let mut fields = rr.as_str()?.splitn(5, ' ');
                    if fields.next()? != owner {
                        continue;
                    }
                    found = true;
                    let seconds = fields.next()?.parse::<u32>().ok()?;
                    if seconds > 86400 || fields.next()? != "IN" {
                        return None;
                    }
                    let code = match fields.next()? {
                        "A" => 1,
                        "AAAA" => 28,
                        "TXT" => 16,
                        "NS" => 2,
                        "SOA" => 6,
                        "MX" => 15,
                        "SRV" => 33,
                        "SVCB" => 64,
                        "HTTPS" => 65,
                        "CAA" => 257,
                        _ => return None,
                    };
                    let value = fields.next()?;
                    if value.is_empty() {
                        return None;
                    }
                    if matches!(code, 1 | 28) {
                        let ip = crate::records::address(value).ok()?;
                        if ip.is_ipv4() != (code == 1) || !addresses.insert(ip) {
                            return None;
                        }
                    }
                    if code == kind {
                        if kind == 6 {
                            let soa = crate::records::soa_data(value, true)?;
                            if name.contains('_')
                                || count != 0
                                || soa.row != value
                                || !exact_rows.insert(soa.row)
                            {
                                return None;
                            }
                            let [serial, refresh, retry, expire, minimum] = soa.numbers;
                            local_soa = Some(
                                json!({"serial":serial,"refresh":refresh,"retry":retry,"expire":expire,"minimum":minimum}),
                            );
                        }
                        if matches!(kind, 2 | 15 | 257) {
                            let (row, compatible) = if kind == 2 {
                                (crate::records::ns_data(value.strip_suffix('.')?)?, true)
                            } else if kind == 15 {
                                (
                                    crate::records::mx_data(value, true).ok()?,
                                    crate::records::mx_compatible(exact_rows, value),
                                )
                            } else {
                                (
                                    crate::records::caa_data(value, true)?,
                                    crate::records::caa_compatible(exact_rows, value),
                                )
                            };
                            if row != value
                                || name.contains('_')
                                || !compatible
                                || !exact_rows.insert(row)
                            {
                                return None;
                            }
                        }
                        if matches!(kind, 64 | 65) {
                            let mode = crate::records::binding_mode(name, value)?;
                            if !binding_values.insert(value) {
                                return None;
                            }
                            binding = Some(match binding {
                                Some(prev) if prev != mode => "mixed",
                                _ => mode,
                            });
                        }
                        if kind == 33 {
                            let state = if value == crate::records::UNAVAILABLE {
                                "unavailable"
                            } else {
                                "targets"
                            };
                            if srv
                                .replace(state)
                                .is_some_and(|prior| prior != state || state == "unavailable")
                            {
                                return None;
                            }
                        }
                        if ttl.replace(seconds).is_some_and(|prior| prior != seconds) {
                            return None;
                        }
                        count += 1;
                    }
                }
                if !found || count > 4 {
                    return None;
                }
                report["local_rr"] = json!({"count":count,"ttl":ttl});
                if let Some(data) = local_soa {
                    report["local_rr"]["soa"] = data;
                }
                if kind == 15 && count > 0 {
                    report["local_rr"]["mx"] = if exact_rows.contains(crate::records::NULL_MX) {
                        json!({"mode":"null"})
                    } else {
                        // Compare numerically. Lexical order would put 100 before 20.
                        let prefs = exact_rows
                            .iter()
                            .map(|row| row.split_once(' ')?.0.parse::<u16>().ok())
                            .collect::<Option<Vec<_>>>()?;
                        let minimum = prefs.iter().min()?;
                        let preferred = prefs.iter().filter(|n| *n == minimum).count();
                        json!({"mode":"targets","minimum":minimum,"preferred":preferred})
                    };
                }
                if kind == 257 && count > 0 {
                    let wild = exact_rows
                        .iter()
                        .filter(|row| row.contains(" issuewild "))
                        .count();
                    report["local_rr"]["caa"] = json!({"issue":count-wild,"issuewild":wild});
                }
                if let Some(mode) = binding {
                    report["local_rr"]["binding"] = json!(mode);
                }
                if let Some(state) = srv {
                    report["local_rr"]["srv"] = json!(state);
                }
                report["rcode"] = json!(0);
                ("static", "local_rr")
            }
            "goto static_route" => ("static", "hosts"),
            "goto wildcard_route" => ("static", "wildcard_hosts"),
            "goto blocked" => {
                report["rcode"] = json!(block_rcode(p)?);
                ("blocked", "filter")
            }
            "$aliases" => {
                for rule in p.tags.get("aliases")?["rules"].as_array()? {
                    let (pattern, target) = rule.as_str()?.split_once(' ')?;
                    if matcher(p, name, pattern)? {
                        name = target;
                        break;
                    }
                }
                continue;
            }
            _ => {
                let route = action.strip_prefix("goto ")?.strip_suffix("_route")?;
                report["lookup"] = lookup(p, route, name, kind)?;
                let reason = if priority {
                    "ordered"
                } else if step.get("matches").is_some() {
                    "suffix"
                } else {
                    "default"
                };
                (route, reason)
            }
        };
        if (priority && reason != "ordered") || (expected_ptr.is_some() && route != "static_ptr") {
            return None;
        }
        report["route"] = json!(if route.starts_with("group_") {
            "group"
        } else {
            route
        });
        if matches!(reason, "ordered" | "qtype" | "suffix" | "default") {
            ordered_trace(p, name, kind, &mut report)?;
            if priority && report.get("rule").is_none() {
                return None;
            }
        }
        if aaaa_exception {
            report["aaaa_exception"] = json!(true);
        }
        report["reason"] = json!(reason);
        return Some(report);
    }
    None
}

fn parse_query(query: &str, kind: &str) -> Result<(String, u16), &'static str> {
    let kind = qtype(kind).ok_or(
        "expected A, AAAA, CNAME, PTR, MX, TXT, SRV, SVCB, HTTPS, CAA, NS, SOA or 1..65535",
    )?;
    Ok((crate::records::query_name(query, kind)?, kind))
}

pub const ANSWER_LIMIT: usize = 2048;
pub const INVALID_ANSWER: &str = "expected 1..32 answer IPs matching A or AAAA within 2048 bytes";

fn answer_ips(text: &str, kind: u16) -> Result<Vec<std::net::IpAddr>, &'static str> {
    if text.len() > ANSWER_LIMIT || !matches!(kind, 1 | 28) {
        return Err(INVALID_ANSWER);
    }
    let mut ips = Vec::new();
    for token in text.split_ascii_whitespace() {
        let ip: std::net::IpAddr = token.parse().map_err(|_| INVALID_ANSWER)?;
        if ips.len() == 32 || ip.is_ipv4() != (kind == 1) || ip.to_canonical() != ip {
            return Err(INVALID_ANSWER);
        }
        ips.push(ip);
    }
    if ips.is_empty() {
        return Err(INVALID_ANSWER);
    }
    Ok(ips)
}

// One hypothetical positive IN answer from the selected batch on a cache miss.
// An eligible response can still lose a timed race. Never predict the winner.
fn assess_answer(
    p: &Plugins,
    report: &Value,
    ips: &[std::net::IpAddr],
    batch: usize,
) -> Option<Value> {
    let route = report["route"].as_str()?;
    let mut sample = json!({"count":ips.len(), "decision":"not_forwarded"});
    match route {
        "static" | "loopback" | "blocked" | "refused" | "nxdomain" | "empty" => {
            return Some(sample)
        }
        "local" | "remote" | "group" | "gray" | "fallback" => {}
        _ => return None,
    }
    let lookup = &report["lookup"];
    let count =
        |tag: &str| crate::networks::count_matches(p.tags.get(tag)?["ips"].as_array()?, ips);
    // A missing referenced set must not look like a disabled filter.
    let branch = if route == "group" {
        format!("group_{}", lookup["group"].as_str()?)
    } else {
        route.to_owned()
    };
    let sequence = p
        .tags
        .get(format!("{branch}_lookup").as_str())
        .or_else(|| p.tags.get(format!("{branch}_route").as_str()))?
        .as_array()?;
    let references = |steps: &[Value], rule: &str| {
        steps.iter().any(|s| {
            s["matches"]
                .as_array()
                .is_some_and(|terms| terms.iter().any(|v| v == rule))
        })
    };
    let deny_enabled = references(sequence, "resp_ip $unsafe_ips");
    if deny_enabled != lookup["deny_ip_check"].as_bool()? {
        return None;
    }
    let denied = if deny_enabled {
        let hits = count("unsafe_ips")?;
        sample["denied"] = json!(hits);
        hits > 0
    } else {
        false
    };
    // Count each list independently: an address may hit more than one list.
    let mut group_checked = false;
    let mut group_rejected = false;
    if route == "group" {
        for (suffix, flag, field) in [
            ("outside", "answer_allow_check", "outside"),
            ("denied", "answer_deny_check", "group_denied"),
        ] {
            let tag = format!("{branch}_{suffix}");
            if p.tags.contains_key(tag.as_str()) {
                if lookup[flag] != true {
                    return None;
                }
                let hits = count(&tag)?;
                sample[field] = json!(hits);
                group_checked = true;
                group_rejected |= hits > 0;
            } else if lookup.get(flag).is_some() {
                return None;
            }
        }
    }
    let decision = if batch == 0 && matches!(route, "gray" | "fallback") {
        let strict = route == "gray"
            || match lookup["fallback"]["primary_match"].as_str()? {
                "all_local_ips" => true,
                "any_local_ip" => false,
                _ => return None,
            };
        let local = if route == "gray" {
            ips.len().checked_sub(count("outside_local")?)?
        } else {
            let n = count("fallback_local")?;
            if strict && n + count("outside_local")? != ips.len() {
                return None;
            }
            n
        };
        sample["local"] = json!(local);
        sample["require"] = json!(if strict { "all" } else { "any" });
        let prefer_enabled = if route == "gray" {
            references(sequence, "!resp_ip $prefer_remote")
        } else {
            references(
                p.tags.get("fallback_primary")?.as_array()?,
                "resp_ip $prefer_remote",
            )
        };
        if prefer_enabled != p.tags.contains_key("prefer_remote") {
            return None;
        }
        let prefer_remote = if prefer_enabled {
            let hits = count("prefer_remote")?;
            sample["prefer_remote"] = json!(hits);
            hits > 0
        } else {
            false
        };
        if denied || prefer_remote || local == 0 || (strict && local != ips.len()) {
            "remote_backup"
        } else {
            "eligible"
        }
    } else if denied || group_rejected {
        if route == "group" && lookup["upstreams"].as_array()?.len() > batch + 1 {
            "next_batch"
        } else {
            "drop"
        }
    } else if deny_enabled || group_checked {
        "eligible"
    } else {
        "unchecked"
    };
    sample["decision"] = json!(decision);
    Some(sample)
}

pub const CNAME_LIMIT: usize = 4096;
pub const INVALID_CNAME: &str = "expected 1..16 CNAME targets within 4096 bytes";
pub const SAMPLE_CONFLICT: &str = "choose only one answer sample";

// Assume the listed targets occur in the selected Answer section. No
// recursive lookups, chain inference, race prediction or actual DNS input.
pub fn predict_cnames(
    policy: &Policy,
    query: &str,
    kind: &str,
    text: &str,
) -> Result<Value, &'static str> {
    if text.len() > CNAME_LIMIT {
        return Err(INVALID_CNAME);
    }
    let mut targets = Vec::new();
    for token in text.split_ascii_whitespace() {
        let name = token.strip_suffix('.').unwrap_or(token);
        if targets.len() == 16 || !valid_name(name) {
            return Err(INVALID_CNAME);
        }
        targets.push(name.to_ascii_lowercase());
    }
    if targets.is_empty() {
        return Err(INVALID_CNAME);
    }
    let (query, kind) = parse_query(query, kind)?;
    let compiled = policy.compile().map_err(|_| "invalid policy, run check")?;
    let plugins = Plugins::load(&compiled, policy)?;
    let mut report = dispatch(&plugins, &query, kind).ok_or("unsupported compiled policy")?;
    let mut sample = json!({"count":targets.len()});
    let count_matches = |set: &str| -> Result<usize, &'static str> {
        let mut hits = 0;
        for target in &targets {
            if matches_name(&plugins, target, set).ok_or("unsupported compiled policy")? {
                hits += 1;
            }
        }
        Ok(hits)
    };
    // Assume a cold lookup and the first batch's selected answer. A rejected
    // answer cannot also be the one inspected by the final global filter.
    let lookup = &report["lookup"];
    let group_check = lookup.get("group_cname_suffixes").is_some();
    let mut rejected = false;
    if group_check {
        let group = lookup["group"]
            .as_str()
            .ok_or("unsupported compiled policy")?;
        let hits = count_matches(&format!("$group_{group}_denied_cnames"))?;
        sample["group_matched"] = json!(hits);
        rejected = hits > 0;
    }
    let decision = if report.get("lookup").is_none() {
        "not_forwarded"
    } else if rejected {
        if lookup["upstreams"]
            .as_array()
            .ok_or("unsupported compiled policy")?
            .len()
            > 1
        {
            "next_batch"
        } else {
            "drop"
        }
    } else if !plugins.check_cname {
        if group_check {
            "no_match"
        } else {
            "disabled"
        }
    } else {
        let hits = count_matches("$cname_targets")?;
        sample["matched"] = json!(hits);
        if hits > 0 {
            "block"
        } else {
            "no_match"
        }
    };
    sample["decision"] = json!(decision);
    report["cname_sample"] = sample;
    Ok(report)
}

pub fn predict(policy: &Policy, query: &str, kind: &str) -> Result<Value, &'static str> {
    predict_sample(policy, query, kind, None)
}

pub fn predict_sample(
    policy: &Policy,
    query: &str,
    kind: &str,
    sample: Option<&str>,
) -> Result<Value, &'static str> {
    let (query, kind) = parse_query(query, kind)?;
    let ips = sample.map(|s| answer_ips(s, kind)).transpose()?;
    let compiled = policy.compile().map_err(|_| "invalid policy, run check")?;
    let plugins = Plugins::load(&compiled, policy)?;
    let mut report = dispatch(&plugins, &query, kind).ok_or("unsupported compiled policy")?;
    if let Some(ips) = ips {
        report["answer_sample"] =
            assess_answer(&plugins, &report, &ips, 0).ok_or("unsupported compiled policy")?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_cache_ttl_requires_both_gray_guards_and_the_declared_sequence() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        p["resolution"]["cache_ttl_limits"] = json!(["gray.example 2", "other.test 5"]);
        let policy: Policy = serde_json::from_value(p).unwrap();
        let cfg = policy.compile().unwrap();
        let original = Plugins::load(&cfg, &policy).unwrap();
        assert_eq!(
            dispatch(&original, "x.gray.example", 1).unwrap()["lookup"]["cache_ttl_max"],
            2
        );
        let steps = original.tags["gray_lookup"].as_array().unwrap();
        let mut found = 0;
        for (i, step) in steps.iter().enumerate() {
            if step["exec"] != "$cache_suffix_limits" {
                continue;
            }
            found += 1;
            for bad in [
                json!({"exec":"$cache_suffix_limits","matches":["rcode 0"]}),
                json!({"exec":"accept"}),
                json!({"exec":"ttl 0-2"}),
            ] {
                let mut changed = json!(steps);
                changed[i] = bad;
                let mut plugins = Plugins::load(&cfg, &policy).unwrap();
                plugins.tags.insert("gray_lookup", &changed);
                assert!(dispatch(&plugins, "x.gray.example", 1).is_none());
            }
        }
        assert_eq!(found, 2);
        let mut outer = original.tags["gray_route"].clone();
        outer
            .as_array_mut()
            .unwrap()
            .push(json!({"exec":"$cache_suffix_limits"}));
        let mut invalid = Plugins::load(&cfg, &policy).unwrap();
        invalid.tags.insert("gray_route", &outer);
        assert!(dispatch(&invalid, "x.gray.example", 1).is_none());
        for tag in ["cache_suffix_limits", "cache_ttl_5", "cache_ttl_2"] {
            let mut bad = cfg.clone();
            bad["plugins"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|v| v["tag"] == tag)
                .unwrap()["args"] = json!([]);
            assert!(Plugins::load(&bad, &policy).is_err());
        }
    }

    #[test]
    fn cache_ttl_checks_both_gray_branches_and_bypass_guard() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        input["resolution"]["cache_ttl_max"] = json!(15);
        input["resolution"]["cache_bypass_domains"] = json!(["fresh.test"]);
        let policy: Policy = serde_json::from_value(input).unwrap();
        let cfg = policy.compile().unwrap();
        let original = Plugins::load(&cfg, &policy).unwrap();
        let steps = original.tags["gray_lookup"].as_array().unwrap();
        let indices: Vec<_> = steps
            .iter()
            .enumerate()
            .filter(|(_, v)| v["exec"] == "ttl 0-15")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(indices.len(), 2);
        for i in indices {
            for bad in [
                json!({"exec":"ttl 0-15","matches":["rcode 0"]}),
                json!({"exec":"accept"}),
                json!({"exec":"ttl 0-0"}),
            ] {
                let mut changed = json!(steps);
                changed[i] = bad;
                let mut p = Plugins::load(&cfg, &policy).unwrap();
                p.tags.insert("gray_lookup", &changed);
                assert!(dispatch(&p, "x.gray.example", 1).is_none());
            }
        }
    }

    #[test]
    fn standby_validates_nested_links_and_legacy_defaults() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        let nodes:Vec<_>=(1..=5).map(|n|json!({"transport":"doh","server_name":"a.test","dial_ip":format!("192.0.2.{n}"),"port":443})).collect();
        input["default"] = json!("group:edge");
        input["upstream_groups"] =
            json!([{"name":"edge","path":"remote","concurrent":2,"upstreams":nodes}]);
        let compile = |p: &Value| {
            serde_json::from_value::<Policy>(p.clone())
                .unwrap()
                .compile()
                .unwrap()
        };
        let old = compile(&input);
        input["upstream_groups"][0]["always_standby"] = json!(false);
        assert_eq!(compile(&input), old);
        for bad in [json!(null), json!(1), json!("true"), json!([])] {
            input["upstream_groups"][0]["always_standby"] = bad;
            assert!(serde_json::from_value::<Policy>(input.clone()).is_err());
        }
        input["upstream_groups"][0]["always_standby"] = json!(true);
        let policy: Policy = serde_json::from_value(input.clone()).unwrap();
        let cfg = policy.compile().unwrap();
        let mut p = Plugins::load(&cfg, &policy).unwrap();
        let report = dispatch(&p, "hot.test", 1).unwrap();
        assert_eq!(report["lookup"]["always_standby"], true);
        for i in [1, 2] {
            assert_eq!(report["lookup"]["upstreams"][i]["when"], "always_standby");
        }
        let tag = "group_edge_batch1_next";
        let original = p.tags[tag].clone();
        for (key, bad) in [
            ("primary", json!("group_edge_batch0")),
            ("secondary", json!("group_edge_batch1_next")),
            ("threshold", json!(499)),
            ("always_standby", json!(false)),
            ("always_standby", Value::Null),
        ] {
            let mut changed = original.clone();
            changed[key] = bad;
            let mut broken = Plugins::load(&cfg, &policy).unwrap();
            broken.tags.insert(tag, &changed);
            assert!(dispatch(&broken, "hot.test", 1).is_none());
        }
        p.tags.remove(tag);
        assert!(dispatch(&p, "hot.test", 1).is_none());
        input["upstream_groups"][0]["upstreams"]
            .as_array_mut()
            .unwrap()
            .truncate(2);
        assert!(serde_json::from_value::<Policy>(input)
            .unwrap()
            .compile()
            .unwrap_err()
            .contains("always_standby"));
    }

    #[test]
    fn required_proxy_checks_every_batch_and_rejects_missing_or_wrong_sockets() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        let mut third = p["local"].clone();
        third["port"] = json!(8443);
        p["default"] = json!("group:edge");
        p["upstream_groups"] = json!([{"name":"edge","path":"require_socks5","concurrent":2,
            "always_standby":true,"upstreams":[p["local"],p["remote"],third]}]);
        for (remote, expected) in [
            (json!({"socks5":"127.0.0.1:16000"}), "127.0.0.1:16000"),
            (
                json!({"lan_socks5":"192.168.1.5:19000"}),
                "192.168.1.5:19000",
            ),
        ] {
            p["remote_path"] = remote;
            for observed in [false, true] {
                p["query_log"] = json!(observed);
                p["resolution"] = json!({"upstream_log":observed});
                let model: Policy = serde_json::from_value(p.clone()).unwrap();
                let config = model.compile().unwrap();
                let original = Plugins::load(&config, &model).unwrap();
                let report = dispatch(&original, "a.test", 1).unwrap();
                assert_eq!(report["lookup"]["group_path"], "require_socks5");
                assert!(!report.to_string().contains(expected));
                for i in 0..3 {
                    let suffix = if observed { "_wire" } else { "" };
                    let tag = format!("group_edge_batch{}_tls{suffix}", i / 2);
                    let mut forwards = original.tags[tag.as_str()].clone();
                    if i == 0 {
                        let mut partial = forwards.clone();
                        partial["upstreams"].as_array_mut().unwrap().pop();
                        partial["concurrent"] = json!(1);
                        let mut plugins = Plugins::load(&config, &model).unwrap();
                        plugins.tags.insert(&tag, &partial);
                        assert!(dispatch(&plugins, "a.test", 1).is_none());
                    }
                    let server = &mut forwards["upstreams"][i % 2];
                    assert_eq!(server["socks5"], expected);
                    assert_eq!(server["insecure_skip_verify"], false);
                    for replacement in [None, Some(Value::Null), Some(json!("127.0.0.1:17777"))] {
                        let mut broken = forwards.clone();
                        let server = &mut broken["upstreams"][i % 2];
                        if let Some(v) = replacement {
                            server["socks5"] = v;
                        } else {
                            server.as_object_mut().unwrap().remove("socks5");
                        }
                        let mut plugins = Plugins::load(&config, &model).unwrap();
                        plugins.tags.insert(&tag, &broken);
                        assert!(dispatch(&plugins, "a.test", 1).is_none());
                    }
                    for transport in ["doh3", "doq"] {
                        let mut bad = p.clone();
                        bad["upstream_groups"][0]["upstreams"][i]["transport"] = json!(transport);
                        let err = serde_json::from_value::<Policy>(bad)
                            .unwrap()
                            .compile()
                            .unwrap_err();
                        assert!(err.contains("requires a direct route"), "{err}");
                    }
                }
            }
        }
    }

    #[test]
    fn scoped_bypass_rejects_missing_or_altered_markers_sets_and_guards() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["resolution"] = json!({"cache_entries":128,"cache_ttl_max":20,
            "cache_bypass_rules":["TXT x.test","TXT y.test","A z.test"]});
        let model: Policy = serde_json::from_value(input).unwrap();
        let cfg = model.compile().unwrap();
        for (tag, i) in [
            ("uncached_type_16", 0),
            ("scoped_bypass", 1),
            ("remote_lookup", 0),
            ("remote_lookup", 1),
            ("remote_lookup", 4),
        ] {
            let mut p = Plugins::load(&cfg, &model).unwrap();
            let mut broken = (*p.tags[tag]).clone();
            if tag == "uncached_type_16" {
                broken["exps"] = json!(["domain:y.test"]);
            } else {
                assert!(broken.get(i).is_some());
                broken[i]["matches"] = json!([]);
            }
            p.tags.insert(tag, &broken);
            assert!(dispatch(&p, "x.test", 16).is_none(), "{tag} {i}");
        }
        let mut p = Plugins::load(&cfg, &model).unwrap();
        p.tags.remove("scoped_bypass");
        assert!(dispatch(&p, "x.test", 16).is_none());
    }

    #[test]
    fn group_type_bypass_rejects_tampered_read_or_storage_guards() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["default"] = json!("group:edge");
        input["resolution"] =
            json!({"cache_entries":64,"cache_ttl_max":3,"cache_bypass_types":["MX"]});
        input["upstream_groups"] = json!([{"name":"edge","path":"direct","cache_bypass_types":["TXT"],"upstreams":[input["local"]]}]);
        let model: Policy = serde_json::from_value(input).unwrap();
        let config = model.compile().unwrap();
        for action in ["$group_edge_cache", "ttl 0-3"] {
            let mut plugins = Plugins::load(&config, &model).unwrap();
            let mut chain = plugins.tags["group_edge_lookup"].clone();
            let row = chain
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|step| step["exec"] == action)
                .unwrap();
            let guard = row["matches"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|v| **v == "!qtype 15 16")
                .unwrap();
            *guard = json!("!qtype 15");
            plugins.tags.insert("group_edge_lookup", &chain);
            assert!(dispatch(&plugins, "site.test", 16).is_none());
        }
    }

    #[test]
    fn type_bypass_requires_consistent_cache_and_ttl_guards() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["resolution"] =
            json!({"cache_entries":64,"cache_ttl_max":3,"cache_bypass_types":["TXT"]});
        let policy: Policy = serde_json::from_value(input).unwrap();
        let config = policy.compile().unwrap();
        let original = Plugins::load(&config, &policy).unwrap();
        assert!(dispatch(&original, "x.test", 16).is_some());
        for (index, replacement) in [
            (0, json!([])),
            (0, json!(["!qtype 1"])),
            (0, json!(["!qtype 16"])),
            (3, json!(["rcode 0", "!qtype 16"])),
            (3, json!(["rcode 0"])),
        ] {
            let mut chain = original.tags["remote_lookup"].clone();
            assert_eq!(chain[3]["exec"], "ttl 0-3");
            chain[index]["matches"] = replacement;
            let mut plugins = Plugins::load(&config, &policy).unwrap();
            plugins.tags.insert("remote_lookup", &chain);
            assert!(dispatch(&plugins, "x.test", 16).is_none());
            assert!(dispatch(&plugins, "x.test", 257).is_none());
        }
    }

    #[test]
    fn group_ttl_ceilings_are_independent_and_never_extend_global_caps() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["resolution"] = json!({"cache_entries":128,"cache_ttl_max":20,"response_ttl_max":12,
            "cache_bypass_types":["TXT"],"cache_bypass_domains":["fresh.edge.test"],
            "ddns_domains":["dyn.edge.test"],"ddns_ttl":3});
        p["upstream_groups"] = json!([
            {"name":"edge","path":"remote","upstreams":[p["local"],p["remote"]],
             "cache_ttl_max":2,"response_ttl_max":8},
            {"name":"off","path":"direct","upstreams":[p["local"]],"cache_entries":0,"response_ttl_max":1},
            {"name":"slow","path":"direct","upstreams":[p["local"]]}
        ]);
        p["ordered_rules"] = json!([
            "group:edge domain:edge.test",
            "group:off domain:off.test",
            "group:slow domain:slow.test"
        ]);
        let unchanged = serde_json::from_value::<Policy>(p.clone())
            .unwrap()
            .compile()
            .unwrap();
        p["upstream_groups"][2]["cache_ttl_max"] = json!(86400);
        p["upstream_groups"][2]["response_ttl_max"] = json!(86400);
        let policy: Policy = serde_json::from_value(p).unwrap();
        let cfg = policy.compile().unwrap();
        assert_eq!(cfg, unchanged);
        let cases = "edge.test AAAA group:edge entries=128 cache_ttl=2s ttl=8s
            edge.test TXT group:edge cache=bypass cache_ttl=off ttl=8s
            fresh.edge.test A group:edge cache=bypass cache_ttl=off ttl=8s
            dyn.edge.test AAAA group:edge cache=bypass cache_ttl=off ddns=3s ttl=3s
            off.test A group:off cache=off cache_ttl=off ttl=1s
            slow.test A group:slow cache_ttl=20s ttl=12s
            other.test A remote cache_ttl=20s ttl=12s";
        assert_eq!(checks::check(&policy, cases).unwrap()["passed"], 7);
        let info = &predict(&policy, "slow.test", "A").unwrap()["lookup"];
        assert_eq!(info["group_response_ttl_max"], 86400);
        assert_eq!(info["group_cache_ttl_max"], 86400);
        assert_eq!(info["cache_source"], "resolution");
        for (tag, exec) in [
            ("group_edge_lookup", "ttl 0-2"),
            ("group_edge_route", "ttl 0-8"),
        ] {
            let mut plugins = Plugins::load(&cfg, &policy).unwrap();
            let mut wrong = plugins.tags.remove(tag).unwrap().clone();
            let rule = wrong
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|r| r["exec"] == exec)
                .unwrap();
            rule["exec"] = json!("ttl 0-9");
            plugins.tags.insert(tag, &wrong);
            assert!(dispatch(&plugins, "edge.test", 1).is_none());
        }
    }

    #[test]
    fn group_ttl_rejects_invalid_limits_and_storage_without_a_cache() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["default"] = json!("group:edge");
        p["upstream_groups"] = json!([{"name":"edge","path":"direct","upstreams":[p["local"]],
            "cache_entries":64,"cache_ttl_max":1,"response_ttl_max":86400}]);
        let policy: Policy = serde_json::from_value(p.clone()).unwrap();
        assert_eq!(
            checks::check(&policy, "edge.test A group:edge cache_ttl=1s ttl=86400s").unwrap()
                ["passed"],
            1
        );
        for field in ["cache_ttl_max", "response_ttl_max"] {
            for bad in [
                json!(0),
                json!(-1),
                json!(86401),
                json!(1.5),
                json!("1"),
                json!(true),
                Value::Null,
            ] {
                let mut invalid = p.clone();
                invalid["upstream_groups"][0][field] = bad;
                assert!(serde_json::from_value::<Policy>(invalid)
                    .map_or(true, |m| m.compile().is_err()));
            }
        }
        p["upstream_groups"][0]
            .as_object_mut()
            .unwrap()
            .remove("cache_entries");
        for inherited in [true, false] {
            if !inherited {
                p["resolution"] = json!({"cache_entries":128});
                p["upstream_groups"][0]["cache_entries"] = json!(0);
            }
            let err = serde_json::from_value::<Policy>(p.clone())
                .unwrap()
                .compile()
                .unwrap_err();
            assert!(err.contains("group cache_ttl_max requires"), "{err}");
        }
    }

    #[test]
    fn local_soa_refuses_inconsistent_compiled_rows() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["records"] = json!({"local_rr":["x.test 1 SOA ns.test admin.x.test 0 1 2 3 4"]});
        let model: Policy = serde_json::from_value(p).unwrap();
        let cfg = model.compile().unwrap();
        let row = "x.test. 1 IN SOA ns.test. admin.x.test. 0 1 2 3 4";
        for rules in [
            json!([row, row]),
            json!([row.replace("ns.test.", "ns.test")]),
            json!([row.replace("admin.x.test.", "admin.x.test")]),
            json!([row.replace("0 1", "4294967296 1")]),
            json!([row.replace("0 1", "0")]),
        ] {
            let args = json!({"rules":rules});
            let mut plugins = Plugins::load(&cfg, &model).unwrap();
            plugins.tags.insert("local_rr", &args);
            assert!(dispatch(&plugins, "x.test", 6).is_none());
        }
    }

    #[test]
    fn local_ns_requires_canonical_compiled_targets() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["records"] = json!({"local_rr":["x.test 1 NS ns.test"]});
        let model: Policy = serde_json::from_value(p).unwrap();
        let cfg = model.compile().unwrap();
        let row = "x.test. 1 IN NS ns.test.";
        for rules in [
            json!(["x.test. 1 IN NS ns.test"]),
            json!(["x.test. 1 IN NS 192.0.2.1."]),
            json!(["x.test. 1 IN NS ns.test. extra"]),
            json!([row, row]),
            json!([row, "x.test. 0 IN NS other.test."]),
        ] {
            let args = json!({"rules":rules});
            let mut plugins = Plugins::load(&cfg, &model).unwrap();
            plugins.tags.insert("local_rr", &args);
            assert!(dispatch(&plugins, "x.test", 2).is_none());
        }
    }

    #[test]
    fn invalid_compiled_mx_is_not_evidence_of_an_exchange_or_null_mx() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["records"] = json!({"local_rr":["edge.test 1 MX 0 ."]});
        let model: Policy = serde_json::from_value(p).unwrap();
        let cfg = model.compile().unwrap();
        let empty_mx = "edge.test. 1 IN MX 0 .";
        let normal = "edge.test. 1 IN MX 1 mail.test.";
        for rules in [
            json!(["edge.test. 1 IN MX 1 ."]),
            json!(["edge.test. 1 IN MX 0 mail.test"]),
            json!([empty_mx, empty_mx]),
            json!([normal, normal]),
            json!([empty_mx, normal]),
            json!([normal, empty_mx]),
        ] {
            let args = json!({"rules":rules});
            let mut plugins = Plugins::load(&cfg, &model).unwrap();
            plugins.tags.insert("local_rr", &args);
            assert!(dispatch(&plugins, "edge.test", 15).is_none());
        }
    }

    #[test]
    fn malformed_compiled_caa_cannot_pass_as_local_evidence() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["records"] = json!({"local_rr":["edge.test 1 CAA 0 issue ;"]});
        let model: Policy = serde_json::from_value(p).unwrap();
        let cfg = model.compile().unwrap();
        let row = r#"edge.test. 1 IN CAA 0 issue ";""#;
        for rules in [
            json!(["edge.test. 1 IN CAA 0 issue ;"]),
            json!(["edge.test. 1 IN CAA 1 issue \"ca.test\""]),
            json!([row, row]),
            json!([row, "edge.test. 1 IN CAA 0 issue \"ca.test\""]),
        ] {
            let args = json!({"rules":rules});
            let mut plugins = Plugins::load(&cfg, &model).unwrap();
            plugins.tags.insert("local_rr", &args);
            assert!(dispatch(&plugins, "edge.test", 257).is_none());
        }
    }

    #[test]
    fn invalid_compiled_binding_cannot_produce_a_successful_prediction() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["records"] = json!({"local_rr":["edge.test 1 HTTPS 1 ."]});
        let model: Policy = serde_json::from_value(p).unwrap();
        let cfg = model.compile().unwrap();
        for rules in [
            json!(["edge.test. 1 IN HTTPS 0 secret.test."]),
            json!(["edge.test. 1 IN HTTPS 1 secret.test"]),
            json!(["edge.test. 1 IN HTTPS 1 . port=0"]),
            json!(["edge.test. 1 IN HTTPS 1 .", "edge.test. 1 IN HTTPS 1 ."]),
        ] {
            let args = json!({"rules":rules});
            let mut plugins = Plugins::load(&cfg, &model).unwrap();
            plugins.tags.insert("local_rr", &args);
            assert!(dispatch(&plugins, "edge.test", 65).is_none());
        }
    }

    #[test]
    fn local_address_evidence_must_match_family_and_not_repeat() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["records"] = json!({"local_rr":["edge.test 1 A 192.0.2.1"]});
        let policy: Policy = serde_json::from_value(input).unwrap();
        let cfg = policy.compile().unwrap();
        for bad in [
            "A 2001:db8::1",
            "AAAA 192.0.2.2",
            "A 192.0.2.1",
            "AAAA ::",
            "A broken",
        ] {
            let mut plugins = Plugins::load(&cfg, &policy).unwrap();
            let rules =
                json!({"rules":["edge.test. 1 IN A 192.0.2.1",format!("edge.test. 1 IN {bad}")]});
            plugins.tags.insert("local_rr", &rules);
            assert!(dispatch(&plugins, "edge.test", 1).is_none(), "{bad}");
        }
    }

    #[test]
    fn group_cache_rejects_missing_and_inconsistent_compiled_evidence() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["resolution"] = json!({"cache_bypass_domains":["fresh.test"]});
        input["default"] = json!("group:edge");
        input["upstream_groups"] = json!([{"name":"edge","path":"direct","upstreams":[input["local"]],"cache_entries":64}]);
        let policy: Policy = serde_json::from_value(input).unwrap();
        let config = policy.compile().unwrap();
        for (slot, replacement) in [
            ("group_edge_cache", Value::Null),
            ("group_edge_cache", json!({"size":128,"lazy_cache_ttl":0})),
            ("group_edge_cache", json!({"size":64,"lazy_cache_ttl":12})),
            ("group_edge_route", json!([{"exec":"$group_edge_tls"}])),
            ("uncached_names", Value::Null),
        ] {
            let mut plugins = Plugins::load(&config, &policy).unwrap();
            if replacement.is_null() {
                plugins.tags.remove(slot);
            } else {
                plugins.tags.insert(slot, &replacement);
            }
            assert!(dispatch(&plugins, "x.fresh.test", 1).is_none());
        }
    }

    #[test]
    fn group_denials_are_scoped_validated_and_checked_in_all_batches() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        let third =
            json!({"transport":"dot","server_name":"third.test","dial_ip":"192.0.2.77","port":853});
        p["upstream_groups"] = json!([
            {"name":"edge","path":"remote","upstreams":[p["local"],p["remote"],third]},
            {"name":"plain","path":"direct","upstreams":[p["local"]]},
            {"name":"allow","path":"direct","upstreams":[p["local"]],"answer_allow_ips":["192.0.2.0/24"]},
            {"name":"both","path":"remote","upstreams":[p["remote"]],
             "answer_allow_ips":["192.0.2.0/24"],"answer_deny_ips":["192.0.2.7"]}
        ]);
        p["ordered_rules"] = json!([
            "group:edge domain:edge.test",
            "group:plain domain:plain.test",
            "group:allow domain:allow.test",
            "group:both domain:both.test"
        ]);
        for bad in [
            json!(null),
            json!("192.0.2.1"),
            json!([]),
            json!([1]),
            json!(["192.0.2.1/24"]),
            json!(["::ffff:192.0.2.1"]),
            json!(["2001:db8::/129"]),
            json!(vec!["::1"; 65]),
        ] {
            p["upstream_groups"][0]["answer_deny_ips"] = bad;
            assert!(
                serde_json::from_value::<Policy>(p.clone()).map_or(true, |m| m.compile().is_err())
            );
        }
        p["upstream_groups"][0]["answer_deny_ips"] = json!(vec!["::1"; 64]);
        serde_json::from_value::<Policy>(p.clone())
            .unwrap()
            .compile()
            .unwrap();
        p["upstream_groups"][0]["answer_deny_ips"] =
            json!(["192.0.2.0/31", "192.0.2.1", "2001:db8::/127"]);
        let policy: Policy = serde_json::from_value(p).unwrap();
        let cfg = policy.compile().unwrap();
        for (q, kind, sample, decision, hits) in [
            (
                "edge.test",
                "A",
                "192.0.2.0 192.0.2.1 192.0.2.2",
                "next_batch",
                2,
            ),
            (
                "edge.test",
                "AAAA",
                "2001:db8::1 2001:db8::2",
                "next_batch",
                1,
            ),
            ("edge.test", "AAAA", "2001:db8::2", "eligible", 0),
            ("both.test", "A", "192.0.2.7", "drop", 1),
            ("both.test", "A", "192.0.3.1", "drop", 0),
            ("both.test", "A", "192.0.2.8", "eligible", 0),
        ] {
            let r = predict_sample(&policy, q, kind, Some(sample)).unwrap();
            assert_eq!(r["answer_sample"]["decision"], decision);
            assert_eq!(r["answer_sample"]["group_denied"], hits);
            assert!(r["answer_sample"].get("denied").is_none());
            assert!(!r.to_string().contains(sample));
        }
        let ordinary = predict_sample(&policy, "plain.test", "A", Some("192.0.2.1")).unwrap();
        assert_eq!(ordinary["answer_sample"]["decision"], "unchecked");
        assert!(ordinary["lookup"].get("answer_deny_check").is_none());
        let check = |s: &str| checks::check(&policy, s);
        let cases = "edge.test A group:edge group_ips=deny
            both.test AAAA group:both group_ips=both
            allow.test A group:allow group_ips=allow
            plain.test A group:plain group_ips=off
            localhost A loopback group_ips=none
            example.test AAAA remote group_ips=none";
        assert_eq!(check(cases).unwrap()["passed"], 6);
        let bad = check("plain.test A group:plain group_ips=none").unwrap();
        assert_eq!(bad["failures"][0]["group_ips"], "off");
        for v in ["", "unknown", "deny group_ips=deny"] {
            assert!(check(&format!("edge.test A group:edge group_ips={v}")).is_err());
        }
        for slot in [
            "group_edge_denied",
            "group_edge_lookup",
            "group_edge_batch0",
            "group_edge_batch1",
        ] {
            let mut plugins = Plugins::load(&cfg, &policy).unwrap();
            let mut wrong = plugins.tags.remove(slot).unwrap().clone();
            assert!(dispatch(&plugins, "edge.test", 1).is_none());
            if slot.ends_with("denied") {
                wrong["ips"] = json!([]);
            } else {
                wrong.as_array_mut().unwrap().last_mut().unwrap()["matches"] =
                    json!(["resp_ip $group_both_denied"]);
            }
            plugins.tags.insert(slot, &wrong);
            assert!(dispatch(&plugins, "edge.test", 1).is_none());
        }
    }

    #[test]
    fn group_answer_ranges_validate_limits_and_detect_missing_guards() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["default"] = json!("group:edge");
        p["upstream_groups"] =
            json!([{"name":"edge","path":"remote","upstreams":[p["local"],p["remote"]]}]);
        let model = |value| serde_json::from_value::<Policy>(value).unwrap();
        let plain = model(p.clone());
        assert_eq!(
            predict_sample(&plain, "a.test", "A", Some("192.0.2.1")).unwrap()["answer_sample"]
                ["decision"],
            "unchecked"
        );
        for invalid in [json!(null), json!("192.0.2.0/24"), json!([false])] {
            p["upstream_groups"][0]["answer_allow_ips"] = invalid;
            assert!(serde_json::from_value::<Policy>(p.clone()).is_err());
        }
        for invalid in [
            json!([]),
            json!(["192.0.2.1/24"]),
            json!(["::ffff:192.0.2.1"]),
            json!(["0.0.0.0/0", "::/0"]),
            json!(["::/129"]),
            json!(vec!["::1"; 65]),
        ] {
            p["upstream_groups"][0]["answer_allow_ips"] = invalid;
            assert!(model(p.clone())
                .compile()
                .unwrap_err()
                .contains("answer_allow_ips"));
        }
        p["upstream_groups"][0]["answer_allow_ips"] = json!(vec!["192.0.2.0/24"; 64]);
        let policy = model(p.clone());
        let cfg = policy.compile().unwrap();
        let plugins = Plugins::load(&cfg, &policy).unwrap();
        let plan = dispatch(&plugins, "q.test", 1).unwrap();
        assert_eq!(plan["lookup"]["answer_allow_check"], true);
        assert!(dispatch(&plugins, "q.cn", 1).unwrap()["lookup"]
            .get("answer_allow_check")
            .is_none());
        for slot in [
            "group_edge_lookup",
            "group_edge_batch0",
            "group_edge_outside",
        ] {
            let mut plugins = Plugins::load(&cfg, &policy).unwrap();
            let original = plugins.tags.remove(slot).unwrap();
            assert!(dispatch(&plugins, "q.test", 1).is_none());
            let mut wrong = original.clone();
            if slot.ends_with("outside") {
                wrong["ips"] = json!([]);
            } else {
                wrong.as_array_mut().unwrap().last_mut().unwrap()["exec"] = json!("accept");
            }
            plugins.tags.insert(slot, &wrong);
            assert!(dispatch(&plugins, "q.test", 1).is_none());
        }
        p["upstream_groups"][0]["concurrent"] = json!(2);
        let single = model(p);
        for (kind, ips, decision, outside) in [
            ("A", "192.0.2.0 192.0.2.255", "eligible", 0),
            ("A", "192.0.2.255 192.0.3.0", "drop", 1),
            ("AAAA", "2001:db8::1", "drop", 1),
        ] {
            let report = predict_sample(&single, "a.test", kind, Some(ips)).unwrap();
            assert_eq!(report["answer_sample"]["decision"], decision);
            assert_eq!(report["answer_sample"]["outside"], outside);
            assert!(!report.to_string().contains(ips));
        }
    }

    #[test]
    fn typed_nodata_requires_matching_guards_in_every_nonfinal_batch() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        let third =
            json!({"transport":"dot","server_name":"third.test","dial_ip":"192.0.2.46","port":853});
        p["upstream_groups"] = json!([{"name":"edge","path":"remote","upstreams":[p["local"],p["remote"],third],
            "retry_empty_address":true,"retry_rcodes":[],"answer_deny_ips":["192.0.2.42"]}]);
        p["default"] = json!("group:edge");
        for bad in [
            json!(null),
            json!(true),
            json!("TXT"),
            json!([]),
            json!(["TXT", "TXT"]),
            json!(["txt"]),
            json!(["A"]),
            json!(["AAAA"]),
            json!(["PTR"]),
            json!(["ANY"]),
            json!([65]),
            json!(["TXT", "65"]),
        ] {
            p["upstream_groups"][0]["retry_nodata_types"] = bad;
            if let Ok(policy) = serde_json::from_value::<Policy>(p.clone()) {
                assert!(policy.compile().is_err());
            }
        }
        p["upstream_groups"][0]["retry_nodata_types"] = json!(["HTTPS", "TXT"]);
        let model: Policy = serde_json::from_value(p.clone()).unwrap();
        let cfg = model.compile().unwrap();
        let mut plugins = Plugins::load(&cfg, &model).unwrap();
        let cases = "x.test HTTPS group:edge nodata_retry=on
            x.test 16 group:edge nodata_retry=on
            x.test A group:edge nodata_retry=on
            x.test MX group:edge nodata_retry=off
            x.cn TXT local nodata_retry=none";
        assert_eq!(checks::check(&model, cases).unwrap()["passed"], 5);
        let mismatch = checks::check(&model, "x.test HTTPS group:edge nodata_retry=off").unwrap();
        assert_eq!(mismatch["failures"][0]["nodata_retry"], "on");
        let key = "group_edge_batch1";
        let mut missing = plugins.tags[key].clone();
        let rule = missing.as_array_mut().unwrap().remove(2);
        assert_eq!(
            rule,
            json!({"matches":["qtype 16 65","rcode 0","!has_wanted_ans"],"exec":"drop_resp"})
        );
        let mut wrong = plugins.tags[key].clone();
        wrong[2]["matches"][0] = json!("qtype 15 65");
        for bad in [&missing, &wrong] {
            plugins.tags.insert(key, bad);
            assert!(dispatch(&plugins, "x.test", 65).is_none());
        }
        for bad in [
            json!(null),
            json!(["TXT", "TXT"]),
            json!(["AAAA"]),
            json!([65]),
        ] {
            assert_eq!(
                retries_nodata(
                    &json!({"retry_empty_address":true,"retry_address_types":["A","AAAA"],"retry_nodata_types":bad}),
                    1
                ),
                None
            );
        }
        let group = &mut p["upstream_groups"][0];
        group["retry_empty_address"] = json!(false);
        group.as_object_mut().unwrap().remove("retry_rcodes");
        group["concurrent"] = json!(3);
        let single: Policy = serde_json::from_value(p).unwrap();
        assert!(single
            .compile()
            .unwrap_err()
            .contains("retry_nodata_types requires a backup batch"));
    }

    #[test]
    fn address_retry_scope_requires_opt_in_and_exact_compiled_guards() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["default"] = json!("group:edge");
        p["upstream_groups"] = json!([{"name":"edge","path":"remote",
            "retry_address_type":"A","retry_rcodes":[],"retry_nodata_types":["HTTPS"],
            "upstreams":[p["local"],p["remote"]]}]);
        for enabled in [false, true] {
            p["upstream_groups"][0]["retry_empty_address"] = json!(enabled);
            for v in [
                Value::Null,
                json!(""),
                json!("a"),
                json!("A AAAA"),
                json!("TXT"),
                json!(28),
                json!(["AAAA"]),
                json!("both"),
            ] {
                p["upstream_groups"][0]["retry_address_type"] = v;
                if let Ok(model) = serde_json::from_value::<Policy>(p.clone()) {
                    assert!(model.compile().is_err());
                }
            }
        }
        p["upstream_groups"][0]["retry_address_type"] = json!("A");
        p["upstream_groups"][0]
            .as_object_mut()
            .unwrap()
            .remove("retry_empty_address");
        let model: Policy = serde_json::from_value(p.clone()).unwrap();
        assert!(model.compile().unwrap_err().contains("retry_address_type"));
        p["upstream_groups"][0]["retry_empty_address"] = json!(false);
        let model: Policy = serde_json::from_value(p.clone()).unwrap();
        assert!(model.compile().is_err());
        p["upstream_groups"][0]["retry_empty_address"] = json!(true);
        for (family, other) in [("A", "28"), ("AAAA", "1")] {
            p["upstream_groups"][0]["retry_address_type"] = json!(family);
            let model: Policy = serde_json::from_value(p.clone()).unwrap();
            let cases = format!(
                "x.test {family} group:edge nodata_retry=on
                x.test {other} group:edge nodata_retry=off
                x.test HTTPS group:edge nodata_retry=on
                x.cn A local nodata_retry=none"
            );
            assert_eq!(checks::check(&model, &cases).unwrap()["passed"], 4);
            let cfg = model.compile().unwrap();
            let mut plugins = Plugins::load(&cfg, &model).unwrap();
            let report = dispatch(&plugins, "x.test", 1).unwrap();
            assert_eq!(report["lookup"]["retry_address_types"], json!([family]));
            let slot = "group_edge_batch0";
            let original = plugins.tags[slot];
            let expected = if family == "A" { "qtype 1" } else { "qtype 28" };
            assert_eq!(
                original[1],
                json!({"matches":[expected,"rcode 0","!has_wanted_ans"],"exec":"drop_resp"})
            );
            let mut wrong = original.clone();
            wrong[1]["matches"][0] = json!("qtype 1 28");
            let mut missing = original.clone();
            missing.as_array_mut().unwrap().remove(1);
            for bad in [&wrong, &missing] {
                plugins.tags.insert(slot, bad);
                assert!(dispatch(&plugins, "x.test", 1).is_none());
            }
        }
        for types in [
            json!(null),
            json!([]),
            json!("A"),
            json!(["AAAA", "AAAA"]),
            json!(["TXT"]),
            json!([1]),
        ] {
            let lookup = json!({"retry_empty_address":true,"retry_address_types":types,"retry_nodata_types":[]});
            assert_eq!(retries_nodata(&lookup, 1), None);
        }
        let conflict = json!({"retry_empty_address":false,"retry_address_types":["A"],"retry_nodata_types":[]});
        assert_eq!(retries_nodata(&conflict, 1), None);
    }

    #[test]
    fn empty_address_controls_are_scoped_and_checked_across_batches() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        let third =
            json!({"transport":"dot","server_name":"third.test","dial_ip":"192.0.2.46","port":853});
        p["upstream_groups"] =
            json!([{"name":"edge","path":"remote","upstreams":[p["local"],p["remote"],third]}]);
        p["default"] = json!("group:edge");
        let original: Policy = serde_json::from_value(p.clone()).unwrap();
        p["upstream_groups"][0]["retry_empty_address"] = json!(false);
        let off: Policy = serde_json::from_value(p.clone()).unwrap();
        assert_eq!(original.compile().unwrap(), off.compile().unwrap());
        for invalid in [json!(null), json!(1), json!("true"), json!([])] {
            p["upstream_groups"][0]["retry_empty_address"] = invalid;
            assert!(serde_json::from_value::<Policy>(p.clone()).is_err());
        }
        p["upstream_groups"][0]["retry_empty_address"] = json!(true);
        let policy: Policy = serde_json::from_value(p.clone()).unwrap();
        let cfg = policy.compile().unwrap();
        let mut plugins = Plugins::load(&cfg, &policy).unwrap();
        let lookup = &dispatch(&plugins, "q.test", 1).unwrap()["lookup"];
        assert_eq!(lookup["retry_empty_address"], true);
        assert_eq!(lookup["retry_rcodes"], json!(["SERVFAIL", "REFUSED"]));
        assert!(dispatch(&plugins, "q.cn", 1).unwrap()["lookup"]
            .get("retry_empty_address")
            .is_none());
        let mut inconsistent = plugins.tags["group_edge_batch1"].clone();
        let guard = inconsistent.as_array_mut().unwrap().pop().unwrap();
        assert_eq!(
            guard,
            json!({"matches":["qtype 1 28","rcode 0","!has_wanted_ans"],"exec":"drop_resp"})
        );
        let mut malformed = inconsistent.clone();
        malformed
            .as_array_mut()
            .unwrap()
            .push(json!({"matches":["rcode 0"],"exec":"drop_resp"}));
        let mut bad_last = plugins.tags["group_edge_batch2_next"].clone();
        bad_last.as_array_mut().unwrap().push(guard);
        let slot = "group_edge_batch1";
        let correct = plugins.tags[slot];
        for wrong in [&inconsistent, &malformed] {
            plugins.tags.insert(slot, wrong);
            assert!(dispatch(&plugins, "q.test", 1).is_none());
        }
        plugins.tags.insert(slot, correct);
        plugins.tags.insert("group_edge_batch2_next", &bad_last);
        assert!(dispatch(&plugins, "q.test", 1).is_none());
        p["upstream_groups"][0]["concurrent"] = json!(3);
        let single: Policy = serde_json::from_value(p).unwrap();
        assert!(single
            .compile()
            .unwrap_err()
            .contains("retry_empty_address requires a backup batch"));
    }

    #[test]
    fn group_cname_guards_and_fallback() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["upstream_groups"] = json!([
            {"name":"edge","path":"direct","upstreams":[p["local"],p["remote"]],"answer_deny_cnames":["Bad.Test"],"answer_deny_ips":["192.0.2.7"],"cache_entries":128},
            {"name":"pair","path":"direct","upstreams":[p["local"],p["remote"]],"concurrent":2,"answer_deny_cnames":["bad.test"]},
            {"name":"plain","path":"remote","upstreams":[p["remote"]]}
        ]);
        p["ordered_rules"] = json!([
            "group:edge domain:edge.test",
            "group:pair domain:pair.test",
            "group:plain domain:plain.test"
        ]);
        p["filter"] =
            json!({"enabled":true,"cname_domains":["ads.test"],"rules":[],"response":"nodata"});
        let policy: Policy = serde_json::from_value(p.clone()).unwrap();
        for (name, decision) in [("edge.test", "next_batch"), ("pair.test", "drop")] {
            let r =
                predict_cnames(&policy, name, "AAAA", "safe.test sub.Bad.test. ads.test").unwrap();
            assert_eq!(r["lookup"]["group_cname_suffixes"], 1);
            assert_eq!(
                r["cname_sample"],
                json!({"count":3,"group_matched":1,"decision":decision})
            );
            assert!(!r.to_string().contains("bad.test"));
        }
        let r = predict_cnames(&policy, "edge.test", "A", "notbad.test ads.test").unwrap();
        assert_eq!(
            r["cname_sample"],
            json!({"count":2,"group_matched":0,"matched":1,"decision":"block"})
        );
        let cases = "edge.test A group:edge group_ips=deny group_cname=deny
            pair.test AAAA group:pair group_cname=deny
            plain.test A group:plain group_cname=off
            localhost A loopback group_cname=none
            other.test A remote group_cname=none";
        assert_eq!(checks::check(&policy, cases).unwrap()["passed"], 5);
        let bad = checks::check(&policy, "edge.test A group:edge group_cname=off").unwrap();
        assert_eq!(bad["failures"][0]["group_cname"], "deny");
        let cfg = policy.compile().unwrap();
        for slot in [
            "group_edge_denied_cnames",
            "group_edge_batch0",
            "group_edge_lookup",
        ] {
            let mut plugins = Plugins::load(&cfg, &policy).unwrap();
            let mut wrong = plugins.tags.remove(slot).unwrap().clone();
            assert!(dispatch(&plugins, "edge.test", 1).is_none());
            if slot.ends_with("cnames") {
                wrong["exps"] = json!(["domain:other.test"]);
            } else {
                wrong.as_array_mut().unwrap().pop();
            }
            plugins.tags.insert(slot, &wrong);
            assert!(dispatch(&plugins, "edge.test", 1).is_none());
        }
        p.as_object_mut().unwrap().remove("filter");
        let policy: Policy = serde_json::from_value(p.clone()).unwrap();
        for (name, target, decision) in [
            ("edge.test", "bad.test", "next_batch"),
            ("edge.test", "notbad.test", "no_match"),
            ("plain.test", "bad.test", "disabled"),
        ] {
            let r = predict_cnames(&policy, name, "A", target).unwrap();
            assert_eq!(r["cname_sample"]["decision"], decision);
        }
        let names: Vec<_> = (0..65).map(|i| format!("n{i}.test")).collect();
        for bad in [
            json!(null),
            json!([]),
            json!("bad.test"),
            json!(["test"]),
            json!(["bad.test."]),
            json!(["*.bad.test"]),
            json!(["Bad.test", "bad.TEST"]),
            json!(names),
        ] {
            p["upstream_groups"][0]["answer_deny_cnames"] = bad;
            assert!(
                serde_json::from_value::<Policy>(p.clone()).map_or(true, |m| m.compile().is_err())
            );
        }
        p["upstream_groups"][0]["answer_deny_cnames"] = json!(names[..64]);
        serde_json::from_value::<Policy>(p)
            .unwrap()
            .compile()
            .unwrap();
    }

    #[test]
    fn cname_samples_check_only_the_selected_forwarded_answer() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["filter"] = json!({"enabled":true,"cname_domains":["ads.test","Ads.TEST"],
            "rules":["||deny.test^","@@||ok.deny.test^"],"response":"nodata"});
        p["ordered_rules"] = json!([
            "gray full:gray.test",
            "fallback full:fallback.test",
            "group:edge full:pair.test"
        ]);
        p["upstream_groups"] =
            json!([{"name":"edge","path":"remote","upstreams":[p["remote"],p["local"]]}]);
        p["resolution"] = json!({"cache_entries":32,"local_ips":["192.0.2.0/24"],"deny_ips":["203.0.113.1"],
            "ddns_domains":["dyn.test"],"ddns_ttl":3,"response_ttl_max":10});
        let policy: Policy = serde_json::from_value(p.clone()).unwrap();
        for (name, route) in [
            ("a.cn", "local"),
            ("ok.deny.test", "remote"),
            ("dyn.test", "remote"),
            ("gray.test", "gray"),
            ("fallback.test", "fallback"),
            ("pair.test", "group"),
        ] {
            let r = predict_cnames(
                &policy,
                name,
                "AAAA",
                "safe.test ADs.test. sub.ads.test end.test",
            )
            .unwrap();
            assert_eq!(r["route"], route);
            assert_eq!(
                r["lookup"]["cname_filter"],
                json!({"suffixes":1,"block_rcode":0})
            );
            assert_eq!(
                r["cname_sample"],
                json!({"count":4,"matched":2,"decision":"block"})
            );
            assert!(!r.to_string().contains("ads.test") && r.get("rcode").is_none());
            assert_eq!(r["filter_exception"], name == "ok.deny.test");
            assert_eq!(r["lookup"]["cache_eligible"], name != "dyn.test");
            assert_eq!(
                r["lookup"]["effective_ttl_max"],
                if name == "dyn.test" { 3 } else { 10 }
            );
        }
        let r = predict_cnames(&policy, "ads.test", "CNAME", "notads.test ads.test.not").unwrap();
        assert_eq!(
            r["cname_sample"],
            json!({"count":2,"matched":0,"decision":"no_match"})
        );
        for q in ["deny.test", "localhost", "x.home.arpa"] {
            let r = predict_cnames(&policy, q, "A", "ads.test").unwrap();
            assert_eq!(
                r["cname_sample"],
                json!({"count":1,"decision":"not_forwarded"})
            );
        }
        let compiled = policy.compile().unwrap();
        let mut plugins = Plugins::load(&compiled, &policy).unwrap();
        let mut wrong = plugins.tags["remote_route"].clone();
        wrong[2]["exec"] = json!("accept");
        plugins.tags.insert("remote_route", &wrong);
        assert!(dispatch(&plugins, "q.test", 1).is_none());
        plugins.tags.remove("cname_targets");
        assert!(dispatch(&plugins, "q.cn", 1).is_none());
        p["filter"]["enabled"] = false.into();
        let off: Policy = serde_json::from_value(p).unwrap();
        assert_eq!(
            predict_cnames(&off, "q.test", "A", "ads.test").unwrap()["cname_sample"],
            json!({"count":1,"decision":"disabled"})
        );
    }

    #[test]
    fn cname_sample_and_suffix_limits_are_strict() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        let policy: Policy = serde_json::from_value(p.clone()).unwrap();
        let sample = |text: &str| predict_cnames(&policy, "q.test", "A", text);
        let exact = format!("{:4096}", "a.test ".repeat(16));
        assert_eq!(sample(&exact).unwrap()["cname_sample"]["count"], 16);
        assert_eq!(sample(&(exact + " ")), Err(INVALID_CNAME));
        assert_eq!(sample(&"a.test ".repeat(17)), Err(INVALID_CNAME));
        for bad in [
            "",
            " \t",
            "invalid..name",
            "host.test..",
            "*.test",
            "ads.test <img>",
            "192.0.2.1",
        ] {
            assert_eq!(sample(bad), Err(INVALID_CNAME));
        }
        for bad in [
            "",
            "test",
            "ad.test.",
            "*.ad.test",
            "ad.test\nnext.test",
            "@@||ok.test^",
            "192.0.2.1",
        ] {
            p["filter"] = json!({"enabled":false,"rules":[],"cname_domains":["valid.test",bad]});
            let model: Policy = serde_json::from_value(p.clone()).unwrap();
            assert_eq!(
                model.compile().unwrap_err(),
                "filter.cname_domains[1]: invalid CNAME suffix"
            );
        }
        p["filter"] = json!({"enabled":true,"rules":[],"cname_domains":[]});
        let model: Policy = serde_json::from_value(p).unwrap();
        assert_eq!(model.compile().unwrap(), policy.compile().unwrap());
    }

    #[test]
    fn answer_sample_mixed_lists_and_compiled_priority() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        p["ordered_rules"] = json!([
            "local full:keep.gray.example",
            "gray domain:gray.example",
            "fallback domain:trial.test"
        ]);
        p["records"]["redirects"] = json!(["alias.test cdn.gray.example"]);
        let test = |p: &Value, name, kind, ips| {
            let model = serde_json::from_value(p.clone()).unwrap();
            let mut report = predict_sample(&model, name, kind, Some(ips)).unwrap();
            let sample = report
                .as_object_mut()
                .unwrap()
                .remove("answer_sample")
                .unwrap();
            assert_eq!(report, predict(&model, name, kind).unwrap());
            assert!(!sample.to_string().contains(name));
            sample
        };
        let mix = "192.0.2.1 198.51.100.1";
        assert_eq!(
            test(&p, "alias.test", "A", mix),
            json!({"count":2,"require":"all","local":1,
            "denied":0,"prefer_remote":0,"decision":"remote_backup"})
        );
        assert_eq!(
            test(&p, "keep.gray.example", "A", mix),
            json!({"count":2,"denied":0,"decision":"eligible"})
        );
        assert_eq!(
            test(&p, "a.trial.test", "1", mix),
            json!({"count":2,"require":"any","local":1,
            "denied":0,"prefer_remote":0,"decision":"eligible"})
        );
        for (ips, outcome) in [
            ("192.0.2.0 192.0.2.127", "eligible"),
            ("192.0.2.128", "remote_backup"),
            ("192.0.2.40", "remote_backup"),
            ("198.51.100.1", "remote_backup"),
        ] {
            assert_eq!(test(&p, "a.trial.test", "A", ips)["decision"], outcome);
        }
        let hit = test(&p, "a.trial.test", "A", "192.0.2.40\n192.0.2.255");
        assert_eq!(
            hit,
            json!({"count":2,"require":"any","local":2,"denied":1,"prefer_remote":1,"decision":"remote_backup"})
        );
        p["resolution"]["fallback_require_all"] = json!(true);
        assert_eq!(
            test(&p, "a.trial.test", "A", mix)["decision"],
            "remote_backup"
        );
        let v6 = "2001:db8:0:ffff:ffff:ffff:ffff:ffff";
        assert_eq!(test(&p, "a.trial.test", "28", v6)["decision"], "eligible");
        assert_eq!(
            test(&p, "a.trial.test", "AAAA", "2001:db8:1::")["decision"],
            "remote_backup"
        );
        assert_eq!(
            test(&p, "gray.example", "AAAA", "2001:db8:ffff::1")["denied"],
            1
        );
        assert_eq!(
            test(&p, "other.test", "AAAA", "2001:db8:ffff::1")["decision"],
            "drop"
        );
        for name in ["localhost", "nas.home.arpa", "private.home.arpa"] {
            assert_eq!(test(&p, name, "A", mix)["decision"], "not_forwarded");
        }
        p["resolution"]["suppress_upstream_aaaa"] = json!(true);
        assert_eq!(
            test(&p, "gray.example", "AAAA", v6)["decision"],
            "not_forwarded"
        );
    }

    #[test]
    fn missing_or_inconsistent_group_retry_steps_are_unknown() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["default"] = json!("group:edge");
        let third =
            json!({"transport":"dot","server_name":"third.test","dial_ip":"192.0.2.81","port":853});
        p["upstream_groups"] =
            json!([{"name":"edge","path":"remote","upstreams":[p["local"],p["remote"],third]}]);
        let policy: Policy = serde_json::from_value(p).unwrap();
        let compiled = policy.compile().unwrap();
        let mut plugins = Plugins::load(&compiled, &policy).unwrap();
        assert!(lookup(&plugins, "group_edge", "q.test", 1).is_some());
        plugins.tags.remove("group_edge_batch1");
        assert!(lookup(&plugins, "group_edge", "q.test", 1).is_none());
        let different =
            json!([{"exec":"$group_edge_batch1_tls"},{"matches":["rcode 3"],"exec":"drop_resp"}]);
        plugins.tags.insert("group_edge_batch1", &different);
        assert!(lookup(&plugins, "group_edge", "q.test", 1).is_none());
    }

    #[test]
    fn answer_sample_groups_distinguish_retry_drop_and_no_filter() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["default"] = json!("group:media");
        p["upstream_groups"] =
            json!([{"name":"media","path":"remote","upstreams":[p["local"],p["remote"]]}]);
        let test = |p: &Value| {
            let model = serde_json::from_value(p.clone()).unwrap();
            predict_sample(&model, "cdn.test", "A", Some("192.0.2.1 192.0.2.2")).unwrap()
                ["answer_sample"]
                .clone()
        };
        assert_eq!(test(&p), json!({"count":2,"decision":"unchecked"}));
        p["resolution"] = json!({"deny_ips":["192.0.2.1","192.0.2.0/31","::/0"]});
        assert_eq!(
            test(&p),
            json!({"count":2,"denied":1,"decision":"next_batch"})
        );
        p["upstream_groups"][0]["concurrent"] = json!(2);
        assert_eq!(test(&p), json!({"count":2,"denied":1,"decision":"drop"}));
        p["resolution"]["deny_ips"] = json!(["0.0.0.0/0"]);
        assert_eq!(test(&p)["denied"], 2);
    }

    #[test]
    fn answer_sample_rejects_invalid_inputs_and_missing_evidence() {
        let full = "192.0.2.1 ".repeat(32);
        assert_eq!(answer_ips(&full, 1).unwrap().len(), 32);
        assert!(answer_ips(&(full + "192.0.2.2"), 1).is_err());
        let exact = format!("{:2048}", "2001:db8::1");
        assert!(answer_ips(&exact, 28).is_ok());
        assert!(answer_ips(&(exact + " "), 28).is_err());
        for (text, kind) in [
            ("", 1),
            (" \t\n", 28),
            ("192.0.2.1/32", 1),
            ("192.0.2.1 2001:db8::2", 1),
            ("::ffff:192.0.2.1", 28),
            ("192.0.2.1", 28),
            ("::1", 16),
            ("<img>", 1),
        ] {
            assert_eq!(answer_ips(text, kind), Err(INVALID_ANSWER));
        }
        let policy: Policy =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        let config = policy.compile().unwrap();
        let plugins = Plugins::load(&config, &policy).unwrap();
        let report = dispatch(&plugins, "gray.example", 1).unwrap();
        let ips = answer_ips("192.0.2.1", 1).unwrap();
        for tag in ["outside_local", "unsafe_ips", "prefer_remote"] {
            let bad = json!({"ips":["192.0.2.1/32",null]});
            let mut broken = Plugins::load(&config, &policy).unwrap();
            broken.tags.insert(tag, &bad);
            assert!(assess_answer(&broken, &report, &ips, 0).is_none());
            broken.tags.remove(tag);
            assert!(assess_answer(&broken, &report, &ips, 0).is_none());
        }
    }

    fn example(name: &str, kind: &str) -> Value {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        input["query_log"] = json!(true);
        input["filter"] = json!({"enabled":true,"rules":[
            "||ads.test^","@@||allowed.ads.test^","exact.test","||office.example^"]});
        input["records"]["redirects"] = json!([
            "files.home.arpa nas.home.arpa",
            "one.test ads.test",
            "two.test news.cn",
            "exact.test news.cn"
        ]);
        predict(&serde_json::from_value(input).unwrap(), name, kind).unwrap()
    }

    #[test]
    fn ptr_source_requires_intact_compiled_records_and_dispatch() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["records"] =
            json!({"local_rr":["hidden.test 60 A 192.0.2.7"],"ptr_from_local_rr":true});
        let model: Policy = serde_json::from_value(input.clone()).unwrap();
        let cfg = model.compile().unwrap();
        let q = "7.2.0.192.in-addr.arpa";
        for rules in [
            json!([]),
            json!(["7.2.0.192.in-addr.arpa. 0 IN PTR hidden.test."]),
            json!(["7.2.0.192.in-addr.arpa. 60 IN PTR changed.test."]),
            Value::Null,
        ] {
            let wrong = json!({"rules":rules});
            let mut p = Plugins::load(&cfg, &model).unwrap();
            p.tags.insert("static_ptr", &wrong);
            assert!(dispatch(&p, q, 12).is_none());
        }
        let mut p = Plugins::load(&cfg, &model).unwrap();
        p.tags.remove("static_ptr");
        assert!(dispatch(&p, q, 12).is_none());
        let mut p = Plugins::load(&cfg, &model).unwrap();
        let refused = json!([{"matches":["qtype 12"],"exec":"reject 5"}]);
        p.tags.insert("dispatch", &refused);
        assert!(dispatch(&p, q, 12).is_none());
        input["records"]["ptr"] = json!(["192.0.2.7 hidden.test"]);
        let manual: Policy = serde_json::from_value(input).unwrap();
        assert_eq!(cfg, manual.compile().unwrap());
        assert_eq!(
            predict(&model, q, "PTR").unwrap()["ptr"]["source"],
            "local_rr"
        );
        assert_eq!(
            predict(&manual, q, "PTR").unwrap()["ptr"]["source"],
            "manual"
        );
    }

    #[test]
    fn derived_reverse_names_stop_locally() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["records"] = json!({"hosts":["nas.home.arpa 192.0.2.5"],"ptr_from_hosts":true});
        let policy = serde_json::from_value(input).unwrap();
        for (name, route) in [
            ("5.2.0.192.in-addr.arpa", "static_ptr"),
            ("6.2.0.192.in-addr.arpa", "refused"),
        ] {
            let result = predict(&policy, name, "PTR").unwrap();
            assert_eq!(result["route"], route);
            assert!(result.get("lookup").is_none());
            assert!(!result.to_string().contains("nas.home.arpa"));
        }
    }

    #[test]
    fn ordered_replies_require_the_compiled_action() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["ordered_rules"] = json!(["nodata qtype:A domain:test"]);
        let policy: Policy = serde_json::from_value(input).unwrap();
        let cfg = policy.compile().unwrap();
        let plugins = Plugins::load(&cfg, &policy).unwrap();
        for broken in [
            "reject 5",
            "reject 3",
            "goto remote_route",
            "goto loopback_route",
        ] {
            let mut chain = (*plugins.tags["dispatch"]).clone();
            let step = chain
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|s| s["matches"][0] == "qname $priority_1")
                .unwrap();
            step["exec"] = json!(broken);
            let mut changed = Plugins::load(&cfg, &policy).unwrap();
            changed.tags.insert("dispatch", &chain);
            assert!(dispatch(&changed, "video.test", 1).is_none());
        }
    }

    #[test]
    fn typed_routes_reject_missing_or_changed_compiled_constraints() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["ordered_rules"] = json!(["local qtype:A domain:test"]);
        let policy: Policy = serde_json::from_value(input).unwrap();
        for broken in [
            json!(["qname $priority_1"]),
            json!(["qname $priority_1", "qtype 28"]),
            json!(["qname $priority_1", "qtype 1 28"]),
            json!(["qname domain:test"]),
        ] {
            let mut cfg = policy.compile().unwrap();
            let dispatch_plugin = cfg["plugins"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|p| p["tag"] == "dispatch")
                .unwrap();
            let rule = dispatch_plugin["args"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|s| s["matches"][0] == "qname $priority_1")
                .unwrap();
            rule["matches"] = broken;
            let plugins = Plugins::load(&cfg, &policy).unwrap();
            assert!(dispatch(&plugins, "video.test", 28).is_none());
        }
    }

    #[test]
    fn dispatch_order_and_alias_filtering() {
        for (query, kind, route) in [
            ("5.2.0.192.in-addr.arpa.", "PTR", "static_ptr"),
            ("6.2.0.192.in-addr.arpa", "12", "refused"),
            ("test.localhost", "A", "loopback"),
            ("files.home.arpa", "TXT", "static"),
            ("printer.office.example", "A", "blocked"),
            ("other.office.example", "A", "refused"),
            ("EXACT.test", "A", "blocked"),
            ("x.exact.test", "A", "remote"),
            ("two.test", "AAAA", "local"),
        ] {
            assert_eq!(example(query, kind)["route"], route, "{query}");
        }
        let blocked = example("one.test", "A");
        assert_eq!(blocked["redirected"], true);
        assert_eq!(blocked["rcode"], 3);
        assert!(blocked.get("lookup").is_none());
        assert_eq!(example("exact.test", "A")["redirected"], false);
        let allowed = example("allowed.ads.test", "A");
        assert_eq!(allowed["filter_exception"], true);
        assert_eq!(allowed["reason"], "default");
    }

    #[test]
    fn suffix_response_ttl_requires_consistent_compiled_sets_and_guards() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["resolution"] =
            json!({"response_ttl_limits":["one.test 1","two.test 2"],"cache_entries":128});
        let policy: Policy = serde_json::from_value(input).unwrap();
        for tag in [
            "response_ttl_1",
            "response_ttl_2",
            "remote_route",
            "remote_lookup",
        ] {
            let mut cfg = policy.compile().unwrap();
            let args = &mut cfg["plugins"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|v| v["tag"] == tag)
                .unwrap()["args"];
            match tag {
                "remote_route" => {
                    args.as_array_mut().unwrap().last_mut().unwrap()["exec"] = json!("ttl 0-3")
                }
                "remote_lookup" => args[0]["matches"] = json!(["!qname $response_ttl_1"]),
                _ => args["exps"] = json!(["domain:other.test"]),
            }
            if let Ok(plugins) = Plugins::load(&cfg, &policy) {
                assert!(
                    lookup(&plugins, "remote", "unmatched.test", 1).is_none(),
                    "{tag}"
                );
            }
        }
    }

    #[test]
    fn ddns_limits_require_complete_sets_and_caps() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        input["resolution"] =
            json!({"ddns_limits":["one.test 1","two.test 2"],"cache_entries":128});
        let policy: Policy = serde_json::from_value(input).unwrap();
        let cfg = policy.compile().unwrap();
        let mut plugins = Plugins::load(&cfg, &policy).unwrap();
        let mut early = (*plugins.tags["remote_route"]).clone();
        early[1] = json!({"exec":"accept"});
        plugins.tags.insert("remote_route", &early);
        assert!(lookup(&plugins, "remote", "one.test", 1).is_none());
        for tag in [
            "dynamic_names",
            "dynamic_ttl_1",
            "dynamic_ttl_2",
            "remote_route",
            "remote_lookup",
        ] {
            let mut cfg = policy.compile().unwrap();
            let args = &mut cfg["plugins"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|v| v["tag"] == tag)
                .unwrap()["args"];
            match tag {
                "remote_route" => {
                    args.as_array_mut().unwrap().last_mut().unwrap()["exec"] = json!("ttl 0-3")
                }
                "remote_lookup" => args[0]["matches"] = json!([]),
                _ => args["exps"] = json!(["domain:other.test"]),
            }
            if let Ok(plugins) = Plugins::load(&cfg, &policy) {
                assert!(lookup(&plugins, "remote", "one.test", 1).is_none(), "{tag}");
            }
        }
    }

    #[test]
    fn broken_cache_and_ttl_steps_do_not_become_disabled() {
        let policy: Policy =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        let config = policy.compile().unwrap();
        for missing in [
            "dynamic_names",
            "remote_route",
            "remote_lookup",
            "remote_cache",
        ] {
            let mut plugins = Plugins::load(&config, &policy).unwrap();
            assert!(plugins.tags.remove(missing).is_some());
            assert!(
                lookup(&plugins, "remote", "dyn.example", 1).is_none(),
                "{missing}"
            );
        }
        for broken in [
            json!([]),
            json!([{"exec":"$remote_lookup"},{"exec":"ttl 0-0","matches":["qname $dynamic_names"]}]),
            json!([{"exec":"$remote_lookup"},{"exec":"ttl 0-60"}]),
        ] {
            let mut plugins = Plugins::load(&config, &policy).unwrap();
            plugins.tags.insert("remote_route", &broken);
            assert!(lookup(&plugins, "remote", "dyn.example", 1).is_none());
        }
    }

    #[test]
    fn conditional_paths_and_cache() {
        let gray = example("cdn.GRAY.Example.", "aaaa");
        assert_eq!(
            gray["lookup"]["upstreams"],
            json!([
                {"route":"local","transport":"doh","path":"direct","when":"cache_miss"},
                {"route":"remote","transport":"dot","path":"socks5","when":"local_answer_rejected"}
            ])
        );
        let other = example("gray.example", "TXT");
        assert_eq!(other["lookup"]["upstreams"][0]["route"], "remote");
        assert_eq!(other["lookup"]["upstreams"].as_array().unwrap().len(), 1);
        let dynamic = example("x.dyn.example", "A");
        assert_eq!(dynamic["lookup"]["cache_eligible"], false);
        assert_eq!(dynamic["lookup"]["ddns_ttl"], 20);
        for secret in ["example", "198.51", "127.0.0.1", "7890", "resolver"] {
            assert!(!dynamic.to_string().contains(secret));
        }
    }

    #[test]
    fn direct_override_and_invalid_inputs() {
        let mut policy: Policy =
            serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        policy.remote_path = crate::policy::RemotePath::Direct;
        let r = predict(&policy, "foo.remote.example", "A").unwrap();
        assert_eq!(r["reason"], "suffix");
        assert_eq!(r["lookup"]["upstreams"][0]["path"], "direct");
        assert_eq!(r["lookup"]["cache_eligible"], false);
        for (name, kind) in [
            ("bad..name", "A"),
            ("test", "0"),
            ("test", "65536"),
            ("test", "BAD"),
        ] {
            assert!(predict(&policy, name, kind).is_err());
        }
    }
}
