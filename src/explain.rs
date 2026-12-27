//! Predict the path of one IN query using only our own compiled dispatch.
//! Neither the caller nor a MosDNS configuration can supply arbitrary actions.
use crate::policy::{valid_name, Policy};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[path = "route_checks.rs"]
pub mod checks;

struct Plugins<'a> {
    ordered: &'a [String],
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
        Ok(Self {
            tags,
            regex,
            ordered: &policy.ordered_rules,
        })
    }
}

fn qtype(text: &str) -> Option<u16> {
    match text.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "CNAME" => Some(5),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "HTTPS" => Some(65),
        s if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok().filter(|n| *n > 0),
        _ => None,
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
    if let Some(tag) = expr.strip_prefix('$') {
        for pattern in p.tags.get(tag)?["exps"].as_array()? {
            if matcher(p, name, pattern.as_str()?)? {
                return Some(true);
            }
        }
    } else {
        for pattern in expr.split_ascii_whitespace() {
            if matcher(p, name, pattern)? {
                return Some(true);
            }
        }
    }
    Some(false)
}

fn upstream(p: &Plugins, route: &str, when: &str) -> Option<Value> {
    let key = format!("{route}_tls");
    let call = p.tags.get(key.as_str())?;
    let wire = p.tags.get(format!("{key}_wire").as_str());
    let servers = wire.unwrap_or(call)["upstreams"].as_array()?;
    let describe = |server: &Value| -> Option<Value> {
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
        Some(json!({"transport":transport,"path":path}))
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
    cache_enabled: bool,
    ddns_enabled: bool,
    ttl: Option<u32>,
}

fn cache_plan(p: &Plugins, route: &str, name: &str) -> Option<CachePlan> {
    let ddns_enabled = p.tags.contains_key("dynamic_names");
    let dynamic = ddns_enabled && matches_name(p, name, "$dynamic_names")?;
    let outer = p.tags.get(format!("{route}_route").as_str())?.as_array()?;
    let mut ttl_rules = outer
        .iter()
        .filter(|step| step["exec"].as_str().is_some_and(|s| s.starts_with("ttl ")));
    let ttl_rule = ttl_rules.next();
    if ttl_rules.next().is_some() {
        return None;
    }
    let ttl = match (ddns_enabled, ttl_rule) {
        (false, None) => None,
        (true, Some(step)) if step["matches"] == json!(["qname $dynamic_names"]) => {
            let seconds = step["exec"]
                .as_str()?
                .strip_prefix("ttl 0-")?
                .parse::<u32>()
                .ok()?;
            if !(1..=3600).contains(&seconds) {
                return None;
            }
            dynamic.then_some(seconds)
        }
        _ => return None,
    };
    // A missing or inconsistent cache call is not evidence of an intentional bypass.
    let lookup_tag = format!("{route}_lookup");
    let first_step = match p.tags.get(lookup_tag.as_str()) {
        Some(inner) if outer.first()?["exec"] == format!("${lookup_tag}") => {
            inner.as_array()?.first()?
        }
        None if !ddns_enabled => outer.first()?,
        _ => return None,
    };
    let cache_tag = format!("{route}_cache");
    let cache_enabled = match p.tags.get(cache_tag.as_str()) {
        Some(args) => {
            if !(1..=1_000_000).contains(&args["size"].as_u64()?)
                || first_step["exec"] != format!("${cache_tag}")
                || (ddns_enabled && first_step["matches"] != json!(["!qname $dynamic_names"]))
                || (!ddns_enabled && first_step.get("matches").is_some())
            {
                return None;
            }
            true
        }
        None => {
            let forward = match route {
                "fallback" => "$standby".to_string(),
                "gray" => "$local_tls".to_string(),
                _ => format!("${route}_tls"),
            };
            if first_step["exec"] != forward {
                return None;
            }
            false
        }
    };
    Some(CachePlan {
        cache_enabled,
        ddns_enabled,
        ttl,
    })
}

fn lookup(p: &Plugins, route: &str, name: &str, kind: u16) -> Option<Value> {
    let CachePlan {
        cache_enabled,
        ddns_enabled,
        ttl,
    } = cache_plan(p, route, name)?;
    let dynamic = ttl.is_some();
    let cache = !dynamic && cache_enabled;
    let first = if cache { "cache_miss" } else { "lookup" };
    let steps = match route {
        "fallback" => vec![
            upstream(p, "local", first)?,
            upstream(
                p,
                "remote",
                if p.tags.get("standby")?["always_standby"].as_bool()? {
                    "always_standby"
                } else {
                    "primary_failed_or_threshold"
                },
            )?,
        ],
        "gray" if matches!(kind, 1 | 28) => vec![
            upstream(p, "local", first)?,
            upstream(p, "remote", "local_answer_rejected")?,
        ],
        "gray" => vec![upstream(p, "remote", first)?],
        "remote" | "local" => vec![upstream(p, route, first)?],
        r if r.starts_with("group_") => {
            let mut batches = Vec::new();
            while p
                .tags
                .contains_key(format!("{r}_batch{}_tls", batches.len()).as_str())
            {
                let i = batches.len();
                let mut step = upstream(
                    p,
                    &format!("{r}_batch{i}"),
                    if i == 0 {
                        first
                    } else {
                        "primary_failed_or_threshold"
                    },
                )?;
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
        info["cache_log"] = json!(if dynamic { "bypass" } else { "lookup" });
    }
    if let Some(group) = route.strip_prefix("group_") {
        info["group"] = json!(group);
        if let Some(ms) = p
            .tags
            .get(format!("{route}_tls").as_str())?
            .get("threshold")
        {
            info["threshold_ms"] = ms.clone();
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
    let mut hit = |number: usize, ty: &str| {
        hits += 1;
        if matches.len() < LIMIT {
            matches.push(json!({"rule":number,"kind":ty}));
        }
    };
    for step in p.tags.get("dispatch")?.as_array()? {
        let Some(test) = step["matches"][0].as_str() else {
            continue;
        };
        if test == "qtype 65" {
            line += 1;
            if kind == 65 {
                hit(line, "qtype");
            }
        } else if let Some(tag) = test.strip_prefix("qname $priority_") {
            if tag.parse::<usize>().ok()? != line + 1 {
                return None;
            }
            for expr in p.tags.get(format!("priority_{tag}").as_str())?["exps"].as_array()? {
                line += 1;
                let pattern = expr.as_str()?;
                let ty = pattern.split_once(':')?.0;
                if matcher(p, name, pattern)? {
                    // Report the user's expression type, not its generated matcher.
                    let original = p.ordered.get(line - 1)?.split_once(' ')?.1;
                    hit(
                        line,
                        if original.starts_with("wildcard:") {
                            "wildcard"
                        } else {
                            ty
                        },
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
    let mut name = query;
    let mut ptr = false;
    let mut exception = false;
    'step: for step in p.tags.get("dispatch")?.as_array()? {
        if let Some(conditions) = step.get("matches") {
            for condition in conditions.as_array()? {
                let cond = condition.as_str()?;
                let matched = match cond {
                    "qtype 12" => kind == 12,
                    "qtype 28" => kind == 28,
                    "qtype 65" => kind == 65,
                    "has_resp" => ptr,
                    _ => {
                        let positive = cond.strip_prefix('!').unwrap_or(cond);
                        let hit = matches_name(p, name, positive.strip_prefix("qname ")?)?;
                        // The deny predicate must have matched before this exception.
                        exception |= hit && cond == "!qname $allow";
                        hit != cond.starts_with('!')
                    }
                };
                if !matched {
                    continue 'step;
                }
            }
        }
        let mut report = json!({"mode":"offline","qtype":kind,"redirected":name != query,
            "filter_exception":exception});
        let action = step["exec"].as_str()?;
        let (route, reason) = match action {
            "query_summary kbox_query" => continue,
            "$static_ptr" => {
                let owner = format!("{name}. ");
                let rules = p.tags.get("static_ptr")?["rules"].as_array()?;
                ptr = rules
                    .iter()
                    .any(|rr| rr.as_str().is_some_and(|s| s.starts_with(&owner)));
                continue;
            }
            "accept" if ptr => ("static_ptr", "ptr"),
            "reject 0" if kind == 28 => {
                report["rcode"] = json!(0);
                ("empty", "suppress_upstream_aaaa")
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
            "goto static_route" => ("static", "hosts"),
            "goto wildcard_route" => ("static", "wildcard_hosts"),
            "goto blocked" => {
                let reject = p.tags.get("blocked")?.as_array()?.last()?;
                report["rcode"] = match reject["exec"].as_str()? {
                    "reject 3" => json!(3),
                    "reject 5" => json!(5),
                    _ => return None,
                };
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
                let reason = if step["matches"][0]
                    .as_str()
                    .is_some_and(|s| s.starts_with("qname $priority_"))
                {
                    "ordered"
                } else if step.get("matches").is_some() {
                    "suffix"
                } else {
                    "default"
                };
                (route, reason)
            }
        };
        report["route"] = json!(if route.starts_with("group_") {
            "group"
        } else {
            route
        });
        if matches!(reason, "ordered" | "qtype" | "suffix" | "default") {
            ordered_trace(p, name, kind, &mut report)?;
        }
        report["reason"] = json!(reason);
        return Some(report);
    }
    None
}

fn parse_query(query: &str, kind: &str) -> Result<(String, u16), &'static str> {
    let query = query
        .strip_suffix('.')
        .unwrap_or(query)
        .to_ascii_lowercase();
    if !valid_name(&query) {
        return Err("invalid query name");
    }
    let kind = qtype(kind).ok_or("expected A, AAAA, CNAME, PTR, MX, TXT, HTTPS or 1..65535")?;
    Ok((query, kind))
}

pub fn predict(policy: &Policy, query: &str, kind: &str) -> Result<Value, &'static str> {
    let (query, kind) = parse_query(query, kind)?;
    let compiled = policy.compile().map_err(|_| "invalid policy, run check")?;
    dispatch(&Plugins::load(&compiled, policy)?, &query, kind).ok_or("unsupported compiled policy")
}

#[cfg(test)]
mod tests {
    use super::*;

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
