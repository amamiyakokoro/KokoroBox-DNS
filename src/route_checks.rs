//! Bounded, offline expectations for a single compiled policy.
use super::{dispatch_collect, parse_query, Plugins};
use crate::policy::{group_name, Policy};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const MAX: usize = 16384;
pub const LIMIT: &str = "expected 1..32 route cases within 16384 bytes";

pub fn check(policy: &Policy, text: &str) -> Result<Value, String> {
    evaluate(policy, text, Version::Single)
}

// The same physical line always identifies the same query in both policies.
// Route, rule position and allowed upstream paths can differ by version.
#[derive(Clone, Copy)]
pub enum Version {
    Single,
    Rollback,
    Candidate,
}

#[derive(Debug, PartialEq)]
pub(super) struct Upstream {
    via: &'static str,
    transport: String,
    pub(super) standby: &'static str,
    threshold: String,
}

fn valid_cap(value: &str, max: u32) -> bool {
    matches!(value, "off" | "none")
        || value.strip_suffix('s').is_some_and(|s| {
            s.parse::<u32>()
                .is_ok_and(|n| (1..=max).contains(&n) && n.to_string() == s)
        })
}

// Only forwarding routes have a lookup. An explicit null TTL means that no
// DDNS cap applies. Missing evidence and contradictory flags are errors.
fn cache_settings(lookup: &Value) -> Option<(&'static str, String, String, String)> {
    let enabled = lookup["cache_enabled"].as_bool()?;
    let size = lookup["cache_entries"].as_u64()?;
    if size > 1_000_000 || enabled != (size > 0) {
        return None;
    }
    let eligible = lookup["cache_eligible"].as_bool()?;
    let ddns = lookup["ddns_enabled"].as_bool()?;
    let ttl = lookup.get("ddns_ttl")?;
    let cap = match (ddns, ttl.is_null()) {
        (false, true) => "off".into(),
        (true, true) => "unmatched".into(),
        (true, false) => {
            let n = ttl.as_u64().filter(|n| (1..=3600).contains(n))?;
            format!("{n}s")
        }
        _ => return None,
    };
    let group_hit = match (lookup.get("group"), lookup.get("group_cache_type")) {
        (None, None) => false,
        (Some(Value::String(name)), Some(Value::String(mode))) if group_name(name) => {
            match mode.as_str() {
                "off" => false,
                "matched" if enabled => true,
                "unmatched" if enabled => false,
                _ => return None,
            }
        }
        _ => return None,
    };
    let mut bypass = group_hit || !ttl.is_null();
    for key in [
        "cache_bypass_high_type",
        "cache_bypass_match",
        "cache_bypass_type_match",
        "cache_bypass_rule_match",
    ] {
        if let Some(value) = lookup.get(key) {
            if !enabled {
                return None;
            }
            bypass |= value.as_bool()?;
        }
    }
    let cache = match (enabled, eligible, !bypass) {
        (false, false, _) => "off",
        (true, true, true) => "eligible",
        (true, false, false) => "bypass",
        _ => return None,
    };
    for (field, actual, applies) in [
        ("group_cache_ttl_max", "cache_ttl_max", eligible),
        ("group_response_ttl_max", "response_ttl_max", true),
    ] {
        if let Some(value) = lookup.get(field) {
            let limit = value.as_u64().filter(|n| (1..=86_400).contains(n))?;
            if lookup["group"].as_str()?.is_empty()
                || (field == "group_cache_ttl_max" && !enabled)
                || (applies && lookup[actual].as_u64()? > limit)
            {
                return None;
            }
        }
    }
    let storage = match lookup.get("cache_ttl_max")? {
        Value::Null => "off".into(),
        value if eligible => {
            let max = value.as_u64().filter(|n| (1..=86_400).contains(n))?;
            format!("{max}s")
        }
        _ => return None,
    };
    let effective = match (
        lookup.get("response_ttl_max"),
        lookup.get("effective_ttl_max"),
    ) {
        (None, None) => ttl.as_u64(),
        (Some(max), Some(actual)) => {
            let max = max.as_u64().filter(|v| (1..=86_400).contains(v))?;
            let expected = max.min(ttl.as_u64().unwrap_or(max));
            if actual.as_u64()? != expected {
                return None;
            }
            Some(expected)
        }
        _ => return None,
    };
    Some((
        cache,
        cap,
        effective.map_or_else(|| "off".into(), |v| format!("{v}s")),
        storage,
    ))
}

fn transport_name(value: &str) -> Option<&str> {
    matches!(value, "doh" | "doh3" | "dot" | "doq").then_some(value)
}

// Normalize expectations as an exact set. Repeated configured nodes are fine,
// repeated terms in a case usually indicate a typo.
fn transport_set(value: &str) -> Option<String> {
    if value == "none" {
        return Some(value.into());
    }
    let mut names = BTreeSet::new();
    for term in value.split('+') {
        if !names.insert(transport_name(term)?) {
            return None;
        }
    }
    Some(names.into_iter().collect::<Vec<_>>().join("+"))
}

// Classify every possible miss path, including conditional fallback and all
// parallel servers. Missing evidence on a forwarding route is never "none".
pub(super) fn upstream_path(report: &Value, kind: u16) -> Option<Upstream> {
    let route = report["route"].as_str()?;
    let expected_steps = match route {
        "static" | "static_ptr" | "loopback" | "empty" | "blocked" | "refused" | "nxdomain" => {
            return report.get("lookup").is_none().then(|| Upstream {
                via: "none",
                transport: "none".into(),
                standby: "none",
                threshold: "none".into(),
            });
        }
        "fallback" => Some(2),
        "gray" if matches!(kind, 1 | 28) => Some(2),
        "local" | "remote" | "gray" => Some(1),
        "group" => None,
        _ => return None,
    };
    let steps = report["lookup"]["upstreams"].as_array()?;
    if expected_steps.is_some_and(|n| n != steps.len()) {
        return None;
    }
    let timer = match route {
        "fallback" => Some(&report["lookup"]["fallback"]),
        "group" if steps.len() > 1 => Some(&report["lookup"]),
        _ => None,
    };
    let (standby, threshold) = if let Some(timer) = timer {
        let eager = timer["always_standby"].as_bool()?;
        let ms = timer["threshold_ms"]
            .as_u64()
            .filter(|ms| (1..=5000).contains(ms))?;
        let trigger = if eager {
            "always_standby"
        } else {
            "primary_failed_or_threshold"
        };
        if steps.iter().skip(1).any(|step| step["when"] != trigger) {
            return None;
        }
        (if eager { "always" } else { "ondemand" }, format!("{ms}ms"))
    } else {
        ("none", "none".into())
    };
    let mut transports = BTreeSet::new();
    let mut direct = false;
    let mut proxy = false;
    for step in steps {
        let nodes = match step.get("parallel") {
            None => std::slice::from_ref(step),
            Some(list) if step.get("path").is_none() && step.get("transport").is_none() => {
                let nodes = list.as_array()?;
                nodes.first()?;
                nodes.as_slice()
            }
            _ => return None,
        };
        for node in nodes {
            if node.get("parallel").is_some() {
                return None;
            }
            let transport = transport_name(node["transport"].as_str()?)?;
            transports.insert(transport);
            match node["path"].as_str()? {
                "direct" => direct = true,
                "socks5" if matches!(transport, "dot" | "doh") => proxy = true,
                _ => return None,
            }
        }
    }
    let via = match (direct, proxy) {
        (true, true) => "mixed",
        (true, false) => "direct",
        (false, true) => "socks5",
        (false, false) => return None,
    };
    Some(Upstream {
        via,
        standby,
        threshold,
        transport: transports.into_iter().collect::<Vec<_>>().join("+"),
    })
}

pub fn evaluate(policy: &Policy, text: &str, version: Version) -> Result<Value, String> {
    if text.len() > MAX {
        return Err(LIMIT.into());
    }
    let compiled = policy.compile().map_err(|_| "invalid policy, run check")?;
    let plugins = Plugins::load(&compiled, policy)?;
    let mut total = 0usize;
    let mut failures = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = index + 1;
        let input = raw.trim();
        if input.is_empty() || input.starts_with('#') {
            continue;
        }
        total += 1;
        if total > 32 {
            return Err(LIMIT.into());
        }
        let invalid = || format!("invalid route case at line: {line}");
        let (before, after) = match (version, input.split_once("=>")) {
            (Version::Rollback, Some((left, _))) => (left, None),
            (Version::Candidate, Some((left, right))) => (left, Some(right)),
            _ => (input, None),
        };
        let mut fields = before.split_ascii_whitespace().peekable();
        let name = fields.next().ok_or_else(invalid)?;
        let kind = fields.next().ok_or_else(invalid)?;
        if let Some(right) = after {
            fields = right.split_ascii_whitespace().peekable();
        }
        let expected = fields.next().ok_or_else(invalid)?;
        if !matches!(
            expected,
            "local"
                | "remote"
                | "gray"
                | "fallback"
                | "static"
                | "static_ptr"
                | "loopback"
                | "empty"
                | "blocked"
                | "refused"
                | "nxdomain"
        ) && !expected.strip_prefix("group:").is_some_and(group_name)
        {
            return Err(invalid());
        }
        // Omission ignores position, '-' explicitly requires no ordered rule.
        let wanted = match fields.next_if(|s| !s.contains('=')) {
            None => None,
            Some("-") => Some(Value::Null),
            Some(n) if n.bytes().all(|b| b.is_ascii_digit()) => Some(json!(n
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(invalid)?)),
            _ => return Err(invalid()),
        };
        let mut via = None;
        let mut group_path = None;
        let mut group_ips = None;
        let mut group_cname = None;
        let mut local_rr = None;
        let mut local_count = None;
        let mut ptr_source = None;
        let mut ptr_ttl = None;
        let mut ptr_target = None;
        let mut binding = None;
        let mut soa = None;
        let mut soa_serial = None;
        let mut ns = None;
        let mut mx = None;
        let mut caa = None;
        let mut srv = None;
        let mut nodata_retry = None;
        let mut standby = None;
        let mut threshold = None;
        let mut transport = None;
        let mut cache = None;
        let mut group_cache_type = None;
        let mut cache_rule = None;
        let mut cache_source = None;
        let mut entries = None;
        let mut ddns = None;
        let mut suffix_ttl = None;
        let mut cache_suffix_ttl = None;
        let mut ttl = None;
        let mut cache_ttl = None;
        for field in fields {
            match field.split_once('=') {
                Some(("group_cache_type", v @ ("matched" | "unmatched" | "off" | "none")))
                    if group_cache_type.is_none() =>
                {
                    group_cache_type = Some(v)
                }
                Some(("cache_rule", v @ ("matched" | "unmatched" | "off" | "none")))
                    if cache_rule.is_none() =>
                {
                    cache_rule = Some(v)
                }
                Some(("soa", v))
                    if soa.is_none() && soa_serial.is_none() && expected == "static" =>
                {
                    soa = Some(
                        crate::records::soa_data(&v.replace(':', " "), false)
                            .ok_or_else(invalid)?
                            .row,
                    );
                }
                Some(("soa_serial", v))
                    if soa.is_none() && soa_serial.is_none() && expected == "static" =>
                {
                    soa_serial = Some(crate::records::soa_number(v).ok_or_else(invalid)?);
                }
                Some(("ns", v)) if ns.is_none() && expected == "static" => {
                    let mut rows = BTreeSet::new();
                    for target in v.split(',') {
                        let row = crate::records::ns_data(target).ok_or_else(invalid)?;
                        if rows.len() >= 4 || !rows.insert(row) {
                            return Err(invalid());
                        }
                    }
                    ns = Some(rows);
                }
                Some(("mx", v)) if mx.is_none() && expected == "static" => {
                    let mut rows = BTreeSet::new();
                    if v == "null" {
                        rows.insert(crate::records::NULL_MX.to_owned());
                    } else {
                        for token in v.split(',') {
                            let row = crate::records::mx_data(&token.replace(':', " "), false)
                                .map_err(|_| invalid())?;
                            if rows.len() >= 4
                                || row == crate::records::NULL_MX
                                || !rows.insert(row)
                            {
                                return Err(invalid());
                            }
                        }
                    }
                    mx = Some(rows);
                }
                Some(("caa", v)) if caa.is_none() && expected == "static" => {
                    let mut rows = BTreeSet::new();
                    for token in v.split(',') {
                        let row = crate::records::caa_data(&token.replace(':', " "), false)
                            .ok_or_else(invalid)?;
                        if rows.len() >= 4
                            || !crate::records::caa_compatible(&rows, &row)
                            || !rows.insert(row)
                        {
                            return Err(invalid());
                        }
                    }
                    caa = Some(rows);
                }
                Some(("binding", v @ ("owner" | "target" | "mixed" | "none")))
                    if binding.is_none() =>
                {
                    binding = Some(v)
                }
                Some(("srv", v @ ("targets" | "unavailable" | "none"))) if srv.is_none() => {
                    srv = Some(v)
                }
                Some(("local_count", v @ ("0" | "1" | "2" | "3" | "4" | "none")))
                    if local_count.is_none() =>
                {
                    local_count = Some(v)
                }
                Some(("ptr_source", v @ ("manual" | "hosts" | "local_rr" | "none")))
                    if ptr_source.is_none() =>
                {
                    ptr_source = Some(v)
                }
                Some(("ptr_target", v)) if ptr_target.is_none() && expected == "static_ptr" => {
                    ptr_target = Some(
                        crate::records::hostname(v.strip_suffix('.').unwrap_or(v))
                            .map_err(|_| invalid())?,
                    );
                }
                Some(("ptr_ttl", v))
                    if ptr_ttl.is_none() && (v == "0s" || (v != "off" && valid_cap(v, 86400))) =>
                {
                    ptr_ttl = Some(v)
                }
                Some(("local_rr", v))
                    if local_rr.is_none()
                        && (matches!(v, "none" | "nodata" | "0s")
                            || (v != "off" && valid_cap(v, 86400))) =>
                {
                    local_rr = Some(v)
                }
                Some(("via", v @ ("direct" | "socks5" | "mixed" | "none"))) if via.is_none() => {
                    via = Some(v)
                }
                Some(("group_cname", v @ ("deny" | "off" | "none"))) if group_cname.is_none() => {
                    group_cname = Some(v)
                }
                Some(("group_ips", v @ ("allow" | "deny" | "both" | "off" | "none")))
                    if group_ips.is_none() =>
                {
                    group_ips = Some(v)
                }
                Some(("group_path", v @ ("direct" | "remote" | "require_socks5" | "none")))
                    if group_path.is_none() =>
                {
                    group_path = Some(v)
                }
                Some(("nodata_retry", v @ ("on" | "off" | "none"))) if nodata_retry.is_none() => {
                    nodata_retry = Some(v)
                }
                Some(("standby", v @ ("always" | "ondemand" | "none"))) if standby.is_none() => {
                    standby = Some(v)
                }
                Some(("threshold", v))
                    if threshold.is_none()
                        && (v == "none"
                            || v.strip_suffix("ms").is_some_and(|s| {
                                s.parse::<u16>()
                                    .is_ok_and(|n| (1..=5000).contains(&n) && n.to_string() == s)
                            })) =>
                {
                    threshold = Some(v)
                }
                Some(("transport", value)) if transport.is_none() => {
                    transport = Some(transport_set(value).ok_or_else(invalid)?);
                }
                Some(("cache", v @ ("eligible" | "bypass" | "off" | "none")))
                    if cache.is_none() =>
                {
                    cache = Some(v)
                }
                Some(("cache_source", v @ ("route" | "group" | "resolution" | "none")))
                    if cache_source.is_none() =>
                {
                    cache_source = Some(v)
                }
                Some(("entries", v))
                    if entries.is_none()
                        && (v == "none"
                            || v.parse::<u32>()
                                .is_ok_and(|n| n <= 1_000_000 && n.to_string() == v)) =>
                {
                    entries = Some(v)
                }
                Some(("cache_suffix_ttl", v))
                    if cache_suffix_ttl.is_none() && (v == "unmatched" || valid_cap(v, 86400)) =>
                {
                    cache_suffix_ttl = Some(v)
                }
                Some(("suffix_ttl", v))
                    if suffix_ttl.is_none() && (v == "unmatched" || valid_cap(v, 86400)) =>
                {
                    suffix_ttl = Some(v)
                }
                Some(("ddns", v)) if ddns.is_none() && (v == "unmatched" || valid_cap(v, 3600)) => {
                    ddns = Some(v)
                }
                Some(("cache_ttl", v)) if cache_ttl.is_none() && valid_cap(v, 86_400) => {
                    cache_ttl = Some(v)
                }
                Some(("ttl", v)) if ttl.is_none() && valid_cap(v, 86_400) => ttl = Some(v),
                _ => return Err(invalid()),
            }
        }
        let (name, kind) = parse_query(name, kind).map_err(|_| invalid())?;
        if ptr_target.is_some() && kind != 12 {
            return Err(invalid());
        }
        if ((soa.is_some() || soa_serial.is_some()) && kind != 6)
            || (ns.is_some() && kind != 2)
            || (caa.is_some() && kind != 257)
            || (mx.is_some() && kind != 15)
        {
            return Err(invalid());
        }
        let mut exact_rows = BTreeSet::new();
        let result = dispatch_collect(&plugins, &name, kind, &mut exact_rows)
            .ok_or("unsupported compiled policy")?;
        let wrong_soa =
            soa.is_some_and(|wanted| exact_rows.len() != 1 || !exact_rows.contains(&wanted));
        let wrong_serial = soa_serial.is_some_and(|wanted| {
            result
                .get("local_rr")
                .and_then(|rr| rr.get("soa"))
                .and_then(|data| data.get("serial"))
                .and_then(Value::as_u64)
                != Some(u64::from(wanted))
        });
        let wrong_ns = ns.is_some_and(|wanted| wanted != exact_rows);
        let wrong_caa = caa.is_some_and(|wanted| wanted != exact_rows);
        let wrong_mx = mx.is_some_and(|wanted| wanted != exact_rows);
        let actual = if result["route"] == "group" {
            format!(
                "group:{}",
                result["lookup"]["group"]
                    .as_str()
                    .ok_or("unsupported compiled policy")?
            )
        } else {
            result["route"]
                .as_str()
                .ok_or("unsupported compiled policy")?
                .to_owned()
        };
        let path = upstream_path(&result, kind).ok_or("unsupported compiled policy")?;
        let mode = match (
            result["route"].as_str(),
            result["lookup"]["group_path"].as_str(),
            path.via,
        ) {
            (Some("group"), Some("require_socks5"), "socks5") => "require_socks5",
            (Some("group"), Some("direct"), "direct") => "direct",
            (Some("group"), Some("remote"), "direct" | "socks5") => "remote",
            (Some("group"), _, _) => return Err("unsupported compiled policy".into()),
            _ => "none",
        };
        let nodata = if mode != "none" && path.standby != "none" {
            match super::retries_nodata(&result["lookup"], kind) {
                Some(true) => "on",
                Some(false) => "off",
                None => return Err("unsupported compiled policy".into()),
            }
        } else {
            "none"
        };
        let cname = match (mode, result["lookup"].get("group_cname_suffixes")) {
            ("none", None) => "none",
            ("none", _) => return Err("unsupported compiled policy".into()),
            (_, None) => "off",
            (_, Some(n)) if n.as_u64().is_some_and(|v| (1..=64).contains(&v)) => "deny",
            _ => return Err("unsupported compiled policy".into()),
        };
        let scope = match (
            mode,
            result["lookup"].get("answer_allow_check"),
            result["lookup"].get("answer_deny_check"),
        ) {
            ("none", None, None) => "none",
            ("none", _, _) => return Err("unsupported compiled policy".into()),
            (_, None, None) => "off",
            (_, Some(Value::Bool(true)), None) => "allow",
            (_, None, Some(Value::Bool(true))) => "deny",
            (_, Some(Value::Bool(true)), Some(Value::Bool(true))) => "both",
            _ => return Err("unsupported compiled policy".into()),
        };
        let (cache_mode, ddns_cap, effective_cap, storage) = if path.via == "none" {
            ("none", "none".into(), "none".into(), "none".into())
        } else {
            let lookup = &result["lookup"];
            let high = kind > u8::MAX.into() && lookup["cache_enabled"] == true;
            if lookup.get("cache_bypass_high_type") != high.then_some(&Value::Bool(true)) {
                return Err("unsupported compiled policy".into());
            }
            cache_settings(lookup).ok_or("unsupported compiled policy")?
        };
        let group_type = if mode == "none" {
            "none"
        } else {
            result["lookup"]["group_cache_type"]
                .as_str()
                .ok_or("unsupported compiled policy")?
        };
        let suffix_setting = |enabled: bool, field: &str, effective: &str| match (
            path.via,
            enabled,
            result["lookup"].get(field),
        ) {
            ("none", _, None) => Ok("none".to_owned()),
            ("none", _, _) => Err("unsupported compiled policy"),
            (_, false, None) => Ok("off".to_owned()),
            (_, true, Some(Value::Null)) => Ok("unmatched".to_owned()),
            (_, true, Some(v))
                if v.as_u64().is_some_and(|n| {
                    (1..=86400).contains(&n)
                        && result["lookup"][effective]
                            .as_u64()
                            .is_some_and(|max| (1..=n).contains(&max))
                }) =>
            {
                Ok(format!("{v}s"))
            }
            _ => Err("unsupported compiled policy"),
        };
        let suffix_cap = suffix_setting(
            !plugins.response.steps.is_empty(),
            "suffix_ttl_max",
            "response_ttl_max",
        )?;
        let cache_suffix_cap = suffix_setting(
            cache_mode == "eligible" && !plugins.storage.steps.is_empty(),
            "cache_suffix_ttl_max",
            "cache_ttl_max",
        )?;
        let scoped = match (cache_mode, result["lookup"].get("cache_bypass_rule_match")) {
            ("none", None) => "none",
            ("off", None) => "off",
            (_, None) if plugins.scoped.steps.is_empty() => "off",
            ("bypass", Some(Value::Bool(true))) => "matched",
            ("eligible" | "bypass", Some(Value::Bool(false))) => "unmatched",
            _ => return Err("unsupported compiled policy".into()),
        };
        let origin = match (
            cache_mode,
            result["route"].as_str(),
            result["lookup"].get("cache_source"),
        ) {
            ("none", _, None) => "none",
            ("none", _, _) => return Err("unsupported compiled policy".into()),
            (_, _, Some(v)) if v == "resolution" => "resolution",
            (_, Some("group"), Some(v)) if v == "group" => "group",
            (_, Some("local" | "remote" | "gray" | "fallback"), Some(v)) if v == "route" => "route",
            _ => return Err("unsupported compiled policy".into()),
        };
        let size = if path.via == "none" {
            "none".to_owned()
        } else {
            result["lookup"]["cache_entries"].to_string()
        };
        let (source, seconds) = match result.get("ptr") {
            None if actual != "static_ptr" => ("none", "none".to_string()),
            Some(ptr) if actual == "static_ptr" && kind == 12 => {
                match (ptr["source"].as_str(), ptr["ttl"].as_u64()) {
                    (Some("hosts"), Some(60)) => ("hosts", "60s".to_string()),
                    (Some(s @ ("local_rr" | "manual")), Some(n @ 0..=86400)) => {
                        (s, format!("{n}s"))
                    }
                    _ => return Err("unsupported compiled policy".into()),
                }
            }
            _ => return Err("unsupported compiled policy".into()),
        };
        let (local, count) = match result.get("local_rr") {
            None if result["reason"] != "local_rr" => ("none".to_string(), "none".to_string()),
            Some(rr) if actual == "static" && result["reason"] == "local_rr" => {
                match (rr["count"].as_u64(), rr.get("ttl")) {
                    (Some(0), Some(Value::Null)) => ("nodata".into(), "0".into()),
                    (Some(n @ 1..=4), Some(ttl)) => {
                        let seconds = ttl
                            .as_u64()
                            .filter(|v| *v <= 86400)
                            .ok_or("unsupported compiled policy")?;
                        (format!("{seconds}s"), n.to_string())
                    }
                    _ => return Err("unsupported compiled policy".into()),
                }
            }
            _ => return Err("unsupported compiled policy".into()),
        };
        let binding_mode = match (kind, local.as_str(), result["local_rr"].get("binding")) {
            (_, "none" | "nodata", None) => "none",
            (64 | 65, _, Some(state)) => match state.as_str() {
                Some(mode @ ("owner" | "target")) => mode,
                Some("mixed") if result["local_rr"]["count"].as_u64().is_some_and(|n| n > 1) => {
                    "mixed"
                }
                _ => return Err("unsupported compiled policy".into()),
            },
            (64 | 65, _, None) | (_, _, Some(_)) => {
                return Err("unsupported compiled policy".into())
            }
            _ => "none",
        };
        let srv_mode = match (kind, local.as_str(), result["local_rr"].get("srv")) {
            (_, "none" | "nodata", None) => "none",
            (33, _, Some(state)) => match state.as_str() {
                Some("targets") => "targets",
                Some("unavailable") if result["local_rr"]["count"] == 1 => "unavailable",
                _ => return Err("unsupported compiled policy".into()),
            },
            (33, _, None) | (_, _, Some(_)) => return Err("unsupported compiled policy".into()),
            _ => "none",
        };
        // Compare the verified compiled target privately. A missing record
        // is a mismatch, never a successful match against an empty string.
        let wrong_target = if let Some(wanted) = ptr_target {
            let index = plugins
                .ptrs
                .get()
                .and_then(Option::as_ref)
                .ok_or("unsupported compiled policy")?;
            actual != "static_ptr" || !index.get(&name).is_some_and(|rr| rr.target == wanted)
        } else {
            false
        };
        if actual != expected
            || wrong_target
            || wrong_soa
            || wrong_serial
            || wrong_ns
            || wrong_mx
            || wrong_caa
            || binding.is_some_and(|v| v != binding_mode)
            || srv.is_some_and(|v| v != srv_mode)
            || local_rr.is_some_and(|v| v != local)
            || local_count.is_some_and(|v| v != count)
            || ptr_source.is_some_and(|v| v != source)
            || ptr_ttl.is_some_and(|v| v != seconds)
            || wanted.is_some_and(|n| n != result["rule"])
            || via.is_some_and(|v| v != path.via)
            || group_cname.is_some_and(|v| v != cname)
            || group_ips.is_some_and(|v| v != scope)
            || group_path.is_some_and(|v| v != mode)
            || nodata_retry.is_some_and(|v| v != nodata)
            || standby.is_some_and(|v| v != path.standby)
            || threshold.is_some_and(|v| v != path.threshold)
            || cache_source.is_some_and(|v| v != origin)
            || entries.is_some_and(|v| v != size)
            || cache.is_some_and(|v| v != cache_mode)
            || group_cache_type.is_some_and(|v| v != group_type)
            || cache_rule.is_some_and(|v| v != scoped)
            || ddns.is_some_and(|v| v != ddns_cap)
            || cache_suffix_ttl.is_some_and(|v| v != cache_suffix_cap)
            || suffix_ttl.is_some_and(|v| v != suffix_cap)
            || cache_ttl.is_some_and(|v| v != storage)
            || ttl.is_some_and(|v| v != effective_cap)
            || transport.as_ref().is_some_and(|v| *v != path.transport)
        {
            let mut failure = json!({"line":line, "route":actual, "rule":result["rule"], "reason":result["reason"]});
            if let Some(v) = via {
                failure["via"] = json!(path.via);
                failure["expected_via"] = json!(v);
            }
            if let Some(v) = group_cache_type {
                failure["group_cache_type"] = json!(group_type);
                failure["expected_group_cache_type"] = json!(v);
            }
            if let Some(v) = cache_rule {
                failure["cache_rule"] = json!(scoped);
                failure["expected_cache_rule"] = json!(v);
            }
            if let Some(v) = binding {
                failure["binding"] = json!(binding_mode);
                failure["expected_binding"] = json!(v);
            }
            if let Some(v) = srv {
                failure["srv"] = json!(srv_mode);
                failure["expected_srv"] = json!(v);
            }
            if wrong_soa {
                failure["soa_mismatch"] = json!(true);
            }
            if wrong_serial {
                failure["soa_serial_mismatch"] = json!(true);
            }
            if wrong_ns {
                failure["ns_mismatch"] = json!(true);
            }
            if wrong_mx {
                failure["mx_mismatch"] = json!(true);
            }
            if wrong_caa {
                failure["caa_mismatch"] = json!(true);
            }
            if wrong_target {
                failure["ptr_target_mismatch"] = json!(true);
            }
            if let Some(v) = ptr_source {
                failure["ptr_source"] = json!(source);
                failure["expected_ptr_source"] = json!(v);
            }
            if let Some(v) = ptr_ttl {
                failure["ptr_ttl"] = json!(seconds);
                failure["expected_ptr_ttl"] = json!(v);
            }
            if let Some(v) = local_count {
                failure["local_count"] = json!(count);
                failure["expected_local_count"] = json!(v);
            }
            if let Some(v) = local_rr {
                failure["local_rr"] = json!(local);
                failure["expected_local_rr"] = json!(v);
            }
            if let Some(v) = group_cname {
                failure["group_cname"] = json!(cname);
                failure["expected_group_cname"] = json!(v);
            }
            if let Some(v) = group_ips {
                failure["group_ips"] = json!(scope);
                failure["expected_group_ips"] = json!(v);
            }
            if let Some(v) = group_path {
                failure["group_path"] = json!(mode);
                failure["expected_group_path"] = json!(v);
            }
            if let Some(v) = nodata_retry {
                failure["nodata_retry"] = json!(nodata);
                failure["expected_nodata_retry"] = json!(v);
            }
            if let Some(v) = standby {
                failure["standby"] = json!(path.standby);
                failure["expected_standby"] = json!(v);
            }
            if let Some(v) = threshold {
                failure["threshold"] = json!(path.threshold);
                failure["expected_threshold"] = json!(v);
            }
            if let Some(v) = transport {
                failure["expected_transport"] = json!(v);
                failure["transport"] = json!(path.transport);
            }
            if let Some(v) = cache_source {
                failure["expected_cache_source"] = json!(v);
                failure["cache_source"] = json!(origin);
            }
            if let Some(v) = entries {
                failure["expected_entries"] = json!(v);
                failure["entries"] = json!(size);
            }
            if let Some(v) = cache {
                failure["expected_cache"] = json!(v);
                failure["cache"] = json!(cache_mode);
            }
            if let Some(v) = cache_suffix_ttl {
                failure["expected_cache_suffix_ttl"] = json!(v);
                failure["cache_suffix_ttl"] = json!(cache_suffix_cap);
            }
            if let Some(v) = suffix_ttl {
                failure["expected_suffix_ttl"] = json!(v);
                failure["suffix_ttl"] = json!(suffix_cap);
            }
            if let Some(v) = ddns {
                failure["expected_ddns"] = json!(v);
                failure["ddns"] = json!(ddns_cap);
            }
            if let Some(v) = cache_ttl {
                failure["expected_cache_ttl"] = json!(v);
                failure["cache_ttl"] = json!(storage);
            }
            if let Some(v) = ttl {
                failure["expected_ttl"] = json!(v);
                failure["ttl"] = json!(effective_cap);
            }
            failures.push(failure);
        }
    }
    if total == 0 {
        return Err(LIMIT.into());
    }
    Ok(json!({"mode":"offline","total":total,"passed":total-failures.len(),"failures":failures}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explain::dispatch;

    #[test]
    fn unknown_or_partial_forwarding_data_never_passes_as_direct_or_none() {
        for steps in [
            json!(null),
            json!([]),
            json!([{}]),
            json!([{"parallel":[]}]),
            json!([{"path":"direct"},{"path":null}]),
            json!([{"parallel":[{"path":"socks5","transport":"dot"},{"path":"unknown","transport":"doh"}]}]),
            json!([{"path":"direct","parallel":[{"path":"socks5"}]}]),
        ] {
            assert_eq!(
                upstream_path(&json!({"route":"remote","lookup":{"upstreams":steps}}), 1),
                None
            );
        }
        assert_eq!(upstream_path(&json!({"route":"remote"}), 1), None);
        assert_eq!(upstream_path(&json!({"route":"unknown"}), 1), None);
        assert_eq!(
            upstream_path(&json!({"route":"blocked","lookup":null}), 1),
            None
        );
    }

    #[test]
    fn missing_conditional_step_is_not_a_single_known_path() {
        for route in ["gray", "fallback"] {
            let partial =
                json!({"route":route,"lookup":{"upstreams":[{"path":"direct","transport":"doh"}]}});
            assert_eq!(upstream_path(&partial, 1), None);
            assert_eq!(upstream_path(&partial, 28), None);
        }
    }

    #[test]
    fn missing_or_inconsistent_cache_evidence_is_not_off() {
        let valid = json!({"cache_enabled":true,"cache_entries":128,"cache_eligible":false,"ddns_enabled":true,"ddns_ttl":20,"cache_ttl_max":null});
        assert_eq!(
            cache_settings(&valid),
            Some(("bypass", "20s".into(), "20s".into(), "off".into()))
        );
        let mut listed = valid.clone();
        listed["ddns_ttl"] = Value::Null;
        listed["cache_bypass_match"] = json!(true);
        assert_eq!(cache_settings(&listed).unwrap().0, "bypass");
        for value in [json!(false), json!("true"), json!(null), json!(1)] {
            listed["cache_bypass_match"] = value;
            assert!(cache_settings(&listed).is_none());
        }
        for key in [
            "cache_enabled",
            "cache_entries",
            "cache_eligible",
            "cache_ttl_max",
            "ddns_enabled",
            "ddns_ttl",
        ] {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(cache_settings(&missing).is_none());
        }
        for bad in [
            json!(null),
            json!(0),
            json!("64"),
            json!(-1),
            json!(1_000_001),
        ] {
            let mut invalid = valid.clone();
            invalid["cache_entries"] = bad;
            assert!(cache_settings(&invalid).is_none());
        }
        for ttl in [
            json!(null),
            json!(0),
            json!(3601),
            json!(false),
            json!("20"),
        ] {
            let mut invalid = valid.clone();
            invalid["ddns_ttl"] = ttl;
            assert!(cache_settings(&invalid).is_none());
        }
        for field in ["cache_eligible", "ddns_enabled"] {
            let mut invalid = valid.clone();
            invalid[field] = json!(field == "cache_eligible");
            assert!(cache_settings(&invalid).is_none());
        }
    }

    #[test]
    fn response_ttl_uses_the_tighter_matching_cap() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        let policy = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(check(&policy, "dyn.example A remote ttl=20s\nother.test A remote ttl=off\nlocalhost A loopback ttl=none").unwrap()["passed"], 3);
        for max in [1, 20, 86400] {
            input["resolution"]["response_ttl_max"] = json!(max);
            let policy = serde_json::from_value(input.clone()).unwrap();
            let cases = format!("dyn.example A remote ddns=20s ttl={}s\nother.test AAAA remote ttl={max}s\nnas.home.arpa A static ttl=none", max.min(20));
            assert_eq!(check(&policy, &cases).unwrap()["passed"], 3);
            let wrong = check(&policy, "dyn.example A remote ttl=off").unwrap();
            assert_eq!(wrong["failures"][0]["ttl"], format!("{}s", max.min(20)));
        }
        for v in [
            "0s",
            "86401s",
            "5",
            "01s",
            "1ms",
            "unmatched",
            "off ttl=none",
        ] {
            assert!(check(&policy, &format!("other.test A remote ttl={v}")).is_err());
        }
        let mut evidence = json!({"cache_enabled":true,"cache_entries":128,"cache_eligible":false,"ddns_enabled":true,"ddns_ttl":20,"cache_ttl_max":null,"response_ttl_max":10});
        assert!(cache_settings(&evidence).is_none());
        evidence["effective_ttl_max"] = json!(20);
        assert!(cache_settings(&evidence).is_none());
    }

    #[test]
    fn ddns_limits_and_cache_eligibility_are_independent() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        for (capacity, active, dynamic) in [
            (0, "off", "off"),
            (1, "eligible", "bypass"),
            (1_000_000, "eligible", "bypass"),
        ] {
            for ttl in [1, 3600] {
                input["resolution"]["cache_entries"] = json!(capacity);
                input["resolution"]["ddns_ttl"] = json!(ttl);
                let policy = serde_json::from_value(input.clone()).unwrap();
                let cases = format!(
                    "dyn.example A remote cache={dynamic} ddns={ttl}s\n\
                    sub.DYN.example. AAAA remote ddns={ttl}s cache={dynamic}\n\
                    notdyn.example A remote cache={active} ddns=unmatched\n\
                    gray.example AAAA gray via=mixed cache={active} ddns=unmatched"
                );
                assert_eq!(check(&policy, &cases).unwrap()["passed"], 4);
                let wrong = check(&policy, "dyn.example A remote cache=none ddns=2s").unwrap();
                let row = &wrong["failures"][0];
                assert_eq!(row["cache"], dynamic);
                assert_eq!(row["ddns"], format!("{ttl}s"));
                assert!(!wrong.to_string().contains("dyn.example"));
            }
        }
        for invalid in [0, 3601] {
            input["resolution"]["ddns_ttl"] = json!(invalid);
            let policy = serde_json::from_value(input.clone()).unwrap();
            assert!(check(&policy, "dyn.example A remote ddns=off").is_err());
        }
    }

    #[test]
    fn standby_modes_thresholds_and_change_cases_require_consistent_evidence() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        p["upstream_groups"] = json!([
            {"name":"media","path":"remote","upstreams":[p["local"],p["remote"]],"threshold_ms":1},
            {"name":"pair","path":"direct","upstreams":[p["local"],p["remote"]],"concurrent":2}]);
        p["ordered_rules"] = json!([
            "group:media domain:media.test",
            "group:pair domain:pair.test",
            "fallback domain:fb.test"
        ]);
        let cases = "media.test A group:media standby=ondemand threshold=1ms via=socks5
            pair.test AAAA group:pair standby=none threshold=none
            fb.test A fallback standby=always threshold=500ms
            gray.example A gray standby=none threshold=none
            localhost A loopback standby=none threshold=none";
        let change="media.test A group:media standby=ondemand threshold=1ms => group:media standby=always threshold=5000ms";
        let old = serde_json::from_value(p.clone()).unwrap();
        assert_eq!(check(&old, cases).unwrap()["passed"], 5);
        assert_eq!(
            evaluate(&old, change, Version::Rollback).unwrap()["passed"],
            1
        );
        p["upstream_groups"][0]["always_standby"] = json!(true);
        p["upstream_groups"][0]["threshold_ms"] = json!(5000);
        let new = serde_json::from_value(p).unwrap();
        assert_eq!(
            evaluate(&new, change, Version::Candidate).unwrap()["passed"],
            1
        );
        let failures = check(&new, cases).unwrap()["failures"].clone();
        assert_eq!(failures[0]["standby"], "always");
        assert_eq!(failures[0]["threshold"], "5000ms");
        let cfg = new.compile().unwrap();
        let plugins = Plugins::load(&cfg, &new).unwrap();
        let mut report = dispatch(&plugins, "media.test", 1).unwrap();
        for bad in [Value::Null, json!(0), json!("true"), json!(false)] {
            report["lookup"]["always_standby"] = bad;
            assert!(upstream_path(&report, 1).is_none());
        }
        report["lookup"]["always_standby"] = json!(true);
        for bad in [Value::Null, json!(0), json!(5001), json!("10")] {
            report["lookup"]["threshold_ms"] = bad;
            assert!(upstream_path(&report, 1).is_none());
        }
    }

    #[test]
    fn group_path_distinguishes_required_from_inherited_proxy() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["upstream_groups"] = json!([
            {"name":"strict","path":"require_socks5","upstreams":[p["remote"]]},
            {"name":"follow","path":"remote","upstreams":[p["local"]]},
            {"name":"fixed","path":"direct","upstreams":[p["local"]]}]);
        p["ordered_rules"] = json!([
            "local full:keep.edge.test",
            "group:strict domain:edge.test",
            "group:follow domain:follow.test",
            "group:fixed domain:fixed.test"
        ]);
        let model = serde_json::from_value(p.clone()).unwrap();
        let cases = "keep.edge.test A local 1 via=direct group_path=none
            edge.test AAAA group:strict 2 group_path=require_socks5 via=socks5
            follow.test A group:follow group_path=remote via=socks5
            fixed.test A group:fixed group_path=direct via=direct
            localhost A loopback group_path=none via=none";
        assert_eq!(check(&model, cases).unwrap()["passed"], 5);
        let bad = check(
            &model,
            "follow.test A group:follow group_path=require_socks5 via=socks5",
        )
        .unwrap();
        assert_eq!(bad["failures"][0]["group_path"], "remote");
        assert_eq!(bad["failures"][0]["expected_group_path"], "require_socks5");
        for field in [
            "group_path=unknown",
            "group_path=socks5",
            "group_path=direct group_path=remote",
        ] {
            assert!(check(&model, &format!("edge.test A group:strict {field}")).is_err());
        }
        p["remote_path"] = json!("direct");
        let invalid = serde_json::from_value(p.clone()).unwrap();
        assert!(check(&invalid, "localhost A loopback").is_err());
        p["upstream_groups"][0]["path"] = json!("remote");
        let legacy = serde_json::from_value(p).unwrap();
        assert_eq!(
            check(
                &legacy,
                "edge.test A group:strict group_path=remote via=direct"
            )
            .unwrap()["passed"],
            1
        );
    }

    #[test]
    fn scoped_bypass_uses_both_conditions_and_the_selected_cache() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["records"] =
            json!({"redirects":["alias.test x.Edge.test"],"hosts":["fixed.edge.test 192.0.2.4"]});
        p["resolution"] = json!({"cache_entries":128,"cache_ttl_max":7,"cache_bypass_rules":[
            "TXT Edge.Test","AAAA x.edge.test","TXT _acme-challenge.verify.test","SRV _sip._tcp.zone.test"],
            "ddns_domains":["dyn.test"],"ddns_ttl":5,"cache_bypass_types":["MX"],
            "gray_domains":["gray.edge.test"],"local_ips":["192.0.2.0/24"]});
        p["upstream_groups"] = json!([
            {"name":"off","path":"direct","cache_entries":0,"upstreams":[p["local"]]},
            {"name":"edge","path":"remote","upstreams":[p["remote"]]}]);
        p["ordered_rules"] = json!([
            "group:off full:off.edge.test",
            "group:edge full:group.edge.test",
            "fallback full:backup.edge.test",
            "local full:x.edge.test"
        ]);
        let policy = serde_json::from_value(p).unwrap();
        let cases = "alias.test TXT local cache=bypass cache_rule=matched cache_ttl=off
            edge.test TXT remote cache=bypass cache_rule=matched
            edge.test AAAA remote cache=eligible cache_rule=unmatched cache_ttl=7s
            x.edge.test AAAA local cache=bypass cache_rule=matched
            notedge.test TXT remote cache=eligible cache_rule=unmatched
            x.dyn.test TXT remote cache=bypass cache_rule=unmatched ddns=5s
            edge.test MX remote cache=bypass cache_rule=unmatched
            fixed.edge.test TXT static cache=none cache_rule=none
            off.edge.test TXT group:off cache=off cache_rule=off
            group.edge.test TXT group:edge cache=bypass cache_rule=matched
            gray.edge.test TXT gray cache=bypass cache_rule=matched
            backup.edge.test TXT fallback cache=bypass cache_rule=matched
            _ACME-challenge.verify.test. TXT remote cache=bypass cache_rule=matched
            _sip._tcp.zone.test SRV remote cache=bypass cache_rule=matched";
        let report = check(&policy, cases).unwrap();
        assert_eq!(report["passed"], 14, "{report}");
        let failed = check(&policy, "off.edge.test TXT group:off cache_rule=matched").unwrap();
        assert_eq!(failed["failures"][0]["cache_rule"], "off");
        assert!(!failed.to_string().contains("off.edge.test"));
        for bad in [
            "cache_rule=unknown",
            "cache_rule=",
            "cache_rule=off cache_rule=off",
        ] {
            assert!(check(&policy, &format!("edge.test A remote {bad}")).is_err());
        }
    }

    #[test]
    fn type_bypass_preserves_priority_and_other_types() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        p["resolution"]["cache_bypass_types"] = json!(["TXT", "AAAA"]);
        p["resolution"]["cache_ttl_max"] = json!(2);
        p["ordered_rules"] = json!([
            "group:off full:off.test",
            "group:edge full:edge.test",
            "fallback full:backup.test"
        ]);
        p["upstream_groups"] = json!([
            {"name":"off","path":"direct","cache_entries":0,"upstreams":[p["local"]]},
            {"name":"edge","path":"remote","cache_entries":64,"upstreams":[p["remote"]]}]);
        let policy = serde_json::from_value(p).unwrap();
        let cases = "nas.home.arpa AAAA static cache=none
            x.cn TXT local cache=bypass cache_ttl=off
            example.test A remote cache=eligible cache_ttl=2s
            example.test TXT remote cache=bypass cache_ttl=off
            backup.test AAAA fallback cache=bypass
            x.gray.example AAAA gray cache=bypass cache_ttl=off
            off.test TXT group:off cache=off
            edge.test TXT group:edge cache=bypass entries=64
            x.dyn.example AAAA remote cache=bypass ddns=20s ttl=20s";
        assert_eq!(check(&policy, cases).unwrap()["passed"], 9);
        let mut info = json!({"cache_enabled":true,"cache_entries":64,"cache_eligible":false,
            "ddns_enabled":false,"ddns_ttl":null,"cache_ttl_max":null});
        assert!(cache_settings(&info).is_none());
        for bad in [json!(null), json!(false), json!(1), json!("true")] {
            for key in ["cache_bypass_type_match", "cache_bypass_rule_match"] {
                info[key] = bad.clone();
                assert!(cache_settings(&info).is_none());
                info.as_object_mut().unwrap().remove(key);
            }
        }
    }

    #[test]
    fn group_ttl_requires_consistent_evidence() {
        let info = json!({"group":"edge","group_cache_type":"off","cache_enabled":true,"cache_entries":128,"cache_eligible":true,
            "ddns_enabled":false,"ddns_ttl":null,"cache_ttl_max":5,"group_cache_ttl_max":10,
            "response_ttl_max":3,"effective_ttl_max":3,"group_response_ttl_max":3});
        assert!(cache_settings(&info).is_some());
        for (field, value) in [
            ("group", Value::Null),
            ("group_cache_type", json!("matched")),
            ("group_cache_type", Value::Null),
            ("group_cache_type", json!("unknown")),
            ("group_cache_ttl_max", json!(4)),
            ("group_response_ttl_max", json!(2)),
            ("group_cache_ttl_max", json!(86401)),
            ("group_response_ttl_max", Value::Null),
            ("cache_ttl_max", Value::Null),
        ] {
            let mut invalid = info.clone();
            invalid[field] = value;
            assert!(cache_settings(&invalid).is_none(), "{field}");
        }
    }

    #[test]
    fn cache_ttl_is_separate_from_downstream_caps() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        p["resolution"]["cache_ttl_max"] = json!(5);
        p["resolution"]["response_ttl_max"] = json!(25);
        p["resolution"]["cache_bypass_domains"] = json!(["fresh.test"]);
        p["ordered_rules"] = json!([
            "group:off domain:skip.test",
            "group:store domain:keep.test",
            "fallback domain:backup.test"
        ]);
        p["upstream_groups"] = json!([
            {"name":"off","path":"remote","cache_entries":0,"upstreams":[p["remote"]]},
            {"name":"store","path":"direct","answer_allow_ips":["192.0.2.0/24"],"upstreams":[p["local"],p["remote"]]}
        ]);
        let policy = serde_json::from_value(p).unwrap();
        let cases = "a.cn A local cache_ttl=5s ttl=25s
            a.remote.example AAAA remote cache_ttl=5s
            x.gray.example A gray cache_ttl=5s
            backup.test A fallback cache_ttl=5s
            skip.test AAAA group:off cache_ttl=off cache=off
            keep.test A group:store cache_ttl=5s
            x.fresh.test A remote cache=bypass cache_ttl=off ttl=25s
            x.dyn.example A remote cache_ttl=off ttl=20s
            nas.home.arpa A static cache_ttl=none";
        assert_eq!(check(&policy, cases).unwrap()["passed"], 9);
        let invalid = json!({"cache_enabled":true,"cache_entries":64,"cache_eligible":false,"cache_ttl_max":5,"ddns_enabled":true,"ddns_ttl":10});
        assert!(cache_settings(&invalid).is_none());
    }

    #[test]
    fn route_cache_sizes_and_sources_are_independent_of_forwarding_legs() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
        p["resolution"] = json!({"cache_entries":128,"local_cache_entries":0,"remote_cache_entries":128,
            "gray_cache_entries":64,"fallback_cache_entries":0,"local_ips":["192.0.2.0/24"],
            "cache_bypass_rules":["TXT gray.test"],"ddns_domains":["dyn.test"],"ddns_ttl":5,"cache_ttl_max":10});
        p["ordered_rules"] = json!([
            "gray domain:gray.test",
            "fallback domain:fb.test",
            "group:edge domain:edge.test",
            "group:base domain:base.test"
        ]);
        p["upstream_groups"] = json!([{"name":"edge","path":"remote","cache_entries":0,"upstreams":[p["remote"]]},
            {"name":"base","path":"remote","upstreams":[p["remote"]]}]);
        let policy = serde_json::from_value(p.clone()).unwrap();
        let cases = "a.cn A local cache=off entries=0 cache_source=route cache_ttl=off
            x.test AAAA remote cache=eligible entries=128 cache_source=route cache_ttl=10s
            dyn.test A remote cache=bypass entries=128 cache_source=route ddns=5s
            x.test CAA remote cache=bypass entries=128 cache_source=route
            gray.test A gray cache=eligible entries=64 cache_source=route
            gray.test TXT gray cache=bypass cache_rule=matched cache_source=route
            fb.test A fallback cache=off entries=0 cache_source=route
            edge.test A group:edge cache=off entries=0 cache_source=group
            base.test A group:base cache=eligible entries=128 cache_source=resolution
            localhost A loopback cache=none entries=none cache_source=none";
        assert_eq!(check(&policy, cases).unwrap()["passed"], 10);
        let change="x.test A remote entries=128 cache_source=route => remote entries=128 cache_source=resolution";
        assert_eq!(
            evaluate(&policy, change, Version::Rollback).unwrap()["passed"],
            1
        );
        let mismatch = evaluate(&policy, change, Version::Candidate).unwrap();
        assert_eq!(mismatch["failures"][0]["cache_source"], "route");
        assert_eq!(
            mismatch["failures"][0]["expected_cache_source"],
            "resolution"
        );
        p["resolution"]
            .as_object_mut()
            .unwrap()
            .remove("remote_cache_entries");
        let inherited = serde_json::from_value(p).unwrap();
        assert_eq!(
            evaluate(&inherited, change, Version::Candidate).unwrap()["passed"],
            1
        );
    }

    #[test]
    fn group_cache_batch_checks_zero_none_and_inherited_sizes() {
        let mut p: Value = serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        p["resolution"]["cache_bypass_domains"] = json!(["fresh.test"]);
        p["ordered_rules"] = json!([
            "group:off qtype:A domain:fresh.test",
            "group:media domain:fresh.test",
            "group:off full:x.dyn.example",
            "group:media domain:dyn.example",
            "group:media domain:media.test"
        ]);
        p["upstream_groups"] = json!([
            {"name":"media","path":"remote","cache_entries":128,"upstreams":[p["remote"]]},
            {"name":"off","path":"direct","cache_entries":0,"upstreams":[p["local"]]}]);
        let cases = "a.fresh.test A group:off 1 cache=off entries=0
            a.fresh.test AAAA group:media 2 cache=bypass entries=128
            x.dyn.example A group:off 3 cache=off entries=0 ddns=20s ttl=20s
            y.dyn.example A group:media 4 cache=bypass entries=128 ttl=20s
            media.test A group:media 5 cache=eligible entries=128
            nas.home.arpa A static entries=none";
        let change = "a.fresh.test A group:off entries=0 => group:off entries=64";
        let policy = serde_json::from_value(p.clone()).unwrap();
        assert_eq!(check(&policy, cases).unwrap()["passed"], 6);
        assert_eq!(
            check(&policy, "other.test A remote entries=1024").unwrap()["passed"],
            1
        );
        assert_eq!(
            evaluate(&policy, change, Version::Rollback).unwrap()["passed"],
            1
        );
        for bad in [
            "nas.home.arpa A static entries=0",
            "a.fresh.test A group:off entries=none",
        ] {
            assert_eq!(check(&policy, bad).unwrap()["passed"], 0);
        }
        p["resolution"]["cache_entries"] = json!(0);
        let policy = serde_json::from_value(p.clone()).unwrap();
        assert_eq!(check(&policy, cases).unwrap()["passed"], 6);
        assert_eq!(
            check(&policy, "other.test A remote entries=0 cache=off").unwrap()["passed"],
            1
        );
        p["upstream_groups"][1]["cache_entries"] = json!(64);
        let candidate = serde_json::from_value(p).unwrap();
        assert_eq!(
            evaluate(&candidate, change, Version::Candidate).unwrap()["passed"],
            1
        );
    }

    #[test]
    fn bypass_list_is_independent_of_ddns_and_routing() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        input["resolution"]["cache_bypass_domains"] =
            json!(["Fresh.Test", "dyn.example", "gray.example", "home.arpa"]);
        input["resolution"]["response_ttl_max"] = json!(40);
        input["records"]["redirects"] = json!(["old.test live.fresh.test"]);
        input["upstream_groups"] =
            json!([{"name":"media","path":"remote","upstreams":[input["remote"]]}]);
        input["ordered_rules"] = json!([
            "group:media full:live.fresh.test",
            "fallback full:slow.fresh.test"
        ]);
        let policy = serde_json::from_value(input.clone()).unwrap();
        let cases = "old.test A group:media 1 cache=bypass ddns=unmatched ttl=40s
                     slow.fresh.test A fallback 2 cache=bypass
                     Fresh.Test. AAAA remote cache=bypass
                     notfresh.test A remote cache=eligible
                     x.dyn.example A remote cache=bypass ddns=20s ttl=20s
                     gray.example AAAA gray cache=bypass
                     nas.home.arpa A static cache=none
                     missing.home.arpa A refused cache=none";
        let report = check(&policy, cases).unwrap();
        assert_eq!(report["passed"], 8, "{report}");
        input["resolution"]["cache_entries"] = json!(0);
        let policy = serde_json::from_value(input).unwrap();
        assert_eq!(
            check(&policy, "fresh.test A remote cache=off ddns=unmatched").unwrap()["passed"],
            1
        );
    }

    #[test]
    fn earlier_actions_and_rewrites_determine_cache_checks() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        input["filter"] = json!({"enabled":true,"rules":["||ads.dyn.example^"]});
        input["records"]["redirects"] = json!(["old.test live.dyn.example"]);
        input["resolution"]["suppress_upstream_aaaa"] = json!(true);
        input["ordered_rules"] =
            json!(["local full:live.dyn.example", "remote domain:dyn.example"]);
        let policy = serde_json::from_value(input).unwrap();
        let cases = "old.test A local 1 cache=bypass ddns=20s\n\
                     ads.dyn.example A blocked - cache=none ddns=none\n\
                     live.dyn.example AAAA empty - cache=none ddns=none\n\
                     nas.home.arpa A static - cache=none ddns=none\n\
                     second.dyn.example A remote 2 ddns=20s cache=bypass";
        let result = check(&policy, cases).unwrap();
        assert_eq!(result["passed"], 5, "{result}");
    }

    #[test]
    fn rejects_unknown_transports_in_any_branch() {
        for step in [
            json!({"path":"direct"}),
            json!({"transport":"dot"}),
            json!({"path":"direct","transport":null}),
            json!({"path":"direct","transport":false}),
            json!({"path":"direct","transport":"none"}),
            json!({"parallel":[{"path":"direct","transport":"dot"},{"path":"socks5","transport":"?"}]}),
            json!({"path":"socks5","transport":"udp"}),
            json!({"path":"socks5","transport":"doh3"}),
            json!({"path":"socks5","transport":"doq"}),
            json!({"parallel":[{"path":"direct","transport":"dot"},{"path":"direct"}]}),
            json!({"transport":"doh","parallel":[{"path":"direct","transport":"dot"}]}),
        ] {
            let report = json!({"route":"fallback","lookup":{"upstreams":[
                {"path":"direct","transport":"doh"}, step
            ]}});
            assert_eq!(upstream_path(&report, 1), None);
        }
    }

    #[test]
    fn exact_set_includes_parallel_and_late_batches() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        let third = json!({"transport":"doq","server_name":"third.test","dial_ip":"203.0.113.8","port":853});
        input["upstream_groups"] = json!([{"name":"media","path":"direct","concurrent":2,
            "upstreams":[input["local"],input["remote"],third]}]);
        input["ordered_rules"] = json!(["group:media full:video.test"]);
        input["default"] = json!("fallback");
        let policy = serde_json::from_value(input).unwrap();
        let cases = "video.test A group:media 1 transport=dot+doh+doq via=direct cache=eligible ddns=unmatched\n\
            other.test A fallback via=mixed transport=dot+doh cache=eligible ddns=unmatched\n\
            gray.example AAAA gray transport=doh+dot\n\
            gray.example TXT gray transport=dot\n\
            files.home.arpa A static transport=none";
        assert_eq!(check(&policy, cases).unwrap()["passed"], 5);
        let result = check(&policy, "video.test A group:media transport=dot+doh").unwrap();
        assert_eq!(result["passed"], 0);
        let failure = &result["failures"][0];
        assert_eq!(failure["transport"], "doh+doq+dot");
        assert_eq!(failure["expected_transport"], "doh+dot");
        assert!(failure.get("via").is_none());
    }

    #[test]
    fn includes_conditional_parallel_and_backup_paths() {
        let mut input: Value =
            serde_json::from_str(include_str!("../examples/advanced.json")).unwrap();
        input["default"] = json!("fallback");
        input["remote_secondary"] = input["local"].clone();
        let third = json!({"transport":"dot","server_name":"third.test","dial_ip":"203.0.113.8","port":853});
        input["upstream_groups"] = json!([{"name":"media","path":"remote","concurrent":2,
            "upstreams":[input["local"],input["remote"],third]}]);
        input["ordered_rules"] = json!(["group:media full:video.test"]);
        let cases =
            "other.test A fallback via=mixed transport=dot+doh\ngray.example AAAA gray via=mixed\n\
                     gray.example TXT gray via=socks5\nvideo.test A group:media 1 via=socks5\n\
                     files.home.arpa A static - via=none";
        let policy = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(check(&policy, cases).unwrap()["passed"], 5);
        input["remote_path"] = json!("direct");
        let direct = serde_json::from_value(input.clone()).unwrap();
        input["remote_path"] = json!({"lan_socks5":"192.168.10.8:17890"});
        let lan = serde_json::from_value(input).unwrap();
        assert_eq!(check(&lan, cases).unwrap()["passed"], 5);
        assert_eq!(
            check(&direct, "other.test A fallback via=direct").unwrap()["passed"],
            1
        );
        let result = check(&direct, cases).unwrap();
        assert_eq!(result["passed"], 1);
        assert!(result["failures"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["via"] == "direct"));
    }
}
