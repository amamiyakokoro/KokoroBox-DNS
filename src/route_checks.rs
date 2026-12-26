//! Bounded, offline expectations for a single compiled policy.
use super::{dispatch, parse_query, Plugins};
use crate::policy::{group_name, Policy};
use serde_json::{json, Value};

pub const MAX: usize = 16384;
pub const LIMIT: &str = "expected 1..32 route cases within 16384 bytes";

pub fn check(policy: &Policy, text: &str) -> Result<Value, String> {
    evaluate(policy, text, Version::Single)
}

// The same physical line always identifies the same query in both policies.
// Only the expected route and its optional position may differ.
#[derive(Clone, Copy)]
pub enum Version {
    Single,
    Rollback,
    Candidate,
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
        let mut fields = before.split_ascii_whitespace();
        let name = fields.next().ok_or_else(invalid)?;
        let kind = fields.next().ok_or_else(invalid)?;
        if let Some(right) = after {
            fields = right.split_ascii_whitespace();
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
        let wanted = match fields.next() {
            None => None,
            Some("-") => Some(Value::Null),
            Some(n) if n.bytes().all(|b| b.is_ascii_digit()) => Some(json!(n
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(invalid)?)),
            _ => return Err(invalid()),
        };
        if fields.next().is_some() {
            return Err(invalid());
        }
        let (name, kind) = parse_query(name, kind).map_err(|_| invalid())?;
        let result = dispatch(&plugins, &name, kind).ok_or("unsupported compiled policy")?;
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
        if actual != expected || wanted.is_some_and(|n| n != result["rule"]) {
            failures.push(json!({"line":line, "route":actual, "rule":result["rule"], "reason":result["reason"]}));
        }
    }
    if total == 0 {
        return Err(LIMIT.into());
    }
    Ok(json!({"mode":"offline","total":total,"passed":total-failures.len(),"failures":failures}))
}
