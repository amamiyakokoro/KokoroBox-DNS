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
// Route, rule position and allowed upstream paths can differ by version.
#[derive(Clone, Copy)]
pub enum Version {
    Single,
    Rollback,
    Candidate,
}

// Classify every possible miss path, including conditional fallback and all
// parallel servers. Missing evidence on a forwarding route is never "none".
fn upstream_path(report: &Value, kind: u16) -> Option<&'static str> {
    let route = report["route"].as_str()?;
    let expected_steps = match route {
        "static" | "static_ptr" | "loopback" | "empty" | "blocked" | "refused" | "nxdomain" => {
            return report.get("lookup").is_none().then_some("none");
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
    let mut direct = false;
    let mut proxy = false;
    for step in steps {
        let nodes = match step.get("parallel") {
            None => std::slice::from_ref(step),
            Some(list) if step.get("path").is_none() => {
                let nodes = list.as_array()?;
                nodes.first()?;
                nodes.as_slice()
            }
            _ => return None,
        };
        for node in nodes {
            match node["path"].as_str()? {
                "direct" => direct = true,
                "socks5" => proxy = true,
                _ => return None,
            }
        }
    }
    match (direct, proxy) {
        (true, true) => Some("mixed"),
        (true, false) => Some("direct"),
        (false, true) => Some("socks5"),
        (false, false) => None,
    }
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
        let wanted = match fields.next_if(|s| !s.starts_with("via=")) {
            None => None,
            Some("-") => Some(Value::Null),
            Some(n) if n.bytes().all(|b| b.is_ascii_digit()) => Some(json!(n
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or_else(invalid)?)),
            _ => return Err(invalid()),
        };
        let via = match fields.next() {
            None => None,
            Some(field) => match field.strip_prefix("via=") {
                Some(v @ ("direct" | "socks5" | "mixed" | "none")) => Some(v),
                _ => return Err(invalid()),
            },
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
        let path = upstream_path(&result, kind).ok_or("unsupported compiled policy")?;
        if actual != expected
            || wanted.is_some_and(|n| n != result["rule"])
            || via.is_some_and(|v| v != path)
        {
            let mut failure = json!({"line":line, "route":actual, "rule":result["rule"], "reason":result["reason"]});
            if let Some(v) = via {
                failure["via"] = json!(path);
                failure["expected_via"] = json!(v);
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

    #[test]
    fn unknown_or_partial_forwarding_data_never_passes_as_direct_or_none() {
        for steps in [
            json!(null),
            json!([]),
            json!([{}]),
            json!([{"parallel":[]}]),
            json!([{"path":"direct"},{"path":null}]),
            json!([{"parallel":[{"path":"socks5"},{"path":"unknown"}]}]),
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
            let partial = json!({"route":route,"lookup":{"upstreams":[{"path":"direct"}]}});
            assert_eq!(upstream_path(&partial, 1), None);
            assert_eq!(upstream_path(&partial, 28), None);
        }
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
        let cases = "other.test A fallback via=mixed\ngray.example AAAA gray via=mixed\n\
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
