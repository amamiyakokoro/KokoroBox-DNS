//! Counterfactual, complete member outcomes per forward call. The input
//! supplies neither arrival order nor timing. Never select a race winner.
use super::{dispatch, parse_query, Plugins};
use crate::policy::Policy;
use serde_json::{json, Value};

pub const LIMIT: usize = 512;
pub const INVALID: &str =
    "expected 1..6 batches within 512 bytes, one NXDOMAIN, NODATA, SERVFAIL or TIMEOUT per member";
pub const CONFLICT: &str = "outcomes conflict with the selected route or answer IPs";
const UNKNOWN: &str = "unsupported compiled policy";

#[derive(Clone, Copy, PartialEq)]
enum Outcome {
    Nx,
    NoData,
    ServFail,
    Timeout,
}

fn parse(input: &str) -> Result<Vec<Vec<Outcome>>, &'static str> {
    if input.is_empty() || input.len() > LIMIT {
        return Err(INVALID);
    }
    let mut rows = Vec::new();
    for line in input.lines() {
        let mut members = Vec::new();
        for word in line.split_ascii_whitespace() {
            members.push(match word {
                "NXDOMAIN" => Outcome::Nx,
                "NODATA" => Outcome::NoData,
                "SERVFAIL" => Outcome::ServFail,
                "TIMEOUT" => Outcome::Timeout,
                _ => return Err(INVALID),
            });
        }
        if !(1..=3).contains(&members.len()) || rows.len() == 6 {
            return Err(INVALID);
        }
        rows.push(members);
    }
    Ok(rows)
}

// v5.3.4 forward.exchange: NOERROR and NXDOMAIN terminate immediately.
// Otherwise only the last completion can supply a reply. An earlier
// SERVFAIL is not retained if the last member returns a transport error.
fn possible(members: &[Outcome]) -> Vec<&'static str> {
    use Outcome::*;
    let mut results = vec![];
    for (kind, name) in [(Nx, "NXDOMAIN"), (NoData, "NODATA")] {
        if members.contains(&kind) {
            results.push(name);
        }
    }
    if results.is_empty() {
        if members.contains(&ServFail) {
            results.push("SERVFAIL");
        }
        if members.contains(&Timeout) {
            results.push("forward_error");
        }
    }
    results
}

// The gray sequence stops on an execution error. A fallback plugin
// instead treats primary error or no response as a reason to use backup.
fn action(route: &str, more: bool, result: &str) -> &'static str {
    match (route, more, result) {
        ("fallback", true, _) => "remote_backup",
        ("group", true, "SERVFAIL" | "forward_error") => "next_batch",
        (_, _, "forward_error") => "chain_error",
        ("gray", true, _) => "remote_backup",
        (_, _, "SERVFAIL") => "servfail_reply",
        _ => "negative_reply",
    }
}

fn simulate(report: &Value, rows: &[Vec<Outcome>]) -> Result<Value, &'static str> {
    let route = report["route"].as_str().ok_or(UNKNOWN)?;
    let lookup = &report["lookup"];
    let kind = report["qtype"]
        .as_u64()
        .filter(|n| (1..=65535).contains(n))
        .ok_or(UNKNOWN)? as u16;
    // Reuse the route checker's validation of step count, protocols and
    // proxy paths. Only known local decisions may omit the lookup.
    super::checks::upstream_path(report, kind).ok_or(UNKNOWN)?;
    if report.get("lookup").is_none() {
        return Ok(json!({"assumption":"cache_miss","final":"not_forwarded","batches":[]}));
    }
    let steps = lookup["upstreams"].as_array().ok_or(UNKNOWN)?;
    if steps.len() > 6 {
        return Err(UNKNOWN);
    }
    let timer = match route {
        "fallback" => Some(&lookup["fallback"]["threshold_ms"]),
        "group" if steps.len() > 1 => Some(&lookup["threshold_ms"]),
        _ => None,
    };
    if let Some(ms) = timer {
        if !(1..=5000).contains(&ms.as_u64().ok_or(UNKNOWN)?) {
            return Err(UNKNOWN);
        }
    }
    if rows.len() > steps.len() {
        return Err(CONFLICT);
    }
    let mut batches = vec![];
    let mut trigger = "first";
    for (i, step) in steps.iter().enumerate() {
        let target = match route {
            "gray" | "fallback" if i == 0 && steps.len() == 2 => "local",
            "gray" | "fallback" => "remote",
            "group" if step["batch"] != i + 1 => return Err(UNKNOWN),
            _ => route,
        };
        if step["route"] != target {
            return Err(UNKNOWN);
        }
        let width = match step.get("parallel") {
            Some(list) => list.as_array().ok_or(UNKNOWN)?.len(),
            None if step["transport"].is_string() && step["path"].is_string() => 1,
            _ => return Err(UNKNOWN),
        };
        if !(1..=3).contains(&width) {
            return Err(UNKNOWN);
        }
        let mut batch = json!({"trigger":trigger,"members":width,"possibilities":[]});
        let Some(members) = rows.get(i) else {
            batch["state"] = json!(if trigger == "unreachable" {
                "unreachable"
            } else {
                "missing"
            });
            batches.push(batch);
            trigger = "unknown";
            continue;
        };
        if trigger == "unreachable" || members.len() != width {
            return Err(CONFLICT);
        }
        let results = possible(members);
        let more = i + 1 < steps.len();
        batch["state"] = json!(if results.len() == 1 {
            "derived"
        } else {
            "order_dependent"
        });
        batch["possibilities"] = Value::Array(
            results
                .iter()
                .map(|r| json!({"result":r,"action":action(route,more,r)}))
                .collect(),
        );
        batches.push(batch);
        // Relative to entry into this batch. Nested group thresholds are
        // independent. A later batch can start while an earlier one runs.
        if more {
            trigger = match route {
                "gray" if results == ["forward_error"] => "unreachable",
                "gray" if results.contains(&"forward_error") => "conditional",
                "gray" => "after_rejection",
                "fallback"
                    if lookup["fallback"]["always_standby"]
                        .as_bool()
                        .ok_or(UNKNOWN)? =>
                {
                    "standby"
                }
                "fallback" => "failure_or_threshold",
                "group" if results.iter().all(|r| matches!(*r, "NXDOMAIN" | "NODATA")) => {
                    "threshold_only"
                }
                "group" => "failure_or_threshold",
                _ => return Err(UNKNOWN),
            };
        }
    }
    Ok(json!({"assumption":"cache_miss","final":"unknown","batches":batches}))
}

pub fn predict(
    policy: &Policy,
    name: &str,
    kind: &str,
    input: &str,
) -> Result<Value, &'static str> {
    let rows = parse(input)?;
    let (query, kind) = parse_query(name, kind)?;
    let compiled = policy.compile().map_err(|_| "invalid policy, run check")?;
    let plugins = Plugins::load(&compiled, policy)?;
    let mut report = dispatch(&plugins, &query, kind).ok_or(UNKNOWN)?;
    report["outcome_sample"] = simulate(&report, &rows)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Value {
        serde_json::from_str(include_str!("../examples/advanced.json")).unwrap()
    }
    fn run(p: &Value, name: &str, kind: &str, input: &str) -> Result<Value, &'static str> {
        let model = serde_json::from_value(p.clone()).unwrap();
        let mut result = predict(&model, name, kind, input)?;
        let sample = result
            .as_object_mut()
            .unwrap()
            .remove("outcome_sample")
            .unwrap();
        assert_eq!(result, super::super::predict(&model, name, kind)?);
        assert!(!sample.to_string().contains(name));
        Ok(sample)
    }

    #[test]
    fn outcomes_parallel_order_is_unknown_not_member_priority() {
        let mut p = policy();
        p["remote_secondary"] = p["local"].clone();
        for (members, expected) in [
            ("NXDOMAIN NODATA", vec!["NXDOMAIN", "NODATA"]),
            ("NODATA NXDOMAIN", vec!["NXDOMAIN", "NODATA"]),
            ("SERVFAIL TIMEOUT", vec!["SERVFAIL", "forward_error"]),
            ("TIMEOUT SERVFAIL", vec!["SERVFAIL", "forward_error"]),
            ("SERVFAIL SERVFAIL", vec!["SERVFAIL"]),
            ("TIMEOUT TIMEOUT", vec!["forward_error"]),
            ("SERVFAIL NODATA", vec!["NODATA"]),
            ("NXDOMAIN TIMEOUT", vec!["NXDOMAIN"]),
        ] {
            let s = run(&p, "test.example", "A", members).unwrap();
            assert_eq!(s["final"], "unknown");
            let first = &s["batches"][0];
            assert_eq!(first["members"], 2);
            assert_eq!(
                first["state"],
                if expected.len() == 1 {
                    "derived"
                } else {
                    "order_dependent"
                }
            );
            let names: Vec<_> = first["possibilities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["result"].as_str().unwrap())
                .collect();
            assert_eq!(names, expected);
        }
        assert_eq!(run(&p, "test.example", "A", "TIMEOUT"), Err(CONFLICT));
    }

    #[test]
    fn outcomes_gray_error_aborts_but_replies_reach_remote() {
        let mut p = policy();
        for kind in ["A", "AAAA"] {
            for reply in ["NXDOMAIN", "NODATA", "SERVFAIL"] {
                let s = run(&p, "gray.example", kind, reply).unwrap();
                assert_eq!(
                    s["batches"][0]["possibilities"][0]["action"],
                    "remote_backup"
                );
                assert_eq!(
                    s["batches"][1],
                    json!({"trigger":"after_rejection","state":"missing","members":1,"possibilities":[]})
                );
            }
            let s = run(&p, "gray.example", kind, "TIMEOUT").unwrap();
            assert_eq!(s["batches"][0]["possibilities"][0]["action"], "chain_error");
            assert_eq!(s["batches"][1]["state"], "unreachable");
            assert_eq!(
                run(&p, "gray.example", kind, "TIMEOUT\nNXDOMAIN"),
                Err(CONFLICT)
            );
        }
        let txt = run(&p, "gray.example", "TXT", "SERVFAIL").unwrap();
        assert_eq!(txt["batches"].as_array().unwrap().len(), 1);
        assert_eq!(
            txt["batches"][0]["possibilities"][0]["action"],
            "servfail_reply"
        );
        p["local_secondary"] = p["remote"].clone();
        let s = run(&p, "gray.example", "A", "SERVFAIL TIMEOUT\nNODATA").unwrap();
        assert_eq!(s["batches"][1]["trigger"], "conditional");
        assert_eq!(
            s["batches"][1]["possibilities"][0]["action"],
            "negative_reply"
        );
    }

    #[test]
    fn outcomes_timed_backup_and_non_forwarded_precedence() {
        let mut p = policy();
        p["ordered_rules"] = json!(["local full:keep.test", "fallback domain:test"]);
        p["filter"] = json!({"enabled":true,"rules":["blocked.test"]});
        for name in [
            "blocked.test",
            "localhost",
            "nas.home.arpa",
            "files.home.arpa",
            "missing.home.arpa",
        ] {
            assert_eq!(
                run(&p, name, "A", "SERVFAIL").unwrap()["final"],
                "not_forwarded"
            );
        }
        assert_eq!(
            run(&p, "keep.test", "A", "NXDOMAIN").unwrap()["batches"][0]["possibilities"][0]
                ["action"],
            "negative_reply"
        );
        for (standby, threshold) in [(true, 1), (false, 5000)] {
            p["resolution"]["fallback_always_standby"] = json!(standby);
            p["resolution"]["fallback_threshold_ms"] = json!(threshold);
            for outcome in ["NXDOMAIN", "NODATA", "SERVFAIL", "TIMEOUT"] {
                let s = run(&p, "cdn.test", "AAAA", &format!("{outcome}\r\nTIMEOUT\n")).unwrap();
                assert_eq!(
                    s["batches"][0]["possibilities"][0]["action"],
                    "remote_backup"
                );
                assert_eq!(
                    s["batches"][1]["trigger"],
                    if standby {
                        "standby"
                    } else {
                        "failure_or_threshold"
                    }
                );
                assert_eq!(s["batches"][1]["possibilities"][0]["action"], "chain_error");
                assert_eq!(s["final"], "unknown");
            }
        }
        p["resolution"]["suppress_upstream_aaaa"] = json!(true);
        assert_eq!(
            run(&p, "cdn.test", "AAAA", "NODATA").unwrap()["final"],
            "not_forwarded"
        );
        for n in [0, 5001] {
            p["resolution"]["fallback_threshold_ms"] = json!(n);
            assert!(run(&p, "cdn.test", "A", "TIMEOUT").is_err());
        }
    }

    #[test]
    fn outcomes_group_negative_is_not_a_retry_signal() {
        let mut p = policy();
        let members:Vec<_>=(1..=6).map(|n| json!({"transport":"dot","server_name":"one.test","dial_ip":format!("192.0.2.{n}"),"port":853})).collect();
        p["upstream_groups"] =
            json!([{"name":"edge","path":"remote","concurrent":3,"upstreams":members}]);
        p["default"] = json!("group:edge");
        p["query_log"] = json!(true);
        p["resolution"]["upstream_log"] = json!(true);
        let s = run(
            &p,
            "group.test",
            "A",
            "TIMEOUT SERVFAIL NODATA\nSERVFAIL SERVFAIL SERVFAIL",
        )
        .unwrap();
        assert_eq!(
            s["batches"][0]["possibilities"],
            json!([{"result":"NODATA","action":"negative_reply"}])
        );
        assert_eq!(s["batches"][1]["trigger"], "threshold_only");
        assert_eq!(
            s["batches"][1]["possibilities"][0]["action"],
            "servfail_reply"
        );
        p["upstream_groups"][0]["concurrent"] = json!(1);
        let s = run(
            &p,
            "group.test",
            "A",
            "SERVFAIL\nTIMEOUT\nNXDOMAIN\nNODATA\nTIMEOUT\nTIMEOUT",
        )
        .unwrap();
        assert_eq!(s["batches"][0]["possibilities"][0]["action"], "next_batch");
        assert_eq!(s["batches"][1]["trigger"], "failure_or_threshold");
        assert_eq!(s["batches"][3]["trigger"], "threshold_only");
        assert_eq!(s["batches"][5]["possibilities"][0]["action"], "chain_error");
        let s = run(&p, "group.test", "A", "TIMEOUT").unwrap();
        assert_eq!(s["batches"][2]["trigger"], "unknown");
        assert_eq!(s["batches"][5]["state"], "missing");
    }

    #[test]
    fn outcomes_reject_malformed_and_inconsistent_samples() {
        for text in [
            "",
            " ",
            "NXDOMAIN\n\nTIMEOUT",
            "NOERROR",
            "timeout",
            "NODATA,FAIL",
            "NXDOMAIN TIMEOUT NODATA SERVFAIL",
            "TIMEOUT\nTIMEOUT\nTIMEOUT\nTIMEOUT\nTIMEOUT\nTIMEOUT\nTIMEOUT",
            "<script>",
        ] {
            assert!(matches!(parse(text), Err(INVALID)));
        }
        let exact = format!("{:512}", "TIMEOUT");
        assert!(parse(&exact).is_ok());
        assert!(parse(&(exact + " ")).is_err());
        assert_eq!(
            run(&policy(), "plain.test", "A", "NODATA\nTIMEOUT"),
            Err(CONFLICT)
        );
        let rows = parse("TIMEOUT").unwrap();
        for bad in [
            json!({"route":"remote"}),
            json!({"route":"group","qtype":1,"lookup":{"upstreams":[]}}),
            json!({"route":"gray","qtype":1,"lookup":{"upstreams":[{}]}}),
            json!({"route":"remote","qtype":1,"lookup":{"upstreams":[{"parallel":[]}]}}),
            json!({"route":"remote","qtype":1,"lookup":{"upstreams":[{"route":"local","transport":"dot","path":"direct"}]}}),
            json!({"route":"remote","qtype":1,"lookup":{"upstreams":[{"route":"remote","transport":"doh3","path":"socks5"}]}}),
        ] {
            assert_eq!(simulate(&bad, &rows), Err(UNKNOWN));
        }
    }
}
