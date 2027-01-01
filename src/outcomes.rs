//! Counterfactual, complete member outcomes per forward call. The input
//! supplies neither arrival order nor timing. Never select a race winner.
use super::{dispatch, parse_query, Plugins};
use crate::policy::Policy;
use serde_json::{json, Value};

pub const LIMIT: usize = 512;
pub const INVALID: &str =
    "expected 1..6 batches within 512 bytes, one IP=..., NXDOMAIN, NODATA, SERVFAIL, REFUSED or TIMEOUT per member";
pub const CONFLICT: &str = "outcomes conflict with the selected route or answer IPs";
const UNKNOWN: &str = "unsupported compiled policy";

#[derive(PartialEq)]
enum Outcome {
    Nx,
    NoData,
    ServFail,
    Refused,
    Timeout,
    Addresses(Vec<std::net::IpAddr>),
}

fn parse(input: &str, kind: u16) -> Result<Vec<Vec<Outcome>>, &'static str> {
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
                "REFUSED" => Outcome::Refused,
                "TIMEOUT" => Outcome::Timeout,
                _ if word.starts_with("IP=") => {
                    let text = &word[3..];
                    if text.split(',').any(str::is_empty) {
                        return Err(INVALID);
                    }
                    Outcome::Addresses(
                        super::answer_ips(&text.replace(',', " "), kind).map_err(|_| INVALID)?,
                    )
                }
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

// MosDNS v5.3.4 picks the first NOERROR or NXDOMAIN before applying
// response filters. A rejected address cannot be rescued by a slower peer.
fn possible(
    plugins: &Plugins,
    report: &Value,
    batch: usize,
    members: &[Outcome],
    more: bool,
) -> Result<Vec<Value>, &'static str> {
    use Outcome::*;
    let route = report["route"].as_str().ok_or(UNKNOWN)?;
    let retries = if route == "group" && more {
        report["lookup"]["retry_rcodes"]
            .as_array()
            .ok_or(UNKNOWN)?
            .as_slice()
    } else {
        &[]
    };
    let retry_empty = route == "group"
        && more
        && super::retries_nodata(
            &report["lookup"],
            report["qtype"].as_u64().ok_or(UNKNOWN)? as u16,
        )
        .ok_or(UNKNOWN)?;
    let reply = |name| {
        let retry = (retry_empty && name == "NODATA") || retries.iter().any(|code| code == name);
        json!({"result":name,"action":action(route,more,name,retry)})
    };
    let mut results = vec![];
    for (kind, name) in [(Nx, "NXDOMAIN"), (NoData, "NODATA")] {
        if members.contains(&kind) {
            results.push(reply(name));
        }
    }
    // Keep separate candidates even when two addresses have identical
    // rule counts. A member number identifies input, never a winner.
    for (index, outcome) in members.iter().enumerate() {
        if let Addresses(ips) = outcome {
            let checks = super::assess_answer(plugins, report, ips, batch).ok_or(UNKNOWN)?;
            results.push(
                json!({"result":"IP","member":index+1,"action":checks["decision"],"checks":checks}),
            );
        }
    }
    if results.is_empty() {
        for (kind, name) in [
            (ServFail, "SERVFAIL"),
            (Refused, "REFUSED"),
            (Timeout, "forward_error"),
        ] {
            if members.contains(&kind) {
                results.push(reply(name));
            }
        }
    }
    Ok(results)
}

// The gray sequence stops on an execution error. A fallback plugin
// instead treats primary error or no response as a reason to use backup.
fn action(route: &str, more: bool, result: &str, retry: bool) -> &'static str {
    match (route, more, result) {
        ("fallback", true, _) => "remote_backup",
        ("group", true, _) if retry || result == "forward_error" => "next_batch",
        (_, _, "forward_error") => "chain_error",
        ("gray", true, _) => "remote_backup",
        (_, _, "SERVFAIL") => "servfail_reply",
        (_, _, "REFUSED") => "refused_reply",
        _ => "negative_reply",
    }
}

fn simulate(
    plugins: &Plugins,
    report: &Value,
    rows: &[Vec<Outcome>],
) -> Result<Value, &'static str> {
    let route = report["route"].as_str().ok_or(UNKNOWN)?;
    let lookup = &report["lookup"];
    let kind = report["qtype"]
        .as_u64()
        .filter(|n| (1..=65535).contains(n))
        .ok_or(UNKNOWN)? as u16;
    // Reuse the route checker's validation of step count, protocols and
    // proxy paths. Only known local decisions may omit the lookup.
    let path = super::checks::upstream_path(report, kind).ok_or(UNKNOWN)?;
    if report.get("lookup").is_none() {
        return Ok(json!({"assumption":"cache_miss","final":"not_forwarded","batches":[]}));
    }
    let steps = lookup["upstreams"].as_array().ok_or(UNKNOWN)?;
    if steps.len() > 6 {
        return Err(UNKNOWN);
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
        // Standby is a dispatch decision, independent of previous samples.
        if i > 0 && path.standby == "always" {
            trigger = "standby";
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
        let more = i + 1 < steps.len();
        let results = possible(plugins, report, i, members, more)?;
        batch["state"] = json!(if results.len() == 1 {
            "derived"
        } else {
            "order_dependent"
        });
        if more {
            let retries = results
                .iter()
                .filter(|r| r["action"] == "next_batch" || r["action"] == "remote_backup")
                .count();
            // A gray sequence has no timer. Timed paths may have started
            // a backup even when the primary eventually returns usable IPs.
            trigger = match route {
                "gray" if retries == 0 => "unreachable",
                "gray" if retries == results.len() => "after_rejection",
                "gray" => "conditional",
                "group" | "fallback" if retries == 0 => "threshold_only",
                "group" | "fallback" if retries < results.len() => "conditional_or_threshold",
                "group" | "fallback" => "failure_or_threshold",
                _ => return Err(UNKNOWN),
            };
        }
        batch["possibilities"] = Value::Array(results);
        batches.push(batch);
    }
    Ok(json!({"assumption":"cache_miss","final":"unknown","batches":batches}))
}

pub fn predict(
    policy: &Policy,
    name: &str,
    kind: &str,
    input: &str,
) -> Result<Value, &'static str> {
    let (query, kind) = parse_query(name, kind)?;
    let rows = parse(input, kind)?;
    let compiled = policy.compile().map_err(|_| "invalid policy, run check")?;
    let plugins = Plugins::load(&compiled, policy)?;
    let mut report = dispatch(&plugins, &query, kind).ok_or(UNKNOWN)?;
    report["outcome_sample"] = simulate(&plugins, &report, &rows)?;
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
    fn outcomes_address_limits_and_family() {
        for bad in [
            "IP=",
            "IP=192.0.2.1,",
            "IP=,192.0.2.1",
            "IP=192.0.2.1,,192.0.2.2",
            "IP=192.0.2.0/24",
            "IP=192.0.2.1,2001:db8::1",
            "IP=2001:db8::1",
        ] {
            assert!(parse(bad, 1).is_err());
        }
        for (bad, kind) in [
            ("IP=::ffff:192.0.2.1", 28),
            ("IP=192.0.2.1", 28),
            ("IP=192.0.2.1", 16),
        ] {
            assert!(matches!(parse(bad, kind), Err(INVALID)));
        }
        let addresses = format!("IP={}", ["192.0.2.1"; 32].join(","));
        assert!(parse(&addresses, 1).is_ok());
        assert!(parse(&(addresses + ",192.0.2.2"), 1).is_err());
    }

    #[test]
    fn outcomes_mixed_addresses_apply_checks_after_forward() {
        let mut p = policy();
        let gray = |p: &Value, s: &str| run(p, "gray.example", "A", s);
        assert_eq!(gray(&p, "IP=192.0.2.1\nREFUSED"), Err(CONFLICT));
        let s = gray(&p, "IP=192.0.2.1,198.51.100.1\nIP=192.0.2.128").unwrap();
        let backup = &s["batches"][1]["possibilities"][0];
        assert_eq!(backup["action"], "eligible");
        assert_eq!(
            backup["checks"],
            json!({"count":1,"decision":"eligible","denied":0})
        );
        assert!(!s.to_string().contains("192.0.2."));
        p["local_secondary"] = p["remote"].clone();
        let s = gray(&p, "IP=192.0.2.1 IP=192.0.2.128\nREFUSED").unwrap();
        let choices = &s["batches"][0]["possibilities"];
        assert_eq!(choices[0]["member"], 1);
        assert_eq!(choices[0]["action"], "eligible");
        assert_eq!(choices[1]["member"], 2);
        assert_eq!(choices[1]["checks"]["prefer_remote"], 1);
        assert_eq!(s["batches"][1]["trigger"], "conditional");
        assert_eq!(
            s["batches"][1]["possibilities"][0]["action"],
            "refused_reply"
        );
        let s = gray(&p, "IP=192.0.2.1 REFUSED").unwrap();
        assert_eq!(s["batches"][1]["state"], "unreachable");
        p["default"] = json!("fallback");
        p["resolution"]["fallback_always_standby"] = json!(false);
        for (sample, trigger) in [
            ("IP=192.0.2.1 TIMEOUT", "threshold_only"),
            ("NXDOMAIN IP=192.0.2.1", "conditional_or_threshold"),
            ("REFUSED IP=192.0.2.40", "failure_or_threshold"),
        ] {
            let s = run(&p, "cdn.test", "A", &format!("{sample}\nIP=203.0.113.1")).unwrap();
            assert_eq!(s["batches"][1]["trigger"], trigger);
            assert_eq!(s["batches"][1]["possibilities"][0]["action"], "drop");
        }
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
    fn group_standby_trigger_is_known_even_with_missing_or_ambiguous_samples() {
        let mut p = policy();
        let nodes:Vec<_>=(1..=5).map(|n|json!({"transport":"dot","server_name":"one.test","dial_ip":format!("192.0.2.{n}"),"port":853})).collect();
        p["upstream_groups"] = json!([{"name":"edge","path":"remote","concurrent":2,
            "always_standby":true,"retry_rcodes":["NXDOMAIN"],"upstreams":nodes}]);
        p["default"] = json!("group:edge");
        for input in [
            "NXDOMAIN NODATA",
            "TIMEOUT TIMEOUT",
            "IP=192.0.2.5 SERVFAIL",
        ] {
            let s = run(&p, "hot.test", "A", input).unwrap();
            if input.starts_with("NX") {
                assert_eq!(s["batches"][0]["state"], "order_dependent");
            }
            for i in [1, 2] {
                assert_eq!(s["batches"][i]["trigger"], "standby");
                assert_eq!(s["batches"][i]["state"], "missing");
            }
            assert_eq!(s["final"], "unknown");
        }
        let s = run(
            &p,
            "hot.test",
            "AAAA",
            "NXDOMAIN TIMEOUT\nTIMEOUT TIMEOUT\nREFUSED",
        )
        .unwrap();
        assert_eq!(s["batches"][0]["possibilities"][0]["action"], "next_batch");
        assert_eq!(
            s["batches"][2]["possibilities"][0]["action"],
            "refused_reply"
        );
        assert_eq!(s["final"], "unknown");
    }

    #[test]
    fn group_deny_lists_handle_parallel_replies_overlap_and_last_batch() {
        let mut p = policy();
        let members:Vec<_>=(1..=3).map(|n| json!({"transport":"dot","server_name":"one.test","dial_ip":format!("192.0.2.{n}"),"port":853})).collect();
        p["upstream_groups"] = json!([{"name":"edge","path":"remote","concurrent":2,
            "answer_allow_ips":["192.0.2.0/24"],"answer_deny_ips":["192.0.2.40","192.0.2.8"],
            "retry_rcodes":[],"upstreams":members}]);
        p["default"] = json!("group:edge");
        let s = run(
            &p,
            "a.test",
            "A",
            "IP=192.0.2.1 IP=192.0.2.8,192.0.2.1\nIP=192.0.2.40",
        )
        .unwrap();
        let b = &s["batches"];
        assert_eq!(b[0]["state"], "order_dependent");
        assert_eq!(b[0]["possibilities"][0]["action"], "eligible");
        assert_eq!(
            b[0]["possibilities"][1]["checks"],
            json!({"count":2,"denied":0,"outside":0,"group_denied":1,"decision":"next_batch"})
        );
        assert_eq!(
            b[1]["possibilities"][0]["checks"],
            json!({"count":1,"denied":1,"outside":0,"group_denied":1,"decision":"drop"})
        );
        assert_eq!(s["final"], "unknown");
        let missing = run(&p, "a.test", "A", "TIMEOUT IP=192.0.2.8").unwrap();
        assert_eq!(missing["batches"][1]["state"], "missing");
        assert_eq!(missing["final"], "unknown");
    }

    #[test]
    fn group_answer_ranges_handle_parallel_replies_denials_and_missing_batches() {
        let mut p = policy();
        let members:Vec<_>=(1..=5).map(|n| json!({"transport":"dot","server_name":"one.test","dial_ip":format!("192.0.2.{n}"),"port":853})).collect();
        p["upstream_groups"] = json!([{"name":"edge","path":"remote","concurrent":2,
            "answer_allow_ips":["192.0.2.0/24","2001:db8::/48"],"upstreams":members}]);
        p["default"] = json!("group:edge");
        let s = run(
            &p,
            "a.test",
            "A",
            "IP=192.0.2.1 IP=192.0.2.1,198.51.100.1\nIP=192.0.2.40 TIMEOUT\nIP=198.51.100.2",
        )
        .unwrap();
        let b = &s["batches"];
        assert_eq!(b[0]["state"], "order_dependent");
        assert_eq!(b[0]["possibilities"][0]["action"], "eligible");
        assert_eq!(
            b[0]["possibilities"][1]["checks"],
            json!({"count":2,"outside":1,"denied":0,"decision":"next_batch"})
        );
        assert_eq!(b[1]["trigger"], "conditional_or_threshold");
        assert_eq!(
            b[1]["possibilities"][0]["checks"],
            json!({"count":1,"outside":0,"denied":1,"decision":"next_batch"})
        );
        assert_eq!(b[2]["possibilities"][0]["action"], "drop");
        assert_eq!(s["final"], "unknown");
        let v6 = run(&p, "a.test", "AAAA", "IP=2001:db8::1,2001:db8:1::1 TIMEOUT").unwrap();
        assert_eq!(v6["batches"][0]["possibilities"][0]["checks"]["outside"], 1);
        assert_eq!(v6["batches"][1]["state"], "missing");
        assert_eq!(v6["batches"][2]["trigger"], "unknown");
        for answer in ["NODATA TIMEOUT", "NXDOMAIN TIMEOUT"] {
            let s = run(&p, "a.test", "A", answer).unwrap();
            assert_eq!(
                s["batches"][0]["possibilities"][0]["action"],
                "negative_reply"
            );
        }
    }

    #[test]
    fn empty_address_retries_depend_on_qtype_order_and_remaining_batches() {
        let mut p = policy();
        let members:Vec<_>=(1..=5).map(|n| json!({"transport":"dot","server_name":"one.test","dial_ip":format!("192.0.2.{n}"),"port":853})).collect();
        p["upstream_groups"] = json!([{"name":"edge","path":"remote","concurrent":2,
            "retry_rcodes":[],"retry_empty_address":true,"upstreams":members}]);
        p["default"] = json!("group:edge");
        for kind in ["A", "AAAA", "28", "TXT", "HTTPS", "CNAME", "MX"] {
            let eligible = matches!(kind, "A" | "AAAA" | "28");
            let sample = run(&p, "a.test", kind, "NODATA SERVFAIL\nNODATA NODATA\nNODATA").unwrap();
            for i in 0..3 {
                let b = &sample["batches"][i];
                assert_eq!(
                    b["possibilities"][0]["action"],
                    if eligible && i < 2 {
                        "next_batch"
                    } else {
                        "negative_reply"
                    }
                );
                if i > 0 {
                    assert_eq!(
                        b["trigger"],
                        if eligible {
                            "failure_or_threshold"
                        } else {
                            "threshold_only"
                        }
                    );
                }
            }
            assert_eq!(sample["final"], "unknown");
        }
        for row in ["NODATA IP=192.0.2.1", "NODATA NXDOMAIN"] {
            let s = run(&p, "a.test", "A", row).unwrap();
            assert_eq!(s["batches"][0]["state"], "order_dependent");
            assert_eq!(s["batches"][1]["trigger"], "conditional_or_threshold");
            assert_eq!(s["batches"][1]["state"], "missing");
            assert_eq!(s["batches"][2]["trigger"], "unknown");
        }
        for (family, other) in [("A", "AAAA"), ("AAAA", "A")] {
            p["upstream_groups"][0]["retry_address_type"] = json!(family);
            for (kind, trigger) in [(family, "next_batch"), (other, "negative_reply")] {
                let s = run(&p, "a.test", kind, "NODATA NODATA\nNODATA NODATA\nNODATA").unwrap();
                for i in 0..3 {
                    assert_eq!(
                        s["batches"][i]["possibilities"][0]["action"],
                        if i == 2 { "negative_reply" } else { trigger }
                    );
                }
                let s = run(&p, "a.test", kind, "NXDOMAIN TIMEOUT").unwrap();
                assert_eq!(
                    s["batches"][0]["possibilities"][0]["action"],
                    "negative_reply"
                );
            }
        }
        p["upstream_groups"][0]
            .as_object_mut()
            .unwrap()
            .remove("retry_address_type");
        p["upstream_groups"][0]["retry_empty_address"] = json!(false);
        let s = run(&p, "a.test", "A", "NODATA TIMEOUT").unwrap();
        assert_eq!(
            s["batches"][0]["possibilities"][0]["action"],
            "negative_reply"
        );
    }

    #[test]
    fn typed_nodata_does_not_predict_a_parallel_winner() {
        let mut p = policy();
        let members:Vec<_>=(1..=5).map(|n| json!({"transport":"dot","server_name":"one.test","dial_ip":format!("192.0.2.{n}"),"port":853})).collect();
        p["upstream_groups"] = json!([{"name":"edge","path":"direct","concurrent":2,"upstreams":members,
            "retry_nodata_types":["CNAME","MX","TXT","SRV","SVCB","HTTPS","CAA","SOA"],"retry_rcodes":[]}]);
        p["default"] = json!("group:edge");
        for kind in [
            "CNAME", "MX", "TXT", "SRV", "64", "HTTPS", "CAA", "257", "SOA", "6", "A", "AAAA", "2",
        ] {
            let active = !matches!(kind, "A" | "AAAA" | "2");
            let sample = run(
                &p,
                "x.test",
                kind,
                "NODATA SERVFAIL\nNODATA TIMEOUT\nNODATA",
            )
            .unwrap();
            for i in 0..3 {
                assert_eq!(
                    sample["batches"][i]["possibilities"][0]["action"],
                    if active && i < 2 {
                        "next_batch"
                    } else {
                        "negative_reply"
                    }
                );
            }
            assert_eq!(sample["final"], "unknown");
        }
        let s = run(&p, "x.test", "HTTPS", "NXDOMAIN NODATA").unwrap();
        assert_eq!(s["batches"][0]["state"], "order_dependent");
        assert_eq!(s["batches"][1]["trigger"], "conditional_or_threshold");
        assert_eq!(s["batches"][1]["state"], "missing");
        p["upstream_groups"][0]["always_standby"] = json!(true);
        let s = run(&p, "x.test", "TXT", "NODATA NODATA").unwrap();
        assert_eq!(s["batches"][1]["trigger"], "standby");
    }

    #[test]
    fn retry_rcodes_respect_selection_and_final_batch() {
        let mut p = policy();
        let last =
            json!({"transport":"dot","server_name":"third.test","dial_ip":"192.0.2.46","port":853});
        p["upstream_groups"] = json!([{"name":"edge","path":"remote","concurrent":2,
            "retry_rcodes":["NXDOMAIN"],"upstreams":[p["local"],p["remote"],last]}]);
        p["default"] = json!("group:edge");
        for (row, action, trigger) in [
            ("NXDOMAIN SERVFAIL", "next_batch", "failure_or_threshold"),
            ("SERVFAIL SERVFAIL", "servfail_reply", "threshold_only"),
            ("REFUSED REFUSED", "refused_reply", "threshold_only"),
            ("TIMEOUT TIMEOUT", "next_batch", "failure_or_threshold"),
            ("NODATA SERVFAIL", "negative_reply", "threshold_only"),
            ("NXDOMAIN NODATA", "next_batch", "conditional_or_threshold"),
            (
                "NXDOMAIN IP=192.0.2.1",
                "next_batch",
                "conditional_or_threshold",
            ),
        ] {
            let sample = run(&p, "a.test", "A", &format!("{row}\nNXDOMAIN")).unwrap();
            assert_eq!(sample["batches"][0]["possibilities"][0]["action"], action);
            assert_eq!(sample["batches"][1]["trigger"], trigger);
            assert_eq!(
                sample["batches"][1]["possibilities"][0]["action"],
                "negative_reply"
            );
            assert_eq!(sample["final"], "unknown");
        }
        p["upstream_groups"][0]["retry_rcodes"] = json!([]);
        let sample = run(&p, "a.test", "A", "NXDOMAIN NXDOMAIN").unwrap();
        assert_eq!(sample["batches"][1]["state"], "missing");
        assert_eq!(sample["batches"][1]["trigger"], "threshold_only");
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
        let s = run(
            &p,
            "group.test",
            "A",
            "IP=192.0.2.40 NODATA IP=192.0.2.1\nREFUSED IP=192.0.2.40 TIMEOUT",
        )
        .unwrap();
        let choices = &s["batches"][0]["possibilities"];
        assert_eq!(choices.as_array().unwrap().len(), 3);
        assert_eq!(choices[1]["action"], "next_batch");
        assert_eq!(choices[2]["action"], "eligible");
        assert_eq!(s["batches"][1]["trigger"], "conditional_or_threshold");
        assert_eq!(s["batches"][1]["possibilities"][0]["action"], "drop");
        let s = run(&p, "group.test", "A", "REFUSED SERVFAIL TIMEOUT").unwrap();
        let choices = s["batches"][0]["possibilities"].as_array().unwrap();
        assert_eq!(choices.len(), 3);
        assert!(choices.iter().all(|p| p["action"] == "next_batch"));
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
            assert!(matches!(parse(text, 1), Err(INVALID)));
        }
        let exact = format!("{:512}", "TIMEOUT");
        assert!(parse(&exact, 1).is_ok());
        assert!(parse(&(exact + " "), 1).is_err());
        assert_eq!(
            run(&policy(), "plain.test", "A", "NODATA\nTIMEOUT"),
            Err(CONFLICT)
        );
        let rows = parse("TIMEOUT", 1).unwrap();
        let model: Policy = serde_json::from_value(policy()).unwrap();
        let config = model.compile().unwrap();
        let plugins = Plugins::load(&config, &model).unwrap();
        for bad in [
            json!({"route":"remote"}),
            json!({"route":"group","qtype":1,"lookup":{"upstreams":[]}}),
            json!({"route":"gray","qtype":1,"lookup":{"upstreams":[{}]}}),
            json!({"route":"remote","qtype":1,"lookup":{"upstreams":[{"parallel":[]}]}}),
            json!({"route":"remote","qtype":1,"lookup":{"upstreams":[{"route":"local","transport":"dot","path":"direct"}]}}),
            json!({"route":"remote","qtype":1,"lookup":{"upstreams":[{"route":"remote","transport":"doh3","path":"socks5"}]}}),
        ] {
            assert_eq!(simulate(&plugins, &bad, &rows), Err(UNKNOWN));
        }
    }
}
