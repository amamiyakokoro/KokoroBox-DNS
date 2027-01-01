use super::*;
use crate::resolution::CACHE_QTYPES;

const EXAMPLE: &str = include_str!("../examples/policy.json");

fn policy() -> Value {
    serde_json::from_str(EXAMPLE).unwrap()
}

fn compile(value: Value) -> Result<Value, String> {
    let policy: Policy = serde_json::from_value(value).map_err(|e| e.to_string())?;
    policy.compile()
}

fn plugin<'a>(config: &'a Value, tag: &str) -> &'a Value {
    let plugins = config["plugins"].as_array().unwrap();
    let matches: Vec<_> = plugins.iter().filter(|p| p["tag"] == tag).collect();
    assert_eq!(matches.len(), 1, "{tag}");
    matches[0]
}

#[test]
fn suffix_response_ttl_preserves_legacy_and_validates_limits() {
    let mut p = policy();
    p["resolution"] = json!({"ddns_limits":["x.test 5"],"cache_entries":128});
    let before = compile(p.clone()).unwrap();
    p["resolution"]["cache_ttl_limits"] = json!([]);
    p["resolution"]["response_ttl_limits"] = json!([]);
    assert_eq!(compile(p.clone()).unwrap(), before);
    for field in ["response_ttl_limits", "cache_ttl_limits"] {
        let mut p = p.clone();
        for invalid in [
            json!(null),
            json!("private.test 1"),
            json!([false]),
            json!(["private.test 0"]),
            json!(["private.test 86401"]),
            json!(["private.test 1s"]),
            json!(["private.test +1"]),
            json!(["private.test 01"]),
            json!(["private.test  1"]),
            json!(["private.test 1\n"]),
            json!(["private.test 1", "Private.Test 2"]),
            json!(["*.test 2"]),
            json!(["one 1"]),
        ] {
            p["resolution"][field] = invalid;
            assert!(!compile(p.clone()).unwrap_err().contains("private.test"));
        }
        for (n, distinct, ok) in [(256, 32, true), (257, 1, false), (33, 33, false)] {
            let limits: Vec<_> = (0..n)
                .map(|i| format!("d{i}.test {}", 1 + i % distinct))
                .collect();
            p["resolution"][field] = json!(limits);
            assert_eq!(compile(p.clone()).is_ok(), ok);
        }
    }
}

#[test]
fn cache_suffix_ttl_compares_eligible_routes_and_keeps_response_caps_separate() {
    let mut p = policy();
    p["resolution"] = json!({"cache_ttl_limits":["Media.Test 12","fast.media.test 1","slow.fast.media.test 30","other.test 86400"]});
    assert!(compile(p.clone())
        .unwrap_err()
        .contains("requires an enabled cache"));
    p["resolution"]["remote_cache_entries"] = json!(128);
    let model: Policy = serde_json::from_value(p.clone()).unwrap();
    let check = crate::explain::checks::check;
    let cases = "www.SLOW.fast.media.test. A remote cache_suffix_ttl=1s cache_ttl=1s ttl=off
        x.other.test AAAA remote cache_suffix_ttl=86400s cache_ttl=86400s
        notmedia.test MX remote cache_suffix_ttl=unmatched cache_ttl=off
        x.cn A local cache=off cache_suffix_ttl=off cache_ttl=off
        localhost A loopback cache_suffix_ttl=none cache_ttl=none";
    assert_eq!(check(&model, cases).unwrap()["passed"], 5);
    let wrong = check(&model, "x.media.test A remote cache_suffix_ttl=2s").unwrap();
    assert_eq!(wrong["failures"][0]["cache_suffix_ttl"], "12s");
    assert_eq!(wrong["failures"][0]["expected_cache_suffix_ttl"], "2s");
    p["resolution"]["cache_ttl_max"] = json!(10);
    p["resolution"]["response_ttl_limits"] = json!(["media.test 3"]);
    p["resolution"]["ddns_limits"] = json!(["dyn.media.test 4"]);
    p["resolution"]["cache_bypass_rules"] = json!(["TXT media.test"]);
    p["records"] = json!({"redirects":["alias.test fast.media.test"]});
    p["ordered_rules"] = json!([
        "local full:disabled.media.test",
        "group:edge domain:group.media.test"
    ]);
    p["upstream_groups"] = json!([{"name":"edge","path":"remote","upstreams":[p["remote"]],"cache_entries":128,"cache_ttl_max":8}]);
    let model: Policy = serde_json::from_value(p.clone()).unwrap();
    let cases = "alias.test A remote cache_suffix_ttl=1s cache_ttl=1s ttl=3s
        group.media.test AAAA group:edge cache_suffix_ttl=12s cache_ttl=8s ttl=3s
        media.test A remote cache_suffix_ttl=12s cache_ttl=10s ttl=3s
        dyn.media.test A remote cache=bypass cache_suffix_ttl=off cache_ttl=off ddns=4s
        media.test TXT remote cache=bypass cache_suffix_ttl=off cache_ttl=off
        media.test CAA remote cache=bypass cache_suffix_ttl=off cache_ttl=off
        disabled.media.test A local cache=off cache_suffix_ttl=off cache_ttl=off";
    assert_eq!(check(&model, cases).unwrap()["passed"], 7);
    let changed = "media.test A remote cache_suffix_ttl=12s => remote cache_suffix_ttl=off";
    use crate::explain::checks::{evaluate, Version};
    assert_eq!(
        evaluate(&model, changed, Version::Rollback).unwrap()["passed"],
        1
    );
    p["resolution"]["cache_ttl_limits"] = json!([]);
    let cleared: Policy = serde_json::from_value(p).unwrap();
    assert_eq!(
        evaluate(&cleared, changed, Version::Candidate).unwrap()["passed"],
        1
    );
}

#[test]
fn suffix_response_ttl_retains_cache_and_intersects_other_caps() {
    let mut p = policy();
    p["resolution"] = json!({"response_ttl_limits":["media.test 90","api.media.test 10","slow.media.test 300","Other.Test 86400"],
        "cache_entries":128,"cache_ttl_max":50,"response_ttl_max":60,
        "ddns_limits":["dyn.media.test 1","api.media.test 30"],"cache_bypass_types":["MX"]});
    p["records"] =
        json!({"redirects":["alias.test api.media.test"],"hosts":["local.media.test 192.0.2.5"]});
    p["ordered_rules"] = json!([
        "local full:api.media.test",
        "group:edge domain:media.test",
        "nodata full:stop.test"
    ]);
    p["upstream_groups"] =
        json!([{"name":"edge","path":"remote","upstreams":[p["remote"]],"response_ttl_max":20}]);
    let model = serde_json::from_value(p.clone()).unwrap();
    let cases = "media.test A group:edge cache=eligible suffix_ttl=90s ttl=20s cache_ttl=50s
        x.slow.media.test AAAA group:edge cache=eligible suffix_ttl=90s ttl=20s
        api.media.test A local cache=bypass suffix_ttl=10s ddns=30s ttl=10s
        alias.test TXT local cache=bypass suffix_ttl=10s ttl=10s
        dyn.media.test A group:edge cache=bypass suffix_ttl=90s ddns=1s ttl=1s
        local.media.test A static suffix_ttl=none ttl=none
        stop.test A empty suffix_ttl=none ttl=none
        notmedia.test A remote cache=eligible suffix_ttl=unmatched ttl=60s
        x.OTHER.test. MX remote cache=bypass suffix_ttl=86400s ttl=60s";
    let report = crate::explain::checks::check(&model, cases).unwrap();
    assert_eq!(report["passed"], 9, "{report}");
    let wrong =
        crate::explain::checks::check(&model, "media.test A group:edge suffix_ttl=20s").unwrap();
    assert_eq!(wrong["failures"][0]["suffix_ttl"], "90s");
    assert_eq!(wrong["failures"][0]["expected_suffix_ttl"], "20s");
    assert!(!wrong.to_string().contains("media.test"));
    p["ordered_rules"] = json!(["fallback domain:media.test", "gray domain:other.test"]);
    p["resolution"]["local_ips"] = json!(["192.0.2.0/24"]);
    p["filter"] = json!({"enabled":true,"rules":[],"cname_domains":["tracking.example"]});
    let model = serde_json::from_value(p.clone()).unwrap();
    let mixed = "media.test A fallback cache=eligible suffix_ttl=90s ttl=60s
        api.media.test AAAA fallback cache=bypass suffix_ttl=10s ttl=10s
        other.test A gray cache=eligible suffix_ttl=86400s ttl=60s";
    let report = crate::explain::checks::check(&model, mixed).unwrap();
    assert_eq!(report["passed"], 3, "{report}");
    let mut p = policy();
    p["resolution"] = json!({"response_ttl_limits":["standalone.test 1"]});
    let model = serde_json::from_value(p).unwrap();
    assert_eq!(crate::explain::checks::check(&model,"standalone.test HTTPS remote cache=off suffix_ttl=1s ttl=1s ddns=off\noutside.test A remote suffix_ttl=unmatched ttl=off").unwrap()["passed"],2);
    let model = serde_json::from_value(policy()).unwrap();
    assert_eq!(
        crate::explain::checks::check(&model, "example.test A remote suffix_ttl=off ttl=off")
            .unwrap()["passed"],
        1
    );
}

#[test]
fn ddns_limits_validate_boundaries_and_preserve_legacy_output() {
    let mut p = policy();
    p["resolution"] = json!({"ddns_domains":["Dyn.Test"],"ddns_ttl":30});
    let original = compile(p.clone()).unwrap();
    p["resolution"]["ddns_limits"] = json!([]);
    assert_eq!(compile(p.clone()).unwrap(), original);
    p["resolution"] = json!({"ddns_limits":["dyn.test 30"]});
    assert_eq!(compile(p.clone()).unwrap(), original);
    for bad in [
        json!(null),
        json!("a.test 1"),
        json!([1]),
        json!(["private.test 1", "Private.test 1"]),
        json!(["private.test 1", "PRIVATE.TEST 2"]),
        json!(["private.test 0"]),
        json!(["private.test 3601"]),
        json!(["private.test 01"]),
        json!(["private.test +1"]),
        json!(["private.test 1s"]),
        json!(["private.test  1"]),
        json!(["private.test\t1"]),
        json!(["private.test 1 2"]),
        json!(["private.test. 1"]),
        json!(["private.test 1\n"]),
        json!(["*.test 1"]),
        json!(["single 1"]),
    ] {
        p["resolution"]["ddns_limits"] = bad;
        assert!(!compile(p.clone()).unwrap_err().contains("private.test"));
    }
    p["resolution"] =
        json!({"ddns_domains":["Dyn.Test"],"ddns_ttl":30,"ddns_limits":["dyn.test 10"]});
    assert!(compile(p.clone()).is_err());
    for (n, distinct, ok) in [(256, 32, true), (257, 1, false), (33, 33, false)] {
        let rows: Vec<_> = (0..n)
            .map(|i| format!("d{i}.test {}", 1 + i % distinct))
            .collect();
        p["resolution"] = json!({"ddns_limits":rows});
        assert_eq!(compile(p.clone()).is_ok(), ok);
    }
}

#[test]
fn ddns_limits_take_minimum_after_redirect_and_bypass_storage() {
    let mut p = policy();
    p["resolution"] = json!({"cache_entries":128,"cache_ttl_max":2,"ddns_domains":["dyn.test"],"ddns_ttl":20,
        "ddns_limits":["Fast.Dyn.test 1","slow.dyn.test 3600","other.test 3600","x.cn 1"],
        "cache_bypass_types":["TXT"],"response_ttl_max":10});
    p["records"] =
        json!({"redirects":["alias.test fast.dyn.test"],"hosts":["desk.dyn.test 192.0.2.9"]});
    p["ordered_rules"] = json!(["local domain:fast.dyn.test"]);
    let model = serde_json::from_value(p.clone()).unwrap();
    let cases = "fast.dyn.test A local 1 cache=bypass cache_ttl=off ddns=1s ttl=1s
        v.fast.DYN.test AAAA local cache=bypass ddns=1s ttl=1s
        alias.test A local cache=bypass ddns=1s ttl=1s
        slow.dyn.test TXT remote cache=bypass ddns=20s ttl=10s
        notfast.dyn.test A remote cache=bypass ddns=20s ttl=10s
        other.test AAAA remote cache=bypass ddns=3600s ttl=10s
        desk.dyn.test A static cache=none ddns=none ttl=none
        notdyn.test A remote cache=eligible cache_ttl=2s ddns=unmatched ttl=10s
        x.cn AAAA local cache=bypass ddns=1s ttl=1s";
    let report = crate::explain::checks::check(&model, cases).unwrap();
    assert_eq!(report["passed"], 9, "{report}");
    p["resolution"] = json!({"ddns_limits":["fast.dyn.test 1","dyn.test 20"]});
    let model = serde_json::from_value(p).unwrap();
    let report =
        crate::explain::checks::check(&model, "fast.dyn.test A local cache=off ddns=1s ttl=1s")
            .unwrap();
    assert_eq!(report["passed"], 1, "{report}");
}

#[test]
fn srv_records_and_forwarding_preserve_service_semantics() {
    let mut p = policy();
    p["records"] = json!({"local_rr":[
        "_SIP._TCP.home.arpa 0 SRV 65535 0 1 SIP.home.arpa",
        "_sip._tcp.home.arpa 0 SRV 0 65535 65535 spare.home.arpa",
        "_sip._tcp.home.arpa 25 TXT companion",
        "_sip._udp.home.arpa 86400 SRV 0 0 0 .",
        "_dns._udp.home.arpa 60 SRV 0 0 53 ns.home.arpa",
        "_off._tcp.home.arpa 60 TXT hello"]});
    p["filter"] = json!({"enabled":true,"rules":["||_dns._udp.home.arpa^$dnstype=SRV"]});
    p["ordered_rules"] = json!([
        "local qtype:SRV full:_sip._tcp.video.test",
        "remote domain:video.test"
    ]);
    p["resolution"] = json!({"cache_entries":256,"cache_bypass_types":["SRV"]});
    let cfg = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&cfg, "local_rr")["args"]["rules"][0],
        "_sip._tcp.home.arpa. 0 IN SRV 65535 0 1 sip.home.arpa."
    );
    let model = serde_json::from_value(p).unwrap();
    let plan = crate::explain::predict(&model, "_SIP._TCP.home.arpa.", "33").unwrap();
    assert_eq!(plan["local_rr"], json!({"count":2,"ttl":0,"srv":"targets"}));
    assert!(!plan.to_string().contains("spare.home.arpa"));
    let cases = "_sip._tcp.home.arpa SRV static local_rr=0s srv=targets via=none
        _sip._tcp.home.arpa TXT static local_rr=25s srv=none
        _sip._udp.home.arpa SRV static local_rr=86400s srv=unavailable
        _off._tcp.home.arpa SRV static local_rr=nodata srv=none
        _dns._udp.home.arpa SRV blocked srv=none
        _dns._udp.home.arpa A static local_rr=nodata
        _other._tcp.home.arpa SRV refused srv=none
        _sip._tcp.video.test 33 local 1 cache=bypass srv=none
        _sip._tcp.video.test TXT remote 2 cache=eligible";
    let check = |s: &str| crate::explain::checks::check(&model, s);
    let report = check(cases).unwrap();
    assert_eq!(report["passed"], 9, "{report}");
    let mismatch = check("_sip._udp.home.arpa SRV static srv=targets").unwrap();
    assert_eq!(mismatch["failures"][0]["srv"], "unavailable");
    for bad in ["srv=healthy", "srv=targets srv=none", "srv=", "srv=TARGETS"] {
        assert!(check(&format!("_sip._tcp.home.arpa SRV static {bad}")).is_err());
    }
}

#[test]
fn srv_rejects_invalid_owners_targets_fields_and_mixed_availability() {
    let mut p = policy();
    for owner in [
        "sip.test",
        "sip._tcp.zone.test",
        "_sip._tcp",
        "_sip._sctp.zone.test",
        "_sip._udp.192.0.2.1",
        "_sip._udp._zone.test",
        "_sip._tcp.test.localhost",
    ] {
        p["records"] = json!({"local_rr":[format!("{owner} 1 SRV 0 1 443 private.test")]});
        assert!(compile(p.clone()).is_err(), "{owner}");
    }
    let row = |s: &str| format!("_api._tcp.zone.test 60 SRV {s}");
    for data in [
        "65536 0 1 x.test",
        "0 65536 1 x.test",
        "0 0 65536 x.test",
        "0 -1 1 x.test",
        "0 0 +1 x.test",
        "1 0 0 .",
        "0 0 0 x.test",
        "0 0 1 .",
        "1 1 1 192.0.2.8",
        "1 1 2 private.test.",
        "0 2 3 _alias.test",
        "0 1 2 x.test extra",
        "0 1 2",
        "0 1  2 x.test",
        "0 1 2 x.test\n$INCLUDE x",
    ] {
        p["records"] = json!({"local_rr":[row(data)]});
        let err = compile(p.clone()).unwrap_err();
        assert!(
            err.contains("records.local_rr[0]") && !err.contains("private.test"),
            "{err}"
        );
    }
    let unavailable = row("0 0 0 .");
    let a = row("1 0 80 x.test");
    for rows in [
        json!([a, unavailable]),
        json!([unavailable, a]),
        json!([a, row("01 00 080 X.TEST")]),
    ] {
        p["records"] = json!({"local_rr":rows});
        assert!(compile(p.clone())
            .unwrap_err()
            .contains("records.local_rr[1]"));
    }
}

#[test]
fn local_addresses_with_ttl_are_exact_terminal_and_counted_per_family() {
    let mut p = policy();
    p["records"] = json!({
        "local_rr":["Dual.Home.Arpa 0 A 192.0.2.1","dual.home.arpa 0 A 192.0.2.2",
            "dual.home.arpa 86400 AAAA 2001:0DB8:0::1","dual.home.arpa 60 TXT ok",
            "v4.home.arpa 15 A 192.0.2.3","blocked.test 7 A 192.0.2.4"],
        "hosts":["other.home.arpa 192.0.2.5"], "ptr_from_hosts":true,
        "ptr":["192.0.2.1 dual.home.arpa"],
        "wildcard_hosts":["*.home.arpa 192.0.2.6 2001:db8::6"],
        "redirects":["go.home.arpa dual.home.arpa"]});
    p["filter"] = json!({"enabled":true,"rules":["blocked.test"]});
    p["resolution"] =
        json!({"suppress_upstream_aaaa":true,"cache_entries":128,"response_ttl_max":1});
    p["ordered_rules"] = json!(["remote domain:home.arpa"]);
    let cfg = compile(p.clone()).unwrap();
    let rules = &plugin(&cfg, "local_rr")["args"]["rules"];
    assert_eq!(rules[0], "dual.home.arpa. 0 IN A 192.0.2.1");
    assert_eq!(rules[2], "dual.home.arpa. 86400 IN AAAA 2001:db8::1");
    let model: Policy = serde_json::from_value(p.clone()).unwrap();
    let cases = "dual.home.arpa A static local_rr=0s local_count=2 via=none cache=none ttl=none
        go.home.arpa 28 static local_count=1 local_rr=86400s
        dual.home.arpa TXT static local_count=1 local_rr=60s
        v4.home.arpa AAAA static local_rr=nodata local_count=0
        dual.home.arpa HTTPS static local_rr=nodata local_count=0
        blocked.test A blocked local_count=none
        other.home.arpa A static local_rr=none local_count=none
        wildcard.home.arpa A static local_count=none
        1.2.0.192.in-addr.arpa PTR static_ptr local_count=none
        2.2.0.192.in-addr.arpa PTR refused local_count=none
        normal.test A remote local_count=none";
    let check = |input: &str| crate::explain::checks::check(&model, input);
    let report = check(cases).unwrap();
    assert_eq!(report["passed"], 11, "{report}");
    let failures=check("dual.home.arpa A static local_count=1\nv4.home.arpa AAAA static local_count=none\nother.home.arpa A static local_count=0").unwrap();
    for (i, n) in ["2", "0", "none"].iter().enumerate() {
        assert_eq!(failures["failures"][i]["local_count"], *n);
    }
    assert!(!failures.to_string().contains("192.0.2."));
    for bad in ["00", "-1", "1.5", "5", "", "2 local_count=2"] {
        assert!(check(&format!("dual.home.arpa A static local_count={bad}")).is_err());
    }
    p["records"]["disable_hosts"] = json!(true);
    let disabled = serde_json::from_value(p).unwrap();
    let plan = crate::explain::predict(&disabled, "DUAL.home.arpa.", "A").unwrap();
    assert_eq!(plan["local_rr"], json!({"count":2,"ttl":0}));
    assert!(!plan.to_string().contains("192.0.2."));
}

#[test]
fn local_addresses_reject_ambiguous_owners_and_invalid_rrsets() {
    let mut p = policy();
    for bad in [
        "0 A ::1",
        "0 AAAA 192.0.2.1",
        "5 AAAA ::ffff:192.0.2.2",
        "1 A 0.0.0.0",
        "1 AAAA ::",
        "1 A 255.255.255.255",
        "1 AAAA ff02::1",
        "1 A 224.0.0.1",
        "1 A 192.0.2.1 192.0.2.2",
        "1 A 192.0.2.1;",
        "86401 A 192.0.2.1",
        "1 AAAA fe80::1%en0",
    ] {
        p["records"] = json!({"local_rr":[format!("dual.test {bad}")]});
        let msg = compile(p.clone()).unwrap_err();
        assert!(
            msg.contains("records.local_rr[0]") && !msg.contains(bad),
            "{msg}"
        );
    }
    for bad in [
        json!(["_service.test 30 A 192.0.2.1"]),
        json!(["x.test 1 A 192.0.2.1", "X.test 2 A 192.0.2.2"]),
        json!(["x.test 1 AAAA 2001:db8::1", "X.test 1 AAAA 2001:0DB8:0::1"]),
    ] {
        p["records"] = json!({"local_rr":bad});
        assert!(compile(p.clone()).is_err());
    }
    for disabled in [false, true] {
        p["records"] = json!({"local_rr":["x.test 10 AAAA 2001:db8::11"],
            "hosts":["X.TEST 192.0.2.1"],"disable_hosts":disabled});
        let msg = compile(p.clone()).unwrap_err();
        assert!(
            msg.contains("records.local_rr[0]: local address conflicts"),
            "{msg}"
        );
    }
    let mut rows: Vec<_> = (1..=4)
        .map(|i| format!("x.test 60 A 192.0.2.{i}"))
        .collect();
    p["records"] = json!({"local_rr":rows});
    let model = serde_json::from_value(p.clone()).unwrap();
    assert_eq!(
        crate::explain::checks::check(&model, "x.test A static local_count=4").unwrap()["passed"],
        1
    );
    rows.push("x.test 60 A 192.0.2.5".into());
    p["records"]["local_rr"] = json!(rows);
    assert!(compile(p).unwrap_err().contains("records.local_rr[4]"));
}

#[test]
fn local_caa_exact_sets_are_private_and_follow_dispatch() {
    let mut p = policy();
    p["records"] = json!({"hosts":["office.home.arpa 192.0.2.7","other.test 192.0.2.8"],
        "redirects":["alias.home.arpa office.home.arpa"],"wildcard_hosts":["*.lab.test 192.0.2.1"],
        "local_rr":["Office.home.arpa 0 CAA 0 issue Private.TEST","office.home.arpa 0 CAA 128 issuewild ;",
            "office.home.arpa 2 HTTPS 1 .", "node.lab.test 86400 CAA 0 issue ;",
            "hidden.test 20 CAA 0 issue hidden.test","other.test 5 TXT txt"]});
    p["filter"] = json!({"enabled":true,"rules":["||hidden.test^$dnstype=CAA"]});
    p["ordered_rules"] = json!(["remote qtype:CAA domain:lab.test"]);
    let cfg = compile(p.clone()).unwrap();
    let rr = &plugin(&cfg, "local_rr")["args"]["rules"];
    assert_eq!(
        rr[0],
        r#"office.home.arpa. 0 IN CAA 0 issue "private.test""#
    );
    assert_eq!(rr[1], r#"office.home.arpa. 0 IN CAA 128 issuewild ";""#);
    let model = serde_json::from_value(p.clone()).unwrap();
    let plan = crate::explain::predict(&model, "office.home.arpa", "CAA").unwrap();
    assert_eq!(
        plan["local_rr"],
        json!({"count":2,"ttl":0,"caa":{"issue":1,"issuewild":1}})
    );
    let check = |s: &str| crate::explain::checks::check(&model, s);
    let result=check("office.home.arpa CAA static caa=128:issuewild:;,0:issue:PRIVATE.test local_rr=0s local_count=2 cache=none via=none
        alias.home.arpa 257 static caa=0:issue:private.test,128:issuewild:;
        office.home.arpa A static local_rr=none
        office.home.arpa HTTPS static binding=owner
        other.test CAA static local_rr=none
        node.lab.test CAA static local_rr=86400s caa=0:issue:;
        node.lab.test A static local_rr=nodata
        hidden.test CAA blocked
        elsewhere.lab.test CAA static local_rr=none
        unknown.home.arpa CAA refused").unwrap();
    assert_eq!(result["passed"], 10, "{result}");
    for wrong in [
        "0:issue:wrong.test,128:issuewild:;",
        "0:issue:private.test",
        "128:issue:private.test,128:issuewild:;",
        "0:issue:private.test,128:issuewild:;,0:issue:extra.test",
    ] {
        let bad = check(&format!("office.home.arpa CAA static caa={wrong}")).unwrap();
        assert_eq!(bad["failures"][0]["caa_mismatch"], true);
        assert!(!json!([plan, bad, result]).to_string().contains(".test"));
    }
    for name in ["other.test", "hidden.test", "absent.test"] {
        let bad = check(&format!("{name} CAA static caa=0:issue:private.test")).unwrap();
        assert_eq!(bad["failures"][0]["caa_mismatch"], true);
    }
    for invalid in [
        "CAA static caa=",
        "CAA static caa=0:issue:private.test,",
        "CAA static caa=0:issue:; caa=0:issue:;",
        "CAA static caa=0:issue:;,128:issue:a.test",
        "CAA static caa=0:issue:a.test,0:issue:A.test",
        "CAA static caa=0:issue:a.test,0:issue:b.test,0:issue:c.test,0:issue:d.test,0:issue:e.test",
        "CAA remote caa=0:issue:;",
        "A static caa=0:issue:;",
    ] {
        assert!(
            check(&format!("office.home.arpa {invalid}")).is_err(),
            "{invalid}"
        );
    }
    p["records"]["disable_hosts"] = json!(true);
    let disabled = serde_json::from_value(p).unwrap();
    assert_eq!(
        crate::explain::predict(&disabled, "office.home.arpa", "CAA").unwrap()["local_rr"],
        plan["local_rr"]
    );
}

#[test]
fn local_caa_rejects_ambiguous_or_unsafe_zone_data() {
    let mut p = policy();
    for invalid in [
        "1 issue ca.test",
        "0128 issue ca.test",
        "0 iodef ca.test",
        "0 ISSUE ca.test",
        "0 issue ca.test.",
        "0 issue  ca.test",
        "0 issue ca.test;",
        "0 issue ca.test; accounturi=x",
        "0 issue 192.0.2.1",
        "0 issue ; extra",
        "0 issue \"ca.test\"",
        "0 issue *.test",
        "0 issue a\\b.test",
        "0 issue \n$ORIGIN secret.test",
    ] {
        p["records"] = json!({"local_rr":[format!("site.test 0 CAA {invalid}")]});
        assert!(compile(p.clone()).is_err(), "{invalid}");
    }
    for row in [
        "site.test 0 CAA 128 issue CA.test",
        "site.test 0 CAA 0 issue ;",
        "site.test 1 CAA 0 issuewild ;",
        "_service.test 0 CAA 0 issue ca.test",
        "site.test 86401 CAA 0 issue b.test",
    ] {
        p["records"] = json!({"local_rr":["site.test 0 CAA 0 issue ca.test",row]});
        assert!(compile(p.clone()).is_err(), "{row}");
    }
    let mut rows = Vec::new();
    for i in 1..=5 {
        rows.push(format!("site.test 0 CAA 0 issue ca{i}.test"));
        p["records"] = json!({"local_rr":rows});
        assert_eq!(compile(p.clone()).is_ok(), i <= 4);
    }
}

#[test]
fn local_bindings_remain_terminal_and_coexist_with_hosts() {
    let mut p = policy();
    p["records"] = json!({"hosts":["office.home.arpa 192.0.2.9","legacy.test 192.0.2.10"],
        "wildcard_hosts":["*.lab.test 192.0.2.11"],"redirects":["alias.home.arpa office.home.arpa"],
        "local_rr":["office.home.arpa 0 HTTPS 1 . port=8443 alpn=h2,h3",
          "Office.Home.Arpa 0 HTTPS 2 Secret.Test port=65535",
          "_dns.home.arpa 86400 SVCB 65535 secret.test alpn=doq",
          "node.lab.test 22 HTTPS 1 .", "legacy.test 5 TXT hi","hidden.test 60 SVCB 1 ."]});
    p["filter"] = json!({"enabled":true,"rules":["||hidden.test^$dnstype=SVCB"]});
    p["ordered_rules"] = json!(["remote domain:home.arpa", "remote domain:lab.test"]);
    let cfg = compile(p.clone()).unwrap();
    let emitted = &plugin(&cfg, "local_rr")["args"]["rules"];
    assert_eq!(
        emitted[0],
        "office.home.arpa. 0 IN HTTPS 1 . alpn=h2,h3 port=8443"
    );
    assert_eq!(
        emitted[1],
        "office.home.arpa. 0 IN HTTPS 2 secret.test. port=65535"
    );
    let model: Policy = serde_json::from_value(p.clone()).unwrap();
    let plan = crate::explain::predict(&model, "OFFICE.home.arpa.", "HTTPS").unwrap();
    assert_eq!(
        plan["local_rr"],
        json!({"count":2,"ttl":0,"binding":"mixed"})
    );
    for private in ["secret.test", "8443", "h2"] {
        assert!(!plan.to_string().contains(private));
    }
    let cases =
        "office.home.arpa HTTPS static binding=mixed local_count=2 local_rr=0s cache=none via=none
        alias.home.arpa 65 static binding=mixed
        office.home.arpa SVCB static local_rr=nodata binding=none
        office.home.arpa A static local_rr=none binding=none
        _dns.home.arpa 64 static binding=target local_rr=86400s
        node.lab.test HTTPS static binding=owner
        node.lab.test A static local_rr=nodata
        legacy.test HTTPS static local_rr=none binding=none
        hidden.test SVCB blocked binding=none
        elsewhere.test SVCB remote binding=none";
    let check = crate::explain::checks::check;
    assert_eq!(check(&model, cases).unwrap()["passed"], 10);
    let mismatch = check(&model, "office.home.arpa HTTPS static binding=target").unwrap();
    assert_eq!(mismatch["failures"][0]["binding"], "mixed");
    assert_eq!(mismatch["failures"][0]["expected_binding"], "target");
    p["records"]["disable_hosts"] = json!(true);
    let model = serde_json::from_value(p).unwrap();
    assert_eq!(check(&model,"office.home.arpa A static local_rr=nodata\noffice.home.arpa HTTPS static binding=mixed").unwrap()["passed"],2);
}

#[test]
fn local_bindings_reject_unsupported_parameters_and_conflicts() {
    let mut p = policy();
    for bad in [
        "0 other.test",
        "0 .",
        "01 .",
        "+1 .",
        "65536 .",
        "1",
        "1  .",
        "1 other.test.",
        "1 192.0.2.1",
        "1 localhost",
        "1 x.localhost",
        "1 _dns.other.test",
        "1 . alpn=h2,",
        "1 . alpn=h2,h2",
        "1 . alpn=h2 alpn=h3",
        "1 . alpn=",
        "1 . alpn=h2;bad",
        "1 . alpn=a,b,c,d,e,f,g,h,i",
        "1 . alpn=abcdefghijklmnopqrstuvwxyz1234567",
        "1 . port=0",
        "1 . port=01",
        "1 . port=65536",
        "1 . port=1 port=1",
        "1 . ipv4hint=192.0.2.1",
        "1 . mandatory=alpn",
        "1 . ech=a",
        "1 .\nother.test 1 TXT abc",
    ] {
        p["records"] = json!({"local_rr":[format!("private.test 1 HTTPS {bad}")]});
        let error = compile(p.clone()).unwrap_err();
        assert!(
            error.contains("records.local_rr[0]") && !error.contains("private.test"),
            "{bad}"
        );
    }
    for rows in [
        json!(["_dns.home.arpa 1 SVCB 1 ."]),
        json!(["x.test 1 HTTPS 1 .", "x.test 2 HTTPS 2 ."]),
        json!([
            "x.test 2 SVCB 1 Foo.test port=1 alpn=h2",
            "X.test 2 SVCB 1 foo.test alpn=h2 port=1"
        ]),
    ] {
        p["records"] = json!({"local_rr":rows});
        assert!(compile(p.clone()).is_err());
    }
    let mut rows: Vec<_> = (1..=4)
        .map(|n| format!("a.test 1 HTTPS {n} . port=1"))
        .collect();
    p["records"] = json!({"local_rr":rows});
    compile(p.clone()).unwrap();
    rows.push("a.test 1 HTTPS 5 .".to_owned());
    p["records"]["local_rr"] = json!(rows);
    assert!(compile(p).unwrap_err().contains("records.local_rr[4]"));
}

#[test]
fn local_mx_distinguishes_null_missing_and_preference_ties() {
    let mut p = policy();
    p["records"] = json!({"hosts":["site.home.arpa 192.0.2.7","host.test 192.0.2.9"],
        "local_rr":["site.home.arpa 0 MX 0 .","site.home.arpa 30 TXT companion",
        "mail.test 86400 MX 100 spare.test","mail.test 86400 MX 20 First.Test",
        "mail.test 86400 MX 20 second.test","mail.test 86400 MX 65535 last.test",
        "miss.test 60 TXT local","zero.test 60 MX 00 mx.test","hidden.test 1 MX 0 ."],
        "redirects":["alias.home.arpa site.home.arpa"]});
    p["filter"] = json!({"enabled":true,"rules":["||hidden.test^$dnstype=MX"]});
    p["ordered_rules"] = json!(["remote qtype:MX domain:home.arpa"]);
    let cfg = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&cfg, "local_rr")["args"]["rules"][0],
        "site.home.arpa. 0 IN MX 0 ."
    );
    let model = serde_json::from_value(p).unwrap();
    let rr = |name: &str| crate::explain::predict(&model, name, "MX").unwrap()["local_rr"].clone();
    assert_eq!(
        rr("site.home.arpa"),
        json!({"count":1,"ttl":0,"mx":{"mode":"null"}})
    );
    assert_eq!(
        rr("mail.test"),
        json!({"count":4,"ttl":86400,"mx":{"mode":"targets","minimum":20,"preferred":2}})
    );
    assert_eq!(
        rr("zero.test")["mx"],
        json!({"mode":"targets","minimum":0,"preferred":1})
    );
    assert_eq!(rr("miss.test"), json!({"count":0,"ttl":null}));
    let check = |s: &str| crate::explain::checks::check(&model, s);
    let result=check("site.home.arpa MX static mx=null local_rr=0s local_count=1 via=none
        alias.home.arpa 15 static mx=null
        site.home.arpa A static local_rr=none
        site.home.arpa TXT static local_rr=30s
        mail.test MX static mx=65535:last.test,20:second.test,100:SPARE.test,20:first.test local_count=4 local_rr=86400s
        zero.test MX static mx=0:mx.test
        hidden.test MX blocked
        miss.test MX static local_rr=nodata local_count=0").unwrap();
    assert_eq!(result["passed"], 8, "{result}");
    let bad = check(
        "mail.test MX static mx=65535:last.test,20:second.test,101:spare.test,20:first.test
        mail.test MX static mx=65535:last.test,20:second.test,100:spare.test,20:wrong.test
        mail.test MX static mx=20:second.test
        site.home.arpa MX static mx=0:mx.test
        zero.test MX static mx=null
        hidden.test MX static mx=null
        miss.test MX static mx=null
        host.test MX static mx=null
        unknown.test MX static mx=null",
    )
    .unwrap();
    assert_eq!(bad["passed"], 0);
    assert!(bad["failures"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["mx_mismatch"] == true));
    assert!(!json!([result, bad, rr("mail.test")])
        .to_string()
        .contains(".test"));
    for case in [
        "MX static mx=",
        "MX static mx=0:.",
        "MX static mx=null,10:mx.test",
        "MX static mx=null mx=null",
        "MX static mx=1:a.test,01:A.test",
        "MX static mx=65536:a.test",
        "MX static mx=-1:x.test",
        "MX static mx=10:host",
        "MX static mx=10:a.test,",
        "MX static mx=0:a.test,1:b.test,2:c.test,3:d.test,4:e.test",
        "MX remote mx=null",
        "A static mx=null",
        "MX static mx=null caa=0:issue:;",
    ] {
        assert!(check(&format!("site.home.arpa {case}")).is_err(), "{case}");
    }
}

#[test]
fn local_mx_null_is_exclusive_in_both_orders() {
    let mut p = policy();
    for rows in [
        json!(["x.test 1 MX 1 ."]),
        json!(["x.test 1 MX 00 ."]),
        json!(["x.test 1 MX 0 .."]),
        json!(["x.test 1 MX 0 .", "x.test 1 MX 0 ."]),
        json!(["X.test 1 MX 0 .", "x.test 1 MX 0 mx.test"]),
        json!(["x.test 1 MX 10 mx.test", "x.test 1 MX 0 ."]),
    ] {
        p["records"] = json!({"local_rr":rows});
        assert!(compile(p.clone()).is_err(), "{rows}");
    }
}

#[test]
fn local_rr_is_optional_typed_and_terminal() {
    let mut p = policy();
    let ordinary = compile(p.clone()).unwrap();
    p["records"] = json!({"local_rr":[]});
    assert_eq!(compile(p.clone()).unwrap(), ordinary);
    p["records"] = json!({"hosts":["mail.home.arpa 192.0.2.1"],
        "wildcard_hosts":["*.home.arpa 192.0.2.2"],
        "local_rr":["Mail.home.arpa 0 TXT check  value", "mail.home.arpa 0 TXT SECOND",
            "mail.home.arpa 86400 MX 65535 Relay.Home.Arpa",
            "_dmarc.home.arpa 60 TXT v=DMARC1; p=reject",
            "only.home.arpa 30 MX 0 relay.home.arpa","hidden.test 30 TXT hidden-content"],
        "redirects":["alias.home.arpa only.home.arpa"]});
    p["filter"] = json!({"enabled":true,"rules":["hidden.test"]});
    p["resolution"] = json!({"cache_entries":128,"response_ttl_max":1});
    p["ordered_rules"] = json!(["remote domain:home.arpa"]);
    let cfg = compile(p.clone()).unwrap();
    let items = &plugin(&cfg, "local_rr")["args"]["rules"];
    assert_eq!(items[0], "mail.home.arpa. 0 IN TXT \"check  value\"");
    assert_eq!(
        items[2],
        "mail.home.arpa. 86400 IN MX 65535 relay.home.arpa."
    );
    let model: Policy = serde_json::from_value(p.clone()).unwrap();
    let plan = crate::explain::predict(&model, "Mail.home.arpa.", "TXT").unwrap();
    assert_eq!(plan["local_rr"], json!({"count":2,"ttl":0}));
    assert!(!plan.to_string().contains("check  value"));
    let cases = "mail.home.arpa TXT static local_rr=0s via=none cache=none ttl=none
        mail.home.arpa MX static local_rr=86400s
        mail.home.arpa A static local_rr=none
        _dmarc.home.arpa TXT static local_rr=60s
        alias.home.arpa MX static local_rr=30s
        only.home.arpa AAAA static local_rr=nodata
        only.home.arpa TXT static local_rr=nodata
        hidden.test TXT blocked local_rr=none
        normal.test TXT remote local_rr=none";
    assert_eq!(
        crate::explain::checks::check(&model, cases).unwrap()["passed"],
        9
    );
    for bad in ["00s", "86401s", "-1s", "off", "5", "0s local_rr=0s"] {
        assert!(crate::explain::checks::check(
            &model,
            &format!("mail.home.arpa TXT static local_rr={bad}")
        )
        .is_err());
    }
    p["records"]["disable_hosts"] = json!(true);
    let model = serde_json::from_value(p.clone()).unwrap();
    assert_eq!(
        crate::explain::checks::check(
            &model,
            "mail.home.arpa A static local_rr=nodata\nmail.home.arpa TXT static local_rr=0s"
        )
        .unwrap()["passed"],
        2
    );
    p["records"]["redirects"] = json!(["mail.home.arpa only.home.arpa"]);
    assert!(compile(p).is_err());
}

#[test]
fn local_soa_is_exact_and_serial_zero_requires_evidence() {
    let mut p = policy();
    p["records"] = json!({"hosts":["zone.home.arpa 192.0.2.1"],
        "local_rr":["Zone.home.arpa 0 SOA Primary.test Admin.Office.test 0 1 2 3 4294967295",
            "zone.home.arpa 60 NS primary.test",
            "max.test 86400 SOA primary.test admin.office.test 4294967295 0 0 0 0",
            "empty.test 0 NS ns.test","filtered.test 1 SOA ns.test admin.zone.test 0 1 2 3 4"],
        "redirects":["alias.home.arpa zone.home.arpa"]});
    p["filter"] = json!({"enabled":true,"rules":["||filtered.test^$dnstype=SOA"]});
    p["ordered_rules"] = json!(["remote qtype:SOA domain:max.test"]);
    let config = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&config, "local_rr")["args"]["rules"][0],
        "zone.home.arpa. 0 IN SOA primary.test. Admin.office.test. 0 1 2 3 4294967295"
    );
    let model = serde_json::from_value(p.clone()).unwrap();
    let check = |s: &str| crate::explain::checks::check(&model, s);
    let info = crate::explain::predict(&model, "zone.home.arpa", "SOA").unwrap();
    assert_eq!(
        info["local_rr"],
        json!({"count":1,"ttl":0,"soa":{"serial":0,"refresh":1,"retry":2,"expire":3,"minimum":4294967295u32}})
    );
    assert!(!info.to_string().contains("primary.test") && !info.to_string().contains("Admin"));
    let r = check(
        "zone.home.arpa SOA static soa_serial=0 local_count=1 local_rr=0s cache=none
        alias.home.arpa 6 static soa=PRIMARY.test:Admin.office.test:0:1:2:3:4294967295
        zone.home.arpa A static local_rr=none
        zone.home.arpa NS static ns=primary.test
        max.test SOA static soa_serial=4294967295 local_rr=86400s
        child.max.test SOA remote
        child.zone.home.arpa SOA refused
        empty.test SOA static local_rr=nodata
        filtered.test SOA blocked",
    )
    .unwrap();
    assert_eq!(r["passed"], 9, "{r}");
    for name in ["max.test", "empty.test", "child.max.test", "filtered.test"] {
        let r = check(&format!("{name} SOA static soa_serial=0")).unwrap();
        assert_eq!(r["failures"][0]["soa_serial_mismatch"], true, "{r}");
    }
    for wrong in [
        "wrong.test:Admin.office.test:0:1:2:3:4294967295",
        "primary.test:admin.office.test:0:1:2:3:4294967295",
        "primary.test:Admin.office.test:0:1:2:3:1",
    ] {
        let r = check(&format!("zone.home.arpa SOA static soa={wrong}")).unwrap();
        assert_eq!(r["failures"][0]["soa_mismatch"], true);
        assert!(!["primary.test", "wrong.test", "office.test"]
            .iter()
            .any(|s| r.to_string().contains(s)));
    }
    for bad in [
        "A static soa_serial=1",
        "SOA local soa_serial=0",
        "SOA static soa_serial=1 soa_serial=0",
        "SOA static soa_serial=+0",
        "SOA static soa_serial=",
        "SOA static soa_serial=4294967296",
        "SOA static soa=ns.test:admin.office.test:0:1:2:3",
        "SOA static soa_serial=0 soa=ns.test:admin.office.test:0:1:2:3:4",
        "SOA static soa=ns.test:admin.office.test:0:1:2:3:4 soa_serial=1",
    ] {
        assert!(check(&format!("max.test {bad}")).is_err(), "{bad}");
    }
    p["records"]["disable_hosts"] = json!(true);
    let model = serde_json::from_value(p).unwrap();
    assert_eq!(
        crate::explain::checks::check(&model, "zone.home.arpa SOA static soa_serial=0").unwrap()
            ["passed"],
        1
    );
}

#[test]
fn local_soa_rejects_conflicts_and_nonliteral_data() {
    let mut p = policy();
    for data in [
        "ns.test Admin.zone.test 0 1 2 3 4 extra",
        "ns.test Admin.zone.test 0 +1 2 3 4",
        "ns.test Admin.zone.test 0 1 2 3 -1",
        "ns.test Admin.zone.test 0 1  3 4",
        "ns.test Admin.zone.test 0 1 2 3 4294967296",
        "ns.test Admin.zone.test 4294967296 1 2 3 4",
        "ns.test Admin.zone.test 0 1h 2 3 4",
        "ns.test Admin@zone.test 0 1 2 3 4",
        "ns.test Admin.zone.test. 0 1 2 3 4",
        "ns.test Admin.test 0 1 2 3 4",
        "192.0.2.2 Admin.zone.test 0 1 2 3 4",
        "ns.test. Admin.zone.test 0 1 2 3 4",
        "ns.test Admin.zone.test 0 1 2 3 4;comment",
        r"ns.test Admin\.X.zone.test 0 1 2 3 4",
    ] {
        p["records"] = json!({"local_rr":[format!("zone.test 0 SOA {data}")]});
        let err = compile(p.clone()).unwrap_err();
        assert!(
            err.contains("records.local_rr[0]") && !err.contains("Admin"),
            "{err}"
        );
    }
    let good = "zone.test 0 SOA ns.test admin.zone.test 0 1 2 3 4";
    for duplicate in [good, "ZONE.test 0 SOA other.test admin.zone.test 1 2 3 4 5"] {
        p["records"] = json!({"local_rr":[good,duplicate]});
        assert!(compile(p.clone()).unwrap_err().contains("one SOA"));
    }
    p["records"] = json!({"local_rr":[good],"redirects":["NS.test elsewhere.test"]});
    assert!(compile(p).unwrap_err().contains("SOA primary cannot"));
}

#[test]
fn local_ns_is_exact_and_checks_the_entire_target_set_privately() {
    let mut p = policy();
    p["records"] = json!({
        "hosts":["office.home.arpa 192.0.2.4"],
        "local_rr":["Office.home.arpa 0 NS Private-NS.test","office.home.arpa 0 NS ns2.test",
          "a.test 1 NS mail.test","a.test 86400 TXT visible","hidden.test 86400 NS ns.test"],
        "redirects":["alias.home.arpa office.home.arpa"]});
    p["filter"] = json!({"enabled":true,"rules":["||hidden.test^$dnstype=NS"]});
    p["ordered_rules"] = json!(["remote qtype:NS domain:a.test"]);
    let cfg = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&cfg, "local_rr")["args"]["rules"][0],
        "office.home.arpa. 0 IN NS private-ns.test."
    );
    let model = serde_json::from_value(p.clone()).unwrap();
    let check = |s: &str| crate::explain::checks::check(&model, s);
    let r = check("office.home.arpa NS static ns=NS2.TEST,private-ns.test local_rr=0s local_count=2 cache=none
        alias.home.arpa 2 static ns=ns2.test,private-ns.test
        office.home.arpa A static local_rr=none
        a.test NS static ns=mail.test local_rr=1s
        a.test TXT static local_rr=86400s
        a.test SOA static local_rr=nodata local_count=0
        child.a.test NS remote
        child.office.home.arpa NS refused
        hidden.test NS blocked").unwrap();
    assert_eq!(r["passed"], 9, "{r}");
    let report = crate::explain::predict(&model, "office.home.arpa", "NS").unwrap();
    assert_eq!(report["local_rr"], json!({"ttl":0,"count":2}));
    assert!(!report.to_string().contains("private-ns"));
    for case in [
        "office.home.arpa NS static ns=private-ns.test",
        "office.home.arpa NS static ns=wrong.test,private-ns.test",
        "a.test NS static ns=mail.test,extra.test",
        "child.a.test NS static ns=mail.test",
        "hidden.test NS static ns=ns.test",
    ] {
        let mismatch = check(case).unwrap();
        assert_eq!(mismatch["failures"][0]["ns_mismatch"], true, "{mismatch}");
        assert!(!["private-ns", "wrong.test", "extra.test"]
            .iter()
            .any(|s| mismatch.to_string().contains(s)));
    }
    for case in [
        "A static ns=ns.test",
        "NS remote ns=ns.test",
        "NS static ns=",
        "NS static ns=ns.test,",
        "NS static ns=ns.test,NS.test",
        "NS static ns=x.test ns=y.test",
        "NS static ns=a.test,b.test,c.test,d.test,e.test",
        "NS static ns=192.0.2.1",
    ] {
        assert!(check(&format!("a.test {case}")).is_err(), "{case}");
    }
    p["records"]["disable_hosts"] = json!(true);
    let model = serde_json::from_value(p).unwrap();
    let r = crate::explain::checks::check(
        &model,
        "office.home.arpa NS static ns=private-ns.test,ns2.test
        office.home.arpa A static local_rr=nodata",
    )
    .unwrap();
    assert_eq!(r["passed"], 2);
}

#[test]
fn local_ns_enforces_limits_and_rejects_configured_alias_targets() {
    let mut p = policy();
    p["records"] = json!({"local_rr":["x.test 86400 NS a.test","x.test 86400 NS b.test",
        "x.test 86400 NS c.test","x.test 86400 NS d.test"]});
    let model = serde_json::from_value(p.clone()).unwrap();
    let r = crate::explain::checks::check(
        &model,
        "x.test NS static ns=d.test,c.test,b.test,a.test local_rr=86400s local_count=4",
    )
    .unwrap();
    assert_eq!(r["passed"], 1);
    p["records"]["local_rr"]
        .as_array_mut()
        .unwrap()
        .push(json!("x.test 86400 NS e.test"));
    assert!(compile(p.clone()).is_err());
    for conflict in ["X.test 1 NS A.test", "x.test 0 NS b.test"] {
        p["records"] = json!({"local_rr":["x.test 1 NS a.test",conflict]});
        assert!(compile(p.clone()).is_err());
    }
    p["records"] =
        json!({"local_rr":["x.test 1 NS secret.test"],"redirects":["SECRET.test other.test"]});
    let err = compile(p).unwrap_err();
    assert!(err.contains("records.local_rr[0]: NS target cannot") && !err.contains("secret"));
}

#[test]
fn local_rr_rejects_zone_syntax_duplicates_and_out_of_bounds() {
    let mut p = policy();
    for row in [
        "bad",
        "example 1 TXT name",
        "x.localhost 0 TXT x",
        "x.in-addr.arpa 30 TXT v",
        "a.test 86401 TXT x",
        "a.test -1 MX 0 mx.test",
        "a.test 60 TXT ",
        "a.test 60 TXT  value",
        "a.test 60 TXT foo\n$INCLUDE /tmp/file",
        "a.test 60 TXT foo\\123",
        "a.test 60 TXT \"value\"",
        "a.test 60 TXT ☃",
        "a.test 0 MX 65536 mx.test",
        "a.test 1 MX 1 192.0.2.3",
        "a.test 1 MX 1 mx.test.",
        "a.test 1 MX +1 mx.test",
        "a.test 1 MX 1 mail.test extra",
        "a.test 1 NS mail.test.",
        "a.test 1 NS 192.0.2.1",
        "a.test 1 NS localhost",
        "a.test 1 NS a.localhost",
        "a.test 1 NS foo",
        "a.test 1 NS _ns.test",
        "a.test 1 NS .",
        "a.test 1 NS ns.test extra",
        "_a.test 1 NS ns.test",
        "a.test 1 SOA ns.test",
        "*._test.home 60 TXT wildcard",
        "_mail.test 1 MX 10 mx.test",
        "a_b.test 1 TXT bad",
    ] {
        p["records"] = json!({"local_rr":[row]});
        let error = compile(p.clone()).unwrap_err();
        assert!(
            error.contains("records.local_rr[0]") && !error.contains(row),
            "{error}"
        );
    }
    let good = format!("a.test 1 TXT {}", "A".repeat(255));
    p["records"] = json!({"local_rr":[good,"a.test 1 TXT b","a.test 1 TXT c","a.test 1 TXT d"]});
    compile(p.clone()).unwrap();
    for bad in [
        json!(null),
        json!([false]),
        json!([format!("{good}A")]),
        json!(["X.test 1 TXT data", "x.test 2 TXT more"]),
        json!(["x.test 3 MX 0 mx.test", "X.test 3 MX 00 MX.test"]),
        json!([
            "x.test 1 TXT a",
            "x.test 1 TXT b",
            "x.test 1 TXT c",
            "x.test 1 TXT d",
            "x.test 1 TXT e"
        ]),
    ] {
        p["records"]["local_rr"] = bad;
        assert!(compile(p.clone()).is_err());
    }
}

#[test]
fn hosts_switch_preserves_private_guards_and_manual_ptr() {
    let mut p = policy();
    p["records"] = json!({"hosts":["nas.home.arpa 192.0.2.5","site.cn 192.0.2.6"],
        "ptr_from_hosts":true,"ptr":["192.0.2.6 explicit.test"]});
    let normal = compile(p.clone()).unwrap();
    p["records"]["disable_hosts"] = json!(false);
    assert_eq!(compile(p.clone()).unwrap(), normal);
    p["records"]["disable_hosts"] = json!("true");
    assert!(compile(p.clone()).is_err());
    p["records"]["disable_hosts"] = json!(true);
    let model = serde_json::from_value(p.clone()).unwrap();
    for (name, kind, route) in [
        ("nas.home.arpa", "A", "refused"),
        ("site.cn", "AAAA", "local"),
        ("5.2.0.192.in-addr.arpa", "PTR", "refused"),
        ("6.2.0.192.in-addr.arpa", "PTR", "static_ptr"),
        ("localhost", "A", "loopback"),
    ] {
        assert_eq!(
            crate::explain::predict(&model, name, kind).unwrap()["route"],
            route
        );
    }
    p["records"]["redirects"] = json!(["files.home.arpa nas.home.arpa"]);
    assert!(compile(p.clone()).unwrap_err().contains("private alias"));
    p["records"]["redirects"] = json!([]);
    p["records"]["hosts"] = json!(["bad.test not-an-ip"]);
    assert!(compile(p).is_err());
}

#[test]
fn suppress_only_forwarded_aaaa_and_preserve_local_decisions() {
    let mut p = policy();
    let original = compile(p.clone()).unwrap();
    p["resolution"] = json!({"suppress_upstream_aaaa":false});
    assert_eq!(compile(p.clone()).unwrap(), original);
    p["resolution"] = json!({"suppress_upstream_aaaa":"false"});
    assert!(compile(p.clone()).is_err());
    p["resolution"] = json!({"suppress_upstream_aaaa":true,"cache_entries":64});
    p["records"] = json!({"hosts":["nas.home.arpa 2001:db8::2"],
        "redirects":["alias.test nas.home.arpa","proxy.test news.cn"]});
    p["filter"] = json!({"enabled":true,"rules":["ads.test"]});
    p["ordered_rules"] = json!(["nxdomain qtype:65", "remote keyword:edge"]);
    let model = serde_json::from_value(p).unwrap();
    let predict = |n, t| crate::explain::predict(&model, n, t).unwrap();
    for (name, route) in [
        ("localhost", "loopback"),
        ("nas.home.arpa", "static"),
        ("alias.test", "static"),
        ("missing.home.arpa", "refused"),
        ("ads.test", "blocked"),
    ] {
        assert_eq!(predict(name, "AAAA")["route"], route);
    }
    for name in ["other.test", "edge.cn", "news.cn", "proxy.test"] {
        let r = predict(name, "28");
        assert_eq!(r["route"], "empty");
        assert_eq!(r["rcode"], 0);
        assert!(r.get("lookup").is_none() && r.get("rule").is_none());
    }
    assert_eq!(predict("edge.cn", "A")["rule"], 2);
    assert_eq!(predict("edge.cn", "HTTPS")["rule"], 1);
    assert_eq!(predict("news.cn", "A")["lookup"]["cache_eligible"], true);
}

#[test]
fn scoped_aaaa_retains_ordered_routes_and_only_exempts_redirect_targets() {
    let mut p = policy();
    p["resolution"] = json!({"cache_entries":64, "suppress_aaaa_domains":["V4.Test","v4.test"],
        "aaaa_exceptions":["dual.v4.test","DuAL.V4.Test"]});
    p["filter"] = json!({"enabled":true,"rules":["block.dual.v4.test","||held.v4.test^","@@||ok.held.v4.test^"]});
    p["records"] = json!({"hosts":["host.v4.test 2001:db8::2"],
        "redirects":["src.dual.v4.test target.v4.test","origin.v4.test target.dual.v4.test"]});
    p["ordered_rules"] = json!(["local domain:v4.test"]);
    let cfg = compile(p.clone()).unwrap();
    for tag in ["aaaa_suppressed", "aaaa_exceptions"] {
        assert_eq!(
            plugin(&cfg, tag)["args"]["exps"].as_array().unwrap().len(),
            1
        );
    }
    let model = serde_json::from_value(p.clone()).unwrap();
    let query = |name| crate::explain::predict(&model, name, "AAAA").unwrap();
    for name in [
        "v4.test",
        "A.V4.TEST.",
        "ok.held.v4.test",
        "src.dual.v4.test",
    ] {
        let result = query(name);
        assert_eq!(result["route"], "empty");
        assert_eq!(result["reason"], "suppress_aaaa_domains");
        assert_eq!(result["rcode"], 0);
        assert!(result.get("lookup").is_none() && result.get("rule").is_none());
        assert!(result.get("aaaa_exception").is_none());
    }
    for name in ["dual.v4.test", "shop.DUAL.v4.test.", "origin.v4.test"] {
        let r = query(name);
        assert_eq!(r["route"], "local");
        assert_eq!(r["rule"], 1);
        assert_eq!(r["aaaa_exception"], true);
        assert_eq!(r["filter_exception"], false);
        assert_eq!(r["lookup"]["cache_eligible"], true);
    }
    assert_eq!(query("notv4.test")["route"], "remote");
    assert_eq!(query("v4.test.example")["route"], "remote");
    assert_eq!(query("host.v4.test")["route"], "static");
    assert_eq!(query("block.dual.v4.test")["route"], "blocked");
    assert_eq!(query("ok.held.v4.test")["filter_exception"], true);
    for kind in ["A", "HTTPS", "TXT"] {
        let r = crate::explain::predict(&model, "dual.v4.test", kind).unwrap();
        assert_eq!(r["route"], "local");
        assert!(r.get("aaaa_exception").is_none());
    }
    p["resolution"] =
        json!({"suppress_upstream_aaaa":true,"aaaa_exceptions":["dual.v4.test","home.arpa"]});
    let global = serde_json::from_value(p).unwrap();
    let query = |name| crate::explain::predict(&global, name, "28").unwrap();
    assert_eq!(query("dual.v4.test")["aaaa_exception"], true);
    assert_eq!(query("notdual.v4.test")["reason"], "suppress_upstream_aaaa");
    assert_eq!(query("missing.home.arpa")["route"], "refused");
}

#[test]
fn scoped_aaaa_rejects_conflicts_and_preserves_old_output() {
    let mut p = policy();
    for global in [false, true] {
        p["resolution"] = json!({"suppress_upstream_aaaa":global});
        let before = compile(p.clone()).unwrap();
        p["resolution"]["suppress_aaaa_domains"] = json!([]);
        p["resolution"]["aaaa_exceptions"] = json!([]);
        assert_eq!(before, compile(p.clone()).unwrap());
    }
    for invalid in [
        json!({"suppress_upstream_aaaa":true,"suppress_aaaa_domains":["v4.test"]}),
        json!({"aaaa_exceptions":["v4.test"]}),
        json!({"suppress_aaaa_domains":["v4.test"],"aaaa_exceptions":["notv4.test"]}),
        json!({"suppress_aaaa_domains":["v4.test"],"aaaa_exceptions":["V4.TEST"]}),
        json!({"suppress_aaaa_domains":["v4.test","x.app.v4.test"],"aaaa_exceptions":["app.v4.test"]}),
        json!({"suppress_aaaa_domains":["*.test"]}),
        json!({"suppress_aaaa_domains":["test"]}),
        json!({"suppress_aaaa_domains":["v4.test."]}),
        json!({"suppress_upstream_aaaa":true,"aaaa_exceptions":["192.0.2.1"]}),
        json!({"aaaa_exceptions":null}),
    ] {
        p["resolution"] = invalid;
        assert!(compile(p.clone()).is_err());
    }
}

#[test]
fn observations_are_opt_in_and_identify_a_changed_forward() {
    let mut p = policy();
    let before = compile(p.clone()).unwrap();
    p["resolution"] = json!({"upstream_log":false});
    assert_eq!(before, compile(p.clone()).unwrap());
    p["resolution"]["upstream_log"] = json!(true);
    assert!(compile(p.clone()).unwrap_err().contains("query_log"));
    p["query_log"] = json!(true);
    let enabled = compile(p.clone()).unwrap();
    assert!(enabled.get("api").is_none());
    assert_eq!(
        plugin(&enabled, "local_tls_wire")["args"],
        plugin(&before, "local_tls")["args"]
    );
    p["local"]["port"] = json!(15263);
    let after = compile(p).unwrap();
    assert_ne!(plugin(&enabled, "local_tls"), plugin(&after, "local_tls"));
    assert_eq!(plugin(&enabled, "remote_tls"), plugin(&after, "remote_tls"));
}

#[test]
fn no_core_management_listener_for_caches() {
    let mut p = policy();
    p["resolution"] = json!({"cache_entries":128,"cache_log":true});
    p["query_log"] = json!(true);
    let c = compile(p).unwrap();
    assert!(c.get("api").is_none());
    assert_eq!(
        c["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["type"] == "cache")
            .count(),
        2
    );
}

#[test]
fn upstream_connection_options_are_explicit_and_transport_specific() {
    let mut p = policy();
    let original = compile(p.clone()).unwrap();
    for key in ["local", "remote"] {
        p[key]["enable_pipeline"] = json!(false);
        p[key]["idle_timeout"] = Value::Null;
    }
    assert_eq!(compile(p.clone()).unwrap(), original);
    for transport in ["doh", "doh3", "doq", "dot"] {
        p["local"]["transport"] = json!(transport);
        p["local"]["enable_pipeline"] = json!(transport == "dot");
        for seconds in [1, 30, 3600] {
            p["local"]["idle_timeout"] = json!(seconds);
            let c = compile(p.clone()).unwrap();
            let node = &plugin(&c, "local_tls")["args"]["upstreams"][0];
            assert_eq!(node["idle_timeout"], seconds);
            assert_eq!(node["enable_pipeline"] == true, transport == "dot");
            assert_eq!(node["insecure_skip_verify"], false);
            assert!(node.get("socks5").is_none());
        }
        for bad in [
            json!(0),
            json!(3601),
            json!(65536),
            json!(1.5),
            json!(-1),
            json!(true),
            json!("5"),
        ] {
            p["local"]["idle_timeout"] = bad;
            assert!(compile(p.clone()).is_err());
        }
        p["local"]["idle_timeout"] = json!(20);
        p["local"]["enable_pipeline"] = json!(transport != "dot");
        let error = compile(p.clone()).unwrap_err();
        assert!(error.contains(if transport == "dot" {
            "DoT idle_timeout requires enable_pipeline"
        } else {
            "enable_pipeline requires DoT"
        }));
    }
    let mut p = policy();
    for bad in [Value::Null, json!(1), json!("true")] {
        p["remote"]["enable_pipeline"] = bad;
        assert!(compile(p.clone()).is_err());
    }
}

#[test]
fn upstream_connection_options_follow_parallel_members_and_later_batches() {
    let mut p = policy();
    p["remote"]["enable_pipeline"] = json!(true);
    p["remote"]["idle_timeout"] = json!(9);
    p["local"]["idle_timeout"] = json!(45);
    p["local_secondary"] = p["remote"].clone();
    p["remote_secondary"] = p["local"].clone();
    let c = compile(p.clone()).unwrap();
    for (tag, first) in [("local_tls", 0), ("remote_tls", 1)] {
        let servers = &plugin(&c, tag)["args"]["upstreams"];
        assert_eq!(servers[first]["idle_timeout"], 45);
        assert!(servers[first].get("enable_pipeline").is_none());
        assert_eq!(servers[1 - first]["enable_pipeline"], true);
        assert_eq!(servers[1 - first]["idle_timeout"], 9);
        for server in servers.as_array().unwrap() {
            assert_eq!(server.get("socks5").is_some(), tag == "remote_tls");
        }
    }
    let mut third = p["remote"].clone();
    third["dial_ip"] = json!("203.0.113.3");
    third["idle_timeout"] = json!(77);
    p["upstream_groups"] = json!([{"name":"edge","path":"remote","concurrent":2,"upstreams":[p["local"],p["remote"],third]}]);
    p["default"] = json!("group:edge");
    p["query_log"] = json!(true);
    p["resolution"] = json!({"upstream_log":true});
    let model = serde_json::from_value(p.clone()).unwrap();
    let r = crate::explain::predict(&model, "other.test", "AAAA").unwrap();
    let steps = &r["lookup"]["upstreams"];
    assert_eq!(
        steps[0]["parallel"],
        json!([
            {"transport":"doh","path":"socks5","idle_timeout":45},
            {"transport":"dot","path":"socks5","enable_pipeline":true,"idle_timeout":9}
        ])
    );
    assert_eq!(steps[1]["idle_timeout"], 77);
    assert_eq!(steps[1]["enable_pipeline"], true);
    assert_eq!(steps[1]["path"], "socks5");
    assert!(!r.to_string().contains("203.0.113."));
    for slot in ["local_secondary", "remote_secondary"] {
        let mut bad = p.clone();
        bad[slot]["enable_pipeline"] = json!(slot == "remote_secondary");
        assert!(compile(bad).is_err());
    }
    p["upstream_groups"][0]["upstreams"][2]["enable_pipeline"] = json!(false);
    assert!(compile(p).unwrap_err().contains("upstreams[2]"));
}

#[test]
fn doh3_is_explicit_pinned_and_reserves_udp() {
    let mut p = policy();
    let local = |p| plugin(&compile(p).unwrap(), "local_tls")["args"]["upstreams"][0].clone();
    let mut expected = json!({"addr":"https://local-resolver.example:443/dns-query",
        "dial_addr":"192.0.2.10:443","insecure_skip_verify":false});
    assert_eq!(local(p.clone()), expected);
    p["local"]["transport"] = json!("doh3");
    expected["addr"] = json!("h3://local-resolver.example:443/dns-query");
    assert_eq!(local(p.clone()), expected);
    for (key, value) in [
        ("transport", json!("h3")),
        ("server_name", json!("192.0.2.11")),
        ("port", json!(53)),
        ("doh_path", json!("")),
        ("doh_path", json!("/../bad")),
        ("doh_path", json!("/dns-query?param")),
        ("doh_path", json!(format!("/{}", "x".repeat(1024)))),
    ] {
        let mut bad = p.clone();
        bad["local"][key] = value;
        assert!(compile(bad).is_err());
    }
    p["local"]["doh_path"] = json!("/group/custom");
    for (ip, host) in [
        ("192.0.2.10", "192.0.2.10"),
        ("2001:db8::1", "[2001:db8::1]"),
    ] {
        p["local"]["server_name"] = json!(ip);
        p["local"]["dial_ip"] = json!(ip);
        assert_eq!(
            local(p.clone()),
            json!({"addr":format!("h3://{host}:443/group/custom"),
            "dial_addr":format!("{host}:443"),"insecure_skip_verify":false})
        );
    }
    p["local"] = json!({"transport":"doh3","server_name":"resolver.test","dial_ip":"127.0.0.1","port":18853});
    p["client_tls"] = json!({"cert":"/cert","key":"/key","doq_port":18853});
    assert!(compile(p.clone()).unwrap_err().contains("conflicting port"));
    p["client_tls"] = json!({"cert":"/cert","key":"/key","dot_port":18853});
    compile(p).unwrap();
}

#[test]
fn doh3_respects_effective_proxy_in_every_slot() {
    let h3 = json!({"transport":"doh3","server_name":"third.test","dial_ip":"203.0.113.8",
        "port":443,"doh_path":"/custom"});
    let wire = json!({"addr":"h3://third.test:443/custom","dial_addr":"203.0.113.8:443",
        "insecure_skip_verify":false});
    for proxy in [
        json!({"socks5":"127.0.0.1:17890"}),
        json!({"lan_socks5":"192.168.1.2:7890"}),
    ] {
        let mut p = policy();
        p["remote_path"] = proxy.clone();
        p["default"] = json!("fallback");
        p["resolution"] = json!({"local_ips":["192.0.2.0/24"]});
        // A direct primary and a proxied ordinary DoH fallback are intentional.
        p["remote"] = p["local"].clone();
        p["local"] = h3.clone();
        let c = compile(p.clone()).unwrap();
        assert_eq!(plugin(&c, "local_tls")["args"]["upstreams"], json!([wire]));
        let socks = proxy.as_object().unwrap().values().next().unwrap();
        assert_eq!(
            plugin(&c, "remote_tls")["args"]["upstreams"],
            json!([{
            "addr":"https://local-resolver.example:443/dns-query","dial_addr":"192.0.2.10:443",
            "insecure_skip_verify":false,"socks5":socks}])
        );
        let model = serde_json::from_value(p.clone()).unwrap();
        let report = crate::explain::checks::check(
            &model,
            "other.test A fallback via=mixed transport=doh+doh3",
        )
        .unwrap();
        assert_eq!(report["passed"], 1);
        for (key, index) in [("remote", 0), ("remote_secondary", 1)] {
            let mut candidate = p.clone();
            candidate[key] = h3.clone();
            assert!(compile(candidate.clone())
                .unwrap_err()
                .contains("DoH3 requires a direct route"));
            candidate["remote_path"] = json!("direct");
            let c = compile(candidate).unwrap();
            assert_eq!(plugin(&c, "remote_tls")["args"]["upstreams"][index], wire);
        }
        for slot in 0..3 {
            let mut group = policy();
            group["remote_path"] = proxy.clone();
            let mut members = vec![group["local"].clone(), group["remote"].clone()];
            members.insert(slot, h3.clone());
            group["upstream_groups"] = json!([{"name":"media","path":"remote","concurrent":2,
                "upstreams":members}]);
            group["ordered_rules"] = json!(["group:media full:video.test"]);
            assert_eq!(
                compile(group.clone()).unwrap_err(),
                format!("upstream_groups[0]: upstreams[{slot}]: DoH3 requires a direct route")
            );
            for inherited in [true, false] {
                let mut valid = group.clone();
                if inherited {
                    valid["remote_path"] = json!("direct");
                } else {
                    valid["upstream_groups"][0]["path"] = json!("direct");
                }
                let c = compile(valid.clone()).unwrap();
                let tag = format!("group_media_batch{}_tls", slot / 2);
                assert_eq!(plugin(&c, &tag)["args"]["upstreams"][slot % 2], wire);
                let model = serde_json::from_value(valid).unwrap();
                let result = crate::explain::checks::check(&model,
                    "video.test A group:media 1 via=direct transport=doh3+dot+doh\nvideo.test AAAA group:media transport=doh+dot").unwrap();
                assert_eq!(result["passed"], 1);
                assert_eq!(result["failures"][0]["transport"], "doh+doh3+dot");
                assert!(!result.to_string().contains("third.test"));
            }
        }
    }
}

#[test]
fn quic_is_pinned_and_direct_only() {
    let mut p = policy();
    p["remote"]["transport"] = json!("doq");
    assert!(compile(p.clone()).unwrap_err().contains("direct route"));
    p["remote_path"] = json!("direct");
    let c = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&c, "remote_tls")["args"]["upstreams"][0],
        json!({
            "addr":"quic://remote-resolver.example:853","dial_addr":"198.51.100.20:853","insecure_skip_verify":false
        })
    );
    let model = serde_json::from_value(p.clone()).unwrap();
    let result = crate::explain::predict(&model, "example.org", "AAAA").unwrap();
    assert_eq!(result["lookup"]["upstreams"][0]["transport"], "doq");
    for (key, value) in [("server_name", "198.51.100.20"), ("doh_path", "/dns-query")] {
        let mut bad = p.clone();
        bad["remote"][key] = json!(value);
        assert!(compile(bad).is_err());
    }
    let mut secondary = policy();
    secondary["remote_secondary"] = p["remote"].clone();
    secondary["remote_secondary"]["port"] = json!(8853);
    assert!(compile(secondary).unwrap_err().contains("direct route"));
    let mut grouped = policy();
    grouped["upstream_groups"] = json!([{"name":"fast","path":"remote","upstreams":[p["remote"]]}]);
    assert!(compile(grouped.clone())
        .unwrap_err()
        .contains("direct route"));
    grouped["upstream_groups"][0]["path"] = json!("direct");
    compile(grouped.clone()).unwrap();
    grouped["client_tls"] = json!({"cert":"/cert","key":"/key","doq_port":18853});
    grouped["upstream_groups"][0]["upstreams"][0]["dial_ip"] = json!("127.0.0.1");
    grouped["upstream_groups"][0]["upstreams"][0]["port"] = json!(18853);
    assert!(compile(grouped.clone())
        .unwrap_err()
        .contains("conflicting port"));
    grouped["client_tls"] = json!({"cert":"/cert","key":"/key","dot_port":18853});
    compile(grouped).unwrap();
}

#[test]
fn route_cache_sizes_validate_only_real_branches_and_preserve_defaults() {
    let mut p = policy();
    p["resolution"] = json!({"cache_entries":32});
    let legacy = compile(p.clone()).unwrap();
    for key in ["gray_cache_entries", "fallback_cache_entries"] {
        let mut dormant = p.clone();
        dormant["resolution"][key] = json!(0);
        assert!(compile(dormant).unwrap_err().contains(key));
    }
    p["resolution"]["remote_cache_entries"] = json!(0);
    p["resolution"]["local_cache_entries"] = json!(0);
    let cfg = compile(p.clone()).unwrap();
    assert!(!cfg["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["type"] == "cache"));
    p["query_log"] = json!(true);
    p["resolution"]["cache_ttl_max"] = json!(4);
    assert!(compile(p.clone()).unwrap_err().contains("enabled cache"));
    p["resolution"]["cache_log"] = json!(true);
    assert!(compile(p.clone()).unwrap_err().contains("cache_log"));
    p["upstream_groups"] = json!([{"name":"hold","path":"remote","upstreams":[p["remote"]]}]);
    let cfg = compile(p.clone()).unwrap();
    assert_eq!(plugin(&cfg, "group_hold_cache")["args"]["size"], 32);
    p["upstream_groups"][0]["cache_entries"] = json!(0);
    assert!(compile(p).is_err());

    let mut p = policy();
    p["resolution"] = json!({"cache_entries":32,"local_cache_entries":128});
    p["resolution"]
        .as_object_mut()
        .unwrap()
        .remove("local_cache_entries");
    assert_eq!(compile(p.clone()).unwrap(), legacy);
    p["ordered_rules"] = json!(["gray domain:gray.test", "fallback domain:backup.test"]);
    p["resolution"] = json!({"cache_entries":0,"local_ips":["192.0.2.0/24"]});
    for route in ["local", "remote", "gray", "fallback"] {
        let key = format!("{route}_cache_entries");
        let mut copy = p.clone();
        for bad in [
            json!(null),
            json!(true),
            json!("64"),
            json!(-1),
            json!(0.5),
            json!(1),
            json!(63),
            json!(65),
            json!(1_000_064),
            json!(4294967296u64),
        ] {
            copy["resolution"][&key] = bad;
            assert!(compile(copy.clone()).is_err(), "{key}");
        }
        copy["query_log"] = json!(true);
        copy["resolution"]["cache_log"] = json!(true);
        copy["resolution"]["cache_ttl_max"] = json!(2);
        for size in [64, 1_000_000] {
            copy["resolution"][&key] = json!(size);
            let cfg = compile(copy.clone()).unwrap();
            assert_eq!(
                plugin(&cfg, &format!("{route}_cache"))["args"]["size"],
                size
            );
            assert_eq!(
                cfg["plugins"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|v| v["type"] == "cache")
                    .count(),
                1
            );
        }
    }
}

#[test]
fn cache_markers_are_opt_in_and_separate_ddns_from_misses() {
    let mut p = policy();
    p["resolution"] = json!({"cache_entries":5,"ddns_domains":["dynamic.example"],"ddns_ttl":7});
    p["query_log"] = json!(true);
    assert!(!compile(p.clone())
        .unwrap()
        .to_string()
        .contains("kbox_cache_"));
    p["resolution"]["cache_log"] = json!(true);
    let c = compile(p.clone()).unwrap();
    let steps = &plugin(&c, "remote_lookup")["args"];
    assert_eq!(steps[0]["exec"], "$remote_cache");
    assert_eq!(steps[1]["matches"], json!(["has_resp"]));
    assert_eq!(steps[2]["matches"], json!(["qname $dynamic_names"]));
    assert_eq!(
        steps[3]["matches"],
        json!(["!qname $dynamic_names", format!("!{}", *CACHE_QTYPES)])
    );
    assert_eq!(
        steps[4]["matches"],
        json!(["!has_resp", "!qname $dynamic_names", *CACHE_QTYPES])
    );
    let model = serde_json::from_value(p.clone()).unwrap();
    for (name, expected) in [("dynamic.example", "bypass"), ("other.example", "lookup")] {
        assert_eq!(
            crate::explain::predict(&model, name, "A").unwrap()["lookup"]["cache_log"],
            expected
        );
    }
    p["query_log"] = json!(false);
    assert!(compile(p.clone()).is_err());
    p["query_log"] = json!(true);
    p["resolution"]["cache_entries"] = json!(0);
    assert!(compile(p).is_err());
}

#[test]
fn retry_rcodes_are_explicit_scoped_and_bounded() {
    let mut p = policy();
    let third =
        json!({"transport":"dot","server_name":"third.test","dial_ip":"192.0.2.89","port":853});
    p["upstream_groups"] =
        json!([{"name":"edge","path":"remote","upstreams":[p["local"],p["remote"],third]}]);
    p["default"] = json!("group:edge");
    let default = compile(p.clone()).unwrap();
    for invalid in [
        json!(null),
        json!(3),
        json!("NXDOMAIN"),
        json!(["TIMEOUT"]),
        json!(["nxDomain"]),
        json!(["NOERROR"]),
        json!(["NODATA"]),
        json!(["REFUSED", "REFUSED"]),
        json!(["SERVFAIL", false]),
    ] {
        p["upstream_groups"][0]["retry_rcodes"] = invalid;
        assert!(compile(p.clone()).is_err());
    }
    p["upstream_groups"][0]["retry_rcodes"] = json!(["SERVFAIL", "REFUSED"]);
    assert_eq!(compile(p.clone()).unwrap(), default);
    for codes in [json!([]), json!(["NXDOMAIN"])] {
        p["upstream_groups"][0]["retry_rcodes"] = codes.clone();
        let cfg = compile(p.clone()).unwrap();
        for id in ["group_edge_batch0", "group_edge_batch1"] {
            let steps = plugin(&cfg, id)["args"].as_array().unwrap();
            assert_eq!(steps.len(), 1 + codes.as_array().unwrap().len());
            if steps.len() > 1 {
                assert_eq!(steps[1], json!({"matches":["rcode 3"],"exec":"drop_resp"}));
            }
        }
        for id in ["local_tls", "remote_tls", "group_edge_batch2_next"] {
            assert_eq!(plugin(&cfg, id), plugin(&default, id));
        }
        let model = serde_json::from_value(p.clone()).unwrap();
        let result = crate::explain::predict(&model, "other.test", "AAAA").unwrap();
        assert_eq!(result["lookup"]["retry_rcodes"], codes);
        assert!(
            crate::explain::predict(&model, "name.cn", "A").unwrap()["lookup"]
                .get("retry_rcodes")
                .is_none()
        );
    }
    p["upstream_groups"][0]["concurrent"] = json!(3);
    assert!(compile(p).unwrap_err().contains("backup batch"));
}

#[test]
fn ordered_group_batches_reuse_policy_without_leaking_endpoints() {
    let mut p = policy();
    let mut third = p["remote"].clone();
    third["dial_ip"] = json!("192.0.2.33");
    p["upstream_groups"] = json!([
        {"name":"media","path":"remote","upstreams":[p["remote"],p["local"],third],"concurrent":2,"threshold_ms":180},
        {"name":"office","path":"direct","upstreams":[p["local"]]}
    ]);
    p["ordered_rules"] = json!([
        "local full:keep.cn",
        "group:media keyword:cdn",
        "group:media domain:cn",
        "remote domain:cn"
    ]);
    p["default"] = json!("group:office");
    p["resolution"] = json!({"cache_entries":100,"deny_ips":["203.0.113.0/24"],
        "ddns_domains":["dyn.cn"],"ddns_ttl":4});
    let c = compile(p.clone()).unwrap();
    assert_eq!(plugin(&c, "group_media_tls")["args"]["threshold"], 180);
    assert_eq!(
        plugin(&c, "group_media_tls")["args"]["always_standby"],
        false
    );
    assert_eq!(
        plugin(&c, "group_media_batch0_tls")["args"]["concurrent"],
        2
    );
    assert_eq!(
        plugin(&c, "group_media_batch1_tls")["args"]["concurrent"],
        1
    );
    for tag in [
        "group_office_cache",
        "group_media_cache",
        "remote_cache",
        "local_cache",
    ] {
        assert_eq!(plugin(&c, tag)["args"]["size"], 100);
    }
    let m = serde_json::from_value(p).unwrap();
    let check = |name| crate::explain::predict(&m, name, "AAAA").unwrap();
    let report = check("dyn.cn");
    assert_eq!(report["rule"], 3);
    assert_eq!(report["lookup"]["group"], "media");
    assert_eq!(report["lookup"]["threshold_ms"], 180);
    assert_eq!(report["lookup"]["ddns_ttl"], 4);
    assert_eq!(report["lookup"]["cache_eligible"], false);
    assert_eq!(
        report["lookup"]["upstreams"][0]["parallel"][1]["path"],
        "socks5"
    );
    assert_eq!(report["lookup"]["upstreams"][1]["path"], "socks5");
    assert!(!report.to_string().contains("192.0."));
    assert_eq!(check("keep.cn")["route"], "local");
    assert_eq!(check("cdn.test")["lookup"]["cache_eligible"], true);
    assert_eq!(check("unknown.test")["lookup"]["group"], "office");
    assert_eq!(
        check("unknown.test")["lookup"]["upstreams"][0]["path"],
        "direct"
    );
}

#[test]
fn group_references_bounds_and_conflicts() {
    let mut p = policy();
    let old = compile(p.clone()).unwrap();
    p["upstream_groups"] = json!([]);
    assert_eq!(compile(p.clone()).unwrap(), old);
    p["ordered_rules"] = json!(["group:work domain:example"]);
    assert!(compile(p.clone()).is_err());
    let group = json!({"name":"work","path":"remote","upstreams":[p["local"]]});
    p["upstream_groups"] = json!([group, group]);
    assert!(compile(p.clone()).is_err());
    p["upstream_groups"] = json!([group]);
    for (field, value) in [
        ("concurrent", json!(0)),
        ("concurrent", json!(2)),
        ("threshold_ms", json!(5001)),
        ("upstreams", json!([])),
        ("upstreams", json!([p["local"], p["local"]])),
        ("path", json!("auto")),
        ("extra", json!(true)),
    ] {
        let mut bad = p.clone();
        bad["upstream_groups"][0][field] = value;
        assert!(compile(bad).is_err());
    }
    for id in [
        "",
        "A",
        "1",
        "_foo",
        "a b",
        "bad:name",
        "a\nb",
        "abcdefghijklmnopqrstuvwxyz0123456",
    ] {
        let mut bad = p.clone();
        bad["upstream_groups"][0]["name"] = json!(id);
        bad["ordered_rules"] = json!([]);
        assert!(compile(bad).is_err());
    }
    for port in [15353, 7890, 53] {
        let mut bad = p.clone();
        bad["upstream_groups"][0]["upstreams"][0]["dial_ip"] = json!("127.0.0.1");
        bad["upstream_groups"][0]["upstreams"][0]["port"] = json!(port);
        assert!(compile(bad).is_err());
    }
    p["default"] = json!("group:missing");
    assert!(compile(p).is_err());
}

#[test]
fn typed_routes_keep_first_match_and_original_positions() {
    let mut p = policy();
    p["records"] =
        json!({"redirects":["alias.test cdn.video.test"],"hosts":["host.video.test 192.0.2.3"]});
    p["resolution"] =
        json!({"suppress_aaaa_domains":["stop.video.test"],"local_ips":["192.0.2.0/24"]});
    p["filter"] = json!({"enabled":true,"rules":["||ads.video.test^$dnstype=AAAA"]});
    p["upstream_groups"] = json!([{"name":"edge","path":"remote","upstreams":[p["remote"]]}]);
    p["ordered_rules"] = json!([
        "local full:keep.video.test",
        "local qtype:A full:cdn.video.test:@tag",
        "local qtype:A wildcard:*.video.test",
        "local qtype:MX keyword:video",
        r"group:edge qtype:AAAA regexp:^cdn\.video\.test$",
        "remote qtype:HTTPS domain:video.test",
        "nxdomain qtype:65",
        "gray qtype:AAAA domain:video.test",
        "fallback qtype:A domain:video.test",
        "remote domain:video.test"
    ]);
    let cfg = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&cfg, "priority_2")["args"]["exps"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        plugin(&cfg, "priority_4")["args"]["exps"],
        json!(["keyword:video"])
    );
    let model = serde_json::from_value(p).unwrap();
    let query = |name, kind| crate::explain::predict(&model, name, kind).unwrap();
    let a = query("alias.test", "a");
    assert_eq!(a["route"], "local");
    assert_eq!(
        a["ordered_trace"],
        json!({"matches":[
        {"rule":3,"kind":"wildcard","qtype":"A"},{"rule":9,"kind":"domain","qtype":"A"},
        {"rule":10,"kind":"domain"}],"match_count":3,"tagged":[2],"tagged_count":1})
    );
    let v6 = query("alias.test", "28");
    assert_eq!(v6["lookup"]["group"], "edge");
    assert_eq!(v6["ordered_trace"]["tagged_count"], 0);
    assert_eq!(
        v6["ordered_trace"]["matches"][0],
        json!({"rule":5,"kind":"regexp","qtype":"AAAA"})
    );
    assert!(!v6.to_string().contains("video.test"));
    for (name, kind, route, line) in [
        ("keep.video.test", "AAAA", "local", 1),
        ("cdn.video.test", "MX", "local", 4),
        ("cdn.video.test", "HTTPS", "remote", 6),
        ("outside.test", "HTTPS", "nxdomain", 7),
        ("video.test", "AAAA", "gray", 8),
        ("video.test", "A", "fallback", 9),
        ("video.test", "TXT", "remote", 10),
    ] {
        let r = query(name, kind);
        assert_eq!((&r["route"], &r["rule"]), (&json!(route), &json!(line)));
    }
    for (name, kind, route) in [
        ("stop.video.test", "AAAA", "empty"),
        ("host.video.test", "A", "static"),
        ("ads.video.test", "AAAA", "blocked"),
        ("x.home.arpa", "A", "refused"),
        ("video.test", "PTR", "refused"),
    ] {
        let r = query(name, kind);
        assert_eq!(r["route"], route);
        assert!(r.get("ordered_trace").is_none());
    }
}

#[test]
fn ordered_replies_preserve_precedence_and_line_numbers() {
    let mut p = policy();
    p["records"] =
        json!({"redirects":["alias.test cdn.video.test"],"hosts":["host.gone.test 192.0.2.3"]});
    p["resolution"] = json!({"cache_entries":512,"suppress_aaaa_domains":["stop.gone.test"]});
    p["filter"] = json!({"enabled":true,"rules":["||ads.gone.test^"]});
    p["ordered_rules"] = json!([
        "local full:keep.video.test",
        "nodata qtype:HTTPS domain:video.test",
        "nodata qtype:HTTPS wildcard:*.other.test",
        "refused qtype:TXT full:cdn.video.test",
        "nxdomain domain:gone.test",
        "nxdomain qtype:65",
        "nxdomain full:next.test",
        "refused domain:internal.test",
        "remote domain:video.test"
    ]);
    let cfg = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&cfg, "priority_2")["args"]["exps"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let model = serde_json::from_value(p).unwrap();
    let cases = "keep.video.test HTTPS local 1\n\
                 cdn.video.test HTTPS empty 2 via=none cache=none\n\
                 x.other.test HTTPS empty 3\n\
                 alias.test TXT refused 4 via=none cache=none\n\
                 gone.test HTTPS nxdomain 5\n\
                 outside.test HTTPS nxdomain 6\n\
                 next.test AAAA nxdomain 7\n\
                 x.internal.test A refused 8\n\
                 cdn.video.test A remote 9\n\
                 host.gone.test A static -\n\
                 stop.gone.test AAAA empty -\n\
                 ads.gone.test A blocked -\n\
                 gone.test PTR refused -";
    let report = crate::explain::checks::check(&model, cases).unwrap();
    assert_eq!(report["passed"], 13, "{report}");
    for (name, kind, code) in [
        ("alias.test", "HTTPS", 0),
        ("cdn.video.test", "TXT", 5),
        ("gone.test", "A", 3),
    ] {
        let r = crate::explain::predict(&model, name, kind).unwrap();
        assert_eq!(r["reason"], "ordered");
        assert_eq!(r["rcode"], code);
        assert!(r.get("lookup").is_none());
        assert!(!r.to_string().contains(name));
    }
}

#[test]
fn ordered_replies_are_scoped_and_strict() {
    for invalid in [
        "nxdomain qtype:A full:x.test",
        "nxdomain qtype:65 full:x.test",
        "refused qtype:PTR domain:x.test",
        "nodata qtype:65",
        "nodata qtype:TXT",
        "refused domain:x.test\nremote domain:test",
    ] {
        let mut p = policy();
        p["ordered_rules"] = json!(["nxdomain domain:example.test", invalid]);
        let err = compile(p).unwrap_err();
        assert!(
            err.contains("ordered_rules[1]") && !err.contains("x.test"),
            "{err}"
        );
    }
    for action in ["nodata", "refused", "nxdomain"] {
        let mut p = policy();
        p["default"] = json!(action);
        assert!(compile(p).is_err());
    }
}

#[test]
fn typed_routes_are_strict_and_keep_group_limits() {
    let mut p = policy();
    let kinds = [
        ("A", 1),
        ("AAAA", 28),
        ("NS", 2),
        ("SOA", 6),
        ("CNAME", 5),
        ("MX", 15),
        ("TXT", 16),
        ("SRV", 33),
        ("SVCB", 64),
        ("HTTPS", 65),
    ];
    p["ordered_rules"] = json!(kinds.map(|(name, _)| format!("local qtype:{name} domain:test")));
    let model = serde_json::from_value(p.clone()).unwrap();
    for (i, (_, code)) in kinds.iter().enumerate() {
        let r = crate::explain::predict(&model, "host.test", &code.to_string()).unwrap();
        assert_eq!(r["rule"], i + 1);
        assert_eq!(r["ordered_trace"]["match_count"], 1);
    }
    for invalid in [
        "local qtype:A",
        "remote qtype:PTR full:test",
        "remote qtype:65 full:test",
        "remote qtype:TXT qtype:A full:test",
        "remote qtype:a full:test",
        "local qtype:MX  full:test",
        "local qtype:A|AAAA domain:test",
        "local qtype:A full:test\nreject 0",
        "nxdomain qtype:HTTPS domain:test",
        "group:no qtype:A full:test",
    ] {
        p["ordered_rules"] = json!(["local domain:test", invalid]);
        assert!(
            compile(p.clone()).unwrap_err().contains("ordered_rules[1]"),
            "{invalid}"
        );
    }
    let rows: Vec<_> = (0..257)
        .map(|i| format!("local qtype:{} domain:d{i}.test", kinds[i % 2].0))
        .collect();
    p["ordered_rules"] = json!(&rows[..256]);
    compile(p.clone()).unwrap();
    p["ordered_rules"] = json!(rows);
    assert_eq!(compile(p).unwrap_err(), "too many ordered rule groups");
}

#[test]
fn ordered_dispatch_is_first_match_after_privacy_and_filtering() {
    let mut p = policy();
    p["records"] = json!({"private_domains":["corp.test"],"redirects":["alias.test x.example.cn"]});
    p["filter"] = json!({"enabled":true,"rules":["block.cn"]});
    p["ordered_rules"] = json!([
        "local full:Keep.Example.Cn",
        "local keyword:White",
        "nxdomain qtype:65",
        "remote domain:example.cn",
        "local domain:cn",
        "remote full:foo.cn",
        "remote keyword:corp",
        "local domain:example.cn"
    ]);
    let report = |name, kind| {
        crate::explain::predict(&serde_json::from_value(p.clone()).unwrap(), name, kind).unwrap()
    };
    for (name, kind, route, rule) in [
        ("keep.example.cn", "HTTPS", "local", 1),
        ("xWHITE.example.cn", "AAAA", "local", 2),
        ("child.keep.example.cn", "A", "remote", 4),
        ("foo.cn", "A", "local", 5),
        ("alias.test", "AAAA", "remote", 4),
        ("example.cn", "A", "remote", 4),
    ] {
        let r = report(name, kind);
        assert_eq!(r["route"], route);
        assert_eq!(r["rule"], rule);
    }
    assert_eq!(report("x.cn", "HTTPS")["rcode"], 3);
    assert_eq!(report("x.corp.test", "A")["route"], "refused");
    assert_eq!(report("block.cn", "A")["route"], "blocked");
    assert_eq!(report("white.localhost", "A")["route"], "loopback");
    assert_eq!(report("white.test", "PTR")["route"], "refused");
    assert_eq!(report("other.test", "A")["reason"], "default");
}

#[test]
fn priority_diagnostics_follow_dispatch_and_bound_output() {
    let mut p = policy();
    p["records"] = json!({"redirects":["alias.test cdn7.example"]});
    p["filter"] = json!({"enabled":true,"rules":["blocked.example"]});
    p["ordered_rules"] = json!([
        "remote domain:EXAMPLE:@a:@b",
        "local full:cdn7.example:@tag",
        "nxdomain qtype:65",
        r"local regexp:^cdn\d+\.example$",
        "local keyword:cdn",
        "remote domain:example",
        "remote regexp:^cdn7.example:@tag$"
    ]);
    let model = serde_json::from_value(p.clone()).unwrap();
    let check = |q, t| crate::explain::predict(&model, q, t).unwrap();
    let result = check("alias.test", "A");
    assert_eq!(result["rule"], 4);
    assert_eq!(
        result["ordered_trace"],
        json!({"matches":[
        {"rule":4,"kind":"regexp"},{"rule":5,"kind":"keyword"},{"rule":6,"kind":"domain"}],
        "match_count":3,"tagged":[1,2],"tagged_count":2})
    );
    for text in ["alias", "cdn", "example", "@tag"] {
        assert!(!result.to_string().contains(text));
    }
    let record = check("cdn7.example", "HTTPS");
    assert_eq!(record["rule"], 3);
    assert_eq!(record["reason"], "qtype");
    assert_eq!(record["ordered_trace"]["match_count"], 4);
    assert_eq!(
        check("other.example", "A")["ordered_trace"]["tagged"],
        json!([1])
    );
    assert!(check("blocked.example", "A").get("ordered_trace").is_none());
    p["ordered_rules"] = json!(vec!["remote domain:example:@tag"; 10]);
    let tagged = crate::explain::predict(
        &serde_json::from_value(p.clone()).unwrap(),
        "other.example",
        "A",
    )
    .unwrap();
    assert!(tagged.get("rule").is_none());
    assert_eq!(tagged["ordered_trace"]["tagged_count"], 10);
    assert_eq!(
        tagged["ordered_trace"]["tagged"].as_array().unwrap().len(),
        8
    );
    p["ordered_rules"] = json!(vec!["remote domain:example"; 11]);
    let many =
        crate::explain::predict(&serde_json::from_value(p).unwrap(), "other.example", "A").unwrap();
    assert_eq!(many["ordered_trace"]["match_count"], 11);
    assert_eq!(
        many["ordered_trace"]["matches"].as_array().unwrap().len(),
        8
    );
}

#[test]
fn regex_and_tagged_rules_do_not_broaden_matches() {
    let mut p = policy();
    let pattern = r"^cdn[0-9]{1,3}\.(foo|bar)\.example$";
    p["ordered_rules"] = json!([
        "local domain:foo.example:@CN",
        "local full:exact.test:@one:@two",
        format!("local regexp:{pattern}"),
        r"local regexp:^UPPER\.test$",
        r"local regexp:^api.*\.test$"
    ]);
    let cfg = compile(p.clone()).unwrap();
    let exps = &plugin(&cfg, "priority_1")["args"]["exps"];
    assert_eq!(exps[0], "domain:foo.example:@CN");
    assert_eq!(exps[3], r"regexp:^UPPER\.test$");
    let model = serde_json::from_value(p.clone()).unwrap();
    let predict = |n| crate::explain::predict(&model, n, "A").unwrap();
    assert_eq!(predict("cdn2.FOO.example")["rule"], 3);
    assert_eq!(predict("api-abc.test")["rule"], 5);
    for n in [
        "other.foo.example",
        "exact.test",
        "upper.test",
        "cdn3333.foo.example",
    ] {
        assert_eq!(predict(n)["reason"], "default");
    }
    for invalid in [
        "full:ok.test:@",
        "domain:ok.test@cn",
        "domain:ok.test:@a go",
        "regexp:.*",
        "regexp:[",
        "regexp:^a(?=b)",
        "regexp:a{1001}",
        r"regexp:\pL",
        "regexp:[a-z&&b]",
        "regexp:injected\nfull:x",
    ] {
        p["ordered_rules"] = json!([format!("remote {invalid}")]);
        assert!(compile(p.clone()).is_err(), "{invalid}");
    }
    p["ordered_rules"] = json!(vec!["local regexp:^a"; 257]);
    assert!(compile(p).is_err());
}

#[test]
fn wildcard_hosts_are_terminal_without_deriving_ptr_or_opening_private_apices() {
    let mut p = policy();
    p["records"] = json!({"hosts":["nas.home.arpa 192.0.2.9"],"ptr_from_hosts":true,
        "wildcard_hosts":["*.HOME.arpa 192.0.2.7 2001:db8::7","*.lab.test 192.0.2.8"],
        "redirects":["files.home.arpa nas.home.arpa"],"private_domains":["hidden.lab.test"]});
    p["filter"] = json!({"enabled":true,"rules":["ads.home.arpa"]});
    p["ordered_rules"] = json!(["local wildcard:*.lab.test"]);
    let model = serde_json::from_value(p.clone()).unwrap();
    for (name, kind, route, reason) in [
        ("Nas.home.arpa", "AAAA", "static", "hosts"),
        ("files.home.arpa", "A", "static", "hosts"),
        ("pc.home.arpa", "A", "static", "wildcard_hosts"),
        ("pc.home.arpa", "TXT", "static", "wildcard_hosts"),
        ("ads.home.arpa", "A", "blocked", "filter"),
        ("deep.pc.home.arpa", "A", "refused", "private_zone"),
        ("home.arpa", "A", "refused", "private_zone"),
        ("hidden.lab.test", "A", "refused", "private_zone"),
        ("site.lab.test", "AAAA", "static", "wildcard_hosts"),
        ("7.2.0.192.in-addr.arpa", "PTR", "refused", "unlisted_ptr"),
        ("9.2.0.192.in-addr.arpa", "PTR", "static_ptr", "ptr"),
    ] {
        let report = crate::explain::predict(&model, name, kind).unwrap();
        assert_eq!(report["route"], route, "{name}");
        assert_eq!(report["reason"], reason);
        assert!(report.get("lookup").is_none());
    }
    p["records"]["redirects"] = json!([]);
    p["records"]["disable_hosts"] = json!(true);
    let disabled = compile(p.clone()).unwrap();
    p["records"]["wildcard_hosts"] = json!([]);
    assert_eq!(compile(p.clone()).unwrap(), disabled);
    for bad in [
        "*.test",
        "*.in-addr.arpa",
        "*.ip6.arpa",
        "api.*.test",
        "+.lab.test",
        "*.lab.localhost",
        "**.lab.test",
        "*.lab.*.test",
        "*.lab.test:@tag",
    ] {
        p["records"]["wildcard_hosts"] = json!([format!("{bad} 192.0.2.7")]);
        assert!(compile(p.clone()).is_err(), "{bad}");
    }
    p["records"]["wildcard_hosts"] = json!(["*.lab.test 192.0.2.7", "*.LAB.test 192.0.2.8"]);
    assert!(compile(p.clone()).is_err());
    p["records"]["wildcard_hosts"] = json!(["*.lab.test 0.0.0.0"]);
    assert!(compile(p).is_err());
}

#[test]
fn wildcard_routes_are_anchored_ordered_and_bounded() {
    let mut input = policy();
    input["ordered_rules"] = json!([
        "remote full:safe.video.test",
        "local wildcard:*.ViDeO.test",
        "remote wildcard:.video.test",
        "local wildcard:+.video.test",
        "local wildcard:api.*.xn--bcher-kva.test",
        "local wildcard:*.home.arpa"
    ]);
    let model = serde_json::from_value(input.clone()).unwrap();
    let check = |name| crate::explain::predict(&model, name, "A").unwrap();
    for (name, route, line) in [
        ("safe.video.test", "remote", 1),
        ("x.VIDEO.test.", "local", 2),
        ("a.b.video.test", "remote", 3),
        ("video.test", "local", 4),
        ("api.edge.xn--bcher-kva.test", "local", 5),
    ] {
        let result = check(name);
        assert_eq!(result["route"], route);
        assert_eq!(result["rule"], line);
    }
    assert_eq!(
        check("x.video.test")["ordered_trace"]["matches"],
        json!([
        {"rule":2,"kind":"wildcard"},{"rule":3,"kind":"wildcard"},{"rule":4,"kind":"wildcard"}])
    );
    for name in [
        "x.avideo.test",
        "video.test.x",
        "api.a.b.xn--bcher-kva.test",
    ] {
        assert!(check(name).get("rule").is_none());
    }
    assert_eq!(check("private.home.arpa")["route"], "refused");
    for pattern in [
        "*",
        "*.*",
        "partial*.test",
        "*.",
        "*.test:@tag",
        "a..*.test",
        "+.bad.*",
        "test",
        "*.test\nreject 0",
    ] {
        input["ordered_rules"] = json!([format!("local wildcard:{pattern}")]);
        assert!(compile(input.clone()).is_err(), "{pattern}");
    }
    let mut rules = vec!["local wildcard:*.test"; 256];
    rules.push("local regexp:^x");
    input["ordered_rules"] = json!(rules);
    assert!(compile(input).is_err());
}

#[test]
fn ordered_lists_are_bounded_and_cannot_inject_mosdns_actions() {
    let mut p = policy();
    for bad in [
        "",
        "allow domain:x",
        "local domain:",
        "remote keyword:",
        "remote keyword:.",
        "local keyword:$private",
        "local domain:ok.test full:bad.test",
        "remote full:x\nreject 0",
        "local regexp:.*",
        "nxdomain qtype:12",
        "remote keyword:白",
        "local domain:*.test",
    ] {
        p["ordered_rules"] = json!([bad]);
        assert!(compile(p.clone()).is_err(), "{bad}");
    }
    p["ordered_rules"] = json!(vec!["nxdomain qtype:65"; 257]);
    assert!(compile(p.clone()).is_err());
    p["ordered_rules"] = json!((0..20000)
        .map(|i| format!("remote domain:d{i}.test"))
        .collect::<Vec<_>>());
    let c = compile(p).unwrap();
    assert_eq!(
        plugin(&c, "priority_1")["args"]["exps"]
            .as_array()
            .unwrap()
            .len(),
        20000
    );
    assert_eq!(c["plugins"].as_array().unwrap().len(), 12);
}

#[test]
fn ordered_gray_and_delayed_fallback_are_scoped_to_their_matches() {
    let mut p = policy();
    p["ordered_rules"] = json!([
        "remote full:keep.cn",
        "gray keyword:cdn",
        "fallback domain:cn",
        "local domain:cn"
    ]);
    assert!(compile(p.clone()).is_err());
    p["resolution"] = json!({"local_ips":["192.0.2.0/24"],"remote_ips":["192.0.2.42"],
        "fallback_threshold_ms":250,"fallback_always_standby":false,"fallback_require_all":true,
        "cache_entries":123, "ddns_domains":["dyn.cn"],"ddns_ttl":5});
    let c = compile(p.clone()).unwrap();
    assert_eq!(plugin(&c, "standby")["args"]["threshold"], 250);
    assert_eq!(plugin(&c, "standby")["args"]["always_standby"], false);
    assert_eq!(
        plugin(&c, "fallback_primary")["args"][2]["matches"][0],
        "resp_ip $outside_local"
    );
    let policy = serde_json::from_value(p.clone()).unwrap();
    let explain = |n| crate::explain::predict(&policy, n, "A").unwrap();
    for (name, rule, route) in [
        ("keep.cn", 1, "remote"),
        ("cdn.cn", 2, "gray"),
        ("dyn.cn", 3, "fallback"),
    ] {
        let r = explain(name);
        assert_eq!(r["route"], route);
        assert_eq!(r["rule"], rule);
    }
    assert_eq!(explain("other.test")["route"], "remote");
    let look = &explain("dyn.cn")["lookup"];
    assert_eq!(look["cache_eligible"], false);
    assert_eq!(look["ddns_ttl"], 5);
    assert_eq!(
        look["fallback"],
        json!({"threshold_ms":250,"always_standby":false,
        "primary_match":"all_local_ips","prefer_remote_check":true})
    );
    assert_eq!(look["upstreams"][1]["when"], "primary_failed_or_threshold");
    assert_eq!(explain("other.cn")["lookup"]["cache_eligible"], true);
    for n in [0, 1, 5000, 5001] {
        p["resolution"]["fallback_threshold_ms"] = json!(n);
        assert_eq!(compile(p.clone()).is_ok(), (1..=5000).contains(&n));
    }
    p["ordered_rules"] = json!(["fallback full:one.test"]);
    p["resolution"] = json!({"local_ips":["192.0.2.0/24"],"fallback_require_all":true});
    let only = compile(p.clone()).unwrap();
    assert_eq!(plugin(&only, "outside_local")["type"], "ip_set");
    p["resolution"]["local_ips"] = json!(["0.0.0.0/0", "::/0"]);
    assert!(compile(p).is_err());
}

#[test]
fn doh_paths_are_per_endpoint_and_cannot_change_the_authority() {
    let mut p = policy();
    p["local"]["doh_path"] = json!("/profile-1/dns.query");
    p["remote_secondary"] = json!({"server_name":"resolver.test","dial_ip":"192.0.2.15",
        "transport":"doh","port":443,"doh_path":"/dns/other_2"});
    let c = compile(p.clone()).unwrap();
    let local = &plugin(&c, "local_tls")["args"]["upstreams"][0];
    assert_eq!(
        local["addr"],
        "https://local-resolver.example:443/profile-1/dns.query"
    );
    let remote = &plugin(&c, "remote_tls")["args"]["upstreams"][1];
    assert_eq!(remote["addr"], "https://resolver.test:443/dns/other_2");
    assert_eq!(remote["socks5"], "127.0.0.1:7890");
    assert_eq!(remote["insecure_skip_verify"], false);
    p["remote"]["doh_path"] = json!("/dns");
    assert!(compile(p.clone()).is_err());
    p["remote"].as_object_mut().unwrap().remove("doh_path");
    for path in [
        "",
        "dns",
        "//proxy",
        "https://example.org",
        "/a/../b",
        "/a//b",
        "/a?b",
        "/a#b",
        "/a%0d",
        "/bad\n",
        "/a b",
        &format!("/{}", "x".repeat(1024)),
    ] {
        p["local"]["doh_path"] = json!(path);
        assert!(compile(p.clone()).is_err(), "{path:?}");
    }
}

#[test]
fn fallback_only_applies_to_unclassified_names_and_keeps_gray_strict() {
    let mut p = policy();
    p["default"] = json!("fallback");
    assert!(compile(p.clone()).is_err());
    p["resolution"] = json!({"gray_domains":["gray.test"], "local_ips":["192.0.2.0/24"],
        "remote_ips":["192.0.2.7"],"deny_ips":["192.0.2.9"],"cache_entries":100});
    let c = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&c, "standby")["args"],
        json!({
        "primary":"fallback_primary","secondary":"fallback_secondary",
        "threshold":500,"always_standby":true})
    );
    assert_eq!(
        plugin(&c, "fallback_primary")["args"][1]["matches"][0],
        "!resp_ip $fallback_local"
    );
    assert_eq!(
        plugin(&c, "fallback_primary")["args"][2]["matches"][0],
        "resp_ip $prefer_remote"
    );
    assert_eq!(
        plugin(&c, "fallback_primary")["args"][3]["matches"][0],
        "resp_ip $unsafe_ips"
    );
    assert_eq!(
        plugin(&c, "fallback_lookup")["args"][0]["exec"],
        "$fallback_cache"
    );
    let m = serde_json::from_value(p).unwrap();
    for (n, r) in [
        ("unknown.test", "fallback"),
        ("test.cn", "local"),
        ("x.remote.example", "remote"),
        ("gray.test", "gray"),
    ] {
        let v = crate::explain::predict(&m, n, "TXT").unwrap();
        assert_eq!(v["route"], r);
        assert_eq!(v["lookup"]["fallback"].is_object(), r == "fallback");
    }
}

#[test]
fn explicit_gray_default_requires_ip_policy_and_only_sends_unknown_addresses_local_first() {
    let mut p = policy();
    p["default"] = json!("gray");
    assert!(compile(p.clone()).is_err());
    p["resolution"] = json!({"local_ips":["192.0.2.0/24"]});
    let model: Policy = serde_json::from_value(p).unwrap();
    for (name, kind, first) in [
        ("example.net", "A", "local"),
        ("example.net", "AAAA", "local"),
        ("example.net", "TXT", "remote"),
        ("remote.example", "A", "remote"),
    ] {
        let r = crate::explain::predict(&model, name, kind).unwrap();
        assert_eq!(r["lookup"]["upstreams"][0]["route"], first);
    }
}

#[test]
fn loopback_only_and_same_entry_for_both_protocols() {
    let cfg = compile(policy()).unwrap();
    for kind in ["udp_server", "tcp_server"] {
        assert_eq!(plugin(&cfg, kind)["type"], kind);
        assert_eq!(
            plugin(&cfg, kind)["args"],
            json!({
                "listen":"127.0.0.1:15353","entry":"dispatch"
            })
        );
    }
    assert!(cfg.get("api").is_none());
    assert_eq!(cfg["plugins"].as_array().unwrap().len(), 11);
}

#[test]
fn exactly_one_authenticated_transport_and_no_bootstrap_per_route() {
    let cfg = compile(policy()).unwrap();
    for (tag, expected) in [
        (
            "local_tls",
            json!({
                "addr":"https://local-resolver.example:443/dns-query",
                "dial_addr":"192.0.2.10:443", "insecure_skip_verify":false
            }),
        ),
        (
            "remote_tls",
            json!({
                "addr":"tls://remote-resolver.example:853",
                "dial_addr":"198.51.100.20:853", "insecure_skip_verify":false,
                "socks5":"127.0.0.1:7890"
            }),
        ),
    ] {
        assert_eq!(plugin(&cfg, tag)["type"], "forward");
        assert_eq!(
            plugin(&cfg, tag)["args"],
            json!({"concurrent":1,"upstreams":[expected]})
        );
    }
}

#[test]
fn dispatch_is_terminal_and_reverse_queries_are_refused() {
    let mut input = policy();
    input["local_domains"] = json!(["CN", "Local.Example"]);
    let cfg = compile(input).unwrap();
    assert_eq!(
        plugin(&cfg, "local_domains")["args"]["exps"],
        json!(["domain:cn", "domain:local.example"])
    );
    assert_eq!(
        plugin(&cfg, "remote_domains")["args"]["exps"],
        json!(["domain:remote.example"])
    );
    assert_eq!(
        plugin(&cfg, "dispatch")["args"],
        json!([
            {"matches":["qtype 12"],"exec":"reject 5"},
            {"matches":["qname domain:localhost"],"exec":"goto loopback_route"},
            {"matches":["qname domain:local domain:home.arpa domain:in-addr.arpa domain:ip6.arpa"],"exec":"reject 5"},
            {"matches":["qname $local_domains"],"exec":"goto local_route"},
            {"matches":["qname $remote_domains"],"exec":"goto remote_route"},
            {"exec":"goto remote_route"}
        ])
    );
    for route in ["local", "remote"] {
        assert_eq!(
            plugin(&cfg, &format!("{route}_route"))["args"],
            json!([{"exec":format!("${route}_tls")}])
        );
    }
}

#[test]
fn direct_ipv6_and_empty_sets_are_explicit() {
    let mut input = policy();
    input["remote_path"] = json!("direct");
    input["remote"]["dial_ip"] = json!("2001:db8::2");
    input["default"] = json!("local");
    input["local_domains"] = json!([]);
    input["remote_domains"] = json!([]);
    let cfg = compile(input).unwrap();
    let upstream = &plugin(&cfg, "remote_tls")["args"]["upstreams"][0];
    assert_eq!(upstream["dial_addr"], "[2001:db8::2]:853");
    assert!(upstream.get("socks5").is_none());
    let rules = plugin(&cfg, "dispatch")["args"].as_array().unwrap();
    assert_eq!(rules.len(), 4);
    assert_eq!(rules.last().unwrap()["exec"], "goto local_route");
    assert!(!cfg.to_string().contains("domain_set"));
}

#[test]
fn reject_ambiguous_or_injected_suffixes() {
    for suffix in [
        "",
        "a..test",
        "cn",
        "CN",
        "a.cn",
        "example",
        "host.local",
        "localhost",
        "alias.localhost",
        "arpa",
        "example.com.",
        "*.test",
        "a b",
        "a\nexec",
        "regex:abc",
        "$set",
        "&file",
        "-bad",
        "127.0.0.1",
        &"x".repeat(64),
    ] {
        let mut input = policy();
        input["remote_domains"] = json!([suffix]);
        assert!(compile(input).is_err(), "{suffix:?}");
    }
}

#[test]
fn parallel_pairs_keep_transport_and_trust_boundaries() {
    let mut p = policy();
    for k in ["local", "remote"] {
        p[format!("{k}_secondary")] = p[k].clone();
        assert!(compile(p.clone()).is_err());
        p[format!("{k}_secondary")]["port"] = json!(8443);
    }
    p["remote_secondary"]["transport"] = json!("doh");
    let cfg = compile(p.clone()).unwrap();
    for k in ["local_tls", "remote_tls"] {
        let args = &plugin(&cfg, k)["args"];
        assert_eq!(args["concurrent"], 2);
        assert_eq!(args["upstreams"].as_array().unwrap().len(), 2);
        for u in args["upstreams"].as_array().unwrap() {
            assert_eq!(u["insecure_skip_verify"], false);
            assert_eq!(u.get("socks5").is_some(), k == "remote_tls");
        }
    }
    let report = crate::explain::predict(
        &serde_json::from_value(p.clone()).unwrap(),
        "x.remote.example",
        "AAAA",
    )
    .unwrap();
    assert_eq!(
        report["lookup"]["upstreams"][0]["parallel"],
        json!([
        {"transport":"dot","path":"socks5"},{"transport":"doh","path":"socks5"}])
    );
    assert!(!report.to_string().contains("198.51."));
    for k in ["local_secondary", "remote_secondary"] {
        for (field, val) in [
            ("port", json!(53)),
            ("server_name", json!("192.0.2.99")),
            ("insecure_skip_verify", json!(true)),
        ] {
            let mut bad = p.clone();
            bad[k][field] = val;
            assert!(compile(bad).is_err());
        }
        for port in [7890, 15353] {
            let mut bad = p.clone();
            bad[k]["dial_ip"] = json!("127.0.0.1");
            bad[k]["port"] = json!(port);
            assert!(compile(bad).is_err());
        }
    }
}

#[test]
fn doh_ip_identity_must_equal_the_fixed_address() {
    for (ip, authority) in [
        ("192.0.2.10", "192.0.2.10"),
        ("2001:db8::7", "[2001:db8::7]"),
    ] {
        let mut input = policy();
        input["local"]["server_name"] = json!(ip);
        input["local"]["dial_ip"] = json!(ip);
        let config = compile(input.clone()).unwrap();
        assert_eq!(
            plugin(&config, "local_tls")["args"]["upstreams"][0],
            json!({"addr":format!("https://{authority}:443/dns-query"),"dial_addr":format!("{authority}:443"),"insecure_skip_verify":false})
        );
        input["local"]["transport"] = json!("dot");
        assert!(compile(input).is_err());
    }
    for ip in ["::ffff:192.0.2.10", "0.0.0.0", "ff02::1"] {
        let mut input = policy();
        input["local"]["server_name"] = json!(ip);
        input["local"]["dial_ip"] = json!(ip);
        assert!(compile(input).is_err());
    }
}

#[test]
fn lan_proxy_is_explicit_and_only_applies_to_remote() {
    for addr in ["10.1.2.3:1024", "172.31.1.1:1080", "192.168.1.1:65535"] {
        let mut input = policy();
        input["remote_path"] = json!({"socks5":addr});
        assert!(compile(input.clone()).is_err());
        input["remote_path"] = json!({"lan_socks5":addr});
        let cfg = compile(input.clone()).unwrap();
        let up = &plugin(&cfg, "remote_tls")["args"]["upstreams"][0];
        assert_eq!(up["socks5"], addr);
        assert_eq!(up["insecure_skip_verify"], false);
        assert_eq!(up["dial_addr"], "198.51.100.20:853");
        assert!(plugin(&cfg, "local_tls")["args"]["upstreams"][0]
            .get("socks5")
            .is_none());
        for route in ["local", "remote"] {
            let mut conflict = input.clone();
            let a: SocketAddr = addr.parse().unwrap();
            conflict[route]["dial_ip"] = json!(a.ip());
            conflict[route]["port"] = json!(a.port());
            assert!(compile(conflict).is_err());
        }
    }
    for bad in [
        "127.0.0.1:1080",
        "10.0.0.1:53",
        "0.0.0.0:1080",
        "172.32.0.1:1080",
        "169.254.1.2:1080",
        "[::ffff:10.1.2.3]:1080",
        "proxy.test:1080",
        "user:pw@10.1.2.3:1080",
        "192.0.2.1:1080",
    ] {
        let mut input = policy();
        input["remote_path"] = json!({"lan_socks5":bad});
        assert!(compile(input).is_err(), "{bad}");
    }
}

#[test]
fn reject_unsafe_endpoints_and_downgrades() {
    for (key, value) in [
        ("/listen_port", json!(53)),
        ("/listen_port", json!(65536)),
        ("/local/dial_ip", json!("0.0.0.0")),
        ("/remote/dial_ip", json!("dns.example")),
        ("/remote/dial_ip", json!("::ffff:127.0.0.1")),
        ("/local/dial_ip", json!("ff02::1")),
        ("/local/transport", json!("http")),
        ("/remote/transport", json!("udp")),
        ("/local/server_name", json!("1.1.1.1")),
        ("/remote/server_name", json!("host.test@evil.test")),
        ("/local/server_name", json!("host.test/path")),
        ("/remote/port", json!(0)),
        ("/local/port", json!(53)),
        ("/remote_path", json!(null)),
        ("/remote_path/socks5", json!("192.0.2.10:7890")),
        ("/remote_path/socks5", json!("127.0.0.1:15353")),
        ("/remote_path/socks5", json!("user:pass@127.0.0.1:7890")),
    ] {
        let mut input = policy();
        *input.pointer_mut(key).unwrap() = value;
        assert!(compile(input).is_err(), "{key}");
    }
    for port in [15353, 7890] {
        let mut input = policy();
        input["remote"]["dial_ip"] = json!("127.0.0.1");
        input["remote"]["port"] = json!(port);
        assert!(compile(input).is_err());
    }
}

#[test]
fn deny_unknown_duplicate_and_missing_fields() {
    for field in [
        "insecure_skip_verify",
        "socks5",
        "bootstrap",
        "fallback",
        "extra",
    ] {
        let mut input = policy();
        input["remote"][field] = json!(true);
        assert!(compile(input).is_err());
    }
    for field in ["default", "remote_path", "listen_port"] {
        let mut input = policy();
        input.as_object_mut().unwrap().remove(field);
        assert!(compile(input).is_err());
    }
    let duplicate = EXAMPLE.replacen('{', r#"{"listen_port":5353,"#, 1);
    assert!(serde_json::from_str::<Policy>(&duplicate).is_err());
}

#[test]
fn encrypted_listeners_are_loopback_only_and_reuse_dispatch() {
    let mut input = policy();
    input["client_tls"] = json!({
        "cert":"/private/cert.pem", "key":"/private/key.pem",
        "dot_port":18530, "doh_port":18443, "doq_port":18530
    });
    let cfg = compile(input).unwrap();
    for (tag, kind, port) in [
        ("dot", "tcp_server", 18530),
        ("doh", "http_server", 18443),
        ("doq", "quic_server", 18530),
    ] {
        let listener = plugin(&cfg, tag);
        assert_eq!(listener["type"], kind);
        let args = &listener["args"];
        assert_eq!(args["cert"], "/private/cert.pem");
        assert_eq!(args["key"], "/private/key.pem");
        assert_eq!(args["listen"], format!("127.0.0.1:{port}"));
        if tag == "doh" {
            assert_eq!(
                args["entries"],
                json!([{"path":"/dns-query","exec":"dispatch"}])
            );
        } else {
            assert_eq!(args["entry"], "dispatch");
        }
    }
    for (key, tag) in [
        ("dot_port", "dot"),
        ("doh_port", "doh"),
        ("doq_port", "doq"),
    ] {
        let mut input = policy();
        input["client_tls"] = json!({"cert":"/cert","key":"/key",key:18530});
        let cfg = compile(input).unwrap();
        assert_eq!(cfg["plugins"].as_array().unwrap().len(), 12);
        assert_eq!(plugin(&cfg, tag)["args"]["listen"], "127.0.0.1:18530");
    }
}

#[test]
fn reject_invalid_or_conflicting_client_tls() {
    for tls in [
        json!({"cert":"/c","key":"/k"}),
        json!({"cert":"/c","dot_port":18530}),
        json!({"cert":"/c","key":"/c","doh_port":18443}),
        json!({"cert":"c","key":"/k","dot_port":18530}),
        json!({"cert":"/c","key":"/k","dot_port":853}),
        json!({"cert":"/c","key":"/k","doq_port":15353}),
        json!({"cert":"/c","key":"/k","doh_port":7890}),
        json!({"cert":"/c","key":"/k","dot_port":10001}),
        json!({"cert":"/c","key":"/k","dot_port":18443,"doh_port":18443}),
        json!({"cert":"/c","key":"/k","doq_port":18530,"listen":"0.0.0.0"}),
    ] {
        let mut input = policy();
        input["local"]["dial_ip"] = json!("127.0.0.1");
        input["local"]["port"] = json!(10001);
        input["client_tls"] = tls;
        assert!(compile(input).is_err());
    }
}

#[test]
fn typed_filters_intersect_global_rules_without_changing_route_order() {
    let mut p = policy();
    p["ordered_rules"] = json!([
        "local full:keep.test",
        "nxdomain qtype:65",
        "local domain:test"
    ]);
    p["records"] = json!({"hosts":["pc.test 192.0.2.1"], "redirects":["alias.test ads.test"]});
    p["filter"] = json!({"enabled":true,"response":"nodata","rules":[
        "||ads.test^$dnstype=AAAA|HTTPS|SVCB", "||ADS.TEST^$dnstype=AAAA",
        "@@||ok.ads.test^$dnstype=HTTPS", "@@||trusted.ads.test^",
        "||all.test^", "@@||v4.all.test^$dnstype=A", "||v4.all.test^$dnstype=A",
        "||pc.test^$dnstype=AAAA","||home.arpa^$dnstype=A","||localhost.test^$dnstype=HTTPS",
        "||mx.test^$dnstype=CNAME|MX|TXT","@@||alias.test^$dnstype=AAAA","||alias.test^$dnstype=AAAA"
    ]});
    let compiled = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&compiled, "deny_28")["args"]["exps"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    let model = serde_json::from_value(p).unwrap();
    for (q, kind, route, exception) in [
        ("ads.test", "A", "local", false),
        ("ads.test", "AAAA", "blocked", false),
        ("sub.ads.test", "SVCB", "blocked", false),
        ("ads.test", "65", "blocked", false),
        ("notads.test", "64", "local", false),
        ("ads.test", "MX", "local", false),
        ("ok.ads.test", "HTTPS", "nxdomain", true),
        ("ok.ads.test", "AAAA", "blocked", false),
        ("trusted.ads.test", "SVCB", "local", true),
        ("trusted.ads.test", "A", "local", false),
        ("v4.all.test", "A", "local", true),
        ("v4.all.test", "AAAA", "blocked", false),
        ("all.test", "65535", "blocked", false),
        ("all.test", "PTR", "refused", false),
        ("all.test", "TXT", "blocked", false),
        ("pc.test", "A", "static", false),
        ("pc.test", "AAAA", "blocked", false),
        ("pc.home.arpa", "A", "refused", false),
        ("alias.test", "AAAA", "blocked", true),
        ("keep.test", "HTTPS", "local", false),
        ("mx.test", "TXT", "blocked", false),
        ("mx.test", "MX", "blocked", false),
        ("mx.test", "CNAME", "blocked", false),
        ("mx.test", "A", "local", false),
    ] {
        let r = crate::explain::predict(&model, q, kind).unwrap();
        assert_eq!(r["route"], route, "{q} {kind}");
        assert_eq!(r["filter_exception"], exception, "{q} {kind}");
        if route == "blocked" {
            assert_eq!(r["rcode"], 0);
            assert!(r.get("lookup").is_none());
        }
        if q == "alias.test" {
            assert_eq!(r["redirected"], true);
        }
        if route == "nxdomain" {
            assert_eq!(r["rule"], 2);
        }
        if q == "keep.test" {
            assert_eq!(r["rule"], 1);
        }
    }
}

#[test]
fn typed_filters_reject_unsupported_modifiers_even_when_disabled() {
    let mut p = policy();
    for rule in [
        "||a.test^$dnstype=",
        "||a.test^$dnstype=PTR",
        "||a.test^$dnstype=65",
        "a.test$dnstype=A",
        "@@||a.test^$dnstype=~HTTPS",
        "||a.test^$dnstype=A|A",
        "||a.test^$dnstype=AAAA|",
        "||a.test^$dnstype=MX||TXT",
        "||a.test^$dnstype=aaaa",
        "||a.test^$dnstype=A,important",
        "||a.test^$dnstype=A^$dnstype=AAAA",
    ] {
        p["filter"] = json!({"enabled":false,"rules":["! ignored",rule]});
        let err = compile(p.clone()).unwrap_err();
        assert!(
            err.starts_with("filter line 2:") && !err.contains("a.test"),
            "{rule}: {err}"
        );
    }
    p["filter"] = json!({"enabled":false,"rules":["||a.test^$dnstype=A"]});
    assert_eq!(compile(p).unwrap(), compile(policy()).unwrap());
}

#[test]
fn block_before_routing_with_allow_override_and_opt_in_summary() {
    let mut input = policy();
    input["filter"] =
        json!({"enabled":true,"rules":["||ads.test^","||ADS.TEST^","@@||ok.ads.test^"]});
    let cfg = compile(input.clone()).unwrap();
    assert_eq!(
        plugin(&cfg, "deny")["args"]["exps"],
        json!(["domain:ads.test"])
    );
    assert_eq!(
        plugin(&cfg, "blocked")["args"],
        json!([{"exec":"reject 3"}])
    );
    assert_eq!(
        plugin(&cfg, "dispatch")["args"][3],
        json!({"matches":["qname $deny","!qname $allow"],"exec":"goto blocked"})
    );
    assert!(!cfg.to_string().contains("query_summary"));
    input["query_log"] = json!(true);
    input["filter"]["response"] = json!("refused");
    let cfg = compile(input.clone()).unwrap();
    assert_eq!(plugin(&cfg, "blocked")["args"][1]["exec"], "reject 5");
    assert_eq!(
        plugin(&cfg, "dispatch")["args"][0]["exec"],
        "query_summary kbox_query"
    );
    input["filter"]["enabled"] = json!(false);
    assert!(!compile(input.clone())
        .unwrap()
        .to_string()
        .contains("blocked"));
    input["filter"]["rules"] = json!(["good.test", "||bad.test^$client=x"]);
    assert!(compile(input).unwrap_err().contains("line 2"));
}

#[test]
fn private_zones_exempt_exact_static_owners_only() {
    let mut input = policy();
    input["records"] = json!({
        "private_domains":["Corp.Test"],
        "hosts":["NAS.corp.test 192.0.2.4 2001:0db8::4","cam.local 192.0.2.5","web.example 192.0.2.6"],
        "redirects":["desk.corp.test NAS.corp.test"]
    });
    let cfg = compile(input).unwrap();
    assert_eq!(
        plugin(&cfg, "private_names")["args"]["exps"],
        json!(["domain:corp.test"])
    );
    assert_eq!(
        plugin(&cfg, "private_owners")["args"]["exps"],
        json!([
            "full:cam.local",
            "full:nas.corp.test",
            "full:desk.corp.test"
        ])
    );
    assert_eq!(
        plugin(&cfg, "static_hosts")["args"]["entries"][0],
        "full:nas.corp.test 192.0.2.4 2001:db8::4"
    );
    assert_eq!(
        plugin(&cfg, "static_names")["args"]["exps"],
        json!(["full:cam.local", "full:nas.corp.test", "full:web.example"])
    );
    let rules = plugin(&cfg, "dispatch")["args"].as_array().unwrap();
    assert_eq!(rules[2]["matches"][1], "!qname $private_owners");
    assert_eq!(
        rules[3],
        json!({"matches":["qname $private_names","!qname $private_owners"],"exec":"reject 5"})
    );
    assert_eq!(rules[4]["exec"], "$aliases");
    assert_eq!(
        rules[5],
        json!({"matches":["qname $static_names"],"exec":"goto static_route"})
    );
    // A skipped rewrite (e.g. a non-IN query) must still stop before any network route.
    assert_eq!(
        rules[6],
        json!({"matches":["qname $private_owners"],"exec":"reject 5"})
    );
    assert_eq!(rules[7]["exec"], "goto local_route");
    // An absent type at an exact local owner must not trigger the default upstream.
    assert_eq!(
        plugin(&cfg, "static_route")["args"],
        json!([
            {"exec":"$static_hosts"},{"matches":["!has_resp"],"exec":"reject 0"}
        ])
    );
}

#[test]
fn manual_ptr_address_target_and_ttl_follow_compiled_records() {
    let mut p = policy();
    p["records"] = json!({
        "ptr":["192.0.2.7 Preferred.home.arpa ttl=0","2001:db8::a V6.test ttl=86400","192.0.2.8 old.test"],
        "local_rr":["other.test 22 A 192.0.2.7","alias.test 99 AAAA 2001:db8::a","derived.test 5 A 192.0.2.10"],
        "ptr_from_local_rr":true,"ptr_from_hosts":true,"hosts":["host.test 192.0.2.9"],
        "ptr_nxdomain":["2.0.192.in-addr.arpa"]});
    let cfg = compile(p.clone()).unwrap();
    p["records"]["ptr"][2] = json!("192.0.2.8 old.test ttl=60");
    assert_eq!(cfg, compile(p.clone()).unwrap());
    let model = serde_json::from_value(p).unwrap();
    let check = |s: &str| crate::explain::checks::check(&model, s);
    let result=check("192.0.2.7 PTR static_ptr ptr_target=preferred.HOME.arpa. ptr_ttl=0s ptr_source=manual via=none
        2001:0db8::A 12 static_ptr ptr_ttl=86400s ptr_target=v6.test
        8.2.0.192.in-addr.arpa. PTR static_ptr ptr_ttl=60s ptr_target=old.test
        192.0.2.9 PTR static_ptr ptr_target=host.test ptr_source=hosts
        192.0.2.10 PTR static_ptr ptr_target=derived.test ptr_source=local_rr
        192.0.2.11 PTR nxdomain ptr_ttl=none
        2001:db8::b PTR refused via=none").unwrap();
    assert_eq!(result["passed"], 7, "{result}");
    let v6 = format!("a.{}8.b.d.0.1.0.0.2.ip6.arpa.", "0.".repeat(23));
    let predict = |q: &str| crate::explain::predict(&model, q, "PTR").unwrap();
    assert_eq!(predict("2001:db8::a"), predict(&v6));
    let failures = check(
        "192.0.2.7 PTR static_ptr ptr_target=other.test ptr_ttl=0s ptr_source=manual
        192.0.2.11 PTR static_ptr ptr_target=missing.test
        2001:db8::a PTR static_ptr ptr_target=v6.test ptr_ttl=60s",
    )
    .unwrap();
    assert_eq!(failures["passed"], 0);
    for i in [0, 1] {
        assert_eq!(failures["failures"][i]["ptr_target_mismatch"], true);
    }
    assert!(failures["failures"][2].get("ptr_target_mismatch").is_none());
    assert_eq!(failures["failures"][2]["ptr_ttl"], "86400s");
    let reports = json!([result, failures, predict("192.0.2.7")]).to_string();
    for private in ["home.arpa", ".test", "192.0.2.7"] {
        assert!(!reports.contains(private), "{reports}");
    }
    for case in [
        "192.0.2.7 PTR static_ptr ptr_target=",
        "192.0.2.7 PTR static_ptr ptr_target=a..",
        "192.0.2.7 PTR static_ptr ptr_target=ip6.arpa",
        "192.0.2.7 PTR static_ptr ptr_target=a ptr_target=b",
        "192.0.2.7 PTR refused ptr_target=a",
        "test.example A static_ptr ptr_target=a",
    ] {
        assert!(check(case).is_err(), "{case}");
    }
}

#[test]
fn manual_ptr_invalid_ttl_and_address_are_rejected() {
    let mut p = policy();
    for invalid in [
        "ttl=",
        "ttl=00",
        "ttl=+1",
        "ttl=-1",
        "ttl=1s",
        "ttl=86401",
        "ttl=4294967296",
        "ttl=0 ttl=1",
        "300",
    ] {
        p["records"] = json!({"ptr":[format!("192.0.2.7 name.test {invalid}")]});
        assert!(compile(p.clone()).is_err(), "{invalid}");
    }
    p["records"] = json!({"ptr":["2001:db8::1 first.test ttl=0","2001:0db8::1 second.test"]});
    assert!(compile(p).is_err());
    for addr in [
        "::ffff:192.0.2.1",
        "[::1]",
        "fe80::1%lo",
        "192.0.2.1:53",
        "255.255.255.255",
        "0.0.0.0",
        "::",
        "ff02::1",
        "192.0.2.999",
    ] {
        assert!(crate::records::query_name(addr, 12).is_err(), "{addr}");
    }
    for addr in ["192.0.2.7", "2001:db8::a"] {
        for kind in [1, 28, 65] {
            assert!(crate::records::query_name(addr, kind).is_err());
        }
    }
}

#[test]
fn local_rr_ptr_is_opt_in_and_preserves_forward_ttls_and_manual_priority() {
    let mut p = policy();
    p["records"] = json!({
        "local_rr":["DUAL.home.arpa 0 A 192.0.2.7","dual.home.arpa 0 A 192.0.2.8",
            "dual.home.arpa 86400 AAAA 2001:0db8::a","other.test 60 TXT 192.0.2.9"],
        "ptr":["192.0.2.8 preferred.home.arpa"],
        "hosts":["host.test 192.0.2.5"],"ptr_from_hosts":true,
        "wildcard_hosts":["*.lab.test 192.0.2.10"], "redirects":["alias.home.arpa dual.home.arpa"],
        "ptr_nxdomain":["2.0.192.in-addr.arpa","ip6.arpa"]});
    let original = compile(p.clone()).unwrap();
    for bad in [json!("true"), json!(1), Value::Null, json!([])] {
        p["records"]["ptr_from_local_rr"] = bad;
        assert!(compile(p.clone()).is_err());
    }
    p["records"]["ptr_from_local_rr"] = json!(false);
    assert_eq!(compile(p.clone()).unwrap(), original);
    let off = serde_json::from_value(p.clone()).unwrap();
    let q = "7.2.0.192.in-addr.arpa";
    assert_eq!(
        crate::explain::predict(&off, q, "PTR").unwrap()["route"],
        "nxdomain"
    );
    p["records"]["ptr_from_local_rr"] = json!(true);
    let cfg = compile(p.clone()).unwrap();
    let rules = &plugin(&cfg, "static_ptr")["args"]["rules"];
    assert_eq!(rules.as_array().unwrap().len(), 4);
    assert_eq!(rules[1], "7.2.0.192.in-addr.arpa. 0 IN PTR dual.home.arpa.");
    assert_eq!(
        rules[2],
        "8.2.0.192.in-addr.arpa. 60 IN PTR preferred.home.arpa."
    );
    let model = serde_json::from_value(p.clone()).unwrap();
    let check = |s: &str| crate::explain::checks::check(&model, s);
    let v6 = format!("a.{}8.b.d.0.1.0.0.2.ip6.arpa", "0.".repeat(23));
    let cases = format!(
        "{q} PTR static_ptr ptr_source=local_rr ptr_ttl=0s local_rr=none via=none
        {v6} 12 static_ptr ptr_ttl=86400s ptr_source=local_rr
        5.2.0.192.in-addr.arpa PTR static_ptr ptr_source=hosts ptr_ttl=60s
        8.2.0.192.in-addr.arpa PTR static_ptr ptr_source=manual ptr_ttl=60s
        9.2.0.192.in-addr.arpa PTR nxdomain ptr_source=none ptr_ttl=none
        10.2.0.192.in-addr.arpa PTR nxdomain ptr_source=none
        other.test PTR refused ptr_source=none
        dual.home.arpa A static ptr_source=none ptr_ttl=none local_count=2"
    );
    let result = check(&cases).unwrap();
    assert_eq!(result["passed"], 8, "{result}");
    let failure = check(&format!("{q} PTR static_ptr ptr_source=manual ptr_ttl=60s")).unwrap();
    assert_eq!(failure["failures"][0]["ptr_source"], "local_rr");
    assert_eq!(failure["failures"][0]["ptr_ttl"], "0s");
    assert!(!failure.to_string().contains("home.arpa"));
    for bad in [
        "ptr_ttl=00s",
        "ptr_ttl=off",
        "ptr_ttl=86401s",
        "ptr_ttl=1",
        "ptr_source=auto",
        "ptr_source=hosts ptr_source=manual",
        "ptr_ttl=0s ptr_ttl=1s",
    ] {
        assert!(
            check(&format!("{q} PTR static_ptr {bad}")).is_err(),
            "{bad}"
        );
    }
    p["records"]["disable_hosts"] = json!(true);
    let disabled = serde_json::from_value(p).unwrap();
    let plan = crate::explain::predict(&disabled, q, "PTR").unwrap();
    assert_eq!(plan["ptr"], json!({"source":"local_rr","ttl":0}));
    assert!(!plan.to_string().contains("dual.home.arpa"));
    assert_eq!(
        crate::explain::predict(&disabled, "5.2.0.192.in-addr.arpa", "PTR").unwrap()["route"],
        "nxdomain"
    );
}

#[test]
fn local_rr_ptr_requires_explicit_shared_owner_across_enabled_sources() {
    let mut p = policy();
    let a = "a.home.arpa 30 AAAA 2001:db8::7";
    let b = "b.home.arpa 90 AAAA 2001:0DB8:0::7";
    for (records, index) in [
        (json!({"local_rr":[a,b]}), 1),
        (json!({"local_rr":[b,a]}), 1),
        (
            json!({"hosts":["a.home.arpa 2001:db8::7"],"ptr_from_hosts":true,"local_rr":[b]}),
            0,
        ),
    ] {
        p["records"] = records;
        p["records"]["ptr_from_local_rr"] = json!(true);
        assert_eq!(
            compile(p.clone()).unwrap_err(),
            format!("records.local_rr[{index}]: shared address requires an explicit PTR")
        );
        p["records"]["ptr"] = json!(["2001:db8::7 primary.test"]);
        let cfg = compile(p.clone()).unwrap();
        let rules = plugin(&cfg, "static_ptr")["args"]["rules"]
            .as_array()
            .unwrap();
        assert_eq!(rules.len(), 1);
        assert!(rules[0]
            .as_str()
            .unwrap()
            .ends_with(" 60 IN PTR primary.test."));
    }
    p["records"]["ptr"] = json!([]);
    p["records"]["disable_hosts"] = json!(true);
    let cfg = compile(p.clone()).unwrap();
    assert!(plugin(&cfg, "static_ptr")["args"]["rules"][0]
        .as_str()
        .unwrap()
        .ends_with(" 90 IN PTR b.home.arpa."));
}

#[test]
fn reverse_nxdomain_is_ptr_only_and_follows_static_answers() {
    let mut p = policy();
    p["records"] =
        json!({"ptr":["127.0.0.1 one.test"], "ptr_nxdomain":["127.in-addr.arpa","ip6.arpa"]});
    let model: Policy = serde_json::from_value(p.clone()).unwrap();
    for (n, q, r) in [
        ("1.0.0.127.in-addr.arpa", "PTR", "static_ptr"),
        ("2.0.0.127.in-addr.arpa", "PTR", "nxdomain"),
        ("a.ip6.arpa", "PTR", "nxdomain"),
        ("a.ip6.arpa", "A", "refused"),
        ("2.0.0.10.in-addr.arpa", "PTR", "refused"),
    ] {
        assert_eq!(crate::explain::predict(&model, n, q).unwrap()["route"], r);
    }
    for bad in ["example.com", "notip6.arpa", "in-addr.arpa full:evil"] {
        p["records"]["ptr_nxdomain"] = json!([bad]);
        assert!(compile(p.clone()).is_err());
    }
}

#[test]
fn static_ptr_precedes_terminal_refusal_for_unknown_reverse_names() {
    let mut input = policy();
    input["query_log"] = json!(true);
    input["records"] = json!({"ptr":[
        "192.0.2.7 Desk.Corp.Test",
        "1234:5678:9abc:def0:1234:5678:9abc:def0 nas.home.arpa"
    ]});
    let cfg = compile(input).unwrap();
    assert_eq!(plugin(&cfg, "static_ptr")["type"], "arbitrary");
    assert_eq!(plugin(&cfg,"static_ptr")["args"]["rules"],json!([
        "7.2.0.192.in-addr.arpa. 60 IN PTR desk.corp.test.",
        "0.f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.0.f.e.d.c.b.a.9.8.7.6.5.4.3.2.1.ip6.arpa. 60 IN PTR nas.home.arpa."
    ]));
    let rules = plugin(&cfg, "dispatch")["args"].as_array().unwrap();
    assert_eq!(
        rules[1],
        json!({"matches":["qtype 12"],"exec":"$static_ptr"})
    );
    assert_eq!(
        rules[2],
        json!({"matches":["qtype 12","has_resp"],"exec":"accept"})
    );
    assert_eq!(rules[3], json!({"matches":["qtype 12"],"exec":"reject 5"}));
}

#[test]
fn redirect_filters_both_names_then_routes_the_destination() {
    let mut input = policy();
    input["records"] = json!({"redirects":["shop.local.example AdS.Remote.Example"]});
    input["filter"] =
        json!({"enabled":true,"rules":["||remote.example^","@@||shop.local.example^"]});
    let cfg = compile(input).unwrap();
    assert_eq!(
        plugin(&cfg, "aliases")["args"]["rules"],
        json!(["full:shop.local.example ads.remote.example"])
    );
    let rules = plugin(&cfg, "dispatch")["args"].as_array().unwrap();
    let i = rules.iter().position(|r| r["exec"] == "$aliases").unwrap();
    assert_eq!(
        rules[i - 1],
        json!({"matches":["qname $deny","!qname $allow"],"exec":"goto blocked"})
    );
    assert_eq!(rules[i + 1], rules[i - 1]);
    assert_eq!(rules[i + 2]["exec"], "goto local_route");
    assert_eq!(rules[i + 3]["exec"], "goto remote_route");
}

#[test]
fn reject_record_injection_collisions_redirect_chains_and_private_leaks() {
    for records in [
        json!({"hosts":["bad.test"]}),
        json!({"hosts":["localhost 192.0.2.3"]}),
        json!({"hosts":["x.ip6.arpa 192.0.2.3"]}),
        json!({"hosts":["*.test 192.0.2.3"]}),
        json!({"hosts":["x.test 192.0.2.3\nother.test 192.0.2.4"]}),
        json!({"hosts":["x.test 192.0.2.3","X.TEST ::1"]}),
        json!({"hosts":["x.test 0.0.0.0"]}),
        json!({"hosts":["x.test 255.255.255.255"]}),
        json!({"hosts":["x.test ff02::1"]}),
        json!({"hosts":["x.test ::ffff:192.0.2.3"]}),
        json!({"ptr":["::1 x.test","0:0:0:0:0:0:0:1 y.test"]}),
        json!({"ptr":["192.0.2.1 test.example extra"]}),
        json!({"ptr":["192.0.2.1 test.example\r"]}),
        json!({"redirects":["x.test x.test"]}),
        json!({"redirects":["a.test B.Test","b.test c.test"]}),
        json!({"redirects":["a.test b.test","b.test a.test"]}),
        json!({"redirects":["x.test y.test","X.TEST z.test"]}),
        json!({"hosts":["x.test 192.0.2.5"],"redirects":["X.TEST y.test"]}),
        json!({"redirects":["x.home.arpa outside.example"]}),
        json!({"redirects":["outside.example missing.local"]}),
        json!({"private_domains":["corp.test"],"redirects":["x.CORP.TEST remote.example"]}),
        json!({"private_domains":["corp.test"],"redirects":["public.test y.corp.test"]}),
        json!({"private_domains":["Remote.Example"]}),
        json!({"private_domains":["test.cn"]}),
        json!({"private_domains":["x.local"]}),
        json!({"private_domains":["corp.test","sub.corp.test"]}),
        json!({"unknown":[]}),
    ] {
        let mut input = policy();
        input["records"] = records.clone();
        assert!(compile(input).is_err(), "{records}");
    }
}

#[test]
fn cache_is_per_route_and_ddns_bypasses_cache_before_ttl_cap() {
    let mut input = policy();
    input["resolution"] = json!({
        "cache_entries":128,"ddns_domains":["My.Ddns.Test"],"ddns_ttl":15,
        "gray_domains":["gray.test"],"local_ips":["192.0.2.0/24"],"deny_ips":["203.0.113.42"]
    });
    let cfg = compile(input).unwrap();
    assert_eq!(
        plugin(&cfg, "dynamic_names")["args"]["exps"],
        json!(["domain:my.ddns.test"])
    );
    for route in ["local", "remote", "gray"] {
        let cache = format!("{route}_cache");
        let lookup = format!("{route}_lookup");
        assert_eq!(
            plugin(&cfg, &cache)["args"],
            json!({"size":128,"lazy_cache_ttl":0})
        );
        let inner = plugin(&cfg, &lookup)["args"].as_array().unwrap();
        assert_eq!(
            inner[0],
            json!({"matches":["!qname $dynamic_names",*CACHE_QTYPES],"exec":format!("${cache}")})
        );
        assert_eq!(inner[1], json!({"matches":["has_resp"],"exec":"accept"}));
        assert_eq!(
            inner.last().unwrap(),
            &json!({"matches":["resp_ip $unsafe_ips"],"exec":"drop_resp"})
        );
        assert_eq!(
            plugin(&cfg, &format!("{route}_route"))["args"],
            json!([
                {"exec":format!("${lookup}")},
                {"matches":["!has_resp"],"exec":"reject 2"},
                {"matches":["qname $dynamic_names"],"exec":"ttl 0-15"}
            ])
        );
    }
}

#[test]
fn scoped_bypass_pairs_are_strict_and_legacy_defaults_are_stable() {
    let mut p = policy();
    p["resolution"] = json!({"cache_entries":256});
    let legacy = compile(p.clone()).unwrap();
    p["resolution"]["cache_bypass_rules"] = json!([]);
    assert_eq!(compile(p.clone()).unwrap(), legacy);
    for bad in [
        json!(null),
        json!("TXT x.test"),
        json!([1]),
        json!(["A"]),
        json!(["TXT x"]),
        json!(["txt x.test"]),
        json!(["PTR x.test"]),
        json!(["16 x.test"]),
        json!(["A x.test", "A X.Test"]),
        json!(["A *.test"]),
        json!(["TXT a..test"]),
        json!(["TXT _bad_.test"]),
        json!(["TXT x.test."]),
        json!(["TXT x.test extra"]),
        json!(["TXT  x.test"]),
        json!(["TXT x.test\nmark 1"]),
        json!(["TXT localhost.test", "A localhost"]),
    ] {
        p["resolution"]["cache_bypass_rules"] = bad;
        let err = compile(p.clone()).unwrap_err();
        assert!(!err.to_ascii_lowercase().contains("x.test"));
    }
    for n in [256, 257] {
        let rows: Vec<_> = (0..n).map(|i| format!("TXT d{i}.example")).collect();
        p["resolution"]["cache_bypass_rules"] = json!(rows);
        assert_eq!(compile(p.clone()).is_ok(), n == 256);
    }
    let kinds = [
        "A", "AAAA", "TXT", "CNAME", "MX", "SRV", "SVCB", "HTTPS", "NS", "SOA",
    ];
    let rows: Vec<_> = kinds.iter().map(|t| format!("{t} One.Test")).collect();
    p["resolution"]["cache_bypass_rules"] = json!(rows);
    let model: Policy = serde_json::from_value(p).unwrap();
    for kind in kinds {
        let result = crate::explain::predict(&model, "one.test", kind).unwrap();
        assert_eq!(result["lookup"]["cache_bypass_rule_match"], true);
    }
}

#[test]
fn caa_routes_filters_and_cache_type_boundaries() {
    let mut p = policy();
    p["resolution"] = json!({"cache_entries":128,"cache_ttl_max":2,"cache_log":true,
        "response_ttl_max":10,"cache_bypass_domains":["fresh.test"],"local_ips":["192.0.2.0/24"]});
    p["query_log"] = json!(true);
    p["filter"] = json!({"enabled":true,"response":"nodata","rules":["||ads.test^$dnstype=CAA","@@||ok.ads.test^$dnstype=CAA"]});
    p["upstream_groups"] = json!([{"name":"edge","path":"direct","upstreams":[p["local"]]},
        {"name":"off","path":"direct","cache_entries":0,"upstreams":[p["local"]]}]);
    p["ordered_rules"] = json!([
        "local qtype:CAA domain:split.test",
        "group:edge domain:edge.test",
        "group:off domain:off.test",
        "gray domain:gray.test",
        "fallback domain:fallback.test",
        "refused qtype:CAA domain:reject.test"
    ]);
    let model: Policy = serde_json::from_value(p.clone()).unwrap();
    let cases = "split.test CAA local 1 cache=bypass cache_ttl=off ttl=10s
        split.test A remote cache=eligible cache_ttl=2s
        edge.test 257 group:edge cache=bypass
        off.test caa group:off cache=off
        gray.test CAA gray cache=bypass
        fallback.test CAA fallback cache=bypass
        ads.test CAA blocked cache=none
        ads.test A remote cache=eligible
        ok.ads.test CAA remote cache=bypass
        reject.test CAA refused cache=none
        x.test 255 remote cache=eligible
        x.test 256 remote cache=bypass
        x.test 65535 remote cache=bypass";
    assert_eq!(
        crate::explain::checks::check(&model, cases).unwrap()["passed"],
        13
    );
    let r = crate::explain::predict(&model, "fresh.test", "CAA").unwrap();
    assert_eq!(r["qtype"], 257);
    assert_eq!(r["lookup"]["cache_bypass_high_type"], true);
    assert_eq!(r["lookup"]["cache_bypass_match"], true);
    assert_eq!(r["lookup"]["cache_log"], "bypass");
    let cfg = model.compile().unwrap();
    let types = plugin(&cfg, "remote_lookup")["args"][0]["matches"][1]
        .as_str()
        .unwrap()
        .strip_prefix("qtype ")
        .unwrap();
    assert!(types
        .split_whitespace()
        .map(|s| s.parse::<u16>().unwrap())
        .eq(1..=255));
    for (field, bad) in [
        ("cache_bypass_rules", "CAA x.test"),
        ("cache_bypass_types", "CAA"),
    ] {
        let mut copy = p.clone();
        copy["resolution"][field] = json!([bad]);
        assert!(compile(copy).is_err());
    }
}

#[test]
fn group_cache_types_extend_global_guards_only_on_the_selected_route() {
    let mut p = policy();
    p["query_log"] = json!(true);
    p["resolution"] = json!({"cache_log":true,"cache_entries":128,"cache_bypass_types":["AAAA","MX"],
        "cache_ttl_max":8,"cache_bypass_rules":["TXT overlap.edge.test"],
        "ddns_limits":["overlap.edge.test 2"]});
    p["upstream_groups"] = json!([
        {"name":"edge","path":"remote","cache_ttl_max":4,"response_ttl_max":12,"upstreams":[p["remote"]]},
        {"name":"normal","path":"direct","upstreams":[p["local"]]},
        {"name":"cold","path":"direct","cache_entries":0,"upstreams":[p["remote"]]}]);
    p["ordered_rules"] = json!([
        "group:edge domain:edge.test",
        "group:normal domain:normal.test",
        "group:cold domain:cold.test"
    ]);
    p["records"] =
        json!({"redirects":["alias.test x.edge.test"],"hosts":["fixed.edge.test 192.0.2.1"]});
    let initial = compile(p.clone()).unwrap();
    p["upstream_groups"][0]["cache_bypass_types"] = json!(["AAAA", "MX"]);
    assert_eq!(initial, compile(p.clone()).unwrap());
    p["upstream_groups"][0]["cache_bypass_types"] = json!(["TXT", "AAAA"]);
    let cfg = compile(p.clone()).unwrap();
    for tag in ["group_normal_lookup", "remote_lookup", "local_lookup"] {
        assert_eq!(plugin(&initial, tag), plugin(&cfg, tag));
    }
    let chain = plugin(&cfg, "group_edge_lookup")["args"]
        .as_array()
        .unwrap();
    let guards = &chain
        .iter()
        .find(|s| s["exec"] == "$group_edge_cache")
        .unwrap()["matches"];
    assert!(guards
        .as_array()
        .unwrap()
        .contains(&json!("!qtype 15 16 28")));
    let model = serde_json::from_value(p.clone()).unwrap();
    let check = |s: &str| crate::explain::checks::check(&model, s);
    let result=check("alias.test TXT group:edge cache=bypass group_cache_type=matched cache_ttl=off ttl=12s
        x.edge.test AAAA group:edge cache=bypass group_cache_type=matched
        x.edge.test A group:edge cache=eligible group_cache_type=unmatched cache_ttl=4s
        x.edge.test MX group:edge cache=bypass group_cache_type=unmatched
        x.edge.test CAA group:edge cache=bypass group_cache_type=unmatched
        overlap.edge.test TXT group:edge cache=bypass group_cache_type=matched cache_rule=matched ddns=2s
        normal.test TXT group:normal cache=eligible group_cache_type=off cache_ttl=8s
        cold.test TXT group:cold cache=off group_cache_type=off
        fixed.edge.test TXT static cache=none group_cache_type=none
        other.test TXT remote cache=eligible group_cache_type=none").unwrap();
    assert_eq!(result["passed"], 10, "{result}");
    let info = &crate::explain::predict(&model, "alias.test", "TXT").unwrap()["lookup"];
    assert_eq!(info["cache_bypass_type_match"], false);
    assert_eq!(info["cache_log"], "bypass");
    let mismatch = check("x.edge.test TXT group:edge group_cache_type=off").unwrap();
    assert_eq!(mismatch["failures"][0]["group_cache_type"], "matched");
    assert_eq!(mismatch["failures"][0]["expected_group_cache_type"], "off");
    for value in ["unknown", "on", "off group_cache_type=matched"] {
        assert!(check(&format!(
            "x.edge.test TXT group:edge group_cache_type={value}"
        ))
        .is_err());
    }
}

#[test]
fn group_cache_types_require_a_live_cache_and_valid_distinct_names() {
    let mut p = policy();
    p["upstream_groups"] = json!([{"name":"edge","path":"direct","upstreams":[p["local"]],"cache_bypass_types":["TXT"]}]);
    assert!(compile(p.clone())
        .unwrap_err()
        .contains("group cache_bypass_types requires"));
    p["resolution"] = json!({"cache_entries":128});
    p["upstream_groups"][0]["cache_entries"] = json!(0);
    assert!(compile(p.clone()).is_err());
    p["resolution"] = json!({"cache_entries":0});
    p["upstream_groups"][0]["cache_entries"] = json!(64);
    for bad in [
        Value::Null,
        json!("private.test"),
        json!([false]),
        json!([]),
        json!([16]),
        json!(["16"]),
        json!(["TXT", "TXT"]),
        json!(["txt"]),
        json!(["PTR"]),
        json!(["AAAA "]),
        json!(["CAA"]),
        json!(["ANY"]),
    ] {
        p["upstream_groups"][0]["cache_bypass_types"] = bad;
        let error = compile(p.clone()).unwrap_err();
        assert!(
            error.contains("invalid group cache_bypass_types") && !error.contains("private.test"),
            "{error}"
        );
    }
    p["upstream_groups"][0]["cache_bypass_types"] =
        json!(["A", "AAAA", "TXT", "MX", "CNAME", "SRV", "SVCB", "HTTPS", "NS", "SOA"]);
    p["default"] = json!("group:edge");
    let model = serde_json::from_value(p).unwrap();
    for kind in [
        "A", "AAAA", "TXT", "MX", "CNAME", "SRV", "SVCB", "HTTPS", "NS", "SOA",
    ] {
        let info = &crate::explain::predict(&model, "example.test", kind).unwrap()["lookup"];
        assert_eq!(info["group_cache_type"], "matched");
        assert_eq!(info["cache_eligible"], false);
        assert!(info.get("cache_bypass_type_match").is_none());
    }
}

#[test]
fn cache_type_bypass_is_optional_validated_and_disjoint_in_logs() {
    let mut p = policy();
    p["resolution"] = json!({"cache_entries":128});
    let before = compile(p.clone()).unwrap();
    p["resolution"]["cache_bypass_types"] = json!([]);
    assert_eq!(compile(p.clone()).unwrap(), before);
    for bad in [
        json!(null),
        json!("TXT"),
        json!([16]),
        json!(["16"]),
        json!(["PTR"]),
        json!(["txt"]),
        json!(["TXT", "TXT"]),
        json!(["MX", "ANY"]),
        json!(["A", "AAAA "]),
    ] {
        p["resolution"]["cache_bypass_types"] = bad;
        assert!(compile(p.clone()).is_err());
    }
    p["resolution"]["cache_bypass_types"] =
        json!(["TXT", "A", "AAAA", "MX", "SVCB", "HTTPS", "CNAME", "SRV"]);
    let model: Policy = serde_json::from_value(p.clone()).unwrap();
    for kind in [
        "A", "AAAA", "MX", "5", "txt", "SVCB", "HTTPS", "SRV", "65535",
    ] {
        let plan = crate::explain::predict(&model, "x.test", kind).unwrap();
        assert_eq!(plan["lookup"]["cache_bypass_type_match"], kind != "65535");
        assert_eq!(plan["lookup"]["cache_eligible"], false);
        assert_eq!(
            plan["lookup"].get("cache_bypass_high_type").is_some(),
            kind == "65535"
        );
    }
    p["query_log"] = json!(true);
    p["resolution"] = json!({"cache_entries":128,"cache_bypass_types":["AAAA","TXT"],
        "ddns_domains":["fresh.test"],"ddns_ttl":5,"cache_log":true,
        "cache_bypass_domains":["fresh.test"],"cache_ttl_max":2,"response_ttl_max":4});
    let cfg = compile(p.clone()).unwrap();
    let seq = &plugin(&cfg, "remote_lookup")["args"];
    let names = "!qname $dynamic_names $uncached_names";
    assert_eq!(
        seq[0]["matches"],
        json!([names, "!qtype 16 28", *CACHE_QTYPES])
    );
    assert_eq!(
        seq[3],
        json!({"matches":[names,"qtype 16 28"],"exec":"query_summary kbox_cache_bypass"})
    );
    assert_eq!(
        seq[5]["matches"],
        json!(["!has_resp", names, "!qtype 16 28", *CACHE_QTYPES])
    );
    let model = serde_json::from_value(p).unwrap();
    let report = crate::explain::predict(&model, "x.fresh.test", "AAAA").unwrap();
    let info = &report["lookup"];
    assert_eq!(info["cache_bypass_type_match"], true);
    assert_eq!(info["cache_bypass_match"], true);
    assert_eq!(info["cache_log"], "bypass");
    assert_eq!(info["ddns_ttl"], 5);
    assert_eq!(info["effective_ttl_max"], 4);
    assert_eq!(info["cache_ttl_max"], Value::Null);
}

#[test]
fn bypass_without_ddns_preserves_ttl_and_rejects_invalid_suffixes() {
    let mut p = policy();
    p["query_log"] = json!(true);
    p["resolution"] = json!({"cache_entries":3, "cache_log":true});
    let before = compile(p.clone()).unwrap();
    p["resolution"]["cache_bypass_domains"] = json!([]);
    assert_eq!(compile(p.clone()).unwrap(), before);
    for bad in [
        json!(null),
        json!(true),
        json!("x.test"),
        json!(["*"]),
        json!(["test"]),
        json!([".test"]),
        json!(["x.test."]),
        json!(["ok.test", "*.invalid.test"]),
    ] {
        p["resolution"]["cache_bypass_domains"] = bad;
        assert!(compile(p.clone()).is_err());
    }
    p["resolution"]["cache_bypass_domains"] = json!(["Fresh.Test"]);
    let cfg = compile(p.clone()).unwrap();
    assert_eq!(
        plugin(&cfg, "uncached_names")["args"]["exps"],
        json!(["domain:fresh.test"])
    );
    for tag in ["local_route", "remote_route"] {
        let seq = &plugin(&cfg, tag)["args"];
        assert_eq!(
            seq[0]["matches"],
            json!(["!qname $uncached_names", *CACHE_QTYPES])
        );
        assert!(!seq.to_string().contains("ttl "));
    }
    let model = serde_json::from_value(p).unwrap();
    for (name, listed) in [("a.fresh.test", true), ("notfresh.test", false)] {
        let r = crate::explain::predict(&model, name, "A").unwrap();
        let plan = &r["lookup"];
        assert_eq!(plan["cache_bypass_match"], listed);
        assert_eq!(plan["cache_eligible"], !listed);
        assert_eq!(plan["ddns_enabled"], false);
        assert_eq!(plan["cache_log"], if listed { "bypass" } else { "lookup" });
        assert!(!r.to_string().contains("fresh.test"));
    }
}

#[test]
fn group_cache_size_inherits_overrides_and_validates_shard_boundaries() {
    let mut p = policy();
    p["resolution"] =
        json!({"cache_entries":63, "cache_bypass_domains":["fresh.test"], "cache_log":true});
    p["query_log"] = json!(true);
    p["default"] = json!("group:media");
    p["upstream_groups"] =
        json!([{"name":"media","path":"remote","upstreams":[p["local"],p["remote"]]}]);
    let model = serde_json::from_value(p.clone()).unwrap();
    let inherited = crate::explain::predict(&model, "other.test", "A").unwrap();
    assert_eq!(
        inherited["lookup"]["cache_size_warning"],
        "below_shard_count"
    );
    assert_eq!(inherited["lookup"]["cache_entries"], 63);
    assert_eq!(inherited["lookup"]["cache_source"], "resolution");
    for value in [
        json!(null),
        json!(true),
        json!(-1),
        json!(1),
        json!(63),
        json!(65),
        json!(1_000_064),
        json!("64"),
        json!(64.0),
    ] {
        p["upstream_groups"][0]["cache_entries"] = value;
        assert!(compile(p.clone()).is_err());
    }
    for n in [0, 64, 128, 1_000_000] {
        p["upstream_groups"][0]["cache_entries"] = json!(n);
        let cfg = compile(p.clone()).unwrap();
        assert_eq!(plugin(&cfg, "local_cache")["args"]["size"], 63);
        let model = serde_json::from_value(p.clone()).unwrap();
        let plan = crate::explain::predict(&model, "x.fresh.test", "AAAA").unwrap();
        let info = &plan["lookup"];
        assert_eq!(info["cache_entries"], n);
        assert_eq!(info["cache_source"], "group");
        assert_eq!(info["cache_enabled"], n > 0);
        assert_eq!(info["cache_eligible"], false);
        assert!(info.get("cache_size_warning").is_none());
        if n == 0 {
            assert!(!cfg.to_string().contains("group_media_cache"));
            assert!(info.get("cache_bypass_match").is_none() && info.get("cache_log").is_none());
        } else {
            assert_eq!(
                plugin(&cfg, "group_media_cache")["args"],
                json!({"size":n,"lazy_cache_ttl":0})
            );
            assert_eq!(info["cache_bypass_match"], true);
            assert_eq!(info["cache_log"], "bypass");
        }
    }
    p["resolution"]["cache_entries"] = json!(0);
    let cfg = compile(p.clone()).unwrap();
    assert_eq!(
        cfg["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["type"] == "cache")
            .count(),
        1
    );
    p["query_log"] = json!(false);
    assert!(compile(p.clone()).is_err());
    p["query_log"] = json!(true);
    p["upstream_groups"][0]["cache_entries"] = json!(0);
    assert!(compile(p).is_err());
}

#[test]
fn cache_ttl_requires_storage_and_preserves_unset_behaviour() {
    let mut input = policy();
    let old = compile(input.clone()).unwrap();
    input["resolution"] = json!({"cache_ttl_max":null});
    assert_eq!(compile(input.clone()).unwrap(), old);
    input["resolution"]["cache_ttl_max"] = json!(2);
    assert!(compile(input.clone()).is_err());
    input["upstream_groups"] =
        json!([{"name":"edge","path":"remote","cache_entries":64,"upstreams":[input["remote"]]}]);
    input["default"] = json!("group:edge");
    for invalid in [
        json!(0),
        json!(-1),
        json!(86401),
        json!(true),
        json!(1.5),
        json!("1"),
    ] {
        input["resolution"]["cache_ttl_max"] = invalid;
        assert!(compile(input.clone()).is_err());
    }
    for max in [1, 86400] {
        input["resolution"]["cache_ttl_max"] = json!(max);
        let cfg = compile(input.clone()).unwrap();
        assert_eq!(
            plugin(&cfg, "remote_route")["args"],
            json!([{"exec":"$remote_tls"}])
        );
        assert_eq!(
            plugin(&cfg, "group_edge_lookup")["args"],
            json!([
              {"matches":[*CACHE_QTYPES],"exec":"$group_edge_cache"},{"matches":["has_resp"],"exec":"accept"},
              {"exec":"$group_edge_tls"},{"matches":["rcode 0",*CACHE_QTYPES],"exec":format!("ttl 0-{max}")}
            ])
        );
    }
}

#[test]
fn response_ttl_bounds_and_forwarding_scope() {
    let mut p = policy();
    let baseline = compile(p.clone()).unwrap();
    p["resolution"] = json!({"response_ttl_max":null});
    assert_eq!(compile(p.clone()).unwrap(), baseline);
    for invalid in [
        json!(0),
        json!(86401),
        json!(-1),
        json!(true),
        json!(1.5),
        json!("30"),
    ] {
        p["resolution"]["response_ttl_max"] = invalid;
        assert!(compile(p.clone()).is_err());
    }

    p["default"] = json!("fallback");
    p["upstream_groups"] = json!([{"name":"media","path":"direct","upstreams":[p["remote"]]}]);
    p["ordered_rules"] = json!(["group:media domain:media.test"]);
    p["resolution"] = json!({"gray_domains":["gray.test"],"local_ips":["192.0.2.0/24"]});
    for max in [1, 86400] {
        p["resolution"]["response_ttl_max"] = json!(max);
        let cfg = compile(p.clone()).unwrap();
        for route in ["local", "remote", "gray", "fallback", "group_media"] {
            assert_eq!(
                plugin(&cfg, &format!("{route}_route"))["args"],
                json!([
                    {"exec":format!("${route}_lookup")},
                    {"matches":["!has_resp"],"exec":"reject 2"},
                    {"exec":format!("ttl 0-{max}")}
                ])
            );
        }
        let model = serde_json::from_value(p.clone()).unwrap();
        for name in [
            "media.test",
            "other.test",
            "gray.test",
            "www.cn",
            "remote.example",
        ] {
            let report = crate::explain::predict(&model, name, "AAAA").unwrap();
            assert_eq!(report["lookup"]["effective_ttl_max"], max);
            assert_eq!(report["lookup"]["cache_enabled"], false);
        }
    }
}

#[test]
fn ttl_cap_and_caching_are_independent() {
    let mut input = policy();
    input["resolution"] = json!({"cache_entries":1_000_000});
    let cfg = compile(input.clone()).unwrap();
    assert_eq!(
        plugin(&cfg, "local_route")["args"],
        json!([
            {"matches":[*CACHE_QTYPES],"exec":"$local_cache"},{"matches":["has_resp"],"exec":"accept"},{"exec":"$local_tls"}
        ])
    );
    for ttl in [1, 3600] {
        input["resolution"] =
            json!({"cache_entries":0,"ddns_domains":["dynamic.example"],"ddns_ttl":ttl});
        let cfg = compile(input.clone()).unwrap();
        assert!(!cfg["plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["type"] == "cache"));
        assert_eq!(
            plugin(&cfg, "remote_route")["args"][2]["exec"],
            format!("ttl 0-{ttl}")
        );
    }
}

#[test]
fn gray_checks_every_address_before_local_accept_and_rechecks_remote_deny() {
    let mut input = policy();
    input["resolution"] = json!({
        "gray_domains":["Gray.Test"],"local_ips":["0.0.0.0/1"],
        "remote_ips":["10.0.0.0/8"],"deny_ips":["203.0.113.8","203.0.113.9"]
    });
    let cfg = compile(input).unwrap();
    assert_eq!(
        plugin(&cfg, "gray_domains")["args"]["exps"],
        json!(["domain:gray.test"])
    );
    let routes = plugin(&cfg, "dispatch")["args"].as_array().unwrap();
    assert_eq!(
        routes[routes.len() - 2],
        json!({"matches":["qname $gray_domains"],"exec":"goto gray_route"})
    );
    assert_eq!(routes.last().unwrap()["exec"], "goto remote_route");
    // A local IPv4 hit must not excuse a second outside IP or any IPv6 address.
    let outside = plugin(&cfg, "outside_local")["args"]["ips"]
        .as_array()
        .unwrap();
    assert_eq!(outside[0], "128.0.0.0/1");
    // The IPv6 complement must exclude the mapped IPv4 space.
    assert_eq!(outside.len(), 97);
    assert!(!outside.contains(&json!("::/0")));
    assert_eq!(
        plugin(&cfg, "prefer_remote")["args"]["ips"],
        json!(["10.0.0.0/8"])
    );
    assert_eq!(
        plugin(&cfg, "unsafe_ips")["args"]["ips"],
        json!(["203.0.113.8/31"])
    );
    assert_eq!(
        plugin(&cfg, "gray_lookup")["args"],
        json!([
            {"matches":["qtype 1 28"],"exec":"$local_tls"},
            {"matches":["qtype 1 28","rcode 0","has_wanted_ans","!resp_ip $outside_local",
                       "!resp_ip $prefer_remote","!resp_ip $unsafe_ips"],"exec":"accept"},
            {"exec":"drop_resp"},
            {"exec":"$remote_tls"},
            {"matches":["resp_ip $unsafe_ips"],"exec":"drop_resp"}
        ])
    );
    assert_eq!(
        plugin(&cfg, "gray_route")["args"][1],
        json!({"matches":["!has_resp"],"exec":"reject 2"})
    );
    assert_eq!(
        plugin(&cfg, "remote_lookup")["args"],
        json!([
            {"exec":"$remote_tls"},{"matches":["resp_ip $unsafe_ips"],"exec":"drop_resp"}
        ])
    );
}

#[test]
fn reject_incomplete_resolution_policies_and_overlapping_trust_zones() {
    for resolution in [
        json!({"cache_entries":1_000_001}),
        json!({"cache_entries":-1}),
        json!({"ddns_ttl":30}),
        json!({"ddns_domains":["dyn.test"]}),
        json!({"ddns_domains":["dyn.test"],"ddns_ttl":0}),
        json!({"ddns_domains":["dyn.test"],"ddns_ttl":3601}),
        json!({"ddns_domains":["*"],"ddns_ttl":30}),
        json!({"ddns_domains":["single"],"ddns_ttl":30}),
        json!({"deny_ips":["192.0.2.1/24"]}),
        json!({"remote_ips":["192.0.2.0/24"]}),
        json!({"local_ips":["192.0.2.0/24"]}),
        json!({"gray_domains":["gray.test"]}),
        json!({"gray_domains":["gray.test"],"local_ips":["0.0.0.0/0","::/0"]}),
        json!({"gray_domains":["gray.test"],"local_ips":["::/129"]}),
        json!({"gray_domains":["gray.test"],"local_ips":["::/1"],"remote_ips":["bad"]}),
        json!({"gray_domains":["corp.test"],"local_ips":["::/1"]}),
        json!({"gray_domains":["foo.remote.example"],"local_ips":["::/1"]}),
        json!({"gray_domains":["CN"],"local_ips":["::/1"]}),
        json!({"gray_domains":["foo.localhost"],"local_ips":["::/1"]}),
        json!({"gray_domains":["gray.test","sub.gray.test"],"local_ips":["::/1"]}),
        json!({"fallback":"direct"}),
    ] {
        let mut input = policy();
        input["records"] = json!({"private_domains":["corp.test"]});
        input["resolution"] = resolution.clone();
        assert!(compile(input).is_err(), "{resolution}");
    }
}

#[test]
fn reverse_from_hosts_is_opt_in_and_matches_explicit_records() {
    let mut input = policy();
    input["records"] = json!({
        "hosts": ["NAS.home.arpa 192.0.2.5 2001:0db8::5"],
        "redirects": ["files.home.arpa nas.home.arpa"]
    });
    let legacy = compile(input.clone()).unwrap();
    input["records"]["ptr_from_hosts"] = json!(false);
    assert_eq!(compile(input.clone()).unwrap(), legacy);
    assert!(!legacy["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["tag"] == "static_ptr"));
    input["records"]["ptr_from_hosts"] = json!(true);
    let generated = compile(input.clone()).unwrap();
    input["records"]["ptr_from_hosts"] = json!(false);
    input["records"]["ptr"] = json!(["2001:db8::5 nas.home.arpa", "192.0.2.5 nas.home.arpa"]);
    assert_eq!(generated, compile(input.clone()).unwrap());
    input["records"]["ptr_from_hosts"] = json!("true");
    assert!(compile(input).is_err());
}

#[test]
fn reverse_conflicts_require_an_explicit_owner_without_echoing_private_values() {
    for hosts in [
        ["a.home.arpa 2001:db8::7", "b.home.arpa 2001:0db8::7"],
        ["b.home.arpa 2001:0db8::7", "a.home.arpa 2001:db8::7"],
    ] {
        let mut input = policy();
        input["records"] = json!({"hosts": hosts});
        assert!(compile(input.clone()).is_ok());
        input["records"]["ptr_from_hosts"] = json!(true);
        assert_eq!(
            compile(input.clone()).unwrap_err(),
            "records.hosts[1]: shared address requires an explicit PTR"
        );
        input["records"]["ptr"] =
            json!(["2001:db8::7 canonical.home.arpa", "192.0.2.9 separate.test"]);
        let resolved = compile(input.clone()).unwrap();
        input["records"]["ptr_from_hosts"] = json!(false);
        assert_eq!(resolved, compile(input).unwrap());
    }
}
