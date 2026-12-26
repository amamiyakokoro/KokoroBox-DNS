use super::*;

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
