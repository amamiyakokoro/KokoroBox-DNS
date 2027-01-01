//! Exercise argument parsing through the binary, without starting any service.
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kokorobox-dns"))
}

#[test]
fn version_matches_manifest_without_starting_a_core() {
    for flag in ["--version", "-V"] {
        let out = cli().arg(flag).output().unwrap();
        assert!(out.status.success() && out.stderr.is_empty());
        assert_eq!(
            out.stdout,
            concat!("kokorobox-dns ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
        );
    }
    assert!(!cli()
        .args(["--version", "extra"])
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn rocky_probe_policy_uses_only_loopback_and_local_answers() {
    let path = "packaging/rocky-smoke.json";
    let policy: Value =
        serde_json::from_str(include_str!("../packaging/rocky-smoke.json")).unwrap();
    assert_eq!(policy["listen_port"], 31553);
    assert_eq!(policy["remote_path"], "direct");
    assert!(policy.get("client_tls").is_none() && policy.get("query_log").is_none());
    for (key, port) in [("local", 31554), ("remote", 31555)] {
        assert_eq!(policy[key]["dial_ip"], "127.0.0.1");
        assert_eq!(policy[key]["port"], port);
    }
    for (name, kind, route) in [
        ("probe.home.arpa", "A", "static"),
        ("probe.home.arpa", "AAAA", "static"),
        ("17.2.0.192.in-addr.arpa", "PTR", "static_ptr"),
        ("192.0.2.17", "PTR", "static_ptr"),
        ("ads.example", "A", "blocked"),
        ("missing.home.arpa", "A", "refused"),
    ] {
        let out = cli().args(["explain", path, name, kind]).output().unwrap();
        assert!(out.status.success());
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["route"], route);
        if kind == "PTR" {
            assert_eq!(
                result["ptr"],
                serde_json::json!({"source":"hosts","ttl":60})
            );
            assert!(!result.to_string().contains("probe.home.arpa"));
        } else {
            assert!(result.get("ptr").is_none());
        }
        assert!(result.get("lookup").is_none());
    }
}

#[test]
fn offline_route_cases_require_a_complete_valid_batch_and_report_mismatches() {
    let run = |text: &[u8]| {
        let mut child = cli()
            .args(["route-check", "examples/policy.json"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(text).unwrap();
        child.wait_with_output().unwrap()
    };
    let good = "SECRET.cn. 28 local -\r\n";
    let valid = run(good.repeat(32).as_bytes());
    assert!(valid.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&valid.stdout).unwrap(),
        serde_json::json!({"mode":"offline","total":32,"passed":32,"failures":[]})
    );
    let paths = run(b"secret.cn A local - via=direct\nsecret.test A remote via=socks5\nlocalhost A loopback via=none");
    assert!(paths.status.success());
    assert!(run(
        b"secret.test A remote standby=none threshold=none cache=off cache_rule=off entries=0 cache_source=resolution cache_ttl=off ddns=off ttl=off\nlocalhost A loopback cache=none cache_rule=none entries=none cache_source=none cache_ttl=none ddns=none ttl=none"
    )
    .status
    .success());
    let missed =
        run(b"secret.cn A local cache=bypass cache_rule=matched entries=64 cache_ttl=1s ddns=3600s ttl=86400s");
    assert_eq!(missed.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&missed.stdout).unwrap();
    assert_eq!(report["failures"][0]["expected_cache_rule"], "matched");
    assert_eq!(report["failures"][0]["cache_rule"], "off");
    assert_eq!(report["failures"][0]["expected_entries"], "64");
    assert_eq!(report["failures"][0]["entries"], "0");
    assert_eq!(report["failures"][0]["expected_cache_ttl"], "1s");
    assert_eq!(report["failures"][0]["cache_ttl"], "off");
    assert_eq!(report["failures"][0]["expected_ttl"], "86400s");
    assert_eq!(report["failures"][0]["ttl"], "off");
    assert_eq!(report["failures"][0]["expected_ddns"], "3600s");
    assert_eq!(report["failures"][0]["ddns"], "off");
    assert_eq!(report["failures"][0]["cache"], "off");
    let protocols = run(b"secret.cn A local transport=doh\nsecret.test AAAA remote transport=dot via=socks5\nlocalhost A loopback transport=none");
    assert!(protocols.status.success());
    let wrong = run(b"secret.test A remote via=direct transport=doh+dot");
    assert_eq!(wrong.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&wrong.stdout).unwrap();
    assert_eq!(report["failures"][0]["via"], "socks5");
    assert_eq!(report["failures"][0]["expected_via"], "direct");
    assert_eq!(report["failures"][0]["transport"], "dot");
    assert_eq!(report["failures"][0]["expected_transport"], "doh+dot");
    for hidden in ["secret", "127.0.0.1", "7890", "198.51"] {
        assert!(!report.to_string().contains(hidden));
    }
    let input = format!("{good}# comment\n\nsecret.cn A remote\nother.test A remote 1");
    let failed = run(input.as_bytes());
    assert_eq!(failed.status.code(), Some(1));
    let data: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(data["passed"], 1);
    assert_eq!(
        data["failures"],
        serde_json::json!([
        {"line":4,"route":"local","reason":"suffix","rule":null},
        {"line":5,"route":"remote","reason":"default","rule":null}])
    );
    assert!(!data.to_string().contains("secret"));
    let mut boundary = format!("{good}#").into_bytes();
    boundary.resize(16384, b'a');
    assert!(run(&boundary).status.success());
    boundary.push(b'a');
    assert!(!run(&boundary).status.success());
    for bad in [
        "#empty",
        "",
        "secret.cn bad local",
        "secret.cn A group:",
        "secret.cn A local 0",
        "secret.cn A ANY",
        "secret.cn A local - extra",
        "secret.cn A local group_cname=unknown",
        "secret.cn A local group_cname=none group_cname=none",
        "secret.cn A local cache_rule=unknown",
        "secret.cn A local cache_rule=off cache_rule=off",
        "secret.cn A local cache_ttl=0s",
        "secret.cn A local cache_ttl=2",
        "secret.cn A local cache_ttl=01s",
        "secret.cn A local cache_ttl=86401s",
        "secret.cn A local cache_ttl=1s cache_ttl=off",
        "secret.cn A local nodata_retry=unknown",
        "secret.cn A local nodata_retry=on nodata_retry=off",
        "secret.cn HTTPS local binding=alias",
        "secret.cn SVCB local binding=none binding=none",
        "secret.cn A local standby=auto",
        "secret.cn A local standby=always standby=ondemand",
        "secret.cn A local threshold=0ms",
        "secret.cn A local threshold=5001ms",
        "secret.cn A local threshold=02ms",
        "secret.cn A local threshold=2s",
        "secret.cn A local threshold=none threshold=1ms",
        "secret.cn A local cache_source=unknown",
        "secret.cn A local cache_source=group cache_source=group",
        "secret.cn A local entries=off",
        "secret.cn A local entries=0 entries=64",
        "secret.cn A local entries=01",
        "secret.cn A local entries=-1",
        "secret.cn A local entries=1000001",
        "secret.cn A local cache=",
        "secret.cn A local cache=unknown",
        "secret.cn A local cache=eligible cache=off",
        "secret.cn A local ddns=off ddns=1s",
        "secret.cn A local cache_suffix_ttl=0s",
        "secret.cn A local cache_suffix_ttl=01s",
        "secret.cn A local cache_suffix_ttl=86401s",
        "secret.cn A local cache_suffix_ttl=1",
        "secret.cn A local cache_suffix_ttl=off cache_suffix_ttl=1s",
        "secret.cn A local suffix_ttl=0s",
        "secret.cn A local suffix_ttl=01s",
        "secret.cn A local suffix_ttl=1",
        "secret.cn A local suffix_ttl=86401s",
        "secret.cn A local suffix_ttl=off suffix_ttl=1s",
        "secret.cn A local ddns=0s",
        "secret.cn A local ddns=3601s",
        "secret.cn A local ddns=20",
        "secret.cn A local ddns=20ms",
        "secret.cn A local ddns=+1s",
        "secret.cn A local ddns=01s",
        "secret.cn A local ddns=1.0s",
        "secret.cn A local ddns=",
        "secret.cn A local transport=",
        "secret.cn A local transport=doh+",
        "secret.cn A local transport=doh+doh",
        "secret.cn A local transport=none+dot",
        "secret.cn A local transport=udp",
        "secret.cn A local transport=doh transport=dot",
        "secret.cn A local via=",
        "secret.cn A local via=unknown",
        "secret.cn A local via=socks5 via=direct",
        "secret.cn A local via=direct 1",
        "secret.cn A local => remote",
        "secret..cn A local",
        &good.repeat(33),
        &format!("{good}secret.cn A"),
    ] {
        let result = run(bad.as_bytes());
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("secret"));
    }
    assert!(!run(b"\xff").status.success());
}

#[test]
fn import_set_uses_stdin_without_echoing_partial_invalid_data() {
    let run = |kind: &str, text: &str| {
        let mut child = cli()
            .args(["import-set", kind])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let hosts = run(
        "hosts",
        "192.0.2.7 Foo.test bar.test\n2001:db8::7 foo.test\n",
    );
    assert!(hosts.status.success());
    let parsed: Value = serde_json::from_slice(&hosts.stdout).unwrap();
    assert_eq!(
        parsed["entries"],
        serde_json::json!(["foo.test 192.0.2.7 2001:db8::7", "bar.test 192.0.2.7"])
    );
    let result = run(
        "domain_set",
        "example.test\nkeyword:cdn\nwildcard:*.Video.test\n",
    );
    assert!(result.status.success());
    let json: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(json["entries"][0], "domain:example.test");
    assert_eq!(json["entries"][2], "wildcard:*.Video.test");
    assert_eq!(json["matched"], false);
    for (kind, text) in [
        ("ip_set", "127.0.0.1\n192.0.2.5/24"),
        ("hosts", "192.0.2.1 private.test\nlocalhost 127.0.0.1"),
        ("other", "private.test"),
    ] {
        let bad = run(kind, text);
        assert!(!bad.status.success() && bad.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&bad.stderr).contains("private"));
    }
}

#[test]
fn answer_samples_use_stdin_without_echoing_or_querying() {
    let run = |locale: &str, extra: &[&str], sample: &[u8]| {
        let mut child = cli()
            .args([
                "--lang",
                locale,
                "explain",
                "examples/advanced.json",
                "secret.gray.example",
                "A",
                "--answer-ips",
            ])
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !sample.is_empty() {
            child.stdin.take().unwrap().write_all(sample).unwrap();
        }
        child.wait_with_output().unwrap()
    };
    for (lang, msg) in [
        ("en", "answer IPs"),
        ("zh-Hant", "回覆 IP"),
        ("zh-Hans", "响应 IP"),
    ] {
        let output = run(lang, &["--proxy", "off"], b"192.0.2.1 192.0.2.128\n");
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{lang}: {} {:?}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["answer_sample"]["decision"], "remote_backup");
        assert_eq!(result["mode"], "offline");
        for text in ["secret", "192.0.2.", "127.0.0.1"] {
            assert!(!result.to_string().contains(text));
        }
        for invalid in [b"".as_slice(), b"\xff", b"private.test", &[b' '; 2049]] {
            let err = run(lang, &[], invalid);
            assert!(!err.status.success() && err.stdout.is_empty());
            let reason = String::from_utf8(err.stderr).unwrap();
            assert!(
                reason.contains(msg) && !reason.contains("private.test"),
                "{reason}"
            );
        }
    }
    let err = run("en", &["--proxy", "on"], b"");
    assert!(
        !err.status.success()
            && String::from_utf8_lossy(&err.stderr).contains("both require stdin")
    );
}

#[test]
fn outcomes_cli_keeps_stdin_and_errors_private() {
    let run = |lang: &str, extra: &[&str], text: &[u8]| {
        let mut p = cli()
            .args([
                "--lang",
                lang,
                "explain",
                "examples/advanced.json",
                "secret.gray.example",
                "A",
                "--outcomes",
            ])
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !text.is_empty() {
            p.stdin.take().unwrap().write_all(text).unwrap();
        }
        p.wait_with_output().unwrap()
    };
    for (locale, marker) in [
        ("en", "batches"),
        ("zh-Hant", "請輸入"),
        ("zh-Hans", "请输入"),
    ] {
        let out = run(locale, &["--proxy", "off"], b"NXDOMAIN\nSERVFAIL");
        assert!(out.status.success() && out.stderr.is_empty());
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["mode"], "offline");
        assert_eq!(report["outcome_sample"]["final"], "unknown");
        assert_eq!(
            report["outcome_sample"]["batches"][1]["possibilities"][0]["action"],
            "servfail_reply"
        );
        assert!(!report.to_string().contains("secret") && !report.to_string().contains("192.0.2."));
        for invalid in [
            b"".as_slice(),
            b"private.test",
            b"IP=::1",
            b"\xff",
            &[b' '; 513],
        ] {
            let err = run(locale, &[], invalid);
            assert!(!err.status.success() && err.stdout.is_empty());
            let reason = String::from_utf8(err.stderr).unwrap();
            assert!(reason.contains(marker) && !reason.contains("private.test"));
        }
    }
    for params in [&["--proxy", "on"][..], &["--answer-ips"][..]] {
        let err = run("en", params, b"");
        assert!(!err.status.success() && err.stdout.is_empty());
    }
}

#[test]
fn localized_help_keeps_the_same_syntax() {
    let default = cli().arg("--help").output().unwrap();
    let en = cli().args(["-h", "en"]).output().unwrap();
    assert!(default.status.success() && en.status.success());
    assert_eq!(default.stdout, en.stdout);
    let text = String::from_utf8(default.stdout).unwrap();
    let (syntax, _) = text.split_once("\n\n").unwrap();
    for (locale, marker) in [
        ("zh-Hant", "離線檢查策略"),
        ("zh-Hans", "离线检查策略"),
        ("EN", "validates a policy offline"),
    ] {
        let out = cli().args(["--help", locale]).output().unwrap();
        assert!(out.status.success() && out.stderr.is_empty());
        let localized = String::from_utf8(out.stdout).unwrap();
        assert_eq!(localized.split_once("\n\n").unwrap().0, syntax);
        for word in [
            marker,
            "--proxy",
            "--wait",
            "kokorobox status --json",
            "--outcomes",
            "transport=SET",
            "--answer-ips",
            "cache=eligible",
            "entries=0..1000000|none",
            "cache_source=resolution|route|group|none",
            "ddns=1s..3600s",
            "group_cache_type=matched|unmatched|off|none",
            "cache_rule=matched|unmatched|off|none",
            "nodata",
            "refused",
            "nxdomain",
            "ddns_limits",
            "retry_address_type",
            "response_ttl_limits",
            "cache_suffix_ttl=1s..86400s|unmatched|off|none",
            "suffix_ttl=1s..86400s|unmatched|off|none",
            "ddns_domains",
            "nodata_retry=on|off|none",
            "standby=always|ondemand|none",
            "group_path=direct|remote|require_socks5|none",
            "group_cname=deny|off|none",
            "group_ips=allow|deny|both|off|none",
            "local_rr=0s..86400s|nodata|none",
            "local_count=0..4|none",
            "ptr_target=HOST",
            "ptr_source=manual|hosts|local_rr|none",
            "ptr_ttl=0s..86400s|none",
            "soa_serial=42",
            "soa=ns.test:admin.site.test:42:3600:600:86400:0",
            "ns=ns1.test,ns2.test",
            "mx=null",
            "mx=10:mail.test,20:backup.test",
            "caa=0:issue:ca.test,128:issuewild:;",
            "binding=owner|target|mixed|none",
            "srv=targets|unavailable|none",
            "A|AAAA|CNAME|PTR|MX|TXT|SRV|SVCB|HTTPS|CAA|NS|SOA",
            "threshold=1ms..5000ms|none",
            "cache_ttl=1s..86400s",
            "ttl=1s..86400s",
            "localhost",
            "TLS",
        ] {
            assert!(localized.contains(word));
        }
    }
    for args in [vec!["-h", "bad"], vec!["--help", "en", "other"]] {
        let out = cli().args(args).output().unwrap();
        assert!(!out.status.success() && out.stdout.is_empty());
    }
}

#[test]
fn explanation_is_offline_and_never_echoes_status_or_query() {
    for (mode, path) in [
        ("off", "direct"),
        ("on", "socks5"),
        ("127.0.0.1:17890", "socks5"),
    ] {
        let mut child = cli()
            .args([
                "explain",
                "examples/advanced.json",
                "private.remote.example.",
                "AAAA",
                "--proxy",
                mode,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if mode == "on" {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(
                    br#"{"limited":true,"service":{"running":true},
                "proxy":{"port":17890,"listening":true,"authenticated":false}}"#,
                )
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success() && out.stderr.is_empty());
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["mode"], "offline");
        assert_eq!(result["lookup"]["upstreams"][0]["path"], path);
        for private in ["private", "example", "127.0", "17890"] {
            assert!(!result.to_string().contains(private));
        }
    }
    let out = cli()
        .args([
            "explain",
            "examples/policy.json",
            "private.example",
            "A",
            "--proxy",
            "on",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
}

#[test]
fn upstream_connection_cli_rejects_ignored_dot_timeout() {
    let dir = std::env::temp_dir().join(format!("kokorobox-pipeline-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("policy.json");
    let dest = dir.join("mosdns.json");
    let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
    p["remote"]["idle_timeout"] = 20.into();
    std::fs::write(&source, p.to_string()).unwrap();
    for (lang, reason) in [
        ("en", "requires enable_pipeline"),
        ("zh-Hant", "查詢管線"),
        ("zh-Hans", "查询流水线"),
    ] {
        let r = cli()
            .args(["--lang", lang, "render"])
            .arg(&source)
            .arg(&dest)
            .output()
            .unwrap();
        assert!(!r.status.success() && !dest.exists());
        let error = String::from_utf8(r.stderr).unwrap();
        assert!(error.contains(reason), "{error}");
    }
    p["remote"]["enable_pipeline"] = true.into();
    std::fs::write(&source, p.to_string()).unwrap();
    let r = cli()
        .arg("explain")
        .arg(&source)
        .args(["other.test", "AAAA"])
        .output()
        .unwrap();
    assert!(r.status.success());
    let report: Value = serde_json::from_slice(&r.stdout).unwrap();
    let step = &report["lookup"]["upstreams"][0];
    assert_eq!(step["path"], "socks5");
    assert_eq!(step["idle_timeout"], 20);
    assert_eq!(step["enable_pipeline"], true);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn typed_filter_cli_explain_and_validation() {
    let dir = std::env::temp_dir().join(format!("kb-filter-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("policy.json");
    let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
    p["filter"] = serde_json::json!({"enabled":true,"response":"nodata",
        "rules":["||ads.example^$dnstype=HTTPS|SVCB|CAA|NS|SOA","@@||ok.ads.example^$dnstype=HTTPS|CAA|SOA"]});
    std::fs::write(&source, p.to_string()).unwrap();
    for (name, kind, route, exception) in [
        ("ads.example", "ns", "blocked", false),
        ("ads.example", "SOA", "blocked", false),
        ("ok.ads.example", "6", "remote", true),
        ("ok.ads.example", "2", "blocked", false),
        ("ads.example", "svcb", "blocked", false),
        ("ads.example", "caa", "blocked", false),
        ("ok.ads.example", "257", "remote", true),
        ("ads.example", "A", "remote", false),
        ("ok.ads.example", "65", "remote", true),
        ("ok.ads.example", "64", "blocked", false),
    ] {
        let result = cli()
            .arg("explain")
            .arg(&source)
            .args([name, kind])
            .output()
            .unwrap();
        assert!(result.status.success());
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["route"], route);
        assert_eq!(report["filter_exception"], exception);
        if route == "blocked" {
            assert_eq!(report["rcode"], 0);
        }
    }
    p["filter"]["rules"][1] = "||private.example^$dnstype=HTTPS|HTTPS".into();
    std::fs::write(&source, p.to_string()).unwrap();
    for (lang, error) in [
        ("en", "filter line 2"),
        ("zh-Hant", "過濾規則 #2"),
        ("zh-Hans", "过滤规则 #2"),
    ] {
        let result = cli()
            .args(["--lang", lang, "check"])
            .arg(&source)
            .output()
            .unwrap();
        assert!(!result.status.success());
        let message = String::from_utf8(result.stderr).unwrap();
        assert!(
            message.contains(error)
                && message.contains("dnstype")
                && !message.contains("private.example"),
            "{message}"
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn group_rcode_overrides_drive_cli_outcomes() {
    let dir = std::env::temp_dir().join(format!("kb-retry-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("policy.json");
    let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
    p["default"] = "group:edge".into();
    p["upstream_groups"] = serde_json::json!([{"name":"edge","path":"remote",
        "retry_rcodes":["NXDOMAIN"],"upstreams":[p["local"],p["remote"]]}]);
    std::fs::write(&source, p.to_string()).unwrap();
    let mut child = cli()
        .arg("explain")
        .arg(&source)
        .args(["hidden.test", "A", "--outcomes"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"NXDOMAIN\nREFUSED")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        result["lookup"]["retry_rcodes"],
        serde_json::json!(["NXDOMAIN"])
    );
    assert_eq!(
        result["outcome_sample"]["batches"][0]["possibilities"][0]["action"],
        "next_batch"
    );
    assert!(!result.to_string().contains("hidden.test"));
    p["upstream_groups"][0]["concurrent"] = 2.into();
    std::fs::write(&source, p.to_string()).unwrap();
    for (lang, marker) in [
        ("en", "backup batch"),
        ("zh-Hant", "兩批"),
        ("zh-Hans", "两批"),
    ] {
        let out = cli()
            .args(["--lang", lang, "check"])
            .arg(&source)
            .output()
            .unwrap();
        assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains(marker));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn required_proxy_rejects_off_before_render_and_accepts_explicit_override() {
    let dir = std::env::temp_dir().join(format!("kokorobox-required-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("policy.json");
    let dest = dir.join("mosdns.json");
    let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
    p["default"] = "group:secure".into();
    p["upstream_groups"] =
        serde_json::json!([{"name":"secure","path":"require_socks5","upstreams":[p["remote"]]}]);
    std::fs::write(&source, p.to_string()).unwrap();
    for (lang, marker) in [
        ("en", "enabled remote SOCKS5"),
        ("zh-Hant", "啟用境外代理"),
        ("zh-Hans", "启用境外代理"),
    ] {
        let out = cli()
            .args(["--lang", lang, "render"])
            .arg(&source)
            .arg(&dest)
            .args(["--proxy", "off"])
            .output()
            .unwrap();
        assert!(!out.status.success() && out.stdout.is_empty() && !dest.exists());
        assert!(String::from_utf8_lossy(&out.stderr).contains(marker));
    }
    p["remote_path"] = "direct".into();
    std::fs::write(&source, p.to_string()).unwrap();
    let check = cli().arg("check").arg(&source).output().unwrap();
    assert!(!check.status.success());
    let out = cli()
        .arg("render")
        .arg(&source)
        .arg(&dest)
        .args(["--proxy", "127.0.0.1:17777"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let bytes = std::fs::read(&dest).unwrap();
    let cfg: Value = serde_json::from_slice(&bytes).unwrap();
    let batch = cfg["plugins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["tag"] == "group_secure_batch0_tls")
        .unwrap();
    assert_eq!(batch["args"]["upstreams"][0]["socks5"], "127.0.0.1:17777");
    let out = cli()
        .arg("explain")
        .arg(&source)
        .args(["example.test", "A", "--proxy", "off"])
        .output()
        .unwrap();
    assert!(!out.status.success() && out.stdout.is_empty());
    assert_eq!(std::fs::read(&dest).unwrap(), bytes);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn doh3_proxy_overrides_fail_before_render() {
    let dir = std::env::temp_dir().join(format!("kokorobox-h3-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("policy.json");
    let dest = dir.join("mosdns.json");
    let mut p: Value = serde_json::from_str(include_str!("../examples/policy.json")).unwrap();
    p["remote_path"] = "direct".into();
    p["remote"]["transport"] = "doh3".into();
    std::fs::write(&source, p.to_string()).unwrap();
    for (locale, reason) in [
        ("en", "requires a direct route"),
        ("zh-Hant", "僅支援直連"),
        ("zh-Hans", "仅支持直连"),
    ] {
        for mode in ["on", "127.0.0.1:17890"] {
            let mut child = cli()
                .args(["--lang", locale, "render"])
                .arg(&source)
                .arg(&dest)
                .args(["--proxy", mode])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            if mode == "on" {
                child.stdin.take().unwrap().write_all(br#"{"limited":true,"service":{"running":true},"proxy":{"port":17890,"listening":true,"authenticated":false}}"#).unwrap();
            }
            let out = child.wait_with_output().unwrap();
            let error = String::from_utf8(out.stderr).unwrap();
            assert!(!out.status.success() && out.stdout.is_empty() && !dest.exists());
            assert!(error.contains("DoH3") && error.contains(reason), "{error}");
        }
    }
    let out = cli()
        .arg("render")
        .arg(&source)
        .arg(&dest)
        .args(["--proxy", "off"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let config = std::fs::read_to_string(&dest).unwrap();
    assert!(config.contains("h3://remote-resolver.example:853/dns-query"));
    assert!(!config.contains("socks5") && !config.contains("https://remote-resolver"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn language_changes_messages_only() {
    let policy = "examples/policy.json";
    let path = std::env::temp_dir().join(format!("kokorobox-lang-{}", std::process::id()));
    std::fs::create_dir(&path).unwrap();
    let file = path.join("policy.json");
    let mut reference = None;
    for (locale, ok, invalid, proxy) in [
        (
            "en",
            "OK: policy and generated config match (offline)",
            "invalid query name",
            "loopback",
        ),
        (
            "zh-Hant",
            "策略與產生的設定相符（離線）",
            "查詢名稱無效",
            "回環",
        ),
        (
            "zh-Hans",
            "策略与生成的配置一致（离线）",
            "查询名称无效",
            "回环",
        ),
    ] {
        let run = |args: &[&str]| cli().args(["--lang", locale]).args(args).output().unwrap();
        let config = path.join(format!("{locale}.json"));
        let dest = config.to_str().unwrap();
        let out = run(&["render", policy, dest, "--proxy", "off"]);
        assert!(
            out.status.success() && out.stdout.is_empty(),
            "{locale}: {} {:?}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let out = run(&["check", policy, dest, "--proxy", "off"]);
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end(), ok);
        let out = run(&["explain", policy, "example.org", "AAAA", "--proxy", "off"]);
        assert!(out.status.success() && out.stderr.is_empty());
        let bytes = (std::fs::read(config).unwrap(), out.stdout);
        assert_eq!(&bytes, reference.get_or_insert_with(|| bytes.clone()));
        for (args, expected) in [
            (vec!["explain", policy, "private..invalid", "A"], invalid),
            (vec!["check", policy, "--proxy", "invalid"], proxy),
        ] {
            let out = run(&args);
            assert!(!out.status.success() && out.stdout.is_empty());
            let msg = String::from_utf8(out.stderr).unwrap();
            assert!(msg.contains(expected) && !msg.contains("private"));
        }
        let mut value: Value = serde_json::from_slice(&std::fs::read(policy).unwrap()).unwrap();
        value["filter"] = serde_json::json!({"enabled":true,"rules":["! note","||private.test"],"response":"refused"});
        std::fs::write(&file, value.to_string()).unwrap();
        let out = run(&["check", file.to_str().unwrap()]);
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(
            !out.status.success() && err.contains('2') && !err.contains("private"),
            "{err}"
        );
    }
    let bad = cli()
        .args([
            "--lang",
            "untrusted",
            "render",
            policy,
            path.join("bad.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success() && !path.join("bad.json").exists());
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn invalid_readiness_windows_are_localized_before_loading_the_policy() {
    for (locale, marker) in [("zh-Hant", "須為"), ("zh-Hans", "须为"), ("en", "expects")] {
        let output = cli()
            .args([
                "--lang",
                locale,
                "doctor",
                "nonexistent-policy.json",
                "--wait",
                "0",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
        assert!(String::from_utf8(output.stderr).unwrap().contains(marker));
    }
}

#[test]
fn missing_bundle_has_no_path_fallback_or_implicit_agh_setup() {
    // Keep an independent executable path without opening a new binary for
    // writing. Parallel child launches can race copy + exec on Linux (ETXTBSY).
    let built = std::path::Path::new(env!("CARGO_BIN_EXE_kokorobox-dns"));
    let tmp = built
        .parent()
        .unwrap()
        .join(format!("kb-cli-no-cores-{}", std::process::id()));
    std::fs::create_dir(&tmp).unwrap();
    let bin = tmp.join("kokorobox-dns");
    std::fs::hard_link(built, &bin).unwrap();
    for args in [
        vec!["run", "missing", "config", "--no-web"],
        vec!["cache-check", "missing", "config", "/tmp"],
        vec![
            "agh",
            bin.to_str().unwrap(),
            tmp.to_str().unwrap(),
            "--check-config",
        ],
    ] {
        let out = Command::new(&bin)
            .args(args)
            .env("PATH", "/no-tools")
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("bundled core missing"));
    }
    for args in [
        vec!["agh", "relative", "/tmp"],
        vec!["agh", "/missing-config", "/tmp", "--check-config"],
        vec!["agh", "/missing-config", "/tmp", "--service"],
        vec!["run", "policy", "config", "mosdns"],
    ] {
        let out = Command::new(&bin).args(args).output().unwrap();
        assert!(!out.status.success());
    }
    std::fs::remove_dir_all(tmp).unwrap();
}
