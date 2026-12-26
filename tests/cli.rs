//! Exercise argument parsing through the binary, without starting any service.
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kokorobox-dns"))
}

#[test]
fn localized_help_keeps_the_same_syntax() {
    let default = cli().arg("--help").output().unwrap();
    let en = cli().args(["-h", "en"]).output().unwrap();
    assert!(default.status.success() && en.status.success());
    assert_eq!(default.stdout, en.stdout);
    let text = String::from_utf8(default.stdout).unwrap();
    let (syntax, _) = text.split_once("\n\n").unwrap();
    for (locale, marker) in [("zh-Hant", "離線"), ("zh-Hans", "离线"), ("EN", "offline")] {
        let out = cli().args(["--help", locale]).output().unwrap();
        assert!(out.status.success() && out.stderr.is_empty());
        let localized = String::from_utf8(out.stdout).unwrap();
        assert_eq!(localized.split_once("\n\n").unwrap().0, syntax);
        for word in [
            marker,
            "--proxy",
            "kokorobox status --json",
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
