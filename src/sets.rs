//! Import local MosDNS text sets. No file references or network access.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const MAX: usize = 3_000_000;

pub fn parse(kind: &str, bytes: &[u8], expected: &str) -> Result<Value, String> {
    if !matches!(kind, "domain_set" | "ip_set") {
        return Err("expected domain_set or ip_set".into());
    }
    if bytes.is_empty() || bytes.len() > MAX {
        return Err("set must contain 1..3000000 bytes".into());
    }
    let digest = format!("{:x}", Sha256::digest(bytes));
    if !expected.is_empty() {
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid expected SHA-256".into());
        }
        if !digest.eq_ignore_ascii_case(expected) {
            return Err("set SHA-256 mismatch".into());
        }
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "expected UTF-8 set")?;
    let mut entries = Vec::new();
    let mut invalid = Vec::new();
    let mut regex_count = 0;
    for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let entry = if kind == "domain_set" {
            let expr = if line.contains(':') {
                line.to_owned()
            } else {
                format!("domain:{line}")
            };
            crate::policy::valid_expression(&expr, &mut regex_count).then_some(expr)
        } else {
            crate::networks::valid_entry(line).then(|| line.to_string())
        };
        if let Some(s) = entry {
            entries.push(s);
        } else if invalid.len() < 10 {
            invalid.push((i + 1).to_string());
        }
    }
    if !invalid.is_empty() {
        return Err(format!("unsupported set lines: {}", invalid.join(", ")));
    }
    if entries.is_empty() {
        return Err("set has no entries".into());
    }
    Ok(json!({"kind":kind, "entries":entries,"sha256":digest,"matched":!expected.is_empty()}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserve_literals_order_duplicates_and_raw_hash() {
        let data = b"\xef\xbb\xbf# intro\r\nFoo.test # hello\r\nfull:x.test:@tag\r\nregexp:^A\\d+\\.test$\r\nkeyword:Word\r\nFoo.test\r\n";
        let digest = format!("{:X}", Sha256::digest(data));
        let result = parse("domain_set", data, &digest).unwrap();
        assert_eq!(result["matched"], true);
        assert_eq!(
            result["entries"],
            json!([
                "domain:Foo.test",
                "full:x.test:@tag",
                r"regexp:^A\d+\.test$",
                "keyword:Word",
                "domain:Foo.test"
            ])
        );
        assert_eq!(parse("domain_set", data, "").unwrap()["matched"], false);
        assert!(parse("domain_set", &data[3..], &digest).is_err());
        assert!(parse("domain_set", data, "bad").is_err());
        assert_eq!(
            parse("ip_set", b"192.0.2.1\n2001:db8::/32", "").unwrap()["entries"],
            json!(["192.0.2.1", "2001:db8::/32"])
        );
    }
    #[test]
    fn reject_whole_set_with_line_numbers_and_no_contents() {
        for (kind, bytes) in [
            ("domain_set", "ok.test\nregex:[\n# blank\ninclude:private"),
            ("ip_set", "::1\n192.0.2.1/24\n\nprivate"),
        ] {
            assert_eq!(
                parse(kind, bytes.as_bytes(), "").unwrap_err(),
                "unsupported set lines: 2, 4"
            );
        }
        for bad in [
            b"".as_slice(),
            b"# only",
            b"\xff",
            b"domain:x.test\rfoo.test",
            b"*.example",
        ] {
            assert!(parse("domain_set", bad, "").is_err());
        }
        let mut boundary = b"x.test\n#".to_vec();
        boundary.resize(MAX, b'a');
        assert!(parse("domain_set", &boundary, "").is_ok());
        boundary.push(b'a');
        assert!(parse("domain_set", &boundary, "").is_err());
    }
}
