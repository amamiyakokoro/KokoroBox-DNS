//! A deliberately strict subset of AdGuard DNS filter syntax.
//! Only validated hostnames enter domain_set. No user-supplied MosDNS actions.
use crate::policy::valid_name;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    enabled: bool,
    rules: Vec<String>,
    #[serde(default)]
    response: Response,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Response {
    #[default]
    Nxdomain,
    Refused,
}

fn parse(line: &str) -> Result<Option<(bool, String)>, &'static str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with(['!', '#']) || line == "[Adblock Plus 2.0]" {
        return Ok(None);
    }
    let (allow, kind, name) = if let Some(domain) = line.strip_prefix("@@||") {
        (true, "domain", domain.strip_suffix('^').ok_or("missing ^")?)
    } else if let Some(domain) = line.strip_prefix("||") {
        (
            false,
            "domain",
            domain.strip_suffix('^').ok_or("missing ^")?,
        )
    } else {
        let mut words = line.split_whitespace();
        let first = words.next().unwrap();
        let name = match first {
            "0.0.0.0" | "127.0.0.1" | "::" | "::1" => words.next().ok_or("missing hostname")?,
            _ => first,
        };
        if words.next().is_some_and(|s| !s.starts_with('#')) {
            return Err("expected one hostname");
        }
        (false, "full", name)
    };
    if !valid_name(name) || !name.contains('.') {
        return Err("unsupported DNS filter syntax or invalid domain");
    }
    Ok(Some((
        allow,
        format!("{kind}:{}", name.to_ascii_lowercase()),
    )))
}

impl Filter {
    pub fn append(
        &self,
        plugins: &mut Vec<Value>,
        rules: &mut Vec<Value>,
        log: bool,
    ) -> Result<(), String> {
        let mut deny = BTreeSet::new();
        let mut allow = BTreeSet::new();
        for (i, line) in self.rules.iter().enumerate() {
            if line.contains(['\r', '\n']) {
                return Err(format!("filter line {}: unexpected newline", i + 1));
            }
            if let Some((exception, exp)) =
                parse(line).map_err(|e| format!("filter line {}: {e}", i + 1))?
            {
                if exception {
                    allow.insert(exp);
                } else {
                    deny.insert(exp);
                }
            }
        }
        if !self.enabled || deny.is_empty() {
            return Ok(());
        }
        plugins.push(json!({"tag":"deny","type":"domain_set","args":{"exps":deny}}));
        let mut matches = vec!["qname $deny"];
        if !allow.is_empty() {
            plugins.push(json!({"tag":"allow","type":"domain_set","args":{"exps":allow}}));
            matches.push("!qname $allow");
        }
        let mut actions = Vec::new();
        if log {
            actions.push(json!({"exec":"query_summary kbox_block"}));
        }
        let reject = match self.response {
            Response::Nxdomain => "reject 3",
            Response::Refused => "reject 5",
        };
        actions.push(json!({"exec":reject}));
        plugins.push(json!({"tag":"blocked","type":"sequence","args":actions}));
        rules.push(json!({"matches":matches,"exec":"goto blocked"}));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_subset_and_exact_hosts() {
        for (s, allow, exp) in [
            ("||Ads.Test^", false, "domain:ads.test"),
            ("@@||OK.Ads.Test^", true, "domain:ok.ads.test"),
            ("ads.test", false, "full:ads.test"),
            ("0.0.0.0 ads.test # note", false, "full:ads.test"),
            ("::1 tracker.test", false, "full:tracker.test"),
        ] {
            assert_eq!(parse(s).unwrap(), Some((allow, exp.to_string())));
        }
        for line in ["", "! Title", "# comment"] {
            assert!(parse(line).unwrap().is_none());
        }
        for line in [
            "||ad.test^$important",
            "@@example.test",
            "||com^",
            "/a.b/",
            "*.test",
            "example.test##banner",
            "0.0.0.0 a.test b.test",
            "127.0.0.1",
            "$rules",
            "https://example.test",
            "1.2.3.4 rewrite.test",
        ] {
            assert!(parse(line).is_err(), "{line}");
        }
    }
}
