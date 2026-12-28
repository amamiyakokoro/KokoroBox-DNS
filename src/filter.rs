//! A deliberately strict subset of AdGuard DNS filter syntax.
//! Only validated hostnames enter domain_set. No user-supplied MosDNS actions.
use crate::policy::valid_name;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    enabled: bool,
    rules: Vec<String>,
    #[serde(default)]
    cname_domains: Vec<String>,
    #[serde(default)]
    response: Response,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Response {
    #[default]
    Nxdomain,
    Refused,
    Nodata,
}

// Zero is internal only and denotes an unqualified rule. Keep large global
// lists in a single domain_set, shared by all the type-specific branches.
type Sets = BTreeMap<u16, BTreeSet<String>>;

fn insert(line: &str, deny: &mut Sets, allow: &mut Sets) -> Result<(), &'static str> {
    let line = line.trim();
    let (base, types) = if line.starts_with("||") || line.starts_with("@@||") {
        match line.split_once("^$dnstype=") {
            Some((domain, list)) => {
                let mut kinds = BTreeSet::new();
                for token in list.split('|') {
                    let kind = match token {
                        "A" => 1,
                        "CNAME" => 5,
                        "MX" => 15,
                        "TXT" => 16,
                        "AAAA" => 28,
                        "SVCB" => 64,
                        "HTTPS" => 65,
                        _ => return Err("invalid or duplicate dnstype"),
                    };
                    if !kinds.insert(kind) {
                        return Err("invalid or duplicate dnstype");
                    }
                }
                (&line[..=domain.len()], Some(kinds))
            }
            None => (line, None),
        }
    } else {
        (line, None)
    };
    if let Some((exception, exp)) = parse(base)? {
        let sets = if exception { allow } else { deny };
        if let Some(kinds) = types {
            for kind in kinds {
                sets.entry(kind).or_default().insert(exp.clone());
            }
        } else {
            sets.entry(0).or_default().insert(exp);
        }
    }
    Ok(())
}

fn set_tag(prefix: &str, kind: u16) -> String {
    if kind == 0 {
        prefix.to_string()
    } else {
        format!("{prefix}_{kind}")
    }
}

fn predicate(sets: &Sets, prefix: &str, kind: u16) -> Option<String> {
    let mut tags = Vec::new();
    if sets.contains_key(&0) {
        tags.push(format!("${prefix}"));
    }
    if kind != 0 && sets.contains_key(&kind) {
        tags.push(format!("${}", set_tag(prefix, kind)));
    }
    (!tags.is_empty()).then(|| format!("qname {}", tags.join(" ")))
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
    pub fn checks_cname(&self) -> bool {
        self.enabled && !self.cname_domains.is_empty()
    }

    pub fn append(
        &self,
        plugins: &mut Vec<Value>,
        rules: &mut Vec<Value>,
        log: bool,
    ) -> Result<(), String> {
        let mut deny = Sets::new();
        let mut allow = Sets::new();
        for (i, line) in self.rules.iter().enumerate() {
            if line.contains(['\r', '\n']) {
                return Err(format!("filter line {}: unexpected newline", i + 1));
            }
            insert(line, &mut deny, &mut allow)
                .map_err(|e| format!("filter line {}: {e}", i + 1))?;
        }
        let mut targets = BTreeSet::new();
        for (i, name) in self.cname_domains.iter().enumerate() {
            if !valid_name(name) || !name.contains('.') {
                return Err(format!("filter.cname_domains[{i}]: invalid CNAME suffix"));
            }
            targets.insert(format!("domain:{}", name.to_ascii_lowercase()));
        }
        if !self.enabled || (deny.is_empty() && targets.is_empty()) {
            return Ok(());
        }
        if !targets.is_empty() {
            plugins
                .push(json!({"tag":"cname_targets","type":"domain_set","args":{"exps":targets}}));
        }
        if deny.is_empty() {
            allow.clear();
        }
        let mut scoped = BTreeSet::new();
        for (prefix, sets) in [("deny", &deny), ("allow", &allow)] {
            for (&kind, exps) in sets {
                plugins.push(
                    json!({"tag":set_tag(prefix,kind),"type":"domain_set","args":{"exps":exps}}),
                );
                if kind != 0 {
                    scoped.insert(kind);
                }
            }
        }
        // Disjoint branches prevent a scoped exception from falling through
        // to a global block. Within one branch any matching exception wins.
        for kind in scoped.iter().copied().chain([0]) {
            let Some(block) = predicate(&deny, "deny", kind) else {
                continue;
            };
            let mut matches = Vec::new();
            if kind != 0 {
                matches.push(format!("qtype {kind}"));
            } else if !scoped.is_empty() {
                let types = scoped
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                matches.push(format!("!qtype {types}"));
            }
            matches.push(block);
            if let Some(exempt) = predicate(&allow, "allow", kind) {
                matches.push(format!("!{exempt}"));
            }
            rules.push(json!({"matches":matches,"exec":"goto blocked"}));
        }
        let mut actions = Vec::new();
        if log {
            actions.push(json!({"exec":"query_summary kbox_block"}));
        }
        let reject = match self.response {
            Response::Nxdomain => "reject 3",
            Response::Refused => "reject 5",
            Response::Nodata => "reject 0",
        };
        actions.push(json!({"exec":reject}));
        plugins.push(json!({"tag":"blocked","type":"sequence","args":actions}));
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
