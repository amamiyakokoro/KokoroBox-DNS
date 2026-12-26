//! Static names belong to a terminal local view. Missing record types must not
//! fall through to a network resolver.
use crate::policy::{suffixes, valid_name, PRIVATE};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Records {
    hosts: Vec<String>,
    wildcard_hosts: Vec<String>,
    disable_hosts: bool,
    ptr: Vec<String>,
    ptr_nxdomain: Vec<String>,
    ptr_from_hosts: bool,
    redirects: Vec<String>,
    pub private_domains: Vec<String>,
}

fn reverse(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(ip) => {
            let mut result = String::new();
            for nibble in format!("{:032x}", u128::from(ip)).chars().rev() {
                result.push(nibble);
                result.push('.');
            }
            result.push_str("ip6.arpa.");
            result
        }
    }
}

fn under(name: &str, suffix: &str) -> bool {
    name == suffix || name.strip_suffix(suffix).is_some_and(|s| s.ends_with('.'))
}

pub(crate) fn hostname(value: &str) -> Result<String, &'static str> {
    let name = value.to_ascii_lowercase();
    if !valid_name(&name)
        || ["localhost", "in-addr.arpa", "ip6.arpa"]
            .iter()
            .any(|s| under(&name, s))
    {
        return Err("invalid or reserved host name");
    }
    Ok(name)
}

pub(crate) fn address(value: &str) -> Result<IpAddr, &'static str> {
    let ip: IpAddr = value.parse().map_err(|_| "invalid IP address")?;
    if ip.is_unspecified()
        || ip.is_multicast()
        || ip.to_canonical() != ip
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err("expected a unicast address");
    }
    Ok(ip)
}

fn rows(
    lines: &[String],
    key: &str,
    mut insert: impl FnMut(&[&str]) -> Result<(), &'static str>,
) -> Result<(), String> {
    for (i, line) in lines.iter().enumerate() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if fields.len() < 2 || line.contains(['\r', '\n']) {
            return Err(format!("records.{key}[{i}]: expected one record"));
        }
        insert(&fields).map_err(|e| format!("records.{key}[{i}]: {e}"))?;
    }
    Ok(())
}

pub struct StaticHosts {
    names: BTreeSet<String>,
    entries: Vec<String>,
}

impl Records {
    // Parse each static host once. Install PTR rules before terminal refusal,
    // retaining the forward entries for dispatch after the filter.
    pub fn prepare_hosts(
        &self,
        plugins: &mut Vec<Value>,
        rules: &mut Vec<Value>,
    ) -> Result<StaticHosts, String> {
        let mut records = BTreeMap::new();
        rows(&self.ptr, "ptr", |f| {
            if f.len() != 2 {
                return Err("expected IP and hostname");
            }
            if records.insert(address(f[0])?, hostname(f[1])?).is_some() {
                return Err("duplicate reverse address");
            }
            Ok(())
        })?;
        let mut derived = BTreeMap::new();
        let mut names = BTreeSet::new();
        let mut entries = Vec::new();
        rows(&self.hosts, "hosts", |f| {
            let name = hostname(f[0])?;
            if !names.insert(name.clone()) {
                return Err("duplicate host");
            }
            let mut entry = format!("full:{name}");
            for ip in &f[1..] {
                let ip = address(ip)?;
                if !self.disable_hosts && self.ptr_from_hosts && !records.contains_key(&ip) {
                    let owner = derived.entry(ip).or_insert_with(|| name.clone());
                    if *owner != name {
                        return Err("shared address requires an explicit PTR");
                    }
                }
                entry.push(' ');
                entry.push_str(&ip.to_string());
            }
            entries.push(entry);
            Ok(())
        })?;
        // Validate dormant rows too. Private overrides must only use active owners.
        if self.disable_hosts {
            names.clear();
            entries.clear();
        }
        records.extend(derived);
        if !records.is_empty() {
            let rr: Vec<_> = records
                .iter()
                .map(|(ip, name)| format!("{} 60 IN PTR {name}.", reverse(*ip)))
                .collect();
            plugins.push(json!({"tag":"static_ptr","type":"arbitrary","args":{"rules":rr}}));
            rules.push(json!({"matches":["qtype 12"],"exec":"$static_ptr"}));
            rules.push(json!({"matches":["qtype 12","has_resp"],"exec":"accept"}));
        }
        if !self.ptr_nxdomain.is_empty() {
            for (i, s) in self.ptr_nxdomain.iter().enumerate() {
                let zone = s.to_ascii_lowercase();
                if !valid_name(&zone)
                    || !["in-addr.arpa", "ip6.arpa"].iter().any(|suffix| {
                        zone == *suffix
                            || zone.strip_suffix(suffix).is_some_and(|p| p.ends_with('.'))
                    })
                {
                    return Err(format!(
                        "records.ptr_nxdomain[{i}]: expected reverse DNS suffix"
                    ));
                }
            }
            plugins.push(json!({"tag":"negative_ptr","type":"domain_set","args":{"exps":suffixes(&self.ptr_nxdomain)}}));
            rules.push(json!({"matches":["qtype 12","qname $negative_ptr"],"exec":"reject 3"}));
        }
        Ok(StaticHosts { names, entries })
    }

    // The filter is applied to both the alias and its destination. After
    // rewriting, policy routing and caching use the destination name.
    pub fn append(
        &self,
        plugins: &mut Vec<Value>,
        rules: &mut Vec<Value>,
        filter: &[Value],
        hosts: StaticHosts,
    ) -> Result<(), String> {
        let StaticHosts { names, entries } = hosts;
        let mut zones = BTreeSet::from(PRIVATE.map(String::from));
        zones.extend(self.private_domains.iter().map(|s| s.to_ascii_lowercase()));
        let protected = |name: &str| {
            zones.contains(name)
                || name
                    .match_indices('.')
                    .any(|(i, _)| zones.contains(&name[i + 1..]))
        };
        let mut redirects = BTreeMap::new();
        rows(&self.redirects, "redirects", |f| {
            if f.len() != 2 {
                return Err("expected source and destination");
            }
            let (src, dst) = (hostname(f[0])?, hostname(f[1])?);
            if (protected(&src) || protected(&dst)) && !names.contains(&dst) {
                return Err("private alias requires a static destination");
            }
            if names.contains(&src) || redirects.insert(src, dst).is_some() {
                return Err("duplicate source");
            }
            Ok(())
        })?;
        // Keep private zones ahead of filtering. Permit only declared owners
        // and redirects ending at an exact host.
        let mut overrides: Vec<_> = names
            .iter()
            .chain(redirects.keys())
            .filter(|s| protected(s))
            .map(|name| format!("full:{name}"))
            .collect();
        // A leftmost, single-label wildcard has one unambiguous suffix.
        // Only patterns *inside* a private zone may grant a private override.
        let mut wildcard_names = Vec::new();
        let mut wildcard_entries = Vec::new();
        let mut seen = BTreeSet::new();
        let mut count = 0;
        rows(&self.wildcard_hosts, "wildcard_hosts", |f| {
            let invalid = "expected *.example.test and unicast addresses";
            let suffix = hostname(f[0].strip_prefix("*.").ok_or(invalid)?)?;
            if !suffix.contains('.') || !seen.insert(suffix.clone()) {
                return Err(invalid);
            }
            let pattern =
                crate::policy::compile_expression(&format!("wildcard:{}", f[0]), &mut count)
                    .ok_or(invalid)?;
            let mut entry = pattern.clone();
            for ip in &f[1..] {
                entry.push(' ');
                entry.push_str(&address(ip)?.to_string());
            }
            if !self.disable_hosts {
                if protected(&suffix) {
                    overrides.push(pattern.clone());
                }
                wildcard_names.push(pattern);
                wildcard_entries.push(entry);
            }
            Ok(())
        })?;
        let mut guards = vec![format!("qname {}", suffixes(&PRIVATE).join(" "))];
        if !self.private_domains.is_empty() {
            plugins.push(json!({"tag":"private_names","type":"domain_set","args":{"exps":suffixes(&self.private_domains)}}));
            guards.push("qname $private_names".into());
        }
        if !overrides.is_empty() {
            plugins.push(
                json!({"tag":"private_owners","type":"domain_set","args":{"exps":overrides}}),
            );
        }
        for guard in guards {
            let mut matches = vec![guard];
            if !overrides.is_empty() {
                matches.push("!qname $private_owners".into());
            }
            rules.push(json!({"matches":matches,"exec":"reject 5"}));
        }
        rules.extend_from_slice(filter);
        if !redirects.is_empty() {
            if redirects.values().any(|name| redirects.contains_key(name)) {
                return Err("redirect chains and cycles are not supported".into());
            }
            let mappings: Vec<_> = redirects
                .iter()
                .map(|(src, dst)| format!("full:{src} {dst}"))
                .collect();
            plugins.push(json!({"tag":"aliases","type":"redirect","args":{"rules":mappings}}));
            rules.push(json!({"exec":"$aliases"}));
            rules.extend_from_slice(filter);
        }
        if !entries.is_empty() {
            let exact: Vec<_> = names.iter().map(|name| format!("full:{name}")).collect();
            plugins.push(json!({"tag":"static_names","type":"domain_set","args":{"exps":exact}}));
            plugins.push(json!({"tag":"static_hosts","type":"hosts","args":{"entries":entries}}));
            plugins.push(json!({"tag":"static_route","type":"sequence","args":[
                {"exec":"$static_hosts"},{"matches":["!has_resp"],"exec":"reject 0"}]}));
            rules.push(json!({"matches":["qname $static_names"],"exec":"goto static_route"}));
        }
        // An exact owner with no record of the requested type still terminates
        // above. Never fill in its missing address family from a wildcard.
        if !wildcard_entries.is_empty() {
            plugins.push(
                json!({"tag":"wildcard_names","type":"domain_set","args":{"exps":wildcard_names}}),
            );
            plugins.push(
                json!({"tag":"wildcard_hosts","type":"hosts","args":{"entries":wildcard_entries}}),
            );
            plugins.push(json!({"tag":"wildcard_route","type":"sequence","args":[
                {"exec":"$wildcard_hosts"},{"matches":["!has_resp"],"exec":"reject 0"}]}));
            rules.push(json!({"matches":["qname $wildcard_names"],"exec":"goto wildcard_route"}));
        }
        if !overrides.is_empty() && !redirects.is_empty() {
            // A non-IN query can bypass MosDNS redirect. Never forward a
            // private owner that hasn't terminated at static_route.
            rules.push(json!({"matches":["qname $private_owners"],"exec":"reject 5"}));
        }
        Ok(())
    }
}
