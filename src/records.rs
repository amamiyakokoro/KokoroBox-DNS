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
    local_rr: Vec<String>,
    disable_hosts: bool,
    ptr: Vec<String>,
    ptr_nxdomain: Vec<String>,
    ptr_from_hosts: bool,
    ptr_from_local_rr: bool,
    redirects: Vec<String>,
    pub private_domains: Vec<String>,
}

fn reverse(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(ip) => {
            let mut result = String::new();
            for nibble in format!("{:032x}", u128::from(ip)).chars().rev() {
                result.push(nibble);
                result.push('.');
            }
            result.push_str("ip6.arpa");
            result
        }
    }
}

// Share the exact wire owner between manual PTRs, route tests and live
// lookups. An address is only a question, never the resolver destination.
pub(crate) fn query_name(input: &str, kind: u16) -> Result<String, &'static str> {
    if kind == 12 {
        if let Ok(ip) = address(input) {
            return Ok(reverse(ip));
        }
    }
    let domain = input
        .strip_suffix('.')
        .unwrap_or(input)
        .to_ascii_lowercase();
    if !valid_name(&domain) && !valid_rr_owner(&domain) {
        return Err("invalid query name");
    }
    Ok(domain)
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

// Allow a leading underscore on service labels such as _dmarc. Do not
// relax hostname validation for TLS endpoints, aliases or MX targets.
pub(crate) fn valid_rr_owner(name: &str) -> bool {
    name.contains('.')
        && name.split('.').all(|part| {
            !part.contains('_')
                || part
                    .strip_prefix('_')
                    .is_some_and(|s| !s.is_empty() && !s.starts_with('-') && !s.contains('_'))
        })
        && hostname(&name.replace('_', "x")).is_ok()
}

// Only service names may use underscores in literal routing and filter rules.
// Keep ordinary hostnames (in particular upstream identities) strict.
pub(crate) fn service_owner(name: &str) -> bool {
    let mut labels = name.splitn(3, '.');
    let (Some(service), Some(proto), Some(zone)) = (labels.next(), labels.next(), labels.next())
    else {
        return false;
    };
    service.starts_with('_')
        && (proto.eq_ignore_ascii_case("_tcp") || proto.eq_ignore_ascii_case("_udp"))
        && zone.contains('.')
        && valid_name(zone)
        && valid_rr_owner(name)
}

const INVALID_RR: &str =
    "expected name TTL and A, AAAA, TXT, MX, SRV, HTTPS, SVCB, CAA, NS or SOA data";
const INVALID_SRV: &str =
    "expected _service._tcp or _service._udp, priority weight port host or 0 0 0 .";
pub(crate) const UNAVAILABLE: &str = "0 0 0 .";

fn srv_data(value: &str) -> Result<String, &'static str> {
    let mut parts = value.split(' ');
    let mut field = || {
        parts
            .next()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or(INVALID_SRV)
    };
    let (priority, weight, port) = (field()?, field()?, field()?);
    let target = parts.next().ok_or(INVALID_SRV)?;
    if parts.next().is_some() {
        return Err(INVALID_SRV);
    }
    if value == UNAVAILABLE {
        return Ok(value.to_string());
    }
    if port == 0 || !target.contains('.') {
        return Err(INVALID_SRV);
    }
    Ok(format!("{priority} {weight} {port} {}.", hostname(target)?))
}

const INVALID_BINDING: &str =
    "expected HTTPS/SVCB service priority, target and optional alpn or port";

// Accept a small ServiceMode language, never pass arbitrary zone-file text
// to the core. The offline reader also checks the emitted canonical form.
fn binding_data(owner: &str, value: &str, compiled: bool) -> Result<String, &'static str> {
    let positive = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|n| *n > 0 && n.to_string() == s)
            .ok_or(INVALID_BINDING)
    };
    let mut parts = value.split(' ');
    let priority = positive(parts.next().ok_or(INVALID_BINDING)?)?;
    let target = parts.next().ok_or(INVALID_BINDING)?;
    let name = if target == "." && !owner.contains('_') {
        ".".to_owned()
    } else {
        let target = if compiled {
            target.strip_suffix('.').ok_or(INVALID_BINDING)?
        } else {
            target
        };
        if !target.contains('.') {
            return Err(INVALID_BINDING);
        }
        format!("{}.", hostname(target).map_err(|_| INVALID_BINDING)?)
    };
    let mut alpn = None;
    let mut port = None;
    for part in parts {
        match part.split_once('=') {
            Some(("port", s)) if port.is_none() => port = Some(positive(s)?),
            Some(("alpn", s)) if alpn.is_none() => {
                let mut seen = BTreeSet::new();
                for id in s.split(',') {
                    if !(1..=32).contains(&id.len())
                        || !id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-./".contains(&b))
                        || !seen.insert(id)
                        || seen.len() > 8
                    {
                        return Err(INVALID_BINDING);
                    }
                }
                alpn = Some(s);
            }
            _ => return Err(INVALID_BINDING),
        }
    }
    let mut data = format!("{priority} {name}");
    if let Some(ids) = alpn {
        data.push_str(&format!(" alpn={ids}"));
    }
    if let Some(n) = port {
        data.push_str(&format!(" port={n}"));
    }
    Ok(data)
}

pub(crate) fn binding_mode(owner: &str, value: &str) -> Option<&'static str> {
    if binding_data(owner, value, true).ok()? != value {
        return None;
    }
    Some(if value.split(' ').nth(1)? == "." {
        "owner"
    } else {
        "target"
    })
}

const INVALID_NS: &str = "expected NS target hostname without a trailing dot";

pub(crate) fn ns_data(value: &str) -> Option<String> {
    if !value.contains('.') {
        return None;
    }
    Some(format!("{}.", hostname(value).ok()?))
}

const INVALID_SOA: &str =
    "expected SOA primary, mailbox name and five decimal integers in 0..4294967295";

pub(crate) struct Soa {
    pub row: String,
    pub numbers: [u32; 5],
}

pub(crate) fn soa_number(raw: &str) -> Option<u32> {
    raw.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| raw.parse().ok())?
}

// Keep the mailbox's first label intact. Only the simple DNS form is
// accepted, so escaped labels and zone-file directives never reach MosDNS.
pub(crate) fn soa_data(value: &str, compiled: bool) -> Option<Soa> {
    let mut parts = value.split(' ');
    let mut next_name = || {
        let s = parts.next()?;
        if compiled {
            s.strip_suffix('.')
        } else {
            Some(s)
        }
    };
    let primary = ns_data(next_name()?)?;
    let mailbox = next_name()?;
    let (local, domain) = mailbox.split_once('.')?;
    let domain = ns_data(domain)?;
    if !valid_name(mailbox) {
        return None;
    }
    let mut numbers = [0; 5];
    for field in &mut numbers {
        *field = soa_number(parts.next()?)?;
    }
    if parts.next().is_some() {
        return None;
    }
    let [serial, refresh, retry, expire, minimum] = numbers;
    Some(Soa {
        row: format!("{primary} {local}.{domain} {serial} {refresh} {retry} {expire} {minimum}"),
        numbers,
    })
}

#[derive(Default)]
struct NameServers {
    soa_owners: BTreeSet<String>,
    primaries: BTreeMap<String, usize>,
    owners: BTreeSet<String>,
    // Remember the source row for diagnostics if a redirect makes this an alias.
    targets: BTreeMap<String, usize>,
}

pub(crate) const NULL_MX: &str = "0 .";
const INVALID_MX: &str = "expected MX preference 0..65535 and hostname or 0 .";

pub(crate) fn mx_data(value: &str, compiled: bool) -> Result<String, &'static str> {
    if value == NULL_MX {
        return Ok(NULL_MX.to_owned());
    }
    let (priority, target) = value.split_once(' ').ok_or(INVALID_MX)?;
    let target = if compiled {
        target.strip_suffix('.').ok_or(INVALID_MX)?
    } else {
        target
    };
    if !priority.bytes().all(|b| b.is_ascii_digit()) || !target.contains('.') {
        return Err(INVALID_MX);
    }
    let priority = priority.parse::<u16>().map_err(|_| INVALID_MX)?;
    let target = hostname(target)?;
    Ok(format!("{priority} {target}."))
}

pub(crate) fn mx_compatible(values: &BTreeSet<String>, row: &str) -> bool {
    values.is_empty() || (row != NULL_MX && !values.contains(NULL_MX))
}

const INVALID_CAA: &str = "expected CAA 0 or 128, issue or issuewild, and issuer domain or ;";
const CAA_CONFLICT: &str = "duplicate or conflicting CAA issuer for the same tag";

// Only literal issuer names or the explicit empty issuer. Quote the value
// ourselves so a semicolon can never turn into a zone-file comment.
pub(crate) fn caa_data(value: &str, compiled: bool) -> Option<String> {
    let mut parts = value.split(' ');
    let flags = parts.next()?;
    let tag = parts.next()?;
    let raw = parts.next()?;
    let issuer = if compiled {
        raw.strip_prefix('"')?.strip_suffix('"')?
    } else {
        raw
    }
    .to_ascii_lowercase();
    if parts.next().is_some()
        || !matches!(flags, "0" | "128")
        || !matches!(tag, "issue" | "issuewild")
        || (issuer != ";" && (!issuer.contains('.') || !valid_name(&issuer)))
    {
        return None;
    }
    Some(format!(r#"{flags} {tag} "{issuer}""#))
}

// Compare canonical zone rows. Different flags must not disguise a
// duplicate issuer, and an empty issuer stands alone for that tag.
pub(crate) fn caa_compatible(values: &BTreeSet<String>, row: &str) -> bool {
    fn fields(s: &str) -> Option<(&str, &str)> {
        s.split_once(' ')?.1.split_once(' ')
    }
    let Some((tag, issuer)) = fields(row) else {
        return false;
    };
    values.iter().all(|prior| {
        fields(prior)
            .is_some_and(|(t, i)| t != tag || (i != issuer && i != "\";\"" && issuer != "\";\""))
    })
}

fn local_record(
    line: &str,
    on_address: &mut impl FnMut(IpAddr, &str, u32) -> Result<(), &'static str>,
) -> Result<(String, u32, &'static str, String), &'static str> {
    if !line.bytes().all(|b| (32..=126).contains(&b)) {
        return Err(INVALID_RR);
    }
    let mut parts = line.splitn(4, ' ');
    let owner = parts.next().ok_or(INVALID_RR)?.to_ascii_lowercase();
    let seconds = parts.next().ok_or(INVALID_RR)?;
    let kind = parts.next().ok_or(INVALID_RR)?;
    let value = parts.next().ok_or(INVALID_RR)?;
    if !valid_rr_owner(&owner) || !seconds.bytes().all(|b| b.is_ascii_digit()) {
        return Err(INVALID_RR);
    }
    let ttl = seconds
        .parse::<u32>()
        .ok()
        .filter(|n| *n <= 86400)
        .ok_or(INVALID_RR)?;
    match kind {
        "A" | "AAAA" if !owner.contains('_') => {
            let ip = address(value)?;
            let family = if ip.is_ipv4() { "A" } else { "AAAA" };
            if kind != family {
                return Err("A requires IPv4 and AAAA requires IPv6");
            }
            on_address(ip, &owner, ttl)?;
            Ok((owner, ttl, family, ip.to_string()))
        }
        "TXT"
            if (1..=255).contains(&value.len())
                && value == value.trim()
                && !value.contains(['"', '\\']) =>
        {
            Ok((owner, ttl, "TXT", format!("\"{value}\"")))
        }
        "HTTPS" | "SVCB" => {
            let data = binding_data(&owner, value, false)?;
            Ok((
                owner,
                ttl,
                if kind == "HTTPS" { "HTTPS" } else { "SVCB" },
                data,
            ))
        }
        "SRV" => {
            if !service_owner(&owner) {
                return Err(INVALID_SRV);
            }
            Ok((owner, ttl, "SRV", srv_data(value)?))
        }
        "CAA" if !owner.contains('_') => Ok((
            owner,
            ttl,
            "CAA",
            caa_data(value, false).ok_or(INVALID_CAA)?,
        )),
        "SOA" if !owner.contains('_') => Ok((
            owner,
            ttl,
            "SOA",
            soa_data(value, false).ok_or(INVALID_SOA)?.row,
        )),
        "NS" if !owner.contains('_') => Ok((owner, ttl, "NS", ns_data(value).ok_or(INVALID_NS)?)),
        "MX" if !owner.contains('_') => Ok((owner, ttl, "MX", mx_data(value, false)?)),
        _ => Err(INVALID_RR),
    }
}

fn local_records(
    lines: &[String],
    bindings: &mut BTreeSet<String>,
    caa_names: &mut BTreeSet<String>,
    ns: &mut NameServers,
    mut on_address: impl FnMut(IpAddr, &str, u32) -> Result<(), &'static str>,
) -> Result<(BTreeSet<String>, Vec<String>), String> {
    let mut names = BTreeSet::new();
    let mut sets = BTreeMap::new();
    let mut records = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let error = |reason: &str| format!("records.local_rr[{i}]: {reason}");
        let (owner, ttl, kind, value) = local_record(line, &mut on_address).map_err(error)?;
        let (seconds, values) = sets
            .entry((owner.clone(), kind))
            .or_insert_with(|| (ttl, BTreeSet::new()));
        if kind == "SRV"
            && !values.is_empty()
            && (value == UNAVAILABLE || values.contains(UNAVAILABLE))
        {
            return Err(error("unavailable SRV must be the only SRV for this name"));
        }
        if kind == "MX" && !mx_compatible(values, &value) {
            return Err(error("null MX must be the only MX for this name"));
        }
        if kind == "CAA" && !caa_compatible(values, &value) {
            return Err(error(CAA_CONFLICT));
        }
        if kind == "SOA" {
            if !ns.soa_owners.insert(owner.clone()) {
                return Err(error("expected one SOA per name"));
            }
            let (primary, _) = value.split_once(". ").ok_or_else(|| error(INVALID_SOA))?;
            ns.primaries.insert(primary.to_owned(), i);
        }
        if ttl != *seconds || values.len() >= 4 || !values.insert(value.clone()) {
            return Err(error(
                "expected up to four distinct records with one TTL per name and type",
            ));
        }
        if matches!(kind, "HTTPS" | "SVCB") {
            bindings.insert(owner.clone());
        }
        if kind == "CAA" {
            caa_names.insert(owner.clone());
        }
        if kind == "NS" {
            ns.owners.insert(owner.clone());
            ns.targets.insert(value.trim_end_matches('.').to_owned(), i);
        }
        records.push(format!("{owner}. {ttl} IN {kind} {value}"));
        names.insert(owner);
    }
    Ok((names, records))
}

pub struct StaticHosts {
    names: BTreeSet<String>,
    entries: Vec<String>,
    rr_names: BTreeSet<String>,
    bindings: BTreeSet<String>,
    caa_names: BTreeSet<String>,
    ns: NameServers,
    records: Vec<String>,
}

pub(crate) struct PtrRecord {
    pub target: String,
    pub ttl: u32,
    pub source: &'static str,
}

impl PtrRecord {
    fn rule(&self, ip: IpAddr) -> String {
        format!("{}. {} IN PTR {}.", reverse(ip), self.ttl, self.target)
    }
}

pub(crate) type PtrIndex = BTreeMap<String, PtrRecord>;

impl Records {
    // Manual entries take priority over both independent sources. A collision
    // between enabled sources must never depend on the order of the rows.
    fn plan(&self) -> Result<(StaticHosts, BTreeMap<IpAddr, PtrRecord>), String> {
        let mut records = BTreeMap::new();
        rows(&self.ptr, "ptr", |f| {
            let invalid = "expected IP hostname and optional ttl=0..86400";
            let ttl = match f {
                [_, _] => 60,
                [_, _, field] => {
                    let seconds = field.strip_prefix("ttl=").ok_or(invalid)?;
                    seconds
                        .parse::<u32>()
                        .ok()
                        .filter(|n| *n <= 86400 && n.to_string() == seconds)
                        .ok_or(invalid)?
                }
                _ => return Err(invalid),
            };
            let ptr = PtrRecord {
                target: hostname(f[1])?,
                ttl,
                source: "manual",
            };
            if records.insert(address(f[0])?, ptr).is_some() {
                return Err("duplicate reverse address");
            }
            Ok(())
        })?;
        let mut derive = |ip, name: &str, ttl, source| {
            let prior = records.entry(ip).or_insert_with(|| PtrRecord {
                target: name.to_owned(),
                ttl,
                source,
            });
            if prior.source != "manual" && prior.target != name {
                return Err("shared address requires an explicit PTR");
            }
            Ok(())
        };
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
                if !self.disable_hosts && self.ptr_from_hosts {
                    derive(ip, &name, 60, "hosts")?;
                }
                entry.push(' ');
                entry.push_str(&ip.to_string());
            }
            entries.push(entry);
            Ok(())
        })?;
        let mut bindings = BTreeSet::new();
        let mut caa_names = BTreeSet::new();
        let mut ns = NameServers::default();
        let (rr_names, forward) = local_records(
            &self.local_rr,
            &mut bindings,
            &mut caa_names,
            &mut ns,
            |ip, name, ttl| {
                // Avoid ambiguous ownership even while Hosts is disabled.
                if names.contains(name) {
                    return Err("local address conflicts with exact Hosts name");
                }
                if self.ptr_from_local_rr {
                    derive(ip, name, ttl, "local_rr")?;
                }
                Ok(())
            },
        )?;
        if self.disable_hosts {
            names.clear();
            entries.clear();
        }
        Ok((
            StaticHosts {
                names,
                entries,
                rr_names,
                bindings,
                caa_names,
                ns,
                records: forward,
            },
            records,
        ))
    }

    // Only for offline PTR checks. Compare every emitted rule with the plan
    // before reporting its source, including equal-TTL manual overrides.
    pub(crate) fn ptr_index(&self, rules: &[Value]) -> Option<PtrIndex> {
        if rules.is_empty()
            && self.ptr.is_empty()
            && !self.ptr_from_local_rr
            && !self.ptr_from_hosts
        {
            return Some(PtrIndex::new());
        }
        let (_, records) = self.plan().ok()?;
        if records.len() != rules.len() {
            return None;
        }
        let mut index = PtrIndex::new();
        for ((ip, record), rule) in records.into_iter().zip(rules) {
            let line = rule.as_str()?;
            if line != record.rule(ip) {
                return None;
            }
            index.insert(reverse(ip), record);
        }
        Some(index)
    }

    pub fn prepare_hosts(
        &self,
        plugins: &mut Vec<Value>,
        rules: &mut Vec<Value>,
    ) -> Result<StaticHosts, String> {
        let (hosts, records) = self.plan()?;
        if !records.is_empty() {
            let rr: Vec<_> = records
                .iter()
                .map(|(ip, record)| record.rule(*ip))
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
        Ok(hosts)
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
        let StaticHosts {
            names,
            entries,
            rr_names,
            bindings,
            caa_names,
            ns,
            records,
        } = hosts;
        let exact = |name: &str| names.contains(name) || rr_names.contains(name);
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
            if (protected(&src) || protected(&dst)) && !exact(&dst) {
                return Err("private alias requires a static destination");
            }
            if exact(&src) || redirects.insert(src, dst).is_some() {
                return Err("duplicate source");
            }
            Ok(())
        })?;
        for (target, i) in ns.primaries {
            if redirects.contains_key(&target) {
                return Err(format!(
                    "records.local_rr[{i}]: SOA primary cannot be a redirect source"
                ));
            }
        }
        for (target, i) in ns.targets {
            if redirects.contains_key(&target) {
                return Err(format!(
                    "records.local_rr[{i}]: NS target cannot be a redirect source"
                ));
            }
        }
        // Keep private zones ahead of filtering. Permit only declared owners
        // and redirects ending at an exact host.
        let mut overrides: Vec<_> = names
            .iter()
            .chain(rr_names.difference(&names))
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
        if !records.is_empty() {
            let owners: Vec<_> = rr_names.iter().map(|name| format!("full:{name}")).collect();
            plugins.push(json!({"tag":"rr_names","type":"domain_set","args":{"exps":owners}}));
            plugins.push(json!({"tag":"local_rr","type":"arbitrary","args":{"rules":records}}));
            plugins.push(json!({"tag":"local_rr_route","type":"sequence","args":[
                {"exec":"$local_rr"},{"matches":["!has_resp"],"exec":"reject 0"}]}));
            // Only override Hosts for explicitly configured records.
            for (owners, tag, types) in [
                (&bindings, "binding_hosts", "qtype 64 65"),
                (&caa_names, "caa_hosts", "qtype 257"),
                (&ns.owners, "ns_hosts", "qtype 2"),
                (&ns.soa_owners, "soa_hosts", "qtype 6"),
            ] {
                let shared: Vec<_> = owners
                    .intersection(&names)
                    .map(|name| format!("full:{name}"))
                    .collect();
                if !shared.is_empty() {
                    plugins.push(json!({"tag":tag,"type":"domain_set","args":{"exps":shared}}));
                    rules.push(json!({"matches":[types,format!("qname ${tag}")],"exec":"goto local_rr_route"}));
                }
            }
            // Coexist with exact Hosts. Select TXT/MX before their NODATA guard.
            if !entries.is_empty() {
                rules.push(json!({"matches":["qtype 15 16","qname $rr_names"],"exec":"goto local_rr_route"}));
            }
        }
        if !entries.is_empty() {
            let exact: Vec<_> = names.iter().map(|name| format!("full:{name}")).collect();
            plugins.push(json!({"tag":"static_names","type":"domain_set","args":{"exps":exact}}));
            plugins.push(json!({"tag":"static_hosts","type":"hosts","args":{"entries":entries}}));
            plugins.push(json!({"tag":"static_route","type":"sequence","args":[
                {"exec":"$static_hosts"},{"matches":["!has_resp"],"exec":"reject 0"}]}));
            rules.push(json!({"matches":["qname $static_names"],"exec":"goto static_route"}));
        }
        if !records.is_empty() {
            // Exact records cannot fall through to wildcard IPs or forwarding.
            rules.push(json!({"matches":["qname $rr_names"],"exec":"goto local_rr_route"}));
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
