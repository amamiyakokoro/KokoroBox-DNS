//! Normalize address lists without enumerating individual IPs.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// Inclusive ranges represent both IPv6 endpoints without a 129-bit sentinel.
type Range = (u128, u128);

fn host_mask(bits: u32) -> u128 {
    if bits == 128 {
        u128::MAX
    } else {
        (1u128 << bits) - 1
    }
}

pub(crate) fn valid_entry(entry: &str) -> bool {
    parse(entry).is_ok()
}

fn parse(entry: &str) -> Result<(u32, Range), &'static str> {
    let mut parts = entry.splitn(2, '/');
    let ip = parts
        .next()
        .unwrap()
        .parse::<IpAddr>()
        .map_err(|_| "invalid IP address")?;
    let (width, start) = match ip {
        IpAddr::V4(ip) => (32, u128::from(u32::from(ip))),
        IpAddr::V6(ip) => (128, u128::from(ip)),
    };
    if ip.to_canonical() != ip {
        return Err("use IPv4 notation for mapped addresses");
    }
    let prefix = match parts.next() {
        None => width,
        Some(s) => s
            .parse::<u32>()
            .ok()
            .filter(|&n| n <= width && n.to_string() == s)
            .ok_or("invalid prefix length")?,
    };
    let mask = host_mask(width - prefix);
    if start & mask != 0 {
        return Err("CIDR has host bits set");
    }
    Ok((width, (start, start | mask)))
}

// Emit the largest aligned block that fits, then continue at its successor.
fn emit(out: &mut Vec<String>, width: u32, mut start: u128, end: u128) {
    // MosDNS v5.3.4 netlist compares IPv4 as ::ffff:0:0/96. A broad
    // IPv6 range must never override the IPv4 decision, even in a complement.
    const MAPPED: Range = (0xffff << 32, (1 << 48) - 1);
    if width == 128 && start <= MAPPED.1 && end >= MAPPED.0 {
        if start < MAPPED.0 {
            emit(out, width, start, MAPPED.0 - 1);
        }
        if end > MAPPED.1 {
            emit(out, width, MAPPED.1 + 1, end);
        }
        return;
    }
    loop {
        let capacity = (end - start).checked_add(1).map_or(128, u128::ilog2);
        let bits = start.trailing_zeros().min(capacity);
        let ip = if width == 32 {
            IpAddr::V4(Ipv4Addr::from(start as u32))
        } else {
            IpAddr::V6(Ipv6Addr::from(start))
        };
        out.push(format!("{ip}/{}", width - bits));
        let last = start | host_mask(bits);
        if last == end {
            break;
        }
        start = last + 1;
    }
}

fn collect(out: &mut Vec<String>, width: u32, mut ranges: Vec<Range>, complement: bool) {
    ranges.sort_unstable();
    let mut sorted = ranges.into_iter().peekable();
    let mut cursor = 0;
    let max = host_mask(width);
    while let Some((start, mut end)) = sorted.next() {
        while let Some((_, next)) = sorted.next_if(|r| r.0 <= end.saturating_add(1)) {
            end = end.max(next);
        }
        if !complement {
            emit(out, width, start, end);
            continue;
        }
        if cursor < start {
            emit(out, width, cursor, start - 1);
        }
        if end == max {
            return;
        }
        cursor = end + 1;
    }
    if complement {
        emit(out, width, cursor, max);
    }
}

/// Count answer entries in a compiled ip_set. Parse each prefix once and
/// retain entry positions so overlapping prefixes cannot double count.
pub fn count_matches(blocks: &[serde_json::Value], ips: &[IpAddr]) -> Option<usize> {
    if blocks.is_empty() {
        return None;
    }
    let mut matched = vec![false; ips.len()];
    for block in blocks {
        let (width, (start, end)) = parse(block.as_str()?).ok()?;
        for (hit, ip) in matched.iter_mut().zip(ips) {
            let value = match ip {
                IpAddr::V4(v) if width == 32 => u128::from(u32::from(*v)),
                IpAddr::V6(v) if width == 128 => u128::from(*v),
                _ => continue,
            };
            *hit |= (start..=end).contains(&value);
        }
    }
    Some(matched.into_iter().filter(|hit| *hit).count())
}

/// Canonical IPv4 then IPv6 CIDRs for the union, or for all addresses outside it.
pub fn cidrs(input: &[String], complement: bool) -> Result<Vec<String>, String> {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for (i, entry) in input.iter().enumerate() {
        let (width, range) = parse(entry).map_err(|e| format!("IP list[{i}]: {e}"))?;
        match width {
            32 => v4.push(range),
            _ => v6.push(range),
        }
    }
    let mut out = Vec::new();
    collect(&mut out, 32, v4, complement);
    collect(&mut out, 128, v6, complement);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str], inverse: bool) -> Vec<String> {
        let input: Vec<_> = entries.iter().map(|s| s.to_string()).collect();
        cidrs(&input, inverse).unwrap()
    }

    #[test]
    fn merge_duplicate_nested_and_adjacent_ranges() {
        let entries = [
            "2001:DB8::1",
            "192.0.2.2/31",
            "192.0.2.0",
            "192.0.2.1",
            "192.0.2.0/31",
            "192.0.2.3",
            "192.0.2.4",
            "2001:db8::",
        ];
        assert_eq!(
            list(&entries, false),
            ["192.0.2.0/30", "192.0.2.4/32", "2001:db8::/127"]
        );
    }

    #[test]
    fn complement_includes_absent_families_and_handles_full_space() {
        let all_v6 = list(&["::/0"], false);
        let mapped = u128::from(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        assert_eq!(all_v6.len(), 96);
        for prefix in &all_v6 {
            let (width, (lo, hi)) = parse(prefix).unwrap();
            assert_eq!(width, 128);
            assert!(mapped < lo || mapped > hi);
        }
        assert_eq!(list(&[], true)[1..], all_v6);
        assert!(list(&["::/0", "0.0.0.0/0"], true).is_empty());
        assert_eq!(list(&["128.0.0.0/1", "0.0.0.0/2"], true)[0], "64.0.0.0/2");
        assert_eq!(list(&["::/1", "8000::/1"], false), all_v6);
        assert_eq!(list(&["::/1"], true), ["0.0.0.0/0", "8000::/1"]);
    }

    #[test]
    fn complement_twice_preserves_extreme_ips_and_unaligned_gaps() {
        let entries = [
            "0.0.0.0",
            "0.0.0.7",
            "255.255.255.255",
            "::",
            "::2",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ];
        let inverse = list(&entries, true);
        assert_eq!(cidrs(&inverse, true).unwrap(), list(&entries, false));
    }

    #[test]
    fn rejects_invalid_or_ambiguous_networks() {
        for bad in [
            "",
            "localhost",
            "300.0.0.1",
            "10.0.0.1/8",
            "0.0.0.0/33",
            "1.2.3.4/0",
            "::1/64",
            "::/129",
            "::ffff:192.0.2.1",
            "::/64/0",
            "::/+1",
            "::/01",
            "::/",
        ] {
            assert!(cidrs(&[bad.to_string()], false).is_err(), "{bad}");
        }
    }
}
