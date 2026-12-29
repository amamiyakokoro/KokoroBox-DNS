//! Explicit IN lookups through the managed listener. No system resolver,
//! automatic retries, fallback transport or caller-supplied destination.
use serde::Deserialize;
use serde_json::{json, Value};
use std::hash::{BuildHasher, RandomState};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    name: String,
    qtype: String,
    transport: String,
}

fn question(name: &str, kind: u16) -> Vec<u8> {
    let id = RandomState::new().hash_one((name, kind)) as u16;
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&kind.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

fn number(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

// Only follow backwards pointers. Bound both output length and pointer depth.
fn name(data: &[u8], pos: &mut usize) -> Option<String> {
    read_name(data, pos, true)
}

fn read_name(data: &[u8], pos: &mut usize, compressed: bool) -> Option<String> {
    let mut cursor = *pos;
    let mut jumped = false;
    let mut value = String::new();
    for _ in 0..160 {
        let len = *data.get(cursor)? as usize;
        if compressed && len >= 192 {
            let target = (number(data, cursor)? & 0x3fff) as usize;
            if target < 12 || target >= cursor {
                return None;
            }
            if !jumped {
                *pos = cursor + 2;
                jumped = true;
            }
            cursor = target;
            continue;
        }
        cursor += 1;
        if len == 0 {
            if !jumped {
                *pos = cursor;
            }
            return Some(if value.is_empty() { ".".into() } else { value });
        }
        if len > 63 || value.len() + len + 1 > 254 {
            return None;
        }
        for b in data.get(cursor..cursor + len)? {
            if !b.is_ascii_graphic() || *b == b'.' || *b == b'\\' {
                return None;
            }
            value.push(*b as char);
        }
        value.push('.');
        cursor += len;
    }
    None
}

// TXT is a list of opaque character-strings. Keep segment boundaries
// and never insert control bytes or lossy UTF-8 into a terminal or browser.
fn txt(mut data: &[u8]) -> Option<String> {
    use std::fmt::Write;
    let mut out = String::new();
    while let Some((&len, rest)) = data.split_first() {
        let (part, tail) = rest.split_at_checked(len as usize)?;
        if !out.is_empty() {
            out.push(' ');
        }
        out.push('"');
        for &byte in part {
            match byte {
                b'"' | b'\\' => {
                    out.push('\\');
                    out.push(byte as char);
                }
                32..=126 => out.push(byte as char),
                _ => write!(out, "\\{byte:03}").ok()?,
            }
        }
        out.push('"');
        data = tail;
    }
    (!out.is_empty()).then_some(out)
}

fn parse(q: &[u8], data: &[u8]) -> Option<Value> {
    if data.len() < q.len()
        || q[..2] != data[..2]
        || data[2] & 0xf9 != 0x81
        || data[3] & 0x40 != 0
        || data[4..6] != [0, 1]
        || !data[12..q.len()].eq_ignore_ascii_case(&q[12..])
    {
        return None;
    }
    let count = number(data, 6)?;
    let code = data[3] & 15;
    let tc = data[2] & 2 != 0;
    let mut rows = Vec::new();
    let mut at = q.len();
    let mut soa_ttl = None;
    if !tc {
        for section in [6, 8, 10] {
            for _ in 0..number(data, section)? {
                let owner = name(data, &mut at)?;
                let kind = number(data, at)?;
                let class = number(data, at + 2)?;
                let ttl = u32::from_be_bytes(data.get(at + 4..at + 8)?.try_into().ok()?);
                let len = number(data, at + 8)? as usize;
                at += 10;
                let bytes = data.get(at..at + len)?;
                let mut cursor = at;
                at += len;
                if section == 8 && class == 1 && kind == 6 {
                    name(data, &mut cursor)?;
                    name(data, &mut cursor)?;
                    if cursor + 20 != at {
                        return None;
                    }
                    let minimum = u32::from_be_bytes(data.get(at - 4..at)?.try_into().ok()?);
                    soa_ttl = Some(ttl.min(minimum));
                }
                if section != 6 {
                    continue;
                }
                if class != 1 {
                    return None;
                }
                let answer = match kind {
                    1 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).to_string()),
                    28 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).to_string()),
                    16 => Some(txt(bytes)?),
                    33 => {
                        let priority = number(bytes, 0)?;
                        let weight = number(bytes, 2)?;
                        let port = number(bytes, 4)?;
                        // SRV Target is an uncompressed domain wholly inside RDATA.
                        let mut end = 6;
                        let target = read_name(bytes, &mut end, false)?;
                        if end != bytes.len() {
                            return None;
                        }
                        Some(format!("{priority} {weight} {port} {target}"))
                    }
                    15 => {
                        let preference = number(bytes, 0)?;
                        cursor += 2;
                        let target = name(data, &mut cursor)?;
                        if cursor != at {
                            return None;
                        }
                        Some(format!("{preference} {target}"))
                    }
                    5 | 12 => {
                        let target = name(data, &mut cursor)?;
                        if cursor != at {
                            return None;
                        }
                        Some(target)
                    }
                    _ => None,
                };
                if rows.len() < 64 {
                    rows.push(json!({"owner":owner,"type":kind,"ttl":ttl,"value":answer}));
                }
            }
        }
        if at != data.len() {
            return None;
        }
    }
    let status = match code {
        _ if tc => "TRUNCATED",
        0 if count == 0 && soa_ttl.is_some() => "NODATA",
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "OTHER",
    };
    Some(
        json!({"rcode":code,"status":status,"truncated":tc,"answer_count":count,"answers":rows,"soa_ttl":soa_ttl}),
    )
}

pub fn lookup(port: Option<u16>, body: &[u8]) -> Result<Value, &'static str> {
    let port = port.ok_or("run required")?;
    let query: Query = serde_json::from_slice(body).map_err(|_| "invalid DNS query")?;
    let domain = normalize(&query.name)?;
    let kind = match query.qtype.to_ascii_uppercase().as_str() {
        "A" => 1,
        "AAAA" => 28,
        "CNAME" => 5,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "SRV" => 33,
        _ => return Err("invalid DNS query"),
    };
    let tcp = match query.transport.as_str() {
        "udp" => false,
        "tcp" => true,
        _ => return Err("invalid DNS query"),
    };
    exchange(port, &domain, kind, tcp)
}

fn normalize(name: &str) -> Result<String, &'static str> {
    let domain = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if !crate::policy::valid_name(&domain) && !crate::records::valid_rr_owner(&domain) {
        return Err("invalid query name");
    }
    Ok(domain)
}

fn exchange(port: u16, domain: &str, kind: u16, tcp: bool) -> Result<Value, &'static str> {
    let q = question(domain, kind);
    let start = Instant::now();
    let packet = crate::doctor::exchange(
        (Ipv4Addr::LOCALHOST, port).into(),
        tcp,
        &q,
        None,
        u16::MAX as usize,
    )
    .map_err(|_| "DNS listener unavailable or timed out")?;
    let micros = start.elapsed().as_micros();
    let mut result = parse(&q, &packet).ok_or("invalid DNS reply")?;
    result["elapsed_us"] = json!(micros);
    result["listen_port"] = json!(port);
    result["qtype"] = json!(kind);
    result["transport"] = json!(if tcp { "tcp" } else { "udp" });
    Ok(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Diagnostic {
    name: String,
}

// Canonical answer multiset, preserving duplicates and CNAME owners. Never
// compare just the visible prefix of an answer or guess unknown RDATA.
fn records(reply: &Value, kind: u16) -> Option<Vec<(String, u16, String)>> {
    let rows = reply["answers"].as_array()?;
    if reply["truncated"] != false || reply["answer_count"] != rows.len() {
        return None;
    }
    let mut keys = Vec::new();
    for row in rows {
        let ty = u16::try_from(row["type"].as_u64()?).ok()?;
        if ty != kind && ty != 5 {
            return None;
        }
        keys.push((
            row["owner"].as_str()?.to_ascii_lowercase(),
            ty,
            row["value"].as_str()?.to_ascii_lowercase(),
        ));
    }
    keys.sort_unstable();
    Some(keys)
}

fn compare(udp: &Value, tcp: &Value, kind: u16) -> &'static str {
    let (Some(left), Some(right)) = (records(udp, kind), records(tcp, kind)) else {
        return "inconclusive";
    };
    if udp["rcode"] != tcp["rcode"] || udp["status"] != tcp["status"] {
        return "different";
    }
    if !matches!(udp["rcode"].as_u64(), Some(0 | 3 | 5)) {
        return "inconclusive";
    }
    if left == right {
        "same"
    } else {
        "different"
    }
}

fn summary(reply: &Value, kind: u16) -> Value {
    if reply.get("answers").is_none() {
        return reply.clone();
    }
    let mut result = json!({"status":reply["status"],"rcode":reply["rcode"],
        "elapsed_us":reply["elapsed_us"],"answer_count":reply["answer_count"],
        "soa_ttl":reply["soa_ttl"]});
    if let Some(rows) = reply["answers"]
        .as_array()
        .filter(|rows| reply["truncated"] == false && reply["answer_count"] == rows.len())
    {
        let addresses = rows.iter().filter(|r| r["type"] == kind);
        result["addresses"] = json!(addresses.clone().count());
        result["min_ttl"] = json!(addresses.filter_map(|r| r["ttl"].as_u64()).min());
    }
    result
}

pub fn diagnose(port: Option<u16>, body: &[u8]) -> Result<Value, &'static str> {
    let port = port.ok_or("run required")?;
    let input: Diagnostic = serde_json::from_slice(body).map_err(|_| "invalid DNS query")?;
    let domain = normalize(&input.name)?;
    let mut families = Vec::new();
    for kind in [1, 28] {
        let probe = |tcp| {
            let start = Instant::now();
            exchange(port, &domain, kind, tcp).unwrap_or_else(|err| {
                let status = if err == "invalid DNS reply" {
                    "INVALID"
                } else {
                    "UNAVAILABLE"
                };
                json!({"status":status,"elapsed_us":start.elapsed().as_micros()})
            })
        };
        let udp = probe(false);
        let tcp = probe(true);
        families.push(json!({"qtype":kind,"comparison":compare(&udp,&tcp,kind),
                              "udp":summary(&udp,kind),"tcp":summary(&tcp,kind)}));
    }
    Ok(json!({"mode":"live","listen_port":port,"families":families}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compare_complete_answers_without_exporting_their_contents() {
        let mut a = json!({"status":"NOERROR","rcode":0,"truncated":false,"answer_count":2,"answers":[
            {"owner":"Private.test.","type":5,"value":"Alias.test.","ttl":12},
            {"owner":"alias.test.","type":1,"value":"192.0.2.1","ttl":5}
        ]});
        let mut b = a.clone();
        b["answers"][0]["value"] = json!("alias.test.");
        b["answers"][1]["ttl"] = json!(4);
        b["answers"].as_array_mut().unwrap().reverse();
        assert_eq!(compare(&a, &b, 1), "same");
        assert_eq!(compare(&a, &b, 28), "inconclusive");
        let view = summary(&b, 1);
        assert_eq!(view["addresses"], 1);
        assert_eq!(view["min_ttl"], 4);
        assert!(!view.to_string().contains("test") && !view.to_string().contains("192.0"));
        b["answers"][0]["value"] = json!("192.0.2.2");
        assert_eq!(compare(&a, &b, 1), "different");
        b["answers"][0]["value"] = Value::Null;
        assert_eq!(compare(&a, &b, 1), "inconclusive");
        for (key, value) in [
            ("answer_count", json!(65)),
            ("truncated", json!(true)),
            ("rcode", json!(2)),
        ] {
            let mut unavailable = a.clone();
            unavailable[key] = value;
            assert_eq!(compare(&unavailable, &unavailable, 1), "inconclusive");
        }
        a["answers"] = json!([]);
        a["answer_count"] = json!(0);
        assert_eq!(compare(&a, &a, 28), "same");
        let mut nx = a.clone();
        nx["rcode"] = json!(3);
        nx["status"] = json!("NXDOMAIN");
        assert_eq!(compare(&a, &nx, 28), "different");
        assert_eq!(
            compare(&a, &json!({"status":"INVALID"}), 28),
            "inconclusive"
        );
    }

    #[test]
    fn local_record_types_preserve_boundaries_and_reject_malformed_data() {
        let record = |kind: u16, value: &[u8]| {
            let q = question("office.test", kind);
            let mut p = q.clone();
            p[2] = 0x81;
            p[7] = 1;
            p.extend_from_slice(&[192, 12, 0, kind as u8, 0, 1, 0, 0, 0, 0]);
            p.extend_from_slice(&(value.len() as u16).to_be_bytes());
            p.extend_from_slice(value);
            parse(&q, &p)
        };
        assert_eq!(
            record(15, &[0, 10, 2, b'm', b'x', 192, 12]).unwrap()["answers"][0]["value"],
            "10 mx.office.test."
        );
        assert_eq!(
            record(16, b"\x00\x04a\n\"\\\x01\xff").unwrap()["answers"][0]["value"],
            r#""" "a\010\"\\" "\255""#
        );
        assert_eq!(
            record(33, b"\x00\x01\x00\x02\x01\xbb\x02mx\x04test\0").unwrap()["answers"][0]["value"],
            "1 2 443 mx.test."
        );
        assert_eq!(
            record(33, &[0; 7]).unwrap()["answers"][0]["value"],
            "0 0 0 ."
        );
        for bad in [
            &[0; 5][..],
            &[0; 6],
            &[0; 8],
            &[0, 1, 0, 1, 0, 1, 192, 12],
            &[0, 1, 0, 1, 0, 1, 3, 65],
        ] {
            assert!(record(33, bad).is_none());
        }
        for bad in [&[][..], &[0, 1], &[0, 1, 192, 0], &[0, 0, 0, 1]] {
            assert!(record(15, bad).is_none());
        }
        for bad in [&[][..], &[1], &[0, 2, 65]] {
            assert!(record(16, bad).is_none());
        }
    }

    #[test]
    fn compression_codes_and_bad_packets() {
        let q = question("example.test", 1);
        let mut p = q.clone();
        p[2] = 0x81;
        p[3] = 0x83;
        assert_eq!(parse(&q, &p).unwrap()["status"], "NXDOMAIN");
        p[2] |= 2;
        assert_eq!(parse(&q, &p).unwrap()["status"], "TRUNCATED");
        p[2] = 0x81;
        p[3] = 0x80;
        p[7] = 2;
        p.extend_from_slice(&[192, 12, 0, 5, 0, 1, 0, 0, 0, 3, 0, 4, 1, b'x', 192, 12]);
        p.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 2, 0, 4, 192, 0, 2, 9]);
        let data = parse(&q, &p).unwrap();
        assert_eq!(data["answers"][0]["value"], "x.example.test.");
        assert_eq!(data["answers"][1]["value"], "192.0.2.9");
        for size in 0..p.len() {
            assert!(parse(&q, &p[..size]).is_none());
        }
        for i in [0, 12, q.len() - 1, q.len() + 11] {
            p[i] ^= 1;
            assert!(parse(&q, &p).is_none());
            p[i] ^= 1;
        }
        p[q.len() + 1] = q.len() as u8;
        assert!(parse(&q, &p).is_none());
    }
}
