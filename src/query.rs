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
    read_labels(data, pos, compressed, false)
}

fn read_labels(data: &[u8], pos: &mut usize, compressed: bool, mailbox: bool) -> Option<String> {
    let mut wire_len = 0;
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
        wire_len += len + 1;
        if len > 63 || wire_len > 254 {
            return None;
        }
        for b in data.get(cursor..cursor + len)? {
            if !b.is_ascii_graphic() || *b == b'.' || *b == b'\\' {
                if !mailbox {
                    return None;
                }
                // A dot in a SOA mailbox label is data, not a label boundary.
                use std::fmt::Write;
                write!(value, "\\{b:03}").ok()?;
            } else {
                value.push(*b as char);
            }
        }
        value.push('.');
        cursor += len;
    }
    None
}

// TXT is a list of opaque character-strings. Keep segment boundaries
// and never insert control bytes or lossy UTF-8 into a terminal or browser.
fn txt(mut data: &[u8]) -> Option<String> {
    let mut out = String::new();
    while let Some((&len, rest)) = data.split_first() {
        let (part, tail) = rest.split_at_checked(len as usize)?;
        if !out.is_empty() {
            out.push(' ');
        }
        quoted(&mut out, part);
        data = tail;
    }
    (!out.is_empty()).then_some(out)
}

fn quoted(out: &mut String, part: &[u8]) {
    use std::fmt::Write;
    out.push('"');
    for &byte in part {
        match byte {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(byte as char);
            }
            32..=126 => out.push(byte as char),
            _ => write!(out, "\\{byte:03}").unwrap(),
        }
    }
    out.push('"');
}

// Preserve the raw flags and the entire value, including unknown tags.
// A CAA value is not an array of TXT character-strings.
fn caa(data: &[u8]) -> Option<String> {
    let (&flags, rest) = data.split_first()?;
    let (&len, rest) = rest.split_first()?;
    let (tag, value) = rest.split_at_checked(usize::from(len))?;
    if tag.is_empty() || !tag.iter().all(u8::is_ascii_alphanumeric) {
        return None;
    }
    let mut out = format!("{flags} {} ", std::str::from_utf8(tag).ok()?);
    quoted(&mut out, value);
    Some(out)
}

// RFC 9460 diagnostic presentation only. Never follow an alias, use an
// address hint as an answer, or act on service parameters.
fn service_binding(data: &[u8]) -> Option<String> {
    use std::collections::BTreeMap;
    use std::fmt::Write;

    let priority = number(data, 0)?;
    let mut at = 2;
    let target = read_name(data, &mut at, false)?;
    let mut out = format!("{priority} {target}");
    let mut params = BTreeMap::new();
    while at < data.len() {
        let key = number(data, at)?;
        let len = number(data, at + 2)? as usize;
        if key == u16::MAX || params.last_key_value().is_some_and(|(&k, _)| k >= key) {
            return None;
        }
        at += 4;
        params.insert(key, data.get(at..at + len)?);
        at += len;
    }
    // AliasMode ignores SvcParams. Only show the advertised alias.
    if priority == 0 {
        return Some(out);
    }
    for (&key, &value) in &params {
        match key {
            0 if !value.is_empty() && value.len() % 2 == 0 => {
                out.push_str(" mandatory=");
                let mut last = 0;
                for pair in value.chunks_exact(2) {
                    let id = number(pair, 0)?;
                    if id <= last || !params.contains_key(&id) {
                        return None;
                    }
                    if last != 0 {
                        out.push(',');
                    }
                    write!(out, "{id}").ok()?;
                    last = id;
                }
            }
            1 if !value.is_empty() => {
                out.push_str(" alpn=");
                let mut rest = value;
                while let Some((&len, tail)) = rest.split_first() {
                    if len == 0 {
                        return None;
                    }
                    let (id, next) = tail.split_at_checked(len as usize)?;
                    for &b in id {
                        if b.is_ascii_graphic() && !matches!(b, b',' | b'\\' | b'"' | b'=') {
                            out.push(b as char);
                        } else {
                            write!(out, "\\{b:03}").ok()?;
                        }
                    }
                    rest = next;
                    if !rest.is_empty() {
                        out.push(',');
                    }
                }
            }
            2 if value.is_empty() && params.contains_key(&1) => out.push_str(" no-default-alpn"),
            3 if value.len() == 2 => write!(out, " port={}", number(value, 0)?).ok()?,
            4 | 6 if !value.is_empty() => {
                let width = if key == 4 { 4 } else { 16 };
                out.push_str(if key == 4 { " ipv4hint=" } else { " ipv6hint=" });
                for (i, chunk) in value.chunks(width).enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if key == 4 {
                        write!(out, "{}", Ipv4Addr::from(<[u8; 4]>::try_from(chunk).ok()?)).ok()?;
                    } else {
                        write!(out, "{}", Ipv6Addr::from(<[u8; 16]>::try_from(chunk).ok()?))
                            .ok()?;
                    }
                }
            }
            0..=4 | 6 => return None,
            // Opaque diagnostics: no decoding or publishing ECH or extension bytes.
            5 => write!(out, " ech={}B", value.len()).ok()?,
            _ => write!(out, " key{key}={}B", value.len()).ok()?,
        }
    }
    Some(out)
}

// SOA names may use compression, but both names and exactly five u32s
// must occupy this RR. Keep the serial unsigned even above i32::MAX.
fn soa(data: &[u8], mut at: usize, end: usize) -> Option<(String, String, [u32; 5])> {
    let packet = data.get(..end)?;
    let primary = name(packet, &mut at)?;
    let mailbox = read_labels(packet, &mut at, true, true)?;
    let tail = packet.get(at..)?;
    if tail.len() != 20 {
        return None;
    }
    let mut fields = [0; 5];
    for (slot, bytes) in fields.iter_mut().zip(tail.chunks_exact(4)) {
        *slot = u32::from_be_bytes(bytes.try_into().ok()?);
    }
    Some((primary, mailbox, fields))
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
    let mut authority_soa = None;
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
                    let (_, _, fields) = soa(data, cursor, at)?;
                    if authority_soa.replace((ttl, fields[4])).is_some() {
                        return None;
                    }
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
                    64 | 65 => Some(service_binding(bytes)?),
                    257 => Some(caa(bytes)?),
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
                    6 => {
                        let (primary, mailbox, [serial, refresh, retry, expire, minimum]) =
                            soa(data, cursor, at)?;
                        Some(format!(
                            "{primary} {mailbox} {serial} {refresh} {retry} {expire} {minimum}"
                        ))
                    }
                    2 | 5 | 12 => {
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
    let soa_ttl = authority_soa.map(|(ttl, minimum)| ttl.min(minimum));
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
    let mut result = json!({"rcode":code,"status":status,"truncated":tc,"answer_count":count,"answers":rows,"soa_ttl":soa_ttl});
    // Only report the two observed numbers for empty negative replies.
    // Do not export the authority mailbox or infer actual cache duration.
    if count == 0 && matches!(code, 0 | 3) {
        if let Some((ttl, minimum)) = authority_soa {
            result["negative_soa"] = json!({"ttl":ttl,"minimum":minimum});
        }
    }
    Some(result)
}

pub fn lookup(port: Option<u16>, body: &[u8]) -> Result<Value, &'static str> {
    let port = port.ok_or("run required")?;
    let query: Query = serde_json::from_slice(body).map_err(|_| "invalid DNS query")?;
    let domain = normalize(&query.name)?;
    let kind = match query.qtype.to_ascii_uppercase().as_str() {
        "PTR" => 12,
        token => crate::policy::record_type(token).ok_or("invalid DNS query")?,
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
            p.extend_from_slice(&[192, 12]);
            p.extend_from_slice(&kind.to_be_bytes());
            p.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
            p.extend_from_slice(&(value.len() as u16).to_be_bytes());
            p.extend_from_slice(value);
            parse(&q, &p)
        };
        assert_eq!(
            record(2, b"\x02ns\xc0\x0c").unwrap()["answers"][0]["value"],
            "ns.office.test."
        );
        for invalid in [&b"\xc0"[..], b"\xc0\x0c\x00", b"\xc0\x00", b""] {
            assert!(record(2, invalid).is_none());
        }
        assert_eq!(
            record(257, b"\x80\x05issueca.test; a=1").unwrap()["answers"][0]["value"],
            r#"128 issue "ca.test; a=1""#
        );
        assert_eq!(
            caa(b"\xff\x02X1\xff\n\"\\").unwrap(),
            r#"255 X1 "\255\010\"\\""#
        );
        assert_eq!(caa(b"\0\x05iodef").unwrap(), r#"0 iodef """#);
        let mut long = vec![0, 255];
        long.extend([b'z'; 255]);
        long.extend([b'v'; 300]);
        assert!(caa(&long).unwrap().contains(&"v".repeat(300)));
        for invalid in [
            &b""[..],
            b"\0",
            b"\0\0",
            b"\0\x02a",
            b"\0\x01-",
            b"\0\x01\xff",
        ] {
            assert!(record(257, invalid).is_none());
        }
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
    fn service_parameters_preserve_boundaries_and_hide_opaque_data() {
        let mut rr = b"\0\x01\0".to_vec();
        for (key, bytes) in [
            (0u16, &b"\0\x01\0\x03"[..]),
            (1, b"\x02h2\x02h3\x04x,\n\xff"),
            (2, b""),
            (3, b"\x01\xbb"),
            (4, b"\xc0\0\x02\x01\xc0\0\x02\x02"),
            (5, b"opaque"),
            (6, &Ipv6Addr::LOCALHOST.octets()),
            (65400, b"private"),
        ] {
            rr.extend(key.to_be_bytes());
            rr.extend((bytes.len() as u16).to_be_bytes());
            rr.extend(bytes);
        }
        assert_eq!(
            service_binding(&rr).unwrap(),
            r"1 . mandatory=1,3 alpn=h2,h3,x\044\010\255 no-default-alpn port=443 ipv4hint=192.0.2.1,192.0.2.2 ech=6B ipv6hint=::1 key65400=7B"
        );
        // AliasMode never publishes service parameters.
        assert_eq!(
            service_binding(b"\0\0\x03api\x04test\0\0\x03\0\x02\0\x50").unwrap(),
            "0 api.test."
        );
        assert_eq!(
            service_binding(b"\xff\xff\0\0\x03\0\x02\xff\xff").unwrap(),
            "65535 . port=65535"
        );
    }

    #[test]
    fn service_binding_rejects_malformed_parameters_and_names() {
        for bytes in [
            &b""[..],
            b"\0\x01",
            b"\0\0\xc0\x0c",
            b"\0\x01\x03xy",
            b"\0\x01\x40",
            b"\0\0\0\x00",
        ] {
            assert!(service_binding(bytes).is_none(), "{bytes:?}");
        }
        for bad in [
            &b"\0\x01\0"[..],
            b"\0\x01\0\x02\x02h",
            b"\0\x01\0\x01\0",
            b"\0\x02\0\0",
            b"\0\x01\0\x02\x01x\0\x02\0\x01a",
            b"\0\x03\0\x01x",
            b"\0\x04\0\0",
            b"\0\x04\0\x05abcde",
            b"\0\x06\0\x01x",
            b"\0\x03\0\x02ab\0\x03\0\x02cd",
            b"\0\x07\0\0\0\x05\0\0",
            b"\xff\xff\0\0",
            b"\0\0\0\0",
            b"\0\0\0\x01a",
            b"\0\0\0\x02\0\0",
            b"\0\0\0\x02\0\x03",
            b"\0\0\0\x04\0\x07\0\x07\0\x07\0\0",
        ] {
            let data = [&b"\0\x01\0"[..], bad].concat();
            assert!(service_binding(&data).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn service_query_distinguishes_empty_truncated_and_invalid() {
        for kind in [64, 65] {
            let q = question("svc.test", kind);
            let mut p = q.clone();
            p[2] = 0x81;
            let empty = parse(&q, &p).unwrap();
            assert_eq!(empty["status"], "NOERROR");
            assert_eq!(empty["answer_count"], 0);
            p[7] = 1;
            p.extend([192, 12, 0, kind as u8, 0, 1, 0, 0, 0, 0, 0, 3, 0, 1, 0]);
            let r = parse(&q, &p).unwrap();
            assert_eq!(
                r["answers"][0],
                json!({"owner":"svc.test.","type":kind,"value":"1 .","ttl":0})
            );
            p.pop();
            assert!(parse(&q, &p).is_none());
            p[2] |= 2;
            let tc = parse(&q, &p).unwrap();
            assert_eq!(tc["status"], "TRUNCATED");
            assert_eq!(tc["answers"], json!([]));
        }
    }

    #[test]
    fn zone_records_distinguish_answer_authority_and_incomplete_replies() {
        let q = question("zone.test", 6);
        let mut data = b"\x02ns\xc0\x0c\x03a.b\xc0\x0c".to_vec();
        for n in [u32::MAX, 3600, 600, 86400, 0] {
            data.extend_from_slice(&n.to_be_bytes());
        }
        let packet = |bytes: &[u8], section: usize, rcode: u8| {
            let mut p = q.clone();
            p[2] = 0x81;
            p[3] = 0x80 | rcode;
            p[section + 1] = 1;
            p.extend_from_slice(&[192, 12, 0, 6, 0, 1, 0, 0, 0, 42]);
            p.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            p.extend_from_slice(bytes);
            p
        };
        let reply = parse(&q, &packet(&data, 6, 0)).unwrap();
        assert_eq!(
            reply["answers"][0]["value"],
            r"ns.zone.test. a\046b.zone.test. 4294967295 3600 600 86400 0"
        );
        assert_eq!(reply["answers"][0]["ttl"], 42);
        assert!(reply["soa_ttl"].is_null() && reply.get("negative_soa").is_none());
        for (rcode, status) in [(0, "NODATA"), (3, "NXDOMAIN")] {
            let p = packet(&data, 8, rcode);
            let r = parse(&q, &p).unwrap();
            assert_eq!(r["status"], status);
            assert_eq!(r["negative_soa"], json!({"ttl":42,"minimum":0}));
            assert_eq!(r["soa_ttl"], 0);
            assert!(!r.to_string().contains("zone.test"));
            let mut duplicate = p.clone();
            duplicate[9] = 2;
            duplicate.extend_from_slice(&p[q.len()..]);
            assert!(parse(&q, &duplicate).is_none());
        }
        for (section, rcode) in [(8, 2), (10, 0)] {
            assert!(parse(&q, &packet(&data, section, rcode))
                .unwrap()
                .get("negative_soa")
                .is_none());
        }
        let mut long = data.clone();
        *long.last_mut().unwrap() = 90;
        let negative = parse(&q, &packet(&long, 8, 0)).unwrap();
        assert_eq!(negative["negative_soa"], json!({"ttl":42,"minimum":90}));
        assert_eq!(negative["soa_ttl"], 42);
        let mut positive = packet(&data, 6, 0);
        positive[9] = 1;
        positive.extend_from_slice(&packet(&long, 8, 0)[q.len()..]);
        let r = parse(&q, &positive).unwrap();
        assert_eq!(r["status"], "NOERROR");
        assert!(r.get("negative_soa").is_none());
        let mut truncated = packet(&data, 8, 0);
        truncated[2] |= 2;
        assert!(parse(&q, &truncated).unwrap().get("negative_soa").is_none());
        for section in [6, 8] {
            for n in 0..data.len() {
                assert!(parse(&q, &packet(&data[..n], section, 0)).is_none());
            }
            let mut bad = data.clone();
            bad.push(0);
            assert!(parse(&q, &packet(&bad, section, 0)).is_none());
            for idx in [4, 10] {
                let mut bad = data.clone();
                bad[idx] = 255;
                assert!(parse(&q, &packet(&bad, section, 0)).is_none());
            }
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
