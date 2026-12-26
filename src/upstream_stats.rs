//! Observe actual forward calls, never infer a race winner.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const LIMIT: usize = 512 * 1024;

// query_summary logs on return from its own sequence. The separate start
// sequence must finish before the forward starts. Preserve all caller tags.
pub fn append(plugins: &mut Vec<Value>, mut plugin: Value, slot: Option<&str>) {
    let Some(slot) = slot else {
        plugins.push(plugin);
        return;
    };
    let tag = plugin["tag"].as_str().unwrap().to_owned();
    let width = plugin["args"]["upstreams"].as_array().unwrap().len();
    let hash = format!("{:x}", Sha256::digest(plugin.to_string()));
    let id = format!("{slot}-{width}-{}", &hash[..16]);
    // MosDNS logs the configured member tag on exchange errors, even
    // when another member has already returned the batch's response.
    if width > 1 {
        for (i, member) in plugin["args"]["upstreams"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .enumerate()
        {
            member["tag"] = json!(format!("kbox_node_{id}-{}", i + 1));
        }
    }
    plugin["tag"] = json!(format!("{tag}_wire"));
    plugins.push(plugin);
    plugins.push(json!({"tag":format!("{tag}_begin"),"type":"sequence",
      "args":[{"exec":format!("query_summary kbox_begin_{id}")}]}));
    plugins.push(json!({"tag":tag,"type":"sequence","args":[
      {"exec":format!("${tag}_begin")},{"exec":format!("query_summary kbox_end_{id}")},
      {"exec":format!("${tag}_wire")}]}));
}

fn micros(s: &str) -> Option<u64> {
    let (n, scale) = [("ns", 0.001), ("µs", 1.), ("ms", 1000.), ("s", 1_000_000.)]
        .into_iter()
        .find_map(|(u, f)| Some((s.strip_suffix(u)?, f)))?;
    if !n.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let value = n.parse::<f64>().ok()? * scale;
    (value <= 60_000_000.).then(|| value.round() as u64)
}

fn member_warning(pattern: &regex::Regex, payload: &str) -> Option<(String, u8)> {
    let v: Value = serde_json::from_str(payload).ok()?;
    v["error"].as_str()?;
    let caps = pattern.captures(v["upstream"].as_str()?)?;
    let member = caps[3].parse::<u8>().ok()?;
    (member <= caps[2].parse::<u8>().ok()?).then(|| (caps[1].to_owned(), member))
}

pub fn summarize(raw: &[u8]) -> Value {
    let pattern = regex::Regex::new(
        r"^kbox_(begin|end)_((?:local|remote|g(?:[1-9]|1[0-6])b[1-6])-([123])-[0-9a-f]{16})$",
    )
    .unwrap();
    let member_pattern = regex::Regex::new(
        r"^kbox_node_((?:local|remote|g(?:[1-9]|1[0-6])b[1-6])-([23])-[0-9a-f]{16})-([123])$",
    )
    .unwrap();
    let mut warnings = Vec::new();
    let mut starts = BTreeMap::new();
    let mut samples = Vec::new();
    let mut incomplete = 0;
    for line in raw.split_inclusive(|&b| b == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let Some(line) = line.strip_suffix('\n') else {
            continue;
        };
        let mut fields = line.splitn(5, '\t');
        let (Some(level), Some(message), Some(payload)) =
            (fields.nth(1), fields.nth(1), fields.next())
        else {
            continue;
        };
        if level == "WARN" && message == "upstream error" {
            if let Some(event) = member_warning(&member_pattern, payload) {
                warnings.push(event);
            }
            continue;
        }
        if level != "INFO" {
            continue;
        }
        let Some(c) = pattern.captures(message) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(payload) else {
            incomplete += 1;
            continue;
        };
        let (Some(uid), Some(qtype), Some(name), Some(t)) = (
            v["uqid"].as_u64(),
            v["qtype"].as_u64(),
            v["qname"].as_str(),
            v["elapsed"].as_str().and_then(micros),
        ) else {
            incomplete += 1;
            continue;
        };
        let id = c.get(2).unwrap().as_str();
        let width = c[3].parse::<usize>().unwrap();
        let key = (id, uid, qtype, name.to_owned());
        if &c[1] == "begin" {
            starts
                .entry(key)
                .and_modify(|x| *x = None)
                .or_insert(Some(t));
            continue;
        }
        let Some(dt) = starts.remove(&key).flatten().and_then(|s| t.checked_sub(s)) else {
            incomplete += 1;
            continue;
        };
        let code = if v.get("error").and_then(Value::as_str).is_some() {
            None
        } else if let Some(n) = v["rcode"].as_u64() {
            Some(n)
        } else {
            incomplete += 1;
            continue;
        };
        samples.push((id, width, dt, code));
    }
    incomplete += starts.len();
    let full = samples.len() >= 500 || raw.len() >= LIMIT || warnings.len() >= 500;
    // Warnings can arrive after the winning response or outside a pair.
    // Do not merge them into batch failures or infer a success denominator.
    let mut counts = BTreeMap::new();
    for key in warnings.into_iter().rev().take(500) {
        *counts.entry(key).or_insert(0usize) += 1;
    }
    let member_errors: Vec<_> = counts
        .into_iter()
        .map(|((id, member), n)| json!({"id":id,"member":member,"warnings":n}))
        .collect();
    let mut by_id = BTreeMap::new();
    for (id, width, dt, code) in samples.into_iter().rev().take(500) {
        let (times, counts) = by_id
            .entry((id, width))
            .or_insert((Vec::new(), [0usize; 6]));
        times.push(dt);
        counts[match code {
            Some(0) => 0,
            Some(3) => 1,
            Some(2) => 2,
            Some(5) => 3,
            Some(_) => 4,
            None => 5,
        }] += 1;
    }
    let rows: Vec<_> = by_id
        .into_iter()
        .map(
            |((id, width), (mut times, [ok, nx, sf, refused, other, errors]))| {
                times.sort_unstable();
                let n = times.len();
                let success = ok + nx;
                json!({"id":id,"width":width,"attempts":n,"success":success,"failed":n-success,
               "success_pct":((success*1000+n/2)/n) as f64 / 10.0,
               "nxdomain":nx,"servfail":sf,"refused":refused,"other_rcode":other,"errors":errors,
               "mean_us":times.iter().sum::<u64>()/n as u64,"p95_us":times[(n*95).div_ceil(100)-1]})
            },
        )
        .collect();
    json!({"rows":rows,"member_errors":member_errors,"incomplete":incomplete,"window_full":full})
}
