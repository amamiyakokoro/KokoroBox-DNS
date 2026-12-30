//! Immutable local source versions. One private file contains a bounded
//! metadata line followed by the original bytes (including BOM and CRLF).
use crate::{console, editor::open_regular, sets};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read},
    os::unix::fs::MetadataExt,
    path::Path,
};

const INVALID: &str = "invalid or damaged source version";
const WRITE: &str = "cannot store source version";
const HEADER: usize = 512;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta {
    format: u8,
    source: String,
    target: String,
    sha256: String,
    matched: bool,
    count: usize,
    bytes: usize,
}

fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn kind(source: &str, target: &str) -> Result<&'static str, &'static str> {
    if (1..=64).contains(&source.len())
        && source.as_bytes()[0].is_ascii_alphanumeric()
        && source
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        match target {
            "hosts" => return Ok("hosts"),
            "deny_ips" | "local_ips" | "remote_ips" => return Ok("ip_set"),
            "local" | "remote" | "gray" | "fallback" => return Ok("domain_set"),
            _ if crate::policy::ordered_reply(target).is_some() => return Ok("domain_set"),
            _ if target
                .strip_prefix("group:")
                .is_some_and(crate::policy::group_name) =>
            {
                return Ok("domain_set")
            }
            _ => (),
        }
    }
    Err("invalid source ID or target")
}

fn read(dir: &Path, version: &str, full: bool) -> Result<Value, &'static str> {
    if !hex(version) {
        return Err(INVALID);
    }
    let f = open_regular(&dir.join(format!("source-{version}.kbox"))).map_err(|_| INVALID)?;
    let info = f.metadata().map_err(|_| INVALID)?;
    // SAFETY: geteuid has no preconditions.
    if info.mode() & 0o077 != 0 || info.uid() != unsafe { libc::geteuid() } {
        return Err(INVALID);
    }
    let mut reader = BufReader::new(f);
    let mut header = Vec::new();
    reader
        .by_ref()
        .take(HEADER as u64)
        .read_until(b'\n', &mut header)
        .map_err(|_| INVALID)?;
    if header.last() != Some(&b'\n') || digest(&header) != version {
        return Err(INVALID);
    }
    let m: Meta = serde_json::from_slice(&header).map_err(|_| INVALID)?;
    let ty = kind(&m.source, &m.target)?;
    if m.format != 1
        || !hex(&m.sha256)
        || !(1..=sets::MAX).contains(&m.bytes)
        || m.count == 0
        || m.count > m.bytes
        || info.len() != (header.len() + m.bytes) as u64
    {
        return Err(INVALID);
    }
    let mut out = json!(m);
    out["version"] = json!(version);
    out["saved_at"] = json!(info.mtime());
    if full {
        let mut raw = Vec::new();
        reader
            .take((m.bytes + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|_| INVALID)?;
        if raw.len() != m.bytes {
            return Err(INVALID);
        }
        let mut parsed = sets::parse(ty, &raw, &m.sha256).map_err(|_| INVALID)?;
        if parsed["entries"].as_array().map(Vec::len) != Some(m.count) {
            return Err(INVALID);
        }
        out["entries"] = parsed["entries"].take();
    }
    Ok(out)
}

pub fn list(dir: &Path) -> Result<Value, String> {
    console::check_workspace(dir)?;
    let mut rows = Vec::new();
    let mut invalid = 0;
    for item in fs::read_dir(dir).map_err(|_| INVALID)? {
        let name = item.map_err(|_| INVALID)?.file_name();
        let Some(version) = name
            .to_str()
            .and_then(|n| n.strip_prefix("source-")?.strip_suffix(".kbox"))
        else {
            continue;
        };
        match read(dir, version, false) {
            Ok(row) => rows.push(row),
            Err(_) => invalid += 1,
        }
    }
    rows.sort_by(|a, b| {
        b["saved_at"]
            .as_i64()
            .cmp(&a["saved_at"].as_i64())
            .then(a["version"].as_str().cmp(&b["version"].as_str()))
    });
    Ok(json!({"versions":rows,"invalid":invalid}))
}

pub fn show(dir: &Path, version: &str) -> Result<Value, String> {
    console::check_workspace(dir)?;
    read(dir, version, true).map_err(String::from)
}

pub fn add(
    dir: &Path,
    source: &str,
    target: &str,
    raw: &[u8],
    expected: &str,
) -> Result<Value, String> {
    console::check_workspace(dir)?;
    let parsed = sets::parse(kind(source, target)?, raw, expected)?;
    let meta = Meta {
        format: 1,
        source: source.into(),
        target: target.into(),
        sha256: digest(raw),
        matched: !expected.is_empty(),
        count: parsed["entries"].as_array().unwrap().len(),
        bytes: raw.len(),
    };
    let mut payload = serde_json::to_vec(&meta).map_err(|_| WRITE)?;
    payload.push(b'\n');
    if payload.len() > HEADER {
        return Err(WRITE.into());
    }
    let version = digest(&payload);
    payload.extend_from_slice(raw);
    let dest = dir.join(format!("source-{version}.kbox"));
    let stage = dir.join(format!(
        ".source-{}.tmp",
        console::random().map_err(|_| WRITE)?
    ));
    console::private_file(&stage, &payload).map_err(|_| WRITE)?;
    // Publish without replacing an existing file, even with concurrent imports.
    let result = fs::hard_link(&stage, &dest);
    fs::remove_file(stage).map_err(|_| WRITE)?;
    if let Err(e) = result {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(WRITE.into());
        }
    }
    let mut info = read(dir, &version, true)?;
    info.as_object_mut().unwrap().remove("entries");
    Ok(info)
}

// Locate a complete ordered block. Count overlapping occurrences in linear
// time so repeated entries in a large imported list cannot mask ambiguity.
pub struct Block {
    target: String,
    entries: Vec<Value>,
}

impl Block {
    pub fn from_version(version: &Value) -> Self {
        let target = version["target"].as_str().unwrap();
        let entries = version["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| {
                if target == "hosts" || target.ends_with("_ips") {
                    v.clone()
                } else {
                    json!(format!("{} {}", target, v.as_str().unwrap()))
                }
            })
            .collect();
        Self {
            target: target.into(),
            entries,
        }
    }

    fn lines<'a>(&self, policy: &'a Value) -> &'a [Value] {
        let field = if self.target == "hosts" {
            &policy["records"]["hosts"]
        } else if self.target.ends_with("_ips") {
            &policy["resolution"][&self.target]
        } else {
            &policy["ordered_rules"]
        };
        field.as_array().map_or(&[], Vec::as_slice)
    }

    pub fn locate(&self, policy: &Value) -> Value {
        let needle = &self.entries;
        let mut prefix = vec![0; needle.len()];
        let advance = |mut i: usize, v: &Value, prefix: &[usize]| {
            while i > 0 && needle[i] != *v {
                i = prefix[i - 1]
            }
            i + usize::from(needle[i] == *v)
        };
        for i in 1..needle.len() {
            prefix[i] = advance(prefix[i - 1], &needle[i], &prefix);
        }
        let (mut n, mut pos, mut i) = (0usize, 0usize, 0usize);
        for (j, v) in self.lines(policy).iter().enumerate() {
            i = advance(i, v, &prefix);
            if i == needle.len() {
                n += 1;
                pos = j + 2 - i;
                i = prefix[i - 1];
            }
        }
        json!({"matches":n,"position":(n==1).then_some(pos)})
    }

    pub fn replacement(&self, policy: &Value, new: Block) -> Result<Value, &'static str> {
        let pos = self.locate(policy)["position"]
            .as_u64()
            .ok_or("source block absent or ambiguous")? as usize
            - 1;
        let mut lines = self.lines(policy).to_vec();
        lines.splice(pos..pos + self.entries.len(), new.entries);
        Ok(if self.target == "hosts" {
            json!({"records":{"hosts":lines}})
        } else if self.target.ends_with("_ips") {
            json!({"resolution":{(self.target.clone()):lines}})
        } else {
            json!({"ordered_rules":lines})
        })
    }
}
