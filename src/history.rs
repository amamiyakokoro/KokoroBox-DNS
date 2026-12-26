//! Recover only verified policy/config pairs from the current private workspace.
use super::{conflicts, diff, open_regular, shape, summary, Editor, Unique, LIMIT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path};

const BAD: &str = "invalid or mismatched saved draft";
const STALE: &str = "draft changed, compare again";

fn valid(name: &str) -> bool {
    // Native random hex and Python tempfile.mkdtemp names respectively.
    name.strip_prefix("draft-").is_some_and(|s| match s.len() {
        16 => s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        8 => s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
        _ => false,
    })
}

pub fn list(dir: &Path) -> Result<Value, String> {
    crate::console::check_workspace(dir)?;
    let mut drafts = vec![];
    for entry in fs::read_dir(dir).map_err(|_| BAD)? {
        let entry = entry.map_err(|_| BAD)?;
        let name = entry.file_name();
        let Some(id) = name.to_str().filter(|n| valid(n)) else {
            continue;
        };
        let folder = entry.path();
        if crate::console::check_workspace(&folder).is_err() {
            continue;
        }
        if let Ok(m) = folder.symlink_metadata() {
            drafts.push((m.mtime(), id.to_owned()));
        }
    }
    drafts.sort_unstable();
    let items: Vec<_> = drafts
        .into_iter()
        .rev()
        .map(|(ts, id)| json!({"id":id,"saved_at":ts}))
        .collect();
    Ok(json!({"drafts":items}))
}

fn read(path: &Path, max: usize) -> Option<Vec<u8>> {
    let f = open_regular(path).ok()?;
    let m = f.metadata().ok()?;
    // SAFETY: geteuid has no preconditions.
    if m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    let mut bytes = vec![];
    f.take(max as u64 + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() <= max).then_some(bytes)
}

struct Draft {
    policy: Value,
    raw: Vec<u8>,
    config: Vec<u8>,
}

impl Draft {
    fn load(dir: &Path, id: &str) -> Option<Self> {
        if !valid(id) {
            return None;
        }
        crate::console::check_workspace(dir).ok()?;
        let folder = dir.join(id);
        crate::console::check_workspace(&folder).ok()?;
        let raw = read(&folder.join("policy.json"), LIMIT)?;
        let Unique(policy) = serde_json::from_slice(&raw).ok()?;
        shape(&policy).ok()?;
        let config = crate::compile_model(&serde_json::from_slice(&raw).ok()?).ok()?;
        if read(&folder.join("mosdns.json"), config.len())? != config {
            return None;
        }
        Some(Self {
            policy,
            config,
            raw,
        })
    }
    fn info(&self, id: &str) -> Value {
        json!({"id":id,"policy_sha256":format!("{:x}",Sha256::digest(&self.raw)),
               "config_sha256":format!("{:x}",Sha256::digest(&self.config))})
    }
}

pub fn check(dir: &Path, id: &str) -> Result<Value, String> {
    Ok(Draft::load(dir, id).ok_or(BAD)?.info(id))
}

impl Editor {
    pub(super) fn history(&mut self, req: Value, restore: bool) -> Result<Value, &'static str> {
        let id = req["id"].as_str().ok_or(BAD)?;
        if !restore {
            self.review = None;
            if req != json!({"id":id}) {
                return Err(BAD);
            }
        } else if self.review.as_ref() != Some(&req) || req["revision"] != self.revision {
            return Err(STALE);
        }
        let draft = Draft::load(&self.dir, id).ok_or(BAD)?;
        if conflicts(&draft.policy, self.web)
            || ["cert", "key"]
                .iter()
                .any(|k| self.policy["client_tls"][k] != draft.policy["client_tls"][k])
        {
            return Err("saved draft conflicts with web port or TLS files");
        }
        let mut report = draft.info(id);
        report["revision"] = json!(self.revision);
        let confirm =
            json!({"id":id,"revision":self.revision,"policy_sha256":report["policy_sha256"]});
        report["diff"] = diff(&self.policy, &draft.policy, true);
        if restore {
            if req != confirm {
                return Err(STALE);
            }
            let folder = self
                .save(&draft.raw, &draft.config)
                .map_err(|_| "cannot restore draft")?;
            self.saved = summary(&draft.policy, &draft.config);
            self.policy = draft.policy;
            self.revision += 1;
            self.review = None;
            report["revision"] = json!(self.revision);
            report["folder"] = json!(folder);
        } else {
            self.review = Some(confirm);
        }
        Ok(report)
    }
}
