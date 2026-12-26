//! Verify a prepared directory offline. Do not trust paths from the manifest.
use crate::{
    editor::{open_regular, LIMIT},
    Policy,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path};

const INVALID: &str = "invalid change manifest or directory";
const MISMATCH: &str = "change files differ from manifest or policy";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    revision: u64,
    candidate: Pair,
    rollback: Pair,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    policy_sha256: String,
    config_sha256: String,
}

fn directory(path: &Path) -> Result<(), &'static str> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        Ok(())
    } else {
        Err(INVALID)
    }
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    open_regular(path)
        .map_err(|_| INVALID)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| INVALID)?;
    if bytes.len() > limit {
        return Err(MISMATCH);
    }
    Ok(bytes)
}

pub fn verify(
    folder: &Path,
    expected: Option<&[u8]>,
    query: Option<(&str, &str)>,
) -> Result<Value, &'static str> {
    directory(folder)?;
    let manifest = read(&folder.join("manifest.json"), 4096)?;
    if expected.is_some_and(|bytes| bytes != manifest) {
        return Err(MISMATCH);
    }
    let m: Manifest = serde_json::from_slice(&manifest).map_err(|_| INVALID)?;
    if m.format != 1 || m.revision == 0 || m.rollback.config_sha256 == m.candidate.config_sha256 {
        return Err(INVALID);
    }
    let mut report = json!({"mode":"offline","revision":m.revision,"verified":true});
    for (role, pair) in [("rollback", m.rollback), ("candidate", m.candidate)] {
        let dir = folder.join(role);
        directory(&dir)?;
        let raw = read(&dir.join("policy.json"), LIMIT)?;
        if format!("{:x}", Sha256::digest(&raw)) != pair.policy_sha256 {
            return Err(MISMATCH);
        }
        let policy: Policy = serde_json::from_slice(&raw).map_err(|_| MISMATCH)?;
        let compiled = crate::compile_model(&policy).map_err(|_| MISMATCH)?;
        if format!("{:x}", Sha256::digest(&compiled)) != pair.config_sha256
            || read(&dir.join("mosdns.json"), compiled.len())? != compiled
        {
            return Err(MISMATCH);
        }
        report[role] =
            json!({"config_sha256":pair.config_sha256,"policy_sha256":pair.policy_sha256});
        if let Some((name, kind)) = query {
            report[role]["prediction"] = crate::explain::predict(&policy, name, kind)?;
        }
    }
    Ok(report)
}
