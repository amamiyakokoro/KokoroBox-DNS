//! Versioned, offline policy edits. The active pair and TLS paths are never writable.
use crate::{
    console::{private_file, random},
    Language, Policy, RemotePath,
};
use serde::{
    de::{Error, MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

#[path = "history.rs"]
pub(crate) mod history;

pub const LOG_UNAVAILABLE: &str = "log input unavailable";
pub const LIMIT: usize = 4 * 1024 * 1024;
const INVALID: &str = "策略欄位或格式不正確";
const GROUPS: [&str; 5] = ["records", "resolution", "filter", "local", "remote"];
const TLS_PORTS: [&str; 3] = ["dot_port", "doh_port", "doq_port"];
const SECONDARY: [&str; 2] = ["local_secondary", "remote_secondary"];
const FIELDS: [&str; 15] = [
    "upstream_groups",
    "local_secondary",
    "remote_secondary",
    "ordered_rules",
    "filter",
    "records",
    "resolution",
    "local",
    "remote",
    "listen_port",
    "remote_path",
    "default",
    "local_domains",
    "remote_domains",
    "query_log",
];

// Reject duplicate JSON keys at any depth before merging a partial update.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ReadValue;
        impl<'de> Visitor<'de> for ReadValue {
            type Value = Unique;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("JSON")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut input: M) -> Result<Unique, M::Error> {
                let mut obj = serde_json::Map::new();
                while let Some((key, Unique(val))) = input.next_entry::<String, Unique>()? {
                    if obj.insert(key, val).is_some() {
                        return Err(M::Error::custom("duplicate key"));
                    }
                }
                Ok(Unique(Value::Object(obj)))
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Unique, S::Error> {
                let mut list = Vec::new();
                while let Some(Unique(v)) = seq.next_element()? {
                    list.push(v);
                }
                Ok(Unique(Value::Array(list)))
            }
            fn visit_str<E>(self, v: &str) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E>(self, v: bool) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
        }
        d.deserialize_any(ReadValue)
    }
}

fn shape(data: &Value) -> Result<(), String> {
    if !data.is_object()
        || !(data["client_tls"].is_null() || data["client_tls"].is_object())
        || GROUPS.iter().any(|&k| {
            data.get(k)
                .is_some_and(|v| !v.is_object() && !(k == "filter" && v.is_null()))
        })
        || SECONDARY
            .iter()
            .any(|k| !data[k].is_null() && !data[k].is_object())
        || data.get("upstream_groups").is_some_and(|v| {
            v.as_array().is_none_or(|groups| {
                groups.iter().any(|g| {
                    !g.is_object()
                        || !g["path"].is_string()
                        || g["upstreams"].as_array().is_none_or(|u| {
                            u.iter()
                                .any(|s| !s.is_object() || !s["transport"].is_string())
                        })
                })
            })
        })
        || !data["default"].is_string()
        || !(data["remote_path"] == "direct"
            || data["remote_path"]["socks5"].is_string()
            || data["remote_path"]["lan_socks5"].is_string())
    {
        return Err(INVALID.into());
    }
    Ok(())
}
fn view(policy: &Value) -> Value {
    let mut out = json!({});
    for field in FIELDS {
        if let Some(value) = policy.get(field) {
            out[field] = value.clone();
        }
    }
    // Never project the client's certificate or key paths.
    if policy["client_tls"].is_object() {
        for port in TLS_PORTS {
            if !policy["client_tls"][port].is_null() {
                out["client_tls"][port] = policy["client_tls"][port].clone();
            }
        }
    }
    out
}
fn normalized(policy: &Value, network: bool) -> Value {
    let mut v = view(policy);
    if !network {
        for field in [
            "client_tls",
            "local",
            "remote",
            "listen_port",
            "local_secondary",
            "remote_secondary",
        ] {
            v.as_object_mut().unwrap().remove(field);
        }
    }
    for field in SECONDARY {
        if v[field].is_null() {
            v.as_object_mut().unwrap().remove(field);
        }
    }
    for key in ["ordered_rules", "upstream_groups"] {
        if v[key] == json!([]) {
            v.as_object_mut().unwrap().remove(key);
        }
    }
    let defaults = json!({"query_log":false,"filter":{"enabled":false,"response":"nxdomain","rules":[]},
        "records":{"hosts":[],"ptr":[],"ptr_from_hosts":false,"redirects":[],"private_domains":[]},
        "resolution":{"cache_entries":0,"ddns_domains":[],"ddns_ttl":null,"deny_ips":[],"gray_domains":[],"local_ips":[],"remote_ips":[]}});
    for (field, default) in defaults.as_object().unwrap() {
        if v[field].is_null() {
            v[field] = default.clone();
        } else if let Some(map) = default.as_object() {
            for (k, value) in map {
                if v[field].get(k).is_none() {
                    v[field][k] = value.clone();
                }
            }
        }
    }
    for field in [
        "ddns_limits",
        "cache_ttl_limits",
        "response_ttl_limits",
        "cache_bypass_domains",
        "cache_bypass_types",
        "cache_bypass_rules",
        "suppress_aaaa_domains",
        "aaaa_exceptions",
    ] {
        if v["resolution"][field] == json!([]) {
            v["resolution"].as_object_mut().unwrap().remove(field);
        }
    }
    for field in ["response_ttl_max", "cache_ttl_max"] {
        if v["resolution"][field].is_null() {
            v["resolution"].as_object_mut().unwrap().remove(field);
        }
    }
    if v["resolution"]["suppress_upstream_aaaa"] == false {
        v["resolution"]
            .as_object_mut()
            .unwrap()
            .remove("suppress_upstream_aaaa");
    }
    for field in ["ptr_nxdomain", "wildcard_hosts", "local_rr"] {
        if v["records"][field] == json!([]) {
            v["records"].as_object_mut().unwrap().remove(field);
        }
    }
    for flag in ["ptr_from_hosts", "ptr_from_local_rr", "disable_hosts"] {
        if v["records"][flag] == false {
            v["records"].as_object_mut().unwrap().remove(flag);
        }
    }
    if v["filter"]["cname_domains"] == json!([]) {
        v["filter"].as_object_mut().unwrap().remove("cname_domains");
    }
    if let Some(lines) = v["filter"]["rules"].as_array_mut() {
        lines.retain(|l| l.as_str().is_some_and(|s| !s.trim().is_empty()));
    }
    v
}
fn diff(old: &Value, new: &Value, network: bool) -> Value {
    let (a, b) = (normalized(old, network), normalized(new, network));
    let mut changes = Vec::new();
    let mut compare = |field: String, x: &Value, y: &Value| {
        if x == y {
            return;
        }
        let mut change = json!({"field":field});
        if let (Some(before), Some(after)) = (x.as_array(), y.as_array()) {
            let mut delta = BTreeMap::<String, i64>::new();
            for v in before {
                *delta.entry(v.to_string()).or_default() -= 1;
            }
            for v in after {
                *delta.entry(v.to_string()).or_default() += 1;
            }
            change["added"] = json!(delta.values().map(|n| (*n).max(0)).sum::<i64>());
            change["removed"] = json!(delta.values().map(|n| (-n).max(0)).sum::<i64>());
        }
        changes.push(change);
    };
    let fields = a
        .as_object()
        .unwrap()
        .keys()
        .chain(b.as_object().unwrap().keys())
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    for k in fields {
        if k == "client_tls" {
            for port in TLS_PORTS {
                compare(format!("client_tls.{port}"), &a[k][port], &b[k][port]);
            }
        } else if GROUPS.contains(&k) {
            let fields: &[&str] = match k {
                "filter" => &["enabled", "rules", "response", "cname_domains"],
                "records" => &[
                    "hosts",
                    "wildcard_hosts",
                    "local_rr",
                    "disable_hosts",
                    "ptr",
                    "ptr_from_hosts",
                    "ptr_from_local_rr",
                    "ptr_nxdomain",
                    "redirects",
                    "private_domains",
                ],
                "resolution" => &[
                    "suppress_upstream_aaaa",
                    "suppress_aaaa_domains",
                    "aaaa_exceptions",
                    "cache_entries",
                    "local_cache_entries",
                    "remote_cache_entries",
                    "gray_cache_entries",
                    "fallback_cache_entries",
                    "cache_bypass_domains",
                    "cache_bypass_types",
                    "cache_bypass_rules",
                    "cache_log",
                    "upstream_log",
                    "response_ttl_max",
                    "cache_ttl_max",
                    "ddns_ttl",
                    "ddns_domains",
                    "ddns_limits",
                    "cache_ttl_limits",
                    "response_ttl_limits",
                    "deny_ips",
                    "gray_domains",
                    "local_ips",
                    "remote_ips",
                    "fallback_threshold_ms",
                    "fallback_always_standby",
                    "fallback_require_all",
                ],
                _ => &[
                    "dial_ip",
                    "doh_path",
                    "enable_pipeline",
                    "idle_timeout",
                    "port",
                    "server_name",
                    "transport",
                ],
            };
            for &sub in fields {
                if matches!(
                    sub,
                    "local_rr"
                        | "ddns_limits"
                        | "cache_ttl_limits"
                        | "response_ttl_limits"
                        | "cache_bypass_domains"
                        | "cache_bypass_types"
                        | "cache_bypass_rules"
                        | "cname_domains"
                        | "suppress_aaaa_domains"
                        | "aaaa_exceptions"
                ) {
                    let empty = json!([]);
                    compare(
                        format!("{k}.{sub}"),
                        a[k].get(sub).unwrap_or(&empty),
                        b[k].get(sub).unwrap_or(&empty),
                    );
                } else {
                    compare(format!("{k}.{sub}"), &a[k][sub], &b[k][sub]);
                }
            }
        } else if matches!(k, "ordered_rules" | "upstream_groups") {
            let empty = json!([]);
            compare(
                k.to_string(),
                a.get(k).unwrap_or(&empty),
                b.get(k).unwrap_or(&empty),
            );
        } else {
            compare(k.to_string(), &a[k], &b[k]);
        }
    }
    let hash = |v: &Value| format!("{:x}", Sha256::digest(v.to_string().as_bytes()));
    json!({"changes":changes,"before_sha256":hash(&a),"after_sha256":hash(&b)})
}

fn summary(policy: &Value, compiled: &[u8]) -> Value {
    let tls = &policy["client_tls"];
    json!({"config_sha256":format!("{:x}",Sha256::digest(compiled)),
        "listen_port":policy["listen_port"],"default":policy["default"],
        "dot_port":tls["dot_port"],"doh_port":tls["doh_port"],"doq_port":tls["doq_port"],
        "groups":policy["upstream_groups"].as_array().map_or(0,Vec::len),
        "ordered_rules":policy["ordered_rules"].as_array().map_or(0,Vec::len),
        "proxy":policy["remote_path"].is_object()})
}

struct Running {
    // Preserve the effective input including overrides, omitted fields and TLS paths.
    policy: Value,
    summary: Value,
    started: std::time::Instant,
    skip_save: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

pub struct Editor {
    runtime: Option<Running>,
    saved: Value,
    policy: Value,
    revision: u64,
    review: Option<Value>,
    dir: PathBuf,
    log: Option<PathBuf>,
    web: u16,
    active: u16,
}
fn conflicts(v: &Value, port: u16) -> bool {
    let same = |n: &Value| n.as_u64() == Some(port as u64);
    same(&v["listen_port"])
        || ["dot_port", "doh_port"]
            .iter()
            .any(|k| same(&v["client_tls"][k]))
        || v["remote_path"]["socks5"] == format!("127.0.0.1:{port}")
        || v["upstream_groups"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|g| g["upstreams"].as_array().into_iter().flatten())
            .any(|s| s["dial_ip"] == "127.0.0.1" && same(&s["port"]))
        || ["local", "remote", "local_secondary", "remote_secondary"]
            .iter()
            .any(|k| v[k]["dial_ip"] == "127.0.0.1" && same(&v[k]["port"]))
}

fn explain_request(policy: &Policy, req: &Value, lang: Language) -> Result<Value, String> {
    let name = req["name"].as_str().ok_or(INVALID)?;
    let kind = req["qtype"].as_str().ok_or(INVALID)?;
    if let Some(input) = req.get("cname_targets") {
        return crate::explain::predict_cnames(policy, name, kind, input.as_str().ok_or(INVALID)?)
            .map_err(|e| lang.message(e));
    }
    if let Some(input) = req.get("outcomes") {
        return crate::explain::outcomes::predict(
            policy,
            name,
            kind,
            input.as_str().ok_or(INVALID)?,
        )
        .map_err(|e| lang.message(e));
    }
    let sample = req
        .get("answer_ips")
        .map(|v| v.as_str().ok_or(INVALID))
        .transpose()?;
    crate::explain::predict_sample(policy, name, kind, sample).map_err(|e| lang.message(e))
}

impl Editor {
    pub fn open(
        path: &str,
        via: Option<RemotePath>,
        dir: PathBuf,
        log: Option<PathBuf>,
        web: u16,
        config: Option<&str>,
    ) -> Result<(Self, Vec<u8>), String> {
        // Validate and edit one snapshot. Never follow a link or wait on a FIFO.
        let mut bytes = Vec::new();
        open_regular(Path::new(path))?
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() > LIMIT {
            return Err("policy too large".into());
        }
        let Unique(mut policy) = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
        if !policy.is_object() {
            return Err(INVALID.into());
        }
        if let Some(route) = via {
            policy["remote_path"] = match route {
                RemotePath::Direct => json!("direct"),
                RemotePath::Socks5(addr) => json!({"socks5":addr}),
                RemotePath::LanSocks5(addr) => json!({"lan_socks5":addr}),
            };
        }
        shape(&policy)?;
        let model: Policy = serde_json::from_value(policy.clone()).map_err(|_| INVALID)?;
        let expected = crate::compile_model(&model)?;
        if let Some(config) = config {
            crate::verify_output(config, &expected)?;
        }
        if conflicts(&policy, web) {
            return Err("web port conflicts with DNS, proxy or upstream".into());
        }
        if let Some(p) = &log {
            open_regular(p)?;
        }
        let active = policy["listen_port"].as_u64().ok_or(INVALID)? as u16;
        let saved = summary(&policy, &expected);
        Ok((
            Self {
                runtime: config.map(|_| Running {
                    policy: policy.clone(),
                    summary: saved.clone(),
                    started: std::time::Instant::now(),
                    skip_save: None,
                }),
                saved,
                policy,
                revision: 0,
                review: None,
                dir,
                log,
                web,
                active,
            },
            expected,
        ))
    }
    pub fn managed_port(&self) -> Option<u16> {
        self.runtime.as_ref().map(|_| self.active)
    }

    pub fn started(
        &mut self,
        pid: u32,
        persistence: Option<(
            &crate::persistence::Report,
            std::sync::Arc<std::sync::atomic::AtomicBool>,
        )>,
    ) {
        if let Some(r) = &mut self.runtime {
            r.started = std::time::Instant::now();
            r.summary["pid"] = json!(pid);
            r.summary["cache_persistence"] = json!(persistence.is_some());
            if let Some((report, skip)) = persistence {
                r.summary["snapshot_loaded"] = json!(report.valid());
                r.summary["snapshot"] = json!(report);
                r.skip_save = Some(skip);
            }
        }
    }

    pub fn api(&mut self, action: &str, raw: &[u8], lang: Language) -> Result<Value, String> {
        let Unique(req) = serde_json::from_slice(raw).map_err(|_| "invalid JSON")?;
        if action == "/api/drafts" && req == json!({}) {
            return history::list(&self.dir).map_err(|e| lang.message(&e));
        }
        if matches!(action, "/api/draft-plan" | "/api/draft-restore") {
            return self
                .history(req, action == "/api/draft-restore")
                .map_err(|e| lang.message(e));
        }
        if matches!(action, "/api/plan" | "/api/prepare") {
            let running = self.runtime.as_ref().ok_or("run required")?;
            let write = action == "/api/prepare";
            if write && req != json!({"revision":self.revision}) {
                return Err("版本已變更，請重新載入".into());
            }
            if !write && req != json!({}) {
                return Err(INVALID.into());
            }
            let mut plan = json!({
                "revision":self.revision,
                "pending":running.summary["config_sha256"]!=self.saved["config_sha256"],
                "active_sha256":running.summary["config_sha256"],
                "saved_sha256":self.saved["config_sha256"],
                "diff":diff(&running.policy,&self.policy,true)
            });
            if write {
                if plan["pending"] != true {
                    return Err("no pending config".into());
                }
                plan["folder"] = json!(self
                    .prepare(&running.policy, &plan)
                    .map_err(|_| "cannot prepare pair")?);
            }
            return Ok(plan);
        }
        if action == "/api/cache-next" {
            let skip = self
                .runtime
                .as_ref()
                .and_then(|r| r.skip_save.as_ref())
                .ok_or("cache persistence required")?;
            let cold = if req == json!({"mode":"cold"}) {
                true
            } else if req == json!({"mode":"save"}) {
                false
            } else {
                return Err(INVALID.into());
            };
            skip.store(cold, std::sync::atomic::Ordering::SeqCst);
            return Ok(json!({"cache_next":req["mode"]}));
        }
        if action == "/api/route-check-active" && req.as_object().is_some_and(|obj| obj.len() == 1)
        {
            let running = self.runtime.as_ref().ok_or("run required")?;
            return crate::explain::checks::check(
                &serde_json::from_value(running.policy.clone()).map_err(|_| INVALID)?,
                req["cases"].as_str().ok_or(INVALID)?,
            )
            .map_err(|e| lang.message(&e));
        }
        if req.get("answer_ips").is_some() && req.get("outcomes").is_some() {
            return Err(lang.message(crate::explain::outcomes::CONFLICT));
        }
        let samples = ["answer_ips", "outcomes", "cname_targets"]
            .iter()
            .filter(|k| req.get(**k).is_some())
            .count();
        if samples > 1 {
            return Err(lang.message(crate::explain::SAMPLE_CONFLICT));
        }
        let query_fields = 2 + samples;
        if action == "/api/explain-active"
            && req.as_object().is_some_and(|obj| obj.len() == query_fields)
        {
            let running = self.runtime.as_ref().ok_or("run required")?;
            let policy = serde_json::from_value(running.policy.clone()).map_err(|_| INVALID)?;
            return explain_request(&policy, &req, lang);
        }
        if req == json!({}) {
            if action == "/api/status" {
                let Some(r) = &self.runtime else {
                    return Ok(json!({"mode":"editor"}));
                };
                let mut active = r.summary.clone();
                if let Some(skip) = &r.skip_save {
                    active["cache_next"] =
                        json!(if skip.load(std::sync::atomic::Ordering::SeqCst) {
                            "cold"
                        } else {
                            "save"
                        });
                }
                active["uptime_seconds"] = json!(r.started.elapsed().as_secs());
                return Ok(
                    json!({"mode":"run","active":active,"saved":self.saved,"revision":self.revision,
                    "pending":active["config_sha256"]!=self.saved["config_sha256"]}),
                );
            }
            if action == "/api/state" {
                return Ok(
                    json!({"settings":view(&self.policy),"revision":self.revision,
                    "logs":self.log.is_some(),"port":self.active,
                    "servers":[self.policy["local"]["server_name"],self.policy["remote"]["server_name"]]}),
                );
            }
            if action == "/api/metrics" {
                let summary = logs(self.log.as_deref().ok_or("未指定日誌檔案")?)
                    .map_err(|_| LOG_UNAVAILABLE.to_string())?;
                return Ok(
                    json!({"total":summary["total"],"failed":summary["failed"],"blocked":summary["blocked"],"cache":summary["cache"],"upstreams":summary["upstreams"]}),
                );
            }
            if action == "/api/logs" {
                return logs(self.log.as_deref().ok_or("未指定日誌檔案")?)
                    .map_err(|_| LOG_UNAVAILABLE.to_string());
            }
        }
        match action {
            "/api/source-status" if req.as_object().map(|o| o.len()) == Some(1) => {
                let mut version =
                    crate::sources::show(&self.dir, req["version"].as_str().ok_or(INVALID)?)
                        .map_err(|e| lang.message(&e))?;
                let block = crate::sources::Block::from_version(&version);
                version.as_object_mut().unwrap().remove("entries");
                version["revision"] = json!(self.revision);
                version["saved"] = block.locate(&self.policy);
                version["active"] = self
                    .runtime
                    .as_ref()
                    .map_or(Value::Null, |r| block.locate(&r.policy));
                return Ok(version);
            }
            "/api/source-plan" | "/api/source-restore" => {
                return self.swap_source(req, action == "/api/source-restore", lang)
            }
            "/api/sources" if req == json!({}) => {
                return crate::sources::list(&self.dir).map_err(|e| lang.message(&e))
            }
            "/api/source-show" if req.as_object().map(|o| o.len()) == Some(1) => {
                return crate::sources::show(&self.dir, req["version"].as_str().ok_or(INVALID)?)
                    .map_err(|e| lang.message(&e))
            }
            "/api/source-add" if req.as_object().map(|o| o.len()) == Some(4) => {
                return crate::sources::add(
                    &self.dir,
                    req["source"].as_str().ok_or(INVALID)?,
                    req["target"].as_str().ok_or(INVALID)?,
                    req["text"].as_str().ok_or(INVALID)?.as_bytes(),
                    req["sha256"].as_str().ok_or(INVALID)?,
                )
                .map_err(|e| lang.message(&e))
            }
            _ => (),
        }
        if action == "/api/import-set" && req.as_object().is_some_and(|m| m.len() == 3) {
            return crate::sets::parse(
                req["kind"].as_str().ok_or(INVALID)?,
                req["text"].as_str().ok_or(INVALID)?.as_bytes(),
                req["sha256"].as_str().ok_or(INVALID)?,
            )
            .map_err(|e| lang.message(&e));
        }
        let fields = match action {
            "/api/preview" | "/api/save" => 2,
            "/api/route-check" => 3,
            "/api/explain" => 2 + query_fields,
            _ => return Err(INVALID.into()),
        };
        if req.as_object().map(|m| m.len()) != Some(fields) {
            return Err(INVALID.into());
        }
        if req["revision"].as_u64() != Some(self.revision) {
            return Err("版本已變更，請重新載入".into());
        }
        let mut next = self.policy.clone();
        for (key, v) in req["settings"].as_object().ok_or(INVALID)? {
            if key == "client_tls" {
                let current = next["client_tls"].as_object_mut().ok_or(INVALID)?;
                for (field, value) in v.as_object().ok_or(INVALID)? {
                    if !TLS_PORTS.contains(&field.as_str()) {
                        return Err(INVALID.into());
                    }
                    if value.is_null() {
                        current.remove(field);
                    } else {
                        current.insert(field.clone(), value.clone());
                    }
                }
                continue;
            }
            if !FIELDS.contains(&key.as_str()) {
                return Err(INVALID.into());
            }
            if GROUPS.contains(&key.as_str()) && key != "filter" {
                for (field, value) in v.as_object().ok_or(INVALID)? {
                    if value.is_null()
                        && ((key == "resolution"
                            && matches!(
                                field.as_str(),
                                "ddns_ttl"
                                    | "response_ttl_max"
                                    | "cache_ttl_max"
                                    | "cache_entries"
                                    | "local_cache_entries"
                                    | "remote_cache_entries"
                                    | "gray_cache_entries"
                                    | "fallback_cache_entries"
                                    | "suppress_upstream_aaaa"
                                    | "cache_log"
                                    | "upstream_log"
                                    | "fallback_threshold_ms"
                                    | "fallback_always_standby"
                                    | "fallback_require_all"
                            ))
                            || (matches!(key.as_str(), "local" | "remote")
                                && matches!(
                                    field.as_str(),
                                    "doh_path" | "enable_pipeline" | "idle_timeout"
                                )))
                    {
                        if let Some(m) = next[key].as_object_mut() {
                            m.remove(field);
                        }
                    } else {
                        next[key][field] = value.clone();
                    }
                }
            } else {
                next[key] = v.clone();
                // Older editors replace the filter section without this field.
                // An explicit [] clears it, omission preserves it.
                if key == "filter" && v.is_object() && v.get("cname_domains").is_none() {
                    if let Some(existing) = self.policy["filter"].get("cname_domains") {
                        next[key]["cname_domains"] = existing.clone();
                    }
                }
            }
        }
        shape(&next)?;
        if conflicts(&next, self.web) {
            return Err("管理埠與策略衝突".into());
        }
        let bytes = next.to_string();
        if bytes.len() > LIMIT {
            return Err("policy too large".into());
        }
        let model: Policy = serde_json::from_str(&bytes).map_err(|_| INVALID)?;
        if action == "/api/route-check" {
            return crate::explain::checks::check(&model, req["cases"].as_str().ok_or(INVALID)?)
                .map_err(|e| lang.message(&e));
        }
        if action == "/api/explain" {
            return explain_request(&model, &req, lang);
        }
        let config = model.compile().map_err(|e| {
            if e.starts_with("overlapping suffixes:") {
                "網域後綴重疊，請檢查分流與私有網域".to_string()
            } else {
                lang.message(&e)
            }
        })?;
        if let Some(tls) = model.client_tls {
            tls.check_files().map_err(|_| INVALID)?;
        }
        let mut counts = json!({});
        for p in config["plugins"].as_array().ok_or(INVALID)? {
            if let Some(tag) = p["tag"].as_str().filter(|_| p["type"] == "domain_set") {
                counts[tag] = json!(p["args"]["exps"].as_array().map_or(0, Vec::len));
            }
        }
        let network = [
            "client_tls",
            "local",
            "remote",
            "listen_port",
            "local_secondary",
            "remote_secondary",
        ]
        .iter()
        .any(|k| req["settings"].get(k).is_some());
        let delta = diff(&self.policy, &next, network);
        let mut folder = None;
        if action == "/api/save" {
            let mut rendered = serde_json::to_vec_pretty(&config).map_err(|_| INVALID)?;
            rendered.push(b'\n');
            folder = Some(
                self.save(bytes.as_bytes(), &rendered)
                    .map_err(|_| "無法儲存草稿")?,
            );
            self.saved = summary(&next, &rendered);
            self.review = None;
            self.revision += 1;
            self.policy = next;
        }
        Ok(json!({"counts":counts,"diff":delta,"revision":self.revision,"folder":folder}))
    }
    fn swap_source(&mut self, req: Value, save: bool, lang: Language) -> Result<Value, String> {
        let from = req["from"].as_str().ok_or(INVALID)?;
        let to = req["to"].as_str().ok_or(INVALID)?;
        let confirm = json!({"from":from,"to":to,"revision":self.revision});
        if save {
            if self.review.as_ref() != Some(&confirm) || req != confirm {
                return Err(lang.message("draft changed, compare again"));
            }
        } else {
            self.review = None;
            if req != json!({"from":from,"to":to}) {
                return Err(INVALID.into());
            }
        }
        let prior = crate::sources::show(&self.dir, from).map_err(|e| lang.message(&e))?;
        let next = crate::sources::show(&self.dir, to).map_err(|e| lang.message(&e))?;
        if prior["target"] != next["target"]
            || prior["source"] != next["source"]
            || prior["matched"] == true && next["matched"] != true
        {
            return Err(lang.message("incompatible source versions"));
        }
        let patch = crate::sources::Block::from_version(&prior)
            .replacement(&self.policy, crate::sources::Block::from_version(&next))
            .map_err(|e| lang.message(e))?;
        let body = serde_json::to_vec(&json!({"revision":self.revision,"settings":patch}))
            .map_err(|_| INVALID)?;
        if body.len() > LIMIT {
            return Err("policy too large".into());
        }
        let mut out = self.api(if save { "/api/save" } else { "/api/preview" }, &body, lang)?;
        out["from"] = json!(from);
        out["to"] = json!(to);
        out["matched"] = next["matched"].clone();
        if !save {
            self.review = Some(confirm);
        }
        Ok(out)
    }

    fn prepare(&self, active: &Value, plan: &Value) -> std::io::Result<String> {
        self.publish("change", |stage| {
            let mut manifest = json!({"revision": self.revision, "format": 1});
            for (role, policy, expected) in [
                ("rollback", active, &plan["active_sha256"]),
                ("candidate", &self.policy, &plan["saved_sha256"]),
            ] {
                let raw = serde_json::to_vec(policy)?;
                if raw.len() > LIMIT {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                let compiled = crate::compile_model(&serde_json::from_slice(&raw)?)
                    .map_err(|_| std::io::ErrorKind::InvalidData)?;
                let digest = format!("{:x}", Sha256::digest(&compiled));
                if expected != &digest {
                    return Err(std::io::ErrorKind::InvalidData.into());
                }
                let folder = stage.join(role);
                fs::DirBuilder::new().mode(0o700).create(&folder)?;
                private_file(&folder.join("policy.json"), &raw)?;
                private_file(&folder.join("mosdns.json"), &compiled)?;
                manifest[role] = json!({
                    "config_sha256": digest,
                    "policy_sha256": format!("{:x}", Sha256::digest(&raw))
                });
            }
            let bytes = serde_json::to_vec_pretty(&manifest)?;
            private_file(&stage.join("manifest.json"), &bytes)?;
            crate::change::verify(stage, Some(&bytes), None)
                .map_err(|_| std::io::ErrorKind::InvalidData)?;
            Ok(())
        })
    }

    fn save(&self, policy: &[u8], config: &[u8]) -> std::io::Result<String> {
        self.publish("draft", |stage| {
            private_file(&stage.join("policy.json"), policy)?;
            private_file(&stage.join("mosdns.json"), config)
        })
    }

    fn publish(
        &self,
        prefix: &str,
        write: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> std::io::Result<String> {
        let suffix = &random()?[..16];
        let name = format!("{prefix}-{suffix}");
        let stage = self.dir.join(format!(".tmp-{suffix}"));
        fs::DirBuilder::new().mode(0o700).create(&stage)?;
        let result = write(&stage).and_then(|_| fs::rename(&stage, self.dir.join(&name)));
        if result.is_err() {
            let _ = fs::remove_dir_all(stage);
        }
        result.map(|_| name)
    }
}

pub(crate) fn open_regular(path: &Path) -> Result<fs::File, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| INVALID)?;
    if !file.metadata().map_err(|_| INVALID)?.is_file() {
        return Err(INVALID.into());
    }
    Ok(file)
}
fn logs(path: &Path) -> Result<Value, String> {
    let mut file = open_regular(path)?;
    let start = file
        .metadata()
        .map_err(|_| INVALID)?
        .len()
        .saturating_sub(512 * 1024);
    file.seek(SeekFrom::Start(start)).map_err(|_| INVALID)?;
    let mut raw = Vec::new();
    file.take(512 * 1024)
        .read_to_end(&mut raw)
        .map_err(|_| INVALID)?;
    let mut blocks = HashSet::new();
    let mut cache_marks = BTreeMap::new();
    let mut rows = Vec::new();
    for bytes in raw.split(|b| *b == b'\n') {
        let Ok(line) = std::str::from_utf8(bytes) else {
            continue;
        };
        let mut parts = line.splitn(5, '\t');
        let (
            Some(time),
            Some("INFO"),
            _,
            Some(
                tag @ ("kbox_query" | "kbox_block" | "kbox_cache_hit" | "kbox_cache_miss"
                | "kbox_cache_bypass"),
            ),
            Some(msg),
        ) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        )
        else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(msg) else {
            continue;
        };
        let (Some(uid), Some(kind), Some(name)) =
            (v["uqid"].as_u64(), v["qtype"].as_u64(), v["qname"].as_str())
        else {
            continue;
        };
        let code = v["rcode"].as_u64();
        let key = (uid, kind, code);
        if let Some(mark) = tag.strip_prefix("kbox_cache_") {
            // A later deny-IP rule can change the final RCODE to SERVFAIL.
            cache_marks
                .entry((uid, kind))
                .and_modify(|m| *m = "unknown")
                .or_insert(mark);
            continue;
        }
        if tag == "kbox_block" {
            blocks.insert(key);
            continue;
        }
        rows.push(json!({"name":name.chars().take(255).collect::<String>(),"time":time.chars().take(19).collect::<String>(),
            "code":code,"kind":kind,"blocked":blocks.remove(&key),"cache":cache_marks.remove(&(uid,kind)).unwrap_or("unknown")}));
    }
    rows.reverse();
    rows.truncate(500);
    let mut hits = BTreeMap::new();
    for (index, r) in rows.iter().rev().enumerate() {
        if r["blocked"] == true {
            hits.entry(r["name"].as_str().unwrap())
                .or_insert((0usize, index))
                .0 += 1;
        }
    }
    let blocked = hits.values().map(|(count, _)| count).sum::<usize>();
    let mut ranking: Vec<_> = hits.into_iter().collect();
    ranking.sort_by_key(|(_, (count, index))| (std::cmp::Reverse(*count), *index));
    let top: Vec<_> = ranking
        .into_iter()
        .take(5)
        .map(|(name, (count, _))| (name, count))
        .collect();
    let failed = rows
        .iter()
        .filter(|r| r["code"].is_null() || r["code"] == 2)
        .count();
    let mut cache = json!({"hit":0,"miss":0,"bypass":0,"unknown":0});
    for r in &rows {
        let mark = r["cache"].as_str().unwrap();
        cache[mark] = json!(cache[mark].as_u64().unwrap() + 1);
    }
    Ok(
        json!({"total":rows.len(),"cache":cache,"blocked":blocked,"failed":failed,"top":top,"rows":rows,"upstreams":crate::upstream_stats::summarize(&raw)}),
    )
}
