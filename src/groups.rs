//! Every forward queries all members of one batch. MosDNS randomizes the
//! starting point, so a shorter concurrency would lose deterministic priority.
use super::{json, Deserialize, HashSet, SocketAddr, Upstream, Value};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Path {
    Direct,
    Remote,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Group {
    pub name: String,
    path: Path,
    concurrent: Option<usize>,
    threshold_ms: Option<u16>,
    pub upstreams: Vec<Upstream>,
}

pub(super) fn target(action: &str, names: &HashSet<&str>) -> Option<String> {
    let route = match action {
        "local" | "remote" | "gray" | "fallback" => action.to_owned(),
        _ => {
            let id = action.strip_prefix("group:")?;
            if !names.contains(id) {
                return None;
            }
            format!("group_{id}")
        }
    };
    Some(format!("goto {route}_route"))
}

impl Group {
    pub(super) fn append(
        &self,
        plugins: &mut Vec<Value>,
        listen: SocketAddr,
        proxy: Option<SocketAddr>,
        deny: bool,
        observed_group: Option<usize>,
    ) -> Result<(), String> {
        let width = self.concurrent.unwrap_or(1);
        let threshold = self.threshold_ms.unwrap_or(500);
        if !(1..=6).contains(&self.upstreams.len())
            || !(1..=3).contains(&width)
            || width > self.upstreams.len()
            || !(1..=5000).contains(&threshold)
        {
            return Err("invalid group size, concurrency or threshold".into());
        }
        let proxy = match self.path {
            Path::Remote => proxy,
            Path::Direct => None,
        };
        let base = format!("group_{}", self.name);
        let mut sockets = HashSet::new();
        let mut endpoints = Vec::new();
        for (i, server) in self.upstreams.iter().enumerate() {
            if !sockets.insert(server.socket()) {
                return Err("duplicate upstream socket".into());
            }
            endpoints.push(server.endpoint(&format!("upstreams[{i}]"), listen, proxy)?);
        }
        // Declare each backup before the fallback that refers to it.
        let batches = endpoints.chunks(width);
        let count = batches.len();
        for (i, batch) in batches.enumerate().rev() {
            let id = format!("{base}_batch{i}");
            let tag = if i == 0 {
                format!("{base}_tls")
            } else {
                format!("{id}_next")
            };
            let slot = observed_group.map(|g| format!("g{g}b{}", i + 1));
            crate::upstream_stats::append(
                plugins,
                json!({"tag":format!("{id}_tls"),"type":"forward",
                "args":{"concurrent":batch.len(),"upstreams":batch}}),
                slot.as_deref(),
            );
            let mut steps = vec![json!({"exec":format!("${id}_tls")})];
            if i + 1 == count {
                plugins.push(json!({"tag":tag,"type":"sequence","args":steps}));
                continue;
            }
            // NXDOMAIN and NOERROR/NODATA remain valid answers.
            for code in [2, 5] {
                steps.push(json!({"matches":[format!("rcode {code}")],"exec":"drop_resp"}));
            }
            if deny {
                steps.push(json!({"matches":["resp_ip $unsafe_ips"],"exec":"drop_resp"}));
            }
            plugins.push(json!({"tag":id,"type":"sequence","args":steps}));
            plugins.push(json!({"tag":tag,"type":"fallback","args":{"primary":id,
                "secondary":format!("{base}_batch{}_next",i+1),
                "threshold":threshold,"always_standby":false}}));
        }
        Ok(())
    }
}

pub(super) fn validate(groups: &[Group]) -> Result<HashSet<&str>, String> {
    let mut names = HashSet::new();
    if groups.len() > 16 {
        return Err("too many upstream groups".into());
    }
    for group in groups {
        let name = group.name.as_str();
        if !(1..=32).contains(&name.len())
            || !name.as_bytes()[0].is_ascii_lowercase()
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !names.insert(name)
        {
            return Err("invalid or duplicate upstream group name".into());
        }
    }
    Ok(names)
}
