//! Optional encrypted client listeners, independent of upstream transport.
use serde::Deserialize;
use serde_json::{json, Value};
use std::fs::File;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientTls {
    cert: PathBuf,
    key: PathBuf,
    dot_port: Option<u16>,
    doh_port: Option<u16>,
    doq_port: Option<u16>,
}

impl ClientTls {
    pub fn check_files(&self) -> Result<(), String> {
        for (name, path, mask) in [("cert", &self.cert, 0o022), ("key", &self.key, 0o077)] {
            let meta = path
                .symlink_metadata()
                .map_err(|e| format!("client_tls.{name}: {e}"))?;
            if !meta.is_file() || meta.len() == 0 || meta.permissions().mode() & mask != 0 {
                return Err(format!(
                    "client_tls.{name}: expected a nonempty regular file with safe permissions"
                ));
            }
            File::open(path).map_err(|e| format!("client_tls.{name}: {e}"))?;
        }
        Ok(())
    }

    pub fn append(
        &self,
        plugins: &mut Vec<Value>,
        plain: u16,
        tcp: &[SocketAddr],
        udp: &[SocketAddr],
    ) -> Result<(), String> {
        if !self.cert.is_absolute() || !self.key.is_absolute() || self.cert == self.key {
            return Err("client_tls requires distinct absolute cert and key paths".into());
        }
        if self.dot_port.is_none() && self.doh_port.is_none() && self.doq_port.is_none() {
            return Err("client_tls requires at least one listener".into());
        }
        if self.dot_port.is_some() && self.dot_port == self.doh_port {
            return Err("DoH and DoT cannot share a TCP port".into());
        }
        for (tag, kind, port) in [
            ("dot", "tcp_server", self.dot_port),
            ("doh", "http_server", self.doh_port),
            ("doq", "quic_server", self.doq_port),
        ] {
            let Some(port) = port else { continue };
            let listen = SocketAddr::from(([127, 0, 0, 1], port));
            // QUIC uses UDP, so DoQ can share a number with a TLS/TCP listener.
            let reserved = if tag == "doq" { udp } else { tcp };
            if port < 1024 || port == plain || reserved.contains(&listen) {
                return Err(format!(
                    "client_tls.{tag}_port: invalid or conflicting port"
                ));
            }
            let mut args = json!({"listen":listen.to_string(),"cert":self.cert,"key":self.key});
            if tag == "doh" {
                args["entries"] = json!([{"path":"/dns-query","exec":"dispatch"}]);
            } else {
                args["entry"] = json!("dispatch");
            }
            plugins.push(json!({"tag":tag,"type":kind,"args":args}));
        }
        Ok(())
    }
}
