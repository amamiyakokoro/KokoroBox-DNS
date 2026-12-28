//! Local management client. Only the supervisor chooses the DNS destination.
use serde::Deserialize;
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    url: String,
    token: String,
}

fn request(file: &str, action: &str, body: Value) -> Option<Value> {
    let file = crate::editor::open_regular(Path::new(file)).ok()?;
    let meta = file.metadata().ok()?;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 || meta.len() > 1024 {
        return None;
    }
    let session: Session = serde_json::from_reader(file.take(1025)).ok()?;
    let token = session.token;
    let addr: SocketAddrV4 = session
        .url
        .strip_prefix("http://")?
        .strip_suffix('/')?
        .parse()
        .ok()?;
    if addr.ip() != &Ipv4Addr::LOCALHOST
        || addr.port() < 1024
        || token.len() != 64
        || !token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    // Four serial exchanges with independent two-second budgets.
    let timeout = Duration::from_secs(if action == "diagnose" { 10 } else { 5 });
    let end = Instant::now() + timeout;
    let mut socket = TcpStream::connect_timeout(&addr.into(), timeout).ok()?;
    socket.set_write_timeout(Some(timeout)).ok()?;
    let data = body.to_string();
    write!(socket,"POST /api/{action} HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",data.len()).ok()?;
    let mut buf = [0; 4096];
    let mut reply = Vec::new();
    loop {
        socket
            .set_read_timeout(Some(end.checked_duration_since(Instant::now())?))
            .ok()?;
        let n = socket.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        if reply.len() + n > 256 * 1024 {
            return None;
        }
        reply.extend_from_slice(&buf[..n]);
    }
    let (head, body) = std::str::from_utf8(&reply).ok()?.split_once("\r\n\r\n")?;
    if head.starts_with("HTTP/1.1 400 ")
        && matches!(
            action,
            "query"
                | "explain-active"
                | "diagnose"
                | "cache-next"
                | "plan"
                | "prepare"
                | "draft-plan"
                | "draft-restore"
                | "source-status"
                | "source-plan"
                | "source-restore"
        )
    {
        let response: Value = serde_json::from_str(body).ok()?;
        if matches!(
            response["error"].as_str(),
            Some(
                "invalid DNS reply"
                    | "DNS listener unavailable or timed out"
                    | "invalid query name"
                    | crate::explain::INVALID_CNAME
                    | crate::explain::INVALID_ANSWER
                    | crate::explain::outcomes::INVALID
                    | crate::explain::outcomes::CONFLICT
                    | "invalid DNS query"
                    | "run required"
                    | "cache persistence required"
                    | "no pending config"
                    | "invalid or mismatched saved draft"
                    | "draft changed, compare again"
                    | "saved draft conflicts with web port or TLS files"
                    | "invalid or damaged source version"
                    | "incompatible source versions"
                    | "source block absent or ambiguous"
                    | "cannot restore draft"
                    | "cannot prepare pair"
                    | "版本已變更，請重新載入"
            )
        ) {
            return Some(response);
        }
    }
    if !head.starts_with("HTTP/1.1 200 ") {
        return None;
    }
    serde_json::from_str(body).ok()
}

pub fn print(file: &str, action: &str, body: Value) -> Result<(), String> {
    let result = request(file, action, body).ok_or(
        "management request failed, check the private session.json, run mode and query arguments",
    )?;
    if let Some(message) = result["error"].as_str() {
        return Err(message.into());
    }
    println!("{result}");
    Ok(())
}
