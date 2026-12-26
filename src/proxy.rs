//! Accept only the ordinary-user KokoroBox CLI status. Never source shell
//! exports or read the CLI's private controller or authentication settings.
use crate::policy::RemotePath;
use serde::Deserialize;
use std::io::{self, IsTerminal, Read};
use std::net::SocketAddr;

#[derive(Deserialize)]
struct Status {
    limited: bool,
    service: Service,
    proxy: Option<Endpoint>,
}

#[derive(Deserialize)]
struct Service {
    running: bool,
}

#[derive(Deserialize)]
struct Endpoint {
    port: u16,
    listening: bool,
    authenticated: bool,
}

fn from_status(input: impl Read) -> Result<SocketAddr, String> {
    let mut bytes = Vec::new();
    input
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 4096 {
        return Err("CLI status too large".into());
    }
    let status: Status = serde_json::from_slice(&bytes)
        .map_err(|_| "expected ordinary-user kokorobox status --json on stdin")?;
    let endpoint = status
        .proxy
        .filter(|p| status.limited && status.service.running && p.listening)
        .ok_or("no verified running CLI listener")?;
    if endpoint.authenticated {
        return Err("MosDNS v5.3.4 does not support SOCKS5 authentication".into());
    }
    if endpoint.port < 1024 {
        return Err("invalid mixed port".into());
    }
    Ok(SocketAddr::from(([127, 0, 0, 1], endpoint.port)))
}

pub fn parse(value: &str) -> Result<RemotePath, String> {
    let addr = match value {
        "off" => return Ok(RemotePath::Direct),
        "on" if io::stdin().is_terminal() => {
            return Err("pipe kokorobox status --json into --proxy on".into())
        }
        "on" => from_status(io::stdin().lock())?,
        other => other
            .parse()
            .map_err(|_| "expected --proxy on, off or loopback IP:port")?,
    };
    // The policy compiler checks the same endpoint constraints for all sources.
    Ok(RemotePath::Socks5(addr))
}

#[cfg(test)]
mod tests {
    use super::*;
    const LIVE: &str = r#"{"limited":true,"service":{"running":true},"proxy":{"port":17890,"listening":true,"authenticated":false}}"#;

    #[test]
    fn uses_cli_public_status_and_never_guesses() {
        assert_eq!(
            from_status(LIVE.as_bytes()).unwrap().to_string(),
            "127.0.0.1:17890"
        );
        for bad in [
            LIVE.replace("17890", "70000"),
            LIVE.replace("17890", "0"),
            LIVE.replace("true", "false"),
            LIVE.replace("false", "true"),
            LIVE.replace("\"listening\":true", "\"listening\":false"),
            LIVE.replace("\"running\":true", "\"running\":false"),
            LIVE.replace("\"authenticated\"", "\"missing\""),
            LIVE.replace("\"limited\":true,", ""),
            LIVE.replace("17890", "17890,\"port\":7890"),
            LIVE.replace("\"limited\":true", "\"limited\":false"),
            LIVE.to_owned() + &" ".repeat(4096),
            r#"{"limited":true,"service":{"running":false},"proxy":null}"#.to_owned(),
            String::new(),
        ] {
            assert!(from_status(bad.as_bytes()).is_err());
        }
    }
}
