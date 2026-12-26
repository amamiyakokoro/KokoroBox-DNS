//! One bounded HTTP/1 request per loopback connection. No file routing or CORS.
use crate::{
    editor::{Editor, LIMIT},
    Language,
};
use serde_json::json;
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

pub struct Site {
    editor: Mutex<Editor>,
    host: String,
    auth: String,
}

const JSON: &str = "application/json; charset=utf-8";
const DENIED: &[u8] = br#"{"error":"Request rejected"}"#;
struct Response(u16, &'static str, std::borrow::Cow<'static, [u8]>);

impl Site {
    pub fn new(editor: Editor, addr: SocketAddr, token: String) -> Self {
        Self {
            editor: Mutex::new(editor),
            host: addr.to_string(),
            auth: format!("Bearer {token}"),
        }
    }

    pub fn started(
        &mut self,
        pid: u32,
        persistence: Option<(
            &crate::persistence::Report,
            std::sync::Arc<std::sync::atomic::AtomicBool>,
        )>,
    ) {
        self.editor
            .get_mut()
            .expect("site has not served any requests")
            .started(pid, persistence);
    }

    pub fn handle(&self, mut stream: TcpStream) {
        // BSD may inherit O_NONBLOCK from the listening socket. Wait for
        // fragmented browser requests under the per-connection deadline.
        if stream.set_nonblocking(false).is_err() {
            return;
        }
        let Response(code, mime, data) = self
            .request(&stream)
            .unwrap_or_else(|status| Response(status, JSON, DENIED.into()));
        if stream
            .set_write_timeout(Some(Duration::from_secs(4)))
            .is_err()
        {
            return;
        }
        let reason = match code {
            200 => "OK",
            403 => "Forbidden",
            404 => "Not Found",
            413 => "Payload Too Large",
            500 => "Internal Server Error",
            _ => "Bad Request",
        };
        let header=format!("HTTP/1.1 {code} {reason}\r\nConnection: close\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n\r\n",data.len());
        let _ = stream
            .write_all(header.as_bytes())
            .and_then(|_| stream.write_all(&data));
    }

    fn request(&self, stream: &TcpStream) -> Result<Response, u16> {
        let mut reader = BufReader::new(stream);
        let deadline = Instant::now() + Duration::from_secs(5);
        let timeout = || {
            stream
                .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
                .map_err(|_| 400u16)
        };
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            timeout()?;
            if (&mut reader)
                .take((16384 - head.len()) as u64)
                .read_until(b'\n', &mut head)
                .map_err(|_| 400u16)?
                == 0
                || !head.ends_with(b"\r\n")
            {
                return Err(400);
            }
        }
        let mut lines = std::str::from_utf8(&head[..head.len() - 4])
            .map_err(|_| 400u16)?
            .split("\r\n");
        let mut request = lines.next().ok_or(400u16)?.split(' ');
        let (method, path) = (request.next().ok_or(400u16)?, request.next().ok_or(400u16)?);
        if !matches!(request.next(), Some("HTTP/1.1" | "HTTP/1.0")) || request.next().is_some() {
            return Err(400);
        }
        let mut headers = HashMap::new();
        for line in lines {
            let (key, value) = line.split_once(':').ok_or(400u16)?;
            if key.is_empty()
                || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                || value.chars().any(|c| c.is_control())
                || headers
                    .insert(key.to_ascii_lowercase(), value.trim_matches(' '))
                    .is_some()
            {
                return Err(400);
            }
        }
        let get = |name: &str| headers.get(name).copied();
        let origin = format!("http://{}", self.host);
        let post = method == "POST";
        if get("host") != Some(self.host.as_str())
            || get("origin").map_or(post, |o| o != origin)
            || get("sec-fetch-site").is_some_and(|s| s != "same-origin" && (post || s != "none"))
        {
            return Err(403);
        }
        if get("transfer-encoding").is_some() || get("expect").is_some() {
            return Err(400);
        }
        if method == "GET" {
            let (mime, bytes): (&str, &'static [u8]) = match path {
                "/" => (
                    "text/html; charset=utf-8",
                    include_bytes!("../web/index.html"),
                ),
                "/app.js" => (
                    "text/javascript; charset=utf-8",
                    include_bytes!("../web/app.js"),
                ),
                "/i18n.js" => (
                    "text/javascript; charset=utf-8",
                    include_bytes!("../web/i18n.js"),
                ),
                "/style.css" => (
                    "text/css; charset=utf-8",
                    include_bytes!("../web/style.css"),
                ),
                "/icon.png" => ("image/png", include_bytes!("../web/icon.png")),
                _ => return Err(404),
            };
            return Ok(Response(200, mime, bytes.into()));
        }
        if !post
            || !bool::from(
                self.auth
                    .as_bytes()
                    .ct_eq(get("authorization").unwrap_or("").as_bytes()),
            )
        {
            return Err(403);
        }
        if get("content-type") != Some("application/json") {
            return Err(400);
        }
        let lang = match get("x-kokorobox-language").unwrap_or("en") {
            "en" => Language::En,
            "zh-Hant" => Language::Hant,
            "zh-Hans" => Language::Hans,
            _ => return Err(400),
        };
        let length = get("content-length").ok_or(400u16)?;
        if length.len() > 8 || !length.bytes().all(|c| c.is_ascii_digit()) {
            return Err(400);
        }
        let size = length.parse::<usize>().map_err(|_| 400u16)?;
        if size > LIMIT {
            return Err(413);
        }
        let mut body = vec![0; size];
        let mut rest = &mut body[..];
        while !rest.is_empty() {
            timeout()?;
            let n = reader.read(rest).map_err(|_| 400u16)?;
            if n == 0 {
                return Err(400);
            }
            rest = &mut rest[n..];
        }
        let mut editor = self.editor.lock().map_err(|_| 500u16)?;
        let response = if matches!(path, "/api/query" | "/api/diagnose") {
            let port = editor.managed_port();
            drop(editor); // A slow upstream must not block edits or status checks.
            if path == "/api/diagnose" {
                crate::query::diagnose(port, &body)
            } else {
                crate::query::lookup(port, &body)
            }
            .map_err(|e| lang.message(e))
        } else {
            editor.api(path, &body, lang)
        };
        let (code, result) = match response {
            Ok(result) => (200, result),
            Err(message) if message == crate::editor::LOG_UNAVAILABLE => return Err(500),
            Err(message) => (400, json!({"error":message})),
        };
        Ok(Response(code, JSON, result.to_string().into_bytes().into()))
    }
}
