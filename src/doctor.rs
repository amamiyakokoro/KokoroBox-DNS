//! Probe only the built-in localhost records. No system resolver or external name.
use serde_json::{json, Value};
use std::hash::{BuildHasher, RandomState};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(2);
const NAME: &[u8] = b"\x09localhost\0";

fn question(id: u16, kind: u16) -> Vec<u8> {
    let mut packet = id.to_be_bytes().to_vec();
    packet.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, one question
    packet.extend_from_slice(NAME);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // IN
    packet
}

// These single-question responses have one owner name, either literal or
// compressed to the question at offset 12. Never chase arbitrary pointers.
fn valid_reply(query: &[u8], packet: &[u8], expected: &[u8]) -> bool {
    if packet.len() < query.len()
        || packet[..2] != query[..2]
        || packet[2] & 0xfb != 0x81 // response, standard opcode, not truncated, RD
        || packet[3] & 0x4f != 0 // reserved bit clear, NOERROR
        || packet[4..12] != [0, 1, 0, 1, 0, 0, 0, 0]
        || !packet[12..query.len()].eq_ignore_ascii_case(&query[12..])
    {
        return false;
    }
    let rr = &packet[query.len()..];
    let fields = if let Some(rest) = rr.strip_prefix(&[0xc0, 0x0c]) {
        rest
    } else if rr.len() >= NAME.len() && rr[..NAME.len()].eq_ignore_ascii_case(NAME) {
        &rr[NAME.len()..]
    } else {
        return false;
    };
    fields.len() == 10 + expected.len()
        && fields[..4] == query[query.len() - 4..] // same type and class
        && fields[8..10] == (expected.len() as u16).to_be_bytes()
        && &fields[10..] == expected
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

pub(crate) fn exchange(
    addr: SocketAddr,
    tcp: bool,
    query: &[u8],
    until: Option<Instant>,
    tcp_limit: usize,
) -> io::Result<Vec<u8>> {
    // A wait budget spans all attempts, transports and record types.
    let end = Instant::now() + TIMEOUT;
    let deadline = until.map_or(end, |limit| end.min(limit));
    if !tcp {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.connect(addr)?;
        socket.set_write_timeout(Some(remaining(deadline)?))?;
        socket.send(query)?;
        let mut buf = [0; 513]; // one extra byte ensures oversized datagrams fail validation
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        let n = socket.recv(&mut buf)?;
        if n > 512 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        return Ok(buf[..n].to_vec());
    }
    let mut stream = TcpStream::connect_timeout(&addr, remaining(deadline)?)?;
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    stream.write_all(&[&(query.len() as u16).to_be_bytes()[..], query].concat())?;
    let mut read = |mut buf: &mut [u8]| -> io::Result<()> {
        while !buf.is_empty() {
            stream.set_read_timeout(Some(remaining(deadline)?))?;
            let n = stream.read(buf)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf = &mut buf[n..];
        }
        Ok(())
    };
    let mut size = [0; 2];
    read(&mut size)?;
    let len = u16::from_be_bytes(size) as usize;
    if !(12..=tcp_limit).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut packet = vec![0; len];
    read(&mut packet)?;
    Ok(packet)
}

pub fn probe(port: u16, wait: Option<Duration>) -> Result<Value, String> {
    if port < 1024 {
        return Err("expected an unprivileged DNS port".into());
    }
    let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let until = wait.map(|budget| Instant::now() + budget);
    loop {
        match check_all(listen, until) {
            Ok(result) if until.is_none_or(|end| Instant::now() < end) => return Ok(result),
            Err(Failure::Invalid(message)) => return Err(message),
            Err(Failure::Transient(message)) if until.is_none() => return Err(message),
            _ => (),
        }
        let left = until
            .and_then(|end| remaining(end).ok())
            .ok_or("DNS readiness timeout")?;
        std::thread::sleep(left.min(Duration::from_millis(100)));
        if until.is_some_and(|end| Instant::now() >= end) {
            return Err("DNS readiness timeout".into());
        }
    }
}

enum Failure {
    Invalid(String),
    Transient(String),
}

// Retry only transient transport failures. A listener returning the wrong
// DNS response must never become ready by waiting for a different answer.
fn check_all(listen: SocketAddr, until: Option<Instant>) -> Result<Value, Failure> {
    let mut checks = Vec::new();
    let ids = RandomState::new();
    let v4 = Ipv4Addr::LOCALHOST.octets();
    let v6 = Ipv6Addr::LOCALHOST.octets();
    for transport in ["udp", "tcp"] {
        for (kind, qtype, expected, answer) in [
            (1, "A", v4.as_slice(), IpAddr::V4(Ipv4Addr::LOCALHOST)),
            (28, "AAAA", v6.as_slice(), IpAddr::V6(Ipv6Addr::LOCALHOST)),
        ] {
            let query = question(ids.hash_one((transport, kind)) as u16, kind);
            let response =
                exchange(listen, transport == "tcp", &query, until, 512).map_err(|e| {
                    let retry = matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    );
                    let msg = format!("{listen} {transport} localhost {qtype}: {e}");
                    if retry {
                        Failure::Transient(msg)
                    } else {
                        Failure::Invalid(msg)
                    }
                })?;
            if !valid_reply(&query, &response, expected) {
                return Err(Failure::Invalid(format!(
                    "{listen} {transport} localhost {qtype}: invalid reply"
                )));
            }
            checks.push(json!({"transport":transport,"qtype":qtype,"answer":answer}));
        }
    }
    Ok(json!({"ok":true,"listen":listen,"checks":checks}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(q: &[u8], name: &[u8], ip: &[u8]) -> Vec<u8> {
        let mut r = q.to_vec();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(name);
        r.extend_from_slice(&q[q.len() - 4..]);
        r.extend_from_slice(&[0, 0, 0, 30, 0, ip.len() as u8]);
        r.extend_from_slice(ip);
        r
    }

    #[test]
    fn accepts_only_expected_localhost_answer() {
        for (kind, ip) in [
            (1, &Ipv4Addr::LOCALHOST.octets()[..]),
            (28, &Ipv6Addr::LOCALHOST.octets()[..]),
        ] {
            let q = question(122, kind);
            for name in [NAME, &b"\xc0\x0c"[..], &b"\x09LOCALHOST\0"[..]] {
                let r = reply(&q, name, ip);
                assert!(valid_reply(&q, &r, ip));
                for i in 0..r.len() {
                    assert!(!valid_reply(&q, &r[..i], ip));
                }
                let offset = q.len() + name.len();
                for i in [
                    0,
                    2,
                    3,
                    5,
                    7,
                    9,
                    11,
                    14,
                    24,
                    26,
                    q.len(),
                    offset + 1,
                    offset + 3,
                    offset + 9,
                    r.len() - 1,
                ] {
                    let mut bad = r.clone();
                    bad[i] ^= 2;
                    assert!(!valid_reply(&q, &bad, ip), "offset {i}");
                }
                let mut extra = r;
                extra.push(0);
                assert!(!valid_reply(&q, &extra, ip));
            }
        }
        assert!(probe(53, None).is_err());
    }
}
