//! The browser's WebSocket handshake over HTTP/1.1: its request is recorded
//! with header names exactly as sent, then answered with 101 and a close.

use std::io::{self, Read, Write};

use base64::Engine;
use sha1::{Digest, Sha1};

/// A WebSocket upgrade request as the browser sent it.
#[derive(Debug, Clone)]
pub struct WsRequest {
    pub path: String,
    /// Header names in their original case, in order.
    pub headers: Vec<(String, String)>,
}

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Reads one HTTP/1.1 request; if it is a WebSocket upgrade, accepts it and
/// closes the WebSocket right away.
pub fn serve<S: Read + Write>(io: &mut S) -> io::Result<Option<WsRequest>> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if io.read(&mut byte)? == 0 {
            return Ok(None);
        }
        buf.push(byte[0]);
        if buf.len() > 64 * 1024 {
            return Err(io::Error::other("request head too large"));
        }
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = text.split("\r\n");
    let path = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    let headers: Vec<(String, String)> = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_string(), v.trim().to_string()))
        .collect();
    let get = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let Some(key) = get("sec-websocket-key") else {
        io.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        return Ok(None);
    };
    let accept = base64::engine::general_purpose::STANDARD
        .encode(Sha1::digest(format!("{key}{GUID}").as_bytes()));
    write!(
        io,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    )?;
    // Close frame, status 1000.
    io.write_all(&[0x88, 0x02, 0x03, 0xe8])?;
    io.flush()?;
    Ok(Some(WsRequest { path, headers }))
}
