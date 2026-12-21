//! HTTP/1.1 client: keep-alive connections, streamed bodies.
//!
//! Headers are sent in the profile's order. Chrome writes HTTP/1.1 header names
//! in Title-Case except the `sec-ch-*` client hints, so this does the same.

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

use crate::body::ChunkSender;
use crate::error::{ClientError, Result};

/// Any connection ja4ke reads and writes (TCP, TLS, through a proxy or not).
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// An HTTP/1.1 connection and the bytes read past the last response.
pub struct Conn {
    pub io: Box<dyn Io>,
    buf: Vec<u8>,
}

impl Conn {
    pub fn new(io: Box<dyn Io>) -> Self {
        Self {
            io,
            buf: Vec::new(),
        }
    }
}

pub struct Head {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// How the response body ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Empty,
    Length(u64),
    Chunked,
    /// Until the server closes the connection.
    Close,
}

/// Header name as Chrome writes it on an HTTP/1.1 connection.
pub fn wire_name(name: &str) -> String {
    if name.starts_with("sec-ch-") {
        return name.to_string();
    }
    name.split('-')
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

pub fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

/// The request head as it goes on the wire.
pub fn request_head(method: &str, url: &Url, headers: &[(String, String)], body_len: Option<usize>) -> String {
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n",
        authority(url)
    );
    for (name, value) in headers {
        if name == "priority" || name == "te" {
            // Chrome sends priority on HTTP/2 and HTTP/3 only; `te: trailers`
            // is the HTTP/2 form Firefox uses.
            continue;
        }
        head.push_str(&format!("{}: {value}\r\n", wire_name(name)));
    }
    if let Some(n) = body_len {
        if !headers.iter().any(|(k, _)| k == "content-length") {
            head.push_str(&format!("Content-Length: {n}\r\n"));
        }
    }
    head.push_str("\r\n");
    head
}

/// Sends a request and reads the response head. The body stays on the
/// connection for [`read_body`].
pub async fn send(
    conn: &mut Conn,
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<Head> {
    let head = request_head(method, url, headers, body.map(<[u8]>::len));
    conn.io.write_all(head.as_bytes()).await?;
    if let Some(b) = body {
        conn.io.write_all(b).await?;
    }
    conn.io.flush().await?;
    read_head(conn).await
}

/// Reads a response head, skipping 1xx interim responses.
pub async fn read_head(conn: &mut Conn) -> Result<Head> {
    loop {
        let (status, headers, consumed) = loop {
            let mut parsed = [httparse::EMPTY_HEADER; 128];
            let mut resp = httparse::Response::new(&mut parsed);
            match resp.parse(&conn.buf) {
                Ok(httparse::Status::Complete(n)) => {
                    let headers = resp
                        .headers
                        .iter()
                        .map(|h| {
                            (
                                h.name.to_ascii_lowercase(),
                                String::from_utf8_lossy(h.value).into_owned(),
                            )
                        })
                        .collect::<Vec<_>>();
                    break (resp.code.unwrap_or(0), headers, n);
                }
                Ok(httparse::Status::Partial) => {
                    if conn.buf.len() > 256 * 1024 {
                        return Err(ClientError::Protocol("response headers too large".into()));
                    }
                    if read_more(conn).await? == 0 {
                        return Err(ClientError::ConnectionClosed);
                    }
                }
                Err(e) => {
                    return Err(ClientError::Protocol(format!("bad HTTP/1.1 response: {e}")))
                }
            }
        };
        conn.buf.drain(..consumed);
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        return Ok(Head { status, headers });
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.trim())
}

pub fn framing(method: &str, head: &Head) -> Result<Framing> {
    if method == "HEAD" || matches!(head.status, 204 | 304) || (100..200).contains(&head.status)
    {
        return Ok(Framing::Empty);
    }
    if header(&head.headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        return Ok(Framing::Chunked);
    }
    match header(&head.headers, "content-length") {
        Some(len) => Ok(Framing::Length(
            len.parse()
                .map_err(|_| ClientError::Protocol("bad content-length".into()))?,
        )),
        None => Ok(Framing::Close),
    }
}

/// Whether the connection can carry another request after this response.
pub fn reusable(head: &Head, framing: Framing) -> bool {
    framing != Framing::Close
        && !header(&head.headers, "connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"))
}

/// Reads the body and sends it to `tx` in pieces. Returns true when the body
/// was read to its end (so the connection is ready for the next request),
/// false when the receiver went away first.
pub async fn read_body(conn: &mut Conn, framing: Framing, tx: &ChunkSender) -> Result<bool> {
    let send = |tx: &ChunkSender, data: Vec<u8>| {
        let tx = tx.clone();
        async move { tx.send(Ok(Bytes::from(data))).await.is_ok() }
    };
    match framing {
        Framing::Empty => Ok(true),
        Framing::Length(mut left) => {
            while left > 0 {
                if conn.buf.is_empty() && read_more(conn).await? == 0 {
                    return Err(ClientError::Protocol("connection closed mid-body".into()));
                }
                let n = (conn.buf.len() as u64).min(left) as usize;
                let piece: Vec<u8> = conn.buf.drain(..n).collect();
                left -= n as u64;
                if !send(tx, piece).await {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        Framing::Close => {
            loop {
                if conn.buf.is_empty() && read_more(conn).await? == 0 {
                    return Ok(true);
                }
                let piece = std::mem::take(&mut conn.buf);
                if !send(tx, piece).await {
                    return Ok(false);
                }
            }
        }
        Framing::Chunked => loop {
            let line = read_line(conn).await?;
            let size_hex = line.split(';').next().unwrap_or("").trim().to_string();
            let mut left = u64::from_str_radix(&size_hex, 16)
                .map_err(|_| ClientError::Protocol(format!("bad chunk size {size_hex:?}")))?;
            if left == 0 {
                // Trailers, then the empty line.
                while !read_line(conn).await?.is_empty() {}
                return Ok(true);
            }
            while left > 0 {
                if conn.buf.is_empty() && read_more(conn).await? == 0 {
                    return Err(ClientError::Protocol("connection closed in chunk".into()));
                }
                let n = (conn.buf.len() as u64).min(left) as usize;
                let piece: Vec<u8> = conn.buf.drain(..n).collect();
                left -= n as u64;
                if !send(tx, piece).await {
                    return Ok(false);
                }
            }
            if !read_line(conn).await?.is_empty() {
                return Err(ClientError::Protocol("chunk not followed by CRLF".into()));
            }
        },
    }
}

async fn read_line(conn: &mut Conn) -> Result<String> {
    loop {
        if let Some(i) = conn.buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&conn.buf[..i]).into_owned();
            conn.buf.drain(..i + 2);
            return Ok(line);
        }
        if conn.buf.len() > 64 * 1024 {
            return Err(ClientError::Protocol("line too long in chunked body".into()));
        }
        if read_more(conn).await? == 0 {
            return Err(ClientError::Protocol("connection closed in chunked body".into()));
        }
    }
}

async fn read_more(conn: &mut Conn) -> Result<usize> {
    let mut chunk = [0u8; 16 * 1024];
    let n = conn.io.read(&mut chunk).await?;
    conn.buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

/// Bytes already read past the response head (for protocols taking over the
/// connection, such as WebSocket).
pub fn take_buffered(conn: &mut Conn) -> Vec<u8> {
    std::mem::take(&mut conn.buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome_header_case() {
        assert_eq!(wire_name("user-agent"), "User-Agent");
        assert_eq!(wire_name("sec-fetch-mode"), "Sec-Fetch-Mode");
        assert_eq!(wire_name("sec-ch-ua-platform"), "sec-ch-ua-platform");
    }

    async fn body_of(raw: &'static [u8]) -> (u16, Vec<u8>, bool, Vec<u8>) {
        let mut conn = Conn::new(Box::new(tokio::io::join(raw, tokio::io::sink())));
        let head = read_head(&mut conn).await.unwrap();
        let framing = framing("GET", &head).unwrap();
        let (tx, mut rx) = crate::body::channel();
        let done = read_body(&mut conn, framing, &tx).await.unwrap();
        drop(tx);
        let mut body = Vec::new();
        while let Some(Ok(c)) = rx.recv().await {
            body.extend_from_slice(&c);
        }
        (head.status, body, done && reusable(&head, framing), conn.buf)
    }

    #[tokio::test]
    async fn chunked_with_trailers_leaves_the_next_response() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=1\r\n world\r\n0\r\nX-T: 1\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let (status, body, reusable, rest) = body_of(raw).await;
        assert_eq!(status, 200);
        assert_eq!(body, b"hello world");
        assert!(reusable);
        assert_eq!(rest, b"HTTP/1.1 204 No Content\r\n\r\n");
    }

    #[tokio::test]
    async fn length_close_and_connection_close() {
        let (_, body, reusable, _) =
            body_of(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcEXTRA").await;
        assert_eq!(body, b"abc");
        assert!(reusable);
        let (_, body, reusable, _) = body_of(b"HTTP/1.1 200 OK\r\n\r\nuntil close").await;
        assert_eq!(body, b"until close");
        assert!(!reusable);
        let (_, _, reusable, _) =
            body_of(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
        assert!(!reusable);
    }
}
