//! Minimal HTTP/1.1 client for servers that do not speak HTTP/2.
//!
//! Headers are sent in the profile's order. Chrome writes HTTP/1.1 header names
//! in Title-Case except the `sec-ch-*` client hints, so this does the same.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

use crate::error::{ClientError, Result};

pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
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

/// Sends one request on `io` and reads the full response. The connection is
/// not reused afterwards.
pub async fn send<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: Option<&[u8]>,
) -> Result<RawResponse> {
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
    if let Some(b) = body {
        if !headers.iter().any(|(n, _)| n == "content-length") {
            head.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
    }
    head.push_str("\r\n");
    io.write_all(head.as_bytes()).await?;
    if let Some(b) = body {
        io.write_all(b).await?;
    }
    io.flush().await?;
    read_response(io, method == "HEAD").await
}

async fn read_response<S: AsyncRead + Unpin>(io: &mut S, head_only: bool) -> Result<RawResponse> {
    let mut buf = Vec::new();
    loop {
        // Read until a complete header block; skip 1xx interim responses.
        let (status, headers, consumed) = loop {
            let mut parsed = [httparse::EMPTY_HEADER; 128];
            let mut resp = httparse::Response::new(&mut parsed);
            match resp.parse(&buf) {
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
                    if buf.len() > 256 * 1024 {
                        return Err(ClientError::Protocol("response headers too large".into()));
                    }
                    if read_more(io, &mut buf).await? == 0 {
                        return Err(ClientError::Protocol(
                            "connection closed before response headers".into(),
                        ));
                    }
                }
                Err(e) => return Err(ClientError::Protocol(format!("bad HTTP/1.1 response: {e}"))),
            }
        };
        buf.drain(..consumed);
        if (100..200).contains(&status) {
            continue;
        }

        let get = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.trim())
        };
        let body = if head_only || status == 204 || status == 304 {
            Vec::new()
        } else if get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
        {
            read_chunked(io, buf).await?
        } else if let Some(len) = get("content-length") {
            let len: usize = len
                .parse()
                .map_err(|_| ClientError::Protocol("bad content-length".into()))?;
            while buf.len() < len {
                if read_more(io, &mut buf).await? == 0 {
                    return Err(ClientError::Protocol("connection closed mid-body".into()));
                }
            }
            buf.truncate(len);
            buf
        } else {
            io.read_to_end(&mut buf).await?;
            buf
        };
        return Ok(RawResponse {
            status,
            headers,
            body,
        });
    }
}

async fn read_more<S: AsyncRead + Unpin>(io: &mut S, buf: &mut Vec<u8>) -> Result<usize> {
    let mut chunk = [0u8; 16 * 1024];
    let n = io.read(&mut chunk).await?;
    buf.extend_from_slice(&chunk[..n]);
    Ok(n)
}

async fn read_chunked<S: AsyncRead + Unpin>(io: &mut S, mut buf: Vec<u8>) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(i) = buf.windows(2).position(|w| w == b"\r\n") {
                break i;
            }
            if read_more(io, &mut buf).await? == 0 {
                return Err(ClientError::Protocol(
                    "connection closed in chunked body".into(),
                ));
            }
        };
        let size_text = String::from_utf8_lossy(&buf[..line_end]).into_owned();
        let size_hex = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ClientError::Protocol(format!("bad chunk size {size_hex:?}")))?;
        buf.drain(..line_end + 2);
        if size == 0 {
            return Ok(body); // trailers, if any, are ignored
        }
        while buf.len() < size + 2 {
            if read_more(io, &mut buf).await? == 0 {
                return Err(ClientError::Protocol("connection closed in chunk".into()));
            }
        }
        body.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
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

    #[tokio::test]
    async fn reads_chunked_response() {
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=1\r\n world\r\n0\r\n\r\n";
        let mut io = &raw[..];
        let resp = read_response(&mut io, false).await.unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");
    }
}
