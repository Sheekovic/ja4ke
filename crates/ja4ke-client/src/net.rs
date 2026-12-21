//! TCP connections, directly or through an HTTP (CONNECT) or SOCKS5 proxy.

use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

use crate::error::{ClientError, Result};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyKind {
    /// `http://`: tunnel with `CONNECT`.
    Http,
    /// `socks5://` or `socks5h://`: the proxy resolves host names.
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    pub auth: Option<(String, String)>,
}

impl Proxy {
    /// Parses `http://user:pass@host:port` or `socks5://user:pass@host:port`.
    pub fn parse(s: &str) -> Result<Self> {
        let url =
            Url::parse(s).map_err(|_| ClientError::Proxy(format!("invalid proxy URL {s:?}")))?;
        let (kind, default_port) = match url.scheme() {
            "http" => (ProxyKind::Http, 8080),
            "socks5" | "socks5h" => (ProxyKind::Socks5, 1080),
            other => {
                return Err(ClientError::Proxy(format!(
                    "proxy scheme {other:?} is not supported (use http, socks5 or socks5h)"
                )))
            }
        };
        let host = url
            .host_str()
            .ok_or_else(|| ClientError::Proxy(format!("proxy URL {s:?} has no host")))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let decode = |v: &str| {
            url::form_urlencoded::parse(format!("x={v}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        let auth = (!url.username().is_empty())
            .then(|| (decode(url.username()), decode(url.password().unwrap_or(""))));
        Ok(Self {
            kind,
            host,
            port: url.port().unwrap_or(default_port),
            auth,
        })
    }
}

/// Opens a TCP connection to `host:port`, through `proxy` if given.
pub async fn connect(proxy: Option<&Proxy>, host: &str, port: u16) -> Result<TcpStream> {
    let stream = match proxy {
        None => happy_eyeballs(host, port).await?,
        Some(p) => {
            let mut s = happy_eyeballs(&p.host, p.port)
                .await
                .map_err(|e| {
                    ClientError::Proxy(format!("cannot reach proxy {}:{}: {e}", p.host, p.port))
                })?;
            match p.kind {
                ProxyKind::Http => http_connect(&mut s, p, host, port).await?,
                ProxyKind::Socks5 => socks5_connect(&mut s, p, host, port).await?,
            }
            s
        }
    };
    stream.set_nodelay(true)?;
    Ok(stream)
}

/// How long one address gets before the next one is tried alongside it
/// (RFC 8305 "Connection Attempt Delay"; Chrome and Firefox use 250-300 ms).
const ATTEMPT_DELAY: std::time::Duration = std::time::Duration::from_millis(250);

/// Happy Eyeballs (RFC 8305), as browsers connect: the resolved addresses,
/// IPv6 and IPv4 interleaved, are tried one after another, a new attempt
/// starting every 250 ms (or as soon as one fails) while earlier ones keep
/// going; the first to connect wins. Without it a host whose first address
/// does not answer (`localhost` as ::1 when the server is on 127.0.0.1, a
/// broken IPv6 route) costs seconds per connection.
async fn happy_eyeballs(host: &str, port: u16) -> std::io::Result<TcpStream> {
    use std::net::SocketAddr;
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    let (v6, v4): (Vec<SocketAddr>, Vec<SocketAddr>) = resolved.into_iter().partition(|a| a.is_ipv6());
    // IPv6 first, then alternating families (RFC 8305 section 4).
    let mut addrs = Vec::with_capacity(v6.len() + v4.len());
    let (mut first, mut second) = (v6.into_iter(), v4.into_iter());
    loop {
        match (first.next(), second.next()) {
            (None, None) => break,
            (a, b) => addrs.extend(a.into_iter().chain(b)),
        }
    }
    if addrs.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, format!("no address for {host}")));
    }
    if addrs.len() == 1 {
        return TcpStream::connect(addrs[0]).await;
    }
    let mut pending = tokio::task::JoinSet::new();
    let mut next = addrs.into_iter();
    let mut last_err = None;
    if let Some(a) = next.next() {
        pending.spawn(TcpStream::connect(a));
    }
    loop {
        let more = next.len() > 0;
        tokio::select! {
            done = pending.join_next(), if !pending.is_empty() => match done {
                Some(Ok(Ok(stream))) => return Ok(stream), // dropping the set aborts the rest
                Some(Ok(Err(e))) => {
                    last_err = Some(e);
                    if let Some(a) = next.next() {
                        pending.spawn(TcpStream::connect(a));
                    } else if pending.is_empty() {
                        break;
                    }
                }
                Some(Err(e)) => last_err = Some(std::io::Error::other(e)),
                None => break,
            },
            _ = tokio::time::sleep(ATTEMPT_DELAY), if more => {
                if let Some(a) = next.next() {
                    pending.spawn(TcpStream::connect(a));
                }
            }
        }
        if pending.is_empty() && next.len() == 0 {
            break;
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("could not connect")))
}

async fn http_connect(s: &mut TcpStream, p: &Proxy, host: &str, port: u16) -> Result<()> {
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req =
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n");
    if let Some((user, pass)) = &p.auth {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;

    // Read the reply head byte by byte so nothing past it is consumed.
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 16 * 1024 {
            return Err(ClientError::Proxy("CONNECT reply too long".into()));
        }
        let b = s
            .read_u8()
            .await
            .map_err(|e| ClientError::Proxy(format!("CONNECT: {e}")))?;
        head.push(b);
    }
    let line = String::from_utf8_lossy(&head);
    let status = line.split_whitespace().nth(1).unwrap_or("");
    if status != "200" {
        let first = line.lines().next().unwrap_or("").to_string();
        return Err(ClientError::Proxy(format!("CONNECT refused: {first}")));
    }
    Ok(())
}

async fn socks5_connect(s: &mut TcpStream, p: &Proxy, host: &str, port: u16) -> Result<()> {
    let err = |m: &str| ClientError::Proxy(format!("SOCKS5: {m}"));
    let methods: &[u8] = if p.auth.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut hello = vec![0x05, methods.len() as u8];
    hello.extend_from_slice(methods);
    s.write_all(&hello).await?;
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).await?;
    match reply {
        [0x05, 0x00] => {}
        [0x05, 0x02] => {
            let (user, pass) = p
                .auth
                .as_ref()
                .ok_or_else(|| err("proxy wants a password"))?;
            if user.len() > 255 || pass.len() > 255 {
                return Err(err("user name or password longer than 255 bytes"));
            }
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            s.write_all(&auth).await?;
            let mut status = [0u8; 2];
            s.read_exact(&mut status).await?;
            if status[1] != 0 {
                return Err(err("wrong user name or password"));
            }
        }
        _ => return Err(err("no acceptable authentication method")),
    }

    if host.len() > 255 {
        return Err(err("host name too long"));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(err(&format!("connect failed (code {})", head[1])));
    }
    let skip = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => s.read_u8().await? as usize + 2,
        _ => return Err(err("bad address type in reply")),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_urls() {
        let p = Proxy::parse("http://user:p%40ss@10.0.0.1:3128").unwrap();
        assert_eq!(p.kind, ProxyKind::Http);
        assert_eq!((p.host.as_str(), p.port), ("10.0.0.1", 3128));
        assert_eq!(p.auth, Some(("user".into(), "p@ss".into())));

        let s = Proxy::parse("socks5h://proxy.example:9050").unwrap();
        assert_eq!((s.kind, s.port, s.auth), (ProxyKind::Socks5, 9050, None));
        assert!(Proxy::parse("ftp://x").is_err());
    }
}
