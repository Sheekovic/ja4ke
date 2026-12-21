//! A browser-like session: one profile, one cookie jar, one proxy, reused
//! connections (HTTP/2 and HTTP/1.1 keep-alive), TLS session resumption, and
//! the headers a browser would send for each request.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use cookie_store::{CookieStore, RawCookie};
use http::header::{HeaderName, HeaderValue};
use http2::client::SendRequest;
use ja4ke_core::Profile;
use url::Url;

use crate::body::{self, Body};
use crate::error::{ClientError, Result};
use crate::net::{self, Proxy};
use crate::quic::{H3Connection, QuicClient};
use crate::tls::{ClientCert, TlsConnector, TlsOptions};
use crate::ws::{self, DeflateParams, WebSocket};
use crate::{h1, h2conn};

#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Check server certificates (Mozilla's roots). Turn off only for testing.
    pub verify: bool,
    /// `http://`, `socks5://` or `socks5h://` proxy, with optional `user:pass@`.
    pub proxy: Option<String>,
    /// Limit for each request, redirects and body included. For streamed
    /// responses: the limit for the headers, then for each wait on the body.
    pub timeout: Duration,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    /// Extra attempts for GET, HEAD, OPTIONS, PUT and DELETE after a network
    /// error (not after an HTTP error status).
    pub retries: u32,
    /// Resume TLS sessions on later connections to the same server, as
    /// browsers do.
    pub resume_sessions: bool,
    pub client_cert: Option<ClientCert>,
    /// When to use HTTP/3 (profiles with a `[quic]` section, no proxy).
    pub http3: Http3Mode,
}

/// When a session uses HTTP/3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Http3Mode {
    /// Never.
    Off,
    /// Like a browser: after a server announces it (`Alt-Svc: h3=...`), a
    /// QUIC connection opens in the background and later requests use it.
    #[default]
    Auto,
    /// Straight to HTTP/3 for every https request, without waiting for an
    /// announcement (like Chrome's `--origin-to-force-quic-on`).
    Always,
}

/// How long an origin whose QUIC connection failed is left on TCP (Chrome
/// marks such an alternative service "broken" for 5 minutes at first).
const H3_BROKEN_FOR: Duration = Duration::from_secs(300);

/// Auto mode, an announced server without an open QUIC connection: how long
/// a request waits for the one it starts before going over TCP (Chrome races
/// the two). A resumed connection with 0-RTT is ready at once.
const H3_RACE: Duration = Duration::from_millis(250);

#[derive(Default)]
struct H3State {
    conns: HashMap<String, Arc<H3Connection>>,
    /// Origin (`host:port`) -> (UDP port, until when the announcement holds).
    alt_svc: HashMap<String, (u16, Instant)>,
    broken: HashMap<String, Instant>,
    connecting: HashSet<String>,
    /// Origins already given a second chance after a certificate failure.
    chain_retry: HashSet<String>,
}

/// The `h3` entry of an Alt-Svc value for the same host: (port, max age),
/// or `Some((0, 0))` for `clear`.
fn parse_alt_svc(value: &str) -> Option<(u16, u64)> {
    if value.trim() == "clear" {
        return Some((0, 0));
    }
    for entry in value.split(',') {
        let mut parts = entry.split(';').map(str::trim);
        let Some((proto, authority)) = parts.next().and_then(|p| p.split_once('=')) else { continue };
        if proto.trim() != "h3" {
            continue;
        }
        let authority = authority.trim().trim_matches('"');
        let (host, port) = authority.rsplit_once(':')?;
        if !host.is_empty() {
            continue; // another host: not followed
        }
        let port: u16 = port.parse().ok()?;
        let ma = parts
            .find_map(|p| p.strip_prefix("ma=").and_then(|v| v.parse().ok()))
            .unwrap_or(86_400);
        return Some((port, ma));
    }
    None
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            verify: true,
            proxy: None,
            timeout: Duration::from_secs(30),
            follow_redirects: true,
            max_redirects: 10,
            retries: 0,
            resume_sessions: true,
            client_cert: None,
            http3: Http3Mode::Auto,
        }
    }
}

/// Options for [`Session::websocket`].
#[derive(Debug, Clone, Default)]
pub struct WebSocketOptions {
    /// Subprotocols to ask for (`Sec-WebSocket-Protocol`).
    pub protocols: Vec<String>,
    /// The page the script runs on, for `Origin` and `Sec-Fetch-Site`.
    pub origin: Option<String>,
    /// Extra or replacement headers.
    pub headers: Vec<(String, String)>,
    pub proxy: Option<String>,
    /// Limit for the handshake.
    pub timeout: Option<Duration>,
}

/// Chrome's upgrade request, for profiles without a measured `[websocket]`.
fn default_websocket_headers() -> Vec<(String, String)> {
    [
        ("Host", "{host}"),
        ("Connection", "Upgrade"),
        ("Pragma", "no-cache"),
        ("Cache-Control", "no-cache"),
        ("User-Agent", "{user-agent}"),
        ("Upgrade", "websocket"),
        ("Origin", "{origin}"),
        ("Sec-WebSocket-Version", "13"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Accept-Language", "{accept-language}"),
        ("Cookie", "{cookie}"),
        ("Sec-WebSocket-Key", "{key}"),
        ("Sec-WebSocket-Extensions", "permessage-deflate; client_max_window_bits"),
        ("Sec-WebSocket-Protocol", "{protocols}"),
    ]
    .into_iter()
    .map(|(n, v)| (n.to_string(), v.to_string()))
    .collect()
}

/// What kind of browser request to imitate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequestKind {
    /// A page load: typing a URL, clicking a link, submitting a form.
    #[default]
    Navigate,
    /// A script `fetch()` / XHR from a page.
    Fetch,
}

#[derive(Debug, Clone, Default)]
pub struct RequestOptions {
    pub kind: RequestKind,
    /// Extra headers. A header the profile already sends keeps its position and
    /// takes this value; new ones go where the browser puts them.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// The page this request comes from. Without it a navigation looks typed
    /// into the address bar (`sec-fetch-site: none`) and a fetch looks sent
    /// from a page on the same origin.
    pub referer: Option<String>,
    /// Overrides the session's timeout for this request.
    pub timeout: Option<Duration>,
    /// Overrides the session's `follow_redirects` for this request.
    pub follow_redirects: Option<bool>,
    /// A different proxy for this request (same syntax as the session's).
    pub proxy: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    /// Final URL, after redirects.
    pub url: String,
    pub http_version: &'static str,
    pub headers: Vec<(String, String)>,
    /// Decoded body (gzip, br, zstd, deflate undone).
    pub body: Vec<u8>,
    /// URLs that redirected, in order.
    pub history: Vec<String>,
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let name = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.as_str())
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A response whose body is read as it arrives.
pub struct StreamingResponse {
    pub status: u16,
    pub url: String,
    pub http_version: &'static str,
    pub headers: Vec<(String, String)>,
    pub history: Vec<String>,
    pub body: Body,
}

impl StreamingResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        find_header(&self.headers, name)
    }
}

/// A cookie in the session's jar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieInfo {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
}

/// Idle HTTP/1.1 connections are closed after this, like Chrome's used-socket
/// timeout.
const H1_IDLE: Duration = Duration::from_secs(300);
/// Most idle HTTP/1.1 connections kept per server (Chrome opens up to 6).
const H1_MAX_IDLE: usize = 6;

#[derive(Default)]
struct Pool {
    h2: HashMap<String, SendRequest<Bytes>>,
    h1: HashMap<String, Vec<(h1::Conn, Instant)>>,
}

impl Pool {
    fn take_h1(&mut self, key: &str) -> Option<h1::Conn> {
        let idle = self.h1.get_mut(key)?;
        while let Some((conn, since)) = idle.pop() {
            if since.elapsed() < H1_IDLE {
                return Some(conn);
            }
        }
        None
    }

    fn put_h1(&mut self, key: String, conn: h1::Conn) {
        let idle = self.h1.entry(key).or_default();
        idle.retain(|(_, since)| since.elapsed() < H1_IDLE);
        if idle.len() < H1_MAX_IDLE {
            idle.push((conn, Instant::now()));
        }
    }
}

type SharedPool = Arc<Mutex<Pool>>;

fn lock(pool: &SharedPool) -> std::sync::MutexGuard<'_, Pool> {
    pool.lock().unwrap_or_else(|e| e.into_inner())
}

struct Inner {
    profile: Profile,
    tls: TlsConnector,
    /// For WebSocket connections: the browser opens them with other TLS
    /// settings (HTTP/1.1 ALPN), sharing the saved sessions.
    ws_tls: TlsConnector,
    proxy: Option<Proxy>,
    config: SessionConfig,
    cookies: Mutex<CookieStore>,
    pool: SharedPool,
    /// One connection attempt at a time per server, so concurrent requests
    /// share a new HTTP/2 connection the way a browser does.
    connecting: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Servers known to answer with HTTP/1.1 only: their connections open in
    /// parallel, at most [`H1_PER_HOST`] requests at a time, as in browsers.
    h1_hosts: Mutex<HashMap<String, Arc<tokio::sync::Semaphore>>>,
    /// HTTP/3: `None` when the profile has no `[quic]` or it is turned off.
    quic: Option<QuicClient>,
    h3: Mutex<H3State>,
    /// Signalled when a background QUIC connection attempt ends.
    h3_done: tokio::sync::Notify,
}

/// Browsers' limit of HTTP/1.1 connections per server.
const H1_PER_HOST: usize = 6;

/// Held while an HTTP/1.1 request is in flight (until its body is read).
type Slot = Option<Arc<tokio::sync::OwnedSemaphorePermit>>;

/// Cheap to clone; clones share cookies and connections.
#[derive(Clone)]
pub struct Session {
    inner: Arc<Inner>,
}

/// What a single hop returned.
pub(crate) struct Hop {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub version: &'static str,
    pub raw_body: tokio::sync::mpsc::Receiver<Result<Bytes>>,
}

fn idempotent(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE" | "TRACE")
}

impl Session {
    pub fn new(profile: Profile, config: SessionConfig) -> Result<Self> {
        let options = TlsOptions {
            verify: config.verify,
            resume_sessions: config.resume_sessions,
            client_cert: config.client_cert.clone(),
        };
        let tls = TlsConnector::with_options(&profile, &options)?;
        let ws_tls = tls.for_websocket(&profile, &options)?;
        let proxy = config.proxy.as_deref().map(Proxy::parse).transpose()?;
        let quic = if config.http3 == Http3Mode::Off {
            None
        } else {
            QuicClient::new(&profile, &options)?
        };
        Ok(Self {
            inner: Arc::new(Inner {
                profile,
                tls,
                ws_tls,
                proxy,
                config,
                cookies: Mutex::new(CookieStore::default()),
                pool: SharedPool::default(),
                connecting: tokio::sync::Mutex::new(HashMap::new()),
                h1_hosts: Mutex::new(HashMap::new()),
                quic,
                h3: Mutex::new(H3State::default()),
                h3_done: tokio::sync::Notify::new(),
            }),
        })
    }

    pub fn profile(&self) -> &Profile {
        &self.inner.profile
    }

    pub fn config(&self) -> &SessionConfig {
        &self.inner.config
    }

    /// Closes idle connections and forgets TLS sessions (cookies stay).
    pub fn close(&self) {
        let mut pool = lock(&self.inner.pool);
        pool.h2.clear();
        pool.h1.clear();
        drop(pool);
        self.inner.tls.clear_sessions();
        self.inner.h1_hosts.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if let Some(q) = &self.inner.quic {
            q.clear_sessions();
        }
        self.close_h3();
    }

    /// Closes idle connections but keeps TLS sessions, so the next connection
    /// resumes the previous session like a browser opening a new socket.
    pub fn close_connections(&self) {
        let mut pool = lock(&self.inner.pool);
        pool.h2.clear();
        pool.h1.clear();
        drop(pool);
        self.close_h3();
    }

    fn close_h3(&self) {
        let conns: Vec<_> = self.h3_state().conns.drain().map(|(_, c)| c).collect();
        for c in conns {
            c.close();
        }
    }

    fn h3_state(&self) -> std::sync::MutexGuard<'_, H3State> {
        self.inner.h3.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remembers an `Alt-Svc: h3=...` announcement from an https response
    /// and, like Chrome, opens the QUIC connection in the background right
    /// away, so the next requests can use it.
    fn note_alt_svc(&self, url: &Url, headers: &[(String, String)], proxied: bool) {
        if self.inner.quic.is_none() || proxied || url.scheme() != "https" {
            return;
        }
        let Some(value) = find_header(headers, "alt-svc") else { return };
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else { return };
        let origin = format!("{host}:{port}");
        let udp_port = {
            let mut st = self.h3_state();
            match parse_alt_svc(value) {
                Some((0, 0)) => {
                    st.alt_svc.remove(&origin);
                    return;
                }
                Some((p, ma)) => {
                    st.alt_svc.insert(origin.clone(), (p, Instant::now() + Duration::from_secs(ma)));
                    p
                }
                None => return,
            }
        };
        if self.inner.config.http3 == Http3Mode::Auto {
            self.spawn_h3(host, &origin, udp_port);
        }
    }

    /// Opens a QUIC connection to `origin` in the background, unless one is
    /// open, opening, or the origin is marked broken. `true` when this call
    /// started one.
    fn spawn_h3(&self, host: &str, origin: &str, udp_port: u16) -> bool {
        {
            let mut st = self.h3_state();
            if st.conns.get(origin).is_some_and(|c| c.is_usable())
                || st.broken.get(origin).is_some_and(|until| *until > Instant::now())
                || !st.connecting.insert(origin.to_string())
            {
                return false;
            }
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            self.h3_state().connecting.remove(origin);
            return false;
        };
        let s = self.clone();
        let (host, origin) = (host.to_string(), origin.to_string());
        rt.spawn(async move {
            let r = s.connect_h3(&host, udp_port).await;
            let mut st = s.h3_state();
            st.connecting.remove(&origin);
            match r {
                Ok(c) => {
                    st.conns.insert(origin, c);
                }
                Err(_) => {
                    st.broken.insert(origin, Instant::now() + H3_BROKEN_FOR);
                }
            }
            drop(st);
            s.inner.h3_done.notify_waiters();
        });
        true
    }

    /// The HTTP/3 connection to use for this request, if any. `Auto`: an
    /// open one (see [`Self::note_alt_svc`]); `Always`: opened now.
    async fn h3_for(&self, host: &str, port: u16) -> Option<Arc<H3Connection>> {
        self.inner.quic.as_ref()?;
        let origin = format!("{host}:{port}");
        let reopen = {
            let mut st = self.h3_state();
            if let Some(c) = st.conns.get(&origin) {
                if c.is_usable() {
                    return Some(c.clone());
                }
                st.conns.remove(&origin);
            }
            if st.broken.get(&origin).is_some_and(|until| *until > Instant::now()) {
                return None;
            }
            if self.inner.config.http3 != Http3Mode::Always {
                // A known announcement whose connection went away: reopen it
                // (below), and use it if it is up quickly.
                match st.alt_svc.get(&origin) {
                    Some(&(p, until)) if until > Instant::now() => Some(p),
                    _ => return None,
                }
            } else {
                None
            }
        };
        if let Some(udp_port) = reopen {
            return self.race_h3(host, &origin, udp_port).await;
        }
        // Always: connect now, one attempt at a time per server.
        let gate = {
            let mut map = self.inner.connecting.lock().await;
            map.entry(format!("h3|{origin}")).or_default().clone()
        };
        let _guard = gate.lock().await;
        if let Some(c) = self.h3_state().conns.get(&origin).filter(|c| c.is_usable()) {
            return Some(c.clone());
        }
        match self.connect_h3(host, port).await {
            Ok(c) => {
                self.h3_state().conns.insert(origin, c.clone());
                Some(c)
            }
            Err(e) => {
                // A chain without its intermediate (see learn_intermediates):
                // this request goes over TCP, which learns it, and the next
                // one tries QUIC again.
                let mut st = self.h3_state();
                let retry = e.to_string().contains("CERTIFICATE_VERIFY_FAILED") && st.chain_retry.insert(origin.clone());
                if !retry {
                    st.broken.insert(origin, Instant::now() + H3_BROKEN_FOR);
                }
                None
            }
        }
    }

    /// Auto mode: opens a QUIC connection to `origin` and waits up to
    /// [`H3_RACE`] for it (a resumed one with 0-RTT is ready at once); past
    /// that the request goes over TCP and the connection keeps opening.
    async fn race_h3(&self, host: &str, origin: &str, udp_port: u16) -> Option<Arc<H3Connection>> {
        let done = self.inner.h3_done.notified();
        tokio::pin!(done);
        done.as_mut().enable();
        if !self.spawn_h3(host, origin, udp_port) {
            return None;
        }
        let deadline = tokio::time::Instant::now() + H3_RACE;
        loop {
            let (ready, connecting) = {
                let st = self.h3_state();
                (st.conns.get(origin).filter(|c| c.is_usable()).cloned(), st.connecting.contains(origin))
            };
            if ready.is_some() || !connecting {
                return ready;
            }
            if tokio::time::timeout_at(deadline, done.as_mut()).await.is_err() {
                return None;
            }
            done.set(self.inner.h3_done.notified());
            done.as_mut().enable();
        }
    }

    async fn connect_h3(&self, host: &str, port: u16) -> Result<Arc<H3Connection>> {
        let quic = self.inner.quic.as_ref().ok_or(ClientError::ConnectionClosed)?;
        let addr = tokio::net::lookup_host((host, port))
            .await?
            .next()
            .ok_or_else(|| ClientError::Protocol(format!("no address for {host}")))?;
        quic.connect(host, addr, self.inner.config.timeout.min(Duration::from_secs(10))).await
    }

    async fn h3_request(
        &self,
        conn: &Arc<H3Connection>,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<Bytes>,
    ) -> Result<Hop> {
        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let authority = h1::authority(url);
        let (tx, rx) = body::channel();
        let (status, headers) = conn
            .request(method, url.scheme(), &authority, path, headers, body, tx, self.inner.config.timeout)
            .await?;
        Ok(Hop { status, headers, version: "HTTP/3", raw_body: rx })
    }

    /// Opens a WebSocket the way a page on `origin` (default: the server's
    /// own origin) would, with the profile's TLS and upgrade request.
    pub async fn websocket(&self, url: &str, opts: WebSocketOptions) -> Result<WebSocket> {
        let timeout = opts.timeout.unwrap_or(self.inner.config.timeout);
        tokio::time::timeout(timeout, self.websocket_inner(url, opts))
            .await
            .map_err(|_| ClientError::Timeout(timeout))?
    }

    async fn websocket_inner(&self, url: &str, opts: WebSocketOptions) -> Result<WebSocket> {
        let mut url = Url::parse(url).map_err(|_| ClientError::InvalidUrl(url.to_string()))?;
        let https = match url.scheme() {
            "wss" | "https" => true,
            "ws" | "http" => false,
            other => {
                return Err(ClientError::InvalidUrl(format!("unsupported scheme {other:?} for a WebSocket")))
            }
        };
        let _ = url.set_scheme(if https { "https" } else { "http" });
        let host = url
            .host_str()
            .ok_or_else(|| ClientError::InvalidUrl(url.to_string()))?
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = url.port_or_known_default().unwrap_or(if https { 443 } else { 80 });
        let origin = match opts.origin.as_deref() {
            Some(o) => Url::parse(o).map_err(|_| ClientError::InvalidUrl(o.to_string()))?,
            None => origin_page(&url),
        };
        let key = ws::new_key()?;
        let headers = self.websocket_headers(&url, &origin, &key, &opts.protocols, &opts.headers);

        let proxy = match opts.proxy.as_deref() {
            Some(p) => Some(Proxy::parse(p)?),
            None => self.inner.proxy.clone(),
        };
        let tcp = net::connect(proxy.as_ref(), &host, port).await?;
        let io: Box<dyn h1::Io> = if https {
            Box::new(self.inner.ws_tls.connect_async(&host, tcp).await?)
        } else {
            Box::new(tcp)
        };
        let mut conn = h1::Conn::new(io);
        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let mut head = format!("GET {path} HTTP/1.1\r\n");
        for (name, value) in &headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        {
            use tokio::io::AsyncWriteExt;
            conn.io.write_all(head.as_bytes()).await?;
            conn.io.flush().await?;
        }
        let response = h1::read_head(&mut conn).await?;
        self.store_cookies(&url, &response.headers);
        let get = |name: &str| find_header(&response.headers, name).map(str::to_string);
        if response.status != 101 {
            return Err(ClientError::WebSocket(format!(
                "the server answered {} instead of 101 Switching Protocols",
                response.status
            )));
        }
        if get("sec-websocket-accept").as_deref() != Some(ws::accept_key(&key).as_str()) {
            return Err(ClientError::WebSocket("wrong Sec-WebSocket-Accept".into()));
        }
        let extensions = get("sec-websocket-extensions");
        let deflate = DeflateParams::from_response(extensions.as_deref());
        let buffered = h1::take_buffered(&mut conn);
        Ok(WebSocket::new(conn.io, buffered, deflate, get("sec-websocket-protocol"), extensions))
    }

    /// The upgrade request's headers, in the profile's order.
    fn websocket_headers(
        &self,
        url: &Url,
        origin: &Url,
        key: &str,
        protocols: &[String],
        extra: &[(String, String)],
    ) -> Vec<(String, String)> {
        let profile = &self.inner.profile;
        let template = profile
            .websocket
            .as_ref()
            .map(|w| w.headers.clone())
            .unwrap_or_else(default_websocket_headers);
        let navigate = profile.headers.as_ref().map(|h| h.navigate.as_slice()).unwrap_or_default();
        let from_extra = |name: &str| {
            extra.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone())
        };
        let from_profile = |name: &str| from_extra(name).or_else(|| find_header(navigate, name).map(str::to_string));
        let cookie = self.cookie_header(url);
        let origin_value = origin.origin().ascii_serialization();
        let mut out = Vec::new();
        for (name, value) in template {
            let lower = name.to_ascii_lowercase();
            let value = match value.as_str() {
                "{host}" => Some(h1::authority(url)),
                "{origin}" => Some(origin_value.clone()),
                "{cookie}" => (!cookie.is_empty()).then(|| cookie.clone()),
                "{key}" => Some(key.to_string()),
                "{protocols}" => (!protocols.is_empty()).then(|| protocols.join(", ")),
                "{sec-fetch-site}" => Some(sec_fetch_site(Some(origin), url).as_str().to_string()),
                "{user-agent}" => from_profile("user-agent"),
                "{accept-language}" => from_profile("accept-language"),
                _ => Some(from_extra(&lower).unwrap_or(value)),
            };
            if let Some(v) = value {
                out.push((name, v));
            }
        }
        // Extra headers the template does not have go last.
        for (name, value) in extra {
            if !out.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
                out.push((name.clone(), value.clone()));
            }
        }
        out
    }

    /// Sends a request like the profile's browser would, following redirects,
    /// and reads the whole body.
    pub async fn request(&self, method: &str, url: &str, opts: RequestOptions) -> Result<Response> {
        let timeout = opts.timeout.unwrap_or(self.inner.config.timeout);
        let work = async {
            let r = self.request_streaming(method, url, opts).await?;
            let body = r.body.collect().await?;
            Ok(Response {
                status: r.status,
                url: r.url,
                http_version: r.http_version,
                headers: r.headers,
                body,
                history: r.history,
            })
        };
        tokio::time::timeout(timeout, work)
            .await
            .map_err(|_| ClientError::Timeout(timeout))?
    }

    /// Like [`Session::request`], but returns as soon as the headers arrive;
    /// read the body from [`StreamingResponse::body`].
    pub async fn request_streaming(
        &self,
        method: &str,
        url: &str,
        opts: RequestOptions,
    ) -> Result<StreamingResponse> {
        let mut url = Url::parse(url).map_err(|_| ClientError::InvalidUrl(url.to_string()))?;
        let mut method = method.to_ascii_uppercase();
        let mut body = opts.body.map(Bytes::from);
        let mut extra = opts.headers;
        let initiator = match (&opts.referer, opts.kind) {
            (Some(r), _) => Some(Url::parse(r).map_err(|_| ClientError::InvalidUrl(r.clone()))?),
            (None, RequestKind::Fetch) => Some(origin_page(&url)),
            (None, RequestKind::Navigate) => None,
        };
        let mut site = sec_fetch_site(initiator.as_ref(), &url);
        let mut history = Vec::new();
        let timeout = opts.timeout.unwrap_or(self.inner.config.timeout);
        let follow = opts
            .follow_redirects
            .unwrap_or(self.inner.config.follow_redirects);
        let proxy_override = opts.proxy.as_deref().map(Proxy::parse).transpose()?;
        let (proxy, proxy_key) = match (&proxy_override, &opts.proxy) {
            (Some(p), Some(text)) => (Some(p), text.clone()),
            _ => (
                self.inner.proxy.as_ref(),
                self.inner.config.proxy.clone().unwrap_or_default(),
            ),
        };

        loop {
            let headers = self.build_headers(
                opts.kind,
                &method,
                &url,
                initiator.as_ref(),
                site,
                body.as_ref().map(|b| b.len()),
                &extra,
            );
            let hop = self
                .send_with_retries(&method, &url, &headers, body.clone(), proxy, &proxy_key, timeout)
                .await?;
            self.store_cookies(&url, &hop.headers);
            self.note_alt_svc(&url, &hop.headers, proxy.is_some());

            let location = find_header(&hop.headers, "location").map(str::to_string);
            if let (true, true, Some(loc)) = (
                follow,
                matches!(hop.status, 301 | 302 | 303 | 307 | 308),
                location,
            ) {
                if history.len() >= self.inner.config.max_redirects {
                    return Err(ClientError::TooManyRedirects(
                        self.inner.config.max_redirects,
                    ));
                }
                // Read the (small) redirect body so the connection can be reused.
                drain(hop.raw_body, timeout).await;
                let next = url
                    .join(&loc)
                    .map_err(|_| ClientError::InvalidUrl(loc.clone()))?;
                history.push(url.to_string());
                if hop.status == 303 && method != "HEAD"
                    || matches!(hop.status, 301 | 302) && method == "POST"
                {
                    method = "GET".into();
                    body = None;
                    extra.retain(|(n, _)| !n.eq_ignore_ascii_case("content-type"));
                }
                // A redirect chain is as "far" as its farthest hop (Fetch Metadata spec).
                if initiator.is_some() {
                    site = site.max(sec_fetch_site(initiator.as_ref(), &next));
                }
                url = next;
                continue;
            }

            let body = Body::new(
                hop.raw_body,
                find_header(&hop.headers, "content-encoding"),
                timeout,
            )?;
            return Ok(StreamingResponse {
                status: hop.status,
                url: url.to_string(),
                http_version: hop.version,
                headers: hop.headers,
                history,
                body,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_headers(
        &self,
        kind: RequestKind,
        method: &str,
        url: &Url,
        initiator: Option<&Url>,
        site: Site,
        body_len: Option<usize>,
        extra: &[(String, String)],
    ) -> Vec<(String, String)> {
        let (mut list, hint) = self
            .inner
            .profile
            .headers
            .as_ref()
            .map(|h| match kind {
                RequestKind::Navigate => (h.navigate.clone(), h.navigate_order.as_slice()),
                RequestKind::Fetch => (h.fetch.clone(), h.fetch_order.as_slice()),
            })
            .unwrap_or_default();
        // Where to put a header the base list lacks: where the captured
        // browser put it (`hint`), else next to Chrome's usual neighbours.
        let place =
            |list: &mut Vec<(String, String)>, item: (String, String), fallback: &[&str]| {
                if !place_by_hint(list, hint, &item) {
                    insert_before(list, fallback, item);
                }
            };

        set_value(&mut list, "sec-fetch-site", site.as_str());
        if let Some(referer) = initiator.and_then(|i| referer_value(i, url)) {
            place(&mut list, ("referer".into(), referer), &["accept-encoding"]);
        }
        let unsafe_method = method != "GET" && method != "HEAD";
        let needs_origin = match kind {
            RequestKind::Fetch => unsafe_method || site != Site::SameOrigin,
            RequestKind::Navigate => method == "POST",
        };
        if needs_origin {
            let origin = initiator
                .map(|i| i.origin().ascii_serialization())
                .unwrap_or_else(|| "null".into());
            place(
                &mut list,
                ("origin".into(), origin),
                &["sec-fetch-site", "accept-encoding"],
            );
        }
        if let Some(n) = body_len {
            let item = ("content-length".to_string(), n.to_string());
            if !place_by_hint(&mut list, hint, &item) {
                list.insert(0, item);
            }
        }
        let cookie = self.cookie_header(url);
        if !cookie.is_empty() {
            place(&mut list, ("cookie".into(), cookie), &["priority"]);
        }
        for (name, value) in extra {
            let name = name.to_ascii_lowercase();
            if name == "host" {
                continue;
            }
            match list.iter_mut().find(|(n, _)| *n == name) {
                Some(entry) => entry.1 = value.clone(),
                None => place(
                    &mut list,
                    (name, value.clone()),
                    &["accept-encoding", "priority"],
                ),
            }
        }
        // The hints were measured on a fetch() POST with a body and on a GET page
        // load. For requests of that shape, follow the measured order for every
        // header: Safari reorders even its usual headers on a POST.
        let same_shape = match kind {
            RequestKind::Fetch => body_len.is_some(),
            RequestKind::Navigate => body_len.is_none(),
        };
        if same_shape {
            order_by_hint(&mut list, hint);
        }
        list
    }


    #[allow(clippy::too_many_arguments)]
    async fn send_with_retries(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<Bytes>,
        proxy: Option<&Proxy>,
        proxy_key: &str,
        timeout: Duration,
    ) -> Result<Hop> {
        let attempts = if idempotent(method) {
            1 + self.inner.config.retries
        } else {
            1
        };
        let mut attempt = 0;
        loop {
            let send = self.send_once(method, url, headers, body.clone(), proxy, proxy_key);
            let result = tokio::time::timeout(timeout, send)
                .await
                .unwrap_or(Err(ClientError::Timeout(timeout)));
            attempt += 1;
            match result {
                Err(e) if attempt < attempts && e.is_retryable() => {
                    tokio::time::sleep(Duration::from_millis(250 << (attempt - 1).min(4))).await;
                }
                other => return other,
            }
        }
    }

    async fn send_once(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<Bytes>,
        proxy: Option<&Proxy>,
        proxy_key: &str,
    ) -> Result<Hop> {
        let host = url
            .host_str()
            .ok_or_else(|| ClientError::InvalidUrl(url.to_string()))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = url
            .port_or_known_default()
            .ok_or_else(|| ClientError::InvalidUrl(url.to_string()))?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            other => {
                return Err(ClientError::InvalidUrl(format!(
                    "unsupported scheme {other:?} in {url}"
                )))
            }
        };
        let key = format!("{proxy_key}|{}://{host}:{port}", url.scheme());

        // HTTP/3, when announced (or always, if asked) and there is no proxy:
        // browsers do not send QUIC through proxies.
        if https && proxy.is_none() && self.inner.quic.is_some() {
            if let Some(conn) = self.h3_for(host, port).await {
                match self.h3_request(&conn, method, url, headers, body.clone()).await {
                    // A 0-RTT request whose handshake then failed (only GET
                    // and HEAD go early): like Chrome, send it over TCP and
                    // leave QUIC for this server for a while.
                    Err(_) if conn.handshake_failed() => {
                        let origin = format!("{host}:{port}");
                        let mut st = self.h3_state();
                        st.conns.remove(&origin);
                        st.broken.insert(origin, Instant::now() + H3_BROKEN_FOR);
                    }
                    r => return r,
                }
            }
        }

        // An HTTP/1.1-only server: wait for one of its request slots, then
        // reuse an idle connection or open one, without the HTTP/2 gate.
        if let Some(sem) = self.h1_semaphore(&key, !https) {
            return self.send_h1(sem, key, method, url, headers, body, proxy, (host, port, https)).await;
        }

        // A reused connection may have been closed by the server while idle.
        // Like Chrome, resend on a fresh connection when nothing came back.
        if let Some(r) = self.try_pooled(&key, method, url, headers, body.clone(), None).await {
            return r;
        }

        let gate = {
            let mut map = self.inner.connecting.lock().await;
            map.entry(key.clone()).or_default().clone()
        };
        let guard = gate.lock().await;
        // The request that held the gate may have found an HTTP/1.1-only server.
        if let Some(sem) = self.h1_semaphore(&key, false) {
            drop(guard);
            return self.send_h1(sem, key, method, url, headers, body, proxy, (host, port, https)).await;
        }
        // Another request may have opened an HTTP/2 connection meanwhile.
        let shared = lock(&self.inner.pool).h2.get(&key).cloned();
        if let Some(sender) = shared {
            drop(guard);
            return self.h2_request(&sender, method, url, headers, body).await;
        }
        let tcp = net::connect(proxy, host, port).await?;
        let tls = self.inner.tls.connect_async(host, tcp).await?;
        if tls.ssl().selected_alpn_protocol() == Some(b"h2".as_slice()) {
            let sender = h2conn::handshake(self.inner.profile.http2.as_ref(), tls).await?;
            lock(&self.inner.pool).h2.insert(key, sender.clone());
            drop(guard);
            self.h2_request(&sender, method, url, headers, body).await
        } else {
            // HTTP/1.1 only: from now on its requests skip the gate.
            let sem = self.h1_semaphore(&key, true).expect("just added");
            drop(guard);
            let slot: Slot = Some(Arc::new(sem.acquire_owned().await.expect("never closed")));
            let conn = h1::Conn::new(Box::new(tls));
            self.h1_request(conn, key, method, url, headers, body, slot).await
        }
    }

    /// Sends to an HTTP/1.1-only server: waits for one of its request slots,
    /// then reuses an idle connection or opens a new one.
    #[allow(clippy::too_many_arguments)]
    async fn send_h1(
        &self,
        sem: Arc<tokio::sync::Semaphore>,
        key: String,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<Bytes>,
        proxy: Option<&Proxy>,
        (host, port, https): (&str, u16, bool),
    ) -> Result<Hop> {
        let slot: Slot = Some(Arc::new(sem.acquire_owned().await.expect("never closed")));
        if let Some(r) = self.try_pooled(&key, method, url, headers, body.clone(), slot.clone()).await {
            return r;
        }
        let tcp = net::connect(proxy, host, port).await?;
        let io: Box<dyn h1::Io> = if https {
            Box::new(self.inner.tls.connect_async(host, tcp).await?)
        } else {
            Box::new(tcp)
        };
        self.h1_request(h1::Conn::new(io), key, method, url, headers, body, slot).await
    }

    /// The request slots of an HTTP/1.1-only server; `add` registers one.
    fn h1_semaphore(&self, key: &str, add: bool) -> Option<Arc<tokio::sync::Semaphore>> {
        let mut hosts = self.inner.h1_hosts.lock().unwrap_or_else(|e| e.into_inner());
        if add {
            Some(
                hosts
                    .entry(key.to_string())
                    .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(H1_PER_HOST)))
                    .clone(),
            )
        } else {
            hosts.get(key).cloned()
        }
    }

    /// Sends on an idle pooled connection. `None` means there was none, or it
    /// turned out dead before answering.
    async fn try_pooled(
        &self,
        key: &str,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<Bytes>,
        slot: Slot,
    ) -> Option<Result<Hop>> {
        let sender = lock(&self.inner.pool).h2.get(key).cloned();
        if let Some(sender) = sender {
            match self.h2_request(&sender, method, url, headers, body.clone()).await {
                Ok(hop) => return Some(Ok(hop)),
                Err(e) => {
                    lock(&self.inner.pool).h2.remove(key);
                    if !(idempotent(method) || matches!(e, ClientError::Http2(_))) {
                        return Some(Err(e));
                    }
                }
            }
        }
        loop {
            let conn = lock(&self.inner.pool).take_h1(key)?;
            match self
                .h1_request(conn, key.to_string(), method, url, headers, body.clone(), slot.clone())
                .await
            {
                Err(ClientError::ConnectionClosed) => continue,
                Err(ClientError::Io(_)) if idempotent(method) => continue,
                other => return Some(other),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn h1_request(
        &self,
        mut conn: h1::Conn,
        key: String,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<Bytes>,
        slot: Slot,
    ) -> Result<Hop> {
        let head = h1::send(&mut conn, method, url, headers, body.as_deref()).await?;
        let framing = h1::framing(method, &head)?;
        let reusable = h1::reusable(&head, framing);
        let (tx, rx) = body::channel();
        let pool = self.inner.pool.clone();
        if framing == h1::Framing::Empty {
            if reusable {
                lock(&pool).put_h1(key, conn);
            }
        } else {
            tokio::spawn(async move {
                let _slot = slot; // free once the body is read
                match h1::read_body(&mut conn, framing, &tx).await {
                    Ok(true) if reusable => lock(&pool).put_h1(key, conn),
                    Ok(_) => {}
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                    }
                }
            });
        }
        Ok(Hop {
            status: head.status,
            headers: head.headers,
            version: "HTTP/1.1",
            raw_body: rx,
        })
    }

    async fn h2_request(
        &self,
        sender: &SendRequest<Bytes>,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<Bytes>,
    ) -> Result<Hop> {
        let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
        let uri = format!("{}://{}{}", url.scheme(), h1::authority(url), path);
        let mut request = http::Request::builder()
            .method(method)
            .uri(uri)
            .version(http::Version::HTTP_2)
            .body(())
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        for (name, value) in headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| ClientError::Protocol(format!("invalid header name {name:?}")))?;
            let value = HeaderValue::from_str(value)
                .map_err(|_| ClientError::Protocol(format!("invalid value for header {name}")))?;
            request.headers_mut().append(name, value);
        }
        let (tx, rx) = body::channel();
        let parts = h2conn::send(sender, request, body, tx).await?;
        let headers = parts
            .headers
            .iter()
            .map(|(n, v)| {
                (
                    n.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        Ok(Hop {
            status: parts.status.as_u16(),
            headers,
            version: "HTTP/2",
            raw_body: rx,
        })
    }

    fn cookie_header(&self, url: &Url) -> String {
        let store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        store
            .get_request_values(url)
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn store_cookies(&self, url: &Url, headers: &[(String, String)]) {
        let mut store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        for (_, value) in headers.iter().filter(|(n, _)| n == "set-cookie") {
            if let Ok(cookie) = RawCookie::parse(value.clone()) {
                let _ = store.insert_raw(&cookie, url);
            }
        }
    }

    /// Cookies currently in the jar (expired ones left out).
    pub fn cookies(&self) -> Vec<CookieInfo> {
        let store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        store
            .iter_unexpired()
            .map(|c| CookieInfo {
                name: c.name().to_string(),
                value: c.value().to_string(),
                domain: c.domain().unwrap_or_default().to_string(),
                path: c.path().unwrap_or("/").to_string(),
            })
            .collect()
    }

    /// Adds a cookie as if `url` had sent `set_cookie` (a `Set-Cookie` value).
    pub fn set_cookie(&self, url: &str, set_cookie: &str) -> Result<()> {
        let url = Url::parse(url).map_err(|_| ClientError::InvalidUrl(url.to_string()))?;
        let cookie = RawCookie::parse(set_cookie.to_string())
            .map_err(|e| ClientError::Cookies(e.to_string()))?;
        let mut store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        store
            .insert_raw(&cookie, &url)
            .map_err(|e| ClientError::Cookies(e.to_string()))?;
        Ok(())
    }

    pub fn clear_cookies(&self) {
        self.inner
            .cookies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// The whole jar as JSON, session cookies included, to resume later.
    pub fn save_cookies(&self) -> Result<String> {
        let store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        cookie_store::serde::json::save_incl_expired_and_nonpersistent(&store, &mut out)
            .map_err(|e| ClientError::Cookies(e.to_string()))?;
        String::from_utf8(out).map_err(|e| ClientError::Cookies(e.to_string()))
    }

    /// Replaces the jar with one saved by [`Session::save_cookies`].
    pub fn load_cookies(&self, json: &str) -> Result<()> {
        let loaded = cookie_store::serde::json::load_all(json.as_bytes())
            .map_err(|e| ClientError::Cookies(e.to_string()))?;
        *self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner()) = loaded;
        Ok(())
    }
}


/// Reads and drops a body, giving up after `timeout`.
async fn drain(mut rx: tokio::sync::mpsc::Receiver<Result<Bytes>>, timeout: Duration) {
    let _ = tokio::time::timeout(timeout, async { while rx.recv().await.is_some() {} }).await;
}

/// `sec-fetch-site` values, ordered from nearest to farthest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Site {
    None,
    SameOrigin,
    SameSite,
    CrossSite,
}

impl Site {
    pub fn as_str(self) -> &'static str {
        match self {
            Site::None => "none",
            Site::SameOrigin => "same-origin",
            Site::SameSite => "same-site",
            Site::CrossSite => "cross-site",
        }
    }
}

/// Registrable domain, approximated: the last two labels, or three when the
/// second-to-last is a short public suffix part such as `co.uk`.
fn registrable_domain(url: &Url) -> String {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    if matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) {
        return host;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    let keep = if n >= 3 && labels[n - 1].len() == 2 && labels[n - 2].len() <= 3 {
        3
    } else {
        2
    };
    labels[n.saturating_sub(keep)..].join(".")
}

pub fn sec_fetch_site(initiator: Option<&Url>, target: &Url) -> Site {
    match initiator {
        None => Site::None,
        Some(i) if i.origin() == target.origin() => Site::SameOrigin,
        Some(i)
            if i.scheme() == target.scheme()
                && registrable_domain(i) == registrable_domain(target) =>
        {
            Site::SameSite
        }
        Some(_) => Site::CrossSite,
    }
}

/// Referer under Chrome's default `strict-origin-when-cross-origin` policy.
pub fn referer_value(referer: &Url, target: &Url) -> Option<String> {
    if referer.scheme() == "https" && target.scheme() != "https" {
        return None;
    }
    if referer.origin() == target.origin() {
        let mut r = referer.clone();
        r.set_fragment(None);
        let _ = r.set_username("");
        let _ = r.set_password(None);
        Some(r.to_string())
    } else {
        Some(format!("{}/", referer.origin().ascii_serialization()))
    }
}

fn origin_page(url: &Url) -> Url {
    let mut page = url.clone();
    page.set_path("/");
    page.set_query(None);
    page.set_fragment(None);
    page
}

fn set_value(list: &mut [(String, String)], name: &str, value: &str) {
    if let Some(entry) = list.iter_mut().find(|(n, _)| n == name) {
        entry.1 = value.to_string();
    }
}

/// Inserts `item` where `hint` (a captured header order) shows it: before the
/// next header of `hint` already in `list`, or after the previous one. Returns
/// false when `hint` does not mention the header.
fn place_by_hint(
    list: &mut Vec<(String, String)>,
    hint: &[String],
    item: &(String, String),
) -> bool {
    let Some(i) = hint.iter().position(|n| *n == item.0) else {
        return false;
    };
    let pos_of = |name: &String| list.iter().position(|(n, _)| n == name);
    let at = match hint[i + 1..].iter().find_map(pos_of) {
        Some(next) => next,
        None => hint[..i]
            .iter()
            .rev()
            .find_map(pos_of)
            .map_or(list.len(), |prev| prev + 1),
    };
    list.insert(at, item.clone());
    true
}

/// Sorts `list` into `hint`'s order. A header `hint` lacks stays right after
/// the header it follows now.
fn order_by_hint(list: &mut Vec<(String, String)>, hint: &[String]) {
    if hint.is_empty() {
        return;
    }
    let mut last = None;
    let mut keyed: Vec<((Option<usize>, bool, usize), (String, String))> = Vec::with_capacity(list.len());
    for (i, item) in list.drain(..).enumerate() {
        let key = match hint.iter().position(|n| *n == item.0) {
            Some(pos) => {
                last = Some(pos);
                (Some(pos), false, i)
            }
            None => (last, true, i),
        };
        keyed.push((key, item));
    }
    keyed.sort_by_key(|(k, _)| *k);
    list.extend(keyed.into_iter().map(|(_, item)| item));
}

fn insert_before(list: &mut Vec<(String, String)>, anchors: &[&str], item: (String, String)) {
    let pos = anchors
        .iter()
        .find_map(|a| list.iter().position(|(n, _)| n == a))
        .unwrap_or(list.len());
    list.insert(pos, item);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn fetch_site_values() {
        let page = u("https://www.example.com/a");
        assert_eq!(sec_fetch_site(None, &page), Site::None);
        assert_eq!(
            sec_fetch_site(Some(&page), &u("https://www.example.com/b")),
            Site::SameOrigin
        );
        assert_eq!(
            sec_fetch_site(Some(&page), &u("https://api.example.com/")),
            Site::SameSite
        );
        assert_eq!(
            sec_fetch_site(Some(&page), &u("https://other.org/")),
            Site::CrossSite
        );
        assert_eq!(
            sec_fetch_site(Some(&u("https://a.bbc.co.uk/")), &u("https://b.bbc.co.uk/")),
            Site::SameSite
        );
        assert_eq!(
            sec_fetch_site(Some(&u("https://a.co.uk/")), &u("https://b.co.uk/")),
            Site::CrossSite
        );
    }

    #[test]
    fn referer_policy() {
        let page = u("https://shop.example/cart?id=1#top");
        assert_eq!(
            referer_value(&page, &u("https://shop.example/pay")).unwrap(),
            "https://shop.example/cart?id=1"
        );
        assert_eq!(
            referer_value(&page, &u("https://cdn.other/x.js")).unwrap(),
            "https://shop.example/"
        );
        assert_eq!(referer_value(&page, &u("http://shop.example/")), None);
    }

    #[test]
    fn headers_follow_profile_order() {
        let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
        let s = Session::new(profile.clone(), SessionConfig::default()).unwrap();
        s.set_cookie("https://example.com/", "sid=abc; Path=/")
            .unwrap();
        let url = u("https://example.com/next");
        let from = u("https://example.com/start");
        let list = s.build_headers(
            RequestKind::Navigate,
            "GET",
            &url,
            Some(&from),
            Site::SameOrigin,
            None,
            &[
                ("Accept-Language".into(), "ar-EG,ar;q=0.9".into()),
                ("x-test".into(), "1".into()),
            ],
        );
        let names: Vec<&str> = list.iter().map(|(n, _)| n.as_str()).collect();
        let base: Vec<&str> = profile
            .headers
            .as_ref()
            .unwrap()
            .navigate
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        // The profile's headers keep their relative order.
        let kept: Vec<&str> = names.iter().copied().filter(|n| base.contains(n)).collect();
        assert_eq!(kept, base);
        let get = |n: &str| list.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
        assert_eq!(get("sec-fetch-site"), Some("same-origin"));
        assert_eq!(get("referer"), Some("https://example.com/start"));
        assert_eq!(get("cookie"), Some("sid=abc"));
        assert_eq!(get("accept-language"), Some("ar-EG,ar;q=0.9"));
        let pos = |n: &str| names.iter().position(|k| *k == n).unwrap();
        assert!(pos("referer") < pos("accept-encoding"));
        assert!(pos("cookie") < pos("priority"));
        assert!(pos("x-test") < pos("accept-encoding"));
    }

    #[test]
    fn chrome_and_firefox_put_headers_where_they_were_seen_to() {
        for name in ["chrome-159-windows", "firefox-162-windows", "safari-26-macos"] {
            let profile = ja4ke_core::builtin_profile(name).unwrap();
            let hint = profile.headers.as_ref().unwrap().fetch_order.clone();
            let s = Session::new(profile, SessionConfig::default()).unwrap();
            s.set_cookie("https://example.com/", "sid=1; Path=/")
                .unwrap();
            let list = s.build_headers(
                RequestKind::Fetch,
                "POST",
                &u("https://example.com/api"),
                Some(&u("https://example.com/page")),
                Site::SameOrigin,
                Some(2),
                &[("Content-Type".into(), "application/json".into())],
            );
            let names: Vec<String> = list.iter().map(|(n, _)| n.clone()).collect();
            // Same headers as the real browser's POST, in the same order.
            assert_eq!(names, hint, "{name}");
        }
    }

    #[test]
    fn cookie_jar_round_trip() {
        let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
        let s = Session::new(profile.clone(), SessionConfig::default()).unwrap();
        s.set_cookie("https://example.com/", "a=1; Path=/").unwrap();
        let saved = s.save_cookies().unwrap();
        let other = Session::new(profile, SessionConfig::default()).unwrap();
        other.load_cookies(&saved).unwrap();
        assert_eq!(other.cookies().len(), 1);
        assert_eq!(other.cookie_header(&u("https://example.com/x")), "a=1");
    }
}
