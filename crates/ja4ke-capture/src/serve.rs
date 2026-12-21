//! `--serve DIR`: a capture server that stays up and records every browser
//! that opens it, many at once, so anyone can contribute a profile by
//! opening a link.
//!
//! A visitor's page load gets a random token; the page's script sends it with
//! each of its requests (`?t=`), and every connection is filed under the token
//! of the first request on it. So the ClientHellos, the HTTP/2 frames, the
//! requests and the WebSocket handshake of one browser make one profile.
//!
//! With HTTP/3 on (the default), the second page announces it (Alt-Svc) and
//! its script fetches until a fetch comes over HTTP/3; QUIC connections are
//! filed the same way, by the token of their first request, and the capture
//! gets a `[quic]` section.
//!
//! Each finished capture is a line in `DIR/captures.jsonl` and, the first
//! time its fingerprint is seen, `DIR/profiles/<name>-<key>.toml`. No IP
//! address is written anywhere: addresses are held in memory only, for the
//! per-address limit.

use std::collections::HashMap;
use std::io::Write;
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ja4ke_core::clienthello::ClientHello;
use ja4ke_core::profile::Meta;
use ja4ke_core::Profile;
use rustls::ServerConfig;
use sha2::{Digest, Sha256};

use crate::collect::Collector;
use crate::h2::{self, CapturedRequest};
use crate::identify::identify;
use crate::quic::{self, QuicCapture};
use crate::{tls, ws};

pub struct Options {
    pub listen: String,
    pub dir: PathBuf,
    pub config: Arc<ServerConfig>,
    /// The QUIC server's TLS config: HTTP/3 on the same address (UDP).
    pub quic: Option<ServerConfig>,
    /// Connections open at once; more are closed at once.
    pub max_connections: usize,
    /// New visitors per IP address per hour.
    pub per_address: usize,
}

/// Visitors being captured at once.
const MAX_VISITORS: usize = 10_000;
/// After the page load and fetch(), how long to wait for the rest.
const LINGER: Duration = Duration::from_secs(15);
/// A visitor whose page never got that far is dropped after this.
const ABANDON: Duration = Duration::from_secs(120);
/// After the TCP part, how long to wait for HTTP/3 (a browser may never
/// move to it: the page gives up after about 15 tries).
const QUIC_WAIT: Duration = Duration::from_secs(30);
/// After the last HTTP/3 page, for the connection's last frames.
const QUIC_SETTLE: Duration = Duration::from_secs(1);

#[derive(Default)]
struct Visitor {
    capture: Collector,
    /// Its QUIC connections' records, in the order they were filed.
    quic: Vec<Arc<Mutex<QuicCapture>>>,
    started: Option<Instant>,
    essentials_at: Option<Instant>,
    tcp_done_at: Option<Instant>,
    h3_done_at: Option<Instant>,
}

struct State {
    visitors: Mutex<HashMap<String, Visitor>>,
    /// When each address last brought a new visitor: memory only.
    recent: Mutex<HashMap<IpAddr, Vec<Instant>>>,
    per_address: usize,
    dir: PathBuf,
    /// Held while writing, so lines and files are whole.
    writing: Mutex<()>,
    /// HTTP/3 is offered: a visitor is done only after it (or a wait).
    h3: bool,
}

impl State {
    /// A new visitor's page load: refused past the limits.
    fn admit(&self, peer: IpAddr, token: &str) -> bool {
        let now = Instant::now();
        let mut recent = self.recent.lock().unwrap();
        let times = recent.entry(peer).or_default();
        times.retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
        if times.len() >= self.per_address {
            return false;
        }
        let mut visitors = self.visitors.lock().unwrap();
        if visitors.len() >= MAX_VISITORS {
            return false;
        }
        times.push(now);
        visitors.insert(token.to_string(), Visitor { started: Some(now), ..Default::default() });
        true
    }

    /// Applies `f` to the visitor's capture; finishes it once complete.
    /// False if there is no such visitor (an old or made-up token).
    fn with(&self, token: &str, f: impl FnOnce(&mut Collector)) -> bool {
        let done = {
            let mut visitors = self.visitors.lock().unwrap();
            let Some(v) = visitors.get_mut(token) else { return false };
            f(&mut v.capture);
            if v.essentials_at.is_none() && v.capture.has_essentials() {
                v.essentials_at = Some(Instant::now());
            }
            if !v.capture.is_complete() {
                None
            } else if self.h3 {
                v.tcp_done_at.get_or_insert_with(Instant::now);
                None
            } else {
                visitors.remove(token)
            }
        };
        if let Some(v) = done {
            self.finish(&v);
        }
        true
    }

    /// Finishes visitors that stopped short of the order probes, and drops
    /// those that never got far enough for a profile.
    fn sweep(&self) {
        let now = Instant::now();
        let mut finished = Vec::new();
        {
            let mut visitors = self.visitors.lock().unwrap();
            visitors.retain(|_, v| {
                let past = |at: Option<Instant>, wait: Duration| at.is_some_and(|t| now.duration_since(t) >= wait);
                let done = past(v.h3_done_at, QUIC_SETTLE)
                    || past(v.tcp_done_at, QUIC_WAIT)
                    || v.tcp_done_at.is_none() && past(v.essentials_at, LINGER);
                if done {
                    finished.push(std::mem::take(v));
                    return false;
                }
                // Not far enough for a profile: dropped.
                v.essentials_at.is_some() || !past(v.started, ABANDON)
            });
        }
        for v in finished {
            self.finish(&v);
        }
        let mut recent = self.recent.lock().unwrap();
        recent.retain(|_, times| times.iter().any(|t| now.duration_since(*t) < Duration::from_secs(3600)));
    }

    fn finish(&self, v: &Visitor) {
        let parts: Vec<QuicCapture> = v.quic.iter().map(|r| r.lock().unwrap().clone()).collect();
        match self.save(&v.capture, &quic::merge(&parts)) {
            Ok(line) => eprintln!("{line}"),
            Err(e) => eprintln!("a capture could not be saved: {e}"),
        }
    }

    /// Writes the capture; returns a one-line summary of it.
    fn save(&self, capture: &Collector, quic: &QuicCapture) -> Result<String, Box<dyn std::error::Error>> {
        let nav = capture.navigate.as_ref().ok_or("no page load")?;
        let ua = nav.header("user-agent").unwrap_or_default().to_string();
        let post = capture.fetch_post.as_ref();
        let touch = post.and_then(|r| r.query("tp")).and_then(|t| t.parse().ok());
        let full_version: Option<String> =
            post.and_then(|r| r.query("v")).map(|v| v.chars().filter(|c| !c.is_control()).take(300).collect());
        let who = identify(&ua, nav.header("sec-ch-ua"), touch);
        let meta = |suffix: &str| Meta {
            name: format!("{}{suffix}", who.name()),
            browser: who.browser.clone(),
            version: who.version.clone(),
            platform: Some(who.platform.clone()),
            user_agent: Some(ua.clone()),
            verified: false,
            notes: None,
        };
        let mut profile = capture.build(&meta, None, None)?;
        let mut ja4_quic = None;
        if let Some(first) = quic.connections.first() {
            // An IPv4 client on a dual-stack socket shows as ::ffff:a.b.c.d.
            let ipv6 = first.remote.is_some_and(|a| match a.ip() {
                IpAddr::V6(ip) => ip.to_ipv4_mapped().is_none(),
                IpAddr::V4(_) => false,
            });
            match crate::quic_section(quic, profile.headers.as_ref(), ipv6, false) {
                Ok(section) => {
                    profile.quic = Some(section);
                    ja4_quic = ClientHello::parse_handshake(&first.client_hello).ok().map(|h| h.ja4_quic().fingerprint());
                }
                Err(e) => eprintln!("a capture's HTTP/3 part was left out: {e}"),
            }
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        profile.meta.notes = Some(format!(
            "Captured by a ja4ke-capture server (--serve), not reviewed yet.{}",
            full_version.as_deref().map(|v| format!(" Brands: {v}.")).unwrap_or_default()
        ));
        let key = fingerprint_key(&profile);
        let (status, changes) = compare_with_builtin(&profile);
        let name = who.name();

        let _held = self.writing.lock().unwrap();
        let dir = self.dir.join("profiles");
        std::fs::create_dir_all(&dir)?;
        let file = dir.join(format!("{name}-{key}.toml"));
        if !file.exists() {
            std::fs::write(&file, profile.to_toml())?;
        }
        let line = format!(
            "{{\"time\":{now},\"name\":{},\"key\":{},\"status\":{},\"changes\":[{}],\"ja4\":{},\"ja4_quic\":{},\"akamai\":{},\"user_agent\":{},\"brands\":{}}}\n",
            json(&name),
            json(&key),
            json(status),
            changes.iter().map(|c| json(c)).collect::<Vec<_>>().join(","),
            json(&profile.ja4().fingerprint()),
            ja4_quic.as_deref().map(json).unwrap_or_else(|| "null".into()),
            json(&profile.akamai_h2().unwrap_or_default()),
            json(&ua),
            full_version.as_deref().map(json).unwrap_or_else(|| "null".into()),
        );
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("captures.jsonl"))?
            .write_all(line.as_bytes())?;
        let h3 = ja4_quic.map(|j| format!(", HTTP/3 {j}")).unwrap_or_else(|| ", no HTTP/3".into());
        Ok(format!("captured {name} ({status}): ja4 {}{h3}, key {key}", profile.ja4().fingerprint()))
    }
}

/// Twelve hex digits that are the same for two captures with the same
/// fingerprint and User-Agent: a hash of the profile without its notes.
fn fingerprint_key(profile: &Profile) -> String {
    let mut p = profile.clone();
    p.meta.notes = None;
    Sha256::digest(p.to_toml().as_bytes()).iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// "known" when a built-in profile of that name has this fingerprint,
/// "changed" (with what changed) when it differs, "new" when there is none.
/// HTTP/3 is compared only when the capture has it (a browser may not move
/// to HTTP/3, and a test certificate keeps some from it).
fn compare_with_builtin(profile: &Profile) -> (&'static str, Vec<String>) {
    let Ok(builtin) = ja4ke_core::profile::builtin_profile(&profile.meta.name) else {
        return ("new", Vec::new());
    };
    let changes: Vec<String> = builtin
        .diff(profile)
        .into_iter()
        .filter(|line| profile.quic.is_some() || !line.starts_with("quic"))
        .filter(|line| !line.starts_with("browser") && !line.starts_with("user_agent"))
        .collect();
    if changes.is_empty() {
        ("known", changes)
    } else {
        ("changed", changes)
    }
}

/// A JSON string.
fn json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Counts the connection as open until dropped.
struct Open<'a>(&'a AtomicUsize);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl quic::Visitors for State {
    fn attach(&self, token: &str, record: Arc<Mutex<QuicCapture>>) -> bool {
        let mut visitors = self.visitors.lock().unwrap();
        let Some(v) = visitors.get_mut(token) else { return false };
        if v.quic.len() < 8 {
            v.quic.push(record);
        }
        true
    }

    fn h3_done(&self, token: &str) {
        if let Some(v) = self.visitors.lock().unwrap().get_mut(token) {
            v.h3_done_at.get_or_insert_with(Instant::now);
        }
    }
}

fn connection(
    mut stream: TcpStream,
    peer: IpAddr,
    port: u16,
    config: Arc<ServerConfig>,
    alt_svc: Option<String>,
    state: &State,
) {
    let Ok((hello, raw)) = crate::read_hello(&mut stream, port) else { return };
    if hello.server_name().is_none() {
        return; // an IP address, not the server's name: nothing to copy
    }
    let ja4 = hello.ja4().fingerprint();
    let offered_alpn = hello.alpn();
    // No certificate warning to wait on, so nobody holds a connection long.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));
    let Ok((mut tls, alpn)) = tls::accept(config, raw, stream) else { return };
    if alpn.as_deref() == Some(b"http/1.1".as_slice()) {
        if let Ok(Some(request)) = ws::serve(&mut tls) {
            let token = h2::query_param(&request.path, "t").filter(|t| h2::is_token(t));
            if let (true, Some(token)) = (request.path.starts_with(h2::WS_PROBE), token) {
                state.with(&token, |c| {
                    c.websocket_hello(hello);
                    c.websocket(offered_alpn, ja4, request);
                });
            }
        }
        return;
    }
    if alpn.as_deref() != Some(b"h2".as_slice()) {
        return;
    }
    let mut hello: Option<ClientHello> = Some(hello);
    let _ = h2::serve(&mut tls, &ja4, true, alt_svc, |req: CapturedRequest| {
        let Some(token) = req.token.clone() else { return };
        if req.minted && !state.admit(peer, &token) {
            return;
        }
        // The connection belongs to the visitor of its first request.
        let first = hello.take();
        state.with(&token, |c| {
            if let Some(h) = first {
                c.hello(h);
            }
            c.request(req);
        });
    });
}

pub fn run(options: Options) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(&options.dir)?;
    let listener = TcpListener::bind(&options.listen)?;
    let local = listener.local_addr()?;
    let port = local.port();
    let host = crate::HOST.get().cloned().unwrap_or_default();
    let shown = if port == 443 { host.clone() } else { format!("{host}:{port}") };
    eprintln!("Serving captures on {local}: https://{shown}/");
    eprintln!("Saving them in {}", options.dir.display());

    let state = Arc::new(State {
        visitors: Mutex::new(HashMap::new()),
        recent: Mutex::new(HashMap::new()),
        per_address: options.per_address,
        dir: options.dir.clone(),
        writing: Mutex::new(()),
        h3: options.quic.is_some(),
    });
    let alt_svc = match options.quic {
        Some(crypto) => {
            let socket = std::net::UdpSocket::bind(local)?;
            eprintln!("HTTP/3 on udp/{}", socket.local_addr()?);
            let visitors: Arc<dyn quic::Visitors> = state.clone();
            thread::spawn(move || {
                if let Err(e) = quic::serve_visitors(socket, crypto, visitors) {
                    eprintln!("HTTP/3 stopped: {e}");
                }
            });
            Some(format!("h3=\":{port}\"; ma=86400"))
        }
        None => None,
    };
    let sweeper = state.clone();
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(2));
        sweeper.sweep();
    });

    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if open.fetch_add(1, Ordering::SeqCst) >= options.max_connections {
            open.fetch_sub(1, Ordering::SeqCst);
            continue; // dropped: closes it
        }
        let Ok(peer) = stream.peer_addr().map(|a| a.ip()) else {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        };
        let (state, open, config, alt_svc) = (state.clone(), open.clone(), options.config.clone(), alt_svc.clone());
        thread::spawn(move || {
            let _open = Open(&open);
            connection(stream, peer, port, config, alt_svc, &state);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_json_strings() {
        assert_eq!(json("a\"b\\c\nd\u{1}"), "\"a\\\"b\\\\c\\nd\\u0001\"");
    }

    #[test]
    fn a_builtin_profile_is_known_and_a_new_name_is_new() {
        let p = ja4ke_core::profile::builtin_profile("firefox-162-windows").unwrap();
        assert_eq!(compare_with_builtin(&p).0, "known");
        let mut other = p.clone();
        other.meta.name = "firefox-163-windows".into();
        assert_eq!(compare_with_builtin(&other).0, "new");
        let mut changed = p.clone();
        changed.tls.cipher_suites.pop();
        let (status, changes) = compare_with_builtin(&changed);
        assert_eq!(status, "changed");
        assert!(changes.iter().any(|c| c.contains("cipher")), "{changes:?}");
        assert_eq!(fingerprint_key(&p), fingerprint_key(&p.clone()));
        assert_ne!(fingerprint_key(&p), fingerprint_key(&changed));
    }

    #[test]
    fn admits_a_few_visitors_per_address() {
        let state = State {
            visitors: Mutex::new(HashMap::new()),
            recent: Mutex::new(HashMap::new()),
            per_address: 2,
            dir: PathBuf::new(),
            writing: Mutex::new(()),
            h3: false,
        };
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(state.admit(ip, &h2::new_token()));
        assert!(state.admit(ip, &h2::new_token()));
        assert!(!state.admit(ip, &h2::new_token()));
        assert!(state.admit("192.0.2.2".parse().unwrap(), &h2::new_token()));
        // A token nobody was given is ignored.
        assert!(!state.with(&h2::new_token(), |_| {}));
    }
}
