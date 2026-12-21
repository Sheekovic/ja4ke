//! Records a real browser's fingerprint and writes it out as a ja4ke profile.
//!
//! It serves https://localhost:<port>/ with a throwaway self-signed certificate:
//! - every connection's TLS ClientHello is read raw, before the handshake;
//! - once the browser is told to accept the certificate, the HTTP/2 SETTINGS,
//!   WINDOW_UPDATE and PRIORITY frames and the headers of a page load and of a
//!   script `fetch()` are recorded too.
//!
//! With `--tls-only` it never finishes a handshake and records ClientHellos only.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

mod h2;
mod quic;
mod tls;
mod ws;

use clap::Parser;
use h2::{CapturedRequest, RequestKind};
use ja4ke_core::clienthello::{extract_handshake, ClientHello};
use ja4ke_core::profile::Meta;
use ja4ke_core::{grease, HeaderProfile, Http2Profile, Profile};
use rustls::ServerConfig;

/// Capture a browser's TLS, HTTP/2 and header fingerprint as a ja4ke profile.
#[derive(Parser)]
#[command(about = "Capture a browser's TLS, HTTP/2 and header fingerprint into a ja4ke profile.")]
struct Args {
    /// Address to listen on. Use 0.0.0.0:8443 to capture a phone or another
    /// computer (Safari on an iPhone or Mac) on the same network.
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: String,
    /// Host name the browser opens; it goes into the certificate. Browsers send
    /// no SNI to bare IP addresses, so other devices need a name, such as
    /// `<your-pc-name>.local` or `192-168-1-20.sslip.io` (public DNS that maps
    /// the name to that IP).
    #[arg(long, default_value = "localhost")]
    host: String,
    /// Only record TLS ClientHellos: no certificate warning, but no HTTP/2 or headers.
    #[arg(long)]
    tls_only: bool,
    /// Capture QUIC and HTTP/3 instead (UDP on the same address); with --out,
    /// adds a [quic] section to that profile file, which must exist.
    #[arg(long)]
    quic: bool,
    /// Seconds to wait for the browser in --quic mode.
    #[arg(long, default_value_t = 120)]
    wait: u64,

    /// Session tickets without 0-RTT permission (to see whether the browser
    /// offers early data only when a server allows it).
    #[arg(long = "no-0rtt")]
    no_0rtt: bool,
    /// With --tls-only: how many connections to record. With 2 or more, the tool
    /// can tell whether the browser shuffles its extension order.
    #[arg(long, default_value_t = 3)]
    samples: usize,
    /// Where to write the profile. Prints it if omitted.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Compare two profile files (OLD NEW) and exit: prints each difference
    /// and exits with status 3 if there are any (drift check). Captures nothing.
    #[arg(long, num_args = 2, value_names = ["OLD", "NEW"])]
    compare: Option<Vec<PathBuf>>,
    /// Profile name, e.g. chrome-159-windows.
    #[arg(long, default_value = "captured")]
    name: String,
    #[arg(long, default_value = "unknown")]
    browser: String,
    /// Browser version, e.g. 159.
    #[arg(long, default_value = "unknown")]
    version: String,
    #[arg(long)]
    platform: Option<String>,
    /// The browser's User-Agent. Only needed with --tls-only; otherwise it is captured.
    #[arg(long)]
    user_agent: Option<String>,
    /// Also write this run's certificate and key here (`DIR/cert.pem`,
    /// `DIR/key.pem`), so a script can trust it on a throwaway machine (Safari
    /// has no per-run certificate exception) or serve the same certificate.
    #[arg(long, value_name = "DIR")]
    cert_out: Option<PathBuf>,
}

const MAX_HELLO: usize = 64 * 1024;

/// The `--host` value, for messages and redirects.
static HOST: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// What happened on one browser connection. A connection can report several.
enum Outcome {
    Hello(ClientHello),
    Request(Box<CapturedRequest>),
    /// The TLS handshake did not finish: usually the certificate warning page.
    CertRejected,
    /// The browser negotiated something other than HTTP/2.
    NotHttp2(String),
    /// The page's WebSocket: the ALPN its connection offered and its request.
    WebSocket { alpn: Vec<String>, ja4: String, request: ws::WsRequest },
    /// Plain HTTP (e.g. the URL was typed without https://); answered with a redirect.
    RedirectedHttp,
    /// Opened and never used: browsers keep spare connections ready.
    Idle,
    Failed(String),
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

/// Reads the ClientHello off the socket. Returns it with the raw bytes read, so
/// the TLS server can replay them.
fn read_hello(stream: &mut TcpStream, port: u16) -> Result<(ClientHello, Vec<u8>), Outcome> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| Outcome::Failed(e.to_string()))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) if buf.is_empty() => return Err(Outcome::Idle),
            Ok(0) => return Err(Outcome::Failed("connection closed before a full ClientHello".into())),
            Ok(n) => n,
            Err(e) if is_timeout(&e) && buf.is_empty() => return Err(Outcome::Idle),
            Err(e) => return Err(Outcome::Failed(e.to_string())),
        };
        buf.extend_from_slice(&chunk[..n]);

        if buf[0].is_ascii_uppercase() {
            return Err(redirect_to_https(stream, &buf, port));
        }
        match extract_handshake(&buf) {
            Ok(Some(hs)) => {
                return ClientHello::parse_handshake(&hs)
                    .map(|hello| (hello, buf))
                    .map_err(|e| Outcome::Failed(e.to_string()))
            }
            Ok(None) if buf.len() > MAX_HELLO => {
                return Err(Outcome::Failed("ClientHello is larger than 64 KiB".into()))
            }
            Ok(None) => {}
            Err(e) => return Err(Outcome::Failed(e.to_string())),
        }
    }
}

fn handle(mut stream: TcpStream, port: u16, config: Option<Arc<ServerConfig>>, tx: &mpsc::Sender<Outcome>) {
    let (hello, raw) = match read_hello(&mut stream, port) {
        Ok(found) => found,
        Err(outcome) => {
            let _ = tx.send(outcome);
            return;
        }
    };
    let ja4 = hello.ja4().fingerprint();
    let offered_alpn = hello.alpn();
    let _ = tx.send(Outcome::Hello(hello));
    let Some(config) = config else { return };

    // The browser may sit on the certificate warning for a while.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let (mut tls, alpn) = match tls::accept(config, raw, stream) {
        Ok(done) => done,
        Err(_) => {
            let _ = tx.send(Outcome::CertRejected);
            return;
        }
    };
    if alpn.as_deref() == Some(b"http/1.1".as_slice()) {
        match ws::serve(&mut tls) {
            Ok(Some(request)) if request.path.starts_with(h2::WS_PROBE) => {
                let _ = tx.send(Outcome::WebSocket { alpn: offered_alpn, ja4, request });
                return;
            }
            Ok(_) => {}
            Err(e) => {
                let _ = tx.send(Outcome::Failed(format!("WebSocket: {e}")));
                return;
            }
        }
    }
    if alpn.as_deref() != Some(b"h2".as_slice()) {
        let name = alpn.map(|p| String::from_utf8_lossy(&p).into_owned());
        let _ = tx.send(Outcome::NotHttp2(name.unwrap_or_else(|| "no ALPN".into())));
        return;
    }
    let result = h2::serve(&mut tls, &ja4, |req| {
        let _ = tx.send(Outcome::Request(Box::new(req)));
    });
    if let Err(e) = result {
        if !is_timeout(&e) && e.kind() != ErrorKind::ConnectionReset {
            let _ = tx.send(Outcome::Failed(format!("HTTP/2: {e}")));
        }
    }
}

/// Sends the browser to the same address over https, so a URL typed without
/// `https://` still ends in a TLS handshake.
fn redirect_to_https(stream: &mut TcpStream, request: &[u8], port: u16) -> Outcome {
    let host = HOST.get().map(String::as_str).unwrap_or("localhost");
    let first_line = request.split(|&b| b == b'\n').next().unwrap_or_default();
    let path = std::str::from_utf8(first_line)
        .ok()
        .and_then(|l| l.split_whitespace().nth(1))
        .filter(|p| p.starts_with('/'))
        .unwrap_or("/");
    let response = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{host}:{port}{path}\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    match stream.write_all(response.as_bytes()) {
        Ok(()) => Outcome::RedirectedHttp,
        Err(e) => Outcome::Failed(e.to_string()),
    }
}

/// Headers whose values depend on the page, the cookies or a reload, so a
/// profile must not copy them.
const PER_REQUEST_HEADERS: &[&str] = &[
    "cookie",
    "referer",
    "origin",
    "cache-control",
    "pragma",
    "if-none-match",
    "if-modified-since",
];

fn clean_headers(headers: &[(String, String)], dropped: &mut Vec<String>) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| {
            let drop = PER_REQUEST_HEADERS.contains(&name.as_str());
            if drop {
                dropped.push(name.clone());
            }
            !drop
        })
        .cloned()
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if let Some(dir) = &args.cert_out {
        let _ = tls::CERT_OUT.set(dir.clone());
    }
    if let Some(files) = &args.compare {
        let load = |p: &PathBuf| -> Result<Profile, Box<dyn std::error::Error>> {
            Ok(Profile::from_toml(&std::fs::read_to_string(p)?)?)
        };
        let (old, new) = (load(&files[0])?, load(&files[1])?);
        let diff = old.diff(&new);
        if diff.is_empty() {
            println!("same fingerprint: {} and {}", files[0].display(), files[1].display());
            return Ok(());
        }
        println!("{} difference(s) from {} to {}:", diff.len(), files[0].display(), files[1].display());
        for line in diff {
            println!("- {line}");
        }
        std::process::exit(3);
    }
    if args.quic {
        return run_quic(&args);
    }
    let samples = args.samples.max(1);
    let host = args.host.clone();
    HOST.set(host.clone()).ok();
    let (config, fingerprint) = if args.tls_only {
        (None, None)
    } else {
        let (config, fingerprint) = tls::server_config(&host, !args.no_0rtt)?;
        (Some(config), Some(fingerprint))
    };
    let listener = TcpListener::bind(&args.listen)?;
    let local = listener.local_addr()?;
    let port = local.port();
    eprintln!("Listening on {local}.");
    if local.ip().is_unspecified() && host == "localhost" {
        eprintln!("To capture another device, restart with --host set to a name that reaches");
        eprintln!("this computer, e.g. --host <your-pc-name>.local or --host 192-168-1-20.sslip.io");
    }
    eprintln!("Open https://{host}:{port}/ in the browser.");
    if let Some(fp) = &fingerprint {
        eprintln!("Certificate SHA-256: {fp}");
    }
    if args.tls_only {
        eprintln!("Reload it until {samples} sample(s) are recorded.");
        eprintln!("The page will show a connection error. That is expected.\n");
    } else {
        eprintln!("The browser will say the connection is not private: the certificate is a");
        eprintln!("throwaway one made for this capture. Click Advanced, then Proceed to {host}");
        eprintln!("(Firefox: Accept the Risk and Continue; Safari: Show Details, visit this website).");
        eprintln!("Then wait until the page says Done.\n");
    }

    // One thread per connection: a spare connection the browser never uses must
    // not hold up the real ones.
    let (tx, rx) = mpsc::channel();
    let acceptor_config = config.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let tx = tx.clone();
            let config = acceptor_config.clone();
            thread::spawn(move || handle(stream, port, config, &tx));
        }
    });

    let mut hellos: Vec<ClientHello> = Vec::new();
    let mut navigate: Option<CapturedRequest> = None;
    let mut fetch: Option<CapturedRequest> = None;
    let mut fetch_post: Option<CapturedRequest> = None;
    let mut navigate_next: Option<CapturedRequest> = None;
    let mut resumption: Option<ja4ke_core::Resumption> = None;
    let mut websocket: Option<(Vec<String>, String, ws::WsRequest)> = None;
    let mut ws_hello: Option<ClientHello> = None;
    let (mut told_about_http, mut told_about_ip, mut told_about_cert) = (false, false, false);
    // Once the essentials are in, wait this long for the two order probes.
    let mut deadline: Option<std::time::Instant> = None;
    loop {
        let outcome = match deadline {
            None => match rx.recv() {
                Ok(o) => o,
                Err(_) => break,
            },
            Some(d) => match rx.recv_timeout(d.saturating_duration_since(std::time::Instant::now())) {
                Ok(o) => o,
                Err(_) => {
                    eprintln!("note: the POST fetch() or second page did not arrive; header positions not captured");
                    break;
                }
            },
        };
        match outcome {
            Outcome::Hello(hello) if hello.server_name().is_none() => {
                // Browsers send no SNI to IP addresses, but real sites are reached
                // by name, so such a hello is not what we want to copy.
                if !told_about_ip {
                    told_about_ip = true;
                    eprintln!(
                        "ignored a hello without SNI: the browser was pointed at an IP address. \
                         Open https://{host}:{port}/ instead."
                    );
                }
            }
            Outcome::Hello(hello) if !hellos.is_empty() && hello.alpn() != hellos[0].alpn() => {
                // A connection with other ALPN: the page's WebSocket (reported below).
                eprintln!(
                    "connection with ALPN {:?} (WebSocket?): ja4={}",
                    hello.alpn(),
                    hello.ja4().fingerprint()
                );
                ws_hello.get_or_insert(hello);
            }
            Outcome::WebSocket { alpn, ja4, request } => {
                eprintln!(
                    "captured the WebSocket handshake: {} headers, its connection offered ALPN {alpn:?}",
                    request.headers.len()
                );
                websocket.get_or_insert((alpn, ja4, request));
            }
            Outcome::Hello(hello) if hello.extension(0x0029).is_some() => {
                // A resumed session (pre_shared_key): reported, not used for
                // the profile, which describes a fresh connection.
                let fresh: Vec<u16> = hellos
                    .first()
                    .map(|h| grease::strip(&h.extension_ids()))
                    .unwrap_or_default();
                let ids = grease::strip(&hello.extension_ids());
                let added: Vec<String> = ids
                    .iter()
                    .filter(|e| !fresh.contains(e))
                    .map(|e| format!("{e:#06x}"))
                    .collect();
                let removed: Vec<String> = fresh
                    .iter()
                    .filter(|e| !ids.contains(e))
                    .map(|e| format!("{e:#06x}"))
                    .collect();
                resumption.get_or_insert(ja4ke_core::Resumption {
                    early_data: ids.contains(&0x002a),
                    drops_session_ticket: fresh.contains(&0x0023) && !ids.contains(&0x0023),
                    extensions: grease::normalize(&hello.extension_ids()),
                });
                eprintln!(
                    "resumed session: ja4={} added=[{}] removed=[{}]\n  order: {}",
                    hello.ja4().fingerprint(),
                    added.join(","),
                    removed.join(","),
                    ids.iter().map(|e| format!("{e:04x}")).collect::<Vec<_>>().join(" ")
                );
            }
            Outcome::Hello(hello) => {
                eprintln!(
                    "sample {}: sni={} ja4={}",
                    hellos.len() + 1,
                    hello.server_name().unwrap_or_else(|| "-".into()),
                    hello.ja4().fingerprint()
                );
                hellos.push(hello);
            }
            Outcome::Request(req) => match req.kind {
                RequestKind::Navigate if navigate.is_none() => {
                    eprintln!(
                        "captured the page load: {} headers, sec-fetch-site={}",
                        req.headers.len(),
                        req.header("sec-fetch-site").unwrap_or("-")
                    );
                    navigate = Some(*req);
                }
                RequestKind::Fetch if fetch.is_none() => {
                    eprintln!("captured the fetch() request to {}: {} headers", req.path, req.headers.len());
                    fetch = Some(*req);
                }
                RequestKind::FetchPost if fetch_post.is_none() => {
                    eprintln!("captured the fetch() POST: {} headers", req.headers.len());
                    fetch_post = Some(*req);
                }
                RequestKind::NavigateNext if navigate_next.is_none() => {
                    eprintln!("captured the second page load: {} headers", req.headers.len());
                    navigate_next = Some(*req);
                }
                _ => {}
            },
            Outcome::CertRejected if !told_about_cert => {
                told_about_cert = true;
                eprintln!(
                    "The browser stopped at the certificate warning: accept it for this \
                     page (Advanced, then Proceed / Accept the Risk / visit this website)."
                );
            }
            Outcome::NotHttp2(proto) => {
                eprintln!("skipped a connection: the browser chose {proto}, not HTTP/2")
            }
            Outcome::RedirectedHttp if !told_about_http => {
                told_about_http = true;
                eprintln!("The browser used http://; redirecting it to https://{host}:{port}/");
            }
            Outcome::CertRejected | Outcome::RedirectedHttp | Outcome::Idle => {}
            Outcome::Failed(e) => eprintln!("skipped a connection: {e}"),
        }
        let done = if args.tls_only {
            hellos.len() >= samples
        } else {
            let essentials = navigate.is_some() && fetch.is_some() && !hellos.is_empty();
            if essentials && deadline.is_none() {
                // The page waits up to 3 s on the WebSocket before the POST,
                // and a slow machine (a CI runner) needs more than 5 s in all.
                deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(15));
            }
            essentials && fetch_post.is_some() && navigate_next.is_some()
        };
        if done {
            break;
        }
    }


    // Group samples by JA4. The most common one becomes the profile; the others
    // are explained and kept next to it, since a browser can vary per connection.
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (i, h) in hellos.iter().enumerate() {
        let ja4 = h.ja4().fingerprint();
        match groups.iter_mut().find(|(j, _)| *j == ja4) {
            Some((_, members)) => members.push(i),
            None => groups.push((ja4, vec![i])),
        }
    }
    // Stable sort: on a tie the earliest variant wins.
    groups.sort_by_key(|(_, members)| std::cmp::Reverse(members.len()));
    let main_hello = &hellos[groups[0].1[0]];

    let order_varies = |idx: &[usize]| -> bool {
        let orders: Vec<Vec<u16>> =
            idx.iter().map(|&i| grease::normalize(&hellos[i].extension_ids())).collect();
        orders.windows(2).any(|w| w[0] != w[1])
    };
    let permute = order_varies(&groups[0].1);
    if groups[0].1.len() >= 2 {
        eprintln!(
            "extension order: {}",
            if permute { "shuffled per connection" } else { "fixed" }
        );
    } else {
        eprintln!(
            "warning: only one ClientHello, so extension shuffling could not be checked. \
             Run with --tls-only --samples 3 to check it."
        );
    }

    let meta = |suffix: &str| Meta {
        name: format!("{}{suffix}", args.name),
        browser: args.browser.clone(),
        version: args.version.clone(),
        platform: args.platform.clone(),
        user_agent: args.user_agent.clone(),
        verified: true,
        notes: Some("TLS captured with ja4ke-capture; http2 and headers not captured.".into()),
    };

    if groups.len() > 1 {
        eprintln!(
            "\nThe browser sent {} different hellos. Using the most common one ({} of {} samples):",
            groups.len(),
            groups[0].1.len(),
            hellos.len()
        );
        eprintln!("  {}", groups[0].0);
        for (n, (ja4, members)) in groups.iter().enumerate().skip(1) {
            let samples: Vec<String> = members.iter().map(|i| (i + 1).to_string()).collect();
            eprintln!("variant {n} (sample {}): {ja4}", samples.join(", "));
            for line in describe_diff(main_hello, &hellos[members[0]]) {
                eprintln!("    {line}");
            }
            if let Some(out) = &args.out {
                let path = variant_path(out, n);
                let p = Profile::from_client_hello(&hellos[members[0]], meta(&format!("-variant-{n}")), permute);
                std::fs::write(&path, p.to_toml())?;
                eprintln!("    saved as {}", path.display());
            }
        }
    }

    // With one fresh hello, a resumed one in another order still shows the shuffle.
    let permute = permute
        || resumption.as_ref().is_some_and(|r| {
            let fresh = grease::strip(&main_hello.extension_ids());
            let resumed: Vec<u16> =
                grease::strip(&r.extensions).into_iter().filter(|e| fresh.contains(e)).collect();
            let fresh: Vec<u16> = fresh.into_iter().filter(|e| resumed.contains(e)).collect();
            let varies = fresh != resumed;
            if varies && groups[0].1.len() < 2 {
                eprintln!("extension order: shuffled (the resumed hello came in another order)");
            }
            varies
        });
    let mut profile = Profile::from_client_hello(main_hello, meta(""), permute);
    profile.tls.resumption = resumption.map(|mut r| {
        if profile.tls.permute_extensions {
            // Shuffled: the order seen once means nothing.
            r.extensions.clear();
        }
        r
    });
    if let Some(h) = &ws_hello {
        eprintln!("WebSocket connection hello vs the page's:");
        for line in describe_diff(main_hello, h) {
            eprintln!("    {line}");
        }
        if h.extension(0x0029).is_some() {
            eprintln!("    (it resumed the session)");
        }
    }
    if let Some((alpn, ja4, request)) = websocket {
        let page_alpn = main_hello.alpn();
        if ja4.split('_').nth(1) != profile.ja4().fingerprint().split('_').nth(1) {
            eprintln!("note: the WebSocket connection's ciphers differ from the page's ({ja4})");
        }
        let (drop_extensions, early_data) = match &ws_hello {
            Some(h) => {
                let ws_ids = grease::strip(&h.extension_ids());
                let resumed = h.extension(0x0029).is_some();
                let ticket_dropped_by_resumption = resumed
                    && profile.tls.resumption.as_ref().is_some_and(|r| r.drops_session_ticket);
                let dropped = grease::strip(&main_hello.extension_ids())
                    .into_iter()
                    .filter(|e| !ws_ids.contains(e))
                    .filter(|e| !(*e == 0x0023 && ticket_dropped_by_resumption))
                    .collect();
                (dropped, ws_ids.contains(&0x002a))
            }
            None => (Vec::new(), false),
        };
        profile.websocket = Some(ja4ke_core::WebSocketProfile {
            alpn: if alpn == page_alpn { Vec::new() } else { alpn },
            drop_extensions,
            early_data,
            headers: request
                .headers
                .into_iter()
                .map(|(n, v)| {
                    // Values that change per request are stored as placeholders.
                    let v = match n.to_ascii_lowercase().as_str() {
                        "host" => "{host}".to_string(),
                        "origin" => "{origin}".to_string(),
                        "cookie" => "{cookie}".to_string(),
                        "sec-websocket-key" => "{key}".to_string(),
                        // Set from the profile and session, not this capture
                        // (a headless browser says HeadlessChrome).
                        "user-agent" => "{user-agent}".to_string(),
                        "accept-language" => "{accept-language}".to_string(),
                        "sec-fetch-site" => "{sec-fetch-site}".to_string(),
                        // The page asks for one subprotocol; left out when
                        // none is requested.
                        "sec-websocket-protocol" => "{protocols}".to_string(),
                        _ => v,
                    };
                    (n, v)
                })
                .collect(),
        });
    }
    if let Some(nav) = &navigate {
        let mut dropped = Vec::new();
        let navigate_headers = clean_headers(&nav.headers, &mut dropped);
        let fetch_headers = fetch
            .as_ref()
            .map(|f| clean_headers(&f.headers, &mut dropped))
            .unwrap_or_default();
        dropped.sort();
        dropped.dedup();
        if !dropped.is_empty() {
            eprintln!("left out headers that depend on the page or a reload: {}", dropped.join(", "));
        }
        if let Some(ua) = nav.header("user-agent") {
            if args.user_agent.as_deref().is_some_and(|given| given != ua) {
                eprintln!("warning: --user-agent differs from what the browser sent; using the browser's");
            }
            profile.meta.user_agent = Some(ua.to_string());
        }
        if !nav.conn.unknown_frames.is_empty() {
            eprintln!(
                "note: the browser also sent HTTP/2 frame types {:?} (GREASE?); not stored yet",
                nav.conn.unknown_frames
            );
        }
        profile.http2 = Some(Http2Profile {
            settings: nav.conn.settings.clone(),
            window_update: nav.conn.window_update,
            pseudo_header_order: nav.pseudo_order.clone(),
            headers_priority: nav.priority,
            priority_frames: nav.conn.priority_frames.clone(),
        });
        let order = |r: &Option<CapturedRequest>| -> Vec<String> {
            r.as_ref().map(|r| r.headers.iter().map(|(n, _)| n.clone()).collect()).unwrap_or_default()
        };
        profile.headers = Some(HeaderProfile {
            navigate: navigate_headers,
            fetch: fetch_headers,
            navigate_order: order(&navigate_next),
            fetch_order: order(&fetch_post),
        });
        profile.meta.notes = Some("TLS, HTTP/2 and headers captured with ja4ke-capture.".into());
        eprintln!("http2 (akamai): {}", profile.akamai_h2().unwrap_or_default());
    }
    for issue in profile.validate() {
        eprintln!("warning: {issue}");
    }
    let text = profile.to_toml();
    match args.out {
        Some(path) => {
            std::fs::write(&path, text)?;
            eprintln!("\nwrote {} (ja4 {})", path.display(), profile.ja4().fingerprint());
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn run_quic(args: &Args) -> Result<(), Box<dyn std::error::Error>> {
    use ja4ke_core::quic::{h3_setting_name, parse_transport_parameters, transport_parameter_is_int, transport_parameter_name};
    let cap = quic::capture(&args.listen, &args.host, Duration::from_secs(args.wait))?;
    if cap.connections.is_empty() {
        return Err("no QUIC connection from the browser".into());
    }
    eprintln!("\nALPN: {:?}", cap.alpn);
    let mut hellos = Vec::new();
    for (n, c) in cap.connections.iter().enumerate() {
        let hello = ClientHello::parse_handshake(&c.client_hello)?;
        eprintln!("\nconnection {n}: version 0x{:08x}, DCID {} bytes, SCID {} bytes", c.version, c.dcid_len, c.scid_len);
        eprintln!("  first flight datagrams: {:?}; packet types {:?}", c.first_flight_sizes, c.packet_types);
        for (i, frames) in c.first_flight.iter().enumerate() {
            let f: Vec<String> = frames.iter().map(|f| f.describe()).collect();
            eprintln!("  packet {i}: {}", f.join(" "));
        }
        eprintln!("  JA4 {}", hello.ja4_quic().fingerprint());
        eprintln!("  JA4_r {}", hello.ja4_quic().raw());
        eprintln!("  extensions {}", hex_list(&hello.extension_ids()));
        if let Some(tp) = hello.extension(0x39).and_then(parse_transport_parameters) {
            for (id, v) in tp {
                let shown = if transport_parameter_is_int(id) {
                    let mut p = 0;
                    ja4ke_core::quic::read_varint(&v, &mut p).map(|x| x.to_string()).unwrap_or_default()
                } else {
                    v.iter().map(|b| format!("{b:02x}")).collect()
                };
                eprintln!("    tp 0x{id:x} {} = {shown} ({} bytes)", transport_parameter_name(id), v.len());
            }
        }
        hellos.push(hello);
    }
    if hellos.len() > 1 {
        for line in describe_diff(&hellos[0], &hellos[1]) {
            eprintln!("resumed: {line}");
        }
    }
    eprintln!("\nuni streams: {:?}", cap.uni_streams);
    for (t, payload) in &cap.control_frames {
        let shown = match *t {
            0x04 => "SETTINGS".to_string(),
            0xf0700 | 0xf0701 => {
                let mut p = 0;
                let id = ja4ke_core::quic::read_varint(payload, &mut p).unwrap_or(0);
                format!("PRIORITY_UPDATE stream {id}: {:?}", String::from_utf8_lossy(&payload[p.min(payload.len())..]))
            }
            t if ja4ke_core::quic::is_reserved_h3(t) => format!("GREASE frame, {} bytes", payload.len()),
            _ => format!("{} bytes", payload.len()),
        };
        eprintln!("control frame 0x{t:x}: {shown}");
    }
    for (id, v) in &cap.settings {
        eprintln!("SETTINGS 0x{id:x} {} = {v}", h3_setting_name(*id));
    }
    for r in &cap.requests {
        eprintln!("\nrequest {}:", r.path);
        for (k, v) in &r.headers {
            eprintln!("  {k}: {v}");
        }
    }

    let mut quic = quic_profile(&cap, &hellos, args.listen.starts_with('['))?;
    let Some(out) = &args.out else {
        let probe = Profile::from_client_hello(&hellos[0], Meta {
            name: args.name.clone(), browser: args.browser.clone(), version: args.version.clone(),
            platform: args.platform.clone(), user_agent: None, verified: false, notes: None,
        }, false);
        let text = Profile { quic: Some(quic), ..probe }.to_toml();
        println!("{}", &text[text.find("[quic]").unwrap_or(0)..]);
        return Ok(());
    };
    let mut profile = Profile::from_toml(&std::fs::read_to_string(out).map_err(|e| {
        format!("--out {}: {e} (capture the browser without --quic first)", out.display())
    })?)?;
    // The client sends the same headers over HTTP/3 as over HTTP/2, less
    // some (Firefox: `te`) and with `alt-used` (Firefox): check it.
    if let (Some(h), Some(nav)) = (&profile.headers, cap.requests.iter().find(|r| r.path == "/")) {
        let h3: Vec<&str> =
            nav.headers.iter().map(|(n, _)| n.as_str()).filter(|n| !n.starts_with(':') && *n != "alt-used").collect();
        quic.http3.drop_headers =
            h.navigate.iter().map(|(n, _)| n.as_str()).filter(|n| !h3.contains(n)).map(str::to_string).collect();
        let h2: Vec<&str> =
            h.navigate.iter().map(|(n, _)| n.as_str()).filter(|n| h3.contains(n)).collect();
        if h3 != h2 {
            eprintln!("note: HTTP/3 page-load header order differs from HTTP/2:\n  h3 {h3:?}\n  h2 {h2:?}");
        }
    }
    profile.quic = Some(quic);
    std::fs::write(out, profile.to_toml())?;
    eprintln!("\nWrote the [quic] section to {}.", out.display());
    Ok(())
}

/// The `[quic]` section from a capture: the first connection is the fresh
/// one, later ones show resumption and what changes between connections.
fn quic_profile(
    cap: &quic::QuicCapture,
    hellos: &[ClientHello],
    ipv6: bool,
) -> Result<ja4ke_core::QuicProfile, Box<dyn std::error::Error>> {
    use ja4ke_core::quic::{is_reserved, is_reserved_h3, parse_transport_parameters, read_varint, transport_parameter_is_int};
    use ja4ke_core::profile::{Http3Profile, Resumption, TransportParameter};
    let first = &cap.connections[0];
    let hello = &hellos[0];
    let core_order = |h: &ClientHello| -> Vec<u16> {
        grease::strip(&h.extension_ids()).into_iter().filter(|&e| e != 0x0029 && e != 0x002a).collect()
    };
    let permute = hellos.iter().skip(1).any(|h| core_order(h) != core_order(hello));
    let meta = Meta {
        name: String::new(), browser: String::new(), version: String::new(),
        platform: None, user_agent: None, verified: false, notes: None,
    };
    let mut tls = Profile::from_client_hello(hello, meta, permute).tls;
    if permute && hellos.len() > 1 {
        // Shuffled, but with the same last extensions every time: Firefox
        // (NSS) keeps quic_transport_parameters and ECH at the end. Only
        // those are trusted, since a short capture can end alike by chance.
        let orders: Vec<Vec<u16>> = hellos.iter().map(core_order).collect();
        let mut tail = Vec::new();
        while let Some(&last) = orders[0].iter().rev().nth(tail.len()) {
            let same = orders.iter().all(|o| o.iter().rev().nth(tail.len()) == Some(&last));
            if !same || !matches!(last, 0x0039 | 0xfe0d | 0x0015) {
                break;
            }
            tail.insert(0, last);
        }
        tls.permute_keep_last = tail;
    }
    // Made per connection from [quic] transport_parameters.
    tls.extension_data.remove("0039");
    let resumed: Vec<&ClientHello> = hellos.iter().filter(|h| h.extension(0x0029).is_some()).collect();
    if let Some(r) = resumed.first() {
        tls.resumption = Some(Resumption {
            early_data: resumed.iter().any(|h| h.extension(0x002a).is_some()),
            drops_session_ticket: false,
            extensions: if permute { Vec::new() } else { r.extension_ids() },
        });
    }
    let params = |h: &ClientHello| -> Vec<(u64, Vec<u8>)> {
        h.extension(0x39).and_then(parse_transport_parameters).unwrap_or_default()
    };
    // GREASE: a reserved id (31 * N + 27) that changes between connections.
    // One that stays, with its value, is a real parameter (Firefox's
    // min_ack_delay, 0xff02de1a, has the reserved form).
    let grease_tp = |id: u64| -> bool {
        is_reserved(id)
            && (hellos.len() < 2
                && !matches!(id, 0xff02de1a | 0xff04de1a | 0xff04de1b)
                || hellos.iter().any(|h| !params(h).iter().any(|(i, _)| *i == id)))
    };
    let order = |h: &ClientHello| -> Vec<u64> {
        params(h).into_iter().map(|(id, _)| id).filter(|&id| !grease_tp(id) && id != 0x3127).collect()
    };
    let permute_tp = hellos.iter().skip(1).any(|h| order(h) != order(hello));
    let mut transport_parameters: Vec<TransportParameter> = params(hello)
        .into_iter()
        .filter(|(id, _)| *id != 0x3127) // google_initial_rtt: only with a cached RTT
        .map(|(id, v)| {
            if grease_tp(id) {
                TransportParameter { id: 27, int: None, hex: None }
            } else if transport_parameter_is_int(id) {
                let mut p = 0;
                TransportParameter { id, int: read_varint(&v, &mut p), hex: None }
            } else {
                TransportParameter { id, int: None, hex: Some(v.iter().map(|b| format!("{b:02x}")).collect()) }
            }
        })
        .collect();
    if permute_tp {
        transport_parameters.sort_by_key(|p| p.id);
    }
    use ja4ke_core::quic::InitialFrame;
    let crypto = |frames: &[InitialFrame]| -> Vec<u64> {
        frames.iter().filter_map(|f| if let InitialFrame::Crypto { offset, .. } = f { Some(*offset) } else { None }).collect()
    };
    let pings = cap.connections.iter().any(|c| c.first_flight.iter().flatten().any(|f| matches!(f, InitialFrame::Ping)));
    // Firefox's SNI slicing: two CRYPTO frames in the first packet, the
    // later part first, and no PING.
    let sni_slicing = !pings
        && cap.connections.iter().all(|c| {
            c.first_flight.first().map(|f| crypto(f)).is_some_and(|o| o.len() == 2 && o[0] > 0 && o[1] == 0)
        });
    let chaos = !sni_slicing
        && first.first_flight.iter().any(|frames| crypto(frames).len() > 1 || frames.iter().any(|f| matches!(f, InitialFrame::Ping)));
    // Firefox: version_information lists more versions (QUIC v2 too) in a
    // fixed order; Chrome sends the chosen version and GREASE, shuffled.
    let fixed_version_order = params(hello).iter().any(|(id, v)| *id == 0x11 && v.len() > 12);
    let dcid_lens: Vec<usize> = cap.connections.iter().map(|c| c.dcid_len).collect();
    // Lengths that differ, or neqo (the stack with SNI slicing), which picks
    // max(8, 5 + (b & b >> 4)) for a random byte b: 8 a little over half the time, so a
    // short capture can see 8 every time.
    let random_dcid_len = dcid_lens.iter().any(|&l| l != dcid_lens[0]) || sni_slicing;
    let grease_frame = cap.control_frames.iter().find(|(t, _)| is_reserved_h3(*t));
    // Firefox draws N from 57 bits (ids near 2^62); Chrome from 32.
    let grease_frame_n_bits = match grease_frame {
        Some((t, _)) if (t - 0x21) / 0x1f >= 1 << 40 => 57,
        _ => 32,
    };
    let priorities: Vec<String> = cap
        .control_frames
        .iter()
        .filter(|(t, _)| *t == 0xf0700)
        .map(|(_, p)| p)
        .chain(&cap.later_priority_updates)
        .map(|p| {
            let mut at = 0;
            let _ = read_varint(p, &mut at);
            String::from_utf8_lossy(&p[at.min(p.len())..]).into_owned()
        })
        .collect();
    let compact_priority_update = !priorities.is_empty() && priorities.iter().all(|p| !p.contains(' '))
        && priorities.iter().any(|p| p.contains(','));
    let size = *first.first_flight_sizes.first().ok_or("no Initial datagram")?;
    let pseudo = cap.requests.first().map(|r| {
        r.headers.iter().filter(|(n, _)| n.starts_with(':')).map(|(n, _)| n.clone()).collect()
    });
    Ok(ja4ke_core::QuicProfile {
        version: first.version,
        // neqo's floor is 8 whatever a few connections happened to draw.
        dcid_len: if sni_slicing { 8 } else { dcid_lens.iter().copied().min().unwrap_or(first.dcid_len) as u8 },
        random_dcid_len,
        scid_len: first.scid_len as u8,
        initial_size: (size + if ipv6 { 20 } else { 0 }) as u16,
        chaos_protection: chaos,
        sni_slicing,
        zero_padding: cap.connections.iter().any(|c| c.zero_padded),
        fixed_version_order,
        permute_transport_parameters: permute_tp,
        google_initial_rtt: hellos.iter().any(|h| params(h).iter().any(|(id, _)| *id == 0x3127)),
        transport_parameters,
        tls,
        http3: Http3Profile {
            settings: cap.settings.iter().map(|&(id, v)| if is_reserved_h3(id) { (0x21, 0) } else { (id, v) }).collect(),
            grease_frame: grease_frame.is_some(),
            grease_frame_n_bits,
            // neqo: 0 to 7 bytes; Chrome: a few.
            grease_frame_max_len: if grease_frame_n_bits == 57 { 7 } else { 3 },
            priority_update: !priorities.is_empty(),
            compact_priority_update,
            alt_used: cap.requests.iter().any(|r| r.headers.iter().any(|(n, _)| n == "alt-used")),
            drop_headers: Vec::new(), // set from the TCP profile when writing it
            pseudo_header_order: pseudo.unwrap_or_default(),
        },
    })
}

fn variant_path(out: &std::path::Path, n: usize) -> PathBuf {
    let stem = out.file_stem().and_then(|s| s.to_str()).unwrap_or("profile");
    out.with_file_name(format!("{stem}.variant-{n}.toml"))
}

fn ext_name(id: u16) -> &'static str {
    match id {
        0x0000 => "server_name",
        0x0005 => "status_request",
        0x000a => "supported_groups",
        0x000b => "ec_point_formats",
        0x000d => "signature_algorithms",
        0x0010 => "alpn",
        0x0012 => "signed_certificate_timestamp",
        0x0015 => "padding",
        0x0017 => "extended_master_secret",
        0x001b => "compress_certificate",
        0x001c => "record_size_limit",
        0x0022 => "delegated_credentials",
        0x0023 => "session_ticket",
        0x0029 => "pre_shared_key",
        0x002a => "early_data",
        0x002b => "supported_versions",
        0x002d => "psk_key_exchange_modes",
        0x0033 => "key_share",
        0x4469 => "application_settings (old)",
        0x44cd => "application_settings",
        0xca34 => "trust_anchors (experimental)",
        0xfe0d => "encrypted_client_hello",
        0xff01 => "renegotiation_info",
        _ => "unknown",
    }
}

fn hex_list(values: &[u16]) -> String {
    values.iter().map(|v| format!("{v:#06x}")).collect::<Vec<_>>().join(", ")
}

/// What `other` does differently from `main`, one line per difference.
fn describe_diff(main: &ClientHello, other: &ClientHello) -> Vec<String> {
    let mut lines = Vec::new();
    let a = grease::strip(&main.extension_ids());
    let b = grease::strip(&other.extension_ids());
    for id in b.iter().filter(|id| !a.contains(id)) {
        lines.push(format!("+ extension {id:#06x} {}", ext_name(*id)));
    }
    for id in a.iter().filter(|id| !b.contains(id)) {
        lines.push(format!("- extension {id:#06x} {}", ext_name(*id)));
    }
    let lists: [(&str, Vec<u16>, Vec<u16>); 5] = [
        ("cipher_suites", main.cipher_suites.clone(), other.cipher_suites.clone()),
        ("signature_algorithms", main.signature_algorithms(), other.signature_algorithms()),
        ("supported_groups", main.supported_groups(), other.supported_groups()),
        ("key_share_groups", main.key_share_groups(), other.key_share_groups()),
        ("supported_versions", main.supported_versions(), other.supported_versions()),
    ];
    for (name, x, y) in lists {
        let (x, y) = (grease::strip(&x), grease::strip(&y));
        if x != y {
            lines.push(format!("{name}: [{}] instead of [{}]", hex_list(&y), hex_list(&x)));
        }
    }
    if main.alpn() != other.alpn() {
        lines.push(format!("alpn: {:?} instead of {:?}", other.alpn(), main.alpn()));
    }
    if lines.is_empty() {
        lines.push("same values; only the extension order differs".into());
    }
    lines
}
