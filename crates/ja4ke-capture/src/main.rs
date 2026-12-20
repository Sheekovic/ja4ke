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
mod tls;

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
    /// With --tls-only: how many connections to record. With 2 or more, the tool
    /// can tell whether the browser shuffles its extension order.
    #[arg(long, default_value_t = 3)]
    samples: usize,
    /// Where to write the profile. Prints it if omitted.
    #[arg(long)]
    out: Option<PathBuf>,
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
    let samples = args.samples.max(1);
    let host = args.host.clone();
    HOST.set(host.clone()).ok();
    let (config, fingerprint) = if args.tls_only {
        (None, None)
    } else {
        let (config, fingerprint) = tls::server_config(&host)?;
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
                deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(5));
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

    let mut profile = Profile::from_client_hello(main_hello, meta(""), permute);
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
