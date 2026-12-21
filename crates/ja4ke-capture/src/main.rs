//! Records a real browser's fingerprint and writes it out as a ja4ke profile.
//!
//! It serves https://localhost:<port>/ with a throwaway self-signed certificate:
//! - every connection's TLS ClientHello is read raw, before the handshake;
//! - once the browser is told to accept the certificate, the HTTP/2 SETTINGS,
//!   WINDOW_UPDATE and PRIORITY frames and the headers of a page load and of a
//!   script `fetch()` are recorded too.
//!
//! With `--tls-only` it never finishes a handshake and records ClientHellos only.
//! With `--serve DIR` it stays up and records every browser that opens it.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

mod collect;
mod h2;
mod identify;
mod quic;
mod serve;
mod tls;
mod ws;

use clap::Parser;
use collect::{describe_diff, hex_list, Collector};
use h2::CapturedRequest;
use ja4ke_core::clienthello::{extract_handshake, ClientHello};
use ja4ke_core::profile::Meta;
use ja4ke_core::{grease, Profile};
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

    /// Stay up and capture every browser that opens the page, many at once,
    /// saving each in DIR (`captures.jsonl`, `profiles/`). For a public
    /// capture server: use it with --cert and --key, --listen 0.0.0.0:443 and
    /// --host set to the server's name. No IP address is saved.
    #[arg(long, value_name = "DIR", conflicts_with_all = ["tls_only", "quic", "compare", "out"])]
    serve: Option<PathBuf>,
    /// A certificate chain (PEM, e.g. Let's Encrypt's fullchain.pem) to serve
    /// instead of a throwaway self-signed one. Needs --key.
    #[arg(long, value_name = "PEM", requires = "key")]
    cert: Option<PathBuf>,
    /// The private key of --cert (PEM).
    #[arg(long, value_name = "PEM", requires = "cert")]
    key: Option<PathBuf>,
    /// With --serve: connections open at once; more are closed.
    #[arg(long, default_value_t = 1024)]
    max_connections: usize,
    /// With --serve: new visitors per IP address per hour.
    #[arg(long, default_value_t = 20)]
    per_address: usize,
    /// With --serve: do not offer HTTP/3. Otherwise each visitor is moved
    /// onto it by Alt-Svc, like a site does, once the TCP part is captured,
    /// and its QUIC and HTTP/3 are recorded too (UDP, same address).
    #[arg(long)]
    no_quic: bool,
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
    let result = h2::serve(&mut tls, &ja4, false, None, |req| {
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
    let authority = if port == 443 { host.to_string() } else { format!("{host}:{port}") };
    let response = format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://{authority}{path}\r\n\
         Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    match stream.write_all(response.as_bytes()) {
        Ok(()) => Outcome::RedirectedHttp,
        Err(e) => Outcome::Failed(e.to_string()),
    }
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
    let cert = if args.tls_only {
        None
    } else if let (Some(cert), Some(key)) = (&args.cert, &args.key) {
        Some(tls::load_pem(cert, key)?)
    } else {
        Some(tls::generate(&host)?)
    };
    let fingerprint = cert.as_ref().and_then(|c| c.sha256.clone());
    let config = cert.as_ref().map(|c| tls::tcp_config(c, !args.no_0rtt)).transpose()?;
    if let (Some(dir), Some(cert), Some(config)) = (&args.serve, &cert, &config) {
        if let (Some(fp), Some(spki)) = (&cert.sha256, &cert.spki) {
            eprintln!("No --cert: visitors will see a certificate warning (SHA-256 {fp}).");
            eprintln!("For HTTP/3 too, a test Chrome needs --ignore-certificate-errors-spki-list={spki}");
        }
        return serve::run(serve::Options {
            listen: args.listen.clone(),
            dir: dir.clone(),
            config: config.clone(),
            quic: if args.no_quic { None } else { Some(tls::quic_config(cert)?) },
            max_connections: args.max_connections.max(1),
            per_address: args.per_address.max(1),
        });
    }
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
    } else if fingerprint.is_none() {
        eprintln!("Then wait until the page says Done.\n");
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

    let mut c = Collector::new(true);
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
            Outcome::Hello(hello) => c.hello(hello),
            Outcome::WebSocket { alpn, ja4, request } => c.websocket(alpn, ja4, request),
            Outcome::Request(req) => c.request(*req),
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
            c.hellos.len() >= samples
        } else {
            if c.has_essentials() && deadline.is_none() {
                // The page waits up to 3 s on the WebSocket before the POST,
                // and a slow machine (a CI runner) needs more than 5 s in all.
                deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(15));
            }
            c.is_complete()
        };
        if done {
            break;
        }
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
    let profile = c.build(&meta, args.out.as_deref(), args.user_agent.as_deref())?;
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

    let ipv6 = args.listen.starts_with('[');
    let Some(out) = &args.out else {
        let quic = quic_profile(&cap, &hellos, ipv6)?;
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
    profile.quic = Some(quic_section(&cap, profile.headers.as_ref(), ipv6, true)?);
    std::fs::write(out, profile.to_toml())?;
    eprintln!("\nWrote the [quic] section to {}.", out.display());
    Ok(())
}

/// The `[quic]` section from a capture, with the headers HTTP/3 leaves out
/// next to `tcp`, the profile's TCP headers.
pub(crate) fn quic_section(
    cap: &quic::QuicCapture,
    tcp: Option<&ja4ke_core::HeaderProfile>,
    ipv6: bool,
    verbose: bool,
) -> Result<ja4ke_core::QuicProfile, Box<dyn std::error::Error>> {
    let hellos = cap
        .connections
        .iter()
        .map(|c| ClientHello::parse_handshake(&c.client_hello))
        .collect::<Result<Vec<_>, _>>()?;
    let mut quic = quic_profile(cap, &hellos, ipv6)?;
    // The page load over HTTP/3: "/" typed (--quic), or --serve's last page,
    // which a script opens (with cookie and referer, like the TCP second page).
    let path = |r: &quic::H3Request| r.path.split('?').next().unwrap_or_default().to_string();
    let nav = cap.requests.iter().find(|r| path(r) == "/" || path(r) == quic::H3_PAGE);
    if let (Some(h), Some(nav)) = (tcp, nav) {
        // The client sends the same headers over HTTP/3 as over HTTP/2, less
        // some (Firefox: `te`) and with `alt-used` (Firefox): check it.
        let per_request = |n: &str| collect::PER_REQUEST_HEADERS.contains(&n);
        let h3: Vec<&str> = nav
            .headers
            .iter()
            .map(|(n, _)| n.as_str())
            .filter(|n| !n.starts_with(':') && *n != "alt-used" && !per_request(n))
            .collect();
        let typed: Vec<&str> = h.navigate.iter().map(|(n, _)| n.as_str()).collect();
        let tcp: Vec<&str> = if path(nav) == "/" || h.navigate_order.is_empty() {
            typed
        } else {
            h.navigate_order.iter().map(String::as_str).filter(|n| !per_request(n)).collect()
        };
        quic.http3.drop_headers = tcp.iter().filter(|n| !h3.contains(n)).map(|n| n.to_string()).collect();
        let h2: Vec<&str> = tcp.iter().copied().filter(|n| h3.contains(n)).collect();
        if h3 != h2 && verbose {
            eprintln!("note: HTTP/3 page-load header order differs from HTTP/2:\n  h3 {h3:?}\n  h2 {h2:?}");
        }
    }
    Ok(quic)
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
        // One extension last in two shuffles happens by chance about once in
        // 150 captures (Chrome for Android's ECH did, 2026-12-21); Firefox's
        // two-extension tail, or three hellos agreeing, does not.
        if tail.len() < 2 && hellos.len() < 3 {
            tail.clear();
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
