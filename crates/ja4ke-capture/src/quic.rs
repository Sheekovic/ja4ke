//! `--quic`: records a browser's QUIC and HTTP/3.
//!
//! An HTTP/3 server (quinn + rustls) on UDP serves a page that makes two
//! `fetch()` calls. The server closes the connection after the first, so the
//! second comes on a new, resumed connection. Every datagram is kept as it
//! arrived; afterwards the client's Initial packets are decrypted (their keys
//! follow from the connection ID, RFC 9001 5.2) to read the raw ClientHello,
//! the transport parameters and how the browser lays out its first flight.
//! The HTTP/3 side records the browser's unidirectional streams, its SETTINGS
//! and the request headers in order.

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ja4ke_core::quic::{assemble_crypto, parse_initial_frames, read_varint, write_varint, InitialFrame};
use ja4ke_core::qpack;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Runtime, UdpPoller};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};

pub const PROBE: &str = "/__ja4ke_h3_fetch";
pub const RESUME: &str = "/__ja4ke_h3_resume";
/// `--serve`: the page the visitor's script opens over HTTP/3 last.
pub const H3_PAGE: &str = "/__ja4ke_h3_page";

/// One QUIC connection as the browser opened it.
#[derive(Debug, Default, Clone)]
pub struct QuicConnection {
    pub version: u32,
    pub dcid_len: usize,
    pub scid_len: usize,
    /// Sizes of the datagrams that carried the ClientHello.
    pub first_flight_sizes: Vec<usize>,
    /// Frames of each Initial packet of the first flight.
    pub first_flight: Vec<Vec<InitialFrame>>,
    /// The ClientHello handshake message (type 1, length, body).
    pub client_hello: Vec<u8>,
    /// Long-header packet types seen in the first flight (0 Initial, 1 0-RTT).
    pub packet_types: Vec<u8>,
    /// First-flight datagrams were padded with zero bytes after their
    /// packets (Firefox), not with PADDING frames inside them.
    pub zero_padded: bool,
    /// The destination connection ID of the first Initial, which names the
    /// connection (`--serve` matches it to a visitor's connection).
    pub dcid: Vec<u8>,
    /// Where the datagrams came from.
    pub remote: Option<SocketAddr>,
}

#[derive(Debug, Clone)]
pub struct H3Request {
    pub path: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Default, Clone)]
pub struct QuicCapture {
    pub connections: Vec<QuicConnection>,
    /// Unidirectional stream types the browser opened, in order.
    pub uni_streams: Vec<u64>,
    /// SETTINGS of the recorded connection (see `control_conn`), in order.
    pub settings: Vec<(u64, u64)>,
    /// Frames on the control stream, in order: (type, payload).
    pub control_frames: Vec<(u64, Vec<u8>)>,
    /// PRIORITY_UPDATE payloads from the other connections' control streams:
    /// when the recorded connection carried no request (it timed out, say),
    /// the browser's priorities show up only there.
    pub later_priority_updates: Vec<Vec<u8>>,
    /// The connection whose control stream is recorded: the first one to
    /// open a control stream (a browser may open a connection it never uses,
    /// as Safari does).
    control_conn: Option<usize>,
    /// Unidirectional stream types per connection, until one is recorded.
    uni_by_conn: std::collections::HashMap<usize, Vec<u64>>,
    pub requests: Vec<H3Request>,
    pub alpn: Option<String>,
}

/// A UDP socket that keeps a copy of every datagram it receives.
struct Tee {
    inner: Arc<dyn AsyncUdpSocket>,
    seen: Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>,
}

impl fmt::Debug for Tee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tee")
    }
}

impl AsyncUdpSocket for Tee {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }
    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let r = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = &r {
            let mut seen = self.seen.lock().unwrap();
            for i in 0..*n {
                let m = &meta[i];
                for d in bufs[i][..m.len].chunks(m.stride.max(1)) {
                    if seen.len() < 4096 {
                        seen.push((m.addr, d.to_vec()));
                    }
                }
            }
        }
        r
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// A new self-signed certificate; returns the rustls config for h3 and the
/// base64 SHA-256 of its public key (for Chrome's
/// `--ignore-certificate-errors-spki-list`).
/// The server's TLS config, its public key hash (base64, for Chrome's
/// `--ignore-certificate-errors-spki-list`) and its certificate (base64 DER:
/// Firefox does not take certificate exceptions over HTTP/3, so a script
/// adds it to a throwaway profile's certificate store).
fn server_crypto(host: &str) -> Result<(rustls::ServerConfig, String, String), Box<dyn Error>> {
    let mut names = vec!["localhost".to_string()];
    if host != "localhost" {
        names.push(host.to_string());
    }
    let certified = rcgen::generate_simple_self_signed(names)?;
    crate::tls::save_cert(&certified.cert.pem(), &certified.signing_key.serialize_pem())?;
    use rcgen::PublicKeyData;
    let spki = Sha256::digest(certified.signing_key.subject_public_key_info());
    use base64::Engine;
    let spki = base64::engine::general_purpose::STANDARD.encode(spki);
    let cert: CertificateDer<'static> = certified.cert.der().clone();
    let cert_b64 = base64::engine::general_purpose::STANDARD.encode(cert.as_ref());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = vec![b"h3".to_vec()];
    // QUIC tickets that allow 0-RTT (RFC 9001 4.6.1), so the resumed
    // connection shows whether the browser sends early data.
    config.max_early_data_size = u32::MAX;
    Ok((config, spki, cert_b64))
}

fn frame(out: &mut Vec<u8>, ty: u64, payload: &[u8]) {
    write_varint(out, ty);
    write_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

const PAGE: &str = concat!(
    "<!doctype html><title>ja4ke QUIC capture</title><h1 id=s>Capturing HTTP/3...</h1><script>",
    "(async()=>{try{await fetch('/__ja4ke_h3_fetch',{method:'POST',body:'{}',",
    "headers:{'content-type':'application/json'}});",
    "await new Promise(r=>setTimeout(r,700));",
    "await fetch('/__ja4ke_h3_resume');}catch(e){}",
    "document.getElementById('s').textContent='Done';})()</script>",
);

/// Reads one HTTP/3 frame from a request stream: (type, payload).
async fn read_frame(recv: &mut quinn::RecvStream, buf: &mut Vec<u8>) -> Option<(u64, Vec<u8>)> {
    loop {
        let mut pos = 0;
        if let (Some(t), Some(len)) = (read_varint(buf, &mut pos), read_varint(buf, &mut pos)) {
            let end = pos + len as usize;
            if buf.len() >= end {
                let payload = buf[pos..end].to_vec();
                buf.drain(..end);
                return Some((t, payload));
            }
        }
        if buf.len() > 1 << 20 {
            return None; // no frame this page sends is that large
        }
        let mut chunk = [0u8; 4096];
        match recv.read(&mut chunk).await {
            Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
            _ => return None,
        }
    }
}

async fn serve_request(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    out: Arc<Mutex<QuicCapture>>,
    conn: quinn::Connection,
    done: Arc<tokio::sync::Notify>,
) {
    let mut buf = Vec::new();
    let Some((0x01, block)) = read_frame(&mut recv, &mut buf).await else { return };
    let Ok((headers, _)) = qpack::Decoder::new(0).decode(&block) else { return };
    let path = headers.iter().find(|(n, _)| n == ":path").map(|(_, v)| v.clone()).unwrap_or_default();
    // Drain a request body.
    while read_frame(&mut recv, &mut buf).await.is_some() {}
    out.lock().unwrap().requests.push(H3Request { path: path.clone(), headers });

    let (status, body, ctype) = match path.as_str() {
        "/" => ("200", PAGE.as_bytes(), "text/html; charset=utf-8"),
        PROBE | RESUME => ("200", &b"{}"[..], "application/json"),
        _ => ("404", &b""[..], "text/plain"),
    };
    let mut resp = Vec::new();
    frame(&mut resp, 0x01, &qpack::encode_field_section(&[(":status", status), ("content-type", ctype)]));
    frame(&mut resp, 0x00, body);
    let _ = send.write_all(&resp).await;
    let _ = send.finish();
    let _ = send.stopped().await;
    if path == PROBE {
        // A new connection for the next fetch, to see the resumed hello.
        tokio::time::sleep(Duration::from_millis(100)).await;
        conn.close(0x100u32.into(), b"");
    } else if path == RESUME {
        done.notify_one();
    }
}

async fn read_uni(mut recv: quinn::RecvStream, out: Arc<Mutex<QuicCapture>>, conn_id: usize) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let ty = loop {
        let mut pos = 0;
        if let Some(t) = read_varint(&buf, &mut pos) {
            buf.drain(..pos);
            break t;
        }
        match recv.read(&mut chunk).await {
            Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    };
    {
        let mut o = out.lock().unwrap();
        o.uni_by_conn.entry(conn_id).or_default().push(ty);
        if ty == 0x00 && o.control_conn.is_none() {
            o.control_conn = Some(conn_id);
            o.uni_streams = o.uni_by_conn[&conn_id].clone();
        } else if o.control_conn == Some(conn_id) {
            o.uni_streams.push(ty);
        }
    }
    if ty != 0x00 {
        while let Ok(Some(_)) = recv.read(&mut chunk).await {}
        return;
    }
    while let Some((t, payload)) = read_frame(&mut recv, &mut buf).await {
        let mut o = out.lock().unwrap();
        if o.control_conn != Some(conn_id) {
            if t == 0xf0700 {
                o.later_priority_updates.push(payload);
            }
            continue;
        }
        o.control_frames.push((t, payload.clone()));
        if t == 0x04 && o.settings.is_empty() {
            let mut pos = 0;
            while let (Some(id), Some(v)) = (read_varint(&payload, &mut pos), read_varint(&payload, &mut pos)) {
                o.settings.push((id, v));
            }
        }
    }
}

async fn serve_connection(
    incoming: quinn::Incoming,
    out: Arc<Mutex<QuicCapture>>,
    first_conn: bool,
    done: Arc<tokio::sync::Notify>,
) {
    let conn = match incoming.await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("QUIC handshake with the browser failed: {e} ({e:?})");
            return;
        }
    };
    if first_conn {
        let alpn = conn
            .handshake_data()
            .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|d| d.protocol)
            .map(|p| String::from_utf8_lossy(&p).into_owned());
        out.lock().unwrap().alpn = alpn;
    }
    // Our control stream with (empty) SETTINGS: QPACK dynamic table 0, so the
    // browser's headers arrive as static-table references and literals.
    if let Ok(mut ctrl) = conn.open_uni().await {
        let mut b = vec![0x00];
        frame(&mut b, 0x04, &[]);
        let _ = ctrl.write_all(&b).await;
        std::mem::forget(ctrl); // the control stream stays open
    }
    let uni = {
        let conn = conn.clone();
        let out = out.clone();
        tokio::spawn(async move {
            while let Ok(r) = conn.accept_uni().await {
                tokio::spawn(read_uni(r, out.clone(), conn.stable_id()));
            }
        })
    };
    while let Ok((send, recv)) = conn.accept_bi().await {
        tokio::spawn(serve_request(send, recv, out.clone(), conn.clone(), done.clone()));
    }
    uni.abort();
}

/// Decrypts the client's Initial packets, grouped into connections.
fn decrypt_first_flights(datagrams: &[(SocketAddr, Vec<u8>)]) -> Vec<QuicConnection> {
    use rustls::quic::{Keys, Version};
    let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let tls13 = suite.tls13().expect("TLS 1.3 suite");
    let quic_alg = tls13.quic.expect("QUIC support");

    struct State {
        addr: SocketAddr,
        keys: Keys,
        conn: QuicConnection,
        crypto: BTreeMap<u64, Vec<u8>>,
        complete: bool,
    }
    let mut states: Vec<State> = Vec::new();
    for (addr, d) in datagrams {
        let mut pos = 0;
        let mut counted = false;
        let mut last_state: Option<usize> = None;
        while pos < d.len() {
            let p = &d[pos..];
            if p[0] & 0x80 == 0 || p.len() < 7 {
                if p.iter().all(|b| *b == 0) && pos > 0 {
                    // Datagram padding after the packets, not inside them.
                    if let Some(s) = last_state.and_then(|k| states.get_mut(k)) {
                        if !s.conn.first_flight.is_empty() && s.conn.first_flight_sizes.len() <= 2 {
                            s.conn.zero_padded = true;
                        }
                    }
                }
                break; // short header: past the handshake
            }
            let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
            let ty = (p[0] >> 4) & 0x03;
            let mut i = 5;
            let dcid_len = p[i] as usize;
            let dcid = &p[i + 1..(i + 1 + dcid_len).min(p.len())];
            i += 1 + dcid_len;
            let Some(&scid_len) = p.get(i) else { break };
            let scid_len = scid_len as usize;
            i += 1 + scid_len;
            if ty == 0 {
                let Some(tl) = read_varint(p, &mut i) else { break };
                i += tl as usize;
            }
            let Some(length) = read_varint(p, &mut i) else { break };
            let end = (i + length as usize).min(p.len());
            let packet_len = end;

            // Which connection: one whose keys open this packet, or a new one.
            let mut state_idx = None;
            if ty == 0 {
                let try_open = |keys: &Keys| -> Option<(Vec<u8>, u64)> {
                    let mut pkt = p[..end].to_vec();
                    let pn_off = i;
                    let sample = pkt.get(pn_off + 4..pn_off + 4 + keys.remote.header.sample_len())?.to_vec();
                    let (head, rest) = pkt.split_at_mut(pn_off);
                    keys.remote.header.decrypt_in_place(&sample, &mut head[0], &mut rest[..4]).ok()?;
                    let pn_len = (pkt[0] & 0x03) as usize + 1;
                    let mut pn = 0u64;
                    for b in &pkt[pn_off..pn_off + pn_len] {
                        pn = (pn << 8) | *b as u64;
                    }
                    let (header, payload) = pkt.split_at_mut(pn_off + pn_len);
                    let plain = keys.remote.packet.decrypt_in_place(pn, header, payload).ok()?;
                    Some((plain.to_vec(), pn))
                };
                let mut opened = None;
                for (k, s) in states.iter().enumerate().rev() {
                    if s.addr == *addr {
                        if let Some(o) = try_open(&s.keys) {
                            opened = Some((k, o));
                            break;
                        }
                    }
                }
                if opened.is_none() {
                    let keys = Keys::initial(Version::V1, tls13, quic_alg, dcid, rustls::Side::Server);
                    if let Some(o) = try_open(&keys) {
                        states.push(State {
                            addr: *addr,
                            keys,
                            conn: QuicConnection {
                                version,
                                dcid_len,
                                scid_len,
                                dcid: dcid.to_vec(),
                                remote: Some(*addr),
                                ..Default::default()
                            },
                            crypto: BTreeMap::new(),
                            complete: false,
                        });
                        opened = Some((states.len() - 1, o));
                    }
                }
                if let Some((k, (plain, _pn))) = opened {
                    state_idx = Some(k);
                    last_state = Some(k);
                    let s = &mut states[k];
                    if !s.complete {
                        if let Some(frames) = parse_initial_frames(&plain, &mut s.crypto) {
                            if frames.iter().any(|f| matches!(f, InitialFrame::Crypto { .. })) {
                                s.conn.first_flight.push(frames);
                                s.conn.packet_types.push(0);
                                if !counted {
                                    s.conn.first_flight_sizes.push(d.len());
                                    counted = true;
                                }
                            }
                        }
                        let stream = assemble_crypto(&s.crypto);
                        if stream.len() >= 4 {
                            let len = u32::from_be_bytes([0, stream[1], stream[2], stream[3]]) as usize;
                            if stream.len() >= 4 + len {
                                s.conn.client_hello = stream[..4 + len].to_vec();
                                s.complete = true;
                            }
                        }
                    }
                }
            } else if ty == 1 {
                // 0-RTT: belongs to the newest connection from this address.
                if let Some(s) = states.iter_mut().rev().find(|s| s.addr == *addr) {
                    if s.conn.packet_types.len() < 16 {
                        s.conn.packet_types.push(1);
                    }
                }
            }
            let _ = state_idx;
            pos += packet_len;
        }
    }
    states.into_iter().filter(|s| s.complete).map(|s| s.conn).collect()
}

/// Runs the HTTP/3 server until the page is done (or `timeout`), then
/// returns what was recorded.
pub fn capture(listen: &str, host: &str, timeout: Duration) -> Result<QuicCapture, Box<dyn Error>> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async move {
        let (crypto, spki, cert_b64) = server_crypto(host)?;
        let qcrypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?;
        let server = quinn::ServerConfig::with_crypto(Arc::new(qcrypto));
        let socket = std::net::UdpSocket::bind(listen)?;
        let local = socket.local_addr()?;
        let runtime: Arc<dyn Runtime> = Arc::new(quinn::TokioRuntime);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let tee = Arc::new(Tee { inner: runtime.wrap_udp_socket(socket)?, seen: seen.clone() });
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server),
            tee,
            runtime,
        )?;
        eprintln!("Listening for QUIC on udp/{local}.");
        eprintln!("Certificate public key (SPKI SHA-256, base64): {spki}");
        println!("spki={spki}");
        println!("cert={cert_b64}");
        eprintln!("Open https://{host}:{}/ in a browser forced to HTTP/3, for example", local.port());
        eprintln!(
            "  chrome --origin-to-force-quic-on={host}:{port} --ignore-certificate-errors-spki-list={spki} https://{host}:{port}/",
            port = local.port()
        );

        let out = Arc::new(Mutex::new(QuicCapture::default()));
        let done = Arc::new(tokio::sync::Notify::new());
        let deadline = Instant::now() + timeout;
        let mut first = true;
        loop {
            tokio::select! {
                incoming = endpoint.accept() => {
                    let Some(incoming) = incoming else { break };
                    tokio::spawn(serve_connection(incoming, out.clone(), first, done.clone()));
                    first = false;
                }
                _ = done.notified() => {
                    // Let the last datagrams arrive.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    break;
                }
                _ = tokio::time::sleep_until(deadline.into()) => {
                    eprintln!("Timed out waiting for the browser.");
                    break;
                }
            }
        }
        endpoint.close(0u32.into(), b"done");
        let datagrams = seen.lock().unwrap().clone();
        let mut result = std::mem::take(&mut *out.lock().unwrap());
        result.connections = decrypt_first_flights(&datagrams);
        Ok(result)
    })
}

// --serve: HTTP/3 for every visitor, each connection filed under its visitor.

/// What the HTTP/3 server of `--serve` reports to the visitors' captures.
pub trait Visitors: Send + Sync + 'static {
    /// The first request on a connection names its visitor, who gets the
    /// connection's record. False for a token nobody was given.
    fn attach(&self, token: &str, record: Arc<Mutex<QuicCapture>>) -> bool;
    /// The visitor's page arrived over HTTP/3: the last thing it sends.
    fn h3_done(&self, token: &str);
}

/// One visitor's connections as one capture, in the order they were filed:
/// the HTTP/3 control stream of the first that has one, the others'
/// PRIORITY_UPDATEs, and every request.
pub fn merge(parts: &[QuicCapture]) -> QuicCapture {
    let mut out = QuicCapture::default();
    for p in parts {
        out.connections.extend(p.connections.iter().cloned());
        out.requests.extend(p.requests.iter().cloned());
        if out.alpn.is_none() {
            out.alpn = p.alpn.clone();
        }
        if out.control_conn.is_none() && p.control_conn.is_some() {
            out.control_conn = p.control_conn;
            out.uni_streams = p.uni_streams.clone();
            out.settings = p.settings.clone();
            out.control_frames = p.control_frames.clone();
        } else {
            let updates = p.control_frames.iter().filter(|(t, _)| *t == 0xf0700).map(|(_, payload)| payload.clone());
            out.later_priority_updates.extend(updates);
        }
        out.later_priority_updates.extend(p.later_priority_updates.iter().cloned());
    }
    out
}

/// Long-header datagrams (the handshake) per address, for a while.
type Seen = Arc<Mutex<HashMap<SocketAddr, Vec<(Instant, Vec<u8>)>>>>;

/// A UDP socket that keeps each address's handshake datagrams, so a
/// connection's Initial packets can be read once its visitor is known.
struct AddrTee {
    inner: Arc<dyn AsyncUdpSocket>,
    seen: Seen,
}

impl fmt::Debug for AddrTee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AddrTee")
    }
}

impl AsyncUdpSocket for AddrTee {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }
    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> Poll<io::Result<usize>> {
        let r = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(n)) = &r {
            let now = Instant::now();
            let mut seen = self.seen.lock().unwrap();
            for i in 0..*n {
                let m = &meta[i];
                for d in bufs[i][..m.len].chunks(m.stride.max(1)) {
                    if d.first().is_none_or(|b| b & 0x80 == 0) {
                        continue; // short header: after the handshake
                    }
                    let known = seen.len();
                    match seen.get_mut(&m.addr) {
                        Some(list) if list.len() < 32 => list.push((now, d.to_vec())),
                        Some(_) => {}
                        None if known < 8192 => {
                            seen.insert(m.addr, vec![(now, d.to_vec())]);
                        }
                        None => {}
                    }
                }
            }
        }
        r
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Serves HTTP/3 to visitors until the socket fails. Each connection's
/// record goes to the visitor named by its first request (`?t=`).
pub fn serve_visitors(
    socket: std::net::UdpSocket,
    crypto: rustls::ServerConfig,
    visitors: Arc<dyn Visitors>,
) -> Result<(), Box<dyn Error>> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async move {
        let qcrypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(qcrypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(20).try_into()?));
        server.transport_config(Arc::new(transport));
        server.max_incoming(1024);
        let runtime: Arc<dyn Runtime> = Arc::new(quinn::TokioRuntime);
        let seen: Seen = Arc::default();
        let tee = Arc::new(AddrTee { inner: runtime.wrap_udp_socket(socket)?, seen: seen.clone() });
        let endpoint =
            quinn::Endpoint::new_with_abstract_socket(quinn::EndpointConfig::default(), Some(server), tee, runtime)?;
        let pruned = seen.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                let now = Instant::now();
                pruned.lock().unwrap().retain(|_, list| {
                    list.last().is_some_and(|(t, _)| now.duration_since(*t) < Duration::from_secs(60))
                });
            }
        });
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(visitor_connection(incoming, seen.clone(), visitors.clone()));
        }
        Ok(())
    })
}

async fn visitor_connection(incoming: quinn::Incoming, seen: Seen, visitors: Arc<dyn Visitors>) {
    let dcid = incoming.orig_dst_cid().to_vec();
    let remote = incoming.remote_address();
    let Ok(conn) = incoming.await else { return };
    let record = Arc::new(Mutex::new(QuicCapture::default()));
    record.lock().unwrap().alpn = conn
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.protocol)
        .map(|p| String::from_utf8_lossy(&p).into_owned());
    // Our control stream with (empty) SETTINGS, kept open while the
    // connection lasts.
    let _control = match conn.open_uni().await {
        Ok(mut ctrl) => {
            let mut b = vec![0x00];
            frame(&mut b, 0x04, &[]);
            let _ = ctrl.write_all(&b).await;
            Some(ctrl)
        }
        Err(_) => None,
    };
    let uni = {
        let conn = conn.clone();
        let record = record.clone();
        tokio::spawn(async move {
            while let Ok(r) = conn.accept_uni().await {
                tokio::spawn(read_uni(r, record.clone(), conn.stable_id()));
            }
        })
    };
    let owner: Arc<Mutex<Option<String>>> = Arc::default();
    let first = FirstFlight { seen, dcid, remote };
    let first = Arc::new(first);
    while let Ok((send, recv)) = conn.accept_bi().await {
        let request = VisitorRequest {
            record: record.clone(),
            conn: conn.clone(),
            owner: owner.clone(),
            first: first.clone(),
            visitors: visitors.clone(),
        };
        tokio::spawn(request.serve(send, recv));
    }
    uni.abort();
}

/// Where a connection's Initial packets are found.
struct FirstFlight {
    seen: Seen,
    dcid: Vec<u8>,
    remote: SocketAddr,
}

impl FirstFlight {
    fn read(&self) -> Option<QuicConnection> {
        let datagrams: Vec<(SocketAddr, Vec<u8>)> = self
            .seen
            .lock()
            .unwrap()
            .get(&self.remote)
            .map(|list| list.iter().map(|(_, d)| (self.remote, d.clone())).collect())
            .unwrap_or_default();
        decrypt_first_flights(&datagrams).into_iter().find(|c| c.dcid == self.dcid)
    }
}

struct VisitorRequest {
    record: Arc<Mutex<QuicCapture>>,
    conn: quinn::Connection,
    owner: Arc<Mutex<Option<String>>>,
    first: Arc<FirstFlight>,
    visitors: Arc<dyn Visitors>,
}

impl VisitorRequest {
    async fn serve(self, mut send: quinn::SendStream, mut recv: quinn::RecvStream) {
        let mut buf = Vec::new();
        let Some((0x01, block)) = read_frame(&mut recv, &mut buf).await else { return };
        let Ok((headers, _)) = qpack::Decoder::new(0).decode(&block) else { return };
        let path = headers.iter().find(|(n, _)| n == ":path").map(|(_, v)| v.clone()).unwrap_or_default();
        while read_frame(&mut recv, &mut buf).await.is_some() {}
        self.record.lock().unwrap().requests.push(H3Request { path: path.clone(), headers });

        let token = crate::h2::query_param(&path, "t").filter(|t| crate::h2::is_token(t));
        if let Some(t) = &token {
            let first = {
                let mut owner = self.owner.lock().unwrap();
                owner.is_none().then(|| *owner = Some(t.clone())).is_some()
            };
            if first {
                if let Some(c) = self.first.read() {
                    self.record.lock().unwrap().connections.push(c);
                }
                self.visitors.attach(t, self.record.clone());
            }
        }
        let page;
        let (status, body, ctype): (&str, &[u8], &str) = match (path.split('?').next().unwrap_or_default(), &token) {
            (PROBE | RESUME, _) => ("200", b"h3", "text/plain"),
            (H3_PAGE, Some(t)) => {
                page = crate::h2::page("", Some(t), true);
                ("200", page.as_bytes(), "text/html; charset=utf-8")
            }
            _ => ("404", b"", "text/plain"),
        };
        let mut resp = Vec::new();
        frame(
            &mut resp,
            0x01,
            &qpack::encode_field_section(&[(":status", status), ("content-type", ctype), ("cache-control", "no-store")]),
        );
        frame(&mut resp, 0x00, body);
        let _ = send.write_all(&resp).await;
        let _ = send.finish();
        let _ = send.stopped().await;
        match (path.split('?').next().unwrap_or_default(), &token) {
            (PROBE, _) => {
                // A new connection for the next fetch, to see the resumed hello.
                tokio::time::sleep(Duration::from_millis(100)).await;
                self.conn.close(0x100u32.into(), b"");
            }
            (H3_PAGE, Some(t)) => self.visitors.h3_done(t),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_a_visitors_connections() {
        let control = |settings: Vec<(u64, u64)>, frames: Vec<(u64, Vec<u8>)>| QuicCapture {
            settings,
            control_frames: frames,
            control_conn: Some(1),
            ..Default::default()
        };
        let mut first = control(vec![(1, 0)], vec![(0x04, vec![]), (0xf0700, b"\x00u=0".to_vec())]);
        first.connections.push(QuicConnection { dcid: vec![1], ..Default::default() });
        first.requests.push(H3Request { path: PROBE.into(), headers: vec![] });
        let mut second = control(vec![(1, 99)], vec![(0x04, vec![]), (0xf0700, b"\x04u=1".to_vec())]);
        second.connections.push(QuicConnection { dcid: vec![2], ..Default::default() });
        second.requests.push(H3Request { path: RESUME.into(), headers: vec![] });

        let m = merge(&[first, second]);
        assert_eq!(m.connections.iter().map(|c| c.dcid[0]).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(m.settings, [(1, 0)]);
        assert_eq!(m.later_priority_updates, [b"\x04u=1".to_vec()]);
        assert_eq!(m.requests.len(), 2);
    }
}
