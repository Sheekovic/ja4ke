//! HTTP/3 (RFC 9114) over a quinn connection, laid out like the profile's
//! browser: its SETTINGS (with GREASE), a GREASE frame and PRIORITY_UPDATE
//! frames on the control stream, and its pseudo-header order.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ja4ke_core::profile::Http3Profile;
use ja4ke_core::qpack::{self, QpackError};
use ja4ke_core::quic::{is_reserved_h3, read_varint, write_varint};
use tokio::sync::Notify;

use crate::body::ChunkSender;
use crate::error::ClientError;

type Result<T> = std::result::Result<T, ClientError>;

const DATA: u64 = 0x00;
const HEADERS: u64 = 0x01;
const SETTINGS: u64 = 0x04;
const GOAWAY: u64 = 0x07;
const PRIORITY_UPDATE_REQUEST: u64 = 0xf0700;
const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;

fn h3_err(what: impl std::fmt::Display) -> ClientError {
    ClientError::Protocol(format!("HTTP/3: {what}"))
}

fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    btls::rand::rand_bytes(&mut b).expect("random bytes");
    u64::from_le_bytes(b)
}

/// A reserved ("GREASE") HTTP/3 identifier, 0x1f * N + 0x21, with an N of
/// `bits` random bits: Chrome 32 (its ids measure up to about 2^37), Firefox
/// 57 (the most that keeps the id a varint).
fn grease_id(bits: u8) -> u64 {
    let bits = bits.clamp(1, 57);
    0x1f * (random_u64() >> (64 - u32::from(bits))) + 0x21
}

fn frame(out: &mut Vec<u8>, ty: u64, payload: &[u8]) {
    write_varint(out, ty);
    write_varint(out, payload.len() as u64);
    out.extend_from_slice(payload);
}

struct Shared {
    decoder: Mutex<qpack::Decoder>,
    inserted: Notify,
    decoder_stream: tokio::sync::Mutex<Option<quinn::SendStream>>,
    goaway: AtomicBool,
}

/// One HTTP/3 connection.
pub(crate) struct H3Connection {
    conn: quinn::Connection,
    // Kept so the socket lives as long as the connection.
    _endpoint: quinn::Endpoint,
    control: tokio::sync::Mutex<quinn::SendStream>,
    profile: Http3Profile,
    shared: Arc<Shared>,
    /// `true` once the handshake is done; `false` while requests still go
    /// out as 0-RTT early data.
    confirmed: tokio::sync::watch::Receiver<bool>,
    /// The server refused the 0-RTT data: what was sent early is resent.
    early_rejected: AtomicBool,
    /// A 0-RTT connection whose handshake then failed (or took too long):
    /// what was sent early can go over TCP instead.
    handshake_failed: AtomicBool,
}

/// Opens the control stream: SETTINGS (with GREASE) and a GREASE frame.
async fn open_control(conn: &quinn::Connection, profile: &Http3Profile) -> Result<quinn::SendStream> {
    let mut control = conn.open_uni().await.map_err(h3_err)?;
    let mut out = vec![0x00]; // control stream
    let mut settings = Vec::new();
    for &(id, value) in &profile.settings {
        let (id, value) = if is_reserved_h3(id) { (grease_id(32), random_u64() & 0xffff_ffff) } else { (id, value) };
        write_varint(&mut settings, id);
        write_varint(&mut settings, value);
    }
    frame(&mut out, SETTINGS, &settings);
    if profile.grease_frame {
        let mut payload = [0u8; 8];
        btls::rand::rand_bytes(&mut payload).expect("random bytes");
        let len = (random_u64() % (u64::from(profile.grease_frame_max_len.min(8)) + 1)) as usize;
        frame(&mut out, grease_id(profile.grease_frame_n_bits), &payload[..len]);
    }
    control.write_all(&out).await.map_err(h3_err)?;
    Ok(control)
}

impl H3Connection {
    /// `zero_rtt`: for a connection that sends 0-RTT, quinn's answer to
    /// whether the server took it. Like Chrome, the control stream and
    /// GET/HEAD requests then go out before the handshake ends.
    pub(crate) async fn start(
        conn: quinn::Connection,
        endpoint: quinn::Endpoint,
        profile: Http3Profile,
        zero_rtt: Option<(quinn::ZeroRttAccepted, Duration)>,
    ) -> Result<Arc<Self>> {
        let table = profile
            .settings
            .iter()
            .find(|(id, _)| *id == SETTINGS_QPACK_MAX_TABLE_CAPACITY)
            .map_or(0, |&(_, v)| v);
        let control = open_control(&conn, &profile).await?;
        let shared = Arc::new(Shared {
            decoder: Mutex::new(qpack::Decoder::new(table)),
            inserted: Notify::new(),
            decoder_stream: tokio::sync::Mutex::new(None),
            goaway: AtomicBool::new(false),
        });
        tokio::spawn(accept_uni(conn.clone(), shared.clone()));
        let (confirm, confirmed) = tokio::sync::watch::channel(zero_rtt.is_none());
        let this = Arc::new(Self {
            conn,
            _endpoint: endpoint,
            control: tokio::sync::Mutex::new(control),
            profile,
            shared,
            confirmed,
            early_rejected: AtomicBool::new(false),
            handshake_failed: AtomicBool::new(false),
        });
        if let Some((accepted, handshake_timeout)) = zero_rtt {
            let weak = Arc::downgrade(&this);
            tokio::spawn(async move {
                let ok = tokio::time::timeout(handshake_timeout, accepted).await;
                let Some(this) = weak.upgrade() else { return };
                let ok = match ok {
                    Ok(ok) if ok || this.conn.close_reason().is_none() => ok,
                    _ => {
                        this.conn.close(0u32.into(), b"");
                        this.handshake_failed.store(true, Ordering::Relaxed);
                        let _ = confirm.send(true);
                        return;
                    }
                };
                let alpn = this
                    .conn
                    .handshake_data()
                    .and_then(|d| d.downcast::<super::crypto::HandshakeData>().ok())
                    .and_then(|d| d.protocol);
                if alpn.as_deref() != Some(b"h3") {
                    this.conn.close(0u32.into(), b"");
                } else if !ok {
                    // Streams opened early are gone: a new control stream,
                    // and the decoder stream reopens when next needed.
                    this.early_rejected.store(true, Ordering::Relaxed);
                    *this.shared.decoder_stream.lock().await = None;
                    match open_control(&this.conn, &this.profile).await {
                        Ok(c) => *this.control.lock().await = c,
                        Err(_) => this.conn.close(0x101u32.into(), b""), // H3_GENERAL_PROTOCOL_ERROR
                    }
                }
                let _ = confirm.send(true);
            });
        }
        Ok(this)
    }

    /// Waits until the handshake is over (at once without 0-RTT).
    pub(crate) async fn confirmed(&self) {
        let mut rx = self.confirmed.clone();
        let _ = rx.wait_for(|done| *done).await;
    }

    pub(crate) fn rtt(&self) -> Duration {
        self.conn.rtt()
    }

    /// See the field of the same name.
    pub(crate) fn handshake_failed(&self) -> bool {
        self.handshake_failed.load(Ordering::Relaxed)
    }

    /// Whether new requests can go on this connection.
    pub(crate) fn is_usable(&self) -> bool {
        self.conn.close_reason().is_none() && !self.shared.goaway.load(Ordering::Relaxed)
    }

    pub(crate) fn close(&self) {
        self.conn.close(0x100u32.into(), b""); // H3_NO_ERROR
    }

    /// Sends a request; returns the status and headers once they arrive, and
    /// streams the body into `body_tx`. Before the handshake ends only GET
    /// and HEAD go out (as 0-RTT data, like Chrome); a request the server's
    /// refusal of 0-RTT cut off is sent again.
    pub(crate) async fn request(
        self: &Arc<Self>,
        method: &str,
        scheme: &str,
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<Bytes>,
        body_tx: ChunkSender,
        idle: Duration,
    ) -> Result<(u16, Vec<(String, String)>)> {
        let early = !*self.confirmed.borrow();
        if early && !matches!(method, "GET" | "HEAD") {
            tokio::time::timeout(idle, self.confirmed()).await.map_err(|_| ClientError::Timeout(idle))?;
        }
        let early = !*self.confirmed.borrow();
        let attempt = self.request_once(method, scheme, authority, path, headers, body.clone(), body_tx.clone(), idle);
        let first = if early {
            // Sent before the handshake: give up as soon as it fails.
            let failed = async {
                self.confirmed().await;
                if !self.handshake_failed() {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                r = attempt => r,
                () = failed => Err(h3_err("the QUIC handshake failed")),
            }
        } else {
            attempt.await
        };
        match first {
            Err(_) if early => {
                tokio::time::timeout(idle, self.confirmed()).await.map_err(|_| ClientError::Timeout(idle))?;
                if !self.early_rejected.load(Ordering::Relaxed) || self.handshake_failed() {
                    return first;
                }
                self.request_once(method, scheme, authority, path, headers, body, body_tx, idle).await
            }
            r => r,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn request_once(
        self: &Arc<Self>,
        method: &str,
        scheme: &str,
        authority: &str,
        path: &str,
        headers: &[(String, String)],
        body: Option<Bytes>,
        body_tx: ChunkSender,
        idle: Duration,
    ) -> Result<(u16, Vec<(String, String)>)> {
        let (mut send, mut recv) = self.conn.open_bi().await.map_err(h3_err)?;
        let pseudo = |name: &str| -> Option<&str> {
            match name {
                ":method" => Some(method),
                ":scheme" => Some(scheme),
                ":authority" => Some(authority),
                ":path" => Some(path),
                _ => None,
            }
        };
        let mut order: Vec<&str> = self.profile.pseudo_header_order.iter().map(String::as_str).collect();
        if order.is_empty() {
            order = vec![":method", ":authority", ":scheme", ":path"];
        }
        let mut lower: Vec<(String, &str)> = headers
            .iter()
            .map(|(n, v)| (n.to_ascii_lowercase(), v.as_str()))
            .filter(|(n, _)| !self.profile.drop_headers.iter().any(|d| d.eq_ignore_ascii_case(n)))
            .collect();
        if self.profile.alt_used {
            // Firefox: before the first of these; before `referer` too for
            // no-cors subresources (images).
            let no_cors = lower.iter().any(|(n, v)| n == "sec-fetch-mode" && *v == "no-cors");
            let at = lower
                .iter()
                .position(|(n, _)| {
                    matches!(n.as_str(), "upgrade-insecure-requests" | "priority" | "te")
                        || n.starts_with("sec-fetch-")
                        || (no_cors && n == "referer")
                })
                .unwrap_or(lower.len());
            lower.insert(at, ("alt-used".to_string(), authority));
        }
        let mut fields: Vec<(&str, &str)> = order.iter().filter_map(|p| pseudo(p).map(|v| (*p, v))).collect();
        for (n, v) in &lower {
            // Connection-specific headers do not exist in HTTP/3.
            if !matches!(n.as_str(), "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "host") {
                fields.push((n.as_str(), v));
            }
        }
        let mut out = Vec::new();
        frame(&mut out, HEADERS, &qpack::encode_field_section(&fields));
        if let Some(b) = &body {
            if !b.is_empty() {
                frame(&mut out, DATA, b);
            }
        }
        send.write_all(&out).await.map_err(h3_err)?;
        let _ = send.finish();
        if self.profile.priority_update {
            if let Some((_, value)) = lower.iter().find(|(n, _)| n == "priority") {
                let mut payload = Vec::new();
                write_varint(&mut payload, u64::from(send.id()));
                if self.profile.compact_priority_update {
                    payload.extend(value.bytes().filter(|b| *b != b' '));
                } else {
                    payload.extend_from_slice(value.as_bytes());
                }
                let mut f = Vec::new();
                frame(&mut f, PRIORITY_UPDATE_REQUEST, &payload);
                let _ = self.control.lock().await.write_all(&f).await;
            }
        }
        let stream_id = u64::from(send.id());

        // Response head (skipping 1xx).
        let mut buf = Vec::new();
        let (status, fields) = loop {
            let (ty, payload) = tokio::time::timeout(idle, read_frame(&mut recv, &mut buf))
                .await
                .map_err(|_| ClientError::Timeout(idle))??
                .ok_or_else(|| h3_err("stream ended before the response headers"))?;
            if ty != HEADERS {
                continue; // unknown or reserved frames are skipped
            }
            let fields = self.decode(stream_id, &payload, idle).await?;
            let status: u16 = fields
                .iter()
                .find(|(n, _)| n == ":status")
                .and_then(|(_, v)| v.parse().ok())
                .ok_or_else(|| h3_err("response without :status"))?;
            if (100..200).contains(&status) {
                continue;
            }
            break (status, fields);
        };
        let headers = fields.into_iter().filter(|(n, _)| !n.starts_with(':')).collect();
        tokio::spawn(async move {
            loop {
                match read_frame(&mut recv, &mut buf).await {
                    Ok(Some((DATA, payload))) => {
                        if body_tx.send(Ok(Bytes::from(payload))).await.is_err() {
                            let _ = recv.stop(0x10c_u32.into()); // H3_REQUEST_CANCELLED
                            return;
                        }
                    }
                    Ok(Some(_)) => {} // trailers, unknown frames
                    Ok(None) => return,
                    Err(e) => {
                        let _ = body_tx.send(Err(e)).await;
                        return;
                    }
                }
            }
        });
        Ok((status, headers))
    }

    async fn decode(&self, stream_id: u64, block: &[u8], wait: Duration) -> Result<Vec<(String, String)>> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let notified = self.shared.inserted.notified();
            let r = self.shared.decoder.lock().unwrap().decode(block);
            match r {
                Ok((fields, dynamic)) => {
                    if dynamic {
                        self.shared.write_decoder_stream(&self.conn, &qpack::section_ack(stream_id)).await;
                    }
                    return Ok(fields);
                }
                Err(QpackError::Blocked(_)) => {
                    if tokio::time::timeout_at(deadline, notified).await.is_err() {
                        return Err(ClientError::Timeout(wait));
                    }
                }
                Err(e) => return Err(h3_err(e)),
            }
        }
    }
}

impl Shared {
    async fn write_decoder_stream(&self, conn: &quinn::Connection, data: &[u8]) {
        let mut stream = self.decoder_stream.lock().await;
        if stream.is_none() {
            if let Ok(mut s) = conn.open_uni().await {
                if s.write_all(&[0x03]).await.is_ok() {
                    *stream = Some(s);
                }
            }
        }
        if let Some(s) = stream.as_mut() {
            let _ = s.write_all(data).await;
        }
    }
}

/// Reads one frame: Ok(None) at the end of the stream.
async fn read_frame(recv: &mut quinn::RecvStream, buf: &mut Vec<u8>) -> Result<Option<(u64, Vec<u8>)>> {
    loop {
        let mut pos = 0;
        if let (Some(t), Some(len)) = (read_varint(buf, &mut pos), read_varint(buf, &mut pos)) {
            if len > 64 << 20 {
                return Err(h3_err("frame too large"));
            }
            let end = pos + len as usize;
            if buf.len() >= end {
                let payload = buf[pos..end].to_vec();
                buf.drain(..end);
                return Ok(Some((t, payload)));
            }
        }
        let mut chunk = [0u8; 16 * 1024];
        match recv.read(&mut chunk).await.map_err(h3_err)? {
            Some(n) => buf.extend_from_slice(&chunk[..n]),
            None if buf.is_empty() => return Ok(None),
            None => return Err(h3_err("stream ended inside a frame")),
        }
    }
}

/// The server's unidirectional streams: control (SETTINGS, GOAWAY) and the
/// QPACK encoder stream.
async fn accept_uni(conn: quinn::Connection, shared: Arc<Shared>) {
    while let Ok(mut recv) = conn.accept_uni().await {
        let shared = shared.clone();
        let conn = conn.clone();
        tokio::spawn(async move {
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
            match ty {
                0x00 => {
                    while let Ok(Some((t, _))) = read_frame(&mut recv, &mut buf).await {
                        if t == GOAWAY {
                            shared.goaway.store(true, Ordering::Relaxed);
                        }
                    }
                }
                0x02 => loop {
                    if !buf.is_empty() {
                        let data = std::mem::take(&mut buf);
                        let (applied, increment) = {
                            let mut d = shared.decoder.lock().unwrap();
                            match d.feed_encoder_stream(&data) {
                                Ok(n) => (n, d.take_insert_count_increment()),
                                Err(_) => {
                                    conn.close(0x200u32.into(), b""); // QPACK_DECOMPRESSION_FAILED
                                    return;
                                }
                            }
                        };
                        if applied > 0 {
                            shared.inserted.notify_waiters();
                        }
                        if let Some(inc) = increment {
                            shared.write_decoder_stream(&conn, &inc).await;
                        }
                    }
                    match recv.read(&mut chunk).await {
                        Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                },
                _ => while let Ok(Some(_)) = recv.read(&mut chunk).await {},
            }
        });
    }
}
