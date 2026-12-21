//! HTTP/3 over QUIC with the profile's `[quic]` fingerprint: the ClientHello
//! from ja4ke's BoringSSL, the browser's transport parameters, connection ID
//! lengths, Initial size and "chaos protection" (a small patch to quinn-proto,
//! vendor/quinn-proto/patches/ja4ke.patch), and its HTTP/3 layer.

pub(crate) mod crypto;
pub(crate) mod h3;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ja4ke_core::profile::{Profile, QuicProfile};
use ja4ke_core::quic::write_varint;
use quinn_proto::{ConnectionId, IdleTimeout, RandomConnectionIdGenerator, TransportConfig, VarInt};

use crate::error::ClientError;
use crate::tls::{TlsConnector, TlsOptions};

pub(crate) use h3::H3Connection;

type Result<T> = std::result::Result<T, ClientError>;

fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    btls::rand::rand_bytes(&mut b).expect("random bytes");
    b
}

fn random_below(n: u64) -> u64 {
    let b = random_bytes(8);
    u64::from_le_bytes(b.try_into().expect("8 bytes")) % n.max(1)
}

/// The transport parameters as the profile's browser sends them. `own` is
/// what quinn would send; values quinn decides (the source connection ID)
/// come from it.
/// `initial_rtt_us`: the server's round-trip time from an earlier
/// connection, sent as `google_initial_rtt` when the profile does that.
pub(crate) fn encode_transport_parameters(
    q: &QuicProfile,
    version: u32,
    own: &[(u64, Vec<u8>)],
    initial_rtt_us: Option<u64>,
) -> Vec<u8> {
    let mut items: Vec<(u64, Vec<u8>)> = Vec::with_capacity(q.transport_parameters.len() + 1);
    if let (true, Some(rtt)) = (q.google_initial_rtt, initial_rtt_us) {
        let mut v = Vec::new();
        write_varint(&mut v, rtt);
        items.push((0x3127, v));
    }
    for p in &q.transport_parameters {
        let item = if p.is_grease() {
            let id = 31 * random_below(((1u64 << 62) - 27) / 31) + 27;
            (id, random_bytes(random_below(17) as usize))
        } else if p.id == 0x0f {
            let scid = own.iter().find(|(id, _)| *id == 0x0f).map(|(_, v)| v.clone()).unwrap_or_default();
            (p.id, scid)
        } else if p.id == 0x11 {
            // Chosen version, then the available ones, with a fresh GREASE
            // version (0x?a?a?a?a): Chrome's two in random order, or the
            // captured list in its order (Firefox).
            let grease = || (u32::from_le_bytes(random_bytes(4).try_into().expect("4")) & 0xf0f0_f0f0) | 0x0a0a_0a0a;
            let is_grease = |v: u32| v & 0x0f0f_0f0f == 0x0a0a_0a0a;
            let captured: Vec<u32> = p
                .hex
                .as_deref()
                .map(|h| (0..h.len() / 8).filter_map(|i| u32::from_str_radix(&h[8 * i..8 * i + 8], 16).ok()).collect())
                .unwrap_or_default();
            let available: Vec<u32> = if q.fixed_version_order && captured.len() > 1 {
                captured[1..].iter().map(|&v| if is_grease(v) { grease() } else { v }).collect()
            } else {
                let mut a = vec![version, grease()];
                if random_below(2) == 1 {
                    a.swap(0, 1);
                }
                a
            };
            let mut v = Vec::with_capacity(4 + 4 * available.len());
            v.extend_from_slice(&version.to_be_bytes());
            for a in available {
                v.extend_from_slice(&a.to_be_bytes());
            }
            (p.id, v)
        } else if let Some(n) = p.int {
            // active_connection_id_limit: quinn holds at most 8 connection
            // IDs (vendor/quinn-proto), and a server may send as many as
            // advertised.
            let n = if p.id == 0x0e { n.min(8) } else { n };
            let mut v = Vec::new();
            write_varint(&mut v, n);
            (p.id, v)
        } else {
            let hex = p.hex.as_deref().unwrap_or("");
            let bytes = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
            (p.id, bytes)
        };
        items.push(item);
    }
    if q.permute_transport_parameters {
        for i in (1..items.len()).rev() {
            let j = random_below(i as u64 + 1) as usize;
            items.swap(i, j);
        }
    }
    let mut out = Vec::new();
    for (id, value) in items {
        write_varint(&mut out, id);
        write_varint(&mut out, value.len() as u64);
        out.extend_from_slice(&value);
    }
    out
}

/// The profile's integer transport parameter `id`.
fn int_param(q: &QuicProfile, id: u64) -> Option<u64> {
    q.transport_parameters.iter().find(|p| p.id == id).and_then(|p| p.int)
}

/// The shortest wait for the handshake of a connection that sent 0-RTT.
const ZERO_RTT_HANDSHAKE_MIN: Duration = Duration::from_secs(1);

/// Opens HTTP/3 connections that look like the profile's browser.
pub(crate) struct QuicClient {
    profile: Arc<QuicProfile>,
    crypto: Arc<crypto::ClientCrypto>,
    /// Server name -> its last measured round-trip time, in microseconds.
    rtts: Arc<Mutex<HashMap<String, u64>>>,
}

impl QuicClient {
    /// `None` when the profile has no `[quic]` section.
    pub(crate) fn new(profile: &Profile, options: &TlsOptions) -> Result<Option<Self>> {
        let Some(q) = &profile.quic else { return Ok(None) };
        let mut p = profile.clone();
        p.tls = q.tls.clone();
        let tls = Arc::new(TlsConnector::with_options(&p, options)?);
        let template = q.clone();
        let rtts: Arc<Mutex<HashMap<String, u64>>> = Arc::default();
        let known = rtts.clone();
        let crypto = Arc::new(crypto::ClientCrypto {
            tls,
            encode_params: Box::new(move |version, server_name, own| {
                let rtt = known.lock().unwrap_or_else(|e| e.into_inner()).get(server_name).copied();
                encode_transport_parameters(&template, version, own, rtt)
            }),
            memory: Arc::default(),
        });
        Ok(Some(Self { profile: Arc::new(q.clone()), crypto, rtts }))
    }

    pub(crate) fn clear_sessions(&self) {
        self.crypto.tls.clear_sessions();
        self.crypto.memory.clear();
        self.rtts.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn transport(&self, ipv6: bool) -> Result<TransportConfig> {
        let q = &self.profile;
        let var = |v: u64| VarInt::from_u64(v).map_err(|_| ClientError::Protocol(format!("transport parameter {v} too large")));
        let mut t = TransportConfig::default();
        if let Some(ms) = int_param(q, 0x01) {
            t.max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(ms.min(u32::MAX as u64) as u32))));
        }
        if let Some(v) = int_param(q, 0x04) {
            t.receive_window(var(v)?);
        }
        if let Some(v) = int_param(q, 0x05).or(int_param(q, 0x06)) {
            t.stream_receive_window(var(v)?);
        }
        if let Some(v) = int_param(q, 0x08) {
            t.max_concurrent_bidi_streams(var(v)?);
        }
        if let Some(v) = int_param(q, 0x09) {
            t.max_concurrent_uni_streams(var(v)?);
        }
        // Over IPv6 the UDP payload is 20 bytes smaller (a larger IP header).
        let size = if ipv6 { q.initial_size.saturating_sub(20) } else { q.initial_size }.max(1200);
        t.initial_mtu(size);
        t.min_mtu(size);
        t.mtu_discovery_config(None);
        t.chaos_protection(q.chaos_protection);
        t.sni_slicing(q.sni_slicing);
        t.zero_padding(q.zero_padding);
        Ok(t)
    }

    /// Connects to `addr` and starts HTTP/3. One UDP socket per connection,
    /// as Chrome does.
    pub(crate) async fn connect(&self, host: &str, addr: SocketAddr, timeout: Duration) -> Result<Arc<H3Connection>> {
        let q = &self.profile;
        let bind: SocketAddr = if addr.is_ipv6() { "[::]:0".parse().expect("addr") } else { "0.0.0.0:0".parse().expect("addr") };
        let socket = std::net::UdpSocket::bind(bind)?;
        let mut endpoint_config = quinn::EndpointConfig::new(Arc::new(crypto::HmacSha256::random()));
        let scid_len = q.scid_len as usize;
        endpoint_config.cid_generator(move || Box::new(RandomConnectionIdGenerator::new(scid_len)));
        let endpoint = quinn::Endpoint::new(endpoint_config, None, socket, Arc::new(quinn::TokioRuntime))?;
        let mut config = quinn::ClientConfig::new(self.crypto.clone());
        config.transport_config(Arc::new(self.transport(addr.is_ipv6())?));
        config.version(q.version);
        let (dcid_len, random_len) = (q.dcid_len as usize, q.random_dcid_len);
        config.initial_dst_cid_provider(Arc::new(move || {
            let len = if random_len {
                // neqo: 8 to 20 bytes, 8 more than half the time.
                let b = random_bytes(1)[0];
                usize::from(5 + (b & (b >> 4))).max(dcid_len)
            } else {
                dcid_len
            };
            ConnectionId::new(&random_bytes(len))
        }));
        let connecting = endpoint
            .connect_with(config, addr, host)
            .map_err(|e| ClientError::Protocol(format!("QUIC: {e}")))?;
        // A resumed session that allows it: 0-RTT, as Chrome does. The
        // handshake then finishes in the background (H3Connection checks the
        // ALPN and handles a refusal).
        let connecting = match connecting.into_0rtt() {
            Ok((conn, accepted)) => {
                // Requests already went out: a handshake that does not come
                // back in a few round trips is given up (the session then
                // goes over TCP), rather than waiting the whole timeout.
                let rtt = self.rtts.lock().unwrap_or_else(|e| e.into_inner()).get(host).copied().unwrap_or(0);
                let limit = (Duration::from_micros(rtt) * 6).clamp(ZERO_RTT_HANDSHAKE_MIN, timeout.max(ZERO_RTT_HANDSHAKE_MIN));
                let h3 = H3Connection::start(conn, endpoint, q.http3.clone(), Some((accepted, limit))).await?;
                let (rtts, host, waiting) = (self.rtts.clone(), host.to_string(), h3.clone());
                tokio::spawn(async move {
                    waiting.confirmed().await;
                    let rtt_us = (waiting.rtt().as_micros() as u64).max(1);
                    rtts.lock().unwrap_or_else(|e| e.into_inner()).insert(host, rtt_us);
                });
                return Ok(h3);
            }
            Err(connecting) => connecting,
        };
        let conn = tokio::time::timeout(timeout, connecting)
            .await
            .map_err(|_| ClientError::Timeout(timeout))?
            .map_err(|e| ClientError::Protocol(format!("QUIC: {e}")))?;
        let alpn = conn
            .handshake_data()
            .and_then(|d| d.downcast::<crypto::HandshakeData>().ok())
            .and_then(|d| d.protocol);
        if alpn.as_deref() != Some(b"h3") {
            conn.close(0u32.into(), b"");
            return Err(ClientError::Protocol("QUIC: the server did not choose h3".into()));
        }
        // Remembered for the next connection to this server (Chrome keeps it
        // per server too). Never 0: Chrome sends no zero RTT.
        let rtt_us = (conn.rtt().as_micros() as u64).max(1);
        self.rtts.lock().unwrap_or_else(|e| e.into_inner()).insert(host.to_string(), rtt_us);
        H3Connection::start(conn, endpoint, q.http3.clone(), None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ja4ke_core::quic::{is_reserved, parse_transport_parameters};

    #[test]
    fn transport_parameters_follow_the_profile() {
        let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
        let q = profile.quic.unwrap();
        let mut orders = std::collections::HashSet::new();
        for _ in 0..20 {
            let bytes = encode_transport_parameters(&q, 1, &[(0x0f, vec![])], None);
            let params = parse_transport_parameters(&bytes).unwrap();
            assert_eq!(params.len(), q.transport_parameters.len());
            let ids: Vec<u64> = params.iter().map(|(id, _)| *id).collect();
            orders.insert(ids.clone());
            for (id, value) in &params {
                if is_reserved(*id) && !q.transport_parameters.iter().any(|p| p.id == *id) {
                    assert!(value.len() <= 16);
                    continue;
                }
                let want = q.transport_parameters.iter().find(|p| p.id == *id).expect("known id");
                match (*id, want.int) {
                    (0x11, _) => {
                        assert_eq!(value.len(), 12);
                        assert_eq!(&value[..4], &[0, 0, 0, 1]);
                        let rest = [&value[4..8], &value[8..12]];
                        assert!(rest.contains(&&[0u8, 0, 0, 1][..]));
                        let grease = rest.iter().find(|v| **v != [0, 0, 0, 1]).unwrap();
                        assert!(grease.iter().all(|b| b & 0x0f == 0x0a));
                    }
                    (0x0f, _) => assert!(value.is_empty()),
                    (_, Some(n)) => {
                        let mut pos = 0;
                        assert_eq!(ja4ke_core::quic::read_varint(value, &mut pos), Some(n));
                    }
                    _ => {}
                }
            }
        }
        assert!(orders.len() > 1, "the order is shuffled per connection");
    }

    #[test]
    fn google_initial_rtt_only_once_the_rtt_is_known() {
        let mut q = ja4ke_core::builtin_profile("chrome-159-windows").unwrap().quic.unwrap();
        assert!(q.google_initial_rtt);
        let find = |bytes: &[u8]| {
            parse_transport_parameters(bytes).unwrap().into_iter().find(|(id, _)| *id == 0x3127).map(|(_, v)| v)
        };
        assert_eq!(find(&encode_transport_parameters(&q, 1, &[], None)), None);
        let v = find(&encode_transport_parameters(&q, 1, &[], Some(7238))).unwrap();
        assert_eq!(ja4ke_core::quic::read_varint(&v, &mut 0), Some(7238));
        q.google_initial_rtt = false;
        assert_eq!(find(&encode_transport_parameters(&q, 1, &[], Some(7238))), None);
    }

    #[test]
    fn firefox_transport_parameters_keep_their_order_and_version_list() {
        let q = ja4ke_core::builtin_profile("firefox-162-windows").unwrap().quic.unwrap();
        assert!(q.fixed_version_order && q.sni_slicing && q.zero_padding && q.random_dcid_len);
        let want: Vec<u64> = q.transport_parameters.iter().map(|p| p.id).collect();
        let mut greases = std::collections::HashSet::new();
        for _ in 0..10 {
            let params = parse_transport_parameters(&encode_transport_parameters(&q, 1, &[], None)).unwrap();
            let ids: Vec<u64> = params.iter().map(|(id, _)| *id).collect();
            assert_eq!(ids, want, "neqo's order is fixed");
            let get = |id: u64| params.iter().find(|(i, _)| *i == id).map(|(_, v)| v.clone()).unwrap();
            // Chosen version, GREASE, QUIC v2, QUIC v1.
            let v = get(0x11);
            assert_eq!(v.len(), 16);
            assert_eq!(&v[..4], &[0, 0, 0, 1]);
            assert!(v[4..8].iter().all(|b| b & 0x0f == 0x0a));
            assert_eq!(&v[8..], &[0x6b, 0x33, 0x43, 0xcf, 0, 0, 0, 1]);
            greases.insert(v[4..8].to_vec());
            assert_eq!(ja4ke_core::quic::read_varint(&get(0xff02de1a), &mut 0), Some(1000));
            assert!(get(0x1d).is_empty());
        }
        assert!(greases.len() > 1, "a fresh GREASE version per connection");
    }

    #[test]
    fn active_connection_id_limit_is_capped_at_what_quinn_holds() {
        let mut q = ja4ke_core::builtin_profile("firefox-162-windows").unwrap().quic.unwrap();
        let p = q.transport_parameters.iter_mut().find(|p| p.id == 0x0e).unwrap();
        assert_eq!(p.int, Some(8));
        p.int = Some(100);
        let params = parse_transport_parameters(&encode_transport_parameters(&q, 1, &[], None)).unwrap();
        let v = params.iter().find(|(id, _)| *id == 0x0e).unwrap().1.clone();
        assert_eq!(ja4ke_core::quic::read_varint(&v, &mut 0), Some(8));
    }
}
