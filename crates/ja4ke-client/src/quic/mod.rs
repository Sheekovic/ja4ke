//! HTTP/3 over QUIC with the profile's `[quic]` fingerprint: the ClientHello
//! from ja4ke's BoringSSL, the browser's transport parameters, connection ID
//! lengths, Initial size and "chaos protection" (a small patch to quinn-proto,
//! vendor/quinn-proto/patches/ja4ke.patch), and its HTTP/3 layer.

pub(crate) mod crypto;
pub(crate) mod h3;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ja4ke_core::profile::{Profile, QuicProfile};
use ja4ke_core::quic::{is_reserved, write_varint};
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
pub(crate) fn encode_transport_parameters(q: &QuicProfile, version: u32, own: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut items: Vec<(u64, Vec<u8>)> = Vec::with_capacity(q.transport_parameters.len());
    for p in &q.transport_parameters {
        let item = if is_reserved(p.id) {
            let id = 31 * random_below(((1u64 << 62) - 27) / 31) + 27;
            (id, random_bytes(random_below(17) as usize))
        } else if p.id == 0x0f {
            let scid = own.iter().find(|(id, _)| *id == 0x0f).map(|(_, v)| v.clone()).unwrap_or_default();
            (p.id, scid)
        } else if p.id == 0x11 {
            // Chosen version, then the available ones in random order: the
            // chosen one and a GREASE version (0x?a?a?a?a).
            let grease = (u32::from_le_bytes(random_bytes(4).try_into().expect("4")) & 0xf0f0_f0f0) | 0x0a0a_0a0a;
            let mut available = [version, grease];
            if random_below(2) == 1 {
                available.swap(0, 1);
            }
            let mut v = Vec::with_capacity(12);
            v.extend_from_slice(&version.to_be_bytes());
            for a in available {
                v.extend_from_slice(&a.to_be_bytes());
            }
            (p.id, v)
        } else if let Some(n) = p.int {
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

/// Opens HTTP/3 connections that look like the profile's browser.
pub(crate) struct QuicClient {
    profile: Arc<QuicProfile>,
    crypto: Arc<crypto::ClientCrypto>,
}

impl QuicClient {
    /// `None` when the profile has no `[quic]` section.
    pub(crate) fn new(profile: &Profile, options: &TlsOptions) -> Result<Option<Self>> {
        let Some(q) = &profile.quic else { return Ok(None) };
        let mut p = profile.clone();
        p.tls = q.tls.clone();
        // 0-RTT is not sent yet, so it is not offered either.
        if let Some(r) = &mut p.tls.resumption {
            r.early_data = false;
        }
        let tls = Arc::new(TlsConnector::with_options(&p, options)?);
        let template = q.clone();
        let crypto = Arc::new(crypto::ClientCrypto {
            tls,
            encode_params: Box::new(move |version, own| encode_transport_parameters(&template, version, own)),
        });
        Ok(Some(Self { profile: Arc::new(q.clone()), crypto }))
    }

    pub(crate) fn clear_sessions(&self) {
        self.crypto.tls.clear_sessions();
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
        let dcid_len = q.dcid_len as usize;
        config.initial_dst_cid_provider(Arc::new(move || ConnectionId::new(&random_bytes(dcid_len))));
        let connecting = endpoint
            .connect_with(config, addr, host)
            .map_err(|e| ClientError::Protocol(format!("QUIC: {e}")))?;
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
        H3Connection::start(conn, endpoint, q.http3.clone()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ja4ke_core::quic::parse_transport_parameters;

    #[test]
    fn transport_parameters_follow_the_profile() {
        let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
        let q = profile.quic.unwrap();
        let mut orders = std::collections::HashSet::new();
        for _ in 0..20 {
            let bytes = encode_transport_parameters(&q, 1, &[(0x0f, vec![])]);
            let params = parse_transport_parameters(&bytes).unwrap();
            assert_eq!(params.len(), q.transport_parameters.len());
            let ids: Vec<u64> = params.iter().map(|(id, _)| *id).collect();
            orders.insert(ids.clone());
            for (id, value) in &params {
                if is_reserved(*id) {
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
}
