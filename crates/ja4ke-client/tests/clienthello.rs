//! The real test of the TLS layer: connect to a local socket, read the
//! ClientHello BoringSSL actually sent, and compare it with the profile.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::thread;

use ja4ke_client::TlsConnector;
use ja4ke_core::clienthello::{extract_handshake, ClientHello};
use ja4ke_core::{builtin_profile, grease, Profile};

/// Sends one handshake from `connector` and returns the ClientHello it produced.
fn capture_hello(connector: &TlsConnector) -> ClientHello {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = sock.read(&mut chunk).unwrap();
            assert!(n > 0, "client closed before sending a full hello");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(hs) = extract_handshake(&buf).unwrap() {
                return ClientHello::parse_handshake(&hs).unwrap();
            }
        }
    });
    let tcp = TcpStream::connect(addr).unwrap();
    // The fake server never answers, so the handshake itself fails.
    let _ = connector.connect("example.com", tcp);
    server.join().unwrap()
}

fn sorted(mut v: Vec<u16>) -> Vec<u16> {
    v.sort_unstable();
    v
}

#[test]
fn chrome_159_client_hello_matches_the_real_browser() {
    let profile = builtin_profile("chrome-159-windows").unwrap();
    let connector = TlsConnector::new(&profile, false).unwrap();

    let mut orders = Vec::new();
    for _ in 0..3 {
        let hello = capture_hello(&connector);
        assert_eq!(hello.server_name().as_deref(), Some("example.com"));
        assert_eq!(
            hello.ja4().fingerprint(),
            "t13d1517h2_8daaf6152771_cb7bf5808d99"
        );

        let sent = Profile::from_client_hello(&hello, profile.meta.clone(), true).tls;
        let mut want = profile.tls.clone();
        want.resumption = None;
        // Chrome shuffles extensions, so compare them as sets; everything else exactly.
        assert_eq!(
            sorted(sent.extensions.clone()),
            sorted(want.extensions.clone())
        );
        orders.push(grease::strip(&sent.extensions));
        want.extensions = sent.extensions.clone();
        assert_eq!(sent, want);
    }
    assert!(
        orders.windows(2).any(|w| w[0] != w[1]),
        "extension order never changed"
    );
}

#[test]
fn baseline_profile_works_too() {
    let profile = builtin_profile("chrome-baseline").unwrap();
    let hello = capture_hello(&TlsConnector::new(&profile, false).unwrap());
    assert_eq!(hello.ja4().fingerprint(), profile.ja4().fingerprint());
}

#[test]
fn unknown_extension_is_refused() {
    let mut profile = builtin_profile("chrome-159-windows").unwrap();
    profile.tls.extensions.insert(3, 0x1234);
    let err = TlsConnector::new(&profile, false).err().unwrap();
    assert!(err.to_string().contains("0x1234"), "{err}");
}

/// Checks any builtin profile (and, with JA4KE_PROFILE=<file.toml>, a new
/// capture) produces exactly its ClientHello.
#[test]
fn every_profile_sends_its_exact_hello() {
    let mut profiles: Vec<Profile> = ja4ke_core::builtin_profile_names()
        .into_iter()
        .map(|n| builtin_profile(n).unwrap())
        .collect();
    if let Ok(path) = std::env::var("JA4KE_PROFILE") {
        profiles.push(Profile::load(path).unwrap());
    }
    for profile in profiles {
        let name = profile.meta.name.clone();
        let hello = capture_hello(
            &TlsConnector::new(&profile, false).unwrap_or_else(|e| panic!("{name}: {e}")),
        );
        let mut sent = Profile::from_client_hello(&hello, profile.meta.clone(), true).tls;
        let mut want = profile.tls.clone();
        want.resumption = None; // checked by resumed_hello_matches_the_measured_one
        if want.permute_extensions {
            assert_eq!(
                sorted(sent.extensions.clone()),
                sorted(want.extensions.clone()),
                "{name}"
            );
            sent.extensions = want.extensions.clone();
        }
        sent.permute_extensions = want.permute_extensions;
        assert_eq!(sent, want, "{name}");
        assert_eq!(
            hello.ja4().fingerprint(),
            profile.ja4().fingerprint(),
            "{name}"
        );
    }
}

/// A TLS server issuing session tickets that allow 0-RTT, for one connection.
fn ticket_server() -> std::net::SocketAddr {
    ticket_server_for(1)
}

fn ticket_server_for(connections: usize) -> std::net::SocketAddr {
    use std::io::Write;
    use std::sync::Arc;
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    config.max_early_data_size = 16384;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for _ in 0..connections {
            let (sock, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let _ = tls.write_all(b"hi");
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    addr
}

/// A second connection resumes the session with the hello the real browser
/// sends when resuming (measured with ja4ke-capture).
#[test]
fn resumed_hello_matches_the_measured_one() {
    for name in ["chrome-159-windows", "firefox-162-windows"] {
        let profile = builtin_profile(name).unwrap();
        let connector = TlsConnector::new(&profile, false).unwrap();
        let tcp = TcpStream::connect(ticket_server()).unwrap();
        let mut tls = connector.connect("localhost", tcp).unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got); // reading takes in the session tickets
        assert_eq!(got, b"hi");

        let hello = capture_hello_for(&connector, "localhost");
        let ids = grease::strip(&hello.extension_ids());
        let fresh = grease::strip(&profile.tls.extensions);
        let r = profile.tls.resumption.clone().unwrap();
        assert_eq!(ids.last(), Some(&0x0029), "{name}: pre_shared_key last");
        assert_eq!(ids.contains(&0x002a), r.early_data, "{name}: early_data");
        assert_eq!(!ids.contains(&0x0023), r.drops_session_ticket, "{name}: session_ticket");
        if r.extensions.is_empty() {
            let mut expect: Vec<u16> = fresh.clone();
            expect.push(0x0029);
            assert_eq!(sorted(ids), sorted(expect), "{name}");
        } else {
            assert_eq!(ids, grease::strip(&r.extensions), "{name}: resumed order");
        }
    }
}

fn capture_hello_for(connector: &TlsConnector, host: &str) -> ClientHello {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = sock.read(&mut chunk).unwrap();
            assert!(n > 0, "client closed before sending a full hello");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(hs) = extract_handshake(&buf).unwrap() {
                return ClientHello::parse_handshake(&hs).unwrap();
            }
        }
    });
    let tcp = TcpStream::connect(addr).unwrap();
    let _ = connector.connect(host, tcp);
    server.join().unwrap()
}

/// With a ticket that allows 0-RTT, the Firefox profile offers early data on
/// the second connection, sends none, and completes the handshake.
#[tokio::test]
async fn zero_rtt_offer_completes_the_handshake() {
    use tokio::io::AsyncReadExt;
    let profile = builtin_profile("firefox-162-windows").unwrap();
    let connector = TlsConnector::new(&profile, false).unwrap();
    let addr = ticket_server_for(2);
    for i in 0..2 {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector.connect_async("localhost", tcp).await.unwrap();
        assert_eq!(tls.ssl().session_reused(), i == 1, "connection {i}");
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got).await;
        assert_eq!(got, b"hi", "connection {i}");
    }
}

/// Measured 2026-12-21: the page's WebSocket opens a new TLS connection that
/// offers only http/1.1, resumes the session, and drops ALPS (Chrome) or
/// compress_certificate (Firefox) and never offers 0-RTT.
#[test]
fn websocket_hello_matches_the_measured_one() {
    for (name, dropped) in [("chrome-159-windows", 0x44cdu16), ("firefox-162-windows", 0x001b)] {
        let profile = builtin_profile(name).unwrap();
        let connector = TlsConnector::new(&profile, false).unwrap();
        let ws = connector
            .for_websocket(&profile, &ja4ke_client::TlsOptions { verify: false, ..Default::default() })
            .unwrap();
        // Fresh WebSocket connection.
        let hello = capture_hello(&ws);
        assert_eq!(hello.alpn(), vec!["http/1.1".to_string()], "{name}");
        let ids = grease::strip(&hello.extension_ids());
        assert!(!ids.contains(&dropped), "{name}: {dropped:#06x} dropped");
        // After the page's connection got a ticket, the WebSocket resumes it.
        let tcp = TcpStream::connect(ticket_server()).unwrap();
        let mut tls = connector.connect("localhost", tcp).unwrap();
        let mut got = Vec::new();
        let _ = tls.read_to_end(&mut got);
        let hello = capture_hello_for(&ws, "localhost");
        let ids = grease::strip(&hello.extension_ids());
        assert_eq!(ids.last(), Some(&0x0029), "{name}: resumed");
        assert!(!ids.contains(&0x002a), "{name}: no 0-RTT on the WebSocket");
        assert!(!ids.contains(&dropped), "{name}");
        let mut expect = grease::strip(&profile.tls.extensions);
        expect.retain(|e| *e != dropped);
        if profile.tls.resumption.as_ref().is_some_and(|r| r.drops_session_ticket) {
            expect.retain(|e| *e != 0x0023);
        }
        expect.push(0x0029);
        if !profile.tls.resumption.as_ref().unwrap().extensions.is_empty() {
            assert_eq!(ids, expect, "{name}: fixed order");
        } else {
            assert_eq!(sorted(ids), sorted(expect), "{name}");
        }
    }
}

/// Firefox's QUIC hello: TLS 1.3 only, yet with extended_master_secret and
/// renegotiation_info, and shuffled with ECH always last (after
/// quic_transport_parameters, which BoringSSL only sends inside QUIC).
#[test]
fn firefox_quic_hello_keeps_its_tail_and_tls12_extensions() {
    let mut profile = builtin_profile("firefox-162-windows").unwrap();
    let quic_tls = profile.quic.take().unwrap().tls;
    assert_eq!(quic_tls.permute_keep_last, [0x0039, 0xfe0d]);
    profile.tls = quic_tls.clone();
    let connector = TlsConnector::new(&profile, false).unwrap();
    let mut orders = std::collections::HashSet::new();
    for _ in 0..8 {
        let hello = capture_hello(&connector);
        let ids = grease::strip(&hello.extension_ids());
        assert_eq!(ids.last(), Some(&0xfe0d), "{ids:04x?}");
        assert!(ids.contains(&0x0017) && ids.contains(&0xff01), "{ids:04x?}");
        let want: Vec<u16> = quic_tls.extensions.iter().copied().filter(|e| *e != 0x0039).collect();
        assert_eq!(sorted(ids.clone()), sorted(want));
        orders.insert(ids);
    }
    assert!(orders.len() > 1, "the order is shuffled per connection");
}
