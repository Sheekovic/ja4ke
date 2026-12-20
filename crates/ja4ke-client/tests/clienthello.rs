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
        let want = profile.tls.clone();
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
