//! Encodes a Chrome-like ClientHello byte by byte, then checks that parsing it gives
//! back the same fields and the same JA4 as the profile it came from.

use ja4ke_core::clienthello::{extract_handshake, ClientHello, ParseError};
use ja4ke_core::profile::from_hex;
use ja4ke_core::{builtin_profile, grease, Profile};

fn vec8(body: &[u8]) -> Vec<u8> {
    let mut v = vec![body.len() as u8];
    v.extend_from_slice(body);
    v
}

fn vec16(body: &[u8]) -> Vec<u8> {
    let mut v = (body.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(body);
    v
}

fn be16(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

fn strings16(values: &[String]) -> Vec<u8> {
    vec16(&values.iter().flat_map(|s| vec8(s.as_bytes())).collect::<Vec<_>>())
}

/// Gives each GREASE placeholder a distinct real GREASE value, like a browser.
fn fill_grease(values: &[u16], next: &mut u16) -> Vec<u16> {
    values
        .iter()
        .map(|&v| {
            if grease::is_grease(v) {
                *next = next.wrapping_add(0x1010);
                *next
            } else {
                v
            }
        })
        .collect()
}

fn encode(p: &Profile, sni: &str) -> Vec<u8> {
    let t = &p.tls;
    let mut g = 0x0a0a;
    let mut exts = Vec::new();
    for id in fill_grease(&t.extensions, &mut g) {
        let data = match id {
            0x0000 => {
                let mut entry = vec![0u8];
                entry.extend(vec16(sni.as_bytes()));
                vec16(&entry)
            }
            0x000a => vec16(&be16(&fill_grease(&t.supported_groups, &mut g))),
            0x000b => vec8(&t.ec_point_formats),
            0x000d => vec16(&be16(&fill_grease(&t.signature_algorithms, &mut g))),
            0x0010 => strings16(&t.alpn),
            0x001b => vec8(&be16(&t.cert_compression_algorithms)),
            0x002b => vec8(&be16(&fill_grease(&t.supported_versions, &mut g))),
            0x002d => vec8(&t.psk_key_exchange_modes),
            0x0033 => {
                let mut shares = Vec::new();
                for group in fill_grease(&t.key_share_groups, &mut g) {
                    shares.extend(group.to_be_bytes());
                    shares.extend(vec16(&[0x42; 32]));
                }
                vec16(&shares)
            }
            0x44cd | 0x4469 => strings16(&t.alps_protocols),
            0x0005 => vec![1, 0, 0, 0, 0],
            _ => t
                .extension_data
                .get(&format!("{id:04x}"))
                .and_then(|hex| from_hex(hex))
                .unwrap_or_default(),
        };
        exts.extend(id.to_be_bytes());
        exts.extend(vec16(&data));
    }

    let mut body = vec![0x03, 0x03];
    body.extend([0x11; 32]); // random
    body.extend(vec8(&[0x22; 32])); // session id
    body.extend(vec16(&be16(&fill_grease(&t.cipher_suites, &mut g))));
    body.extend(vec8(&[0])); // null compression
    body.extend(vec16(&exts));

    let mut hs = vec![1u8];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    hs
}

fn record(handshake: &[u8], split_at: usize) -> Vec<u8> {
    // Two records, to check reassembly across record boundaries.
    let mut out = Vec::new();
    for part in [&handshake[..split_at], &handshake[split_at..]] {
        out.extend([0x16, 0x03, 0x01]);
        out.extend((part.len() as u16).to_be_bytes());
        out.extend(part);
    }
    out
}

#[test]
fn parses_encoded_chrome_hello() {
    let profile = builtin_profile("chrome-baseline").unwrap();
    let hs = encode(&profile, "example.com");
    let hello = ClientHello::parse(&record(&hs, 100)).unwrap();

    assert_eq!(hello.server_name().as_deref(), Some("example.com"));
    assert_eq!(hello.alpn(), ["h2", "http/1.1"]);
    assert_eq!(hello.alps(), Some((0x44cd, vec!["h2".to_string()])));
    assert_eq!(hello.max_version(), 0x0304);
    assert_eq!(grease::strip(&hello.key_share_groups()), [0x11ec, 0x001d]);
    assert_eq!(hello.ja4().fingerprint(), profile.ja4().fingerprint());
}

#[test]
fn profile_from_capture_matches_source() {
    let profile = builtin_profile("chrome-baseline").unwrap();
    let hello = ClientHello::parse_handshake(&encode(&profile, "example.com")).unwrap();
    let captured = Profile::from_client_hello(&hello, profile.meta.clone(), true);
    assert_eq!(captured.tls, profile.tls);
}

/// Newer Chromium puts GREASE and ML-DSA (0x0904-0x0906) in signature_algorithms.
/// The GREASE value must be normalized and must not change JA4.
#[test]
fn grease_in_signature_algorithms() {
    let mut profile = builtin_profile("chrome-baseline").unwrap();
    let mut sigs = vec![grease::PLACEHOLDER, 0x0904, 0x0905, 0x0906];
    sigs.extend(&profile.tls.signature_algorithms);
    profile.tls.signature_algorithms = sigs;

    let hello = ClientHello::parse_handshake(&encode(&profile, "localhost")).unwrap();
    let captured = Profile::from_client_hello(&hello, profile.meta.clone(), true);
    assert_eq!(captured.tls.signature_algorithms, profile.tls.signature_algorithms);
    // Matches the capture of the Claude desktop app's built-in Chromium.
    assert_eq!(hello.ja4().fingerprint(), "t13d1516h2_8daaf6152771_806a8c22fdea");
}

/// Chrome 159 sends 0xca34, which ja4ke has no field for: its payload must be kept
/// byte for byte through capture -> TOML -> profile.
#[test]
fn unknown_extension_payload_is_kept() {
    let mut profile = builtin_profile("chrome-baseline").unwrap();
    let last = profile.tls.extensions.len() - 1;
    profile.tls.extensions.insert(last, 0xca34);
    let mut missing = profile.clone();
    profile.tls.extension_data.insert("ca34".into(), "0004deadbeef".into());

    let issues = missing.validate();
    assert!(issues.iter().any(|i| i.contains("0xca34")), "{issues:?}");
    missing.tls.extension_data.insert("ca34".into(), "xyz".into());
    assert!(missing.validate().iter().any(|i| i.contains("not valid hex")));

    let hello = ClientHello::parse_handshake(&encode(&profile, "localhost")).unwrap();
    assert_eq!(hello.extension(0xca34), Some(&[0x00, 0x04, 0xde, 0xad, 0xbe, 0xef][..]));
    let captured = Profile::from_client_hello(&hello, profile.meta.clone(), true);
    assert_eq!(captured.tls, profile.tls);
    assert_eq!(captured.validate(), Vec::<String>::new());

    let toml = captured.to_toml();
    assert!(toml.contains("[tls.extension_data]\n\"ca34\" = \"0004deadbeef\""), "{toml}");
    assert_eq!(Profile::from_toml(&toml).unwrap().tls, profile.tls);
}

#[test]
fn needs_more_bytes_until_hello_is_complete() {
    let profile = builtin_profile("chrome-baseline").unwrap();
    let rec = record(&encode(&profile, "example.com"), 100);
    assert_eq!(extract_handshake(&rec[..50]), Ok(None));
    assert_eq!(extract_handshake(&rec[..rec.len() - 1]), Ok(None));
    assert!(extract_handshake(&rec).unwrap().is_some());
}

#[test]
fn rejects_plain_http() {
    let err = ClientHello::parse(b"GET / HTTP/1.1\r\n\r\n").unwrap_err();
    assert_eq!(err, ParseError::NotClientHello(b'G'));
    assert_eq!(extract_handshake(b"GET / HTTP/1.1\r\n\r\n"), Err(ParseError::NotHandshake(b'G')));
}
