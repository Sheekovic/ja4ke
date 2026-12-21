//! HTTP/3 against a local quinn server: the request arrives as the profile
//! says (QPACK, pseudo-header order, control stream) and the response comes
//! back over QUIC.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ja4ke_client::{Http3Mode, RequestOptions, Session, SessionConfig};
use ja4ke_core::qpack::{encode_field_section, Decoder};
use ja4ke_core::quic::{read_varint, write_varint};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn server_config() -> quinn::ServerConfig {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert: CertificateDer<'static> = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    // X25519 only: the client offers a share for it, so no HelloRetryRequest
    // (one would refuse 0-RTT).
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    let provider = Arc::new(provider);
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // Tickets that allow 0-RTT (RFC 9001 4.6.1).
    tls.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    quinn::ServerConfig::with_crypto(Arc::new(crypto))
}

/// One HTTP/3 frame from `buf`, if complete.
fn take_frame(buf: &mut Vec<u8>) -> Option<(u64, Vec<u8>)> {
    let mut pos = 0;
    let ty = read_varint(buf, &mut pos)?;
    let len = read_varint(buf, &mut pos)? as usize;
    if buf.len() < pos + len {
        return None;
    }
    let payload = buf[pos..pos + len].to_vec();
    buf.drain(..pos + len);
    Some((ty, payload))
}

#[derive(Default)]
struct Seen {
    requests: Vec<Vec<(String, String)>>,
    bodies: Vec<Vec<u8>>,
    control: Vec<u8>,
}

async fn serve(endpoint: quinn::Endpoint, seen: Arc<Mutex<Seen>>) {
    while let Some(incoming) = endpoint.accept().await {
        let seen = seen.clone();
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            // The client's control stream (read whole, for the test).
            let c2 = conn.clone();
            let s2 = seen.clone();
            tokio::spawn(async move {
                while let Ok(mut uni) = c2.accept_uni().await {
                    let mut chunk = [0u8; 4096];
                    while let Ok(Some(n)) = uni.read(&mut chunk).await {
                        s2.lock().unwrap().control.extend_from_slice(&chunk[..n]);
                    }
                }
            });
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let seen = seen.clone();
                tokio::spawn(async move {
                    let data = recv.read_to_end(1 << 20).await.unwrap();
                    let mut buf = data;
                    let mut decoder = Decoder::new(0);
                    let mut fields = Vec::new();
                    let mut body = Vec::new();
                    while let Some((ty, payload)) = take_frame(&mut buf) {
                        match ty {
                            0x01 => fields = decoder.decode(&payload).unwrap().0,
                            0x00 => body.extend_from_slice(&payload),
                            _ => {}
                        }
                    }
                    let path = fields.iter().find(|(k, _)| k == ":path").map(|(_, v)| v.clone()).unwrap_or_default();
                    {
                        let mut s = seen.lock().unwrap();
                        s.requests.push(fields);
                        s.bodies.push(body.clone());
                    }
                    let reply = format!("path={path} body={}", body.len());
                    let head = encode_field_section(&[(":status", "200"), ("content-type", "text/plain"), ("x-test", "h3")]);
                    let mut out = Vec::new();
                    write_varint(&mut out, 0x01);
                    write_varint(&mut out, head.len() as u64);
                    out.extend_from_slice(&head);
                    write_varint(&mut out, 0x00);
                    write_varint(&mut out, reply.len() as u64);
                    out.extend_from_slice(reply.as_bytes());
                    send.write_all(&out).await.unwrap();
                    send.finish().unwrap();
                    let _ = send.stopped().await;
                });
            }
        });
    }
}

#[tokio::test]
async fn http3_request_and_response() {
    let endpoint = quinn::Endpoint::server(server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    tokio::spawn(serve(endpoint, seen.clone()));

    let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
    let session = Session::new(
        profile,
        SessionConfig {
            verify: false,
            timeout: Duration::from_secs(10),
            http3: Http3Mode::Always,
            ..Default::default()
        },
    )
    .unwrap();
    let url = format!("https://127.0.0.1:{port}/hello?x=1");
    let r = session.request("GET", &url, RequestOptions::default()).await.unwrap();
    assert_eq!(r.http_version, "HTTP/3");
    assert_eq!(r.status, 200);
    assert_eq!(String::from_utf8_lossy(&r.body), "path=/hello?x=1 body=0");
    assert!(r.headers.iter().any(|(k, v)| k == "x-test" && v == "h3"));

    let opts = RequestOptions { body: Some(b"{\"a\":1}".to_vec()), ..Default::default() };
    let r = session.request("POST", &url, opts).await.unwrap();
    assert_eq!(r.http_version, "HTTP/3");
    assert_eq!(String::from_utf8_lossy(&r.body), "path=/hello?x=1 body=7");

    let s = seen.lock().unwrap();
    let names: Vec<&str> = s.requests[0].iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(&names[..4], [":method", ":authority", ":scheme", ":path"]);
    assert!(names.contains(&"user-agent") && names.contains(&"sec-ch-ua"));
    assert!(!names.iter().any(|n| *n == "connection" || *n == "host"));
    assert_eq!(s.bodies[1], b"{\"a\":1}");
    // Control stream: type 0, then SETTINGS with Chrome's values.
    let mut control = s.control.clone();
    assert_eq!(control.first(), Some(&0x00));
    control.remove(0);
    let (ty, settings) = take_frame(&mut control).unwrap();
    assert_eq!(ty, 0x04);
    let mut pos = 0;
    let mut ids = Vec::new();
    while pos < settings.len() {
        ids.push((read_varint(&settings, &mut pos).unwrap(), read_varint(&settings, &mut pos).unwrap()));
    }
    assert_eq!(&ids[..4], [(0x1, 65536), (0x6, 262144), (0x7, 100), (0x33, 1)]);
    assert!(ja4ke_core::quic::is_reserved_h3(ids[4].0));
}

fn h3_session() -> Session {
    let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
    Session::new(
        profile,
        SessionConfig { verify: false, timeout: Duration::from_secs(10), http3: Http3Mode::Always, ..Default::default() },
    )
    .unwrap()
}

#[tokio::test]
async fn resumed_connection_sends_its_request_as_0rtt_or_resends_it() {
    // Server A issues the ticket; server B (other ticket keys) cannot read it,
    // so it refuses the 0-RTT request and the client must send it again.
    let a = quinn::Endpoint::server(server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let b = quinn::Endpoint::server(server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let (pa, pb) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
    let (seen_a, seen_b) = (Arc::new(Mutex::new(Seen::default())), Arc::new(Mutex::new(Seen::default())));
    tokio::spawn(serve(a, seen_a.clone()));
    tokio::spawn(serve(b, seen_b.clone()));
    let s = h3_session();
    let get = |port: u16, path: &str| {
        let s = s.clone();
        let url = format!("https://127.0.0.1:{port}{path}");
        async move { s.request("GET", &url, RequestOptions::default()).await.unwrap() }
    };
    assert_eq!(get(pa, "/first").await.http_version, "HTTP/3");
    tokio::time::sleep(Duration::from_millis(100)).await; // the session ticket
    s.close_connections();
    // Accepted 0-RTT on A.
    let r = get(pa, "/again").await;
    assert_eq!((r.http_version, String::from_utf8_lossy(&r.body).into_owned()), ("HTTP/3", "path=/again body=0".to_string()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.close_connections();
    // Refused 0-RTT on B: the GET is resent after the handshake.
    let r = get(pb, "/refused").await;
    assert_eq!((r.http_version, String::from_utf8_lossy(&r.body).into_owned()), ("HTTP/3", "path=/refused body=0".to_string()));
    // A POST on a 0-RTT connection waits for the handshake instead.
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.close_connections();
    let url = format!("https://127.0.0.1:{pa}/post");
    let opts = RequestOptions { body: Some(b"x".to_vec()), ..Default::default() };
    let r = s.request("POST", &url, opts).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&r.body), "path=/post body=1");
    assert_eq!(seen_b.lock().unwrap().requests.len(), 1, "B served the resent request once");
}

/// An HTTPS (TCP) server answering every request with HTTP/1.1 "tcp".
#[allow(deprecated)]
fn tcp_server(port: u16) {
    use std::io::{Read, Write};
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(sock) = sock else { continue };
            let config = config.clone();
            std::thread::spawn(move || {
                let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), sock);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while let Ok(n) = tls.read(&mut chunk) {
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        buf.drain(..end + 4);
                        if tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntcp").is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
}

#[tokio::test]
async fn a_0rtt_request_whose_handshake_never_completes_goes_over_tcp() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config()),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    tokio::spawn(serve(endpoint.clone(), Arc::default()));
    tcp_server(port);
    let s = h3_session();
    let url = format!("https://127.0.0.1:{port}/");
    let r = s.request("GET", &url, RequestOptions::default()).await.unwrap();
    assert_eq!(r.http_version, "HTTP/3");
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.close_connections();
    // The server stops answering QUIC (new connections are dropped
    // silently), so the 0-RTT GET gets no reply.
    endpoint.set_server_config(None);
    let started = std::time::Instant::now();
    let r = s.request("GET", &url, RequestOptions::default()).await.unwrap();
    assert_eq!((r.http_version, &r.body[..]), ("HTTP/1.1", &b"tcp"[..]));
    assert!(started.elapsed() < Duration::from_secs(5), "fell back after {:?}", started.elapsed());
    // QUIC is left alone for this server for a while.
    let r = s.request("GET", &url, RequestOptions::default()).await.unwrap();
    assert_eq!(r.http_version, "HTTP/1.1");
}

/// Firefox's HTTP/3: neqo's QUIC layer (SNI slicing, zero padding, eight
/// connection IDs) works end to end, with Firefox's request and SETTINGS.
#[tokio::test]
async fn firefox_http3_request() {
    // A host name (SNI slicing needs one): "localhost", on whichever loopback
    // address the resolver gives first, so listen on both.
    let seen = Arc::new(Mutex::new(Seen::default()));
    let v4 = quinn::Endpoint::server(server_config(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let port = v4.local_addr().unwrap().port();
    tokio::spawn(serve(v4, seen.clone()));
    if let Ok(v6) = quinn::Endpoint::server(server_config(), format!("[::1]:{port}").parse().unwrap()) {
        tokio::spawn(serve(v6, seen.clone()));
    }
    let profile = ja4ke_core::builtin_profile("firefox-162-windows").unwrap();
    let session = Session::new(
        profile,
        SessionConfig { verify: false, timeout: Duration::from_secs(10), http3: Http3Mode::Always, ..Default::default() },
    )
    .unwrap();
    let url = format!("https://localhost:{port}/ff");
    for _ in 0..2 {
        let r = session.request("GET", &url, RequestOptions::default()).await.unwrap();
        assert_eq!(r.http_version, "HTTP/3");
        assert_eq!(r.status, 200);
        tokio::time::sleep(Duration::from_millis(100)).await;
        session.close_connections(); // the second request resumes
    }
    let s = seen.lock().unwrap();
    let names: Vec<&str> = s.requests[0].iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(&names[..4], [":method", ":scheme", ":authority", ":path"]);
    let alt_used = s.requests[0].iter().find(|(k, _)| k == "alt-used").map(|(_, v)| v.clone());
    assert_eq!(alt_used, Some(format!("localhost:{port}")));
    assert!(!names.contains(&"te"));
    let mut control = s.control.clone();
    control.remove(0);
    let (ty, settings) = take_frame(&mut control).unwrap();
    assert_eq!(ty, 0x04);
    let mut pos = 0;
    let mut ids = Vec::new();
    while pos < settings.len() {
        ids.push((read_varint(&settings, &mut pos).unwrap(), read_varint(&settings, &mut pos).unwrap()));
    }
    assert_eq!(ids, [(0x1, 65536), (0x7, 20), (0x2b603742, 0), (0xffd277, 1), (0x33, 1), (0x8, 1)]);
}
