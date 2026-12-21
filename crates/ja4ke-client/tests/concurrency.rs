//! Many requests at once to an HTTP/1.1 server reached as `localhost` while it
//! listens on 127.0.0.1 only (so ::1 is refused): Happy Eyeballs and parallel
//! HTTP/1.1 connections keep this fast, as in a browser.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ja4ke_client::{RequestOptions, Session, SessionConfig};
use ja4ke_core::builtin_profile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_http1_requests_open_up_to_six_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let open = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (o, m) = (open.clone(), most.clone());
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let now = o.fetch_add(1, Ordering::SeqCst) + 1;
            m.fetch_max(now, Ordering::SeqCst);
            let o = o.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        buf.drain(..end + 4);
                        // Slow enough that requests overlap.
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.is_err() {
                            break;
                        }
                    }
                }
                o.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let session = Session::new(
        builtin_profile("chrome-159-windows").unwrap(),
        SessionConfig { timeout: Duration::from_secs(10), ..Default::default() },
    )
    .unwrap();
    let url = format!("http://localhost:{port}/");
    let start = Instant::now();
    let tasks: Vec<_> = (0..60)
        .map(|_| {
            let s = session.clone();
            let url = url.clone();
            tokio::spawn(async move { s.request("GET", &url, RequestOptions::default()).await })
        })
        .collect();
    for t in tasks {
        let r = t.await.unwrap().unwrap();
        assert_eq!(r.text(), "ok");
    }
    let took = start.elapsed();
    // 60 requests of 20 ms over 6 connections: about 0.2 s (plus at most one
    // 250 ms Happy Eyeballs wait per connection).
    assert!(took < Duration::from_secs(3), "took {took:?}");
    assert!(most.load(Ordering::SeqCst) <= 6, "opened {} connections at once", most.load(Ordering::SeqCst));
    assert!(most.load(Ordering::SeqCst) >= 2, "requests ran one at a time");
}

/// A blocking HTTP/1.1-over-TLS server (ALPN http/1.1 only) on 127.0.0.1;
/// returns its port and the most connections it had open at once.
#[allow(deprecated)] // ring provider: fine for a test server
fn tls_http1_server() -> (u16, Arc<AtomicUsize>) {
    use std::io::{Read, Write};
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()),
    );
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let open = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let m = most.clone();
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(sock) = sock else { continue };
            let now = open.fetch_add(1, Ordering::SeqCst) + 1;
            m.fetch_max(now, Ordering::SeqCst);
            let (config, open) = (config.clone(), open.clone());
            std::thread::spawn(move || {
                let conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::StreamOwned::new(conn, sock);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                'conn: loop {
                    let n = match tls.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        buf.drain(..end + 4);
                        std::thread::sleep(Duration::from_millis(20));
                        if tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_err() {
                            break 'conn;
                        }
                    }
                }
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (port, most)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_https_http1_requests_do_not_queue_behind_the_first_connection() {
    let (port, most) = tls_http1_server();
    let session = Session::new(
        builtin_profile("chrome-159-windows").unwrap(),
        SessionConfig { verify: false, timeout: Duration::from_secs(10), ..Default::default() },
    )
    .unwrap();
    let url = format!("https://localhost:{port}/");
    let start = Instant::now();
    let tasks: Vec<_> = (0..60)
        .map(|_| {
            let s = session.clone();
            let url = url.clone();
            tokio::spawn(async move { s.request("GET", &url, RequestOptions::default()).await })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.await.unwrap().unwrap().text(), "ok");
    }
    let took = start.elapsed();
    assert!(took < Duration::from_secs(4), "took {took:?}");
    let most = most.load(Ordering::SeqCst);
    assert!((2..=6).contains(&most), "{most} connections at once");
}
