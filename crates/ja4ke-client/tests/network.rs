//! Tests against public servers. Run with JA4KE_NETWORK=1.

use ja4ke_client::{RequestOptions, Session, SessionConfig};

fn enabled() -> bool {
    std::env::var("JA4KE_NETWORK").is_ok_and(|v| v == "1")
}

fn session(name: &str) -> Session {
    let profile = ja4ke_core::builtin_profile(name).unwrap();
    Session::new(profile, SessionConfig::default()).unwrap()
}

fn extensions(body: &str) -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    v["tls"]["extensions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
async fn second_connection_resumes_the_tls_session() {
    if !enabled() {
        return;
    }
    for name in ["chrome-159-windows", "firefox-162-windows"] {
        let s = session(name);
        let first = s
            .request("GET", "https://tls.peet.ws/api/all", RequestOptions::default())
            .await
            .unwrap();
        assert!(
            !extensions(&first.text()).iter().any(|e| e.contains("pre_shared_key")),
            "{name}: first hello must be fresh"
        );
        // A new socket, as a browser opens after the old one idles out.
        s.close_connections();
        let second = s
            .request("GET", "https://tls.peet.ws/api/all", RequestOptions::default())
            .await
            .unwrap();
        let ext = extensions(&second.text());
        assert!(
            ext.last().is_some_and(|e| e.contains("pre_shared_key")),
            "{name}: resumed hello ends with pre_shared_key: {ext:?}"
        );
    }
}

#[tokio::test]
async fn streams_a_body_in_pieces() {
    if !enabled() {
        return;
    }
    let s = session("chrome-159-windows");
    let mut r = s
        .request_streaming(
            "GET",
            "https://www.google.com/",
            RequestOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    let (mut pieces, mut total) = (0, 0);
    while let Some(chunk) = r.body.chunk().await.unwrap() {
        pieces += 1;
        total += chunk.len();
    }
    assert!(pieces > 1 && total > 10_000, "{pieces} pieces, {total} bytes");
}

/// Cloudflare issues tickets that allow 0-RTT: the Firefox profile offers it
/// on the second connection and must still finish the handshake normally.
#[tokio::test]
async fn zero_rtt_offer_completes_against_a_real_server() {
    if !enabled() {
        return;
    }
    let s = session("firefox-162-windows");
    for _ in 0..3 {
        let r = s
            .request("GET", "https://www.cloudflare.com/cdn-cgi/trace", RequestOptions::default())
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        assert!(r.text().contains("tls=TLSv1.3"), "{}", r.text());
        s.close_connections();
    }
}

#[tokio::test]
async fn websocket_echo_against_a_real_server() {
    if !enabled() {
        return;
    }
    let session = session("chrome-159-windows");
    let ws = session
        .websocket("wss://echo.websocket.org/", ja4ke_client::WebSocketOptions::default())
        .await
        .unwrap();
    eprintln!("extensions: {:?}", ws.extensions);
    let text = "ja4ke ".repeat(200);
    ws.send_text(&text).await.unwrap();
    // The server greets first, then echoes.
    let mut echoed = false;
    for _ in 0..3 {
        if let Some(ja4ke_client::Message::Text(t)) = ws.recv().await.unwrap() {
            if t == text {
                echoed = true;
                break;
            }
        }
    }
    assert!(echoed);
    ws.send_binary(&[1, 2, 3]).await.unwrap();
    assert_eq!(ws.recv().await.unwrap(), Some(ja4ke_client::Message::Binary(vec![1, 2, 3])));
    ws.close(1000, "bye").await.unwrap();
}

#[tokio::test]
async fn http3_after_alt_svc_with_chromes_quic_fingerprint() {
    if !enabled() {
        return;
    }
    let s = session("chrome-159-windows");
    let url = "https://quic.browserleaks.com/?minify=1";
    let first = s.request("GET", url, RequestOptions::default()).await.unwrap();
    assert_ne!(first.http_version, "HTTP/3", "the first request goes over TCP");
    // The QUIC connection opens in the background after Alt-Svc.
    let mut last = None;
    for _ in 0..20 {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let r = s.request("GET", url, RequestOptions::default()).await.unwrap();
        if r.http_version == "HTTP/3" {
            last = Some(r);
            break;
        }
    }
    let r = last.expect("an HTTP/3 request after Alt-Svc");
    let v: serde_json::Value = serde_json::from_str(&r.text()).unwrap();
    // Measured from Chrome 159 (crates/ja4ke-core/profiles/chrome-159-windows.toml).
    let ja4 = v["ja4"].as_str().unwrap();
    assert!(
        ja4 == "q13d0312h3_55b375c5d22e_178839b6cec1" || ja4 == "q13d0313h3_55b375c5d22e_b0954bf1abdf",
        "{ja4}"
    );
    assert!(v["h3_text"].as_str().unwrap().starts_with("1:65536;6:262144;7:100;51:1;GREASE|"));
    assert_eq!(v["quic"]["dcid_length"], 8);
    assert_eq!(v["quic"]["scid_length"], 0);
}
