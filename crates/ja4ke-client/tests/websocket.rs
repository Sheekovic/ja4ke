//! WebSocket handshake and messages against a local server.

use std::time::Duration;

use ja4ke_client::{Message, Session, SessionConfig, WebSocketOptions};
use ja4ke_core::builtin_profile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Accepts one WebSocket, records the request head, then echoes text
/// messages until the client closes.
async fn echo_server() -> (u16, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let key = head
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap()
            .trim()
            .to_string();
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: chat\r\nSet-Cookie: ws=1\r\n\r\n",
            ja4ke_client::ws::accept_key(&key)
        );
        sock.write_all(answer.as_bytes()).await.unwrap();
        // A ping right away: the client must answer it on its own.
        sock.write_all(&[0x89, 0x01, b'p']).await.unwrap();
        loop {
            let mut h = [0u8; 2];
            sock.read_exact(&mut h).await.unwrap();
            assert!(h[1] & 0x80 != 0, "client frames are masked");
            let mut len = (h[1] & 0x7f) as usize;
            if len == 126 {
                let mut b = [0u8; 2];
                sock.read_exact(&mut b).await.unwrap();
                len = u16::from_be_bytes(b) as usize;
            }
            let mut mask = [0u8; 4];
            sock.read_exact(&mut mask).await.unwrap();
            let mut data = vec![0u8; len];
            sock.read_exact(&mut data).await.unwrap();
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
            match h[0] & 0x0f {
                0xa => assert_eq!(data, b"p"),
                0x1 => {
                    let mut frame = vec![0x81, data.len() as u8];
                    frame.extend_from_slice(&data);
                    sock.write_all(&frame).await.unwrap();
                }
                0x8 => {
                    sock.write_all(&[0x88, 0x02, 0x03, 0xe8]).await.unwrap();
                    return head;
                }
                op => panic!("unexpected opcode {op}"),
            }
        }
    });
    (port, task)
}

fn names(head: &str) -> Vec<String> {
    head.lines()
        .skip(1)
        .filter_map(|l| l.split_once(':').map(|(n, _)| n.to_string()))
        .collect()
}

#[tokio::test]
async fn websocket_sends_the_browsers_upgrade_request() {
    for (profile, expected) in [
        (
            "chrome-159-windows",
            vec![
                "Host", "Connection", "Pragma", "Cache-Control", "User-Agent", "Upgrade", "Origin",
                "Sec-WebSocket-Version", "Accept-Encoding", "Accept-Language", "Cookie",
                "Sec-WebSocket-Key", "Sec-WebSocket-Extensions", "Sec-WebSocket-Protocol",
            ],
        ),
        (
            "firefox-162-windows",
            vec![
                "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
                "Sec-WebSocket-Version", "Origin", "Sec-WebSocket-Protocol",
                "Sec-WebSocket-Extensions", "Sec-WebSocket-Key", "Connection", "Cookie",
                "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Pragma", "Cache-Control",
                "Upgrade",
            ],
        ),
    ] {
        let (port, server) = echo_server().await;
        let session = Session::new(builtin_profile(profile).unwrap(), SessionConfig::default()).unwrap();
        session.set_cookie(&format!("http://127.0.0.1:{port}/"), "sid=abc").unwrap();
        let ws = session
            .websocket(
                &format!("ws://127.0.0.1:{port}/socket?x=1"),
                WebSocketOptions {
                    protocols: vec!["chat".into(), "v2".into()],
                    timeout: Some(Duration::from_secs(5)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(ws.protocol.as_deref(), Some("chat"));
        ws.send_text("hello").await.unwrap();
        assert_eq!(ws.recv().await.unwrap(), Some(Message::Text("hello".into())));
        ws.close(1000, "").await.unwrap();
        assert_eq!(ws.recv().await.unwrap(), Some(Message::Close(Some((1000, String::new())))));
        let head = server.await.unwrap();
        assert!(head.starts_with("GET /socket?x=1 HTTP/1.1\r\n"), "{head}");
        assert_eq!(names(&head), expected, "{profile}");
        assert!(head.contains(&format!("Origin: http://127.0.0.1:{port}\r\n")));
        assert!(head.contains("Cookie: sid=abc\r\n"));
        assert!(head.contains("Sec-WebSocket-Protocol: chat, v2\r\n"));
        assert!(!head.contains("{"), "placeholders filled: {head}");
        // The server's Set-Cookie on the upgrade lands in the jar.
        assert!(session.cookies().iter().any(|c| c.name == "ws"));
    }
}
