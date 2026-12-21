//! Entry points for fuzzing (`fuzz/` with cargo-fuzz, and a stable smoke test):
//! each feeds untrusted bytes to one parser and must never panic, hang or
//! grow without bound, whatever the input.

use tokio::io::AsyncWriteExt;

use crate::body;
use crate::decode::Decoder;
use crate::h1;
use crate::ws::{DeflateParams, WebSocket};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

/// An HTTP/1.1 response as a server would send it: head, framing, body,
/// trailers. The first byte picks the request method (HEAD changes framing).
pub fn h1_response(data: &[u8]) {
    let Some((&first, wire)) = data.split_first() else { return };
    let method = if first & 1 == 1 { "HEAD" } else { "GET" };
    let wire = wire.to_vec();
    runtime().block_on(async move {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = server.write_all(&wire).await;
            let _ = server.shutdown().await;
        });
        let mut conn = h1::Conn::new(Box::new(client));
        let Ok(head) = h1::read_head(&mut conn).await else { return };
        let Ok(framing) = h1::framing(method, &head) else { return };
        let _ = h1::reusable(&head, framing);
        let (tx, mut rx) = body::channel();
        let reader = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let _ = h1::read_body(&mut conn, framing, &tx).await;
        drop(tx);
        let _ = reader.await;
        let _ = h1::take_buffered(&mut conn);
    });
}

/// Frames from a WebSocket server; the first byte turns permessage-deflate
/// on or off.
pub fn websocket_frames(data: &[u8]) {
    let Some((&first, wire)) = data.split_first() else { return };
    let deflate = (first & 1 == 1).then(DeflateParams::default);
    let wire = wire.to_vec();
    runtime().block_on(async move {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = server.write_all(&wire).await;
            let _ = server.shutdown().await;
        });
        let ws = WebSocket::new(Box::new(client), Vec::new(), deflate, None, None);
        for _ in 0..1000 {
            match ws.recv().await {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    });
}

/// A compressed body; the first byte picks the `content-encoding` chain, the
/// rest is fed in pieces of varying size.
pub fn decode(data: &[u8]) {
    const CHAINS: [&str; 8] = ["gzip", "deflate", "br", "zstd", "gzip, br", "br, zstd", "x-gzip", "identity"];
    let Some((&first, body)) = data.split_first() else { return };
    let Ok(mut decoder) = Decoder::new(Some(CHAINS[first as usize % CHAINS.len()])) else { return };
    let mut total = 0usize;
    let mut rest = body;
    let mut size = 1 + (first as usize >> 3);
    while !rest.is_empty() {
        let (piece, tail) = rest.split_at(size.min(rest.len()));
        rest = tail;
        size = size * 2 % 997 + 1;
        match decoder.feed(piece) {
            Ok(out) => total += out.len(),
            Err(_) => return,
        }
        if total > 64 << 20 {
            return; // a decompression bomb: stop, as the body reader would be cut off
        }
    }
    let _ = decoder.finish();
}
