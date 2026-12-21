//! WebSocket client (RFC 6455) with permessage-deflate (RFC 7692), on a
//! connection opened the way the profile's browser opens it.

use std::sync::Arc;

use flate2::{Compress, Compression, Decompress, FlushCompress, FlushDecompress, Status};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::error::{ClientError, Result};
use crate::h1::Io;

/// A message received from, or sent to, the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Text(String),
    Binary(Vec<u8>),
    /// The server closed the WebSocket, with its status code and reason.
    Close(Option<(u16, String)>),
}

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;
/// Largest message accepted (64 MiB).
const MAX_MESSAGE: usize = 64 << 20;
const DEFLATE_TAIL: [u8; 4] = [0x00, 0x00, 0xff, 0xff];

/// permessage-deflate parameters agreed with the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeflateParams {
    pub server_no_context_takeover: bool,
    pub client_no_context_takeover: bool,
    /// Window the server allows our compressor; below 15 ja4ke sends
    /// uncompressed messages (allowed by RFC 7692).
    pub client_max_window_bits: Option<u8>,
}

impl DeflateParams {
    /// Parses the server's `Sec-WebSocket-Extensions` answer.
    pub fn from_response(header: Option<&str>) -> Option<Self> {
        let header = header?;
        for ext in header.split(',') {
            let mut parts = ext.split(';').map(str::trim);
            if parts.next() != Some("permessage-deflate") {
                continue;
            }
            let mut p = DeflateParams::default();
            for param in parts {
                let (name, value) = param.split_once('=').unwrap_or((param, ""));
                match name.trim() {
                    "server_no_context_takeover" => p.server_no_context_takeover = true,
                    "client_no_context_takeover" => p.client_no_context_takeover = true,
                    "client_max_window_bits" => {
                        p.client_max_window_bits = value.trim().trim_matches('"').parse().ok()
                    }
                    _ => {}
                }
            }
            return Some(p);
        }
        None
    }
}

struct Writer {
    io: WriteHalf<Box<dyn Io>>,
    deflate: Option<(Compress, bool)>,
    closed: bool,
}

impl Writer {
    async fn frame(&mut self, opcode: u8, rsv1: bool, payload: &[u8]) -> Result<()> {
        let mut head = Vec::with_capacity(14);
        head.push(0x80 | if rsv1 { 0x40 } else { 0 } | opcode);
        match payload.len() {
            n if n < 126 => head.push(0x80 | n as u8),
            n if n <= 0xffff => {
                head.push(0x80 | 126);
                head.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                head.push(0x80 | 127);
                head.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        let mut mask = [0u8; 4];
        btls::rand::rand_bytes(&mut mask).map_err(|e| ClientError::WebSocket(e.to_string()))?;
        head.extend_from_slice(&mask);
        let mut data = Vec::with_capacity(head.len() + payload.len());
        data.extend_from_slice(&head);
        data.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.io.write_all(&data).await?;
        self.io.flush().await?;
        Ok(())
    }

    async fn message(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        if self.closed {
            return Err(ClientError::WebSocket("the WebSocket is closed".into()));
        }
        if let Some((compress, reset)) = self.deflate.as_mut() {
            let mut out = Vec::with_capacity(payload.len() / 2 + 64);
            let mut input = payload;
            loop {
                out.reserve(4096);
                let before = compress.total_in();
                compress
                    .compress_vec(input, &mut out, FlushCompress::Sync)
                    .map_err(|e| ClientError::WebSocket(e.to_string()))?;
                input = &input[(compress.total_in() - before) as usize..];
                if input.is_empty() && out.ends_with(&DEFLATE_TAIL) {
                    break;
                }
            }
            out.truncate(out.len() - DEFLATE_TAIL.len());
            if *reset {
                compress.reset();
            }
            return self.frame(opcode, true, &out).await;
        }
        self.frame(opcode, false, payload).await
    }
}

struct Reader {
    io: ReadHalf<Box<dyn Io>>,
    buf: Vec<u8>,
    inflate: Option<(Decompress, bool)>,
    done: bool,
}

impl Reader {
    async fn fill(&mut self, n: usize) -> Result<()> {
        while self.buf.len() < n {
            let mut chunk = [0u8; 16 * 1024];
            let got = self.io.read(&mut chunk).await?;
            if got == 0 {
                return Err(ClientError::ConnectionClosed);
            }
            self.buf.extend_from_slice(&chunk[..got]);
        }
        Ok(())
    }

    /// (fin, rsv1, opcode, payload)
    async fn frame(&mut self) -> Result<(bool, bool, u8, Vec<u8>)> {
        self.fill(2).await?;
        let (b0, b1) = (self.buf[0], self.buf[1]);
        let masked = b1 & 0x80 != 0;
        let (len, mut at) = match b1 & 0x7f {
            126 => {
                self.fill(4).await?;
                (u16::from_be_bytes([self.buf[2], self.buf[3]]) as u64, 4)
            }
            127 => {
                self.fill(10).await?;
                let mut b = [0u8; 8];
                b.copy_from_slice(&self.buf[2..10]);
                (u64::from_be_bytes(b), 10)
            }
            n => (n as u64, 2),
        };
        if len as usize > MAX_MESSAGE {
            return Err(ClientError::WebSocket("frame too large".into()));
        }
        let mask = if masked {
            self.fill(at + 4).await?;
            let m = [self.buf[at], self.buf[at + 1], self.buf[at + 2], self.buf[at + 3]];
            at += 4;
            Some(m)
        } else {
            None
        };
        self.fill(at + len as usize).await?;
        let mut payload: Vec<u8> = self.buf[at..at + len as usize].to_vec();
        self.buf.drain(..at + len as usize);
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i % 4];
            }
        }
        Ok((b0 & 0x80 != 0, b0 & 0x40 != 0, b0 & 0x0f, payload))
    }

    fn inflate(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let Some((decompress, reset)) = self.inflate.as_mut() else {
            return Err(ClientError::WebSocket("compressed message without permessage-deflate".into()));
        };
        let mut input = data.to_vec();
        input.extend_from_slice(&DEFLATE_TAIL);
        let mut out = Vec::with_capacity(data.len() * 3 + 64);
        let mut rest: &[u8] = &input;
        loop {
            out.reserve(16 * 1024);
            let before = decompress.total_in();
            let status = decompress
                .decompress_vec(rest, &mut out, FlushDecompress::Sync)
                .map_err(|e| ClientError::WebSocket(format!("permessage-deflate: {e}")))?;
            rest = &rest[(decompress.total_in() - before) as usize..];
            if out.len() > MAX_MESSAGE {
                return Err(ClientError::WebSocket("message too large".into()));
            }
            if rest.is_empty() && out.len() < out.capacity() || status == Status::StreamEnd {
                break;
            }
        }
        if *reset {
            decompress.reset(false);
        }
        Ok(out)
    }
}

/// An open WebSocket. `send` and `recv` can run at the same time.
pub struct WebSocket {
    reader: Mutex<Reader>,
    writer: Arc<Mutex<Writer>>,
    /// The subprotocol the server picked.
    pub protocol: Option<String>,
    /// The server's `Sec-WebSocket-Extensions` answer.
    pub extensions: Option<String>,
}

impl WebSocket {
    /// Takes over a connection after a `101 Switching Protocols` response.
    /// `buffered` holds bytes already read past the response.
    pub(crate) fn new(
        io: Box<dyn Io>,
        buffered: Vec<u8>,
        deflate: Option<DeflateParams>,
        protocol: Option<String>,
        extensions: Option<String>,
    ) -> Self {
        let (read, write) = tokio::io::split(io);
        let compress = deflate.and_then(|p| {
            // miniz only compresses with a 15-bit window.
            p.client_max_window_bits
                .is_none_or(|bits| bits >= 15)
                .then(|| (Compress::new(Compression::default(), false), p.client_no_context_takeover))
        });
        Self {
            reader: Mutex::new(Reader {
                io: read,
                buf: buffered,
                inflate: deflate.map(|p| (Decompress::new(false), p.server_no_context_takeover)),
                done: false,
            }),
            writer: Arc::new(Mutex::new(Writer {
                io: write,
                deflate: compress,
                closed: false,
            })),
            protocol,
            extensions,
        }
    }

    pub async fn send_text(&self, text: &str) -> Result<()> {
        self.writer.lock().await.message(OP_TEXT, text.as_bytes()).await
    }

    pub async fn send_binary(&self, data: &[u8]) -> Result<()> {
        self.writer.lock().await.message(OP_BINARY, data).await
    }

    pub async fn ping(&self, data: &[u8]) -> Result<()> {
        self.writer.lock().await.frame(OP_PING, false, data).await
    }

    /// Starts the closing handshake.
    pub async fn close(&self, code: u16, reason: &str) -> Result<()> {
        let mut w = self.writer.lock().await;
        if w.closed {
            return Ok(());
        }
        let mut payload = code.to_be_bytes().to_vec();
        payload.extend_from_slice(reason.as_bytes());
        w.frame(OP_CLOSE, false, &payload).await?;
        w.closed = true;
        Ok(())
    }

    /// The next message. Pings are answered on their own. Returns
    /// `Message::Close` once, then `None`.
    pub async fn recv(&self) -> Result<Option<Message>> {
        let mut r = self.reader.lock().await;
        if r.done {
            return Ok(None);
        }
        let mut message: Option<(u8, bool, Vec<u8>)> = None;
        loop {
            let (fin, rsv1, opcode, payload) = match r.frame().await {
                Ok(f) => f,
                Err(ClientError::ConnectionClosed) => {
                    r.done = true;
                    return Ok(Some(Message::Close(None)));
                }
                Err(e) => return Err(e),
            };
            match opcode {
                OP_PING => {
                    let mut w = self.writer.lock().await;
                    if !w.closed {
                        w.frame(OP_PONG, false, &payload).await?;
                    }
                }
                OP_PONG => {}
                OP_CLOSE => {
                    r.done = true;
                    let status = (payload.len() >= 2).then(|| {
                        (
                            u16::from_be_bytes([payload[0], payload[1]]),
                            String::from_utf8_lossy(&payload[2..]).into_owned(),
                        )
                    });
                    let mut w = self.writer.lock().await;
                    if !w.closed {
                        let echo = payload.get(..2).unwrap_or_default().to_vec();
                        let _ = w.frame(OP_CLOSE, false, &echo).await;
                        w.closed = true;
                    }
                    let _ = w.io.shutdown().await;
                    return Ok(Some(Message::Close(status)));
                }
                OP_TEXT | OP_BINARY => {
                    if message.is_some() {
                        return Err(ClientError::WebSocket("new message inside a fragmented one".into()));
                    }
                    message = Some((opcode, rsv1, payload));
                }
                OP_CONT => match message.as_mut() {
                    Some((_, _, data)) => {
                        if data.len() + payload.len() > MAX_MESSAGE {
                            return Err(ClientError::WebSocket("message too large".into()));
                        }
                        data.extend_from_slice(&payload);
                    }
                    None => return Err(ClientError::WebSocket("continuation without a message".into())),
                },
                other => {
                    return Err(ClientError::WebSocket(format!("unknown opcode {other:#x}")))
                }
            }
            if fin && matches!(opcode, OP_TEXT | OP_BINARY | OP_CONT) {
                let (op, compressed, data) = message.take().expect("message started");
                let data = if compressed { r.inflate(&data)? } else { data };
                return Ok(Some(if op == OP_TEXT {
                    Message::Text(
                        String::from_utf8(data)
                            .map_err(|_| ClientError::WebSocket("text message is not UTF-8".into()))?,
                    )
                } else {
                    Message::Binary(data)
                }));
            }
        }
    }
}

/// `Sec-WebSocket-Accept` for a key.
pub fn accept_key(key: &str) -> String {
    use base64::Engine;
    let digest = btls::sha::sha1(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// A random `Sec-WebSocket-Key`.
pub fn new_key() -> Result<String> {
    use base64::Engine;
    let mut raw = [0u8; 16];
    btls::rand::rand_bytes(&mut raw).map_err(|e| ClientError::WebSocket(e.to_string()))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6455_accept_key() {
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn parses_deflate_answer() {
        let p = DeflateParams::from_response(Some(
            "permessage-deflate; server_no_context_takeover; client_max_window_bits=10",
        ))
        .unwrap();
        assert!(p.server_no_context_takeover && !p.client_no_context_takeover);
        assert_eq!(p.client_max_window_bits, Some(10));
        assert_eq!(DeflateParams::from_response(Some("x-webkit-deflate-frame")), None);
    }

    /// RFC 7692 section 7.2.3.1: "Hello" compressed, sent unmasked by a server.
    #[tokio::test]
    async fn reads_compressed_and_fragmented_messages() {
        let mut wire = vec![0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00];
        // "Hel" + "lo" as a fragmented uncompressed text message, with a ping between.
        wire.extend_from_slice(&[0x01, 0x03, b'H', b'e', b'l', 0x89, 0x00, 0x80, 0x02, b'l', b'o']);
        wire.extend_from_slice(&[0x88, 0x02, 0x03, 0xe8]);
        let (client, mut server) = tokio::io::duplex(4096);
        server.write_all(&wire).await.unwrap();
        let ws = WebSocket::new(Box::new(client), Vec::new(), Some(DeflateParams::default()), None, None);
        assert_eq!(ws.recv().await.unwrap(), Some(Message::Text("Hello".into())));
        assert_eq!(ws.recv().await.unwrap(), Some(Message::Text("Hello".into())));
        assert_eq!(ws.recv().await.unwrap(), Some(Message::Close(Some((1000, String::new())))));
        assert_eq!(ws.recv().await.unwrap(), None);
        // The client answered the ping (pong) and the close, both masked.
        let mut answer = vec![0u8; 64];
        let n = server.read(&mut answer).await.unwrap();
        assert_eq!(answer[0], 0x8a);
        assert!(answer[..n].windows(1).any(|b| b[0] == 0x88));
    }

    /// What one side compresses, with context takeover, the other inflates.
    #[tokio::test]
    async fn compressed_round_trip_keeps_the_window() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let p = Some(DeflateParams::default());
        let sender = WebSocket::new(Box::new(a), Vec::new(), p, None, None);
        let receiver = WebSocket::new(Box::new(b), Vec::new(), p, None, None);
        let text = "ja4ke deflate ".repeat(500);
        for _ in 0..3 {
            sender.send_text(&text).await.unwrap();
            assert_eq!(receiver.recv().await.unwrap(), Some(Message::Text(text.clone())));
        }
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
        sender.send_binary(&big).await.unwrap();
        assert_eq!(receiver.recv().await.unwrap(), Some(Message::Binary(big)));
    }

    #[tokio::test]
    async fn sends_masked_compressed_messages_the_server_can_read() {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let ws = WebSocket::new(Box::new(client), Vec::new(), Some(DeflateParams::default()), None, None);
        let text = "ja4ke ".repeat(1000);
        ws.send_text(&text).await.unwrap();
        ws.send_text(&text).await.unwrap(); // second one reuses the window
        for _ in 0..2 {
            let mut head = [0u8; 2];
            server.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], 0xc1, "FIN + RSV1 + text");
            assert!(head[1] & 0x80 != 0, "masked");
            let len = match head[1] & 0x7f {
                126 => {
                    let mut b = [0u8; 2];
                    server.read_exact(&mut b).await.unwrap();
                    u16::from_be_bytes(b) as usize
                }
                n => n as usize,
            };
            let mut mask = [0u8; 4];
            server.read_exact(&mut mask).await.unwrap();
            let mut data = vec![0u8; len];
            server.read_exact(&mut data).await.unwrap();
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
            assert!(data.len() < text.len() / 4, "compressed");
            let _ = data;
        }
    }
}
