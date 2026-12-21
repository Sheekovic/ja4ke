//! Response bodies, delivered chunk by chunk from the connection task.

use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::decode::Decoder;
use crate::error::{ClientError, Result};

/// Raw (still encoded) chunks from a connection task. The task stops when the
/// receiver is dropped.
pub(crate) type ChunkSender = mpsc::Sender<Result<Bytes>>;

pub(crate) fn channel() -> (ChunkSender, mpsc::Receiver<Result<Bytes>>) {
    mpsc::channel(16)
}

/// A response body being received. Read it with [`Body::chunk`] or all at once
/// with [`Body::collect`]; chunks arrive decoded (gzip, br, zstd, deflate).
pub struct Body {
    rx: Option<mpsc::Receiver<Result<Bytes>>>,
    decoder: Option<Decoder>,
    /// Longest wait for the next chunk.
    read_timeout: Duration,
    /// Whether any raw bytes arrived (an empty body needs no decoding).
    got_data: bool,
}

impl Body {
    pub(crate) fn new(
        rx: mpsc::Receiver<Result<Bytes>>,
        content_encoding: Option<&str>,
        read_timeout: Duration,
    ) -> Result<Self> {
        Ok(Self {
            rx: Some(rx),
            decoder: Some(Decoder::new(content_encoding)?),
            read_timeout,
            got_data: false,
        })
    }

    /// The next decoded piece of the body, or `None` at the end.
    pub async fn chunk(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            let Some(rx) = self.rx.as_mut() else {
                return Ok(None);
            };
            let next = tokio::time::timeout(self.read_timeout, rx.recv())
                .await
                .map_err(|_| ClientError::Timeout(self.read_timeout))?;
            match next {
                Some(Ok(raw)) => {
                    self.got_data |= !raw.is_empty();
                    let out = match self.decoder.as_mut() {
                        Some(d) => d.feed(&raw)?,
                        None => raw.to_vec(),
                    };
                    if !out.is_empty() {
                        return Ok(Some(out));
                    }
                }
                Some(Err(e)) => {
                    self.rx = None;
                    return Err(e);
                }
                None => {
                    self.rx = None;
                    let rest = match self.decoder.take() {
                        Some(d) if self.got_data => d.finish()?,
                        _ => Vec::new(),
                    };
                    return Ok((!rest.is_empty()).then_some(rest));
                }
            }
        }
    }

    /// The whole decoded body.
    pub async fn collect(mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(c) = self.chunk().await? {
            out.extend_from_slice(&c);
        }
        Ok(out)
    }
}
