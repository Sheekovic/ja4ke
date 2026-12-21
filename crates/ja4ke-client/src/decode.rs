//! Response body decoding (`content-encoding`), as browsers do it, chunk by
//! chunk so large or endless bodies can be streamed.

use std::io::{self, Write};

use crate::error::{ClientError, Result};

/// One decoding step: takes encoded bytes, returns what it decoded so far.
enum Stage {
    Gzip(flate2::write::MultiGzDecoder<Vec<u8>>),
    Zlib(flate2::write::ZlibDecoder<Vec<u8>>),
    RawDeflate(flate2::write::DeflateDecoder<Vec<u8>>),
    /// `deflate` is zlib-wrapped or raw depending on the server: decided from
    /// the first two bytes.
    DeflateUndecided(Vec<u8>),
    Brotli(Box<brotli_decompressor::DecompressorWriter<Vec<u8>>>),
    Zstd(zstd::stream::write::Decoder<'static, Vec<u8>>),
}

fn bad(what: &str, e: impl std::fmt::Display) -> ClientError {
    ClientError::Protocol(format!("{what} body: {e}"))
}

impl Stage {
    fn new(encoding: &str) -> Result<Option<Self>> {
        Ok(Some(match encoding {
            "" | "identity" => return Ok(None),
            "gzip" | "x-gzip" => Stage::Gzip(flate2::write::MultiGzDecoder::new(Vec::new())),
            "deflate" => Stage::DeflateUndecided(Vec::new()),
            "br" => Stage::Brotli(Box::new(brotli_decompressor::DecompressorWriter::new(
                Vec::new(),
                4096,
            ))),
            "zstd" => Stage::Zstd(
                zstd::stream::write::Decoder::new(Vec::new()).map_err(|e| bad("zstd", e))?,
            ),
            other => {
                return Err(ClientError::Protocol(format!(
                    "unknown content-encoding {other:?}"
                )))
            }
        }))
    }

    fn write(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        if let Stage::DeflateUndecided(head) = self {
            head.extend_from_slice(data);
            if head.len() < 2 {
                return Ok(Vec::new());
            }
            let head = std::mem::take(head);
            let zlib =
                head[0] & 0x0f == 8 && (u16::from(head[0]) << 8 | u16::from(head[1])) % 31 == 0;
            *self = if zlib {
                Stage::Zlib(flate2::write::ZlibDecoder::new(Vec::new()))
            } else {
                Stage::RawDeflate(flate2::write::DeflateDecoder::new(Vec::new()))
            };
            return self.write(&head);
        }
        macro_rules! step {
            ($d:expr) => {{
                $d.write_all(data)?;
                Ok(std::mem::take($d.get_mut()))
            }};
        }
        match self {
            Stage::Gzip(d) => step!(d),
            Stage::Zlib(d) => step!(d),
            Stage::RawDeflate(d) => step!(d),
            Stage::Brotli(d) => step!(d),
            Stage::Zstd(d) => step!(d),
            Stage::DeflateUndecided(_) => unreachable!(),
        }
    }

    fn finish(self) -> io::Result<Vec<u8>> {
        match self {
            Stage::Gzip(d) => d.finish(),
            Stage::Zlib(d) => d.finish(),
            Stage::RawDeflate(d) => d.finish(),
            Stage::DeflateUndecided(head) if head.is_empty() => Ok(Vec::new()),
            Stage::DeflateUndecided(head) => {
                let mut d = flate2::write::DeflateDecoder::new(Vec::new());
                d.write_all(&head)?;
                d.finish()
            }
            Stage::Brotli(mut d) => {
                d.close()?;
                d.into_inner()
                    .map_err(|_| io::Error::other("brotli stream did not end"))
            }
            Stage::Zstd(mut d) => {
                d.flush()?;
                Ok(d.into_inner())
            }
        }
    }
}

/// Undoes a whole `content-encoding` chain incrementally. `gzip, br` means
/// gzip was applied first, so br is undone first.
#[derive(Default)]
pub struct Decoder {
    stages: Vec<Stage>,
}

impl Decoder {
    pub fn new(content_encoding: Option<&str>) -> Result<Self> {
        let mut stages = Vec::new();
        if let Some(encodings) = content_encoding {
            for enc in encodings
                .split(',')
                .map(|e| e.trim().to_ascii_lowercase())
                .rev()
            {
                if let Some(stage) = Stage::new(&enc)? {
                    stages.push(stage);
                }
            }
        }
        Ok(Self { stages })
    }

    #[cfg(test)]
    pub fn is_identity(&self) -> bool {
        self.stages.is_empty()
    }

    /// Decoded bytes available after feeding `data` (possibly none yet).
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = data.to_vec();
        for stage in &mut self.stages {
            if out.is_empty() {
                break;
            }
            out = stage.write(&out).map_err(|e| bad("compressed", e))?;
        }
        Ok(out)
    }

    /// The rest of the decoded bytes once the body has ended.
    pub fn finish(self) -> Result<Vec<u8>> {
        let mut carry: Vec<u8> = Vec::new();
        for mut stage in self.stages {
            let mut out = if carry.is_empty() {
                Vec::new()
            } else {
                stage.write(&carry).map_err(|e| bad("compressed", e))?
            };
            out.extend(stage.finish().map_err(|e| bad("compressed", e))?);
            carry = out;
        }
        Ok(carry)
    }
}

/// Undoes every encoding in `content-encoding` for a complete body.
#[cfg(test)]
pub fn decode(content_encoding: Option<&str>, body: Vec<u8>) -> Result<Vec<u8>> {
    let mut decoder = Decoder::new(content_encoding)?;
    if decoder.is_identity() {
        return Ok(body);
    }
    let mut out = decoder.feed(&body)?;
    out.extend(decoder.finish()?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(data).unwrap();
        gz.finish().unwrap()
    }

    fn feed_in_pieces(encoding: &str, data: &[u8], piece: usize) -> Vec<u8> {
        let mut d = Decoder::new(Some(encoding)).unwrap();
        let mut out = Vec::new();
        for b in data.chunks(piece) {
            out.extend(d.feed(b).unwrap());
        }
        out.extend(d.finish().unwrap());
        out
    }

    #[test]
    fn gzip_and_zstd() {
        assert_eq!(decode(Some("gzip"), gzip(b"hello")).unwrap(), b"hello");
        let z = zstd::stream::encode_all(&b"world"[..], 3).unwrap();
        assert_eq!(decode(Some("zstd"), z).unwrap(), b"world");
        assert_eq!(decode(None, b"plain".to_vec()).unwrap(), b"plain");
    }

    #[test]
    fn deflate_zlib_and_raw() {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(b"zlib").unwrap();
        assert_eq!(decode(Some("deflate"), z.finish().unwrap()).unwrap(), b"zlib");
        let mut r =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        r.write_all(b"raw").unwrap();
        assert_eq!(decode(Some("deflate"), r.finish().unwrap()).unwrap(), b"raw");
    }

    #[test]
    fn streams_in_small_pieces_and_chains() {
        let text: Vec<u8> = (0..20_000u32).flat_map(|i| i.to_le_bytes()).collect();
        let z = zstd::stream::encode_all(&gzip(&text)[..], 3).unwrap();
        assert_eq!(feed_in_pieces("gzip, zstd", &z, 7), text);
        assert_eq!(feed_in_pieces("br", &brotli_stored(&text), 3), text);
    }

    /// A valid brotli stream made of uncompressed meta-blocks.
    fn brotli_stored(data: &[u8]) -> Vec<u8> {
        let mut bits = BitWriter::default();
        bits.put(0, 1); // WBITS = 16
        for chunk in data.chunks(65536) {
            bits.put(0, 1); // ISLAST = 0
            bits.put(0, 2); // MNIBBLES = 4
            bits.put((chunk.len() - 1) as u64, 16); // MLEN - 1
            bits.put(1, 1); // ISUNCOMPRESSED
            bits.bit = 0; // byte-align
            bits.bytes.extend_from_slice(chunk);
        }
        bits.put(1, 1); // ISLAST
        bits.put(1, 1); // ISLASTEMPTY
        bits.bytes
    }

    #[derive(Default)]
    struct BitWriter {
        bytes: Vec<u8>,
        bit: u32,
    }

    impl BitWriter {
        fn put(&mut self, value: u64, n: u32) {
            for i in 0..n {
                if self.bit == 0 {
                    self.bytes.push(0);
                }
                let last = self.bytes.len() - 1;
                self.bytes[last] |= (((value >> i) & 1) as u8) << self.bit;
                self.bit = (self.bit + 1) % 8;
            }
        }
    }
}
