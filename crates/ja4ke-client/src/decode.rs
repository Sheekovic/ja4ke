//! Response body decoding (`content-encoding`), as browsers do it.

use std::io::Read;

use crate::error::{ClientError, Result};

/// Undoes every encoding in `content-encoding`, last applied first.
pub fn decode(content_encoding: Option<&str>, body: Vec<u8>) -> Result<Vec<u8>> {
    let Some(encodings) = content_encoding else {
        return Ok(body);
    };
    let mut data = body;
    for enc in encodings
        .split(',')
        .map(|e| e.trim().to_ascii_lowercase())
        .rev()
    {
        data = match enc.as_str() {
            "" | "identity" => data,
            "gzip" | "x-gzip" => read_all(flate2::read::MultiGzDecoder::new(&data[..]))?,
            "deflate" => {
                // Servers send either zlib-wrapped or raw deflate.
                read_all(flate2::read::ZlibDecoder::new(&data[..]))
                    .or_else(|_| read_all(flate2::read::DeflateDecoder::new(&data[..])))?
            }
            "br" => read_all(brotli_decompressor::Decompressor::new(&data[..], 4096))?,
            "zstd" => zstd::stream::decode_all(&data[..])
                .map_err(|e| ClientError::Protocol(format!("zstd body: {e}")))?,
            other => {
                return Err(ClientError::Protocol(format!(
                    "unknown content-encoding {other:?}"
                )))
            }
        };
    }
    Ok(data)
}

fn read_all(mut r: impl Read) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    r.read_to_end(&mut out)
        .map_err(|e| ClientError::Protocol(format!("compressed body: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn gzip_and_zstd() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"hello").unwrap();
        assert_eq!(
            decode(Some("gzip"), gz.finish().unwrap()).unwrap(),
            b"hello"
        );

        let z = zstd::stream::encode_all(&b"world"[..], 3).unwrap();
        assert_eq!(decode(Some("zstd"), z).unwrap(), b"world");
        assert_eq!(decode(None, b"plain".to_vec()).unwrap(), b"plain");
    }
}
