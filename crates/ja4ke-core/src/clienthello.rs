//! Parser for the TLS ClientHello, the first message a browser sends.
//!
//! It accepts either the raw handshake message or bytes read straight off a TCP
//! socket (TLS records), so the capture tool can read a browser's hello without
//! finishing the handshake.

use thiserror::Error;

/// Extension ids used by the accessors below.
pub mod ext {
    pub const SERVER_NAME: u16 = 0x0000;
    pub const SUPPORTED_GROUPS: u16 = 0x000a;
    pub const EC_POINT_FORMATS: u16 = 0x000b;
    pub const SIGNATURE_ALGORITHMS: u16 = 0x000d;
    pub const ALPN: u16 = 0x0010;
    pub const COMPRESS_CERTIFICATE: u16 = 0x001b;
    pub const RECORD_SIZE_LIMIT: u16 = 0x001c;
    pub const DELEGATED_CREDENTIALS: u16 = 0x0022;
    pub const SUPPORTED_VERSIONS: u16 = 0x002b;
    pub const PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
    pub const KEY_SHARE: u16 = 0x0033;
    pub const ALPS_OLD: u16 = 0x4469;
    pub const ALPS: u16 = 0x44cd;
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("data ends before the ClientHello does")]
    Truncated,
    #[error("not a TLS handshake record (content type {0:#04x})")]
    NotHandshake(u8),
    #[error("handshake message is type {0}, not ClientHello (1)")]
    NotClientHello(u8),
    #[error("malformed ClientHello: {0}")]
    Malformed(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub id: u16,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub legacy_version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<Extension>,
}

/// Collects the handshake bytes from one or more TLS records at the start of `buf`.
///
/// Returns `Ok(None)` while more bytes are needed, which lets a socket reader call
/// this after every read.
pub fn extract_handshake(buf: &[u8]) -> Result<Option<Vec<u8>>, ParseError> {
    let mut pos = 0;
    let mut hs = Vec::new();
    loop {
        if hs.len() >= 4 {
            let need = 4 + ((hs[1] as usize) << 16 | (hs[2] as usize) << 8 | hs[3] as usize);
            if hs.len() >= need {
                hs.truncate(need);
                return Ok(Some(hs));
            }
        }
        if buf.len() < pos + 5 {
            return Ok(None);
        }
        if buf[pos] != 0x16 {
            return Err(ParseError::NotHandshake(buf[pos]));
        }
        let len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if buf.len() < pos + 5 + len {
            return Ok(None);
        }
        hs.extend_from_slice(&buf[pos + 5..pos + 5 + len]);
        pos += 5 + len;
    }
}

impl ClientHello {
    /// Parses a ClientHello from TLS records (as read from a socket) or from a bare
    /// handshake message.
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        match data.first() {
            Some(0x16) => {
                let hs = extract_handshake(data)?.ok_or(ParseError::Truncated)?;
                Self::parse_handshake(&hs)
            }
            _ => Self::parse_handshake(data),
        }
    }

    /// Parses a bare handshake message (type, 3-byte length, body).
    pub fn parse_handshake(msg: &[u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(msg);
        let kind = r.u8()?;
        if kind != 1 {
            return Err(ParseError::NotClientHello(kind));
        }
        let len = r.u24()?;
        let mut r = Reader::new(r.bytes(len)?);

        let legacy_version = r.u16()?;
        r.bytes(32)?; // random
        r.vec8()?; // legacy session id
        let suites = r.vec16()?;
        if suites.len() % 2 != 0 {
            return Err(ParseError::Malformed("odd cipher suite list length"));
        }
        let cipher_suites = u16s(suites);
        r.vec8()?; // compression methods

        let mut extensions = Vec::new();
        if !r.is_empty() {
            let mut er = Reader::new(r.vec16()?);
            while !er.is_empty() {
                let id = er.u16()?;
                let data = er.vec16()?.to_vec();
                extensions.push(Extension { id, data });
            }
        }
        Ok(Self { legacy_version, cipher_suites, extensions })
    }

    pub fn extension(&self, id: u16) -> Option<&[u8]> {
        self.extensions.iter().find(|e| e.id == id).map(|e| e.data.as_slice())
    }

    pub fn extension_ids(&self) -> Vec<u16> {
        self.extensions.iter().map(|e| e.id).collect()
    }

    pub fn server_name(&self) -> Option<String> {
        let data = self.extension(ext::SERVER_NAME)?;
        parse_opt(|| {
            let mut list = Reader::new(Reader::new(data).vec16()?);
            while !list.is_empty() {
                let kind = list.u8()?;
                let name = list.vec16()?;
                if kind == 0 {
                    return Ok(Some(String::from_utf8_lossy(name).into_owned()));
                }
            }
            Ok(None)
        })
        .flatten()
    }

    pub fn alpn(&self) -> Vec<String> {
        self.extension(ext::ALPN).and_then(|d| string_list16(d)).unwrap_or_default()
    }

    /// ALPS (application settings): the extension id used and its protocols.
    pub fn alps(&self) -> Option<(u16, Vec<String>)> {
        [ext::ALPS, ext::ALPS_OLD].into_iter().find_map(|id| {
            self.extension(id).map(|d| (id, string_list16(d).unwrap_or_default()))
        })
    }

    pub fn supported_groups(&self) -> Vec<u16> {
        self.u16_list16(ext::SUPPORTED_GROUPS)
    }

    pub fn signature_algorithms(&self) -> Vec<u16> {
        self.u16_list16(ext::SIGNATURE_ALGORITHMS)
    }

    pub fn delegated_credentials(&self) -> Vec<u16> {
        self.u16_list16(ext::DELEGATED_CREDENTIALS)
    }

    pub fn supported_versions(&self) -> Vec<u16> {
        self.extension(ext::SUPPORTED_VERSIONS)
            .and_then(|d| parse_opt(|| Ok(u16s(Reader::new(d).vec8()?))))
            .unwrap_or_default()
    }

    pub fn cert_compression_algorithms(&self) -> Vec<u16> {
        self.extension(ext::COMPRESS_CERTIFICATE)
            .and_then(|d| parse_opt(|| Ok(u16s(Reader::new(d).vec8()?))))
            .unwrap_or_default()
    }

    pub fn ec_point_formats(&self) -> Vec<u8> {
        self.u8_list8(ext::EC_POINT_FORMATS)
    }

    pub fn psk_key_exchange_modes(&self) -> Vec<u8> {
        self.u8_list8(ext::PSK_KEY_EXCHANGE_MODES)
    }

    /// Groups the client sent a key share for, in order.
    pub fn key_share_groups(&self) -> Vec<u16> {
        self.extension(ext::KEY_SHARE)
            .and_then(|d| {
                parse_opt(|| {
                    let mut r = Reader::new(Reader::new(d).vec16()?);
                    let mut groups = Vec::new();
                    while !r.is_empty() {
                        groups.push(r.u16()?);
                        r.vec16()?;
                    }
                    Ok(groups)
                })
            })
            .unwrap_or_default()
    }

    pub fn record_size_limit(&self) -> Option<u16> {
        let d = self.extension(ext::RECORD_SIZE_LIMIT)?;
        parse_opt(|| Reader::new(d).u16())
    }

    /// Highest TLS version offered, ignoring GREASE.
    pub fn max_version(&self) -> u16 {
        crate::grease::strip(&self.supported_versions())
            .into_iter()
            .max()
            .unwrap_or(self.legacy_version)
    }

    fn u16_list16(&self, id: u16) -> Vec<u16> {
        self.extension(id)
            .and_then(|d| parse_opt(|| Ok(u16s(Reader::new(d).vec16()?))))
            .unwrap_or_default()
    }

    fn u8_list8(&self, id: u16) -> Vec<u8> {
        self.extension(id)
            .and_then(|d| parse_opt(|| Ok(Reader::new(d).vec8()?.to_vec())))
            .unwrap_or_default()
    }
}

fn string_list16(data: &[u8]) -> Option<Vec<String>> {
    parse_opt(|| {
        let mut r = Reader::new(Reader::new(data).vec16()?);
        let mut out = Vec::new();
        while !r.is_empty() {
            out.push(String::from_utf8_lossy(r.vec8()?).into_owned());
        }
        Ok(out)
    })
}

fn parse_opt<T>(f: impl FnOnce() -> Result<T, ParseError>) -> Option<T> {
    f().ok()
}

fn u16s(data: &[u8]) -> Vec<u16> {
    data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], ParseError> {
        let end = self.pos.checked_add(n).ok_or(ParseError::Truncated)?;
        let out = self.buf.get(self.pos..end).ok_or(ParseError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, ParseError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ParseError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Result<usize, ParseError> {
        let b = self.bytes(3)?;
        Ok((b[0] as usize) << 16 | (b[1] as usize) << 8 | b[2] as usize)
    }

    fn vec8(&mut self) -> Result<&'a [u8], ParseError> {
        let n = self.u8()? as usize;
        self.bytes(n)
    }

    fn vec16(&mut self) -> Result<&'a [u8], ParseError> {
        let n = self.u16()? as usize;
        self.bytes(n)
    }
}
