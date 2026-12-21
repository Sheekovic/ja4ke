//! QPACK (RFC 9204), the header compression of HTTP/3: integers, strings
//! with Huffman coding, the static table, an encoder that uses the static
//! table and literals, and a decoder with the dynamic table.

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QpackError {
    #[error("QPACK data ends early")]
    Truncated,
    #[error("QPACK integer too large")]
    Overflow,
    #[error("bad Huffman code")]
    Huffman,
    #[error("QPACK index {0} out of range")]
    BadIndex(u64),
    #[error("dynamic table capacity {0} over the limit")]
    Capacity(u64),
    /// The field section needs dynamic table entries that have not arrived yet.
    #[error("waiting for {0} dynamic table inserts")]
    Blocked(u64),
    #[error("invalid QPACK data: {0}")]
    Invalid(&'static str),
}

pub type Field = (String, String);

/// RFC 9204 appendix A.
pub const STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""),
    ("content-length", "0"), ("cookie", ""), ("date", ""), ("etag", ""),
    ("if-modified-since", ""), ("if-none-match", ""), ("last-modified", ""), ("link", ""),
    ("location", ""), ("referer", ""), ("set-cookie", ""), (":method", "CONNECT"),
    (":method", "DELETE"), (":method", "GET"), (":method", "HEAD"), (":method", "OPTIONS"),
    (":method", "POST"), (":method", "PUT"), (":scheme", "http"), (":scheme", "https"),
    (":status", "103"), (":status", "200"), (":status", "304"), (":status", "404"),
    (":status", "503"), ("accept", "*/*"), ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"), ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"), ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"), ("cache-control", "no-cache"),
    ("cache-control", "no-store"), ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"), ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"), ("content-type", "application/javascript"),
    ("content-type", "application/json"), ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"), ("content-type", "image/jpeg"), ("content-type", "image/png"),
    ("content-type", "text/css"), ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"), ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"), ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"), ("vary", "origin"), ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"), (":status", "100"), (":status", "204"),
    (":status", "206"), (":status", "302"), (":status", "400"), (":status", "403"),
    (":status", "421"), (":status", "425"), (":status", "500"), ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"), ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"), ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"), ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"), ("access-control-request-method", "post"),
    ("alt-svc", "clear"), ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"), ("expect-ct", ""), ("forwarded", ""), ("if-range", ""), ("origin", ""),
    ("purpose", "prefetch"), ("server", ""), ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"), ("user-agent", ""), ("x-forwarded-for", ""),
    ("x-frame-options", "deny"), ("x-frame-options", "sameorigin"),
];

/// RFC 7541 appendix B: (code, bit length) for bytes 0..=255 and EOS.
const HUFFMAN: [(u32, u8); 257] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
    (0x3fffffff, 30),
];

// ---- integers and strings (RFC 9204 4.1) ----

/// Appends `value` with an `n`-bit prefix; `flags` holds the bits above it.
pub fn encode_int(out: &mut Vec<u8>, flags: u8, n: u8, mut value: u64) {
    let max = (1u64 << n) - 1;
    if value < max {
        out.push(flags | value as u8);
        return;
    }
    out.push(flags | max as u8);
    value -= max;
    while value >= 128 {
        out.push((value % 128) as u8 | 0x80);
        value /= 128;
    }
    out.push(value as u8);
}

/// Reads an `n`-bit prefix integer at `*pos`.
pub fn decode_int(buf: &[u8], pos: &mut usize, n: u8) -> Result<u64, QpackError> {
    let first = *buf.get(*pos).ok_or(QpackError::Truncated)?;
    *pos += 1;
    let max = (1u64 << n) - 1;
    let mut value = (first as u64) & max;
    if value < max {
        return Ok(value);
    }
    let mut shift = 0;
    loop {
        let b = *buf.get(*pos).ok_or(QpackError::Truncated)?;
        *pos += 1;
        if shift > 56 {
            return Err(QpackError::Overflow);
        }
        value += ((b & 0x7f) as u64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
}

pub fn huffman_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let (mut acc, mut bits) = (0u64, 0u32);
    for &b in data {
        let (code, len) = HUFFMAN[b as usize];
        acc = (acc << len) | code as u64;
        bits += len as u32;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (8 - bits)) | (0xff >> bits)) as u8); // EOS padding
    }
    out
}

fn huffman_len(data: &[u8]) -> usize {
    (data.iter().map(|&b| HUFFMAN[b as usize].1 as usize).sum::<usize>() + 7) / 8
}

pub fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, QpackError> {
    static CODES: OnceLock<HashMap<(u8, u32), u16>> = OnceLock::new();
    let codes = CODES.get_or_init(|| {
        HUFFMAN.iter().enumerate().map(|(sym, &(code, len))| ((len, code), sym as u16)).collect()
    });
    let mut out = Vec::with_capacity(data.len() * 8 / 5);
    let (mut code, mut len) = (0u32, 0u8);
    for &byte in data {
        for i in (0..8).rev() {
            code = (code << 1) | ((byte >> i) & 1) as u32;
            len += 1;
            if len >= 5 {
                if let Some(&sym) = codes.get(&(len, code)) {
                    if sym == 256 {
                        return Err(QpackError::Huffman); // EOS inside the string
                    }
                    out.push(sym as u8);
                    code = 0;
                    len = 0;
                }
            }
            if len > 30 {
                return Err(QpackError::Huffman);
            }
        }
    }
    // Padding: at most 7 bits, all ones.
    if len > 7 || code != (1u32 << len) - 1 {
        return Err(QpackError::Huffman);
    }
    Ok(out)
}

/// A string literal: H flag at bit `n` of the first byte, `n`-bit length.
pub fn encode_str(out: &mut Vec<u8>, flags: u8, n: u8, s: &[u8]) {
    let huff = huffman_len(s);
    if huff < s.len() {
        encode_int(out, flags | (1 << n), n, huff as u64);
        out.extend(huffman_encode(s));
    } else {
        encode_int(out, flags, n, s.len() as u64);
        out.extend_from_slice(s);
    }
}

pub fn decode_str(buf: &[u8], pos: &mut usize, n: u8) -> Result<String, QpackError> {
    let huffman = buf.get(*pos).ok_or(QpackError::Truncated)? & (1 << n) != 0;
    let len = decode_int(buf, pos, n)? as usize;
    let end = pos.checked_add(len).filter(|&e| e <= buf.len()).ok_or(QpackError::Truncated)?;
    let raw = &buf[*pos..end];
    *pos = end;
    let bytes = if huffman { huffman_decode(raw)? } else { raw.to_vec() };
    String::from_utf8(bytes).map_err(|_| QpackError::Invalid("field is not UTF-8"))
}

fn static_entry(index: u64) -> Result<(&'static str, &'static str), QpackError> {
    STATIC_TABLE.get(index as usize).copied().ok_or(QpackError::BadIndex(index))
}

// ---- encoder ----

/// Encodes a field section with the static table and literals only (no
/// dynamic table, so it never blocks and needs no encoder stream). Literals
/// are Huffman coded when that is shorter.
pub fn encode_field_section(fields: &[(&str, &str)]) -> Vec<u8> {
    static BY_FIELD: OnceLock<HashMap<(&'static str, &'static str), usize>> = OnceLock::new();
    static BY_NAME: OnceLock<HashMap<&'static str, usize>> = OnceLock::new();
    let by_field = BY_FIELD.get_or_init(|| {
        let mut m = HashMap::new();
        for (i, &f) in STATIC_TABLE.iter().enumerate() {
            m.entry(f).or_insert(i);
        }
        m
    });
    let by_name = BY_NAME.get_or_init(|| {
        let mut m = HashMap::new();
        for (i, &(n, _)) in STATIC_TABLE.iter().enumerate() {
            m.entry(n).or_insert(i);
        }
        m
    });
    let mut out = vec![0, 0]; // Required Insert Count 0, Delta Base 0
    for &(name, value) in fields {
        if let Some(&i) = by_field.get(&(name, value)) {
            encode_int(&mut out, 0xc0, 6, i as u64); // indexed, static
        } else if let Some(&i) = by_name.get(name) {
            encode_int(&mut out, 0x50, 4, i as u64); // literal, static name reference
            encode_str(&mut out, 0, 7, value.as_bytes());
        } else {
            encode_str(&mut out, 0x20, 3, name.as_bytes()); // literal name
            encode_str(&mut out, 0, 7, value.as_bytes());
        }
    }
    out
}

// ---- decoder ----

/// The decoding side: the dynamic table the peer fills over its encoder
/// stream, and field section decoding.
#[derive(Debug)]
pub struct Decoder {
    max_capacity: u64,
    capacity: u64,
    size: u64,
    entries: VecDeque<Field>,
    /// Absolute index of `entries[0]`.
    dropped: u64,
    /// Inserts not yet acknowledged with an Insert Count Increment.
    unacked: u64,
    pending: Vec<u8>,
}

impl Decoder {
    /// `max_capacity` is what we announced in SETTINGS_QPACK_MAX_TABLE_CAPACITY.
    pub fn new(max_capacity: u64) -> Self {
        Self { max_capacity, capacity: 0, size: 0, entries: VecDeque::new(), dropped: 0, unacked: 0, pending: Vec::new() }
    }

    pub fn insert_count(&self) -> u64 {
        self.dropped + self.entries.len() as u64
    }

    /// Feeds bytes of the peer's encoder stream. Returns how many complete
    /// instructions were applied.
    pub fn feed_encoder_stream(&mut self, data: &[u8]) -> Result<usize, QpackError> {
        self.pending.extend_from_slice(data);
        let buf = std::mem::take(&mut self.pending);
        let mut pos = 0;
        let mut applied = 0;
        loop {
            let start = pos;
            match self.instruction(&buf, &mut pos) {
                Ok(true) => applied += 1,
                Ok(false) => break,
                Err(QpackError::Truncated) => {
                    pos = start;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        self.pending = buf[pos..].to_vec();
        Ok(applied)
    }

    fn instruction(&mut self, buf: &[u8], pos: &mut usize) -> Result<bool, QpackError> {
        let Some(&first) = buf.get(*pos) else { return Ok(false) };
        if first & 0x80 != 0 {
            let is_static = first & 0x40 != 0;
            let index = decode_int(buf, pos, 6)?;
            let value = decode_str(buf, pos, 7)?;
            let name = if is_static {
                static_entry(index)?.0.to_string()
            } else {
                self.relative(index)?.0.clone()
            };
            self.insert(name, value)?;
        } else if first & 0x40 != 0 {
            let name = decode_str(buf, pos, 5)?;
            let value = decode_str(buf, pos, 7)?;
            self.insert(name, value)?;
        } else if first & 0x20 != 0 {
            let cap = decode_int(buf, pos, 5)?;
            if cap > self.max_capacity {
                return Err(QpackError::Capacity(cap));
            }
            self.capacity = cap;
            self.evict(0)?;
        } else {
            let index = decode_int(buf, pos, 5)?;
            let entry = self.relative(index)?.clone();
            self.insert(entry.0, entry.1)?;
        }
        Ok(true)
    }

    fn relative(&self, index: u64) -> Result<&Field, QpackError> {
        let abs = self.insert_count().checked_sub(index + 1).ok_or(QpackError::BadIndex(index))?;
        self.absolute(abs)
    }

    fn absolute(&self, abs: u64) -> Result<&Field, QpackError> {
        abs.checked_sub(self.dropped)
            .and_then(|i| self.entries.get(i as usize))
            .ok_or(QpackError::BadIndex(abs))
    }

    fn evict(&mut self, room: u64) -> Result<(), QpackError> {
        while self.size + room > self.capacity {
            let (n, v) = self.entries.pop_front().ok_or(QpackError::Invalid("entry larger than the table"))?;
            self.size -= (n.len() + v.len() + 32) as u64;
            self.dropped += 1;
        }
        Ok(())
    }

    fn insert(&mut self, name: String, value: String) -> Result<(), QpackError> {
        let size = (name.len() + value.len() + 32) as u64;
        if size > self.capacity {
            return Err(QpackError::Invalid("entry larger than the table"));
        }
        self.evict(size)?;
        self.size += size;
        self.entries.push_back((name, value));
        self.unacked += 1;
        Ok(())
    }

    /// An Insert Count Increment for the decoder stream, if there are
    /// unacknowledged inserts.
    pub fn take_insert_count_increment(&mut self) -> Option<Vec<u8>> {
        if self.unacked == 0 {
            return None;
        }
        let mut out = Vec::new();
        encode_int(&mut out, 0x00, 6, self.unacked);
        self.unacked = 0;
        Some(out)
    }

    /// Decodes a field section (the payload of a HEADERS frame). Returns the
    /// fields and whether it referenced the dynamic table (then a Section
    /// Acknowledgment is due, see `section_ack`).
    pub fn decode(&mut self, block: &[u8]) -> Result<(Vec<Field>, bool), QpackError> {
        let mut pos = 0;
        let encoded = decode_int(block, &mut pos, 8)?;
        let required = if encoded == 0 {
            0
        } else {
            let max_entries = self.max_capacity / 32;
            let full_range = 2 * max_entries;
            if full_range == 0 || encoded > full_range {
                return Err(QpackError::Invalid("required insert count"));
            }
            let max_value = self.insert_count() + max_entries;
            let max_wrapped = (max_value / full_range) * full_range;
            let mut req = max_wrapped + encoded - 1;
            if req > max_value {
                if req <= full_range {
                    return Err(QpackError::Invalid("required insert count"));
                }
                req -= full_range;
            }
            if req == 0 {
                return Err(QpackError::Invalid("required insert count"));
            }
            req
        };
        if required > self.insert_count() {
            return Err(QpackError::Blocked(required));
        }
        let sign = *block.get(pos).ok_or(QpackError::Truncated)? & 0x80 != 0;
        let delta = decode_int(block, &mut pos, 7)?;
        let base = if sign {
            required.checked_sub(delta + 1).ok_or(QpackError::Invalid("base"))?
        } else {
            required + delta
        };
        let mut fields = Vec::new();
        while pos < block.len() {
            let first = block[pos];
            let field = if first & 0x80 != 0 {
                let is_static = first & 0x40 != 0;
                let index = decode_int(block, &mut pos, 6)?;
                if is_static {
                    let (n, v) = static_entry(index)?;
                    (n.to_string(), v.to_string())
                } else {
                    let abs = base.checked_sub(index + 1).ok_or(QpackError::BadIndex(index))?;
                    self.dynamic(abs, required)?.clone()
                }
            } else if first & 0x40 != 0 {
                let is_static = first & 0x10 != 0;
                let index = decode_int(block, &mut pos, 4)?;
                let name = if is_static {
                    static_entry(index)?.0.to_string()
                } else {
                    let abs = base.checked_sub(index + 1).ok_or(QpackError::BadIndex(index))?;
                    self.dynamic(abs, required)?.0.clone()
                };
                (name, decode_str(block, &mut pos, 7)?)
            } else if first & 0x20 != 0 {
                let name = decode_str(block, &mut pos, 3)?;
                (name, decode_str(block, &mut pos, 7)?)
            } else if first & 0x10 != 0 {
                let index = decode_int(block, &mut pos, 4)?;
                self.dynamic(base + index, required)?.clone()
            } else {
                let index = decode_int(block, &mut pos, 3)?;
                let name = self.dynamic(base + index, required)?.0.clone();
                (name, decode_str(block, &mut pos, 7)?)
            };
            fields.push(field);
        }
        Ok((fields, required > 0))
    }

    fn dynamic(&self, abs: u64, required: u64) -> Result<&Field, QpackError> {
        if abs >= required {
            return Err(QpackError::BadIndex(abs));
        }
        self.absolute(abs)
    }
}

/// Decoder stream: Section Acknowledgment for `stream_id`.
pub fn section_ack(stream_id: u64) -> Vec<u8> {
    let mut out = Vec::new();
    encode_int(&mut out, 0x80, 7, stream_id);
    out
}

/// Decoder stream: Stream Cancellation for `stream_id`.
pub fn stream_cancel(stream_id: u64) -> Vec<u8> {
    let mut out = Vec::new();
    encode_int(&mut out, 0x40, 6, stream_id);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip_and_rfc_examples() {
        // RFC 7541 C.1: 10 with a 5-bit prefix, 1337 with a 5-bit prefix.
        let mut out = Vec::new();
        encode_int(&mut out, 0, 5, 10);
        encode_int(&mut out, 0, 5, 1337);
        assert_eq!(out, [0x0a, 0x1f, 0x9a, 0x0a]);
        let mut pos = 0;
        assert_eq!(decode_int(&out, &mut pos, 5), Ok(10));
        assert_eq!(decode_int(&out, &mut pos, 5), Ok(1337));
    }

    #[test]
    fn huffman_matches_rfc_7541() {
        // RFC 7541 C.4.1
        let enc = huffman_encode(b"www.example.com");
        assert_eq!(enc, [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]);
        assert_eq!(huffman_decode(&enc).unwrap(), b"www.example.com");
        for s in [&b""[..], b"no-cache", b"Mozilla/5.0 (Windows NT 10.0; Win64; x64)", &[0, 255, 7, 128]] {
            assert_eq!(huffman_decode(&huffman_encode(s)).unwrap(), s);
        }
        assert!(huffman_decode(&[0x00]).is_err()); // padding not all ones
    }

    #[test]
    fn field_section_round_trip() {
        let fields = [
            (":method", "GET"), (":authority", "example.com"), (":scheme", "https"), (":path", "/a?b"),
            ("user-agent", "Mozilla/5.0"), ("x-custom", "Value"), ("accept", "*/*"),
        ];
        let block = encode_field_section(&fields);
        let (out, dynamic) = Decoder::new(0).decode(&block).unwrap();
        assert!(!dynamic);
        let want: Vec<Field> = fields.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
        assert_eq!(out, want);
    }

    #[test]
    fn dynamic_table_rfc_9204_b2() {
        // RFC 9204 B.2: the encoder stream sets capacity 220 and inserts two
        // entries; the field section references them.
        let mut d = Decoder::new(220);
        let enc = [
            0x3f, 0xbd, 0x01, // capacity 220
            0xc0, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
            0xc1, 0x0c, 0x2f, 0x73, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2f, 0x70, 0x61, 0x74, 0x68,
        ];
        let block = [0x03, 0x81, 0x10, 0x11];
        assert_eq!(d.decode(&block), Err(QpackError::Blocked(2)));
        assert_eq!(d.feed_encoder_stream(&enc[..10]).unwrap(), 1); // capacity only, insert split
        assert_eq!(d.feed_encoder_stream(&enc[10..]).unwrap(), 2);
        let (fields, dynamic) = d.decode(&block).unwrap();
        assert!(dynamic);
        assert_eq!(fields, vec![
            (":authority".into(), "www.example.com".into()),
            (":path".into(), "/sample/path".into()),
        ]);
        assert_eq!(d.take_insert_count_increment(), Some(vec![0x02]));
        assert_eq!(section_ack(4), vec![0x84]);
    }
}
