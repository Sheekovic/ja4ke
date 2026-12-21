//! QUIC pieces shared by the capture tool and the client: variable-length
//! integers, transport parameters, and the frames of a client's Initial
//! packets (after decryption).

use std::collections::BTreeMap;

/// Reads a QUIC variable-length integer (RFC 9000 16).
pub fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = buf.get(*pos..*pos + len)?;
    let mut v = (first & 0x3f) as u64;
    for &b in &bytes[1..] {
        v = (v << 8) | b as u64;
    }
    *pos += len;
    Some(v)
}

pub fn write_varint(out: &mut Vec<u8>, v: u64) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < 1 << 30 {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

/// Like `write_varint` but always `len` bytes (1, 2, 4 or 8), as some
/// implementations encode certain values.
pub fn write_varint_len(out: &mut Vec<u8>, v: u64, len: usize) {
    match len {
        1 => out.push(v as u8),
        2 => out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes()),
        4 => out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Bytes a varint takes at the start of `buf`.
pub fn varint_len(first: u8) -> usize {
    1 << (first >> 6)
}

/// A reserved ("GREASE") transport parameter: 31 * N + 27 (RFC 9000 18.1).
pub fn is_reserved(id: u64) -> bool {
    id >= 27 && (id - 27) % 31 == 0
}

/// A reserved ("GREASE") HTTP/3 setting, frame or stream type:
/// 0x1f * N + 0x21 (RFC 9114 7.2.8).
pub fn is_reserved_h3(id: u64) -> bool {
    id >= 0x21 && (id - 0x21) % 0x1f == 0
}

/// Transport parameters in order: (id, raw value).
pub fn parse_transport_parameters(buf: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < buf.len() {
        let id = read_varint(buf, &mut pos)?;
        let len = read_varint(buf, &mut pos)? as usize;
        let value = buf.get(pos..pos + len)?.to_vec();
        pos += len;
        out.push((id, value));
    }
    Some(out)
}

pub fn transport_parameter_name(id: u64) -> &'static str {
    match id {
        0x00 => "original_destination_connection_id",
        0x01 => "max_idle_timeout",
        0x02 => "stateless_reset_token",
        0x03 => "max_udp_payload_size",
        0x04 => "initial_max_data",
        0x05 => "initial_max_stream_data_bidi_local",
        0x06 => "initial_max_stream_data_bidi_remote",
        0x07 => "initial_max_stream_data_uni",
        0x08 => "initial_max_streams_bidi",
        0x09 => "initial_max_streams_uni",
        0x0a => "ack_delay_exponent",
        0x0b => "max_ack_delay",
        0x0c => "disable_active_migration",
        0x0d => "preferred_address",
        0x0e => "active_connection_id_limit",
        0x0f => "initial_source_connection_id",
        0x10 => "retry_source_connection_id",
        0x11 => "version_information",
        0x20 => "max_datagram_frame_size",
        0x2ab2 => "grease_quic_bit",
        0x3127 => "google_initial_rtt",
        0x3128 => "google_connection_options",
        0x3129 => "user_agent",
        0x4752 => "google_version",
        0xff04de1b | 0xff04de1a | 0xff02de1a => "min_ack_delay",
        0x1d => "reset_stream_at",
        0x0f739bbc1b666d05 | 0x0f739bbc1b666d06 => "enable_multipath",
        id if is_reserved(id) => "GREASE",
        _ => "unknown",
    }
}

/// Parameters whose value is an integer (and so is shown as one).
pub fn transport_parameter_is_int(id: u64) -> bool {
    matches!(id, 0x01 | 0x03..=0x0b | 0x0e | 0x20 | 0x3127 | 0xff04de1b | 0xff04de1a | 0xff02de1a)
}

pub fn h3_setting_name(id: u64) -> &'static str {
    match id {
        0x01 => "QPACK_MAX_TABLE_CAPACITY",
        0x06 => "MAX_FIELD_SECTION_SIZE",
        0x07 => "QPACK_BLOCKED_STREAMS",
        0x08 => "ENABLE_CONNECT_PROTOCOL",
        0x33 => "H3_DATAGRAM",
        0x2b603742 | 0x2b603743 => "ENABLE_WEBTRANSPORT",
        0xffd277 => "H3_DATAGRAM_DRAFT04",
        id if is_reserved_h3(id) => "GREASE",
        _ => "unknown",
    }
}

/// One frame of a decrypted Initial packet, for the record of how the
/// browser lays out its first flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitialFrame {
    Padding(usize),
    Ping,
    Ack,
    Crypto { offset: u64, len: usize },
    Other(u64),
}

impl InitialFrame {
    pub fn describe(&self) -> String {
        match self {
            Self::Padding(n) => format!("PADDING({n})"),
            Self::Ping => "PING".into(),
            Self::Ack => "ACK".into(),
            Self::Crypto { offset, len } => format!("CRYPTO({offset}+{len})"),
            Self::Other(t) => format!("frame 0x{t:x}"),
        }
    }
}

/// Parses the frames of a decrypted Initial packet payload; CRYPTO data is
/// added to `crypto` by offset.
pub fn parse_initial_frames(payload: &[u8], crypto: &mut BTreeMap<u64, Vec<u8>>) -> Option<Vec<InitialFrame>> {
    let mut pos = 0;
    let mut frames = Vec::new();
    while pos < payload.len() {
        let t = read_varint(payload, &mut pos)?;
        match t {
            0x00 => {
                let start = pos - 1;
                while pos < payload.len() && payload[pos] == 0 {
                    pos += 1;
                }
                frames.push(InitialFrame::Padding(pos - start));
            }
            0x01 => frames.push(InitialFrame::Ping),
            0x02 | 0x03 => {
                read_varint(payload, &mut pos)?; // largest
                read_varint(payload, &mut pos)?; // delay
                let ranges = read_varint(payload, &mut pos)?;
                read_varint(payload, &mut pos)?; // first range
                for _ in 0..ranges {
                    read_varint(payload, &mut pos)?;
                    read_varint(payload, &mut pos)?;
                }
                if t == 0x03 {
                    for _ in 0..3 {
                        read_varint(payload, &mut pos)?;
                    }
                }
                frames.push(InitialFrame::Ack);
            }
            0x06 => {
                let offset = read_varint(payload, &mut pos)?;
                let len = read_varint(payload, &mut pos)? as usize;
                let data = payload.get(pos..pos + len)?;
                pos += len;
                crypto.insert(offset, data.to_vec());
                frames.push(InitialFrame::Crypto { offset, len });
            }
            0x1c => {
                frames.push(InitialFrame::Other(t));
                break;
            }
            other => {
                frames.push(InitialFrame::Other(other));
                break;
            }
        }
    }
    Some(frames)
}

/// Joins CRYPTO pieces into the contiguous stream from offset 0.
pub fn assemble_crypto(crypto: &BTreeMap<u64, Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for (&offset, data) in crypto {
        let offset = offset as usize;
        if offset > out.len() {
            break;
        }
        let end = offset + data.len();
        if end > out.len() {
            out.extend_from_slice(&data[out.len() - offset..]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_rfc_9000_examples() {
        for (bytes, v) in [
            (&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c][..], 151_288_809_941_952_652u64),
            (&[0x9d, 0x7f, 0x3e, 0x7d][..], 494_878_333),
            (&[0x7b, 0xbd][..], 15_293),
            (&[0x25][..], 37),
        ] {
            let mut pos = 0;
            assert_eq!(read_varint(bytes, &mut pos), Some(v));
            assert_eq!(pos, bytes.len());
            let mut out = Vec::new();
            write_varint(&mut out, v);
            assert_eq!(out, bytes);
        }
        let mut out = Vec::new();
        write_varint_len(&mut out, 37, 2);
        assert_eq!(out, [0x40, 0x25]);
    }

    #[test]
    fn crypto_pieces_out_of_order() {
        let mut c = BTreeMap::new();
        let mut payload = vec![0x06, 0x03, 0x02, b'd', b'e', 0x01, 0x00, 0x00, 0x06, 0x00, 0x03, b'a', b'b', b'c'];
        let frames = parse_initial_frames(&payload, &mut c).unwrap();
        assert_eq!(frames, vec![
            InitialFrame::Crypto { offset: 3, len: 2 },
            InitialFrame::Ping,
            InitialFrame::Padding(2),
            InitialFrame::Crypto { offset: 0, len: 3 },
        ]);
        assert_eq!(assemble_crypto(&c), b"abcde");
        payload.truncate(3);
        assert!(parse_initial_frames(&payload, &mut c).is_none());
    }
}
