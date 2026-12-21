//! JA4 TLS client fingerprint (https://github.com/FoxIO-LLC/ja4).
//!
//! Format: `{a}_{b}_{c}`
//! - a: transport, TLS version, SNI (d/i), cipher count, extension count, ALPN chars
//! - b: first 12 hex chars of sha256 over the sorted cipher list
//! - c: same over the sorted extensions (without SNI and ALPN) + `_` + signature algorithms

use sha2::{Digest, Sha256};

use crate::clienthello::{ext, ClientHello};
use crate::grease;

/// Everything JA4 needs, taken from a captured ClientHello or a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ja4Input {
    /// `t` for TCP, `q` for QUIC.
    pub transport: char,
    pub tls_version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub first_alpn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ja4 {
    pub a: String,
    /// Sorted cipher list, before hashing.
    pub b_raw: String,
    /// Sorted extensions (and signature algorithms), before hashing.
    pub c_raw: String,
}

impl Ja4 {
    pub fn compute(input: &Ja4Input) -> Self {
        let ciphers = grease::strip(&input.cipher_suites);
        let extensions = grease::strip(&input.extensions);
        let sni = if extensions.contains(&ext::SERVER_NAME) { 'd' } else { 'i' };

        let a = format!(
            "{}{}{}{:02}{:02}{}",
            input.transport,
            version_code(input.tls_version),
            sni,
            ciphers.len().min(99),
            extensions.len().min(99),
            alpn_code(input.first_alpn.as_deref()),
        );

        let mut sorted_ciphers = ciphers;
        sorted_ciphers.sort_unstable();
        let b_raw = hex_join(&sorted_ciphers);

        let mut sorted_ext: Vec<u16> = extensions
            .into_iter()
            .filter(|&e| e != ext::SERVER_NAME && e != ext::ALPN)
            .collect();
        sorted_ext.sort_unstable();
        let mut c_raw = hex_join(&sorted_ext);
        let sigs = grease::strip(&input.signature_algorithms);
        if !sigs.is_empty() {
            c_raw.push('_');
            c_raw.push_str(&hex_join(&sigs));
        }

        Self { a, b_raw, c_raw }
    }

    /// The JA4 fingerprint, e.g. `t13d1516h2_8daaf6152771_d8a2da3f94cd`.
    pub fn fingerprint(&self) -> String {
        format!("{}_{}_{}", self.a, hash12(&self.b_raw), hash12(&self.c_raw))
    }

    /// JA4_r: the same fingerprint before hashing, useful to see what differs.
    pub fn raw(&self) -> String {
        format!("{}_{}_{}", self.a, self.b_raw, self.c_raw)
    }
}

impl ClientHello {
    pub fn ja4_input(&self) -> Ja4Input {
        Ja4Input {
            transport: 't',
            tls_version: self.max_version(),
            cipher_suites: self.cipher_suites.clone(),
            extensions: self.extension_ids(),
            signature_algorithms: self.signature_algorithms(),
            first_alpn: self.alpn().into_iter().next(),
        }
    }

    pub fn ja4(&self) -> Ja4 {
        Ja4::compute(&self.ja4_input())
    }

    /// JA4 of a ClientHello sent over QUIC (`q` instead of `t`).
    pub fn ja4_quic(&self) -> Ja4 {
        Ja4::compute(&Ja4Input { transport: 'q', ..self.ja4_input() })
    }
}

fn version_code(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

fn alpn_code(alpn: Option<&str>) -> String {
    let Some(bytes) = alpn.map(str::as_bytes).filter(|b| !b.is_empty()) else {
        return "00".into();
    };
    let (first, last) = (bytes[0], bytes[bytes.len() - 1]);
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", first as char, last as char)
    } else {
        // Spec: use the first and last characters of the hex form instead.
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let h = hex.as_bytes();
        format!("{}{}", h[0] as char, h[h.len() - 1] as char)
    }
}

fn hex_join(values: &[u16]) -> String {
    values.iter().map(|v| format!("{v:04x}")).collect::<Vec<_>>().join(",")
}

fn hash12(s: &str) -> String {
    if s.is_empty() {
        return "000000000000".into();
    }
    Sha256::digest(s.as_bytes())
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chrome_input(alps: u16) -> Ja4Input {
        Ja4Input {
            transport: 't',
            tls_version: 0x0304,
            cipher_suites: vec![
                0x3a3a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
                0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            extensions: vec![
                0x8a8a, 0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0010, 0x0005, 0x000d,
                0x0012, 0x0033, 0x002d, 0x002b, 0x001b, alps, 0xfe0d, 0x9a9a,
            ],
            signature_algorithms: vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601],
            first_alpn: Some("h2".into()),
        }
    }

    // Published JA4 values for Chrome before and after the ALPS codepoint change.
    #[test]
    fn chrome_with_old_alps() {
        let ja4 = Ja4::compute(&chrome_input(0x4469));
        assert_eq!(ja4.fingerprint(), "t13d1516h2_8daaf6152771_02713d6af862");
    }

    #[test]
    fn chrome_with_new_alps() {
        let ja4 = Ja4::compute(&chrome_input(0x44cd));
        assert_eq!(ja4.fingerprint(), "t13d1516h2_8daaf6152771_d8a2da3f94cd");
    }

    #[test]
    fn alpn_codes() {
        assert_eq!(alpn_code(None), "00");
        assert_eq!(alpn_code(Some("http/1.1")), "h1");
        assert_eq!(alpn_code(Some("\u{1}x\u{2}")), "02");
    }
}
