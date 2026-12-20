//! Browser profiles: everything that makes a request look like a given browser.
//!
//! Profiles are TOML files. Numbers in the `tls` section are written in hex
//! (`0x1301`); any GREASE value (conventionally `0x0a0a`) means "a random GREASE
//! value here", as real browsers do.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use serde::Deserialize;
use thiserror::Error;

use crate::clienthello::{ext, ClientHello};
use crate::grease;
use crate::ja4::{Ja4, Ja4Input};

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("cannot read profile {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("invalid profile: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("no built-in profile named {0:?}")]
    UnknownBuiltin(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub meta: Meta,
    pub tls: TlsProfile,
    #[serde(default)]
    pub http2: Option<Http2Profile>,
    #[serde(default)]
    pub headers: Option<HeaderProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub name: String,
    pub browser: String,
    pub version: String,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    /// True once the profile was checked against the real browser.
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsProfile {
    pub cipher_suites: Vec<u16>,
    /// Extension ids in the order the browser sends them.
    pub extensions: Vec<u16>,
    /// The browser shuffles extension order on every connection (Chrome 110+).
    #[serde(default)]
    pub permute_extensions: bool,
    #[serde(default)]
    pub supported_groups: Vec<u16>,
    #[serde(default)]
    pub key_share_groups: Vec<u16>,
    #[serde(default)]
    pub signature_algorithms: Vec<u16>,
    #[serde(default)]
    pub supported_versions: Vec<u16>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub alps_protocols: Vec<String>,
    #[serde(default)]
    pub ec_point_formats: Vec<u8>,
    #[serde(default)]
    pub psk_key_exchange_modes: Vec<u8>,
    #[serde(default)]
    pub cert_compression_algorithms: Vec<u16>,
    #[serde(default)]
    pub delegated_credentials: Vec<u16>,
    #[serde(default)]
    pub record_size_limit: Option<u16>,
    /// Payloads of extensions that have no field above (e.g. 0xca34 in Chrome 159),
    /// as hex keyed by extension id (`"ca34"`), so they can be sent byte for byte.
    #[serde(default)]
    pub extension_data: BTreeMap<String, String>,
}

/// Extensions whose contents come from the fields above or are generated per
/// connection (GREASE, ECH GREASE, key shares). Any other extension needs an
/// entry in `extension_data`.
pub const MODELED_EXTENSIONS: &[u16] = &[
    0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0015, 0x0017, 0x001b, 0x001c,
    0x0022, 0x0023, 0x0029, 0x002a, 0x002b, 0x002d, 0x0033, 0x4469, 0x44cd, 0xfe0d, 0xff01,
];

fn needs_raw_data(id: u16) -> bool {
    !grease::is_grease(id) && !MODELED_EXTENSIONS.contains(&id)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decodes the hex strings stored in `extension_data`.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http2Profile {
    /// SETTINGS frame entries `[id, value]`, in order.
    pub settings: Vec<(u16, u32)>,
    /// Connection-level WINDOW_UPDATE increment sent after SETTINGS (0 = none).
    #[serde(default)]
    pub window_update: u32,
    /// Order of `:method`, `:authority`, `:scheme`, `:path`.
    pub pseudo_header_order: Vec<String>,
    #[serde(default)]
    pub headers_priority: Option<Priority>,
    /// PRIORITY frames sent right after the preface (Firefox does; Chrome doesn't).
    #[serde(default)]
    pub priority_frames: Vec<PriorityFrame>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Priority {
    /// 1-256, as on the wire plus one.
    pub weight: u16,
    pub depends_on: u32,
    pub exclusive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorityFrame {
    pub stream_id: u32,
    pub weight: u16,
    pub depends_on: u32,
    pub exclusive: bool,
}

/// Default headers, in the browser's order, per kind of request.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderProfile {
    /// Top-level page load (typing a URL, clicking a link).
    #[serde(default)]
    pub navigate: Vec<(String, String)>,
    /// `fetch()` / XHR from page scripts.
    #[serde(default)]
    pub fetch: Vec<(String, String)>,
    /// Header names, in order, of a page load that also carries `referer` and
    /// `cookie` (a script navigation within the site). Only the positions are
    /// used: they show where the browser inserts headers `navigate` lacks.
    #[serde(default)]
    pub navigate_order: Vec<String>,
    /// Same for a `fetch()` POST with a JSON body: where `content-type`,
    /// `content-length`, `origin`, `referer` and `cookie` go.
    #[serde(default)]
    pub fetch_order: Vec<String>,
}

const BUILTIN: &[(&str, &str)] = &[
    ("chrome-159-windows", include_str!("../profiles/chrome-159-windows.toml")),
    ("chrome-baseline", include_str!("../profiles/chrome-baseline.toml")),
    ("firefox-162-windows", include_str!("../profiles/firefox-162-windows.toml")),
    ("safari-26-macos", include_str!("../profiles/safari-26-macos.toml")),
];

/// Names of the profiles compiled into the library.
pub fn builtin_profile_names() -> Vec<&'static str> {
    BUILTIN.iter().map(|(name, _)| *name).collect()
}

pub fn builtin_profile(name: &str) -> Result<Profile, ProfileError> {
    let (_, text) = BUILTIN
        .iter()
        .find(|(n, _)| *n == name)
        .ok_or_else(|| ProfileError::UnknownBuiltin(name.to_string()))?;
    Profile::from_toml(text)
}

impl Profile {
    pub fn from_toml(text: &str) -> Result<Self, ProfileError> {
        Ok(toml::from_str(text)?)
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, ProfileError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| ProfileError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml(&text)
    }

    /// Builds the TLS part of a profile from a captured ClientHello.
    pub fn from_client_hello(hello: &ClientHello, meta: Meta, permute_extensions: bool) -> Self {
        let alps = hello.alps().map(|(_, p)| p).unwrap_or_default();
        let tls = TlsProfile {
            cipher_suites: grease::normalize(&hello.cipher_suites),
            extensions: grease::normalize(&hello.extension_ids()),
            permute_extensions,
            supported_groups: grease::normalize(&hello.supported_groups()),
            key_share_groups: grease::normalize(&hello.key_share_groups()),
            signature_algorithms: grease::normalize(&hello.signature_algorithms()),
            supported_versions: grease::normalize(&hello.supported_versions()),
            alpn: hello.alpn(),
            alps_protocols: alps,
            ec_point_formats: hello.ec_point_formats(),
            psk_key_exchange_modes: hello.psk_key_exchange_modes(),
            cert_compression_algorithms: hello.cert_compression_algorithms(),
            delegated_credentials: hello.delegated_credentials(),
            record_size_limit: hello.record_size_limit(),
            extension_data: hello
                .extensions
                .iter()
                .filter(|e| needs_raw_data(e.id))
                .map(|e| (format!("{:04x}", e.id), to_hex(&e.data)))
                .collect(),
        };
        Self { meta, tls, http2: None, headers: None }
    }

    pub fn ja4_input(&self) -> Ja4Input {
        Ja4Input {
            transport: 't',
            tls_version: grease::strip(&self.tls.supported_versions)
                .into_iter()
                .max()
                .unwrap_or(0x0303),
            cipher_suites: self.tls.cipher_suites.clone(),
            extensions: self.tls.extensions.clone(),
            signature_algorithms: self.tls.signature_algorithms.clone(),
            first_alpn: self.tls.alpn.first().cloned(),
        }
    }

    /// The JA4 this profile should produce. Compare with a capture of the real browser.
    pub fn ja4(&self) -> Ja4 {
        Ja4::compute(&self.ja4_input())
    }

    /// Akamai HTTP/2 fingerprint: `SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-header order`.
    pub fn akamai_h2(&self) -> Option<String> {
        let h2 = self.http2.as_ref()?;
        let settings = h2
            .settings
            .iter()
            .map(|(id, v)| format!("{id}:{v}"))
            .collect::<Vec<_>>()
            .join(";");
        let pseudo = h2
            .pseudo_header_order
            .iter()
            .map(|h| h.trim_start_matches(':').chars().next().unwrap_or('?'))
            .map(String::from)
            .collect::<Vec<_>>()
            .join(",");
        let priorities = if h2.priority_frames.is_empty() {
            "0".to_string()
        } else {
            h2.priority_frames
                .iter()
                .map(|p| format!("{}:{}:{}:{}", p.stream_id, p.exclusive as u8, p.depends_on, p.weight))
                .collect::<Vec<_>>()
                .join(",")
        };
        Some(format!("{settings}|{}|{priorities}|{pseudo}", h2.window_update))
    }

    /// Inconsistencies a server could notice. Empty means the profile looks sane.
    pub fn validate(&self) -> Vec<String> {
        let t = &self.tls;
        let mut issues = Vec::new();
        let has = |id| t.extensions.contains(&id);

        let mut seen = std::collections::HashSet::new();
        for &e in &t.extensions {
            if !grease::is_grease(e) && !seen.insert(e) {
                issues.push(format!("extension {e:#06x} is listed twice"));
            }
        }
        let needs: [(u16, &str, bool); 6] = [
            (ext::SUPPORTED_GROUPS, "supported_groups", !t.supported_groups.is_empty()),
            (ext::KEY_SHARE, "key_share_groups", !t.key_share_groups.is_empty()),
            (ext::SIGNATURE_ALGORITHMS, "signature_algorithms", !t.signature_algorithms.is_empty()),
            (ext::SUPPORTED_VERSIONS, "supported_versions", !t.supported_versions.is_empty()),
            (ext::ALPN, "alpn", !t.alpn.is_empty()),
            (ext::COMPRESS_CERTIFICATE, "cert_compression_algorithms", !t.cert_compression_algorithms.is_empty()),
        ];
        for (id, field, filled) in needs {
            if has(id) && !filled {
                issues.push(format!("extension {id:#06x} is sent but `{field}` is empty"));
            }
            if !has(id) && filled {
                issues.push(format!("`{field}` is set but extension {id:#06x} is not sent"));
            }
        }
        if (has(ext::ALPS) || has(ext::ALPS_OLD)) && t.alps_protocols.is_empty() {
            issues.push("ALPS extension is sent but `alps_protocols` is empty".into());
        }
        for &id in &t.extensions {
            if needs_raw_data(id) && !t.extension_data.contains_key(&format!("{id:04x}")) {
                issues.push(format!(
                    "extension {id:#06x} has no payload in [tls.extension_data]; recapture the browser"
                ));
            }
        }
        for (key, value) in &t.extension_data {
            match u16::from_str_radix(key, 16) {
                Ok(id) if t.extensions.contains(&id) => {}
                Ok(id) => issues.push(format!("extension_data has {id:#06x}, which is not sent")),
                Err(_) => issues.push(format!("extension_data key {key:?} is not a hex id")),
            }
            if from_hex(value).is_none() {
                issues.push(format!("extension_data[{key:?}] is not valid hex"));
            }
        }
        for g in &t.key_share_groups {
            if !t.supported_groups.contains(g) {
                issues.push(format!("key share group {g:#06x} is not in supported_groups"));
            }
        }
        if let (Some(ua), Some(headers)) = (&self.meta.user_agent, &self.headers) {
            for (name, value) in headers.navigate.iter().chain(&headers.fetch) {
                if name.eq_ignore_ascii_case("user-agent") && value != ua {
                    issues.push("a user-agent header differs from meta.user_agent".into());
                }
            }
        }
        issues
    }

    /// Writes the profile back to TOML, with TLS values in hex.
    pub fn to_toml(&self) -> String {
        let mut out = String::new();
        let m = &self.meta;
        out.push_str("[meta]\n");
        kv_str(&mut out, "name", &m.name);
        kv_str(&mut out, "browser", &m.browser);
        kv_str(&mut out, "version", &m.version);
        if let Some(p) = &m.platform {
            kv_str(&mut out, "platform", p);
        }
        if let Some(ua) = &m.user_agent {
            kv_str(&mut out, "user_agent", ua);
        }
        let _ = writeln!(out, "verified = {}", m.verified);
        if let Some(n) = &m.notes {
            kv_str(&mut out, "notes", n);
        }

        let t = &self.tls;
        out.push_str("\n[tls]\n");
        kv_hex16(&mut out, "cipher_suites", &t.cipher_suites);
        kv_hex16(&mut out, "extensions", &t.extensions);
        let _ = writeln!(out, "permute_extensions = {}", t.permute_extensions);
        kv_hex16(&mut out, "supported_groups", &t.supported_groups);
        kv_hex16(&mut out, "key_share_groups", &t.key_share_groups);
        kv_hex16(&mut out, "signature_algorithms", &t.signature_algorithms);
        kv_hex16(&mut out, "supported_versions", &t.supported_versions);
        kv_strs(&mut out, "alpn", &t.alpn);
        kv_strs(&mut out, "alps_protocols", &t.alps_protocols);
        kv_hex8(&mut out, "ec_point_formats", &t.ec_point_formats);
        kv_hex8(&mut out, "psk_key_exchange_modes", &t.psk_key_exchange_modes);
        kv_hex16(&mut out, "cert_compression_algorithms", &t.cert_compression_algorithms);
        kv_hex16(&mut out, "delegated_credentials", &t.delegated_credentials);
        if let Some(limit) = t.record_size_limit {
            let _ = writeln!(out, "record_size_limit = {limit}");
        }
        if !t.extension_data.is_empty() {
            out.push_str("\n[tls.extension_data]\n");
            for (id, data) in &t.extension_data {
                let _ = writeln!(out, "{} = {}", quote(id), quote(data));
            }
        }

        if let Some(h2) = &self.http2 {
            out.push_str("\n[http2]\n");
            let settings: Vec<String> =
                h2.settings.iter().map(|(id, v)| format!("[{id}, {v}]")).collect();
            let _ = writeln!(out, "settings = [{}]", settings.join(", "));
            let _ = writeln!(out, "window_update = {}", h2.window_update);
            kv_strs(&mut out, "pseudo_header_order", &h2.pseudo_header_order);
            if let Some(p) = h2.headers_priority {
                let _ = writeln!(
                    out,
                    "headers_priority = {{ weight = {}, depends_on = {}, exclusive = {} }}",
                    p.weight, p.depends_on, p.exclusive
                );
            }
            if !h2.priority_frames.is_empty() {
                out.push_str("priority_frames = [\n");
                for p in &h2.priority_frames {
                    let _ = writeln!(
                        out,
                        "    {{ stream_id = {}, weight = {}, depends_on = {}, exclusive = {} }},",
                        p.stream_id, p.weight, p.depends_on, p.exclusive
                    );
                }
                out.push_str("]\n");
            }
        }

        if let Some(h) = &self.headers {
            out.push_str("\n[headers]\n");
            kv_pairs(&mut out, "navigate", &h.navigate);
            kv_pairs(&mut out, "fetch", &h.fetch);
            names(&mut out, "navigate_order", &h.navigate_order);
            names(&mut out, "fetch_order", &h.fetch_order);
        }
        out
    }
}

fn quote(s: &str) -> String {
    let mut q = String::with_capacity(s.len() + 2);
    q.push('"');
    for c in s.chars() {
        match c {
            '"' => q.push_str("\\\""),
            '\\' => q.push_str("\\\\"),
            '\n' => q.push_str("\\n"),
            c if c.is_control() => {
                let _ = write!(q, "\\u{:04x}", c as u32);
            }
            c => q.push(c),
        }
    }
    q.push('"');
    q
}

fn kv_str(out: &mut String, key: &str, value: &str) {
    let _ = writeln!(out, "{key} = {}", quote(value));
}

fn kv_strs(out: &mut String, key: &str, values: &[String]) {
    let items: Vec<String> = values.iter().map(|v| quote(v)).collect();
    let _ = writeln!(out, "{key} = [{}]", items.join(", "));
}

fn kv_hex16(out: &mut String, key: &str, values: &[u16]) {
    let items: Vec<String> = values.iter().map(|v| format!("{v:#06x}")).collect();
    wrapped_list(out, key, &items);
}

fn kv_hex8(out: &mut String, key: &str, values: &[u8]) {
    let items: Vec<String> = values.iter().map(|v| format!("{v:#04x}")).collect();
    wrapped_list(out, key, &items);
}

fn wrapped_list(out: &mut String, key: &str, items: &[String]) {
    if items.len() <= 8 {
        let _ = writeln!(out, "{key} = [{}]", items.join(", "));
        return;
    }
    let _ = writeln!(out, "{key} = [");
    for chunk in items.chunks(8) {
        let _ = writeln!(out, "    {},", chunk.join(", "));
    }
    out.push_str("]\n");
}

fn names(out: &mut String, key: &str, names: &[String]) {
    if names.is_empty() {
        return;
    }
    let _ = writeln!(out, "{key} = [");
    for chunk in names.chunks(4) {
        let line: Vec<String> = chunk.iter().map(|n| quote(n)).collect();
        let _ = writeln!(out, "    {},", line.join(", "));
    }
    out.push_str("]\n");
}

fn kv_pairs(out: &mut String, key: &str, pairs: &[(String, String)]) {
    if pairs.is_empty() {
        let _ = writeln!(out, "{key} = []");
        return;
    }
    let _ = writeln!(out, "{key} = [");
    for (k, v) in pairs {
        let _ = writeln!(out, "    [{}, {}],", quote(k), quote(v));
    }
    out.push_str("]\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firefox_162_matches_real_browser() {
        let p = builtin_profile("firefox-162-windows").unwrap();
        assert_eq!(p.ja4().fingerprint(), "t13d1517h2_8daaf6152771_3cbfd9057e0d");
        assert_eq!(p.akamai_h2().unwrap(), "1:65536;2:0;4:131072;5:16384|12517377|0|m,p,a,s");
        assert!(!p.tls.permute_extensions);
        assert_eq!(p.tls.cipher_suites[..3], [0x1301, 0x1303, 0x1302]);
        let h = p.headers.unwrap();
        assert_eq!(h.navigate[0].0, "user-agent");
        assert_eq!(h.navigate.last().unwrap(), &("te".to_string(), "trailers".to_string()));
        assert!(h.fetch_order.iter().position(|n| n == "origin") > h.fetch_order.iter().position(|n| n == "referer"));
    }

    #[test]
    fn safari_26_matches_real_browser() {
        let p = builtin_profile("safari-26-macos").unwrap();
        assert_eq!(p.ja4().fingerprint(), "t13d2013h2_a09f3c656075_7f0f34a4126d");
        assert_eq!(p.akamai_h2().unwrap(), "2:0;3:100;4:2097152;9:1|10420225|0|m,s,a,p");
        assert!(!p.tls.extensions.contains(&0x0023), "Safari sends no session_ticket");
        // Safari really advertises rsa_pss_rsae_sha384 twice.
        assert_eq!(p.tls.signature_algorithms.iter().filter(|&&s| s == 0x0805).count(), 2);
        let h = p.headers.unwrap();
        assert_eq!(h.navigate[0].0, "sec-fetch-dest");
        assert!(h.navigate.iter().all(|(n, _)| !n.starts_with("sec-ch-")));
    }

    #[test]
    fn builtin_profiles_load_and_validate() {
        for name in builtin_profile_names() {
            let p = builtin_profile(name).unwrap();
            assert_eq!(p.validate(), Vec::<String>::new(), "{name}");
        }
    }

    #[test]
    fn chrome_baseline_has_chrome_ja4() {
        let p = builtin_profile("chrome-baseline").unwrap();
        assert_eq!(p.ja4().fingerprint(), "t13d1516h2_8daaf6152771_d8a2da3f94cd");
        assert_eq!(
            p.akamai_h2().unwrap(),
            "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
        );
    }

    /// Captured from the real Chrome 159 (same JA4 across 8 connections).
    #[test]
    fn chrome_159_matches_real_browser() {
        let p = builtin_profile("chrome-159-windows").unwrap();
        assert!(p.meta.verified);
        assert_eq!(p.ja4().fingerprint(), "t13d1517h2_8daaf6152771_cb7bf5808d99");
        let trust_anchors = from_hex(&p.tls.extension_data["ca34"]).unwrap();
        assert_eq!(trust_anchors.len(), 186);

        assert_eq!(
            p.akamai_h2().unwrap(),
            "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
        );
        let headers = p.headers.as_ref().unwrap();
        let get = |list: &[(String, String)], name: &str| {
            list.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()).unwrap()
        };
        assert!(get(&headers.navigate, "accept").contains("image/jxl"));
        assert!(get(&headers.navigate, "sec-ch-ua").contains(r#""Google Chrome";v="159""#));
        // Chrome sends a different header order for fetch() than for a page load.
        assert_eq!(headers.navigate[0].0, "sec-ch-ua");
        assert_eq!(headers.fetch[0].0, "sec-ch-ua-platform");
        // Measured with headless Chrome 159.0.8154.112 (same JA4, HTTP/2 and order).
        let ct = headers.fetch_order.iter().position(|n| n == "content-type").unwrap();
        assert_eq!(headers.fetch_order[ct - 1], "sec-ch-ua");
    }

    #[test]
    fn toml_round_trip() {
        for name in builtin_profile_names() {
            let p = builtin_profile(name).unwrap();
            let again = Profile::from_toml(&p.to_toml()).unwrap();
            assert_eq!(p, again, "{name}");
        }
    }

    #[test]
    fn akamai_with_priority_frames() {
        let mut p = builtin_profile("chrome-baseline").unwrap();
        let h2 = p.http2.as_mut().unwrap();
        h2.priority_frames = vec![
            PriorityFrame { stream_id: 3, weight: 201, depends_on: 0, exclusive: false },
            PriorityFrame { stream_id: 5, weight: 101, depends_on: 0, exclusive: false },
        ];
        assert!(p.akamai_h2().unwrap().contains("|3:0:0:201,5:0:0:101|"));
        assert_eq!(Profile::from_toml(&p.to_toml()).unwrap(), p);
    }

    #[test]
    fn validate_catches_mismatch() {
        let mut p = builtin_profile("chrome-baseline").unwrap();
        p.tls.alpn.clear();
        assert!(p.validate().iter().any(|i| i.contains("alpn")));
    }
}
