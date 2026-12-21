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
    #[serde(default)]
    pub websocket: Option<WebSocketProfile>,
    #[serde(default)]
    pub quic: Option<QuicProfile>,
}

/// How the browser speaks QUIC and HTTP/3 (measured with `ja4ke-capture --quic`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuicProfile {
    /// QUIC version of the first Initial (1: RFC 9000).
    #[serde(default = "quic_v1")]
    pub version: u32,
    /// Length of the client's first Destination Connection ID (Chrome: 8).
    pub dcid_len: u8,
    /// The first Destination Connection ID is 8 to 20 bytes long, mostly 8,
    /// as Firefox (neqo) picks it: `max(8, 5 + (b & b >> 4))` for a random
    /// byte b. `dcid_len` is then the shortest.
    #[serde(default)]
    pub random_dcid_len: bool,
    /// Length of the client's Source Connection ID (Chrome: 0).
    #[serde(default)]
    pub scid_len: u8,
    /// UDP payload size of the Initial datagrams over IPv4; over IPv6 it is
    /// 20 bytes less, the size of the larger IP header (Chrome: 1250, 1230).
    pub initial_size: u16,
    /// The ClientHello is cut into CRYPTO frames of random size, in random
    /// order, with PING and PADDING between them (Chrome).
    #[serde(default)]
    pub chaos_protection: bool,
    /// The ClientHello is split in the middle of the server name: the part
    /// after the split goes first, then the part before it (Firefox's "SNI
    /// slicing").
    #[serde(default)]
    pub sni_slicing: bool,
    /// Initial datagrams are padded with zero bytes after the packets
    /// (Firefox) rather than with PADDING frames inside them (Chrome).
    #[serde(default)]
    pub zero_padding: bool,
    /// `version_information` keeps its versions in the captured order, with
    /// a fresh GREASE version in place of the captured one (Firefox). By
    /// default the chosen version and a GREASE version come in random order
    /// (Chrome).
    #[serde(default)]
    pub fixed_version_order: bool,
    /// The transport parameters come in a new random order every connection.
    #[serde(default)]
    pub permute_transport_parameters: bool,
    /// Once a server's round-trip time is known (from an earlier QUIC
    /// connection), later connections send it as `google_initial_rtt`
    /// (0x3127, microseconds), as Chrome does.
    #[serde(default)]
    pub google_initial_rtt: bool,
    /// The transport parameters, in order when not permuted.
    pub transport_parameters: Vec<TransportParameter>,
    /// The ClientHello sent inside QUIC; it differs from the TCP one.
    pub tls: TlsProfile,
    #[serde(default)]
    pub http3: Http3Profile,
}

fn quic_v1() -> u32 {
    1
}

/// One QUIC transport parameter. GREASE (an id 31 * N + 27 with no value)
/// gets a random id, length and value on each connection (a reserved id with
/// a value is sent as it is: Firefox's `min_ack_delay`, 0xff02de1a, has that
/// form); `initial_source_connection_id`
/// (0x0f) and `version_information` (0x11) are made per connection too.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportParameter {
    pub id: u64,
    /// An integer value (encoded as a varint).
    #[serde(default)]
    pub int: Option<u64>,
    /// Raw bytes as hex, for anything else.
    #[serde(default)]
    pub hex: Option<String>,
}

impl TransportParameter {
    /// A random GREASE parameter on each connection.
    pub fn is_grease(&self) -> bool {
        crate::quic::is_reserved(self.id) && self.int.is_none() && self.hex.is_none()
    }

    pub fn describe(&self) -> String {
        let name = crate::quic::transport_parameter_name(self.id);
        if self.is_grease() {
            return "GREASE".into();
        }
        match (self.int, &self.hex) {
            (Some(v), _) => format!("{name}={v}"),
            _ if matches!(self.id, 0x0f | 0x11) => name.to_string(),
            (None, Some(h)) => format!("{name}=0x{h}"),
            (None, None) => name.to_string(),
        }
    }
}

/// The browser's HTTP/3 layer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Http3Profile {
    /// SETTINGS in order; a reserved id (0x1f * N + 0x21) stands for a
    /// random GREASE setting.
    #[serde(default)]
    pub settings: Vec<(u64, u64)>,
    /// A GREASE frame on the control stream after SETTINGS (Chrome).
    #[serde(default)]
    pub grease_frame: bool,
    /// Bits of the random N in a GREASE frame's type 0x1f * N + 0x21
    /// (Chrome: 32; Firefox: 57).
    #[serde(default = "grease_n_bits")]
    pub grease_frame_n_bits: u8,
    /// A GREASE frame carries 0 to this many random bytes (Chrome: 3;
    /// Firefox: 7).
    #[serde(default = "grease_max_len")]
    pub grease_frame_max_len: u8,
    /// A PRIORITY_UPDATE frame on the control stream for every request,
    /// carrying its `priority` header (Chrome).
    #[serde(default)]
    pub priority_update: bool,
    /// The PRIORITY_UPDATE value without spaces (`u=0,i`), as Firefox
    /// writes it; Chrome copies the header (`u=0, i`).
    #[serde(default)]
    pub compact_priority_update: bool,
    /// An `alt-used` header naming the server, sent when HTTP/3 came from an
    /// `Alt-Svc` announcement (Firefox).
    #[serde(default)]
    pub alt_used: bool,
    /// Headers of the profile not sent over HTTP/3 (Firefox: `te`).
    #[serde(default)]
    pub drop_headers: Vec<String>,
    #[serde(default)]
    pub pseudo_header_order: Vec<String>,
}

fn grease_n_bits() -> u8 {
    32
}

fn grease_max_len() -> u8 {
    3
}

impl Default for Http3Profile {
    fn default() -> Self {
        Self {
            settings: Vec::new(),
            grease_frame: false,
            grease_frame_n_bits: grease_n_bits(),
            grease_frame_max_len: grease_max_len(),
            priority_update: false,
            compact_priority_update: false,
            alt_used: false,
            drop_headers: Vec::new(),
            pseudo_header_order: Vec::new(),
        }
    }
}

/// How the browser opens a WebSocket (measured with `ja4ke-capture`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSocketProfile {
    /// ALPN offered on the WebSocket's own TLS connection (Chrome: only
    /// `http/1.1`). Empty: the page's ALPN.
    #[serde(default)]
    pub alpn: Vec<String>,
    /// Extensions the page's hello has and the WebSocket connection's lacks
    /// (Chrome: ALPS; Firefox: compress_certificate). Resumption changes are
    /// in `[tls.resumption]` and not repeated here.
    #[serde(default)]
    pub drop_extensions: Vec<u16>,
    /// Whether the connection offers 0-RTT when resuming (Firefox: no).
    #[serde(default)]
    pub early_data: bool,
    /// The upgrade request's headers in order, names in the browser's case.
    /// Values in braces are filled per request: `{host}`, `{origin}`,
    /// `{cookie}` (left out when there are none), `{key}`, `{user-agent}`,
    /// `{accept-language}`, `{sec-fetch-site}`, `{protocols}` (left out when
    /// no subprotocol is asked for).
    pub headers: Vec<(String, String)>,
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
    /// When shuffling, these stay last, in this order (Firefox inside QUIC:
    /// `quic_transport_parameters` then `encrypted_client_hello`).
    #[serde(default)]
    pub permute_keep_last: Vec<u16>,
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
    /// How the browser's hello changes when it resumes a session, as measured
    /// by `ja4ke-capture`. `None`: not measured; resumption then only adds
    /// pre_shared_key, as Chrome does.
    #[serde(default)]
    pub resumption: Option<Resumption>,
    /// Payloads of extensions that have no field above (e.g. 0xca34 in Chrome 159),
    /// as hex keyed by extension id (`"ca34"`), so they can be sent byte for byte.
    #[serde(default)]
    pub extension_data: BTreeMap<String, String>,
}

/// Differences of a resumed-session ClientHello from a fresh one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Resumption {
    /// Offers 0-RTT (`early_data`) when the server's ticket allows it (Firefox).
    #[serde(default)]
    pub early_data: bool,
    /// Leaves out `session_ticket` when resuming (Firefox).
    #[serde(default)]
    pub drops_session_ticket: bool,
    /// Extension order of the resumed hello (GREASE as 0x0a0a), when it is
    /// fixed. Used to put `early_data` where the browser puts it.
    #[serde(default)]
    pub extensions: Vec<u16>,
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
    ("brave-159-windows", include_str!("../profiles/brave-159-windows.toml")),
    ("chrome-157-android", include_str!("../profiles/chrome-157-android.toml")),
    ("chrome-159-android", include_str!("../profiles/chrome-159-android.toml")),
    ("chrome-159-linux", include_str!("../profiles/chrome-159-linux.toml")),
    ("chrome-159-macos", include_str!("../profiles/chrome-159-macos.toml")),
    ("chrome-159-windows", include_str!("../profiles/chrome-159-windows.toml")),
    ("chrome-160-ios", include_str!("../profiles/chrome-160-ios.toml")),
    ("chrome-baseline", include_str!("../profiles/chrome-baseline.toml")),
    ("edge-159-windows", include_str!("../profiles/edge-159-windows.toml")),
    ("firefox-162-android", include_str!("../profiles/firefox-162-android.toml")),
    ("firefox-162-linux", include_str!("../profiles/firefox-162-linux.toml")),
    ("firefox-162-macos", include_str!("../profiles/firefox-162-macos.toml")),
    ("firefox-162-windows", include_str!("../profiles/firefox-162-windows.toml")),
    ("opera-142-windows", include_str!("../profiles/opera-142-windows.toml")),
    ("operagx-142-windows", include_str!("../profiles/operagx-142-windows.toml")),
    ("safari-26-ios", include_str!("../profiles/safari-26-ios.toml")),
    ("safari-26-ipados", include_str!("../profiles/safari-26-ipados.toml")),
    ("safari-26-macos", include_str!("../profiles/safari-26-macos.toml")),
    ("safari-27-ios", include_str!("../profiles/safari-27-ios.toml")),
    ("safari-27-macos", include_str!("../profiles/safari-27-macos.toml")),
    ("samsung-31-android", include_str!("../profiles/samsung-31-android.toml")),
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
    /// How `newer` differs from this profile, one line per difference, for
    /// spotting a browser update (drift). GREASE values are ignored, and so is
    /// the extension order when the browser shuffles it. Empty: same
    /// fingerprint. Names, notes and the `verified` flag are not compared.
    pub fn diff(&self, newer: &Profile) -> Vec<String> {
        let mut out = Vec::new();
        push_diff(&mut out, "browser", format!("{} {}", self.meta.browser, self.meta.version), format!("{} {}", newer.meta.browser, newer.meta.version));
        push_diff(&mut out, "user_agent", format!("{:?}", self.meta.user_agent), format!("{:?}", newer.meta.user_agent));
        diff_tls("tls", &self.tls, &newer.tls, &mut out);
        match (&self.quic, &newer.quic) {
            (Some(x), Some(y)) => {
                diff_tls("quic.tls", &x.tls, &y.tls, &mut out);
                let summary = |q: &QuicProfile| {
                    let mut params: Vec<String> = q.transport_parameters.iter().map(TransportParameter::describe).collect();
                    if q.permute_transport_parameters {
                        params.sort();
                    }
                    format!(
                        "{:?}",
                        (
                            (q.version, q.dcid_len, q.random_dcid_len, q.scid_len, q.initial_size),
                            (q.chaos_protection, q.sni_slicing, q.zero_padding, q.fixed_version_order),
                            (q.permute_transport_parameters, q.google_initial_rtt),
                            params,
                        )
                    )
                };
                push_diff(&mut out, "quic", summary(x), summary(y));
                push_diff(&mut out, "quic.http3", format!("{:?}", x.http3), format!("{:?}", y.http3));
            }
            (x, y) => push_diff(&mut out, "quic", format!("{}", x.is_some()), format!("{}", y.is_some())),
        }
        let mut cmp = |what: &str, a: String, b: String| push_diff(&mut out, what, a, b);
        match (&self.http2, &newer.http2) {
            (Some(x), Some(y)) => {
                cmp("http2.settings", format!("{:?}", x.settings), format!("{:?}", y.settings));
                cmp("http2.window_update", x.window_update.to_string(), y.window_update.to_string());
                cmp("http2.pseudo_header_order", format!("{:?}", x.pseudo_header_order), format!("{:?}", y.pseudo_header_order));
                cmp("http2.headers_priority", format!("{:?}", x.headers_priority), format!("{:?}", y.headers_priority));
                cmp("http2.priority_frames", format!("{:?}", x.priority_frames), format!("{:?}", y.priority_frames));
            }
            (x, y) => cmp("http2", format!("{}", x.is_some()), format!("{}", y.is_some())),
        }
        if let (Some(x), Some(y)) = (&self.headers, &newer.headers) {
            for (what, l, r) in [("navigate", &x.navigate, &y.navigate), ("fetch", &x.fetch, &y.fetch)] {
                let names = |v: &Vec<(String, String)>| v.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
                cmp(&format!("headers.{what} order"), format!("{:?}", names(l)), format!("{:?}", names(r)));
                // Brave picks the accept-language q values at random.
                let normal = |n: &str, v: &str| {
                    if n == "accept-language" && self.meta.browser == "brave" {
                        v.split(',').map(|p| p.split(';').next().unwrap_or("")).collect::<Vec<_>>().join(",")
                    } else {
                        v.to_string()
                    }
                };
                for (n, v) in r {
                    if let Some((_, old)) = l.iter().find(|(m, _)| m == n) {
                        cmp(&format!("headers.{what}.{n}"), format!("{:?}", normal(n, old)), format!("{:?}", normal(n, v)));
                    }
                }
            }
            cmp("headers.navigate_order", format!("{:?}", x.navigate_order), format!("{:?}", y.navigate_order));
            cmp("headers.fetch_order", format!("{:?}", x.fetch_order), format!("{:?}", y.fetch_order));
        }
        if let (Some(x), Some(y)) = (&self.websocket, &newer.websocket) {
            cmp("websocket", format!("{x:?}"), format!("{y:?}"));
        }
        out
    }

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
            permute_keep_last: Vec::new(),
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
            resumption: None,
            extension_data: hello
                .extensions
                .iter()
                .filter(|e| needs_raw_data(e.id))
                .map(|e| (format!("{:04x}", e.id), to_hex(&e.data)))
                .collect(),
        };
        Self { meta, tls, http2: None, headers: None, websocket: None, quic: None }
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

        write_tls(&mut out, "tls", &self.tls);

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
        if let Some(ws) = &self.websocket {
            out.push_str("\n[websocket]\n");
            kv_strs(&mut out, "alpn", &ws.alpn);
            kv_hex16(&mut out, "drop_extensions", &ws.drop_extensions);
            let _ = writeln!(out, "early_data = {}", ws.early_data);
            kv_pairs(&mut out, "headers", &ws.headers);
        }
        if let Some(q) = &self.quic {
            out.push_str("\n[quic]\n");
            let _ = writeln!(out, "version = {}", q.version);
            let _ = writeln!(out, "dcid_len = {}", q.dcid_len);
            if q.random_dcid_len {
                let _ = writeln!(out, "random_dcid_len = true");
            }
            let _ = writeln!(out, "scid_len = {}", q.scid_len);
            let _ = writeln!(out, "initial_size = {}", q.initial_size);
            let _ = writeln!(out, "chaos_protection = {}", q.chaos_protection);
            if q.sni_slicing {
                let _ = writeln!(out, "sni_slicing = true");
            }
            if q.zero_padding {
                let _ = writeln!(out, "zero_padding = true");
            }
            if q.fixed_version_order {
                let _ = writeln!(out, "fixed_version_order = true");
            }
            let _ = writeln!(out, "permute_transport_parameters = {}", q.permute_transport_parameters);
            let _ = writeln!(out, "google_initial_rtt = {}", q.google_initial_rtt);
            out.push_str("transport_parameters = [\n");
            for p in &q.transport_parameters {
                let value = match (p.int, &p.hex) {
                    (Some(v), _) => format!(", int = {v}"),
                    (None, Some(h)) => format!(", hex = {}", quote(h)),
                    (None, None) => String::new(),
                };
                let _ = writeln!(out, "    {{ id = 0x{:04x}{value} }}, # {}", p.id, crate::quic::transport_parameter_name(p.id));
            }
            out.push_str("]\n");
            write_tls(&mut out, "quic.tls", &q.tls);
            let h = &q.http3;
            out.push_str("\n[quic.http3]\n");
            let settings: Vec<String> = h.settings.iter().map(|(id, v)| format!("[0x{id:x}, {v}]")).collect();
            let _ = writeln!(out, "settings = [{}]", settings.join(", "));
            let _ = writeln!(out, "grease_frame = {}", h.grease_frame);
            let d = Http3Profile::default();
            if h.grease_frame_n_bits != d.grease_frame_n_bits || h.grease_frame_max_len != d.grease_frame_max_len {
                let _ = writeln!(out, "grease_frame_n_bits = {}", h.grease_frame_n_bits);
                let _ = writeln!(out, "grease_frame_max_len = {}", h.grease_frame_max_len);
            }
            let _ = writeln!(out, "priority_update = {}", h.priority_update);
            if h.compact_priority_update {
                let _ = writeln!(out, "compact_priority_update = true");
            }
            if h.alt_used {
                let _ = writeln!(out, "alt_used = true");
            }
            if !h.drop_headers.is_empty() {
                kv_strs(&mut out, "drop_headers", &h.drop_headers);
            }
            kv_strs(&mut out, "pseudo_header_order", &h.pseudo_header_order);
        }
        out
    }
}

/// Appends "what: old -> new" when the two differ.
fn push_diff(out: &mut Vec<String>, what: &str, a: String, b: String) {
    if a != b {
        out.push(format!("{what}: {a} -> {b}"));
    }
}

fn hex_list_stripped(v: &[u16]) -> String {
    let v: Vec<String> = crate::grease::strip(v).iter().map(|x| format!("{x:04x}")).collect();
    format!("[{}]", v.join(" "))
}

/// Differences between two TLS profiles, prefixed with `p` ("tls", "quic.tls").
fn diff_tls(p: &str, a: &TlsProfile, b: &TlsProfile, out: &mut Vec<String>) {
    let mut cmp = |what: &str, x: String, y: String| push_diff(out, what, x, y);
    let hex = hex_list_stripped;
    cmp(&format!("{p}.cipher_suites"), hex(&a.cipher_suites), hex(&b.cipher_suites));
    cmp(&format!("{p}.permute_extensions"), a.permute_extensions.to_string(), b.permute_extensions.to_string());
    cmp(&format!("{p}.permute_keep_last"), format!("{:04x?}", a.permute_keep_last), format!("{:04x?}", b.permute_keep_last));
    if a.permute_extensions && b.permute_extensions {
        let sorted = |v: &[u16]| {
            let mut v = crate::grease::strip(v);
            v.sort_unstable();
            v
        };
        cmp(&format!("{p}.extensions (sorted)"), hex(&sorted(&a.extensions)), hex(&sorted(&b.extensions)));
    } else {
        cmp(&format!("{p}.extensions"), hex(&a.extensions), hex(&b.extensions));
    }
    cmp(&format!("{p}.supported_groups"), hex(&a.supported_groups), hex(&b.supported_groups));
    cmp(&format!("{p}.key_share_groups"), hex(&a.key_share_groups), hex(&b.key_share_groups));
    cmp(&format!("{p}.signature_algorithms"), hex(&a.signature_algorithms), hex(&b.signature_algorithms));
    cmp(&format!("{p}.supported_versions"), hex(&a.supported_versions), hex(&b.supported_versions));
    cmp(&format!("{p}.alpn"), format!("{:?}", a.alpn), format!("{:?}", b.alpn));
    cmp(&format!("{p}.alps_protocols"), format!("{:?}", a.alps_protocols), format!("{:?}", b.alps_protocols));
    cmp(&format!("{p}.ec_point_formats"), format!("{:?}", a.ec_point_formats), format!("{:?}", b.ec_point_formats));
    cmp(&format!("{p}.psk_key_exchange_modes"), format!("{:?}", a.psk_key_exchange_modes), format!("{:?}", b.psk_key_exchange_modes));
    cmp(&format!("{p}.cert_compression_algorithms"), hex(&a.cert_compression_algorithms), hex(&b.cert_compression_algorithms));
    cmp(&format!("{p}.delegated_credentials"), hex(&a.delegated_credentials), hex(&b.delegated_credentials));
    cmp(&format!("{p}.record_size_limit"), format!("{:?}", a.record_size_limit), format!("{:?}", b.record_size_limit));
    let shuffled = a.permute_extensions && b.permute_extensions;
    let res = |r: &Option<Resumption>| {
        r.as_ref().map(|r| {
            let order = if shuffled { String::new() } else { hex(&r.extensions) };
            (r.early_data, r.drops_session_ticket, order)
        })
    };
    cmp(&format!("{p}.resumption"), format!("{:?}", res(&a.resumption)), format!("{:?}", res(&b.resumption)));
    for (k, v) in &b.extension_data {
        cmp(&format!("{p}.extension_data.{k}"), format!("{:?}", a.extension_data.get(k)), format!("{:?}", Some(v)));
    }
    for k in a.extension_data.keys().filter(|k| !b.extension_data.contains_key(*k)) {
        cmp(&format!("{p}.extension_data.{k}"), "present".into(), "gone".into());
    }
}

fn write_tls(out: &mut String, section: &str, t: &TlsProfile) {
    let _ = writeln!(out, "\n[{section}]");
    kv_hex16(out, "cipher_suites", &t.cipher_suites);
    kv_hex16(out, "extensions", &t.extensions);
    let _ = writeln!(out, "permute_extensions = {}", t.permute_extensions);
    if !t.permute_keep_last.is_empty() {
        kv_hex16(out, "permute_keep_last", &t.permute_keep_last);
    }
    kv_hex16(out, "supported_groups", &t.supported_groups);
    kv_hex16(out, "key_share_groups", &t.key_share_groups);
    kv_hex16(out, "signature_algorithms", &t.signature_algorithms);
    kv_hex16(out, "supported_versions", &t.supported_versions);
    kv_strs(out, "alpn", &t.alpn);
    kv_strs(out, "alps_protocols", &t.alps_protocols);
    kv_hex8(out, "ec_point_formats", &t.ec_point_formats);
    kv_hex8(out, "psk_key_exchange_modes", &t.psk_key_exchange_modes);
    kv_hex16(out, "cert_compression_algorithms", &t.cert_compression_algorithms);
    kv_hex16(out, "delegated_credentials", &t.delegated_credentials);
    if let Some(limit) = t.record_size_limit {
        let _ = writeln!(out, "record_size_limit = {limit}");
    }
    if let Some(r) = &t.resumption {
        let _ = writeln!(out, "\n[{section}.resumption]");
        let _ = writeln!(out, "early_data = {}", r.early_data);
        let _ = writeln!(out, "drops_session_ticket = {}", r.drops_session_ticket);
        kv_hex16(out, "extensions", &r.extensions);
    }
    if !t.extension_data.is_empty() {
        let _ = writeln!(out, "\n[{section}.extension_data]");
        for (id, data) in &t.extension_data {
            let _ = writeln!(out, "{} = {}", quote(id), quote(data));
        }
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
    fn diff_ignores_shuffle_and_grease_but_sees_changes() {
        let a = builtin_profile("chrome-159-windows").unwrap();
        let mut b = a.clone();
        b.tls.extensions.reverse();
        b.meta.notes = Some("other".into());
        assert!(a.diff(&b).is_empty(), "{:?}", a.diff(&b));
        b.tls.cipher_suites.retain(|c| *c != 0x0035);
        b.meta.version = "160".into();
        let d = a.diff(&b);
        assert_eq!(d.len(), 2, "{d:?}");
        assert!(d[0].starts_with("browser: chrome 159 -> chrome 160"));
        assert!(d[1].starts_with("tls.cipher_suites"));
        let edge = builtin_profile("edge-159-windows").unwrap();
        assert!(a.diff(&edge).iter().any(|l| l.starts_with("tls.extensions (sorted)")));
    }

    #[test]
    fn validate_catches_mismatch() {
        let mut p = builtin_profile("chrome-baseline").unwrap();
        p.tls.alpn.clear();
        assert!(p.validate().iter().any(|i| i.contains("alpn")));
    }
}
