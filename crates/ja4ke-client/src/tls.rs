//! Builds BoringSSL connections whose ClientHello matches a profile.
//!
//! Every value in the profile's `[tls]` section is mapped to a BoringSSL setting.
//! Anything that cannot be reproduced exactly is an [`TlsError::Unsupported`]
//! error rather than a silently different fingerprint.

use std::collections::{HashMap, VecDeque};
use std::ffi::CStr;
use std::io::{self, Read, Write};
use std::os::raw::c_int;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use btls::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ConnectConfiguration, ExtensionType,
    KeyShare, NameType, SslConnector, SslFiletype, SslMethod, SslOptions, SslSession,
    Ssl, SslSessionCacheMode, SslStream, SslVerifyMode, SslVersion,
};
use btls::x509::store::X509StoreBuilder;
use btls::x509::X509;
use foreign_types::ForeignTypeRef;
use ja4ke_core::clienthello::ext;
use ja4ke_core::profile::from_hex;
use ja4ke_core::{grease, Profile, Resumption};

/// The ex_data slot holding the host a connection's sessions are saved under.
fn session_host_index() -> btls::ex_data::Index<Ssl, String> {
    static INDEX: std::sync::OnceLock<btls::ex_data::Index<Ssl, String>> = std::sync::OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().expect("an SSL ex_data index"))
}

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("the profile uses {0}, which ja4ke cannot send yet")]
    Unsupported(String),
    #[error("BoringSSL: {0}")]
    Ssl(#[from] btls::error::ErrorStack),
    #[error("TLS handshake failed: {0}")]
    Handshake(String),
}

extern "C" {
    // Added by vendor/btls-sys/patches/ja4ke.patch.
    fn SSL_set_ja4ke_advertised_sigalgs(
        ssl: *mut btls_sys::SSL,
        sigalgs: *const u16,
        num_sigalgs: usize,
    ) -> c_int;
    fn SSL_set_ja4ke_extension_order(ssl: *mut btls_sys::SSL, ids: *const u16, num: usize) -> c_int;
    fn SSL_set_ja4ke_tls12_extensions_in_tls13(ssl: *mut btls_sys::SSL, enabled: c_int);
}

/// ML-DSA-44/65/87: advertised like Chrome does, but BoringSSL cannot verify them,
/// so they are left out of the algorithms actually accepted.
const ML_DSA: [u16; 3] = [0x0904, 0x0905, 0x0906];

const TLS13_CIPHERS_AES_FIRST: [u16; 3] = [0x1301, 0x1302, 0x1303];
const TLS13_CIPHERS_CHACHA_FIRST: [u16; 3] = [0x1303, 0x1301, 0x1302];

/// Extensions this layer knows how to produce.
const SUPPORTED_EXTENSIONS: &[u16] = &[
    ext::SERVER_NAME,
    0x0005, // status_request
    ext::SUPPORTED_GROUPS,
    ext::EC_POINT_FORMATS,
    ext::SIGNATURE_ALGORITHMS,
    ext::ALPN,
    0x0012, // signed_certificate_timestamp
    0x0017, // extended_master_secret
    ext::COMPRESS_CERTIFICATE,
    ext::RECORD_SIZE_LIMIT,
    ext::DELEGATED_CREDENTIALS,
    0x0023, // session_ticket
    ext::SUPPORTED_VERSIONS,
    ext::PSK_KEY_EXCHANGE_MODES,
    ext::KEY_SHARE,
    ext::ALPS_OLD,
    ext::ALPS,
    0xca34, // trust_anchors
    0xfe0d, // encrypted_client_hello (GREASE)
    0x0039, // quic_transport_parameters (QUIC connections only)
    0xff01, // renegotiation_info
];

fn group_name(id: u16) -> Option<&'static str> {
    Some(match id {
        0x11ec => "X25519MLKEM768",
        0x001d => "X25519",
        0x0017 => "P-256",
        0x0018 => "P-384",
        0x0019 => "P-521",
        0x6399 => "X25519Kyber768Draft00",
        _ => return None,
    })
}

fn key_share(id: u16) -> Option<KeyShare> {
    Some(match id {
        0x11ec => KeyShare::X25519_MLKEM768,
        0x001d => KeyShare::X25519,
        0x0017 => KeyShare::P256,
        0x0018 => KeyShare::P384,
        0x0019 => KeyShare::P521,
        0x6399 => KeyShare::X25519_KYBER768_DRAFT00,
        _ => return None,
    })
}

fn cipher_name(id: u16) -> Option<String> {
    // SAFETY: both functions return pointers into BoringSSL's static cipher table.
    unsafe {
        let cipher = btls_sys::SSL_get_cipher_by_value(id);
        if cipher.is_null() {
            return None;
        }
        let name = btls_sys::SSL_CIPHER_get_name(cipher);
        (!name.is_null()).then(|| CStr::from_ptr(name).to_string_lossy().into_owned())
    }
}

/// BoringSSL's name for a signature algorithm, e.g. `ecdsa_secp256r1_sha256`.
fn sigalg_name(id: u16) -> Option<String> {
    // SAFETY: returns a pointer to a static string or null.
    unsafe {
        let name = btls_sys::SSL_get_signature_algorithm_name(id, 1);
        (!name.is_null()).then(|| CStr::from_ptr(name).to_string_lossy().into_owned())
    }
}

fn tls_version(v: u16) -> Option<SslVersion> {
    Some(match v {
        0x0301 => SslVersion::TLS1,
        0x0302 => SslVersion::TLS1_1,
        0x0303 => SslVersion::TLS1_2,
        0x0304 => SslVersion::TLS1_3,
        _ => return None,
    })
}

/// Brotli certificate decompression (RFC 8879), as Chrome advertises.
struct Brotli;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut reader = brotli_decompressor::Decompressor::new(input, 4096);
        io::copy(&mut reader, output)?;
        Ok(())
    }
}

/// zlib certificate decompression (RFC 8879), as Firefox advertises.
struct Zlib;

impl CertificateCompressor for Zlib {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        io::copy(&mut flate2::read::ZlibDecoder::new(input), output)?;
        Ok(())
    }
}

/// zstd certificate decompression (RFC 8879), as Firefox advertises.
struct Zstd;

impl CertificateCompressor for Zstd {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZSTD;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        zstd::stream::copy_decode(input, output)
    }
}

/// Settings BoringSSL only takes per connection.
#[derive(Debug, Clone)]
struct PerConnection {
    key_shares: Vec<KeyShare>,
    alps: Option<(bool, Vec<String>)>,
    ech_grease: bool,
    advertised_sigalgs: Vec<u16>,
    trust_anchors: Option<Vec<u8>>,
    resumption: Resumption,
    /// Shuffled per connection with a fixed tail (`permute_keep_last`):
    /// (extensions to shuffle, the tail).
    shuffle_keep_last: Option<(Vec<u16>, Vec<u16>)>,
    /// extended_master_secret / renegotiation_info in a TLS 1.3-only hello.
    tls12_extensions_in_tls13: bool,
}

/// A random order of `ids` (Fisher-Yates over BoringSSL's RNG).
fn shuffled(ids: &[u16]) -> Vec<u16> {
    let mut v = ids.to_vec();
    let mut r = [0u8; 4];
    for i in (1..v.len()).rev() {
        btls::rand::rand_bytes(&mut r).expect("random bytes");
        v.swap(i, u32::from_le_bytes(r) as usize % (i + 1));
    }
    v
}

/// The fixed extension order to give BoringSSL: the fresh hello's, plus any
/// extension that only appears when resuming (`early_data`), placed where the
/// resumed hello has it. Those are only sent when resuming, so fresh hellos
/// are unchanged. `pre_shared_key` is always last and needs no slot.
fn extension_order(t: &ja4ke_core::profile::TlsProfile) -> Vec<u16> {
    let mut order: Vec<u16> = grease::strip(&t.extensions);
    let resumed: Vec<u16> = t
        .resumption
        .as_ref()
        .map(|r| grease::strip(&r.extensions))
        .unwrap_or_default();
    for (i, id) in resumed.iter().enumerate() {
        if *id == 0x0029 || order.contains(id) {
            continue;
        }
        let at = resumed[..i]
            .iter()
            .rev()
            .find_map(|prev| order.iter().position(|o| o == prev))
            .map_or(0, |p| p + 1);
        order.insert(at, *id);
    }
    order
}

/// Mozilla's root certificates, parsed once per process (about 6 ms) and
/// shared, read-only, by every session.
fn mozilla_roots() -> Result<btls::x509::store::X509Store, TlsError> {
    static ROOTS: std::sync::OnceLock<btls::x509::store::X509Store> = std::sync::OnceLock::new();
    if let Some(store) = ROOTS.get() {
        return Ok(store.clone());
    }
    let mut store = X509StoreBuilder::new()?;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = X509::from_der(der.as_ref()) {
            store.add_cert(&cert)?;
        }
    }
    Ok(ROOTS.get_or_init(|| store.build()).clone())
}

/// Most intermediate certificates kept by [`learn_intermediates`].
const MAX_INTERMEDIATES: usize = 1000;

/// Intermediate CA certificates seen in verified chains, by DER.
fn intermediates() -> &'static Mutex<Vec<(Vec<u8>, X509)>> {
    static LEARNED: std::sync::OnceLock<Mutex<Vec<(Vec<u8>, X509)>>> = std::sync::OnceLock::new();
    LEARNED.get_or_init(Mutex::default)
}

/// Keeps the intermediate CA certificates of a verified chain, so later
/// chains that leave them out still verify. Chrome does the same, and needs
/// it: with TLS Trust Anchor IDs (0xca34) some servers (Google over QUIC)
/// send only the leaf certificate. They only help build a chain (see
/// [`verify_with_intermediates`]); it must still end at a Mozilla root.
pub(crate) fn learn_intermediates(ssl: &btls::ssl::SslRef) {
    if ssl.verify_result().is_err() {
        return;
    }
    let Some(chain) = ssl.peer_cert_chain() else { return };
    let mut learned = intermediates().lock().unwrap_or_else(|e| e.into_inner());
    for cert in chain.iter().skip(1) {
        if learned.len() >= MAX_INTERMEDIATES {
            return;
        }
        if cert.subject_name().to_der().ok() == cert.issuer_name().to_der().ok() {
            continue; // a root
        }
        let Ok(der) = cert.to_der() else { continue };
        if !learned.iter().any(|(d, _)| *d == der) {
            learned.push((der, cert.to_owned()));
        }
    }
}

/// Certificate verification with the learned intermediates added to the
/// server's own (untrusted) chain. Everything else is BoringSSL's usual
/// verification, hostname included.
unsafe extern "C" fn verify_with_intermediates(
    ctx: *mut btls_sys::X509_STORE_CTX,
    _arg: *mut std::os::raw::c_void,
) -> std::os::raw::c_int {
    let extra: Vec<X509> = intermediates()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(_, c)| c.clone())
        .collect();
    // SAFETY: BoringSSL passes a live, initialised X509_STORE_CTX. The new
    // stack borrows the certificates (the server's chain lives in the SSL,
    // `extra` in this frame) and is freed, without them, after the call.
    unsafe {
        if extra.is_empty() {
            return btls_sys::X509_verify_cert(ctx);
        }
        let peer = btls_sys::X509_STORE_CTX_get0_untrusted(ctx);
        let stack = btls_sys::OPENSSL_sk_new_null();
        if stack.is_null() {
            return btls_sys::X509_verify_cert(ctx);
        }
        if !peer.is_null() {
            for i in 0..btls_sys::OPENSSL_sk_num(peer.cast()) {
                btls_sys::OPENSSL_sk_push(stack, btls_sys::OPENSSL_sk_value(peer.cast(), i));
            }
        }
        for c in &extra {
            btls_sys::OPENSSL_sk_push(stack, c.as_ptr().cast());
        }
        btls_sys::X509_STORE_CTX_set_chain(ctx, stack.cast());
        let ok = btls_sys::X509_verify_cert(ctx);
        btls_sys::X509_STORE_CTX_set_chain(ctx, peer);
        btls_sys::OPENSSL_sk_free(stack);
        ok
    }
}

/// The profile as the browser uses it for a WebSocket connection. Without a
/// measured `[websocket]` section: Chrome's behaviour (HTTP/1.1 only, so no
/// ALPS).
pub fn websocket_profile(profile: &Profile) -> Profile {
    let mut p = profile.clone();
    let ws = p.websocket.clone().unwrap_or_default();
    let mut drop = ws.drop_extensions.clone();
    if p.websocket.is_none() {
        drop.extend([ext::ALPS, ext::ALPS_OLD]);
    }
    p.tls.alpn = if ws.alpn.is_empty() {
        vec!["http/1.1".into()]
    } else {
        ws.alpn.clone()
    };
    if !p.tls.alpn.iter().any(|a| a == "h2") {
        // ALPS only goes with h2.
        drop.extend([ext::ALPS, ext::ALPS_OLD]);
    }
    p.tls.extensions.retain(|e| !drop.contains(e));
    if drop.contains(&0x001b) {
        p.tls.cert_compression_algorithms.clear();
    }
    if drop.contains(&ext::ALPS) || drop.contains(&ext::ALPS_OLD) {
        p.tls.alps_protocols.clear();
    }
    if let Some(r) = p.tls.resumption.as_mut() {
        r.early_data = ws.early_data;
        r.extensions.retain(|e| !drop.contains(e) && (ws.early_data || *e != 0x002a));
    }
    p
}

/// A client certificate (PEM chain) and its private key (PEM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCert {
    pub cert_chain: PathBuf,
    pub private_key: PathBuf,
}

/// Connection settings that are not part of the fingerprint.
#[derive(Debug, Clone)]
pub struct TlsOptions {
    /// Check server certificates against Mozilla's root store.
    pub verify: bool,
    /// Resume earlier sessions with tickets, as browsers do on later connections.
    pub resume_sessions: bool,
    pub client_cert: Option<ClientCert>,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            verify: true,
            resume_sessions: true,
            client_cert: None,
        }
    }
}

/// Session tickets per server name. Browsers use a TLS 1.3 ticket once.
type SessionCache = Arc<Mutex<HashMap<String, VecDeque<SslSession>>>>;

/// Opens TLS connections that look like the profile's browser.
pub struct TlsConnector {
    connector: SslConnector,
    per_connection: PerConnection,
    verify: bool,
    sessions: Option<SessionCache>,
}

impl TlsConnector {
    /// `verify` checks server certificates against Mozilla's root store; turn it
    /// off only for local testing.
    pub fn new(profile: &Profile, verify: bool) -> Result<Self, TlsError> {
        Self::with_options(
            profile,
            &TlsOptions {
                verify,
                ..TlsOptions::default()
            },
        )
    }

    pub fn with_options(profile: &Profile, options: &TlsOptions) -> Result<Self, TlsError> {
        Self::build(profile, options, None)
    }

    /// The connector for the profile's WebSocket connections: the changes the
    /// browser makes for them (ALPN, dropped extensions, no 0-RTT), sharing
    /// this connector's saved sessions as the browser does.
    pub fn for_websocket(&self, profile: &Profile, options: &TlsOptions) -> Result<Self, TlsError> {
        Self::build(&websocket_profile(profile), options, self.sessions.clone())
    }

    fn build(
        profile: &Profile,
        options: &TlsOptions,
        shared_sessions: Option<SessionCache>,
    ) -> Result<Self, TlsError> {
        let verify = options.verify;
        let t = &profile.tls;
        let unsupported = |what: String| Err(TlsError::Unsupported(what));

        for &id in &t.extensions {
            if !grease::is_grease(id) && !SUPPORTED_EXTENSIONS.contains(&id) {
                return unsupported(format!("TLS extension {id:#06x}"));
            }
        }
        let has = |id: u16| t.extensions.contains(&id);
        let uses_grease = t
            .cipher_suites
            .iter()
            .chain(&t.extensions)
            .any(|&v| grease::is_grease(v));

        let mut b = SslConnector::builder(SslMethod::tls())?;

        // Versions.
        let versions = grease::strip(&t.supported_versions);
        let (min, max) = match (versions.iter().min(), versions.iter().max()) {
            (Some(&lo), Some(&hi)) => (lo, hi),
            _ => (0x0303, 0x0303),
        };
        b.set_min_proto_version(Some(
            tls_version(min)
                .ok_or_else(|| TlsError::Unsupported(format!("TLS version {min:#06x}")))?,
        ))?;
        b.set_max_proto_version(Some(
            tls_version(max)
                .ok_or_else(|| TlsError::Unsupported(format!("TLS version {max:#06x}")))?,
        ))?;

        // Cipher suites. BoringSSL normally orders the TLS 1.3 ones itself: the
        // AES hardware override picks one of its two orders (Chrome's). Any other
        // order (Firefox: AES-128, ChaCha20, AES-256) is kept as listed.
        let ciphers = grease::strip(&t.cipher_suites);
        let tls13: Vec<u16> = ciphers.iter().copied().filter(|c| c >> 8 == 0x13).collect();
        let preserve_tls13 = !tls13.is_empty()
            && tls13 != TLS13_CIPHERS_AES_FIRST
            && tls13 != TLS13_CIPHERS_CHACHA_FIRST;
        if tls13 == TLS13_CIPHERS_AES_FIRST {
            b.set_aes_hw_override(true);
        } else if tls13 == TLS13_CIPHERS_CHACHA_FIRST {
            b.set_aes_hw_override(false);
        } else if preserve_tls13 {
            // Must come before the cipher list is set.
            b.set_preserve_tls13_cipher_list(true);
        }
        let mut names = Vec::new();
        for &c in ciphers.iter().filter(|c| preserve_tls13 || *c >> 8 != 0x13) {
            names.push(
                cipher_name(c).ok_or_else(|| TlsError::Unsupported(format!("cipher {c:#06x}")))?,
            );
        }
        if preserve_tls13 && ciphers.iter().all(|c| c >> 8 == 0x13) {
            // TLS 1.3 only (inside QUIC): BoringSSL refuses a list without a
            // TLS 1.2 suite, which a TLS 1.3-only hello never shows anyway.
            names.push("ECDHE-ECDSA-AES128-GCM-SHA256".to_string());
        }
        if !names.is_empty() {
            b.set_strict_cipher_list(&names.join(":"))?;
        }

        // Groups and key shares.
        let mut groups = Vec::new();
        for &g in grease::strip(&t.supported_groups).iter() {
            groups.push(
                group_name(g).ok_or_else(|| TlsError::Unsupported(format!("group {g:#06x}")))?,
            );
        }
        if !groups.is_empty() {
            b.set_curves_list(&groups.join(":"))?;
        }
        let mut key_shares = Vec::new();
        for &g in grease::strip(&t.key_share_groups).iter() {
            key_shares.push(
                key_share(g).ok_or_else(|| TlsError::Unsupported(format!("key share {g:#06x}")))?,
            );
        }

        // Signature algorithms: accept what BoringSSL can verify, advertise the
        // browser's exact list (ML-DSA and GREASE included) via the ja4ke patch.
        let verifiable: Vec<u16> = grease::strip(&t.signature_algorithms)
            .into_iter()
            .filter(|s| !ML_DSA.contains(s))
            .collect();
        if !verifiable.is_empty() {
            // SAFETY: valid SSL_CTX and a u16 slice of the stated length.
            let ok = unsafe {
                btls_sys::SSL_CTX_set_verify_algorithm_prefs(
                    b.as_ptr(),
                    verifiable.as_ptr(),
                    verifiable.len(),
                )
            };
            if ok != 1 {
                return Err(btls::error::ErrorStack::get().into());
            }
        }

        b.set_grease_enabled(uses_grease);
        if t.permute_extensions {
            b.set_permute_extensions(true);
        } else {
            let order: Vec<ExtensionType> = extension_order(t)
                .into_iter()
                .map(ExtensionType::from)
                .collect();
            b.set_extension_permutation(&order)?;
        }

        if !t.alpn.is_empty() {
            let mut wire = Vec::new();
            for proto in &t.alpn {
                wire.push(proto.len() as u8);
                wire.extend_from_slice(proto.as_bytes());
            }
            b.set_alpn_protos(&wire)?;
        }
        if !has(0x0023) {
            // BoringSSL offers session tickets by default; Safari does not.
            b.set_options(SslOptions::NO_TICKET);
        }
        if has(0x0005) {
            b.enable_ocsp_stapling();
        }
        if has(0x0012) {
            b.enable_signed_cert_timestamps();
        }
        if let Some(limit) = t.record_size_limit {
            b.set_record_size_limit(limit);
        }
        if !t.delegated_credentials.is_empty() {
            let mut names = Vec::new();
            for &s in &t.delegated_credentials {
                names.push(sigalg_name(s).ok_or_else(|| {
                    TlsError::Unsupported(format!("delegated credential algorithm {s:#06x}"))
                })?);
            }
            b.set_delegated_credentials(&names.join(":"))?;
        }
        for &alg in &t.cert_compression_algorithms {
            match alg {
                0x0001 => b.add_certificate_compression_algorithm(Zlib)?,
                0x0002 => b.add_certificate_compression_algorithm(Brotli)?,
                0x0003 => b.add_certificate_compression_algorithm(Zstd)?,
                other => return unsupported(format!("certificate compression {other:#06x}")),
            }
        }

        if verify {
            b.set_verify_cert_store(mozilla_roots()?)?;
            b.set_verify(SslVerifyMode::PEER);
            // SAFETY: valid SSL_CTX; the callback is a plain function.
            unsafe {
                btls_sys::SSL_CTX_set_cert_verify_callback(
                    b.as_ptr(),
                    Some(verify_with_intermediates),
                    std::ptr::null_mut(),
                )
            };
        } else {
            b.set_verify(SslVerifyMode::NONE);
        }

        if let Some(cert) = &options.client_cert {
            b.set_certificate_chain_file(&cert.cert_chain)?;
            b.set_private_key_file(&cert.private_key, SslFiletype::PEM)?;
            b.check_private_key()?;
        }

        // Session resumption needs the browser to offer it at all: a PSK
        // mode (TLS 1.3) or the session_ticket extension (TLS 1.2).
        let sessions = (options.resume_sessions && (has(0x002d) || has(0x0023))).then(|| {
            let cache: SessionCache = shared_sessions.unwrap_or_default();
            let store = cache.clone();
            b.set_session_cache_mode(SslSessionCacheMode::CLIENT);
            b.set_new_session_callback(move |ssl, session| {
                // The host the connection was made for: an IP address sends
                // no SNI, but browsers resume those too.
                let host = match ssl.ex_data(session_host_index()) {
                    Some(h) => h.clone(),
                    None => match ssl.servername(NameType::HOST_NAME) {
                        Some(h) => h.to_string(),
                        None => return,
                    },
                };
                let mut map = store.lock().unwrap_or_else(|e| e.into_inner());
                let tickets = map.entry(host.to_ascii_lowercase()).or_default();
                tickets.push_back(session);
                while tickets.len() > 4 {
                    tickets.pop_front();
                }
            });
            cache
        });

        let alps = [ext::ALPS, ext::ALPS_OLD]
            .into_iter()
            .find(|&id| has(id))
            .map(|id| (id == ext::ALPS, t.alps_protocols.clone()));
        let trust_anchors = match t.extension_data.get("ca34") {
            Some(hex) => {
                let raw =
                    from_hex(hex).ok_or_else(|| TlsError::Unsupported("bad 0xca34 hex".into()))?;
                // Stored as the full extension body; BoringSSL wants the list
                // without its 2-byte length prefix.
                Some(raw.get(2..).unwrap_or_default().to_vec())
            }
            None if has(0xca34) => {
                return unsupported("0xca34 without [tls.extension_data]".into())
            }
            None => None,
        };

        Ok(Self {
            connector: b.build(),
            per_connection: PerConnection {
                key_shares,
                alps,
                ech_grease: has(0xfe0d),
                advertised_sigalgs: t.signature_algorithms.clone(),
                trust_anchors,
                resumption: t.resumption.clone().unwrap_or_default(),
                shuffle_keep_last: (t.permute_extensions && !t.permute_keep_last.is_empty()).then(|| {
                    let tail = t.permute_keep_last.clone();
                    let mut body: Vec<u16> = grease::strip(&t.extensions)
                        .into_iter()
                        .filter(|e| !tail.contains(e) && *e != 0x0029)
                        .collect();
                    // Only sent when resuming; shuffled with the rest.
                    if t.resumption.as_ref().is_some_and(|r| r.early_data) && !body.contains(&0x002a) {
                        body.push(0x002a);
                    }
                    (body, tail)
                }),
                tls12_extensions_in_tls13: grease::strip(&t.supported_versions) == [0x0304]
                    && (has(0x0017) || has(0xff01)),
            },
            verify,
            sessions,
        })
    }

    /// Forgets saved TLS sessions, so the next connections start fresh.
    pub fn clear_sessions(&self) {
        if let Some(cache) = &self.sessions {
            cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    /// A configured connection for `host`, resuming a saved session for it if
    /// there is one.
    pub fn configure_for(&self, host: &str) -> Result<ConnectConfiguration, TlsError> {
        let mut conf = self.configure()?;
        if self.sessions.is_some() {
            conf.set_ex_data(session_host_index(), host.to_ascii_lowercase());
        }
        let saved = self.sessions.as_ref().and_then(|cache| {
            cache
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&host.to_ascii_lowercase())
                .and_then(VecDeque::pop_front)
        });
        if let Some(session) = saved {
            // SAFETY: the session comes from a connection of this same context.
            unsafe { conf.set_session(&session)? };
            let r = &self.per_connection.resumption;
            let ssl = conf.as_ptr();
            // SAFETY: `ssl` is the live SSL owned by `conf`.
            unsafe {
                if r.drops_session_ticket {
                    btls_sys::SSL_set_options(ssl, btls_sys::SSL_OP_NO_TICKET as u32);
                }
                if r.early_data {
                    btls_sys::SSL_set_early_data_enabled(ssl, 1);
                }
            }
        }
        Ok(conf)
    }

    /// A configured connection, without session resumption.
    pub fn configure(&self) -> Result<ConnectConfiguration, TlsError> {
        let mut conf = self.connector.configure()?.verify_hostname(self.verify);
        let p = &self.per_connection;
        if !p.key_shares.is_empty() {
            conf.set_client_key_shares(&p.key_shares)?;
        }
        if let Some((new_codepoint, protocols)) = &p.alps {
            conf.set_alps_use_new_codepoint(*new_codepoint);
            for proto in protocols {
                conf.add_application_settings(proto.as_bytes())?;
            }
        }
        if p.ech_grease {
            conf.set_enable_ech_grease(true);
        }
        let ssl = conf.as_ptr();
        if !p.advertised_sigalgs.is_empty() {
            // SAFETY: `ssl` is a live SSL owned by `conf`; the slice outlives the call.
            let ok = unsafe {
                SSL_set_ja4ke_advertised_sigalgs(
                    ssl,
                    p.advertised_sigalgs.as_ptr(),
                    p.advertised_sigalgs.len(),
                )
            };
            if ok != 1 {
                return Err(btls::error::ErrorStack::get().into());
            }
        }
        if let Some((body, tail)) = &p.shuffle_keep_last {
            let mut order = shuffled(body);
            order.extend_from_slice(tail);
            // SAFETY: as above; BoringSSL copies the ids.
            if unsafe { SSL_set_ja4ke_extension_order(ssl, order.as_ptr(), order.len()) } != 1 {
                return Err(btls::error::ErrorStack::get().into());
            }
        }
        if p.tls12_extensions_in_tls13 {
            // SAFETY: as above.
            unsafe { SSL_set_ja4ke_tls12_extensions_in_tls13(ssl, 1) };
        }
        if let Some(ids) = &p.trust_anchors {
            // SAFETY: as above; BoringSSL copies the bytes.
            let ok =
                unsafe { btls_sys::SSL_set1_requested_trust_anchors(ssl, ids.as_ptr(), ids.len()) };
            if ok != 1 {
                return Err(btls::error::ErrorStack::get().into());
            }
        }
        Ok(conf)
    }

    /// Runs the TLS handshake for `host` over `stream` (blocking).
    pub fn connect<S: Read + Write>(
        &self,
        host: &str,
        stream: S,
    ) -> Result<SslStream<S>, TlsError> {
        self.configure_for(host)?
            .connect(host, stream)
            .map_err(|e| TlsError::Handshake(e.to_string()))
    }

    /// Runs the TLS handshake for `host` over an async `stream`.
    pub async fn connect_async<S>(
        &self,
        host: &str,
        stream: S,
    ) -> Result<tokio_btls::SslStream<S>, TlsError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let ssl = self.configure_for(host)?.into_ssl(host)?;
        let mut tls = tokio_btls::SslStream::new(ssl, stream)?;
        let handshake_error = |e: btls::ssl::Error| TlsError::Handshake(e.to_string());
        std::pin::Pin::new(&mut tls)
            .connect()
            .await
            .map_err(handshake_error)?;
        if self.verify {
            learn_intermediates(tls.ssl());
        }
        // With 0-RTT offered, the handshake returns right after the
        // ClientHello. ja4ke sends no early data (a replayed request could
        // act twice), so it finishes the handshake before any request.
        // SAFETY: the SSL belongs to `tls` and outlives these calls.
        if unsafe { btls_sys::SSL_in_early_data(tls.ssl().as_ptr()) } == 1 {
            match std::pin::Pin::new(&mut tls).do_handshake().await {
                Ok(()) => {}
                Err(e) if e.code().as_raw() == btls_sys::SSL_ERROR_EARLY_DATA_REJECTED as i32 => {
                    // Nothing was sent early, so carry on as a normal handshake.
                    unsafe { btls_sys::SSL_reset_early_data_reject(tls.ssl().as_ptr()) };
                    std::pin::Pin::new(&mut tls)
                        .do_handshake()
                        .await
                        .map_err(handshake_error)?;
                }
                Err(e) => return Err(handshake_error(e)),
            }
        }
        Ok(tls)
    }
}
