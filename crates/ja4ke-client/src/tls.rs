//! Builds BoringSSL connections whose ClientHello matches a profile.
//!
//! Every value in the profile's `[tls]` section is mapped to a BoringSSL setting.
//! Anything that cannot be reproduced exactly is an [`TlsError::Unsupported`]
//! error rather than a silently different fingerprint.

use std::ffi::CStr;
use std::io::{self, Read, Write};
use std::os::raw::c_int;

use btls::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ConnectConfiguration, ExtensionType,
    KeyShare, SslConnector, SslMethod, SslOptions, SslStream, SslVerifyMode, SslVersion,
};
use btls::x509::store::X509StoreBuilder;
use btls::x509::X509;
use foreign_types::ForeignTypeRef;
use ja4ke_core::clienthello::ext;
use ja4ke_core::profile::from_hex;
use ja4ke_core::{grease, Profile};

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
}

/// Opens TLS connections that look like the profile's browser.
pub struct TlsConnector {
    connector: SslConnector,
    per_connection: PerConnection,
    verify: bool,
}

impl TlsConnector {
    /// `verify` checks server certificates against Mozilla's root store; turn it
    /// off only for local testing.
    pub fn new(profile: &Profile, verify: bool) -> Result<Self, TlsError> {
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
            let order: Vec<ExtensionType> = t
                .extensions
                .iter()
                .filter(|e| !grease::is_grease(**e))
                .map(|&e| ExtensionType::from(e))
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
            let mut store = X509StoreBuilder::new()?;
            for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                if let Ok(cert) = X509::from_der(der.as_ref()) {
                    store.add_cert(&cert)?;
                }
            }
            b.set_verify_cert_store(store.build())?;
            b.set_verify(SslVerifyMode::PEER);
        } else {
            b.set_verify(SslVerifyMode::NONE);
        }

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
            },
            verify,
        })
    }

    /// A configured connection for `host` (used for SNI and certificate checks).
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
        self.configure()?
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
        let ssl = self.configure()?.into_ssl(host)?;
        let mut tls = tokio_btls::SslStream::new(ssl, stream)?;
        std::pin::Pin::new(&mut tls)
            .connect()
            .await
            .map_err(|e| TlsError::Handshake(e.to_string()))?;
        Ok(tls)
    }
}
