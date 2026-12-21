//! QUIC's TLS and packet protection (RFC 9001) on ja4ke's BoringSSL, for
//! quinn: the ClientHello comes from the same patched BoringSSL and profile
//! machinery as ja4ke's TCP connections.

use std::any::Any;
use std::ffi::c_int;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use btls::ssl::Ssl;
use btls_sys as ffi;
use bytes::BytesMut;
use foreign_types::ForeignType;
use quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};

use crate::tls::TlsConnector;

const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];
const TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Suite {
    Aes128,
    Aes256,
    Chacha,
}

impl Suite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128),
            0x1302 => Some(Self::Aes256),
            0x1303 => Some(Self::Chacha),
            _ => None,
        }
    }
    fn key_len(self) -> usize {
        if self == Self::Aes128 { 16 } else { 32 }
    }
    fn md(self) -> *const ffi::EVP_MD {
        // SAFETY: static digest tables.
        unsafe { if self == Self::Aes256 { ffi::EVP_sha384() } else { ffi::EVP_sha256() } }
    }
    fn hash_len(self) -> usize {
        if self == Self::Aes256 { 48 } else { 32 }
    }
    fn aead(self) -> *const ffi::EVP_AEAD {
        // SAFETY: static AEAD tables.
        unsafe {
            match self {
                Self::Aes128 => ffi::EVP_aead_aes_128_gcm(),
                Self::Aes256 => ffi::EVP_aead_aes_256_gcm(),
                Self::Chacha => ffi::EVP_aead_chacha20_poly1305(),
            }
        }
    }
}

/// HKDF-Expand-Label (RFC 8446 7.1) with an empty context.
fn expand_label(suite: Suite, secret: &[u8], label: &[u8], len: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(10 + label.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut out = vec![0u8; len];
    // SAFETY: all pointers are valid for the stated lengths.
    let ok = unsafe {
        ffi::HKDF_expand(out.as_mut_ptr(), len, suite.md(), secret.as_ptr(), secret.len(), info.as_ptr(), info.len())
    };
    assert_eq!(ok, 1, "HKDF_expand");
    out
}

/// An AEAD key with its IV.
struct Aead {
    ctx: Box<ffi::EVP_AEAD_CTX>,
    iv: [u8; 12],
    suite: Suite,
}

// SAFETY: EVP_AEAD_CTX seal/open take a const context and are thread-safe.
unsafe impl Send for Aead {}
unsafe impl Sync for Aead {}

impl Aead {
    fn new(suite: Suite, key: &[u8], iv: &[u8]) -> Self {
        // SAFETY: zeroed is a valid "uninitialized" state that EVP_AEAD_CTX_init fills.
        let mut ctx: Box<ffi::EVP_AEAD_CTX> = Box::new(unsafe { std::mem::zeroed() });
        let ok = unsafe {
            ffi::EVP_AEAD_CTX_init(&mut *ctx, suite.aead(), key.as_ptr(), key.len(), TAG_LEN, std::ptr::null_mut())
        };
        assert_eq!(ok, 1, "EVP_AEAD_CTX_init");
        let mut v = [0u8; 12];
        v.copy_from_slice(&iv[..12]);
        Self { ctx, iv: v, suite }
    }

    fn from_secret(suite: Suite, secret: &[u8]) -> Self {
        let key = expand_label(suite, secret, b"quic key", suite.key_len());
        let iv = expand_label(suite, secret, b"quic iv", 12);
        Self::new(suite, &key, &iv)
    }

    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        for (i, b) in pn.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        n
    }

    fn seal_in_place(&self, nonce: &[u8; 12], ad: &[u8], buf: &mut [u8], plain_len: usize) -> bool {
        let mut out_len = 0;
        // SAFETY: in and out alias exactly, which BoringSSL allows; `buf` has
        // room for the tag after the plaintext.
        unsafe {
            ffi::EVP_AEAD_CTX_seal(
                &*self.ctx, buf.as_mut_ptr(), &mut out_len, buf.len(), nonce.as_ptr(), 12,
                buf.as_ptr(), plain_len, ad.as_ptr(), ad.len(),
            ) == 1
        }
    }
}

impl Drop for Aead {
    fn drop(&mut self) {
        // SAFETY: initialized in new().
        unsafe { ffi::EVP_AEAD_CTX_cleanup(&mut *self.ctx) };
    }
}

impl PacketKey for Aead {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let nonce = self.nonce(packet);
        let (header, rest) = buf.split_at_mut(header_len);
        let plain = rest.len() - TAG_LEN;
        assert!(self.seal_in_place(&nonce, header, rest, plain), "AEAD seal");
    }

    fn decrypt(&self, packet: u64, header: &[u8], payload: &mut BytesMut) -> Result<(), CryptoError> {
        if payload.len() < TAG_LEN {
            return Err(CryptoError);
        }
        let nonce = self.nonce(packet);
        let mut out_len = 0;
        // SAFETY: as in seal_in_place.
        let ok = unsafe {
            ffi::EVP_AEAD_CTX_open(
                &*self.ctx, payload.as_mut_ptr(), &mut out_len, payload.len(), nonce.as_ptr(), 12,
                payload.as_ptr(), payload.len(), header.as_ptr(), header.len(),
            )
        };
        if ok != 1 {
            // SAFETY: drop the error BoringSSL queued.
            unsafe { ffi::ERR_clear_error() };
            return Err(CryptoError);
        }
        payload.truncate(out_len);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    // RFC 9001 6.6.
    fn confidentiality_limit(&self) -> u64 {
        if self.suite == Suite::Chacha { u64::MAX } else { 1 << 23 }
    }

    fn integrity_limit(&self) -> u64 {
        if self.suite == Suite::Chacha { 1 << 36 } else { 1 << 52 }
    }
}

/// Header protection key (RFC 9001 5.4).
enum Hp {
    Aes(Box<ffi::AES_KEY>),
    Chacha([u8; 32]),
}

impl Hp {
    fn from_secret(suite: Suite, secret: &[u8]) -> Self {
        let key = expand_label(suite, secret, b"quic hp", suite.key_len());
        match suite {
            Suite::Chacha => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&key);
                Self::Chacha(k)
            }
            _ => {
                // SAFETY: AES_set_encrypt_key fills the zeroed schedule.
                let mut k: Box<ffi::AES_KEY> = Box::new(unsafe { std::mem::zeroed() });
                let ok = unsafe { ffi::AES_set_encrypt_key(key.as_ptr(), (key.len() * 8) as u32, &mut *k) };
                assert_eq!(ok, 0, "AES_set_encrypt_key");
                Self::Aes(k)
            }
        }
    }

    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let mut mask = [0u8; 5];
        match self {
            Self::Aes(k) => {
                let mut block = [0u8; 16];
                // SAFETY: 16-byte blocks in and out.
                unsafe { ffi::AES_encrypt(sample.as_ptr(), block.as_mut_ptr(), &**k) };
                mask.copy_from_slice(&block[..5]);
            }
            Self::Chacha(k) => {
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let zeros = [0u8; 5];
                // SAFETY: 5 bytes in and out, a 32-byte key and 12-byte nonce.
                unsafe { ffi::CRYPTO_chacha_20(mask.as_mut_ptr(), zeros.as_ptr(), 5, k.as_ptr(), sample[4..16].as_ptr(), counter) };
            }
        }
        mask
    }

    fn apply(&self, pn_offset: usize, packet: &mut [u8], encrypting: bool) {
        let sample = &packet[pn_offset + 4..pn_offset + 4 + 16];
        let mask = self.mask(sample);
        let bits = if packet[0] & 0x80 != 0 { 0x0f } else { 0x1f };
        let pn_len = if encrypting { (packet[0] & 0x03) as usize + 1 } else { 0 };
        packet[0] ^= mask[0] & bits;
        let pn_len = if encrypting { pn_len } else { (packet[0] & 0x03) as usize + 1 };
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }
}

// SAFETY: the key schedules are read-only after setup.
unsafe impl Send for Hp {}
unsafe impl Sync for Hp {}

impl HeaderKey for Hp {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }
    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, true);
    }
    fn sample_size(&self) -> usize {
        16
    }
}

fn keys(suite: Suite, local: &[u8], remote: &[u8]) -> Keys {
    Keys {
        header: KeyPair {
            local: Box::new(Hp::from_secret(suite, local)),
            remote: Box::new(Hp::from_secret(suite, remote)),
        },
        packet: KeyPair {
            local: Box::new(Aead::from_secret(suite, local)),
            remote: Box::new(Aead::from_secret(suite, remote)),
        },
    }
}

/// Initial packet keys (RFC 9001 5.2), from the client's first DCID.
pub(crate) fn initial_keys(dst_cid: &[u8], side: Side) -> Keys {
    let mut prk = [0u8; 32];
    let mut len = 0;
    // SAFETY: valid buffers of the stated lengths.
    let ok = unsafe {
        ffi::HKDF_extract(prk.as_mut_ptr(), &mut len, ffi::EVP_sha256(), dst_cid.as_ptr(), dst_cid.len(), INITIAL_SALT_V1.as_ptr(), INITIAL_SALT_V1.len())
    };
    assert_eq!(ok, 1, "HKDF_extract");
    let client = expand_label(Suite::Aes128, &prk[..len], b"client in", 32);
    let server = expand_label(Suite::Aes128, &prk[..len], b"server in", 32);
    match side {
        Side::Client => keys(Suite::Aes128, &client, &server),
        Side::Server => keys(Suite::Aes128, &server, &client),
    }
}

/// HMAC-SHA256, for quinn's stateless reset tokens.
pub(crate) struct HmacSha256([u8; 32]);

impl HmacSha256 {
    pub(crate) fn random() -> Self {
        let mut k = [0u8; 32];
        btls::rand::rand_bytes(&mut k).expect("random bytes");
        Self(k)
    }
}

impl crypto::HmacKey for HmacSha256 {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mut out = [0u8; 32];
        let mut len = 0u32;
        // SAFETY: valid buffers; out holds a SHA-256 digest.
        unsafe { ffi::HMAC(ffi::EVP_sha256(), self.0.as_ptr().cast(), 32, data.as_ptr(), data.len(), out.as_mut_ptr(), &mut len) };
        signature_out.copy_from_slice(&out[..signature_out.len()]);
    }
    fn signature_len(&self) -> usize {
        32
    }
    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut expected = [0u8; 32];
        self.sign(data, &mut expected);
        // SAFETY: equal-length buffers.
        let same = signature.len() == 32 && unsafe { ffi::CRYPTO_memcmp(expected.as_ptr().cast(), signature.as_ptr().cast(), 32) } == 0;
        if same { Ok(()) } else { Err(CryptoError) }
    }
}

// ---- the TLS session ----

/// What the BoringSSL QUIC callbacks report, per encryption level
/// (0 Initial, 1 0-RTT, 2 Handshake, 3 1-RTT).
#[derive(Default)]
struct Levels {
    read: [Option<(Suite, Vec<u8>)>; 4],
    write: [Option<(Suite, Vec<u8>)>; 4],
    pending: [Vec<u8>; 4],
    read_level: usize,
    alert: Option<u8>,
    bad_cipher: bool,
}

fn ex_index() -> c_int {
    static INDEX: OnceLock<c_int> = OnceLock::new();
    // SAFETY: registers an ex_data slot without callbacks.
    *INDEX.get_or_init(|| unsafe { ffi::SSL_get_ex_new_index(0, std::ptr::null_mut(), std::ptr::null_mut(), None, None) })
}

/// # Safety
/// `ssl` must carry a `Levels` pointer set by `BoringSession::new`.
unsafe fn levels<'a>(ssl: *const ffi::SSL) -> &'a mut Levels {
    &mut *(ffi::SSL_get_ex_data(ssl, ex_index()) as *mut Levels)
}

unsafe extern "C" fn set_read_secret(ssl: *mut ffi::SSL, level: ffi::ssl_encryption_level_t, cipher: *const ffi::SSL_CIPHER, secret: *const u8, len: usize) -> c_int {
    let l = levels(ssl);
    let Some(suite) = Suite::from_id(ffi::SSL_CIPHER_get_protocol_id(cipher)) else {
        l.bad_cipher = true;
        return 0;
    };
    let level = level.0 as usize;
    l.read[level] = Some((suite, std::slice::from_raw_parts(secret, len).to_vec()));
    l.read_level = l.read_level.max(level);
    1
}

unsafe extern "C" fn set_write_secret(ssl: *mut ffi::SSL, level: ffi::ssl_encryption_level_t, cipher: *const ffi::SSL_CIPHER, secret: *const u8, len: usize) -> c_int {
    let l = levels(ssl);
    let Some(suite) = Suite::from_id(ffi::SSL_CIPHER_get_protocol_id(cipher)) else {
        l.bad_cipher = true;
        return 0;
    };
    l.write[level.0 as usize] = Some((suite, std::slice::from_raw_parts(secret, len).to_vec()));
    1
}

unsafe extern "C" fn add_handshake_data(ssl: *mut ffi::SSL, level: ffi::ssl_encryption_level_t, data: *const u8, len: usize) -> c_int {
    levels(ssl).pending[level.0 as usize].extend_from_slice(std::slice::from_raw_parts(data, len));
    1
}

unsafe extern "C" fn flush_flight(_ssl: *mut ffi::SSL) -> c_int {
    1
}

unsafe extern "C" fn send_alert(ssl: *mut ffi::SSL, _level: ffi::ssl_encryption_level_t, alert: u8) -> c_int {
    levels(ssl).alert = Some(alert);
    1
}

static QUIC_METHOD: ffi::SSL_QUIC_METHOD = ffi::ssl_quic_method_st {
    set_read_secret: Some(set_read_secret),
    set_write_secret: Some(set_write_secret),
    add_handshake_data: Some(add_handshake_data),
    flush_flight: Some(flush_flight),
    send_alert: Some(send_alert),
};

/// What `Connection::handshake_data` returns.
#[derive(Debug, Clone)]
pub struct HandshakeData {
    pub protocol: Option<Vec<u8>>,
}

pub(crate) struct BoringSession {
    ssl: Ssl,
    levels: *mut Levels,
    write_level: usize,
    handshaking: bool,
    handshake_data_ready: bool,
    app_secrets: Option<(Suite, Vec<u8>, Vec<u8>)>,
    /// The server's transport parameters from the connection whose ticket
    /// this one resumes: 0-RTT needs them (RFC 9000 7.4.1).
    remembered_params: Option<Vec<u8>>,
    /// Where this connection's server parameters are kept for the next one.
    memory: Arc<ParamMemory>,
    server_name: String,
    /// 0-RTT was offered and BoringSSL gave the early keys.
    early_offered: bool,
    early_rejected: bool,
}

/// The server transport parameters last seen per server name.
#[derive(Default)]
pub(crate) struct ParamMemory(Mutex<HashMap<String, Vec<u8>>>);

impl ParamMemory {
    fn get(&self, server: &str) -> Option<Vec<u8>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).get(server).cloned()
    }
    fn put(&self, server: &str, params: Vec<u8>) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).insert(server.to_string(), params);
    }
    pub(crate) fn clear(&self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

// SAFETY: quinn uses a session from one task at a time; `levels` is owned by
// the session and only touched during calls on it.
unsafe impl Send for BoringSession {}
unsafe impl Sync for BoringSession {}

impl Drop for BoringSession {
    fn drop(&mut self) {
        // SAFETY: allocated in new(); BoringSSL does not call back while freeing.
        unsafe {
            ffi::SSL_set_ex_data(self.ssl.as_ptr(), ex_index(), std::ptr::null_mut());
            drop(Box::from_raw(self.levels));
        }
    }
}

fn tls_error(alert: Option<u8>, what: &str) -> TransportError {
    let reason = btls::error::ErrorStack::get().to_string();
    TransportError {
        code: alert.map_or(TransportErrorCode::PROTOCOL_VIOLATION, TransportErrorCode::crypto),
        frame: None,
        reason: format!("{what}: {reason}"),
    }
}

impl BoringSession {
    fn new(ssl: Ssl, transport_params: &[u8], memory: Arc<ParamMemory>, server_name: &str) -> Result<Self, String> {
        let levels = Box::into_raw(Box::<Levels>::default());
        let raw = ssl.as_ptr();
        // SAFETY: `raw` is a live SSL; the Levels box outlives it (freed in Drop).
        unsafe {
            ffi::SSL_set_ex_data(raw, ex_index(), levels.cast());
            if ffi::SSL_set_quic_method(raw, &QUIC_METHOD) != 1
                || ffi::SSL_set_quic_transport_params(raw, transport_params.as_ptr(), transport_params.len()) != 1
            {
                drop(Box::from_raw(levels));
                return Err("BoringSSL refused the QUIC settings".into());
            }
            ffi::SSL_set_quic_use_legacy_codepoint(raw, 0);
            ffi::SSL_set_connect_state(raw);
        }
        let mut s = Self {
            ssl,
            levels,
            write_level: 0,
            handshaking: true,
            handshake_data_ready: false,
            app_secrets: None,
            remembered_params: memory.get(server_name),
            memory,
            server_name: server_name.to_string(),
            early_offered: false,
            early_rejected: false,
        };
        s.drive().map_err(|e| e.reason)?; // writes the ClientHello
        // With a resumable session that allows it, BoringSSL offers 0-RTT and
        // hands over the early write secret along with the ClientHello.
        s.early_offered = s.levels().write[1].is_some() && s.remembered_params.is_some();
        Ok(s)
    }

    fn levels(&self) -> &mut Levels {
        // SAFETY: see the Send/Sync note; no SSL call is in progress here.
        unsafe { &mut *self.levels }
    }

    /// Runs the handshake as far as the data so far allows.
    fn drive(&mut self) -> Result<(), TransportError> {
        let raw = self.ssl.as_ptr();
        // SAFETY: live SSL.
        let r = unsafe { ffi::SSL_do_handshake(raw) };
        if r == 1 {
            // Offering 0-RTT, BoringSSL reports success right after the
            // ClientHello; the handshake goes on.
            if unsafe { ffi::SSL_in_early_data(raw) } == 1 {
                return Ok(());
            }
            self.handshaking = false;
            crate::tls::learn_intermediates(&self.ssl);
            let mut ptr = std::ptr::null();
            let mut len = 0;
            // SAFETY: BoringSSL returns a buffer owned by the SSL.
            unsafe { ffi::SSL_get_peer_quic_transport_params(raw, &mut ptr, &mut len) };
            if len > 0 {
                // SAFETY: as above.
                let params = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
                self.memory.put(&self.server_name, params);
            }
            return Ok(());
        }
        let err = unsafe { ffi::SSL_get_error(raw, r) };
        if err == ffi::SSL_ERROR_WANT_READ as c_int {
            Ok(())
        } else if err == ffi::SSL_ERROR_EARLY_DATA_REJECTED as c_int {
            // The server refused 0-RTT: quinn resends nothing sent early and
            // the handshake carries on as a plain resumption.
            self.early_rejected = true;
            unsafe { ffi::SSL_reset_early_data_reject(raw) };
            self.drive()
        } else {
            Err(tls_error(self.levels().alert, "TLS handshake"))
        }
    }
}

impl crypto::Session for BoringSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.handshake_data_ready {
            return None;
        }
        let protocol = self.ssl.selected_alpn_protocol().map(<[u8]>::to_vec);
        Some(Box::new(HandshakeData { protocol }))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        if !self.early_offered {
            return None;
        }
        let (suite, secret) = self.levels().write[1].clone()?;
        Some((Box::new(Hp::from_secret(suite, &secret)), Box::new(Aead::from_secret(suite, &secret))))
    }

    fn early_data_accepted(&self) -> Option<bool> {
        if self.handshaking {
            return None;
        }
        // SAFETY: live SSL.
        Some(!self.early_rejected && unsafe { ffi::SSL_early_data_accepted(self.ssl.as_ptr()) } == 1)
    }

    fn is_handshaking(&self) -> bool {
        self.handshaking
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let raw = self.ssl.as_ptr();
        let level = ffi::ssl_encryption_level_t(self.levels().read_level as _); // int on Windows, unsigned elsewhere
        // SAFETY: live SSL and a valid buffer.
        if unsafe { ffi::SSL_provide_quic_data(raw, level, buf.as_ptr(), buf.len()) } != 1 {
            return Err(tls_error(self.levels().alert, "CRYPTO data"));
        }
        if self.handshaking {
            self.drive()?;
        } else if unsafe { ffi::SSL_process_quic_post_handshake(raw) } != 1 {
            return Err(tls_error(self.levels().alert, "post-handshake message"));
        }
        if self.levels().bad_cipher {
            return Err(TransportError {
                code: TransportErrorCode::PROTOCOL_VIOLATION,
                frame: None,
                reason: "unknown cipher suite".into(),
            });
        }
        if !self.handshake_data_ready && (!self.handshaking || self.levels().read[3].is_some()) {
            self.handshake_data_ready = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let mut ptr = std::ptr::null();
        let mut len = 0;
        // SAFETY: BoringSSL returns a buffer owned by the SSL.
        unsafe { ffi::SSL_get_peer_quic_transport_params(self.ssl.as_ptr(), &mut ptr, &mut len) };
        if len == 0 {
            // Before the server answers: the remembered ones, for 0-RTT.
            return match (&self.remembered_params, self.early_offered) {
                (Some(p), true) => TransportParameters::read(Side::Client, &mut &p[..]).map(Some).map_err(Into::into),
                _ => Ok(None),
            };
        }
        // SAFETY: as above.
        let mut bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        TransportParameters::read(Side::Client, &mut bytes).map(Some).map_err(Into::into)
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let level = self.write_level;
        let l = self.levels();
        buf.append(&mut l.pending[level]);
        let next = match level {
            0 => 2,
            2 => 3,
            _ => return None,
        };
        let (Some((suite, w)), Some((_, r))) = (l.write[next].clone(), l.read[next].clone()) else {
            return None;
        };
        self.write_level = next;
        if next == 3 {
            self.app_secrets = Some((suite, w.clone(), r.clone()));
        }
        Some(keys(suite, &w, &r))
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (suite, local, remote) = self.app_secrets.as_mut()?;
        let suite = *suite;
        *local = expand_label(suite, local, b"quic ku", suite.hash_len());
        *remote = expand_label(suite, remote, b"quic ku", suite.hash_len());
        Some(KeyPair {
            local: Box::new(Aead::from_secret(suite, local)),
            remote: Box::new(Aead::from_secret(suite, remote)),
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        if payload.len() < TAG_LEN {
            return false;
        }
        let (body, tag) = payload.split_at(payload.len() - TAG_LEN);
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + body.len());
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        pseudo.extend_from_slice(body);
        let aead = Aead::new(Suite::Aes128, &RETRY_KEY_V1, &RETRY_NONCE_V1);
        let mut out = [0u8; TAG_LEN];
        aead.seal_in_place(&RETRY_NONCE_V1, &pseudo, &mut out, 0) && out == tag
    }

    fn export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8]) -> Result<(), ExportKeyingMaterialError> {
        // SAFETY: valid buffers.
        let ok = unsafe {
            ffi::SSL_export_keying_material(self.ssl.as_ptr(), output.as_mut_ptr(), output.len(), label.as_ptr().cast(), label.len(), context.as_ptr(), context.len(), 1)
        };
        if ok == 1 { Ok(()) } else { Err(ExportKeyingMaterialError) }
    }
}

/// quinn's client crypto config: BoringSSL from the profile's `[quic.tls]`,
/// and the transport parameters encoded the way the browser does.
pub(crate) struct ClientCrypto {
    pub(crate) tls: Arc<TlsConnector>,
    /// (QUIC version, server name, quinn's own parameters) -> the encoded
    /// transport parameters to send.
    pub(crate) encode_params: Box<dyn Fn(u32, &str, &[(u64, Vec<u8>)]) -> Vec<u8> + Send + Sync>,
    pub(crate) memory: Arc<ParamMemory>,
}

impl crypto::ClientConfig for ClientCrypto {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        // quinn's own parameters give the values it decides (the source CID).
        let mut own = Vec::new();
        params.write(&mut own);
        let own = ja4ke_core::quic::parse_transport_parameters(&own).unwrap_or_default();
        let encoded = (self.encode_params)(version, server_name, &own);
        let fail = |e: String| ConnectError::InvalidServerName(format!("{server_name}: {e}"));
        let ssl = self
            .tls
            .configure_for(server_name)
            .and_then(|c| c.into_ssl(server_name).map_err(Into::into))
            .map_err(|e| fail(e.to_string()))?;
        let session = BoringSession::new(ssl, &encoded, self.memory.clone(), server_name).map_err(fail)?;
        Ok(Box::new(session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc_9001_appendix_a_initial_keys() {
        // A.1: keys from DCID 0x8394c8f03e515708.
        let dcid = hex("8394c8f03e515708");
        let mut prk = [0u8; 32];
        let mut len = 0;
        unsafe {
            ffi::HKDF_extract(prk.as_mut_ptr(), &mut len, ffi::EVP_sha256(), dcid.as_ptr(), dcid.len(), INITIAL_SALT_V1.as_ptr(), 20);
        }
        let client = expand_label(Suite::Aes128, &prk, b"client in", 32);
        assert_eq!(client, hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"));
        assert_eq!(expand_label(Suite::Aes128, &client, b"quic key", 16), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(expand_label(Suite::Aes128, &client, b"quic iv", 12), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(expand_label(Suite::Aes128, &client, b"quic hp", 16), hex("9f50449e04a0e810283a1e9933adedd2"));
        // A.2: header protection mask for the client Initial's sample.
        let hp = Hp::from_secret(Suite::Aes128, &client);
        assert_eq!(hp.mask(&hex("d1b1c98dd7689fb8ec11d242b123dc9b")), <[u8; 5]>::try_from(&hex("437b9aec36")[..]).unwrap());
    }

    #[test]
    fn chacha20_header_mask_rfc_9001_a5() {
        let secret = hex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        assert_eq!(expand_label(Suite::Chacha, &secret, b"quic hp", 32), hex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"));
        let hp = Hp::from_secret(Suite::Chacha, &secret);
        assert_eq!(hp.mask(&hex("5e5cd55c41f69080575d7999c25a5bfb")), <[u8; 5]>::try_from(&hex("aefefe7d03")[..]).unwrap());
        assert_eq!(expand_label(Suite::Chacha, &secret, b"quic ku", 32), hex("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"));
    }

    #[test]
    fn packets_round_trip_and_reject_tampering() {
        let keys = initial_keys(&hex("8394c8f03e515708"), Side::Client);
        let peer = initial_keys(&hex("8394c8f03e515708"), Side::Server);
        let header = [0xc3u8, 0, 0, 0, 1, 2, 3, 4];
        let mut buf = header.to_vec();
        buf.extend_from_slice(b"hello quic");
        buf.extend_from_slice(&[0; TAG_LEN]);
        keys.packet.local.encrypt(7, &mut buf, header.len());
        let mut payload = BytesMut::from(&buf[header.len()..]);
        peer.packet.remote.decrypt(7, &header, &mut payload).unwrap();
        assert_eq!(&payload[..], b"hello quic");
        let mut bad = BytesMut::from(&buf[header.len()..]);
        bad[0] ^= 1;
        assert!(peer.packet.remote.decrypt(7, &header, &mut bad).is_err());
    }
}
