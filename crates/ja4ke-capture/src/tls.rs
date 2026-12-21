//! TLS server side of the capture: a throwaway self-signed certificate for
//! localhost, and a stream that replays the ClientHello bytes already read.

use std::error::Error;
use std::io::{self, Cursor, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};

pub type TlsStream = StreamOwned<ServerConnection, Prefixed>;

/// Where `--cert-out` writes the certificate and key.
pub static CERT_OUT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Writes `cert.pem` and `key.pem` to the `--cert-out` folder, if one was given.
pub fn save_cert(cert_pem: &str, key_pem: &str) -> io::Result<()> {
    if let Some(dir) = CERT_OUT.get() {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join("key.pem"), key_pem)?;
        // Last: a script waiting for cert.pem then finds both.
        std::fs::write(dir.join("cert.pem"), cert_pem)?;
    }
    Ok(())
}

/// A certificate chain and its key, for TCP and QUIC alike.
pub struct CertKey {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    /// A generated certificate's SHA-256 (`AB:CD:...`), which the browser's
    /// certificate warning lets you check.
    pub sha256: Option<String>,
    /// A generated certificate's public key hash (base64), for Chrome's
    /// `--ignore-certificate-errors-spki-list`.
    pub spki: Option<String>,
}

/// A new self-signed certificate for `localhost` and `host`.
pub fn generate(host: &str) -> Result<CertKey, Box<dyn Error>> {
    let mut names = vec!["localhost".to_string()];
    if host != "localhost" {
        names.push(host.to_string());
    }
    let certified = rcgen::generate_simple_self_signed(names)?;
    save_cert(&certified.cert.pem(), &certified.signing_key.serialize_pem())?;
    let cert: CertificateDer<'static> = certified.cert.der().clone();
    let sha256 = Sha256::digest(cert.as_ref()).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    use base64::Engine;
    use rcgen::PublicKeyData;
    let spki = base64::engine::general_purpose::STANDARD
        .encode(Sha256::digest(certified.signing_key.subject_public_key_info()));
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    Ok(CertKey { chain: vec![cert], key, sha256: Some(sha256), spki: Some(spki) })
}

/// A real certificate chain and key from PEM files (Let's Encrypt's
/// `fullchain.pem` and `privkey.pem`), so visitors see no warning.
pub fn load_pem(cert: &std::path::Path, key: &std::path::Path) -> Result<CertKey, Box<dyn Error>> {
    use rustls::pki_types::pem::PemObject;
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("--cert {}: {e}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("--cert {}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("--cert {}: no certificate in it", cert.display()).into());
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("--key {}: {e}", key.display()))?;
    Ok(CertKey { chain, key, sha256: None, spki: None })
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    // ring has no ML-KEM, so the browser falls back to X25519 here. That does not
    // matter: its ClientHello was already read, unchanged, before the handshake.
    Arc::new(rustls::crypto::ring::default_provider())
}

/// The TCP server's config, offering h2 and http/1.1 (the WebSocket).
pub fn tcp_config(cert: &CertKey, allow_0rtt: bool) -> Result<Arc<ServerConfig>, Box<dyn Error>> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(cert.chain.clone(), cert.key.clone_key())?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Tickets that allow 0-RTT, so a resumed hello shows whether the browser
    // offers early data when a server permits it.
    config.max_early_data_size = if allow_0rtt { 16384 } else { 0 };
    Ok(Arc::new(config))
}

/// The QUIC server's config: TLS 1.3, h3, and tickets that allow 0-RTT
/// (RFC 9001 4.6.1), so a resumed connection shows whether the browser
/// sends early data.
pub fn quic_config(cert: &CertKey) -> Result<ServerConfig, Box<dyn Error>> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert.chain.clone(), cert.key.clone_key())?;
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.max_early_data_size = u32::MAX;
    Ok(config)
}

/// A TCP stream whose first bytes (the ClientHello) were already read off the
/// socket; reading replays them before the rest.
pub struct Prefixed {
    prefix: Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl Read for Prefixed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.prefix.position() as usize) < self.prefix.get_ref().len() {
            self.prefix.read(buf)
        } else {
            self.inner.read(buf)
        }
    }
}

impl Write for Prefixed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Finishes the TLS handshake. Returns the stream and the negotiated ALPN protocol.
pub fn accept(
    config: Arc<ServerConfig>,
    already_read: Vec<u8>,
    stream: TcpStream,
) -> io::Result<(TlsStream, Option<Vec<u8>>)> {
    let conn = ServerConnection::new(config).map_err(io::Error::other)?;
    let sock = Prefixed { prefix: Cursor::new(already_read), inner: stream };
    let mut tls = StreamOwned::new(conn, sock);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    let alpn = tls.conn.alpn_protocol().map(<[u8]>::to_vec);
    Ok((tls, alpn))
}
