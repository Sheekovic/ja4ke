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

/// Server config with a new self-signed certificate for `localhost` and `host`,
/// offering h2. Also returns the certificate's SHA-256 fingerprint
/// (`AB:CD:...`), which the browser's certificate warning lets you check.
pub fn server_config(host: &str, allow_0rtt: bool) -> Result<(Arc<ServerConfig>, String), Box<dyn Error>> {
    let mut names = vec!["localhost".to_string()];
    if host != "localhost" {
        names.push(host.to_string());
    }
    let certified = rcgen::generate_simple_self_signed(names)?;
    save_cert(&certified.cert.pem(), &certified.signing_key.serialize_pem())?;
    let cert: CertificateDer<'static> = certified.cert.der().clone();
    let fingerprint = Sha256::digest(cert.as_ref())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));
    Ok((config_with(vec![cert], key, allow_0rtt)?, fingerprint))
}

/// Server config with a real certificate chain and key from PEM files (for
/// `--serve`: Let's Encrypt's `fullchain.pem` and `privkey.pem`), so
/// visitors see no certificate warning.
pub fn server_config_from_pem(
    cert: &std::path::Path,
    key: &std::path::Path,
    allow_0rtt: bool,
) -> Result<Arc<ServerConfig>, Box<dyn Error>> {
    use rustls::pki_types::pem::PemObject;
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("--cert {}: {e}", cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("--cert {}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("--cert {}: no certificate in it", cert.display()).into());
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("--key {}: {e}", key.display()))?;
    config_with(chain, key, allow_0rtt)
}

fn config_with(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    allow_0rtt: bool,
) -> Result<Arc<ServerConfig>, Box<dyn Error>> {
    // ring has no ML-KEM, so the browser falls back to X25519 here. That does not
    // matter: its ClientHello was already read, unchanged, before the handshake.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // Tickets that allow 0-RTT, so a resumed hello shows whether the browser
    // offers early data when a server permits it.
    config.max_early_data_size = if allow_0rtt { 16384 } else { 0 };
    Ok(Arc::new(config))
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
