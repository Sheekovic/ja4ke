//! TLS handshake with a real server using a browser profile, certificates verified.
//!
//! cargo run -p ja4ke-client --example handshake -- www.google.com [profile]

use std::net::TcpStream;

use ja4ke_client::TlsConnector;
use ja4ke_core::builtin_profile;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "www.google.com".into());
    let profile = builtin_profile(&args.next().unwrap_or_else(|| "chrome-159-windows".into()))?;

    let connector = TlsConnector::new(&profile, true)?;
    let tcp = TcpStream::connect((host.as_str(), 443))?;
    let tls = connector.connect(&host, tcp)?;
    let ssl = tls.ssl();
    println!(
        "{host}: {} {} alpn={} (profile {}, ja4 {})",
        ssl.version_str(),
        ssl.current_cipher().map(|c| c.name()).unwrap_or("?"),
        ssl.selected_alpn_protocol()
            .map(String::from_utf8_lossy)
            .unwrap_or_default(),
        profile.meta.name,
        profile.ja4().fingerprint(),
    );
    Ok(())
}
