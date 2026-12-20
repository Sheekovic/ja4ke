//! Fetch a URL like Chrome 159 would.
//!
//! cargo run -p ja4ke-client --example get -- <url> [--fetch] [--insecure] [--proxy URL] [--profile NAME]

use ja4ke_client::{RequestKind, RequestOptions, Session, SessionConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut url = None;
    let mut profile = "chrome-159-windows".to_string();
    let mut config = SessionConfig::default();
    let mut kind = RequestKind::Navigate;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--fetch" => kind = RequestKind::Fetch,
            "--insecure" => config.verify = false,
            "--proxy" => config.proxy = args.next(),
            "--profile" => profile = args.next().ok_or("--profile needs a name")?,
            _ => url = Some(a),
        }
    }
    let url =
        url.ok_or("usage: get <url> [--fetch] [--insecure] [--proxy URL] [--profile NAME]")?;

    let session = Session::new(ja4ke_core::builtin_profile(&profile)?, config)?;
    let resp = session
        .request(
            "GET",
            &url,
            RequestOptions {
                kind,
                ..Default::default()
            },
        )
        .await?;
    eprintln!(
        "{} {} {} ({} bytes)",
        resp.http_version,
        resp.status,
        resp.url,
        resp.body.len()
    );
    for r in &resp.history {
        eprintln!("  redirected from {r}");
    }
    for c in session.cookies() {
        eprintln!(
            "  cookie {}={} ({})",
            c.name,
            c.value.chars().take(24).collect::<String>(),
            c.domain
        );
    }
    println!("{}", resp.text());
    Ok(())
}
