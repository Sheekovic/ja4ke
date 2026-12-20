//! ja4ke's HTTP client: requests whose TLS ClientHello, HTTP/2 frames and
//! headers follow a browser [`Profile`](ja4ke_core::Profile).
//!
//! - [`TlsConnector`] turns a profile into a BoringSSL configuration that sends
//!   the browser's exact ClientHello.
//! - [`Session`] adds HTTP/2 (or HTTP/1.1), cookies, redirects, proxies and the
//!   headers a browser sends for page loads and `fetch()` calls.

mod decode;
pub mod error;
mod h1;
mod h2conn;
pub mod net;
pub mod session;
pub mod tls;

pub use error::{ClientError, Result};
pub use session::{CookieInfo, RequestKind, RequestOptions, Response, Session, SessionConfig};
pub use tls::{TlsConnector, TlsError};
