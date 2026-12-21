//! ja4ke's HTTP client: requests whose TLS ClientHello, HTTP/2 frames and
//! headers follow a browser [`Profile`](ja4ke_core::Profile).
//!
//! - [`TlsConnector`] turns a profile into a BoringSSL configuration that sends
//!   the browser's exact ClientHello.
//! - [`Session`] adds HTTP/2 (or HTTP/1.1), cookies, redirects, proxies and the
//!   headers a browser sends for page loads and `fetch()` calls.

pub mod body;
mod decode;
pub mod error;
#[doc(hidden)]
pub mod fuzzing;
mod h1;
mod h2conn;
pub mod net;
pub mod session;
pub mod tls;
pub(crate) mod quic;
#[cfg(feature = "js")]
pub mod js;
pub mod ws;

pub use error::{ClientError, Result};
pub use body::Body;
pub use session::{
    CookieInfo, Http3Mode, RequestKind, RequestOptions, Response, Session, SessionConfig, StreamingResponse,
    WebSocketOptions,
};
pub use ws::{Message, WebSocket};
pub use tls::{ClientCert, TlsConnector, TlsError, TlsOptions};
