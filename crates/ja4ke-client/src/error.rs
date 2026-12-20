use crate::tls::TlsError;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error(transparent)]
    Tls(#[from] TlsError),
    #[error("network: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP/2: {0}")]
    Http2(#[from] http2::Error),
    #[error("proxy: {0}")]
    Proxy(String),
    #[error("invalid URL {0:?}")]
    InvalidUrl(String),
    #[error("HTTP protocol error: {0}")]
    Protocol(String),
    #[error("request timed out after {0:?}")]
    Timeout(std::time::Duration),
    #[error("too many redirects (more than {0})")]
    TooManyRedirects(usize),
    #[error("cookies: {0}")]
    Cookies(String),
}

pub type Result<T> = std::result::Result<T, ClientError>;
