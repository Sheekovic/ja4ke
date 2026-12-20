//! Python bindings for ja4ke (module `ja4ke._ja4ke`).

use std::path::PathBuf;

use std::time::Duration;

use ja4ke_client::{ClientError, RequestKind, RequestOptions, Session, SessionConfig};
use ja4ke_core as core;
use pyo3::create_exception;
use pyo3::exceptions::{PyException, PyKeyError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

create_exception!(ja4ke, RequestError, PyException, "A request failed.");
create_exception!(ja4ke, Timeout, RequestError, "The request did not finish in time.");
create_exception!(ja4ke, ProxyError, RequestError, "The proxy refused or failed the connection.");
create_exception!(ja4ke, TLSError, RequestError, "The TLS handshake failed.");
create_exception!(ja4ke, TooManyRedirects, RequestError, "More redirects than max_redirects.");

fn request_error(e: ClientError) -> PyErr {
    let msg = e.to_string();
    match e {
        ClientError::Timeout(_) => Timeout::new_err(msg),
        ClientError::Proxy(_) => ProxyError::new_err(msg),
        ClientError::Tls(_) => TLSError::new_err(msg),
        ClientError::TooManyRedirects(_) => TooManyRedirects::new_err(msg),
        ClientError::InvalidUrl(_) => PyValueError::new_err(msg),
        _ => RequestError::new_err(msg),
    }
}

fn value_error(e: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(e.to_string())
}

/// A browser fingerprint profile (TLS, HTTP/2 and header order).
#[pyclass(name = "Profile", module = "ja4ke", frozen)]
struct PyProfile {
    inner: core::Profile,
}

#[pymethods]
impl PyProfile {
    /// Load a profile from a TOML file.
    #[staticmethod]
    fn load(path: PathBuf) -> PyResult<Self> {
        core::Profile::load(path).map(|inner| Self { inner }).map_err(value_error)
    }

    /// Parse a profile from TOML text.
    #[staticmethod]
    fn from_toml(text: &str) -> PyResult<Self> {
        core::Profile::from_toml(text).map(|inner| Self { inner }).map_err(value_error)
    }

    /// One of the profiles shipped with ja4ke (see `builtin_profiles()`).
    #[staticmethod]
    fn builtin(name: &str) -> PyResult<Self> {
        match core::builtin_profile(name) {
            Ok(inner) => Ok(Self { inner }),
            Err(core::ProfileError::UnknownBuiltin(n)) => {
                Err(PyKeyError::new_err(format!("no built-in profile named {n:?}")))
            }
            Err(e) => Err(value_error(e)),
        }
    }

    #[getter]
    fn name(&self) -> &str {
        &self.inner.meta.name
    }

    #[getter]
    fn browser(&self) -> &str {
        &self.inner.meta.browser
    }

    #[getter]
    fn version(&self) -> &str {
        &self.inner.meta.version
    }

    #[getter]
    fn user_agent(&self) -> Option<&str> {
        self.inner.meta.user_agent.as_deref()
    }

    #[getter]
    fn verified(&self) -> bool {
        self.inner.meta.verified
    }

    /// The JA4 fingerprint this profile produces.
    fn ja4(&self) -> String {
        self.inner.ja4().fingerprint()
    }

    /// JA4 before hashing, to see exactly which values differ.
    fn ja4_r(&self) -> String {
        self.inner.ja4().raw()
    }

    /// Akamai HTTP/2 fingerprint, or None if the profile has no http2 section.
    fn akamai_h2(&self) -> Option<String> {
        self.inner.akamai_h2()
    }

    /// Inconsistencies a server could notice; an empty list means none were found.
    fn validate(&self) -> Vec<String> {
        self.inner.validate()
    }

    fn to_toml(&self) -> String {
        self.inner.to_toml()
    }

    fn __repr__(&self) -> String {
        format!(
            "<Profile {} ({} {}) ja4={}>",
            self.inner.meta.name,
            self.inner.meta.browser,
            self.inner.meta.version,
            self.inner.ja4().fingerprint()
        )
    }
}

/// Names of the profiles shipped with ja4ke.
#[pyfunction]
fn builtin_profiles() -> Vec<&'static str> {
    core::builtin_profile_names()
}

/// JA4 of a raw ClientHello (TLS records as read from a socket, or the bare
/// handshake message).
#[pyfunction]
fn ja4_from_client_hello(data: &[u8]) -> PyResult<String> {
    core::ClientHello::parse(data)
        .map(|h| h.ja4().fingerprint())
        .map_err(value_error)
}

/// A response as the Rust core returns it; `ja4ke.Response` wraps it.
#[pyclass(name = "RawResponse", module = "ja4ke", frozen)]
struct PyRawResponse {
    #[pyo3(get)]
    status: u16,
    #[pyo3(get)]
    url: String,
    #[pyo3(get)]
    http_version: &'static str,
    #[pyo3(get)]
    headers: Vec<(String, String)>,
    #[pyo3(get)]
    history: Vec<String>,
    body: Vec<u8>,
}

#[pymethods]
impl PyRawResponse {
    #[getter]
    fn content<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.body)
    }
}

impl From<ja4ke_client::Response> for PyRawResponse {
    fn from(r: ja4ke_client::Response) -> Self {
        Self { status: r.status, url: r.url, http_version: r.http_version, headers: r.headers, history: r.history, body: r.body }
    }
}

/// The Rust session behind `ja4ke.Session` and `ja4ke.AsyncSession`.
#[pyclass(name = "RawSession", module = "ja4ke", frozen)]
struct PySession {
    inner: Session,
}

fn request_options(
    kind: &str,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    referer: Option<String>,
) -> PyResult<RequestOptions> {
    let kind = match kind {
        "navigate" => RequestKind::Navigate,
        "fetch" => RequestKind::Fetch,
        other => return Err(PyValueError::new_err(format!("kind must be 'navigate' or 'fetch', not {other:?}"))),
    };
    Ok(RequestOptions { kind, headers, body, referer })
}

#[pymethods]
impl PySession {
    #[new]
    #[pyo3(signature = (profile, proxy=None, verify=true, timeout=30.0, follow_redirects=true, max_redirects=10))]
    fn new(
        profile: &Bound<'_, PyAny>,
        proxy: Option<String>,
        verify: bool,
        timeout: f64,
        follow_redirects: bool,
        max_redirects: usize,
    ) -> PyResult<Self> {
        let profile = if let Ok(p) = profile.cast::<PyProfile>() {
            p.get().inner.clone()
        } else {
            PyProfile::builtin(&profile.extract::<String>()?)?.inner
        };
        if !(timeout.is_finite() && timeout > 0.0) {
            return Err(PyValueError::new_err("timeout must be a positive number of seconds"));
        }
        let config = SessionConfig {
            verify,
            proxy,
            timeout: Duration::from_secs_f64(timeout),
            follow_redirects,
            max_redirects,
        };
        let inner = Session::new(profile, config).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Blocking request; other Python threads keep running meanwhile.
    #[pyo3(signature = (method, url, headers, body, kind, referer))]
    fn request(
        &self,
        py: Python<'_>,
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        kind: &str,
        referer: Option<String>,
    ) -> PyResult<PyRawResponse> {
        let opts = request_options(kind, headers, body, referer)?;
        let session = self.inner.clone();
        py.detach(|| {
            pyo3_async_runtimes::tokio::get_runtime().block_on(session.request(&method, &url, opts))
        })
        .map(PyRawResponse::from)
        .map_err(request_error)
    }

    /// Same as `request`, as an awaitable for asyncio.
    #[pyo3(signature = (method, url, headers, body, kind, referer))]
    fn request_async<'py>(
        &self,
        py: Python<'py>,
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        kind: &str,
        referer: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let opts = request_options(kind, headers, body, referer)?;
        let session = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            session.request(&method, &url, opts).await.map(PyRawResponse::from).map_err(request_error)
        })
    }

    /// (name, value, domain, path) for each cookie in the jar.
    fn cookies(&self) -> Vec<(String, String, String, String)> {
        self.inner.cookies().into_iter().map(|c| (c.name, c.value, c.domain, c.path)).collect()
    }

    fn set_cookie(&self, url: &str, set_cookie: &str) -> PyResult<()> {
        self.inner.set_cookie(url, set_cookie).map_err(request_error)
    }

    fn clear_cookies(&self) {
        self.inner.clear_cookies()
    }

    fn save_cookies(&self) -> PyResult<String> {
        self.inner.save_cookies().map_err(request_error)
    }

    fn load_cookies(&self, json: &str) -> PyResult<()> {
        self.inner.load_cookies(json).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[getter]
    fn profile(&self) -> PyProfile {
        PyProfile { inner: self.inner.profile().clone() }
    }
}

#[pymodule]
fn _ja4ke(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyProfile>()?;
    m.add_class::<PySession>()?;
    m.add_class::<PyRawResponse>()?;
    let py = m.py();
    m.add("RequestError", py.get_type::<RequestError>())?;
    m.add("Timeout", py.get_type::<Timeout>())?;
    m.add("ProxyError", py.get_type::<ProxyError>())?;
    m.add("TLSError", py.get_type::<TLSError>())?;
    m.add("TooManyRedirects", py.get_type::<TooManyRedirects>())?;
    m.add_function(wrap_pyfunction!(builtin_profiles, m)?)?;
    m.add_function(wrap_pyfunction!(ja4_from_client_hello, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
