//! Python bindings for ja4ke (module `ja4ke._ja4ke`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ja4ke_client::{
    Body, ClientCert, ClientError, Message, RequestKind, RequestOptions, Session, SessionConfig,
    StreamingResponse, WebSocket, WebSocketOptions,
};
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
create_exception!(ja4ke, JSError, PyException, "JavaScript in run_js threw, ran too long or used too much memory.");

/// Runs JavaScript in QuickJS (the language only: no DOM, network or timers)
/// and returns the JSON text of the last value, or None for undefined.
#[pyfunction]
#[pyo3(signature = (script, expression=None, timeout=5.0, memory_limit=64 * 1024 * 1024))]
fn run_js_json(
    py: Python<'_>,
    script: String,
    expression: Option<String>,
    timeout: f64,
    memory_limit: usize,
) -> PyResult<Option<String>> {
    let timeout = seconds("timeout", timeout)?;
    py.detach(|| ja4ke_client::js::run(&script, expression.as_deref(), timeout, memory_limit))
        .map_err(JSError::new_err)
}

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

    /// windows, macos, linux, android, ios (None if not recorded).
    #[getter]
    fn platform(&self) -> Option<&str> {
        self.inner.meta.platform.as_deref()
    }

    /// The captured headers, in order, for "navigate" (a page load) or
    /// "fetch" (a script request).
    fn headers(&self, kind: &str) -> PyResult<Vec<(String, String)>> {
        let Some(h) = &self.inner.headers else { return Ok(Vec::new()) };
        match kind {
            "navigate" => Ok(h.navigate.clone()),
            "fetch" => Ok(h.fetch.clone()),
            other => Err(PyValueError::new_err(format!("kind must be navigate or fetch, not {other:?}"))),
        }
    }

    /// How `other` differs from this profile, one line per difference
    /// (GREASE and shuffled extension order ignored); [] if the same.
    fn diff(&self, other: &PyProfile) -> Vec<String> {
        self.inner.diff(&other.inner)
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

fn seconds(name: &str, value: f64) -> PyResult<Duration> {
    if value.is_finite() && value > 0.0 {
        Ok(Duration::from_secs_f64(value))
    } else {
        Err(PyValueError::new_err(format!("{name} must be a positive number of seconds")))
    }
}

#[allow(clippy::too_many_arguments)]
fn request_options(
    kind: &str,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    referer: Option<String>,
    timeout: Option<f64>,
    follow_redirects: Option<bool>,
    proxy: Option<String>,
) -> PyResult<RequestOptions> {
    let kind = match kind {
        "navigate" => RequestKind::Navigate,
        "fetch" => RequestKind::Fetch,
        other => return Err(PyValueError::new_err(format!("kind must be 'navigate' or 'fetch', not {other:?}"))),
    };
    Ok(RequestOptions {
        kind,
        headers,
        body,
        referer,
        timeout: timeout.map(|t| seconds("timeout", t)).transpose()?,
        follow_redirects,
        proxy,
    })
}

/// A response whose body is read in pieces (`ja4ke.StreamResponse` wraps it).
#[pyclass(name = "RawStream", module = "ja4ke", frozen)]
struct PyRawStream {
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
    body: Arc<tokio::sync::Mutex<Option<Body>>>,
}

impl From<StreamingResponse> for PyRawStream {
    fn from(r: StreamingResponse) -> Self {
        Self {
            status: r.status,
            url: r.url,
            http_version: r.http_version,
            headers: r.headers,
            history: r.history,
            body: Arc::new(tokio::sync::Mutex::new(Some(r.body))),
        }
    }
}

async fn next_chunk(body: Arc<tokio::sync::Mutex<Option<Body>>>) -> Result<Option<Vec<u8>>, ClientError> {
    let mut guard = body.lock().await;
    let Some(b) = guard.as_mut() else { return Ok(None) };
    let chunk = b.chunk().await;
    if !matches!(chunk, Ok(Some(_))) {
        *guard = None; // ended, failed: release the connection
    }
    chunk
}

#[pymethods]
impl PyRawStream {
    /// The next decoded piece of the body, or None at the end (blocking).
    fn next_chunk<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let body = self.body.clone();
        let chunk = py
            .detach(|| pyo3_async_runtimes::tokio::get_runtime().block_on(next_chunk(body)))
            .map_err(request_error)?;
        Ok(chunk.map(|c| PyBytes::new(py, &c)))
    }

    /// Awaitable form of `next_chunk`.
    fn next_chunk_async<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let body = self.body.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let chunk = next_chunk(body).await.map_err(request_error)?;
            Ok(chunk.map(|c| Python::attach(|py| PyBytes::new(py, &c).unbind())))
        })
    }

    /// Stops reading; the server's stream is cancelled.
    fn close(&self) {
        if let Ok(mut guard) = self.body.try_lock() {
            *guard = None;
        }
    }
}

#[pyclass(name = "RawWebSocket", module = "ja4ke", frozen)]
struct PyRawWebSocket {
    inner: Arc<WebSocket>,
    /// The subprotocol the server picked.
    #[pyo3(get)]
    protocol: Option<String>,
    /// The server's Sec-WebSocket-Extensions answer.
    #[pyo3(get)]
    extensions: Option<String>,
}

impl PyRawWebSocket {
    fn from(ws: WebSocket) -> Self {
        Self {
            protocol: ws.protocol.clone(),
            extensions: ws.extensions.clone(),
            inner: Arc::new(ws),
        }
    }
}

/// ("text", str) | ("binary", bytes) | ("close", (code, reason) | None) | None after the close.
fn message_to_py(py: Python<'_>, m: Option<Message>) -> PyResult<Py<PyAny>> {
    Ok(match m {
        None => py.None(),
        Some(Message::Text(t)) => ("text", t).into_pyobject(py)?.into_any().unbind(),
        Some(Message::Binary(b)) => ("binary", PyBytes::new(py, &b)).into_pyobject(py)?.into_any().unbind(),
        Some(Message::Close(c)) => ("close", c).into_pyobject(py)?.into_any().unbind(),
    })
}

async fn ws_recv(ws: Arc<WebSocket>, timeout: Option<Duration>) -> Result<Option<Message>, ClientError> {
    match timeout {
        Some(t) => tokio::time::timeout(t, ws.recv()).await.map_err(|_| ClientError::Timeout(t))?,
        None => ws.recv().await,
    }
}

fn block_on<T: Send>(py: Python<'_>, f: impl std::future::Future<Output = T> + Send) -> T {
    py.detach(|| pyo3_async_runtimes::tokio::get_runtime().block_on(f))
}

#[pymethods]
impl PyRawWebSocket {
    fn send_text(&self, py: Python<'_>, text: String) -> PyResult<()> {
        let ws = self.inner.clone();
        block_on(py, async move { ws.send_text(&text).await }).map_err(request_error)
    }

    fn send_bytes(&self, py: Python<'_>, data: Vec<u8>) -> PyResult<()> {
        let ws = self.inner.clone();
        block_on(py, async move { ws.send_binary(&data).await }).map_err(request_error)
    }

    fn ping(&self, py: Python<'_>, data: Vec<u8>) -> PyResult<()> {
        let ws = self.inner.clone();
        block_on(py, async move { ws.ping(&data).await }).map_err(request_error)
    }

    #[pyo3(signature = (timeout=None))]
    fn recv(&self, py: Python<'_>, timeout: Option<f64>) -> PyResult<Py<PyAny>> {
        let t = timeout.map(|t| seconds("timeout", t)).transpose()?;
        let ws = self.inner.clone();
        let m = block_on(py, ws_recv(ws, t)).map_err(request_error)?;
        message_to_py(py, m)
    }

    #[pyo3(signature = (code=1000, reason=String::new()))]
    fn close(&self, py: Python<'_>, code: u16, reason: String) -> PyResult<()> {
        let ws = self.inner.clone();
        block_on(py, async move { ws.close(code, &reason).await }).map_err(request_error)
    }

    fn send_text_async<'py>(&self, py: Python<'py>, text: String) -> PyResult<Bound<'py, PyAny>> {
        let ws = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            ws.send_text(&text).await.map_err(request_error)
        })
    }

    fn send_bytes_async<'py>(&self, py: Python<'py>, data: Vec<u8>) -> PyResult<Bound<'py, PyAny>> {
        let ws = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            ws.send_binary(&data).await.map_err(request_error)
        })
    }

    #[pyo3(signature = (timeout=None))]
    fn recv_async<'py>(&self, py: Python<'py>, timeout: Option<f64>) -> PyResult<Bound<'py, PyAny>> {
        let t = timeout.map(|t| seconds("timeout", t)).transpose()?;
        let ws = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            let m = ws_recv(ws, t).await.map_err(request_error)?;
            Python::attach(|py| message_to_py(py, m))
        })
    }

    #[pyo3(signature = (code=1000, reason=String::new()))]
    fn close_async<'py>(&self, py: Python<'py>, code: u16, reason: String) -> PyResult<Bound<'py, PyAny>> {
        let ws = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            ws.close(code, &reason).await.map_err(request_error)
        })
    }
}

fn ws_options(
    protocols: Vec<String>,
    origin: Option<String>,
    headers: Vec<(String, String)>,
    proxy: Option<String>,
    timeout: Option<f64>,
) -> PyResult<WebSocketOptions> {
    Ok(WebSocketOptions {
        protocols,
        origin,
        headers,
        proxy,
        timeout: timeout.map(|t| seconds("timeout", t)).transpose()?,
    })
}

#[pymethods]
impl PySession {
    #[new]
    #[pyo3(signature = (profile, proxy=None, verify=true, timeout=30.0, follow_redirects=true, max_redirects=10, retries=0, resume_sessions=true, cert=None, http3="auto"))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        profile: &Bound<'_, PyAny>,
        proxy: Option<String>,
        verify: bool,
        timeout: f64,
        follow_redirects: bool,
        max_redirects: usize,
        retries: u32,
        resume_sessions: bool,
        cert: Option<(PathBuf, PathBuf)>,
        http3: &str,
    ) -> PyResult<Self> {
        let http3 = match http3 {
            "auto" => ja4ke_client::Http3Mode::Auto,
            "always" => ja4ke_client::Http3Mode::Always,
            "off" => ja4ke_client::Http3Mode::Off,
            other => return Err(PyValueError::new_err(format!("http3 must be \"auto\", \"always\" or \"off\", not {other:?}"))),
        };
        let profile = if let Ok(p) = profile.cast::<PyProfile>() {
            p.get().inner.clone()
        } else {
            PyProfile::builtin(&profile.extract::<String>()?)?.inner
        };
        let config = SessionConfig {
            verify,
            proxy,
            timeout: seconds("timeout", timeout)?,
            follow_redirects,
            max_redirects,
            retries,
            resume_sessions,
            client_cert: cert.map(|(cert_chain, private_key)| ClientCert { cert_chain, private_key }),
            http3,
        };
        let inner = Session::new(profile, config).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Blocking request; other Python threads keep running meanwhile.
    #[pyo3(signature = (method, url, headers, body, kind, referer, timeout=None, follow_redirects=None, proxy=None))]
    #[allow(clippy::too_many_arguments)]
    fn request(
        &self,
        py: Python<'_>,
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        kind: &str,
        referer: Option<String>,
        timeout: Option<f64>,
        follow_redirects: Option<bool>,
        proxy: Option<String>,
    ) -> PyResult<PyRawResponse> {
        let opts = request_options(kind, headers, body, referer, timeout, follow_redirects, proxy)?;
        let session = self.inner.clone();
        py.detach(|| {
            pyo3_async_runtimes::tokio::get_runtime().block_on(session.request(&method, &url, opts))
        })
        .map(PyRawResponse::from)
        .map_err(request_error)
    }

    /// Same as `request`, as an awaitable for asyncio.
    #[pyo3(signature = (method, url, headers, body, kind, referer, timeout=None, follow_redirects=None, proxy=None))]
    #[allow(clippy::too_many_arguments)]
    fn request_async<'py>(
        &self,
        py: Python<'py>,
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        kind: &str,
        referer: Option<String>,
        timeout: Option<f64>,
        follow_redirects: Option<bool>,
        proxy: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let opts = request_options(kind, headers, body, referer, timeout, follow_redirects, proxy)?;
        let session = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            session.request(&method, &url, opts).await.map(PyRawResponse::from).map_err(request_error)
        })
    }

    /// Like `request`, but returns once the headers arrive; read the body from
    /// the returned stream.
    #[pyo3(signature = (method, url, headers, body, kind, referer, timeout=None, follow_redirects=None, proxy=None))]
    #[allow(clippy::too_many_arguments)]
    fn stream(
        &self,
        py: Python<'_>,
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        kind: &str,
        referer: Option<String>,
        timeout: Option<f64>,
        follow_redirects: Option<bool>,
        proxy: Option<String>,
    ) -> PyResult<PyRawStream> {
        let opts = request_options(kind, headers, body, referer, timeout, follow_redirects, proxy)?;
        let session = self.inner.clone();
        py.detach(|| {
            pyo3_async_runtimes::tokio::get_runtime().block_on(session.request_streaming(&method, &url, opts))
        })
        .map(PyRawStream::from)
        .map_err(request_error)
    }

    /// Awaitable form of `stream`.
    #[pyo3(signature = (method, url, headers, body, kind, referer, timeout=None, follow_redirects=None, proxy=None))]
    #[allow(clippy::too_many_arguments)]
    fn stream_async<'py>(
        &self,
        py: Python<'py>,
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
        kind: &str,
        referer: Option<String>,
        timeout: Option<f64>,
        follow_redirects: Option<bool>,
        proxy: Option<String>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let opts = request_options(kind, headers, body, referer, timeout, follow_redirects, proxy)?;
        let session = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            session.request_streaming(&method, &url, opts).await.map(PyRawStream::from).map_err(request_error)
        })
    }

    /// Opens a WebSocket like a script on `origin` would.
    #[pyo3(signature = (url, protocols=Vec::new(), origin=None, headers=Vec::new(), proxy=None, timeout=None))]
    fn websocket(
        &self,
        py: Python<'_>,
        url: String,
        protocols: Vec<String>,
        origin: Option<String>,
        headers: Vec<(String, String)>,
        proxy: Option<String>,
        timeout: Option<f64>,
    ) -> PyResult<PyRawWebSocket> {
        let opts = ws_options(protocols, origin, headers, proxy, timeout)?;
        let session = self.inner.clone();
        block_on(py, async move { session.websocket(&url, opts).await })
            .map(PyRawWebSocket::from)
            .map_err(request_error)
    }

    /// Awaitable form of `websocket`.
    #[pyo3(signature = (url, protocols=Vec::new(), origin=None, headers=Vec::new(), proxy=None, timeout=None))]
    #[allow(clippy::too_many_arguments)]
    fn websocket_async<'py>(
        &self,
        py: Python<'py>,
        url: String,
        protocols: Vec<String>,
        origin: Option<String>,
        headers: Vec<(String, String)>,
        proxy: Option<String>,
        timeout: Option<f64>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let opts = ws_options(protocols, origin, headers, proxy, timeout)?;
        let session = self.inner.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            session.websocket(&url, opts).await.map(PyRawWebSocket::from).map_err(request_error)
        })
    }

    /// Closes idle connections and forgets TLS sessions; cookies stay.
    fn close(&self) {
        self.inner.close()
    }

    /// Closes idle connections but keeps TLS sessions for resumption.
    fn close_connections(&self) {
        self.inner.close_connections()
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

#[pymodule(gil_used = false)]
fn _ja4ke(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyProfile>()?;
    m.add_class::<PySession>()?;
    m.add_class::<PyRawResponse>()?;
    m.add_class::<PyRawStream>()?;
    m.add_class::<PyRawWebSocket>()?;
    m.add_function(wrap_pyfunction!(run_js_json, m)?)?;

    let py = m.py();
    m.add("RequestError", py.get_type::<RequestError>())?;
    m.add("Timeout", py.get_type::<Timeout>())?;
    m.add("ProxyError", py.get_type::<ProxyError>())?;
    m.add("TLSError", py.get_type::<TLSError>())?;
    m.add("TooManyRedirects", py.get_type::<TooManyRedirects>())?;
    m.add("JSError", py.get_type::<JSError>())?;
    m.add_function(wrap_pyfunction!(builtin_profiles, m)?)?;
    m.add_function(wrap_pyfunction!(ja4_from_client_hello, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
