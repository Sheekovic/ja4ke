//! A browser-like session: one profile, one cookie jar, one proxy, reused
//! HTTP/2 connections, and the headers a browser would send for each request.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use cookie_store::{CookieStore, RawCookie};
use http::header::{HeaderName, HeaderValue};
use http2::client::SendRequest;
use ja4ke_core::Profile;
use url::Url;

use crate::error::{ClientError, Result};
use crate::net::{self, Proxy};
use crate::tls::TlsConnector;
use crate::{decode, h1, h2conn};

#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Check server certificates (Mozilla's roots). Turn off only for testing.
    pub verify: bool,
    /// `http://`, `socks5://` or `socks5h://` proxy, with optional `user:pass@`.
    pub proxy: Option<String>,
    /// Limit for each request, redirects included.
    pub timeout: Duration,
    pub follow_redirects: bool,
    pub max_redirects: usize,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            verify: true,
            proxy: None,
            timeout: Duration::from_secs(30),
            follow_redirects: true,
            max_redirects: 10,
        }
    }
}

/// What kind of browser request to imitate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequestKind {
    /// A page load: typing a URL, clicking a link, submitting a form.
    #[default]
    Navigate,
    /// A script `fetch()` / XHR from a page.
    Fetch,
}

#[derive(Debug, Clone, Default)]
pub struct RequestOptions {
    pub kind: RequestKind,
    /// Extra headers. A header the profile already sends keeps its position and
    /// takes this value; new ones go where Chrome puts request-specific headers.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// The page this request comes from. Without it a navigation looks typed
    /// into the address bar (`sec-fetch-site: none`) and a fetch looks sent
    /// from a page on the same origin.
    pub referer: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    /// Final URL, after redirects.
    pub url: String,
    pub http_version: &'static str,
    pub headers: Vec<(String, String)>,
    /// Decoded body (gzip, br, zstd, deflate undone).
    pub body: Vec<u8>,
    /// URLs that redirected, in order.
    pub history: Vec<String>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// A cookie in the session's jar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieInfo {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
}

struct Inner {
    profile: Profile,
    tls: TlsConnector,
    proxy: Option<Proxy>,
    config: SessionConfig,
    cookies: Mutex<CookieStore>,
    /// Open HTTP/2 connections by `host:port`.
    h2: tokio::sync::Mutex<HashMap<String, SendRequest<Bytes>>>,
}

/// Cheap to clone; clones share cookies and connections.
#[derive(Clone)]
pub struct Session {
    inner: Arc<Inner>,
}

impl Session {
    pub fn new(profile: Profile, config: SessionConfig) -> Result<Self> {
        let tls = TlsConnector::new(&profile, config.verify)?;
        let proxy = config.proxy.as_deref().map(Proxy::parse).transpose()?;
        Ok(Self {
            inner: Arc::new(Inner {
                profile,
                tls,
                proxy,
                config,
                cookies: Mutex::new(CookieStore::default()),
                h2: tokio::sync::Mutex::new(HashMap::new()),
            }),
        })
    }

    pub fn profile(&self) -> &Profile {
        &self.inner.profile
    }

    /// Sends a request like the profile's browser would, following redirects.
    pub async fn request(&self, method: &str, url: &str, opts: RequestOptions) -> Result<Response> {
        let mut url = Url::parse(url).map_err(|_| ClientError::InvalidUrl(url.to_string()))?;
        let mut method = method.to_ascii_uppercase();
        let mut body = opts.body.map(Bytes::from);
        let mut extra = opts.headers;
        let initiator = match (&opts.referer, opts.kind) {
            (Some(r), _) => Some(Url::parse(r).map_err(|_| ClientError::InvalidUrl(r.clone()))?),
            (None, RequestKind::Fetch) => Some(origin_page(&url)),
            (None, RequestKind::Navigate) => None,
        };
        let mut site = sec_fetch_site(initiator.as_ref(), &url);
        let mut history = Vec::new();
        let timeout = self.inner.config.timeout;

        loop {
            let headers = self.build_headers(
                opts.kind,
                &method,
                &url,
                initiator.as_ref(),
                site,
                body.as_ref().map(|b| b.len()),
                &extra,
            );
            let send = self.send_once(&method, &url, &headers, body.clone());
            let (status, resp_headers, raw_body, version) = tokio::time::timeout(timeout, send)
                .await
                .map_err(|_| ClientError::Timeout(timeout))??;
            self.store_cookies(&url, &resp_headers);

            let location = resp_headers
                .iter()
                .find(|(n, _)| n == "location")
                .map(|(_, v)| v.clone());
            if let (true, true, Some(loc)) = (
                self.inner.config.follow_redirects,
                matches!(status, 301 | 302 | 303 | 307 | 308),
                location,
            ) {
                if history.len() >= self.inner.config.max_redirects {
                    return Err(ClientError::TooManyRedirects(
                        self.inner.config.max_redirects,
                    ));
                }
                let next = url
                    .join(&loc)
                    .map_err(|_| ClientError::InvalidUrl(loc.clone()))?;
                history.push(url.to_string());
                if status == 303 && method != "HEAD"
                    || matches!(status, 301 | 302) && method == "POST"
                {
                    method = "GET".into();
                    body = None;
                    extra.retain(|(n, _)| !n.eq_ignore_ascii_case("content-type"));
                }
                // A redirect chain is as "far" as its farthest hop (Fetch Metadata spec).
                if initiator.is_some() {
                    site = site.max(sec_fetch_site(initiator.as_ref(), &next));
                }
                url = next;
                continue;
            }

            let encoding = resp_headers
                .iter()
                .find(|(n, _)| n == "content-encoding")
                .map(|(_, v)| v.as_str());
            let body = decode::decode(encoding, raw_body)?;
            return Ok(Response {
                status,
                url: url.to_string(),
                http_version: version,
                headers: resp_headers,
                body,
                history,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_headers(
        &self,
        kind: RequestKind,
        method: &str,
        url: &Url,
        initiator: Option<&Url>,
        site: Site,
        body_len: Option<usize>,
        extra: &[(String, String)],
    ) -> Vec<(String, String)> {
        let (mut list, hint) = self
            .inner
            .profile
            .headers
            .as_ref()
            .map(|h| match kind {
                RequestKind::Navigate => (h.navigate.clone(), h.navigate_order.as_slice()),
                RequestKind::Fetch => (h.fetch.clone(), h.fetch_order.as_slice()),
            })
            .unwrap_or_default();
        // Where to put a header the base list lacks: where the captured
        // browser put it (`hint`), else next to Chrome's usual neighbours.
        let place =
            |list: &mut Vec<(String, String)>, item: (String, String), fallback: &[&str]| {
                if !place_by_hint(list, hint, &item) {
                    insert_before(list, fallback, item);
                }
            };

        set_value(&mut list, "sec-fetch-site", site.as_str());
        if let Some(referer) = initiator.and_then(|i| referer_value(i, url)) {
            place(&mut list, ("referer".into(), referer), &["accept-encoding"]);
        }
        let unsafe_method = method != "GET" && method != "HEAD";
        let needs_origin = match kind {
            RequestKind::Fetch => unsafe_method || site != Site::SameOrigin,
            RequestKind::Navigate => method == "POST",
        };
        if needs_origin {
            let origin = initiator
                .map(|i| i.origin().ascii_serialization())
                .unwrap_or_else(|| "null".into());
            place(
                &mut list,
                ("origin".into(), origin),
                &["sec-fetch-site", "accept-encoding"],
            );
        }
        if let Some(n) = body_len {
            let item = ("content-length".to_string(), n.to_string());
            if !place_by_hint(&mut list, hint, &item) {
                list.insert(0, item);
            }
        }
        let cookie = self.cookie_header(url);
        if !cookie.is_empty() {
            place(&mut list, ("cookie".into(), cookie), &["priority"]);
        }
        for (name, value) in extra {
            let name = name.to_ascii_lowercase();
            if name == "host" {
                continue;
            }
            match list.iter_mut().find(|(n, _)| *n == name) {
                Some(entry) => entry.1 = value.clone(),
                None => place(
                    &mut list,
                    (name, value.clone()),
                    &["accept-encoding", "priority"],
                ),
            }
        }
        // The hints were measured on a fetch() POST with a body and on a GET page
        // load. For requests of that shape, follow the measured order for every
        // header: Safari reorders even its usual headers on a POST.
        let same_shape = match kind {
            RequestKind::Fetch => body_len.is_some(),
            RequestKind::Navigate => body_len.is_none(),
        };
        if same_shape {
            order_by_hint(&mut list, hint);
        }
        list
    }

    async fn send_once(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: Option<Bytes>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>, &'static str)> {
        let host = url
            .host_str()
            .ok_or_else(|| ClientError::InvalidUrl(url.to_string()))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = url
            .port_or_known_default()
            .ok_or_else(|| ClientError::InvalidUrl(url.to_string()))?;
        let proxy = self.inner.proxy.as_ref();

        match url.scheme() {
            "http" => {
                let mut tcp = net::connect(proxy, host, port).await?;
                let r = h1::send(&mut tcp, method, url, headers, body.as_deref()).await?;
                Ok((r.status, r.headers, r.body, "HTTP/1.1"))
            }
            "https" => {
                let key = format!("{host}:{port}");
                let pooled = self.inner.h2.lock().await.get(&key).cloned();
                if let Some(sender) = pooled {
                    match h2_request(&sender, method, url, headers, body.clone()).await {
                        Ok(r) => return Ok(r),
                        // The connection went away: retry once on a new one, but
                        // only when repeating the request is harmless.
                        Err(e) => {
                            self.inner.h2.lock().await.remove(&key);
                            if !matches!(method, "GET" | "HEAD" | "OPTIONS") {
                                return Err(e);
                            }
                        }
                    }
                }
                let tcp = net::connect(proxy, host, port).await?;
                let mut tls = self.inner.tls.connect_async(host, tcp).await?;
                if tls.ssl().selected_alpn_protocol() == Some(b"h2".as_slice()) {
                    let sender = h2conn::handshake(self.inner.profile.http2.as_ref(), tls).await?;
                    self.inner.h2.lock().await.insert(key, sender.clone());
                    h2_request(&sender, method, url, headers, body).await
                } else {
                    let r = h1::send(&mut tls, method, url, headers, body.as_deref()).await?;
                    Ok((r.status, r.headers, r.body, "HTTP/1.1"))
                }
            }
            other => Err(ClientError::InvalidUrl(format!(
                "unsupported scheme {other:?} in {url}"
            ))),
        }
    }

    fn cookie_header(&self, url: &Url) -> String {
        let store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        store
            .get_request_values(url)
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn store_cookies(&self, url: &Url, headers: &[(String, String)]) {
        let mut store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        for (_, value) in headers.iter().filter(|(n, _)| n == "set-cookie") {
            if let Ok(cookie) = RawCookie::parse(value.clone()) {
                let _ = store.insert_raw(&cookie, url);
            }
        }
    }

    /// Cookies currently in the jar (expired ones left out).
    pub fn cookies(&self) -> Vec<CookieInfo> {
        let store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        store
            .iter_unexpired()
            .map(|c| CookieInfo {
                name: c.name().to_string(),
                value: c.value().to_string(),
                domain: c.domain().unwrap_or_default().to_string(),
                path: c.path().unwrap_or("/").to_string(),
            })
            .collect()
    }

    /// Adds a cookie as if `url` had sent `set_cookie` (a `Set-Cookie` value).
    pub fn set_cookie(&self, url: &str, set_cookie: &str) -> Result<()> {
        let url = Url::parse(url).map_err(|_| ClientError::InvalidUrl(url.to_string()))?;
        let cookie = RawCookie::parse(set_cookie.to_string())
            .map_err(|e| ClientError::Cookies(e.to_string()))?;
        let mut store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        store
            .insert_raw(&cookie, &url)
            .map_err(|e| ClientError::Cookies(e.to_string()))?;
        Ok(())
    }

    pub fn clear_cookies(&self) {
        self.inner
            .cookies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// The whole jar as JSON, session cookies included, to resume later.
    pub fn save_cookies(&self) -> Result<String> {
        let store = self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        cookie_store::serde::json::save_incl_expired_and_nonpersistent(&store, &mut out)
            .map_err(|e| ClientError::Cookies(e.to_string()))?;
        String::from_utf8(out).map_err(|e| ClientError::Cookies(e.to_string()))
    }

    /// Replaces the jar with one saved by [`Session::save_cookies`].
    pub fn load_cookies(&self, json: &str) -> Result<()> {
        let loaded = cookie_store::serde::json::load_all(json.as_bytes())
            .map_err(|e| ClientError::Cookies(e.to_string()))?;
        *self.inner.cookies.lock().unwrap_or_else(|e| e.into_inner()) = loaded;
        Ok(())
    }
}

async fn h2_request(
    sender: &SendRequest<Bytes>,
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: Option<Bytes>,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>, &'static str)> {
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let uri = format!("{}://{}{}", url.scheme(), h1::authority(url), path);
    let mut request = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(http::Version::HTTP_2)
        .body(())
        .map_err(|e| ClientError::Protocol(e.to_string()))?;
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| ClientError::Protocol(format!("invalid header name {name:?}")))?;
        let value = HeaderValue::from_str(value)
            .map_err(|_| ClientError::Protocol(format!("invalid value for header {name}")))?;
        request.headers_mut().append(name, value);
    }
    let (parts, body) = h2conn::send(sender, request, body).await?;
    let headers = parts
        .headers
        .iter()
        .map(|(n, v)| {
            (
                n.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    Ok((parts.status.as_u16(), headers, body.to_vec(), "HTTP/2"))
}

/// `sec-fetch-site` values, ordered from nearest to farthest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Site {
    None,
    SameOrigin,
    SameSite,
    CrossSite,
}

impl Site {
    pub fn as_str(self) -> &'static str {
        match self {
            Site::None => "none",
            Site::SameOrigin => "same-origin",
            Site::SameSite => "same-site",
            Site::CrossSite => "cross-site",
        }
    }
}

/// Registrable domain, approximated: the last two labels, or three when the
/// second-to-last is a short public suffix part such as `co.uk`.
fn registrable_domain(url: &Url) -> String {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    if matches!(url.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))) {
        return host;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    let keep = if n >= 3 && labels[n - 1].len() == 2 && labels[n - 2].len() <= 3 {
        3
    } else {
        2
    };
    labels[n.saturating_sub(keep)..].join(".")
}

pub fn sec_fetch_site(initiator: Option<&Url>, target: &Url) -> Site {
    match initiator {
        None => Site::None,
        Some(i) if i.origin() == target.origin() => Site::SameOrigin,
        Some(i)
            if i.scheme() == target.scheme()
                && registrable_domain(i) == registrable_domain(target) =>
        {
            Site::SameSite
        }
        Some(_) => Site::CrossSite,
    }
}

/// Referer under Chrome's default `strict-origin-when-cross-origin` policy.
pub fn referer_value(referer: &Url, target: &Url) -> Option<String> {
    if referer.scheme() == "https" && target.scheme() != "https" {
        return None;
    }
    if referer.origin() == target.origin() {
        let mut r = referer.clone();
        r.set_fragment(None);
        let _ = r.set_username("");
        let _ = r.set_password(None);
        Some(r.to_string())
    } else {
        Some(format!("{}/", referer.origin().ascii_serialization()))
    }
}

fn origin_page(url: &Url) -> Url {
    let mut page = url.clone();
    page.set_path("/");
    page.set_query(None);
    page.set_fragment(None);
    page
}

fn set_value(list: &mut [(String, String)], name: &str, value: &str) {
    if let Some(entry) = list.iter_mut().find(|(n, _)| n == name) {
        entry.1 = value.to_string();
    }
}

/// Inserts `item` where `hint` (a captured header order) shows it: before the
/// next header of `hint` already in `list`, or after the previous one. Returns
/// false when `hint` does not mention the header.
fn place_by_hint(
    list: &mut Vec<(String, String)>,
    hint: &[String],
    item: &(String, String),
) -> bool {
    let Some(i) = hint.iter().position(|n| *n == item.0) else {
        return false;
    };
    let pos_of = |name: &String| list.iter().position(|(n, _)| n == name);
    let at = match hint[i + 1..].iter().find_map(pos_of) {
        Some(next) => next,
        None => hint[..i]
            .iter()
            .rev()
            .find_map(pos_of)
            .map_or(list.len(), |prev| prev + 1),
    };
    list.insert(at, item.clone());
    true
}

/// Sorts `list` into `hint`'s order. A header `hint` lacks stays right after
/// the header it follows now.
fn order_by_hint(list: &mut Vec<(String, String)>, hint: &[String]) {
    if hint.is_empty() {
        return;
    }
    let mut last = None;
    let mut keyed: Vec<((Option<usize>, bool, usize), (String, String))> = Vec::with_capacity(list.len());
    for (i, item) in list.drain(..).enumerate() {
        let key = match hint.iter().position(|n| *n == item.0) {
            Some(pos) => {
                last = Some(pos);
                (Some(pos), false, i)
            }
            None => (last, true, i),
        };
        keyed.push((key, item));
    }
    keyed.sort_by_key(|(k, _)| *k);
    list.extend(keyed.into_iter().map(|(_, item)| item));
}

fn insert_before(list: &mut Vec<(String, String)>, anchors: &[&str], item: (String, String)) {
    let pos = anchors
        .iter()
        .find_map(|a| list.iter().position(|(n, _)| n == a))
        .unwrap_or(list.len());
    list.insert(pos, item);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn fetch_site_values() {
        let page = u("https://www.example.com/a");
        assert_eq!(sec_fetch_site(None, &page), Site::None);
        assert_eq!(
            sec_fetch_site(Some(&page), &u("https://www.example.com/b")),
            Site::SameOrigin
        );
        assert_eq!(
            sec_fetch_site(Some(&page), &u("https://api.example.com/")),
            Site::SameSite
        );
        assert_eq!(
            sec_fetch_site(Some(&page), &u("https://other.org/")),
            Site::CrossSite
        );
        assert_eq!(
            sec_fetch_site(Some(&u("https://a.bbc.co.uk/")), &u("https://b.bbc.co.uk/")),
            Site::SameSite
        );
        assert_eq!(
            sec_fetch_site(Some(&u("https://a.co.uk/")), &u("https://b.co.uk/")),
            Site::CrossSite
        );
    }

    #[test]
    fn referer_policy() {
        let page = u("https://shop.example/cart?id=1#top");
        assert_eq!(
            referer_value(&page, &u("https://shop.example/pay")).unwrap(),
            "https://shop.example/cart?id=1"
        );
        assert_eq!(
            referer_value(&page, &u("https://cdn.other/x.js")).unwrap(),
            "https://shop.example/"
        );
        assert_eq!(referer_value(&page, &u("http://shop.example/")), None);
    }

    #[test]
    fn headers_follow_profile_order() {
        let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
        let s = Session::new(profile.clone(), SessionConfig::default()).unwrap();
        s.set_cookie("https://example.com/", "sid=abc; Path=/")
            .unwrap();
        let url = u("https://example.com/next");
        let from = u("https://example.com/start");
        let list = s.build_headers(
            RequestKind::Navigate,
            "GET",
            &url,
            Some(&from),
            Site::SameOrigin,
            None,
            &[
                ("Accept-Language".into(), "ar-EG,ar;q=0.9".into()),
                ("x-test".into(), "1".into()),
            ],
        );
        let names: Vec<&str> = list.iter().map(|(n, _)| n.as_str()).collect();
        let base: Vec<&str> = profile
            .headers
            .as_ref()
            .unwrap()
            .navigate
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        // The profile's headers keep their relative order.
        let kept: Vec<&str> = names.iter().copied().filter(|n| base.contains(n)).collect();
        assert_eq!(kept, base);
        let get = |n: &str| list.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
        assert_eq!(get("sec-fetch-site"), Some("same-origin"));
        assert_eq!(get("referer"), Some("https://example.com/start"));
        assert_eq!(get("cookie"), Some("sid=abc"));
        assert_eq!(get("accept-language"), Some("ar-EG,ar;q=0.9"));
        let pos = |n: &str| names.iter().position(|k| *k == n).unwrap();
        assert!(pos("referer") < pos("accept-encoding"));
        assert!(pos("cookie") < pos("priority"));
        assert!(pos("x-test") < pos("accept-encoding"));
    }

    #[test]
    fn chrome_and_firefox_put_headers_where_they_were_seen_to() {
        for name in ["chrome-159-windows", "firefox-162-windows", "safari-26-macos"] {
            let profile = ja4ke_core::builtin_profile(name).unwrap();
            let hint = profile.headers.as_ref().unwrap().fetch_order.clone();
            let s = Session::new(profile, SessionConfig::default()).unwrap();
            s.set_cookie("https://example.com/", "sid=1; Path=/")
                .unwrap();
            let list = s.build_headers(
                RequestKind::Fetch,
                "POST",
                &u("https://example.com/api"),
                Some(&u("https://example.com/page")),
                Site::SameOrigin,
                Some(2),
                &[("Content-Type".into(), "application/json".into())],
            );
            let names: Vec<String> = list.iter().map(|(n, _)| n.clone()).collect();
            // Same headers as the real browser's POST, in the same order.
            assert_eq!(names, hint, "{name}");
        }
    }

    #[test]
    fn cookie_jar_round_trip() {
        let profile = ja4ke_core::builtin_profile("chrome-159-windows").unwrap();
        let s = Session::new(profile.clone(), SessionConfig::default()).unwrap();
        s.set_cookie("https://example.com/", "a=1; Path=/").unwrap();
        let saved = s.save_cookies().unwrap();
        let other = Session::new(profile, SessionConfig::default()).unwrap();
        other.load_cookies(&saved).unwrap();
        assert_eq!(other.cookies().len(), 1);
        assert_eq!(other.cookie_header(&u("https://example.com/x")), "a=1");
    }
}
