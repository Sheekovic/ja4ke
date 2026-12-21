---
name: ja4ke
description: Write Python code that fetches web pages, APIs, streams, WebSockets or HTTP/3 with ja4ke, an HTTP client that looks exactly like a real Chrome, Edge, Brave, Opera, Opera GX, Firefox, Safari or Samsung Internet, on desktop (Windows, macOS, Linux) or mobile (Android, iPhone, iPad) (TLS ClientHello, HTTP/2, HTTP/3, header order, cookies). Use when the user wants to scrape or automate a site that blocks requests/httpx/curl_cffi/tls-client, needs browser-grade TLS/JA4 fingerprints, per-session proxies, persistent browser-like sessions on a server without a GPU or browser, or a JavaScript challenge solved once in a real browser and then continued over plain HTTP.
---

# ja4ke

ja4ke ("ja-fake") is a Python library with a Rust core. Every request is sent
with a measured browser **profile**: the TLS ClientHello (JA4), HTTP/2
SETTINGS and frame order, HTTP/3 and QUIC transport parameters, header order
and values, and the browser's cookie, redirect and `sec-fetch-*` rules. No
browser runs for normal requests.

```bash
pip install -U ja4ke
```

(`-U` also upgrades an older install: new browser profiles ship with each
release.)

Wheels exist for Windows, macOS and Linux (glibc and musl, x86-64 and arm64),
Python 3.9+. Nothing else to install.

## Quick start

```python
import ja4ke

with ja4ke.Session("chrome-159-windows") as s:
    r = s.get("https://example.com/")
    print(r.status_code, r.http_version, r.headers.get("content-type"))
    data = s.get("https://example.com/api/items", referer="https://example.com/").json()
```

`ja4ke.builtin_profiles()` lists the profiles, each captured from the real
browser on that platform:

| Browser | Windows | macOS | Linux | Android | iPhone / iPad |
|---|---|---|---|---|---|
| Chrome | `chrome-159-windows` | `chrome-159-macos` | `chrome-159-linux` | `chrome-159-android`, `chrome-157-android` | `chrome-160-ios` |
| Firefox | `firefox-162-windows` | `firefox-162-macos` | `firefox-162-linux` | `firefox-162-android` | |
| Safari | | `safari-26-macos`, `safari-27-macos` | | | `safari-27-ios`, `safari-26-ios`, `safari-26-ipados` |
| Edge | `edge-159-windows` | | | | |
| Brave | `brave-159-windows` | | | | |
| Opera | `opera-142-windows` | | | | |
| Opera GX | `operagx-142-windows` | | | | |
| Samsung Internet | | | | `samsung-31-android` | |

How to choose:

- **Default**: `chrome-159-windows`, the most common browser on the web.
- **Match the story the traffic tells.** A mobile site, an app's web API or a
  mobile proxy (4G/5G IPs) wants a phone: `chrome-159-android`,
  `safari-27-ios` or `samsung-31-android`. A desktop or datacenter proxy
  fits a desktop profile better than a phone.
- **A site that blocks Chrome-like clients** can be tried with Firefox
  (`firefox-162-windows`) or Safari (`safari-26-macos`), whose TLS stacks
  are not Chromium's and give a different JA4.
- **HTTP/3**: every profile has the browser's QUIC fingerprint except
  `samsung-31-android`, which stays on HTTP/2.
- `chrome-baseline` is an uncaptured fallback; do not pick it.

Pick one per identity and keep it: a session that changes browser mid-way is
suspicious.

## Rules that keep the disguise intact

1. **One `Session` per identity.** It holds the cookie jar, the connection
   pool, TLS session tickets and the proxy, like one browser profile. Reuse
   it for every request of that identity instead of calling `ja4ke.get()`
   repeatedly (the module-level helpers open a fresh session each time).
2. **Do not override browser headers.** The profile already sends
   `user-agent`, `sec-ch-ua*`, `accept`, `accept-encoding`,
   `accept-language`, `sec-fetch-*` and `priority` in the right order. Pass
   only what a page script would add (`authorization`, `x-csrf-token`,
   `content-type` for raw bodies). A `ConsistencyWarning` means a header
   contradicts the profile: fix the header, do not silence the warning.
3. **Say what the browser is doing.** `kind="navigate"` is a page load (the
   default for most requests); `kind="fetch"` is a script's `fetch()` (the
   default with `json=` or `files=`). Set `referer=` to the page the request
   comes from: it drives `referer`, `origin` and `sec-fetch-site`.
4. **Language and region:** `Session(..., locale="de-DE")` (or a list)
   writes `accept-language` the way the browser does. Match it to the proxy's
   country.
5. **Proxies:** `proxy="http://user:pass@host:port"`, `socks5://` or
   `socks5h://` (DNS through the proxy). Per session, or per request with
   `proxy=`. A proxied session never uses HTTP/3, as browsers don't.

## Requests

```python
s = ja4ke.Session(
    "chrome-159-windows",
    proxy="socks5h://user:pass@1.2.3.4:1080",
    timeout=30,            # seconds, per request (redirects included)
    retries=2,             # network errors only, idempotent methods only
    locale="en-GB",
    headers={"x-app": "1"},  # added to every request
    auth=("user", "pass"),   # or ja4ke.BasicAuth / ja4ke.BearerAuth
    http3="auto",          # "auto" (after Alt-Svc, like the browser) | "always" | "off"
)
s.get(url, params={"q": "x"})
s.post(url, data={"a": "1"})                    # form
s.post(url, json={"a": 1})                      # JSON fetch
s.post(url, files={"f": ("a.txt", b"hi", "text/plain")})  # multipart
s.get(url, follow_redirects=False)
r.raise_for_status()   # raises ja4ke.HTTPStatusError
r.text, r.content, r.json(), r.url, r.history, r.http_version
```

Cookies: `s.cookies` (dict), `s.get_cookies()`, `s.set_cookie(url,
"name=value; Path=/")`, `s.save_cookies(path)` / `s.load_cookies(path)` to
keep a logged-in identity between runs. `s.close_connections()` drops the
sockets (the next request resumes TLS like a returning browser);
`s.close()` also forgets TLS sessions.

Async: `ja4ke.AsyncSession` has the same constructor and `await s.get(...)`,
`async with s.stream(...) as r`, `await s.websocket(...)`.

## Large bodies, streams, server-sent events

```python
with s.stream("GET", url) as r:
    for chunk in r.iter_bytes():
        ...
s.download(url, "file.zip")              # straight to disk
for event in s.events(url):               # like new EventSource(url)
    print(event.event, event.data)
```

## WebSockets

```python
ws = s.websocket("wss://example.com/socket", origin="https://example.com")
ws.send('{"op":"hello"}')
msg = ws.recv(timeout=10)   # str or bytes
ws.close()
```

The upgrade request, TLS (HTTP/1.1 ALPN) and `permessage-deflate` offer are
the browser's, and the session's cookies are sent.

## Pages that need JavaScript

Pick the lightest tool that works:

1. **The data is in the HTML or an API**: request it directly. Look for JSON
   in `<script>` tags or the XHR the page makes (send it with `kind="fetch"`
   and `referer=` the page).
2. **A script only computes a value** (a token, a signed parameter, an
   obfuscated JSON blob): run it in the embedded QuickJS engine.
   ```python
   token = ja4ke.run_js(script_text, "computeToken('abc')", timeout=5)
   ```
   No DOM, `window`, timers or network: plain JavaScript only. Raises
   `ja4ke.JSError`. Stub what the script expects (`var window = this;`).
3. **A real browser check** (bot challenge, login flow that fingerprints the
   browser): open the page once in the installed browser of the same
   profile, then continue over HTTP with the cookies it earned.
   ```python
   res = s.browse("https://example.com/", until="networkidle")  # or until_cookie="cf_clearance"
   r = s.get("https://example.com/account")   # carries the browser's cookies
   ```
   It needs the profile's browser installed on the machine: a desktop
   Chromium profile (Chrome, Edge, Brave or Opera, same major version unless
   `strict_version=False`); Firefox, Safari and the mobile profiles have no
   `browse()` yet. It goes
   through the session's proxy. `headless=True` works on servers without a
   display; the user agent and client hints are then corrected from the
   profile. Use it once per identity, not per request. With a proxy, pass
   `timezone="auto", geolocation="auto"` so the page's JavaScript sees the
   proxy's time zone and position (looked up through the proxy), not the
   server's; the session's `locale` is applied too.

## Errors

Request errors derive from `ja4ke.RequestError`: `Timeout`, `ProxyError`,
`TLSError`, `TooManyRedirects`, `HTTPStatusError`, `WebSocketClosed`,
`BrowseError`. `ja4ke.JSError` (from `run_js`) is separate. Retry network errors with `retries=`; treat 403/429 as a signal to
slow down or change identity, not to hammer.

## Profiles

```python
p = ja4ke.Profile.builtin("chrome-159-windows")
p.name, p.browser, p.version, p.platform, p.user_agent
p.headers("navigate")          # the exact header list it sends
p.diff(ja4ke.Profile.builtin("edge-159-windows"))
custom = ja4ke.Profile.from_toml(open("my.toml").read())
s = ja4ke.Session(custom)
```

A new browser version is captured from the real browser, not guessed:
`python scripts/capture.py chrome --quic --out chrome-160-windows.toml`
(from the ja4ke repository; it starts the browser itself, `--quic` adds the
HTTP/3 layer). Phones: `--android-emulator` (Chrome, Firefox or Samsung
Internet in a running Android emulator) and `safari --ios-simulator` (Xcode,
on a throwaway Mac). Compare with `--compare crates/ja4ke-core/profiles`.

## Checking the fingerprint

```python
print(s.get("https://tls.peet.ws/api/all").json()["tls"]["ja4"])
print(s.get("https://quic.browserleaks.com/?minify=1").json()["ja4"])  # HTTP/3, once upgraded
```

They must match the browser's own JA4 (a capture with `scripts/capture.py`
prints it, and the profile's comments record it).

## Use it responsibly

ja4ke makes requests look like a browser; it does not make them allowed.
Follow the site's terms and robots rules, keep request rates human, and do
not use it to get around access controls you are not entitled to pass.
