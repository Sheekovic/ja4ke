# JavaScript in ja4ke

Status:

- **Built:** `ja4ke.run_js` (QuickJS) and `Session.browse` (browser handoff) for
  Chrome, Edge, Brave and Opera.
- **Planned:** the browser pool, and Firefox handoff over WebDriver BiDi.

## Use it

```python
s = ja4ke.Session("chrome-159-windows", proxy="http://user:pass@host:8080")

r = s.browse("https://example.com/", until="networkidle")   # the real Chrome, once
# or: until_cookie="cf_clearance", until="load" (default), "domcontentloaded"
r.url, r.html, r.cookies, r.local_storage, r.browser_version

items = s.get("https://example.com/api/items")               # ja4ke, with its cookies
```

- The browser is the profile's own (Chrome, Edge, Brave or Opera), found in its usual
  install folder or given by `executable=`. Only desktop profiles: with a
  phone's (`chrome-157-android`, `safari-26-ios`...) `browse()` raises
  `BrowseError`, as a desktop browser would show the site another device than
  the session's requests. It must be the profile's major
  version, or `browse()` refuses (`strict_version=False` to allow it).
- It uses the session's proxy (`http`, `https`, `socks5`; a user name and
  password work for HTTP proxies, answered over the DevTools protocol).
- It runs with a window by default, so a person can step in. `headless=True`
  runs it without one; its user agent and client hints (which would say
  `HeadlessChrome`) are then set from the profile, as is `accept-language` when
  the session has a `locale`.
- The page's JavaScript sees the place you give: `timezone="Europe/Berlin"`
  (`Intl`, `Date`), `geolocation=(52.52, 13.40)` (granted to the page, with an
  optional accuracy in metres as a third value) and the session's `locale`
  (`navigator.language`, `Intl`), or `locale=` for this call.
  `timezone="auto"` and `geolocation="auto"` use where the proxy's exit IP
  is: ja4ke asks `geo_service` (default `https://ipinfo.io/json`; any JSON
  with `timezone` and `loc` or `latitude`/`longitude`) through the proxy, so
  a German proxy gets a browser on Berlin time. Without a proxy, `"auto"`
  changes nothing: the browser already is where the machine is.

  ```python
  s = ja4ke.Session("chrome-159-windows", proxy="http://de-proxy:8080", locale="de-DE")
  s.browse("https://example.com/", timezone="auto", geolocation="auto")
  ```
- Each call starts a fresh browser profile in a temporary folder and deletes it
  afterwards; nothing touches your own browser profile. DevTools listens on
  127.0.0.1 only and accepts only ja4ke's connection.

```python
ja4ke.run_js("function t(s) { return s.split('').reverse().join('') }", "t('abc')")  # 'cba'
```

`run_js(script, expression=None, *, timeout=5.0, memory_limit=64 MiB)` returns
the last value converted from JSON and awaits a returned promise. It raises
`ja4ke.JSError` on an exception, a timeout or the memory limit.

The rest of this page is the design.

## The problem

ja4ke makes every request look exactly like the browser on the wire: TLS,
HTTP/2 and headers. But a browser also *runs* the page. Two kinds of pages need
that:

1. **Pages that build their content in JavaScript**: single-page apps, tokens
   computed in the page before an API call, data hidden in inline scripts.
2. **Interstitial pages**: a site's protection layer sends a page that runs
   JavaScript, checks the environment and sets a cookie before the real page
   loads.

No HTTP library runs JavaScript, so today ja4ke stops at the first byte of
either kind.

## Why "just embed a JavaScript engine" is not enough

An engine (QuickJS, Boa, V8) runs the language, not the browser. Real pages and
interstitials read `document`, `navigator`, `window`, canvas, WebGL, fonts,
timing, and how the engine itself behaves (error messages, `Function.toString`,
property order). An engine with a hand-written fake DOM:

- fails on any page that touches an API we did not fake;
- is detectable, because a fake environment never matches a real one in every
  detail. A `firefox-162` profile running on V8 is caught by engine quirks alone;
- turns into an endless chase after every change in every check.

That chase is the same trap ja4ke avoids for TLS by *capturing* instead of
hand-writing. The plan below applies the same idea to JavaScript: use the real
thing.

## The plan: a real browser when needed, ja4ke for everything else

### 1. Browser handoff (first)

```python
s = ja4ke.Session("chrome-159-windows", proxy="http://user:pass@host:port")

# Opens the real browser once, through the same proxy, and waits.
s.browse("https://example.com/", until="networkidle")      # or until_cookie="name"

# From here on: plain fast ja4ke requests, with the browser's cookies.
r = s.get("https://example.com/api/items")
```

How it works:

- ja4ke starts a real Chrome (or Firefox) over the DevTools protocol
  ([`chromiumoxide`](https://crates.io/crates/chromiumoxide) in Rust; WebDriver
  BiDi for Firefox).
- The browser uses **the session's proxy**, so the site sees one IP.
- The page runs as it would for a person. ja4ke waits for the condition, then
  copies the browser's **cookies and localStorage** into the session and closes
  the tab.
- Every later request goes through ja4ke with **the same TLS, HTTP/2, headers,
  user agent and client hints as the browser that ran the page**. To the site,
  the session is one browser that loaded a page and kept going.

Why this is the smart part, and something no other library can offer as cleanly:

- **Version match is guaranteed.** ja4ke refuses a handoff when the browser's
  version is not the profile's. Better still, the capture tool can record the
  launched browser and *build the profile from it*, so the browser and ja4ke
  are the same fingerprint by construction.
- **The browser runs once per session**, not once per request. A browser costs
  hundreds of MB and seconds; ja4ke costs a few MB and milliseconds. Most of the
  time only ja4ke runs.
- **Servers with no GPU work**: Chrome renders on the CPU (SwiftShader) in
  headless mode, or headed under a virtual display (Xvfb) when a site treats
  headless differently. Both run on a plain Linux server.

Rules:

- The browser is optional: `pip install ja4ke` stays light, the handoff needs a
  browser installed (`ja4ke install-browser` can fetch the matching version).
- ja4ke does not solve CAPTCHAs. If a page asks a person to prove they are a
  person, `browse()` returns and reports it; in headed mode a person can answer.

### 2. Browser pool (next)

A long-running process keeps a few browsers ready, one per proxy, and serves
handoffs for many sessions. Cookies that expire are refreshed by visiting again.
This makes handoff cost close to zero for scrapers with many sessions.

### 3. Embedded engine for simple scripts (later)

For pages whose JavaScript only computes something (a token, a signature, JSON
inside a script tag), a small embedded engine is enough and needs no browser:

```python
token = ja4ke.run_js(page_js, "computeToken('abc')")
```

[`rquickjs`](https://crates.io/crates/rquickjs) (QuickJS, about 1 MB) is the
likely choice. It runs the language only, with no DOM. It is not meant for pages
that inspect the environment; those use the handoff.

## What we will not build

- A fake browser environment that pretends to be Chrome inside an engine.
- CAPTCHA solving.

## Open questions

- Ship a matching browser build per profile, or require the user's own install?
- How long do handoff cookies stay valid across sites, and should ja4ke re-run
  the handoff on its own when a response looks like an interstitial again?
- Firefox handoff: WebDriver BiDi support for everything we need (cookies,
  storage, proxy auth)?
