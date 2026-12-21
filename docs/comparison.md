# ja4ke, curl_cffi and tls-client side by side

Measured on 2026-12-21 with [`benchmarks/compare.py`](https://github.com/Sheekovic/ja4ke/blob/main/benchmarks/compare.py)
(Windows 11, Python 3.13.1; ja4ke 0.1.0 plus the unreleased changes, curl_cffi
0.17.1, tls-client 2.0.0). Run it yourself:

```
pip install ja4ke curl_cffi tls-client
python benchmarks/compare.py
```

## What a server sees

Each library's newest Chrome and Firefox target requested
<https://tls.peet.ws/api/all>. The reference is the real browser: ja4ke's
profiles were captured from Chrome 159.0.8154.112 and Firefox 162.0.1 on the
same day, and the [weekly capture job](https://github.com/Sheekovic/ja4ke/blob/main/.github/workflows/capture.yml)
checks they still match.

| library | newest target | JA4 same as the real browser | HTTP/2 (Akamai) same | header order same |
|---|---|---|---|---|
| ja4ke | `chrome-159-windows` | yes | yes | yes |
| curl_cffi | `chrome154` | yes | yes | no: adds `cache-control` |
| tls-client | `chrome_152` | yes | yes | no: 3 headers, `user-agent: tls-client/2.0.0` |
| ja4ke | `firefox-162-windows` | yes | yes | yes |
| curl_cffi | `firefox160` | yes | yes | yes |
| tls-client | `firefox_148` | **no** (`t13d1917h2_4d8ed5baf28e_…`) | yes | no: as above |

What this means:

- **The TLS part is a solved problem for Chrome**: all three send Chrome's
  JA4. JA4 sorts the extensions, so it does not show everything. ja4ke also
  sends Chrome 159's exact extension contents (Trust Anchor IDs 0xca34, ML-DSA
  signature algorithms), which the older targets of the others predate.
- **Headers are where they differ.** tls-client sends only what you set, so
  by default its requests carry its own name. curl_cffi's `chrome154` adds a
  `cache-control` header that Chrome only sends on a reload, and its user agent
  is macOS while you may want Windows. ja4ke sends the captured browser's
  headers for each kind of request (page load, `fetch()`, WebSocket), in the
  browser's order.
- **Version lag**: on this date Chrome was at 159 and Firefox at 162. The
  newest targets were curl_cffi `chrome154`/`firefox160` and tls-client
  `chrome_152`/`firefox_148`. ja4ke profiles come from `ja4ke-capture`, which
  records a new browser version in under a minute, and the weekly job reports
  when a browser update changes its fingerprint.

## Beyond the first request

What ja4ke matches beyond the first ClientHello, each measured against the real
browser (the other libraries were not measured on these points):

- **TLS session resumption** the way each browser does it: Chrome adds only
  `pre_shared_key`; Firefox drops `session_ticket` and offers 0-RTT
  (`early_data`) when the ticket allows it.
- **WebSockets**: a separate HTTP/1.1-only TLS connection (no ALPS for
  Chromium, no certificate compression for Firefox), resuming the session,
  with the browser's upgrade headers in its order and case.
- **Request kinds**: page loads and `fetch()` get their own `sec-fetch-*`,
  `accept` and `priority` values, as the browser sends them.
- **Multipart uploads** with the browser's boundary format
  (`----WebKitFormBoundary…` or `----geckoformboundary…`).
- **More browsers**: Edge 159 and Brave 159 captured from the real browsers.
  The others' newest targets for these were curl_cffi `edge101` (no Brave)
  and tls-client `brave_146` (no Edge).

## Speed

A local HTTPS server (HTTP/1.1, Python's `http.server` with TLS) on 127.0.0.1;
milliseconds per request, lower is better:

| library | GET on a kept connection | new session + TLS handshake + GET | 300 concurrent GETs (asyncio) |
|---|---|---|---|
| ja4ke | **0.16 ms** | 2.33 ms | **58 ms** |
| curl_cffi | 0.24 ms | **1.38 ms** | 81 ms |
| tls-client | 0.29 ms | 1.45 ms | n/a |

ja4ke is the fastest on reused connections and under concurrency. A new
connection costs it about 1 ms more on this machine: the time goes to
BoringSSL's handshake through the async (tokio) layer on Windows (plain
BoringSSL through the same layer measures the same; ja4ke's profile adds
about 0.15 ms). Over a real network the round trips (tens of milliseconds)
dwarf that difference.

Found and fixed while writing this comparison: ja4ke connected to `localhost`
by trying `::1` before `127.0.0.1` one after the other, and requests to an
HTTP/1.1-only server waited for each other's connections. Many concurrent
requests could then time out. It now connects with Happy Eyeballs (RFC 8305)
and opens up to 6 HTTP/1.1 connections per server, as browsers do.
