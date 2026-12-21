# Changelog

## [Unreleased]

### Browser profiles

| Profile | JA4 (TCP) | JA4 (QUIC) |
|---|---|---|
| `chrome-159-windows` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `q13d0312h3_55b375c5d22e_178839b6cec1` |
| `edge-159-windows` (new) | `t13d1516h2_8daaf6152771_806a8c22fdea` | `q13d0311h3_55b375c5d22e_653d80c3fe9d` |
| `brave-159-windows` (new) | `t13d1516h2_8daaf6152771_806a8c22fdea` | `q13d0311h3_55b375c5d22e_653d80c3fe9d` |

Chrome, Edge and Brave gained a measured `[quic]` section; Chrome, Edge, Brave
and Firefox their measured WebSocket handshake.

### HTTP

- **HTTP/3 over QUIC**, with the browser's QUIC fingerprint: TLS inside QUIC,
  transport parameters (shuffled, with GREASE), connection ID lengths, Initial
  size, Chrome's "chaos protection" CRYPTO frame layout, HTTP/3 SETTINGS,
  GREASE frame, `PRIORITY_UPDATE` and QPACK headers. `http3="auto"` (default:
  after `Alt-Svc`, in the background, like Chrome), `"always"` or `"off"`.
  Never through a proxy; a failed origin falls back to TCP for 5 minutes.
- Intermediate certificates seen in verified chains are kept to build later
  chains, as Chrome does (some servers send only the leaf once Trust Anchor
  IDs are offered).
- TLS session resumption on later connections and the browser's 0-RTT offer
  (no early data is sent).
- HTTP/1.1 keep-alive and pooling, up to 6 connections per host; Happy
  Eyeballs connection racing.
- Streaming responses (`Session.stream`, `AsyncSession.stream`),
  `download()`, server-sent events (`events()`).
- WebSockets (`Session.websocket`) with the browser's upgrade request, TLS and
  `permessage-deflate`.
- File uploads (`files=`) in the browser's multipart format; Basic and Bearer
  auth; client certificates (`cert=`); retries; per-request `timeout`,
  `proxy` and `allow_redirects`.
- `locale=` for `accept-language`, and `ConsistencyWarning` when custom
  headers contradict the profile.

### JavaScript

- `ja4ke.run_js()`: run a page's script in an embedded QuickJS (no browser).
- `Session.browse()`: open a page once in the profile's real browser (Chrome,
  Edge or Brave, through the session's proxy, headless optional) and carry its
  cookies on over HTTP.

### Tools, packaging and docs

- `ja4ke-capture --quic` and `scripts/capture.py --quic` record a browser's
  QUIC and HTTP/3 layer; `scripts/capture.py` drives a browser unattended;
  `--compare` reports drift; a scheduled workflow captures the stable
  browsers and opens an issue on drift.
- Wheels for musl (Alpine), Windows ARM64 and free-threaded Python
  3.13t/3.14t, and an sdist.
- A documentation site, a comparison with curl_cffi and tls-client, benchmarks,
  fuzzing targets, daily network tests, and an AI skill (`skills/ja4ke`).

## [0.1.0] - 2026-12-21

First release.

### Browser profiles

Each captured from the real browser and checked against it (TLS, HTTP/2, header order):

| Profile | JA4 | Akamai HTTP/2 |
|---|---|---|
| `chrome-159-windows` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` |
| `firefox-162-windows` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` |
| `safari-26-macos` | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` |

### Features

- `Session` and `AsyncSession`: exact TLS ClientHello on a patched BoringSSL,
  HTTP/2 with the browser's SETTINGS, priorities and pseudo-header order,
  HTTP/1.1 fallback.
- Headers in the browser's order for page loads and `fetch()`, including where
  `cookie`, `referer`, `origin`, `content-type` and `content-length` go.
- Cookie jar with save/load, redirects, connection reuse, `sec-fetch-site`,
  referrer policy and `origin` handled like the browser.
- HTTP, SOCKS5 and SOCKS5h proxies with authentication.
- gzip, deflate, Brotli and zstd decoding.
- `ja4ke-capture`: records any browser into a profile, locally or from another
  device on the network.
- Wheels for Linux (x86_64, aarch64; manylinux_2_28), Windows (x64) and macOS
  (Apple Silicon, Intel), one abi3 wheel per platform for Python 3.9+.
