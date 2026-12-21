# Changelog

## [Unreleased]

## [0.1.2] - 2026-12-21

### Added

- `ja4ke-capture --serve DIR`: a capture server that stays up and records
  every browser that opens it, many at once, naming each capture from what the
  browser sent and marking it `known`, `changed` or `new` against the built-in
  profiles. `--cert` and `--key` serve a real certificate (no warning). Each
  visitor is then moved onto HTTP/3 by `Alt-Svc`, like a site does, and its
  QUIC and HTTP/3 are captured too (`--no-quic` to skip). No IP address is
  saved.

### Browser profiles

Captured from a real iPhone, a real Samsung Galaxy (over Wi-Fi) and Opera GX
on Windows with `ja4ke-capture --serve`:

| Profile | JA4 (TCP) | JA4 (QUIC) |
|---|---|---|
| `safari-27-ios` (new) | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `q13d0311h3_55b375c5d22e_f2a83c8e78ae` |
| `chrome-160-ios` (new) | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `q13d0311h3_55b375c5d22e_f2a83c8e78ae` |
| `chrome-159-android` (new) | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `q13d0312h3_55b375c5d22e_178839b6cec1` |
| `operagx-142-windows` (new) | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `q13d0312h3_55b375c5d22e_178839b6cec1` |

The same capture confirmed `samsung-31-android` and `firefox-162-android` on
the real phone (same TLS and HTTP/2).

### Fixed

- `Session.browse()` refuses a phone's profile (Android, iOS, iPadOS) with a
  `BrowseError`: it opened desktop Chrome, which the site saw as Windows,
  another device than the session's requests.
- `ja4ke-capture`: one extension last in two shuffled QUIC hellos no longer
  becomes `permute_keep_last` (it happens by chance; Chrome for Android's ECH
  did). It takes Firefox's two-extension tail or three hellos agreeing.
- The weekly capture's pull request is based on `main` as it is when the run
  ends, so a workflow change pushed during the run no longer blocks it.

## [0.1.1] - 2026-12-21

### Browser profiles

| Profile | JA4 (TCP) | JA4 (QUIC) |
|---|---|---|
| `chrome-159-windows` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `q13d0312h3_55b375c5d22e_178839b6cec1` |
| `edge-159-windows` (new) | `t13d1516h2_8daaf6152771_806a8c22fdea` | `q13d0311h3_55b375c5d22e_653d80c3fe9d` |
| `brave-159-windows` (new) | `t13d1516h2_8daaf6152771_806a8c22fdea` | `q13d0311h3_55b375c5d22e_653d80c3fe9d` |
| `firefox-162-windows` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `q13d0315h3_55b375c5d22e_dc5437974b47` |
| `chrome-159-linux`, `chrome-159-macos` (new) | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `q13d0312h3_55b375c5d22e_178839b6cec1` |
| `firefox-162-linux`, `firefox-162-macos` (new) | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `q13d0315h3_55b375c5d22e_dc5437974b47` |
| `safari-26-macos`, `safari-27-macos` (new) | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `q13d0311h3_55b375c5d22e_f2a83c8e78ae` |
| `chrome-157-android` (new) | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `q13d0312h3_55b375c5d22e_178839b6cec1` |
| `samsung-31-android` (new) | `t13d1516h2_8daaf6152771_d8a2da3f94cd` | (HTTP/2 only) |
| `firefox-162-android` (new) | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `q13d0315h3_55b375c5d22e_dc5437974b47` |
| `opera-142-windows` (new) | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `q13d0312h3_55b375c5d22e_178839b6cec1` |
| `safari-26-ipados` (new) | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `q13d0311h3_55b375c5d22e_f2a83c8e78ae` |
| `safari-26-ios` (new) | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `q13d0311h3_55b375c5d22e_f2a83c8e78ae` |

Chrome, Edge, Brave and Firefox gained a measured `[quic]` section, and their
measured WebSocket handshake.

### HTTP

- **HTTP/3 over QUIC**, with the browser's QUIC fingerprint: TLS inside QUIC,
  transport parameters (shuffled, with GREASE), connection ID lengths, Initial
  size, Chrome's "chaos protection" CRYPTO frame layout, HTTP/3 SETTINGS,
  GREASE frame, `PRIORITY_UPDATE` and QPACK headers. `http3="auto"` (default:
  after `Alt-Svc`, in the background, like Chrome), `"always"` or `"off"`.
  Never through a proxy; a failed origin falls back to TCP for 5 minutes.
- **QUIC 0-RTT** on resumed connections, as Chrome sends it: the control
  stream and GET/HEAD requests go out as early data (POST waits for the
  handshake), with `google_initial_rtt` set from the previous connection's
  RTT. A refused 0-RTT request is resent; one whose handshake never completes
  goes over TCP. Checked against Google, Cloudflare and Facebook, and against
  Chrome's own resumed connection (same JA4).
- **Firefox over HTTP/3**, with neqo's QUIC layer: SNI slicing of the first
  Initial packet, zero-byte datagram padding, a random-length destination
  connection ID, neqo's transport parameters (`min_ack_delay`,
  `version_information` with QUIC v2), the TLS 1.2 extensions Firefox keeps in
  its QUIC hello and its fixed last extensions, Firefox's SETTINGS, compact
  `PRIORITY_UPDATE`, `alt-used` and pseudo-header order. Same JA4 as Firefox,
  fresh and resumed. `scripts/capture.py firefox --quic` captures it.
- Auto mode reopens a dropped HTTP/3 connection and waits up to 250 ms for it
  before using TCP.
- TLS sessions for IP-address hosts (no SNI) are now saved and resumed too.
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
- `browse(timezone=, geolocation=, locale=)`: the time zone, position and
  locale the page's JavaScript sees; `"auto"` takes them from the proxy's
  exit IP (looked up through the proxy).

### Tools, packaging and docs

- `scripts/protected_sites.py`, run daily: sites behind Akamai, Cloudflare,
  DataDome, HUMAN and Kasada opened with ja4ke, a plain client and the real
  Chrome from the same machine; the run fails when the browser gets through
  and ja4ke does not. `BrowseResult` gained `status` and `headers` (the
  page's first response).
- `scripts/capture.py` captures Opera, Safari on macOS and Safari in the iOS
  Simulator (on a throwaway machine: `--throwaway-machine`), and Safari's
  HTTP/3 through an `Alt-Svc` server; `ja4ke-capture --cert-out`.
- `scripts/capture.py --android-emulator` captures Chrome, Firefox or Samsung
  Internet in an Android emulator over adb, typing the address into the
  address bar as a user does; the weekly capture runs Chrome (the newest
  emulator image's), Firefox for Android and Samsung Internet
  (`--accept-terms` taps Continue on its welcome screen).
- The weekly capture opens a pull request with new and changed profiles
  (`scripts/add_profile.py` adds a captured profile to the built-in ones), and
  captures Firefox's QUIC layer too.

- `ja4ke-capture --quic` and `scripts/capture.py --quic` record a browser's
  QUIC and HTTP/3 layer; `scripts/capture.py` drives a browser unattended;
  `--compare` reports drift; a scheduled workflow captures the stable
  browsers and opens an issue on drift.
- Wheels for musl (Alpine), Windows ARM64 and free-threaded Python
  3.14t, and an sdist.
- A documentation site with a generated API reference (mkdocstrings), a
  comparison with curl_cffi and tls-client, benchmarks,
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
