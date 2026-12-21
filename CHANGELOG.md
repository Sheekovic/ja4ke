# Changelog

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
