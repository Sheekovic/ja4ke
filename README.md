<div align="center">

<a href="https://ja4ke.com"><img src="https://ja4ke.com/assets/logo-mark.svg" width="96" height="96" alt="ja4ke"></a>

# ja4ke

**Requests that are indistinguishable from a real browser. Down to the last byte.**

*Pronounced "ja-fake".* Python on top, Rust and BoringSSL underneath.
No browser, no GPU, no Selenium: just `pip install` and go.

**[ja4ke.com](https://ja4ke.com)** · [Docs](https://sheekovic.github.io/ja4ke/) · [Browser profiles](https://ja4ke.com/profiles/) · [vs curl_cffi & tls-client](https://ja4ke.com/compare/)

[![wheels](https://github.com/Sheekovic/ja4ke/actions/workflows/wheels.yml/badge.svg)](https://github.com/Sheekovic/ja4ke/actions/workflows/wheels.yml)
[![pypi](https://img.shields.io/pypi/v/ja4ke)](https://pypi.org/project/ja4ke/)
![python](https://img.shields.io/badge/python-3.9%2B-blue)
![platforms](https://img.shields.io/badge/linux%20%7C%20windows%20%7C%20macos-supported-brightgreen)

</div>

```python
import ja4ke

s = ja4ke.Session("chrome-159-windows", proxy="socks5://user:pass@host:1080")
r = s.get("https://tls.peet.ws/api/all")
print(r.json()["tls"]["ja4"])   # t13d1517h2_8daaf6152771_cb7bf5808d99, same as real Chrome 159
```

---

## The problem

Servers don't just read your headers anymore. They fingerprint **how** you connect:
the TLS ClientHello (JA3/JA4), the HTTP/2 SETTINGS and priority frames (Akamai
fingerprint), and the exact order of every header. `requests`, `httpx` and `aiohttp`
look nothing like a browser, and get blocked, challenged or served different content.

The libraries built to fix this, like curl_cffi and tls-client, ship a fixed list
of browsers built into each release. When Chrome ships a new version, you wait for
a new release. And Chrome keeps changing: **Chrome 159** added ML-DSA signature
algorithms and TLS Trust Anchor IDs to its ClientHello, so older fingerprints
stand out.

## The ja4ke way: capture it, don't hard-code it

In ja4ke a browser is a **profile file**, recorded from the real browser in about
30 seconds with the bundled capture tool:

```
ja4ke-capture --name chrome-160-windows --out chrome-160.toml
```

Open the page it prints, and the tool records:

- the **TLS ClientHello** byte for byte, unknown extensions included;
- the **HTTP/2** SETTINGS, WINDOW_UPDATE, PRIORITY frames and pseudo-header order;
- the **headers in order** for a page load and for a script `fetch()`;
- **where** the browser puts `cookie`, `referer`, `origin` and `content-type`
  when it sends them (Safari even reorders everything on a POST; ja4ke copies that).

New browser version out today? It can be supported today, by anyone.

## Every major browser, on every platform

20 profiles out of the box, each one captured from the real browser on that
platform, desktop and mobile:

| Browser | Windows | macOS | Linux | Android | iPhone / iPad |
|---|---|---|---|---|---|
| **Chrome** | `chrome-159-windows` | `chrome-159-macos` | `chrome-159-linux` | `chrome-159-android`<br>`chrome-157-android` | `chrome-160-ios` |
| **Firefox** | `firefox-162-windows` | `firefox-162-macos` | `firefox-162-linux` | `firefox-162-android` | |
| **Safari** | | `safari-26-macos`<br>`safari-27-macos` | | | `safari-27-ios`<br>`safari-26-ios`<br>`safari-26-ipados` |
| **Edge** | `edge-159-windows` | | | | |
| **Brave** | `brave-159-windows` | | | | |
| **Opera** | `opera-142-windows` | | | | |
| **Opera GX** | `operagx-142-windows` | | | | |
| **Samsung Internet** | | | | `samsung-31-android` | |

Every one of them speaks **HTTP/3** with the browser's own QUIC fingerprint, except
Samsung Internet (HTTP/2). A weekly job captures the current browsers again on
GitHub's runners (real windows, Xcode's iOS simulator, the Android emulator) and
flags any change, so the profiles keep up with browser updates.

```python
s = ja4ke.Session("safari-27-ios")         # an iPhone
s = ja4ke.Session("samsung-31-android")    # a Galaxy phone's browser
print(ja4ke.builtin_profiles())             # all of them
```

## Proof, not promises

Every built-in profile was captured from the real browser, then checked two ways:
ja4ke's capture tool compares what the Session sends against the real browser's
capture, field by field, and [tls.peet.ws](https://tls.peet.ws) confirms it from
the outside.

| Profile | JA4 (TLS) | Akamai (HTTP/2) | Header order |
|---|---|---|---|
| `chrome-159-windows` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | ✅ identical |
| `edge-159-windows` | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | ✅ identical |
| `brave-159-windows` | `t13d1516h2_8daaf6152771_806a8c22fdea` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | ✅ identical |
| `opera-142-windows` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | ✅ identical |
| `firefox-162-windows` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` | ✅ identical |
| `chrome-157-android` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | ✅ identical |
| `samsung-31-android` | `t13d1516h2_8daaf6152771_d8a2da3f94cd` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | ✅ identical |
| `firefox-162-android` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:4096;2:0;4:32768;5:16384\|12517377\|0\|m,p,a,s` | ✅ identical |
| `safari-26-macos` | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | ✅ identical |
| `safari-27-macos` | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | ✅ identical |
| `safari-26-ios` | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | ✅ identical |
| `safari-26-ipados` | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | ✅ identical |

Chrome and Firefox also come as `chrome-159-linux`, `chrome-159-macos`,
`firefox-162-linux` and `firefox-162-macos`: the same TLS and HTTP/2, with that
OS's user agent and client hints.

Not "close enough": Chrome's shuffled extension order, GREASE values, post-quantum
key shares (X25519MLKEM768), Firefox's delegated credentials, Safari's duplicate
signature algorithm and legacy 3DES ciphers. All of it is sent exactly as the
browser sends it, and the test suite fails if any field drifts.

Over **HTTP/3** the profiles (all but Samsung Internet) send the browser's QUIC fingerprint too:
JA4 `q13d0312h3_55b375c5d22e_178839b6cec1` for Chrome (as
[quic.browserleaks.com](https://quic.browserleaks.com) reports it for both),
`q13d0315h3_55b375c5d22e_dc5437974b47` for Firefox and
`q13d0311h3_55b375c5d22e_f2a83c8e78ae` for Safari (macOS and iOS), with the same
transport parameters, connection ID lengths, Initial size, packet layout
(Chrome's "chaos protection", Firefox's SNI slicing) and HTTP/3 SETTINGS.

## What you get

- 🧬 **Exact TLS fingerprints** on a patched BoringSSL, the TLS library Chrome itself uses
- ⚡ **HTTP/2** with the browser's SETTINGS, priorities and frame order, plus HTTP/1.1
  with the browser's 6 connections per host
- 🚀 **HTTP/3 over QUIC** after `Alt-Svc`, exactly like the browser: Chrome's, Firefox's
  and Safari's own QUIC fingerprints
- 🍪 **A real session**: cookie jar (save/load as JSON), redirects, connection reuse,
  TLS session resumption on later connections
- 📡 **Streaming** bodies, downloads to disk, server-sent events, file uploads
- 🔌 **WebSockets** with the browser's upgrade request and TLS
- 🧩 **JavaScript when you need it**: `run_js` (embedded QuickJS) for scripts that
  compute a token, `Session.browse()` to pass a check once in the real browser and
  carry on over HTTP with its cookies
- 🧭 **Browser logic built in**: `sec-fetch-site`, `referer` (Chrome's referrer policy)
  and `origin` computed the way the browser would, for page loads *and* `fetch()` calls
- 🌐 **Proxies** per session: `http://`, `socks5://`, `socks5h://`, with authentication
- 🗜️ **gzip, deflate, Brotli, zstd** decoded for you
- 🔀 **Sync and async**: `Session` and `AsyncSession`; requests release the GIL
- 🖥️ **Runs where your code runs**: Linux servers (x86_64 and ARM, glibc and Alpine),
  Windows, macOS
- 🤖 **An [AI skill](skills/)** so coding assistants write ja4ke code the right way

## Quick start

```python
import ja4ke

with ja4ke.Session("safari-26-macos") as s:
    home = s.get("https://example.com/")                 # like typing the URL
    api = s.post("https://example.com/api", json={"q": 1},
                 referer=home.url)                       # like the page's fetch()
    print(api.status_code, api.http_version, s.cookies)
    s.save_cookies("session.json")                       # pick up where you left off
```

Async, same API:

```python
import asyncio, ja4ke

async def main():
    async with ja4ke.AsyncSession("firefox-162-windows") as s:
        pages = await asyncio.gather(*(s.get(f"https://example.com/p/{i}") for i in range(20)))
        print([p.status_code for p in pages])

asyncio.run(main())
```

<details>
<summary><b>More: request kinds, headers, proxies, errors</b></summary>

- `kind="navigate"` (a page load) or `kind="fetch"` (a script request) picks which
  captured header set is sent. A request with `json=` is a fetch, everything else a
  navigation, unless you say otherwise.
- `referer=` is the page the request comes from. It sets `referer`, `origin` and
  `sec-fetch-site` the way the browser would.
- Your own `headers=` replace the profile's value in place; new headers go where the
  browser puts request-specific headers.
- `params=`, `data=` (form or raw), `json=`, `timeout=`, `verify=`,
  `follow_redirects=`, `max_redirects=`.
- Errors: `ja4ke.RequestError` and its subclasses `Timeout`, `ProxyError`,
  `TLSError`, `TooManyRedirects`; `raise_for_status()` raises `HTTPStatusError`.
- Inspect a profile:

  ```python
  p = ja4ke.Profile.builtin("chrome-159-windows")
  p.ja4(), p.akamai_h2(), p.validate()   # validate() lists inconsistencies, [] if none
  ja4ke.builtin_profiles()
  ```

</details>

## Install

```
pip install -U ja4ke
```

`-U` (`--upgrade`) also updates an older ja4ke you already have: new browser
profiles ship with each release, so stay on the latest.

Wheels for Linux (x86_64 and aarch64; `manylinux_2_28`: Ubuntu 20.04+, Debian 11+,
RHEL 8+, and `musllinux_1_2`: Alpine), Windows (x64 and ARM64) and macOS (Apple
Silicon and Intel). One `abi3` wheel per platform covers Python 3.9 and newer, plus
wheels for free-threaded 3.14t; the sdist builds anywhere else.
Documentation: [sheekovic.github.io/ja4ke](https://sheekovic.github.io/ja4ke/). Nothing to compile on
the server: no Rust, no BoringSSL, no browser.

## Help ja4ke support every browser

**The most valuable contribution takes 2 minutes and no code: capture a browser.**
Every browser, version and platform is a new profile, and you probably have one we
don't: Chrome on a real phone, Edge, Brave or Opera on macOS or Linux, Vivaldi,
DuckDuckGo, Yandex, a beta or Canary channel, an older version still in use...

1. Build the capture tool (`cargo build --release -p ja4ke-capture`; it needs only
   Rust, not BoringSSL), then run it:
   ```
   ja4ke-capture --name edge-159-windows --browser edge --version 159 --platform windows --out edge-159-windows.toml
   ```
2. Open the address it prints in that browser and accept the certificate warning
   (the certificate is a throwaway one made for this capture; the tool prints its
   SHA-256 so you can compare).
3. Wait for **Done**, then open a pull request adding the file to
   `crates/ja4ke-core/profiles/`.

**Phone or another computer?** Run the tool with `--listen 0.0.0.0:8443 --host
192-168-1-20.sslip.io` (your computer's IP with dashes) and open that address on the
device. Browsers send no SNI to bare IPs, so a name is needed; `sslip.io` is public
DNS that maps it back to the IP.

### Other ways to help

- 🐛 **Found a site where ja4ke gets blocked but the real browser doesn't?** Open an
  issue with the profile and what you saw. That's how fingerprint gaps get found.
- 🧪 **Code**: HTTP/3 for Samsung Internet, more JA4 variants (JA4H, JA4X).
  Check the roadmap below.
- 📖 **Docs and examples**: recipes for scrapers, API clients, test harnesses.

## How it works

| Path | What |
|---|---|
| `crates/ja4ke-core` | Profiles, ClientHello parser, JA4, Akamai HTTP/2 fingerprint, QPACK, QUIC parsing |
| `crates/ja4ke-core/profiles` | The built-in browser profiles (TOML) |
| `crates/ja4ke-capture` | The capture tool: local TLS + HTTP/2, WebSocket and QUIC + HTTP/3 servers that record a browser |
| `crates/ja4ke-client` | The Session: BoringSSL TLS, HTTP/1.1, HTTP/2, HTTP/3, WebSockets, cookies, proxies, QuickJS |
| `vendor/btls-sys` | BoringSSL build with ja4ke's patch |
| `vendor/quinn-proto` | quinn's QUIC state machine with Chrome's "chaos protection" patch |
| `bindings/python` | The `ja4ke` Python package (PyO3 + maturin) |
| `skills/ja4ke` | The AI skill |
| `fuzz` | cargo-fuzz targets for the parsers |

The TLS layer maps every field of a profile to a BoringSSL setting and **refuses**
any profile it cannot reproduce exactly, so you never get a silently different
fingerprint. A ~40-line BoringSSL patch (`vendor/btls-sys/patches/ja4ke.patch`)
lets the ClientHello advertise signature algorithms BoringSSL can't verify yet
(ML-DSA) and GREASE, as Chrome 159 does; certificate checks still use only
algorithms BoringSSL supports, against Mozilla's root store.

## Develop

```
python -m venv .venv
.venv/Scripts/python -m pip install maturin pytest
cargo test
.venv/Scripts/python -m maturin develop
.venv/Scripts/python -m pytest bindings/python/tests
```

Building BoringSSL needs CMake, a C++17 compiler and libclang; on Windows also
Visual Studio 2022 and NASM (`winget install Kitware.CMake NASM.NASM LLVM.LLVM`,
then `. .\scripts\dev-env.ps1` in each PowerShell window). On AlmaLinux/RHEL 8 or
in the `quay.io/pypa/manylinux_2_28` container, `bash scripts/build-linux-wheel.sh`
builds the Linux wheel. Set `JA4KE_NETWORK=1` to also run the tests against
public sites.

## Roadmap

ja4ke is young. This is what is done and everything we know it still lacks, so you
know what to expect today and where help counts most. Ideas and pull requests are
welcome.

**Done in 0.1.0**

- [x] Exact TLS ClientHello from profiles (BoringSSL)
- [x] HTTP/2 fingerprint, header order per request type, cookies, redirects, proxies, sync + async
- [x] Capture tool for TLS, HTTP/2 and headers, local or over the network
- [x] Chrome 159, Firefox 162, Safari 26 (macOS)
- [x] Wheels for Linux, Windows and macOS on PyPI

**Done in 0.1.1**

- [x] Edge 159 and Brave (Chromium 159) on Windows
- [x] A scheduled job that captures the current stable browsers and flags any drift from the profiles (an issue per drift)
- [x] TLS session resumption (session tickets / PSK) and the 0-RTT offer, as browsers do on their second connection
- [x] HTTP/1.1 keep-alive and pooling, 6 connections per host, Happy Eyeballs
- [x] HTTP/3 / QUIC with the browser's QUIC and HTTP/3 fingerprint, and Alt-Svc upgrades (Chrome, Edge, Brave, Firefox)
- [x] QUIC 0-RTT and `google_initial_rtt` on resumed HTTP/3 connections, falling back to TCP like Chrome
- [x] Consistency checks: a warning when custom headers contradict the profile
- [x] Locale per session (`accept-language` in the browser's format)
- [x] JavaScript: `run_js` (QuickJS) and `Session.browse()` (see the [JavaScript plan](https://github.com/Sheekovic/ja4ke/blob/main/docs/javascript.md))
- [x] `browse()` with the proxy's time zone and position (`timezone="auto"`, `geolocation="auto"`) and the session's locale
- [x] Streaming responses, sync and async, and downloads to file
- [x] File uploads (`files=`, multipart/form-data in the browser's boundary format)
- [x] WebSocket with the browser's handshake, TLS and `permessage-deflate`
- [x] Per-request `timeout`, `proxy` and `allow_redirects`; configurable retries
- [x] Auth helpers (Basic, Bearer) and client certificates
- [x] Server-sent events
- [x] sdist, Alpine / musl wheels, Windows on ARM64, free-threaded Python 3.14t
- [x] Published comparison with curl_cffi and tls-client, and benchmarks
- [x] Daily tests against public fingerprinting services
- [x] Daily tests against sites behind Akamai, Cloudflare, DataDome, HUMAN and Kasada, compared with the real Chrome on the same machine (`scripts/protected_sites.py`)
- [x] A pull request with each new browser version's profile, from the weekly capture (`scripts/add_profile.py`)
- [x] Chrome and Firefox on Linux and macOS, Safari on iOS and iPadOS (Xcode's simulator), Chrome 157, Firefox and Samsung Internet on Android (Android emulator), Opera on Windows, captured by the workflow on GitHub's runners
- [x] HTTP/3 for Safari on macOS and iOS, moved onto QUIC by `Alt-Svc` as a site does
- [x] Fuzzing for the ClientHello, HTTP/1.1, WebSocket, decoding and profile parsers
- [x] Documentation site, with a generated API reference
- [x] An AI skill for coding assistants

**Done in 0.1.2**

- [x] Safari 27 and Chrome 160 on a real iPhone, Chrome 159 on a real Samsung Galaxy, Opera GX 142 on Windows (20 profiles)
- [x] `ja4ke-capture --serve`: a capture server that records every browser that opens it, HTTP/3 included, and names each capture
- [x] `browse()` refuses a phone's profile instead of opening desktop Chrome
- [x] [ja4ke.com](https://ja4ke.com)

**Still to do** (**[you can help](#help-ja4ke-support-every-browser)**: one capture is enough for a browser)


**Won't do**: wheels for Linux on older glibc (manylinux2014 is end of life; manylinux_2_28 covers every distribution still supported).

## License

Dual-licensed under [MIT](https://github.com/Sheekovic/ja4ke/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/Sheekovic/ja4ke/blob/main/LICENSE-APACHE), at your
option. Contributions are accepted under the same terms. BoringSSL
(`vendor/btls-sys/deps/boringssl`) keeps its own license.

## Use it responsibly

ja4ke makes your client look like a browser. It doesn't give you permission to
access anything. Respect sites' terms, rate limits and the law, and don't use it
to break into accounts or systems that aren't yours.
