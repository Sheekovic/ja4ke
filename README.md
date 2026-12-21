<div align="center">

# ja4ke

**Requests that are indistinguishable from a real browser. Down to the last byte.**

*Pronounced "ja-fake".* Python on top, Rust and BoringSSL underneath.
No browser, no GPU, no Selenium: just `pip install` and go.

[![wheels](https://github.com/Sheekovic/ja4ke/actions/workflows/wheels.yml/badge.svg)](https://github.com/Sheekovic/ja4ke/actions/workflows/wheels.yml)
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

## Proof, not promises

Every built-in profile was captured from the real browser, then checked two ways:
ja4ke's capture tool compares what the Session sends against the real browser's
capture, field by field, and [tls.peet.ws](https://tls.peet.ws) confirms it from
the outside.

| Profile | JA4 (TLS) | Akamai (HTTP/2) | Header order |
|---|---|---|---|
| `chrome-159-windows` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | ✅ identical |
| `firefox-162-windows` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` | ✅ identical |
| `safari-26-macos` | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | ✅ identical |

Not "close enough": Chrome's shuffled extension order, GREASE values, post-quantum
key shares (X25519MLKEM768), Firefox's delegated credentials, Safari's duplicate
signature algorithm and legacy 3DES ciphers. All of it is sent exactly as the
browser sends it, and the test suite fails if any field drifts.

## What you get

- 🧬 **Exact TLS fingerprints** on a patched BoringSSL, the TLS library Chrome itself uses
- ⚡ **HTTP/2** with the browser's SETTINGS, priorities and frame order, plus HTTP/1.1 fallback
- 🍪 **A real session**: cookie jar (save/load as JSON), redirects, connection reuse
- 🧭 **Browser logic built in**: `sec-fetch-site`, `referer` (Chrome's referrer policy)
  and `origin` computed the way the browser would, for page loads *and* `fetch()` calls
- 🌐 **Proxies** per session: `http://`, `socks5://`, `socks5h://`, with authentication
- 🗜️ **gzip, deflate, Brotli, zstd** decoded for you
- 🔀 **Sync and async**: `Session` and `AsyncSession`; requests release the GIL
- 🖥️ **Runs where your code runs**: Linux servers (x86_64 and ARM), Windows, macOS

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

> **Pre-release.** Wheels for Linux (x86_64, aarch64, `manylinux_2_28`), Windows and
> macOS are built and tested by [CI](https://github.com/Sheekovic/ja4ke/blob/main/.github/workflows/wheels.yml); the PyPI release
> follows. Until then, build from source (see [Develop](#develop)).

```
pip install ja4ke
```

One `abi3` wheel per platform covers Python 3.9 and newer. Nothing to compile on
the server: no Rust, no BoringSSL, no browser.

## Help ja4ke support every browser

**The most valuable contribution takes 2 minutes and no code: capture a browser.**
Every browser, version and platform is a new profile, and you probably have one we
don't: Chrome on Android or macOS, Safari on iPhone, Edge, Opera, Brave, Samsung
Internet, a beta channel...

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
- 🧪 **Code**: HTTP/3/QUIC, TLS session resumption, HTTP/1.1 keep-alive and header
  capture, more JA4 variants (JA4H, JA4X). Check the roadmap below.
- 📖 **Docs and examples**: recipes for scrapers, API clients, test harnesses.

## How it works

| Path | What |
|---|---|
| `crates/ja4ke-core` | Profiles, ClientHello parser, JA4, Akamai HTTP/2 fingerprint |
| `crates/ja4ke-core/profiles` | The built-in browser profiles (TOML) |
| `crates/ja4ke-capture` | The capture tool: a local TLS + HTTP/2 server that records a browser |
| `crates/ja4ke-client` | The Session: BoringSSL TLS, HTTP/2, HTTP/1.1, cookies, proxies |
| `vendor/btls-sys` | BoringSSL build with ja4ke's patch |
| `bindings/python` | The `ja4ke` Python package (PyO3 + maturin) |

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
.venv/Scripts/python -m maturin develop -m bindings/python/Cargo.toml
.venv/Scripts/python -m pytest bindings/python/tests
```

Building BoringSSL needs CMake, a C++17 compiler and libclang; on Windows also
Visual Studio 2022 and NASM (`winget install Kitware.CMake NASM.NASM LLVM.LLVM`,
then `. .\scripts\dev-env.ps1` in each PowerShell window). On AlmaLinux/RHEL 8 or
in the `quay.io/pypa/manylinux_2_28` container, `bash scripts/build-linux-wheel.sh`
builds the Linux wheel. Set `JA4KE_NETWORK=1` to also run the tests against
public sites.

## Roadmap

- [x] Exact TLS ClientHello from profiles (BoringSSL)
- [x] HTTP/2 fingerprint, header order, cookies, redirects, proxies, sync + async
- [x] Capture tool for TLS, HTTP/2 and headers, local or over the network
- [x] Chrome 159, Firefox 162, Safari 26 (macOS)
- [x] Wheel builds for Linux, Windows and macOS
- [ ] PyPI release
- [ ] More profiles: Safari iOS, Chrome Android/macOS, Edge (**[you can help](#help-ja4ke-support-every-browser)**)
- [ ] TLS session resumption, HTTP/1.1 keep-alive, HTTP/3 / QUIC

## License

Dual-licensed under [MIT](https://github.com/Sheekovic/ja4ke/blob/main/LICENSE-MIT) or [Apache-2.0](https://github.com/Sheekovic/ja4ke/blob/main/LICENSE-APACHE), at your
option. Contributions are accepted under the same terms. BoringSSL
(`vendor/btls-sys/deps/boringssl`) keeps its own license.

## Use it responsibly

ja4ke makes your client look like a browser. It doesn't give you permission to
access anything. Respect sites' terms, rate limits and the law, and don't use it
to break into accounts or systems that aren't yours.
