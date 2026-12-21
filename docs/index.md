# ja4ke

**An HTTP client for Python that looks exactly like a real browser**: the TLS
ClientHello, the HTTP/2 frames, HTTP/3 and QUIC, the headers and their order,
for page loads, `fetch()` calls and WebSockets, all captured from the real
browser.

```
pip install ja4ke
```

```python
import ja4ke

with ja4ke.Session("chrome-159-windows") as s:
    home = s.get("https://example.com/")
    api = s.post("https://example.com/api", json={"q": 1}, referer=home.url)
    print(api.status_code, api.http_version, s.cookies)
```

## Built-in profiles

| profile | captured from |
|---|---|
| `chrome-159-windows` | Chrome 159.0.8154.112 |
| `edge-159-windows` | Microsoft Edge 159.0.4402.72 |
| `brave-159-windows` | Brave 1.101.67 (Chromium 159) |
| `firefox-162-windows` | Firefox 162.0.1 |
| `chrome-157-android` | Chrome 157 for Android (Android emulator, newest image), HTTP/3 included |
| `samsung-31-android` | Samsung Internet 31 (Chromium 148), Samsung's own build in the Android emulator; HTTP/2 |
| `firefox-162-android` | Firefox 162.0.1 for Android (Android emulator), HTTP/3 included |
| `safari-26-macos` | Safari 26 on macOS, HTTP/3 included |
| `safari-26-ipados` | Safari 26.2 on iPadOS 26.2 (iPad simulator), HTTP/3 included |
| `opera-142-windows` | Opera 142.0.6098.45 (Chromium 159), HTTP/3 included |
| `safari-27-macos` | Safari 27.2 on macOS 26 (GitHub runner), HTTP/3 included |
| `safari-26-ios` | Safari 26.2 on iOS 26.2 (iOS Simulator), HTTP/3 included |
| `chrome-159-linux`, `chrome-159-macos` | Chrome 159 on Linux and macOS (GitHub runners) |
| `firefox-162-linux`, `firefox-162-macos` | Firefox 162 on Linux and macOS (GitHub runners) |

`ja4ke.builtin_profiles()` lists them; any captured TOML file works too
(`ja4ke.Profile.load("my-browser.toml")`). See
[Profiles](guide/profiles.md) for capturing your own.

## Where to go next

- [Sessions and requests](guide/sessions.md): request kinds, headers, cookies,
  proxies, retries, authentication, uploads.
- [Streaming](guide/streaming.md): large bodies, downloads, server-sent events.
- [WebSockets](guide/websockets.md).
- [HTTP/3 and QUIC](guide/http3.md): Alt-Svc upgrades with the browser's QUIC
  fingerprint.
- [JavaScript](javascript.md): `run_js` for scripts that compute a value,
  `Session.browse` for pages that need the real browser.
- An [AI skill](https://github.com/Sheekovic/ja4ke/tree/main/skills) that
  teaches coding assistants to use ja4ke well.
- [How ja4ke compares](comparison.md) with curl_cffi and tls-client, measured.
