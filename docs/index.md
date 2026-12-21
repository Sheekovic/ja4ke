# ja4ke

**An HTTP client for Python that looks exactly like a real browser**: the TLS
ClientHello, the HTTP/2 frames, HTTP/3 and QUIC, the headers and their order,
for page loads, `fetch()` calls and WebSockets, all captured from the real
browser.

```
pip install -U ja4ke
```

```python
import ja4ke

with ja4ke.Session("chrome-159-windows") as s:
    home = s.get("https://example.com/")
    api = s.post("https://example.com/api", json={"q": 1}, referer=home.url)
    print(api.status_code, api.http_version, s.cookies)
```

## Built-in profiles

20 profiles, each one captured from the real browser on that platform, desktop
and mobile:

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
flags any change.

```python
s = ja4ke.Session("safari-27-ios")         # an iPhone
s = ja4ke.Session("samsung-31-android")    # a Galaxy phone's browser
```

??? note "Where each profile was captured"

    | profile | captured from |
    |---|---|
    | `chrome-159-windows` | Chrome 159.0.8154.112 on Windows |
    | `chrome-159-macos` | Chrome 159.0.8154.59 on macOS 15 (GitHub runner) |
    | `chrome-159-linux` | Chrome 159.0.8154.112 on Ubuntu 24.04 (GitHub runner) |
    | `chrome-159-android` | Chrome 159.0.8154.112 for Android on a real Samsung Galaxy (HTTP/3 from the emulator's Chrome 157) |
    | `chrome-157-android` | Chrome 157.0.8103.50 for Android (Android emulator, newest image) |
    | `chrome-160-ios` | Chrome 160.0.8195.43 on a real iPhone, iOS 27.2.1 |
    | `edge-159-windows` | Microsoft Edge 159.0.4402.72 |
    | `brave-159-windows` | Brave 1.101.67 (Chromium 159) |
    | `opera-142-windows` | Opera 142.0.6098.45 (Chromium 159) |
    | `operagx-142-windows` | Opera GX 142.0.6098.52 (Chromium 159), Opera's own with the GX brand |
    | `firefox-162-windows` | Firefox 162.0.1 on Windows |
    | `firefox-162-macos` | Firefox 162.0 on macOS 15 (GitHub runner) |
    | `firefox-162-linux` | Firefox 162.0.1 on Ubuntu 24.04 (GitHub runner) |
    | `firefox-162-android` | Firefox 162.0.1 for Android (Android emulator) |
    | `safari-26-macos` | Safari 26.6 on macOS 26 |
    | `safari-27-macos` | Safari 27.2 on macOS 26 (GitHub runner) |
    | `safari-27-ios` | Safari 27.2 on a real iPhone, iOS 27.2.1 |
    | `safari-26-ios` | Safari 26.2 on iOS 26.2 (iOS simulator) |
    | `safari-26-ipados` | Safari 26.2 on iPadOS 26.2 (iPad simulator) |
    | `samsung-31-android` | Samsung Internet 31.0.0.81 (Chromium 148), Samsung's own build (Android emulator) |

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
