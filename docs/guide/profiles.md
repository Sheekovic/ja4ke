# Profiles and capturing a browser

A profile is a TOML file with everything a browser sends: TLS (cipher
suites, extensions and their order or shuffling, groups, key shares,
signature algorithms, ALPN/ALPS, certificate compression, session
resumption behaviour), HTTP/2 (SETTINGS, WINDOW_UPDATE, priorities,
pseudo-header order), headers for page loads and `fetch()`, and the
WebSocket handshake.

```python
p = ja4ke.Profile.builtin("chrome-159-windows")
p.ja4(), p.akamai_h2(), p.validate()     # validate(): [] when consistent
s = ja4ke.Session(ja4ke.Profile.load("my-browser.toml"))
```

The TLS layer refuses a profile it cannot reproduce exactly, so you never get
a silently different fingerprint.

## Capturing a browser

`ja4ke-capture` is a local TLS + HTTP/2 server that records a browser:

```
cargo build --release -p ja4ke-capture
python scripts/capture.py chrome --out chrome.toml        # chrome, edge, brave, opera, firefox
python scripts/capture.py chrome --quic --out chrome.toml # also HTTP/3 and QUIC
python scripts/capture.py firefox --android-emulator --quic --out ff-android.toml
```

Safari (`--throwaway-machine`, plus `--ios-simulator` or `--ios-simulator ipad`
for iOS) and the Android emulator (`--android-emulator`: Chrome, Firefox or
Samsung Internet) are covered in [HTTP/3 and QUIC](http3.md#capturing-a-browsers-quic-layer).

The script opens the browser (a real window, kept off screen: headless
browsers announce themselves), skips the certificate warning for this run only,
waits for the capture and closes only what it started. Or run the tool by hand
and open the address it prints in any browser, on any device:

```
ja4ke-capture --name edge-159-windows --browser edge --version 159 --platform windows --out edge.toml
```

## Drift check

```
ja4ke-capture --compare crates/ja4ke-core/profiles/chrome-159-windows.toml chrome.toml
python scripts/capture.py chrome --compare crates/ja4ke-core/profiles
```

prints every difference (GREASE and shuffled order ignored) and exits with
status 3 if there is any. The weekly `capture` workflow runs this for Chrome
and Firefox on Linux, macOS and Windows and Edge on Windows, and opens an issue
when a browser update changes its fingerprint.
