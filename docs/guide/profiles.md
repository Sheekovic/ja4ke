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

## A capture server for everyone

`--serve DIR` keeps the tool running and captures every browser that opens the
page, many at once, so anyone can contribute a profile by opening a link:

```
ja4ke-capture --serve captures --listen 0.0.0.0:443 --host capture.example.org \
  --cert /etc/letsencrypt/live/capture.example.org/fullchain.pem \
  --key /etc/letsencrypt/live/capture.example.org/privkey.pem
```

With a real certificate (`--cert` and `--key`, PEM) visitors see no warning.
Each visitor's page load gets a random token that its script sends with every
request, so the connections of one browser make one profile. The page also
reports `navigator.maxTouchPoints` (an iPad says it is a Mac) and, in Chromium
browsers, the full version.

Each capture is named from what the browser sent (`sec-ch-ua`, the User-Agent),
for example `chrome-159-windows` or `samsung-31-android`, and saved:

- `captures/captures.jsonl`: one line per capture, with the name, a key that
  is the same for identical fingerprints, the JA4 and Akamai fingerprints, and
  `status`: `known` (same as the built-in profile of that name), `changed`
  (with the differences) or `new`;
- `captures/profiles/<name>-<key>.toml`: the profile, the first time a
  fingerprint is seen. Marked as not verified: review it before adding it.

HTTP/3 is captured too, the way a site gets it: once the TCP part is in, the
second page announces HTTP/3 (`Alt-Svc`, UDP on the same address) and its
script fetches until a fetch comes over HTTP/3, then once more on a new,
resumed connection, and loads a last page over it. The capture then has a
`[quic]` section and `captures.jsonl` its QUIC JA4. Browsers move to HTTP/3
only with a certificate from a public authority, so only on a real server;
one that does not move after about 15 tries is saved without it.
`--no-quic` turns this off.

No IP address is written anywhere. Addresses are held in memory only, to let
each one start `--per-address` captures an hour (20 by default);
`--max-connections` caps open connections (1024).
