# HTTP/3 and QUIC

Chrome, Edge and Brave switch a site to HTTP/3 as soon as it announces it with
`Alt-Svc: h3=":443"`. Sites that see a "Chrome" that never uses HTTP/3 have
a reason to doubt it, so ja4ke does the same, with the browser's measured QUIC
fingerprint.

```python
import ja4ke

with ja4ke.Session("chrome-159-windows") as s:   # http3="auto" by default
    print(s.get("https://www.google.com/").http_version)   # HTTP/2: first contact
    print(s.get("https://www.google.com/").http_version)   # HTTP/3
```

## Modes

| `http3=` | Behaviour |
|---|---|
| `"auto"` (default) | Like the browser: the first response's `Alt-Svc` starts a QUIC connection in the background; later requests to that origin use it. |
| `"always"` | Every `https://` request tries HTTP/3 straight away (like Chrome's `--origin-to-force-quic-on`), falling back to TCP. |
| `"off"` | TCP only. |

HTTP/3 is used only when:

- the profile has a measured `[quic]` section (Chrome, Edge and Brave today;
  Firefox and Safari profiles stay on TCP until their QUIC layer is captured);
- the session has no proxy: browsers do not send QUIC through HTTP or SOCKS
  proxies, so neither does ja4ke.

If the QUIC connection fails (UDP blocked, a handshake error), the origin is
marked broken for five minutes and requests carry on over TCP, as in Chrome.
`r.http_version` tells which one was used.

## What is reproduced

Measured from Chrome 159 with `ja4ke-capture --quic`:

- **TLS inside QUIC**: TLS 1.3 suites only, no GREASE, the browser's extension
  set (with `quic_transport_parameters`) shuffled per connection. JA4
  `q13d0312h3_55b375c5d22e_178839b6cec1` for Chrome.
- **Transport parameters**: the browser's values and set, a random reserved
  ("GREASE") parameter, `version_information` with a GREASE version, and
  Google's connection options, shuffled per connection.
- **Packets**: QUIC v1, 8-byte destination and empty source connection IDs,
  Initial datagrams of 1250 bytes (1230 over IPv6), and Chrome's "chaos
  protection": the ClientHello split into shuffled CRYPTO frames with PING and
  PADDING frames in between (a small patch to quinn-proto,
  `vendor/quinn-proto/patches/ja4ke.patch`).
- **HTTP/3**: the SETTINGS (with a GREASE setting), a GREASE frame on the
  control stream, a `PRIORITY_UPDATE` per request, QPACK-encoded headers with
  the pseudo-header order `:method :authority :scheme :path`, and the same
  header order as over HTTP/2.

Not yet: 0-RTT early data on resumed QUIC connections, and the
`google_initial_rtt` parameter Chrome adds once it knows the round-trip time.
Resumed connections do offer the saved TLS session (`pre_shared_key`), like
the browser.

## Checking it

```python
with ja4ke.Session("chrome-159-windows", http3="always") as s:
    info = s.get("https://quic.browserleaks.com/?minify=1").json()
    print(info["ja4"], info["h3_text"])
```

## Capturing a browser's QUIC layer

```bash
python scripts/capture.py chrome --quic --out chrome-159-windows.toml
```

The second run forces the browser onto HTTP/3 against a local QUIC server on
`udp/[::1]:8443` and writes the `[quic]` section into the profile.
