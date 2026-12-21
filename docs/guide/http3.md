# HTTP/3 and QUIC

Chrome, Edge, Brave and Firefox switch a site to HTTP/3 as soon as it
announces it with `Alt-Svc: h3=":443"`. Sites that see a "Chrome" that never
uses HTTP/3 have a reason to doubt it, so ja4ke does the same, with the
browser's measured QUIC fingerprint.

```python
import ja4ke

with ja4ke.Session("chrome-159-windows") as s:   # http3="auto" by default
    print(s.get("https://www.google.com/").http_version)   # HTTP/2: first contact
    print(s.get("https://www.google.com/").http_version)   # HTTP/3
```

## Modes

| `http3=` | Behaviour |
|---|---|
| `"auto"` (default) | Like the browser: the first response's `Alt-Svc` starts a QUIC connection in the background; later requests to that origin use it. When that connection has gone, the next request opens a new one and waits up to 250 ms for it (a resumed one with 0-RTT is ready at once) before using TCP, much like Chrome racing QUIC against TCP. |
| `"always"` | Every `https://` request tries HTTP/3 straight away (like Chrome's `--origin-to-force-quic-on`), falling back to TCP. |
| `"off"` | TCP only. |

HTTP/3 is used only when:

- the profile has a measured `[quic]` section (every built-in profile has
  one);
- the session has no proxy: browsers do not send QUIC through HTTP or SOCKS
  proxies, so neither does ja4ke.

If the QUIC connection fails (UDP blocked, a handshake error), the origin is
marked broken for five minutes and requests carry on over TCP, as in Chrome.
That includes a GET sent as 0-RTT data whose handshake then never completes:
it is sent again over TCP. `r.http_version` tells which one was used.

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

- **Resumed connections**: the saved TLS session (`pre_shared_key`) and
  `early_data`, with the control stream and GET/HEAD requests sent as 0-RTT
  data before the handshake ends (POST waits for it), and the
  `google_initial_rtt` transport parameter with the round-trip time measured
  on the previous connection, in microseconds. JA4
  `q13d0314h3_55b375c5d22e_79cc91d6b50c` for Chrome, the same as Chrome's own
  resumed connection. If the server refuses the 0-RTT data, the requests are
  sent again once the handshake is done.

One difference remains: in the first flight of a resumed connection Chrome
puts its 0-RTT data in three QUIC packets and ja4ke in two (in the same two
1230-byte datagrams).

### Firefox

Firefox's QUIC stack (neqo) looks nothing like Chrome's, and
`firefox-162-windows` reproduces it, measured from Firefox 162 with
`scripts/capture.py firefox --quic`:

- **TLS inside QUIC**: TLS 1.3 only, yet with `extended_master_secret` and
  `renegotiation_info`; extensions shuffled per connection but always ending
  with `quic_transport_parameters` and `encrypted_client_hello`
  (`permute_keep_last`). JA4 `q13d0315h3_55b375c5d22e_dc5437974b47`, and
  `q13d0317h3_55b375c5d22e_eaaab5390495` when resuming with 0-RTT: both the
  same as Firefox's own.
- **Transport parameters** in neqo's fixed order, with `min_ack_delay`,
  `reset_stream_at`, eight connection IDs and `version_information` listing
  a GREASE version, QUIC v2 and v1, in that order.
- **Packets**: a destination connection ID of random length (8 to 20 bytes),
  a 3-byte source ID, and neqo's "SNI slicing": the first Initial packet
  carries the ClientHello from the middle of the server name, then its start,
  alone in a datagram padded with zero bytes (1252 bytes, 1232 over IPv6).
- **HTTP/3**: Firefox's SETTINGS (WebTransport, datagrams, extended
  CONNECT), a GREASE frame of up to 7 bytes, `PRIORITY_UPDATE` in Firefox's
  compact form (`u=0,i`), the pseudo-header order
  `:method :scheme :authority :path`, an `alt-used` header, and no `te`
  header (sent over TCP only).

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
`udp/[::1]:8443` and writes the `[quic]` section into the profile. Chrome,
Edge and Brave are forced with `--origin-to-force-quic-on`; Firefox (on
`udp/127.0.0.1`, since it resolves `localhost` to IPv4) through prefs in a
throwaway profile: an Alt-Svc mapping for testing and a certificate override
for the capture server's certificate. Your own Firefox profile is not
touched. Safari has no such switch: the capture serves the page over HTTPS
with an `Alt-Svc: h3` header and reloads it until Safari moves onto QUIC, as
it would on a real site. That needs the capture certificate trusted
system-wide, so Safari runs only with `--throwaway-machine` (a CI runner or a
VM), and `--ios-simulator` captures iOS Safari in Xcode's simulator.
`--android-emulator` captures Chrome or Firefox in a running Android emulator
over adb: the page is opened at `ja4ke.test`, which the browser maps to
`10.0.2.2` (the emulator's alias for the host's loopback), so TCP and QUIC both
reach the capture server.
