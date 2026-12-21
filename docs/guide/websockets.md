# WebSockets

```python
with s.websocket("wss://example.com/socket", protocols=["chat"]) as ws:
    ws.send("hello")          # str: text message, bytes: binary
    print(ws.recv(timeout=5))
    for message in ws:        # until the server closes
        ...
```

```python
ws = await s.websocket(url)   # AsyncSession
await ws.send("hi"); print(await ws.recv())
async for message in ws: ...
await ws.close()
```

What ja4ke reproduces, measured from Chrome 159, Edge 159, Brave 159 and
Firefox 162:

- The WebSocket gets **its own TLS connection**, offering only `http/1.1`.
  Chromium leaves out ALPS there and Firefox certificate compression, and the
  connection resumes the page's TLS session.
- The **upgrade request** has the browser's headers, in its order and
  capitalization: Chrome's `Pragma`/`Cache-Control` first, Firefox's
  `Sec-Fetch-*` headers, `Sec-WebSocket-Protocol` where each puts it.
- `origin=` is the page the script runs on (default: the server's own
  origin); it also sets `Sec-Fetch-Site` for Firefox. The session's cookies
  are sent and cookies set by the server are kept.
- `permessage-deflate` compression, ping/pong, fragmented messages and the
  closing handshake are handled for you.
