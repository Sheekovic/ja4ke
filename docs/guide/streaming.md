# Streaming, downloads and events

`stream()` returns once the headers arrive; the body is read as it comes,
decoded (gzip, deflate, Brotli, zstd) on the fly.

```python
with s.stream("GET", "https://example.com/big.json") as r:
    for chunk in r.iter_bytes():      # also iter_text(), iter_lines()
        process(chunk)

s.download("https://example.com/file.zip", "file.zip")   # straight to disk
```

Async:

```python
async with s.stream("GET", url) as r:
    async for line in r.aiter_lines():
        ...
```

`timeout=` limits the wait for the headers, then each wait for more of the
body. Leaving the `with` block early cancels the rest of the body (HTTP/2:
the stream is reset; HTTP/1.1: the connection is closed).

## Server-sent events

`events()` requests the URL the way `new EventSource(url)` does
(`accept: text/event-stream`, `cache-control: no-cache`, fetch headers) and
parses the stream per the HTML standard:

```python
for event in s.events("https://example.com/updates"):
    print(event.event, event.data, event.id)
```

With `AsyncSession`: `async for event in s.events(url)`.
