# Sessions and requests

A `Session` is one browser: one profile, one cookie jar, one proxy, and the
browser's connection behaviour (HTTP/2 multiplexing, HTTP/1.1 keep-alive with
up to 6 connections per server, TLS session resumption, Happy Eyeballs).
`AsyncSession` is the same for asyncio, with `await` in front of each call.

```python
s = ja4ke.Session(
    "firefox-162-windows",
    proxy="socks5h://user:pass@host:1080",   # http://, socks5://, socks5h://
    timeout=30,                              # seconds, per request
    retries=2,                               # extra tries after a network error (GET, HEAD, PUT, DELETE, OPTIONS)
    locale="de-DE",                          # accept-language in the browser's format: de-DE,de;q=0.9
    auth=("user", "password"),               # or ja4ke.BearerAuth("token")
    cert=("client.pem", "client-key.pem"),   # client certificate
    headers={"x-api-key": "..."},            # added to every request
)
```

## Request kinds

A browser sends different headers for a page load and for a script's
`fetch()`. `kind="navigate"` or `kind="fetch"` picks the captured set;
requests with `json=` or `files=` are fetches by default, everything else a
navigation. `referer=` is the page the request comes from: it sets `referer`,
`origin` and `sec-fetch-site` the way the browser would.

```python
page = s.get("https://shop.example/cart")
s.post("https://shop.example/api/checkout", json={"id": 7}, referer=page.url)
```

## Per-request options

`params=`, `headers=` (replace the profile's value in place; new headers go
where the browser puts request-specific ones), `data=` (form dict or raw
bytes), `json=`, `files=`, `auth=`, `timeout=`, `follow_redirects=` (or
`allow_redirects=`), `proxy=`.

## File uploads

`files=` sends `multipart/form-data` exactly as the browser's `FormData`:
its boundary format (`----WebKitFormBoundary…` for Chromium and Safari,
`----geckoformboundary…` for Firefox) and part layout.

```python
with open("photo.jpg", "rb") as f:
    s.post(url, data={"title": "Hi"}, files={"photo": f})
s.post(url, files={"doc": ("report.csv", b"a,b\n1,2\n", "text/csv")})
```

## Cookies

```python
s.cookies                       # {name: value}
s.set_cookie("https://example.com/", "sid=abc; Path=/")
s.save_cookies("session.json"); s.load_cookies("session.json")
```

## Consistency warnings

A user agent from another browser than the profile's TLS fingerprint is the
classic way to get caught. ja4ke warns (`ja4ke.ConsistencyWarning`) when your
headers contradict the profile: another browser family, version or platform,
or `sec-ch-ua` with a non-Chromium profile. `ja4ke.consistency_problems(profile,
headers)` returns the same list.

## Errors

`ja4ke.RequestError` and its subclasses `Timeout`, `ProxyError`, `TLSError`,
`TooManyRedirects`, `WebSocketClosed`; `raise_for_status()` raises
`HTTPStatusError`.
