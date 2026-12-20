"""Browser-like sessions: ``Session`` (blocking) and ``AsyncSession`` (asyncio)."""

from __future__ import annotations

import json as _json
import os
from typing import Any, Iterable, Iterator, Mapping, Optional, Union
from urllib.parse import urlencode, urlsplit, urlunsplit

from ._ja4ke import Profile, RawSession, RequestError

HeadersLike = Union[Mapping[str, str], Iterable["tuple[str, str]"], None]

DEFAULT_PROFILE = "chrome-159-windows"


class HTTPStatusError(RequestError):
    """Raised by ``Response.raise_for_status()`` for 4xx and 5xx responses."""

    def __init__(self, message: str, response: "Response") -> None:
        super().__init__(message)
        self.response = response


class Headers:
    """Response headers, in the order the server sent them.

    Lookups ignore case. ``get`` joins repeated headers with ", " (except
    ``set-cookie``); ``get_list`` returns each value separately.
    """

    def __init__(self, items: Iterable["tuple[str, str]"]) -> None:
        self._items = [(k.lower(), v) for k, v in items]

    def get_list(self, name: str) -> list[str]:
        name = name.lower()
        return [v for k, v in self._items if k == name]

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        values = self.get_list(name)
        if not values:
            return default
        return values[0] if name.lower() == "set-cookie" else ", ".join(values)

    def __getitem__(self, name: str) -> str:
        value = self.get(name)
        if value is None:
            raise KeyError(name)
        return value

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and bool(self.get_list(name))

    def __iter__(self) -> Iterator[str]:
        seen: list[str] = []
        for k, _ in self._items:
            if k not in seen:
                seen.append(k)
        return iter(seen)

    def __len__(self) -> int:
        return len(list(iter(self)))

    def items(self) -> list["tuple[str, str]"]:
        return list(self._items)

    def __repr__(self) -> str:
        return f"Headers({self._items!r})"


class Response:
    def __init__(self, raw: Any) -> None:
        self.status_code: int = raw.status
        self.url: str = raw.url
        self.http_version: str = raw.http_version
        self.headers = Headers(raw.headers)
        self.content: bytes = raw.content
        #: URLs that redirected to this response, oldest first.
        self.history: list[str] = list(raw.history)

    @property
    def ok(self) -> bool:
        return self.status_code < 400

    @property
    def encoding(self) -> str:
        content_type = self.headers.get("content-type", "") or ""
        for part in content_type.split(";")[1:]:
            key, _, value = part.strip().partition("=")
            if key.lower() == "charset" and value:
                return value.strip("\"'")
        return "utf-8"

    @property
    def text(self) -> str:
        try:
            return self.content.decode(self.encoding, errors="replace")
        except LookupError:
            return self.content.decode("utf-8", errors="replace")

    def json(self, **kwargs: Any) -> Any:
        return _json.loads(self.content, **kwargs)

    def raise_for_status(self) -> "Response":
        if self.status_code >= 400:
            raise HTTPStatusError(f"HTTP {self.status_code} for {self.url}", self)
        return self

    def __repr__(self) -> str:
        return f"<Response [{self.status_code}] {self.http_version}>"


def _header_list(headers: HeadersLike) -> list["tuple[str, str]"]:
    if headers is None:
        return []
    items = headers.items() if isinstance(headers, Mapping) else headers
    return [(str(k), str(v)) for k, v in items]


def _with_params(url: str, params: Any) -> str:
    if not params:
        return url
    parts = urlsplit(url)
    extra = urlencode(params, doseq=True)
    query = f"{parts.query}&{extra}" if parts.query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _prepare(
    session_headers: list["tuple[str, str]"],
    url: str,
    params: Any,
    headers: HeadersLike,
    data: Any,
    json: Any,
    kind: Optional[str],
) -> "tuple[str, list[tuple[str, str]], Optional[bytes], str]":
    merged = {k.lower(): (k, v) for k, v in session_headers}
    for k, v in _header_list(headers):
        merged[k.lower()] = (k, v)
    body: Optional[bytes] = None
    content_type = None
    if json is not None:
        body = _json.dumps(json, separators=(",", ":"), ensure_ascii=False).encode()
        content_type = "application/json"
    elif isinstance(data, (bytes, bytearray, memoryview)):
        body = bytes(data)
    elif isinstance(data, str):
        body = data.encode()
        content_type = "text/plain;charset=UTF-8"
    elif data is not None:
        body = urlencode(data, doseq=True).encode()
        content_type = "application/x-www-form-urlencoded"
    if content_type and "content-type" not in merged:
        merged["content-type"] = ("content-type", content_type)
    if kind is None:
        kind = "fetch" if json is not None else "navigate"
    return _with_params(url, params), list(merged.values()), body, kind


class _Base:
    def __init__(
        self,
        profile: Union[str, Profile] = DEFAULT_PROFILE,
        *,
        proxy: Optional[str] = None,
        verify: bool = True,
        timeout: float = 30.0,
        follow_redirects: bool = True,
        max_redirects: int = 10,
        headers: HeadersLike = None,
    ) -> None:
        self._raw = RawSession(profile, proxy, verify, float(timeout), follow_redirects, max_redirects)
        #: Headers added to every request (a request's own headers win).
        self.headers: list["tuple[str, str]"] = _header_list(headers)

    @property
    def profile(self) -> Profile:
        return self._raw.profile

    @property
    def cookies(self) -> dict[str, str]:
        """Cookie name → value (when several domains share a name, the last wins)."""
        return {name: value for name, value, _, _ in self._raw.cookies()}

    def get_cookies(self) -> list["tuple[str, str, str, str]"]:
        """Every cookie as (name, value, domain, path)."""
        return self._raw.cookies()

    def set_cookie(self, url: str, set_cookie: str) -> None:
        """Add a cookie as if ``url`` had sent this ``Set-Cookie`` value."""
        self._raw.set_cookie(url, set_cookie)

    def clear_cookies(self) -> None:
        self._raw.clear_cookies()

    def save_cookies(self, path: Union[str, "os.PathLike[str]", None] = None) -> str:
        """The whole cookie jar as JSON; also written to ``path`` if given."""
        data = self._raw.save_cookies()
        if path is not None:
            with open(path, "w", encoding="utf-8") as f:
                f.write(data)
        return data

    def load_cookies(self, source: Union[str, "os.PathLike[str]"]) -> None:
        """Replace the jar with JSON from ``save_cookies`` (text or a file path)."""
        text = str(source)
        if not text.lstrip().startswith(("[", "{")) and os.path.exists(text):
            with open(text, encoding="utf-8") as f:
                text = f.read()
        self._raw.load_cookies(text)


class Session(_Base):
    """A blocking browser session: one profile, cookie jar, proxy and connection pool.

    ``kind`` picks the browser request to imitate: ``"navigate"`` (a page load)
    or ``"fetch"`` (a script ``fetch()``). By default a request with ``json=``
    is a fetch and everything else a navigation. ``referer`` is the page the
    request comes from; it sets ``referer``, ``origin`` and ``sec-fetch-site``.
    """

    def request(
        self,
        method: str,
        url: str,
        *,
        params: Any = None,
        headers: HeadersLike = None,
        data: Any = None,
        json: Any = None,
        kind: Optional[str] = None,
        referer: Optional[str] = None,
    ) -> Response:
        url, hdrs, body, kind = _prepare(self.headers, url, params, headers, data, json, kind)
        return Response(self._raw.request(method, url, hdrs, body, kind, referer))

    def get(self, url: str, **kw: Any) -> Response:
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw: Any) -> Response:
        return self.request("HEAD", url, **kw)

    def options(self, url: str, **kw: Any) -> Response:
        return self.request("OPTIONS", url, **kw)

    def post(self, url: str, **kw: Any) -> Response:
        return self.request("POST", url, **kw)

    def put(self, url: str, **kw: Any) -> Response:
        return self.request("PUT", url, **kw)

    def patch(self, url: str, **kw: Any) -> Response:
        return self.request("PATCH", url, **kw)

    def delete(self, url: str, **kw: Any) -> Response:
        return self.request("DELETE", url, **kw)

    def close(self) -> None:
        """Nothing to release yet; kept for ``with`` blocks and API parity."""

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class AsyncSession(_Base):
    """``Session`` for asyncio: the same options, with awaitable requests."""

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Any = None,
        headers: HeadersLike = None,
        data: Any = None,
        json: Any = None,
        kind: Optional[str] = None,
        referer: Optional[str] = None,
    ) -> Response:
        url, hdrs, body, kind = _prepare(self.headers, url, params, headers, data, json, kind)
        return Response(await self._raw.request_async(method, url, hdrs, body, kind, referer))

    async def get(self, url: str, **kw: Any) -> Response:
        return await self.request("GET", url, **kw)

    async def head(self, url: str, **kw: Any) -> Response:
        return await self.request("HEAD", url, **kw)

    async def options(self, url: str, **kw: Any) -> Response:
        return await self.request("OPTIONS", url, **kw)

    async def post(self, url: str, **kw: Any) -> Response:
        return await self.request("POST", url, **kw)

    async def put(self, url: str, **kw: Any) -> Response:
        return await self.request("PUT", url, **kw)

    async def patch(self, url: str, **kw: Any) -> Response:
        return await self.request("PATCH", url, **kw)

    async def delete(self, url: str, **kw: Any) -> Response:
        return await self.request("DELETE", url, **kw)

    async def close(self) -> None:
        """Nothing to release yet; kept for ``async with`` blocks."""

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()


def request(method: str, url: str, **kw: Any) -> Response:
    """One request with a fresh Chrome session."""
    return Session().request(method, url, **kw)


def get(url: str, **kw: Any) -> Response:
    return request("GET", url, **kw)


def post(url: str, **kw: Any) -> Response:
    return request("POST", url, **kw)
