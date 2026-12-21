"""Browser-like sessions: ``Session`` (blocking) and ``AsyncSession`` (asyncio)."""

from __future__ import annotations

import json as _json
import os
import re
import warnings
from typing import Any, AsyncIterator, Iterable, Iterator, Mapping, Optional, Sequence, Union
from urllib.parse import urlencode, urlsplit, urlunsplit

from ._forms import AuthLike, accept_language, auth_header, encode_multipart
from ._ja4ke import Profile, RawSession, RequestError
from ._stream import AsyncStreamResponse, ServerSentEvent, StreamResponse
from ._browse import GEO_SERVICE, BrowseResult
from ._browse import browse as _browse
from ._js import run_js
from ._websocket import AsyncWebSocket, WebSocket

HeadersLike = Union[Mapping[str, str], Iterable["tuple[str, str]"], None]

DEFAULT_PROFILE = "chrome-159-windows"


class ConsistencyWarning(UserWarning):
    """A header you set disagrees with the profile's TLS and HTTP/2 fingerprint.

    Servers compare the user agent and client hints with the TLS fingerprint;
    a Firefox user agent over Chrome's TLS stands out more than either alone.
    """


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


_UA_BROWSER = [
    ("edge", re.compile(r"Edg/(\d+)")),
    ("opera", re.compile(r"OPR/(\d+)")),
    ("firefox", re.compile(r"Firefox/(\d+)")),
    ("chrome", re.compile(r"Chrome/(\d+)")),
    ("safari", re.compile(r"Version/(\d+)[\d.]* .*Safari/")),
]


def _ua_browser(ua: str) -> "tuple[str, str]":
    for name, pattern in _UA_BROWSER:
        m = pattern.search(ua)
        if m:
            return name, m.group(1)
    return "unknown", ""


def _ua_platform(ua: str) -> str:
    for needle, platform in (("Windows", "windows"), ("Android", "android"), ("iPhone", "ios"),
                             ("iPad", "ios"), ("Macintosh", "macos"), ("Linux", "linux")):
        if needle in ua:
            return platform
    return "unknown"


_CHROMIUM = {"chrome", "edge", "opera", "brave"}


def consistency_problems(profile: Profile, headers: Sequence["tuple[str, str]"]) -> list[str]:
    """Headers in ``headers`` that contradict the profile's fingerprint."""
    problems: list[str] = []
    values = {k.lower(): v for k, v in headers}
    want_ua = profile.user_agent or ""
    ua = values.get("user-agent")
    if ua is not None and want_ua and ua != want_ua:
        family, version = _ua_browser(ua)
        want_family, _ = _ua_browser(want_ua)
        same_family = family == want_family or (family in _CHROMIUM and want_family in _CHROMIUM)
        if not same_family:
            problems.append(
                f"user-agent says {family} but the TLS and HTTP/2 fingerprint is {profile.browser} "
                f"({profile.name}); use a {family} profile instead"
            )
        elif version and profile.version and version != profile.version.split(".")[0]:
            problems.append(
                f"user-agent says version {version} but the profile is {profile.browser} {profile.version}"
            )
        if _ua_platform(ua) != _ua_platform(want_ua):
            problems.append(
                f"user-agent platform ({_ua_platform(ua)}) differs from the profile's ({_ua_platform(want_ua)}); "
                "sec-ch-ua-platform and the TLS fingerprint still say the profile's"
            )
    if "sec-ch-ua" in values and profile.browser not in _CHROMIUM:
        problems.append(f"sec-ch-ua is only sent by Chromium browsers, not {profile.browser}")
    return problems


def _prepare(
    browser: str,
    session_headers: list["tuple[str, str]"],
    url: str,
    params: Any,
    headers: HeadersLike,
    data: Any,
    json: Any,
    files: Any,
    auth: AuthLike,
    kind: Optional[str],
) -> "tuple[str, list[tuple[str, str]], Optional[bytes], str]":
    merged = {k.lower(): (k, v) for k, v in session_headers}
    for k, v in _header_list(headers):
        merged[k.lower()] = (k, v)
    body: Optional[bytes] = None
    content_type = None
    if files is not None:
        body, content_type = encode_multipart(browser, data, files)
    elif json is not None:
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
    if content_type and (files is not None or "content-type" not in merged):
        merged["content-type"] = ("content-type", content_type)
    authorization = auth_header(auth)
    if authorization and "authorization" not in merged:
        merged["authorization"] = ("authorization", authorization)
    if kind is None:
        kind = "fetch" if (json is not None or files is not None) else "navigate"
    return _with_params(url, params), list(merged.values()), body, kind


class _Base:
    """Options shared by ``Session`` and ``AsyncSession``.

    ``retries``: extra attempts for GET/HEAD/OPTIONS/PUT/DELETE after a network
    error. ``locale``: a language tag (``"de-DE"``) or list, sent as
    ``accept-language`` in the browser's format. ``cert``: a client
    certificate, as ``(cert_chain.pem, private_key.pem)``. ``auth``: default
    credentials, ``(user, password)`` or ``BasicAuth``/``BearerAuth``.
    ``http3``: ``"auto"`` (like a browser: HTTP/3 once a server announces it
    with ``Alt-Svc``), ``"always"`` (straight to HTTP/3) or ``"off"``; profiles
    without a measured ``[quic]`` section and proxied sessions use TCP.
    """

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
        retries: int = 0,
        locale: Union[str, Sequence[str], None] = None,
        cert: "Optional[tuple[Union[str, os.PathLike[str]], Union[str, os.PathLike[str]]]]" = None,
        auth: AuthLike = None,
        resume_sessions: bool = True,
        http3: str = "auto",
    ) -> None:
        cert_paths = (os.fspath(cert[0]), os.fspath(cert[1])) if cert else None
        self._raw = RawSession(
            profile, proxy, verify, float(timeout), follow_redirects, max_redirects,
            int(retries), resume_sessions, cert_paths, http3,
        )
        #: The session's proxy, as given.
        self.proxy = proxy
        #: Headers added to every request (a request's own headers win).
        self.headers: list["tuple[str, str]"] = _header_list(headers)
        if locale is not None:
            self.headers = [h for h in self.headers if h[0].lower() != "accept-language"]
            self.headers.append(("accept-language", accept_language(locale)))
        self.auth: AuthLike = auth
        self._warned: set[str] = set()
        self._check(self.headers)

    @property
    def profile(self) -> Profile:
        return self._raw.profile

    def _check(self, headers: Sequence["tuple[str, str]"]) -> None:
        for problem in consistency_problems(self.profile, headers):
            if problem not in self._warned:
                self._warned.add(problem)
                warnings.warn(problem, ConsistencyWarning, stacklevel=4)

    def _args(
        self,
        method: str,
        url: str,
        params: Any,
        headers: HeadersLike,
        data: Any,
        json: Any,
        files: Any,
        auth: AuthLike,
        kind: Optional[str],
        referer: Optional[str],
        timeout: Optional[float],
        follow_redirects: Optional[bool],
        allow_redirects: Optional[bool],
        proxy: Optional[str],
    ) -> tuple:
        url, hdrs, body, kind = _prepare(
            self.profile.browser, self.headers, url, params, headers, data, json, files,
            auth if auth is not None else self.auth, kind,
        )
        if headers:
            self._check(_header_list(headers))
        if follow_redirects is None:
            follow_redirects = allow_redirects
        return (method, url, hdrs, body, kind, referer,
                None if timeout is None else float(timeout), follow_redirects, proxy)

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

    def _ws_args(
        self,
        url: str,
        protocols: Union[str, Sequence[str], None],
        origin: Optional[str],
        headers: HeadersLike,
        proxy: Optional[str],
        timeout: Optional[float],
    ) -> tuple:
        if isinstance(protocols, str):
            protocols = [protocols]
        # A page's script cannot add headers to a WebSocket; only the ones the
        # browser sends itself (user-agent, accept-language) come from the session.
        hdrs = [h for h in self.headers if h[0].lower() in ("user-agent", "accept-language")]
        own = _header_list(headers)
        if own:
            self._check(own)
            names = {k.lower() for k, _ in own}
            hdrs = [h for h in hdrs if h[0].lower() not in names] + own
        return (url, list(protocols or []), origin, hdrs, proxy,
                None if timeout is None else float(timeout))

    run_js = staticmethod(run_js)

    def close_connections(self) -> None:
        """Close idle connections; the next ones resume the TLS session, as a
        browser's new sockets do."""
        self._raw.close_connections()


_EVENT_HEADERS = [("accept", "text/event-stream"), ("cache-control", "no-cache")]


class Session(_Base):
    """A blocking browser session: one profile, cookie jar, proxy and connection pool.

    ``kind`` picks the browser request to imitate: ``"navigate"`` (a page load)
    or ``"fetch"`` (a script ``fetch()``). By default a request with ``json=``
    or ``files=`` is a fetch and everything else a navigation. ``referer`` is
    the page the request comes from; it sets ``referer``, ``origin`` and
    ``sec-fetch-site``.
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
        files: Any = None,
        auth: AuthLike = None,
        kind: Optional[str] = None,
        referer: Optional[str] = None,
        timeout: Optional[float] = None,
        follow_redirects: Optional[bool] = None,
        allow_redirects: Optional[bool] = None,
        proxy: Optional[str] = None,
    ) -> Response:
        args = self._args(method, url, params, headers, data, json, files, auth, kind, referer,
                          timeout, follow_redirects, allow_redirects, proxy)
        return Response(self._raw.request(*args))

    def stream(self, method: str, url: str, **kw: Any) -> StreamResponse:
        """Sends a request and returns once the headers arrive; read the body
        with ``iter_bytes()``, ``iter_lines()``, ``iter_events()`` or ``save()``.
        Use it in a ``with`` block so an unread body is released."""
        args = self._args(method, url, kw.pop("params", None), kw.pop("headers", None),
                          kw.pop("data", None), kw.pop("json", None), kw.pop("files", None),
                          kw.pop("auth", None), kw.pop("kind", None), kw.pop("referer", None),
                          kw.pop("timeout", None), kw.pop("follow_redirects", None),
                          kw.pop("allow_redirects", None), kw.pop("proxy", None))
        if kw:
            raise TypeError(f"unexpected arguments: {', '.join(kw)}")
        return StreamResponse(self._raw.stream(*args))

    def download(self, url: str, path: Union[str, "os.PathLike[str]"], **kw: Any) -> Response:
        """Saves the body of a GET to ``path`` without holding it in memory.
        Returns the response (its ``content`` is empty)."""
        with self.stream("GET", url, **kw) as r:
            r.raise_for_status()
            r.save(path)
            return _empty_response(r)

    def events(self, url: str, **kw: Any) -> Iterator[ServerSentEvent]:
        """Server-sent events from ``url``, requested like ``new EventSource(url)``."""
        headers = _EVENT_HEADERS + _header_list(kw.pop("headers", None))
        with self.stream("GET", url, headers=headers, kind=kw.pop("kind", "fetch"), **kw) as r:
            r.raise_for_status()
            yield from r.iter_events()

    def websocket(
        self,
        url: str,
        *,
        protocols: Union[str, Sequence[str], None] = None,
        origin: Optional[str] = None,
        headers: HeadersLike = None,
        proxy: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> WebSocket:
        """Opens a ``ws://`` or ``wss://`` WebSocket as a script on ``origin``
        (default: the server's own origin) would, with the session's cookies."""
        return WebSocket(self._raw.websocket(*self._ws_args(url, protocols, origin, headers, proxy, timeout)))

    def browse(
        self,
        url: str,
        *,
        until: str = "load",
        until_cookie: Optional[str] = None,
        timeout: float = 60.0,
        headless: bool = False,
        executable: Optional[str] = None,
        strict_version: bool = True,
        timezone: Optional[str] = None,
        geolocation: Any = None,
        locale: Optional[str] = None,
        geo_service: str = GEO_SERVICE,
    ) -> BrowseResult:
        """Opens ``url`` once in the real browser of the profile (a desktop
        Chrome, Edge, Brave or Opera profile; a phone's is refused with
        :class:`BrowseError`), through the session's proxy, and waits for ``until``
        (``"load"``, ``"domcontentloaded"``, ``"networkidle"``) or for the cookie
        ``until_cookie``. The browser's cookies then go into this session, so
        the following ja4ke requests continue where the browser stopped.

        The installed browser must be the profile's version
        (``strict_version``). ``headless`` runs it without a window; its user
        agent and client hints are then set from the profile.

        What the page's JavaScript sees of the place: ``timezone`` (an IANA
        name such as ``"Europe/Berlin"``), ``geolocation`` (``(latitude,
        longitude[, accuracy_m])``, granted to the page) and ``locale``
        (default: the session's ``locale``). ``timezone="auto"`` and
        ``geolocation="auto"`` use where the proxy's exit IP is, looked up at
        ``geo_service`` through the proxy; without a proxy they change
        nothing, since the browser already is where the machine is."""
        return _browse(self, url, until=until, until_cookie=until_cookie, timeout=timeout,
                       headless=headless, executable=executable, strict_version=strict_version,
                       timezone=timezone, geolocation=geolocation, locale=locale,
                       geo_service=geo_service)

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
        """Close connections and forget TLS sessions (cookies stay)."""
        self._raw.close()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class _AsyncStreamContext:
    """``await s.stream(...)`` or ``async with s.stream(...) as r``."""

    def __init__(self, coro: Any) -> None:
        self._coro = coro
        self._response: Optional[AsyncStreamResponse] = None

    def __await__(self) -> Any:
        return self._open().__await__()

    async def _open(self) -> AsyncStreamResponse:
        self._response = AsyncStreamResponse(await self._coro)
        return self._response

    async def __aenter__(self) -> AsyncStreamResponse:
        return await self._open()

    async def __aexit__(self, *exc: Any) -> None:
        if self._response is not None:
            self._response.close()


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
        files: Any = None,
        auth: AuthLike = None,
        kind: Optional[str] = None,
        referer: Optional[str] = None,
        timeout: Optional[float] = None,
        follow_redirects: Optional[bool] = None,
        allow_redirects: Optional[bool] = None,
        proxy: Optional[str] = None,
    ) -> Response:
        args = self._args(method, url, params, headers, data, json, files, auth, kind, referer,
                          timeout, follow_redirects, allow_redirects, proxy)
        return Response(await self._raw.request_async(*args))

    def stream(self, method: str, url: str, **kw: Any) -> _AsyncStreamContext:
        """``async with s.stream("GET", url) as r: async for chunk in r.aiter_bytes(): ...``"""
        args = self._args(method, url, kw.pop("params", None), kw.pop("headers", None),
                          kw.pop("data", None), kw.pop("json", None), kw.pop("files", None),
                          kw.pop("auth", None), kw.pop("kind", None), kw.pop("referer", None),
                          kw.pop("timeout", None), kw.pop("follow_redirects", None),
                          kw.pop("allow_redirects", None), kw.pop("proxy", None))
        if kw:
            raise TypeError(f"unexpected arguments: {', '.join(kw)}")
        return _AsyncStreamContext(self._raw.stream_async(*args))

    async def download(self, url: str, path: Union[str, "os.PathLike[str]"], **kw: Any) -> Response:
        async with self.stream("GET", url, **kw) as r:
            r.raise_for_status()
            await r.save(path)
            return _empty_response(r)

    async def events(self, url: str, **kw: Any) -> AsyncIterator[ServerSentEvent]:
        headers = _EVENT_HEADERS + _header_list(kw.pop("headers", None))
        async with self.stream("GET", url, headers=headers, kind=kw.pop("kind", "fetch"), **kw) as r:
            r.raise_for_status()
            async for event in r.aiter_events():
                yield event

    async def websocket(
        self,
        url: str,
        *,
        protocols: Union[str, Sequence[str], None] = None,
        origin: Optional[str] = None,
        headers: HeadersLike = None,
        proxy: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> AsyncWebSocket:
        """Awaitable form of ``Session.websocket``."""
        args = self._ws_args(url, protocols, origin, headers, proxy, timeout)
        return AsyncWebSocket(await self._raw.websocket_async(*args))

    async def browse(self, url: str, **kw: Any) -> BrowseResult:
        """Awaitable form of ``Session.browse`` (the browser runs in a thread)."""
        import asyncio

        return await asyncio.to_thread(_browse, self, url, **kw)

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
        """Close connections and forget TLS sessions (cookies stay)."""
        self._raw.close()

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()


class _EmptyRaw:
    def __init__(self, r: Any) -> None:
        self.status = r.status_code
        self.url = r.url
        self.http_version = r.http_version
        self.headers = r.headers.items()
        self.history = r.history
        self.content = b""


def _empty_response(r: Any) -> Response:
    return Response(_EmptyRaw(r))


def request(method: str, url: str, **kw: Any) -> Response:
    """One request with a fresh Chrome session."""
    with Session() as s:
        return s.request(method, url, **kw)


def get(url: str, **kw: Any) -> Response:
    return request("GET", url, **kw)


def post(url: str, **kw: Any) -> Response:
    return request("POST", url, **kw)
