"""ja4ke: an HTTP client that looks exactly like a real browser.

    import ja4ke

    s = ja4ke.Session("chrome-159-windows", proxy="socks5://user:pass@host:1080")
    r = s.get("https://example.com/")
    print(r.status_code, r.http_version, s.cookies)

TLS ClientHello, HTTP/2 frames and header order all come from the profile.
"""

from ._ja4ke import (
    Profile,
    ProxyError,
    RequestError,
    Timeout,
    JSError,
    TLSError,
    TooManyRedirects,
    __version__,
    builtin_profiles,
    ja4_from_client_hello,
)
from ._browse import BrowseError, BrowseResult
from ._forms import BasicAuth, BearerAuth, accept_language
from ._js import run_js
from ._stream import AsyncStreamResponse, ServerSentEvent, StreamResponse
from ._websocket import AsyncWebSocket, WebSocket, WebSocketClosed
from .session import (
    AsyncSession,
    ConsistencyWarning,
    Headers,
    HTTPStatusError,
    Response,
    Session,
    consistency_problems,
    get,
    post,
    request,
)

__all__ = [
    "AsyncSession",
    "AsyncStreamResponse",
    "AsyncWebSocket",
    "BasicAuth",
    "BearerAuth",
    "BrowseError",
    "BrowseResult",
    "ConsistencyWarning",
    "ServerSentEvent",
    "StreamResponse",
    "accept_language",
    "consistency_problems",
    "Headers",
    "HTTPStatusError",
    "JSError",
    "Profile",
    "ProxyError",
    "RequestError",
    "Response",
    "Session",
    "TLSError",
    "Timeout",
    "TooManyRedirects",
    "WebSocket",
    "WebSocketClosed",
    "__version__",
    "builtin_profiles",
    "get",
    "ja4_from_client_hello",
    "post",
    "request",
    "run_js",
]
