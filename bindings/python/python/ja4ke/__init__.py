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
    TLSError,
    TooManyRedirects,
    __version__,
    builtin_profiles,
    ja4_from_client_hello,
)
from .session import (
    AsyncSession,
    Headers,
    HTTPStatusError,
    Response,
    Session,
    get,
    post,
    request,
)

__all__ = [
    "AsyncSession",
    "Headers",
    "HTTPStatusError",
    "Profile",
    "ProxyError",
    "RequestError",
    "Response",
    "Session",
    "TLSError",
    "Timeout",
    "TooManyRedirects",
    "__version__",
    "builtin_profiles",
    "get",
    "ja4_from_client_hello",
    "post",
    "request",
]
