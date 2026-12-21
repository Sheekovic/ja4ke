from os import PathLike
from typing import Any, Awaitable, Optional, Union

__version__: str

class Profile:
    """A browser fingerprint profile (TLS, HTTP/2, HTTP/3 and header order)."""

    @staticmethod
    def load(path: Union[str, PathLike[str]]) -> "Profile":
        """Reads a profile from a TOML file (as written by ja4ke-capture)."""
    @staticmethod
    def from_toml(text: str) -> "Profile":
        """Parses a profile from TOML text."""
    @staticmethod
    def builtin(name: str) -> "Profile":
        """One of the built-in profiles; see `builtin_profiles()`."""
    @property
    def name(self) -> str: ...
    @property
    def browser(self) -> str: ...
    @property
    def version(self) -> str: ...
    @property
    def user_agent(self) -> Optional[str]: ...
    @property
    def verified(self) -> bool: ...
    @property
    def platform(self) -> Optional[str]: ...
    def headers(self, kind: str) -> list[tuple[str, str]]:
        """The headers a request of `kind` ("navigate" or "fetch") starts from, in order."""
    def diff(self, other: "Profile") -> list[str]:
        """Every field that differs from `other`, one line each; empty when identical."""
    def ja4(self) -> str:
        """The JA4 fingerprint of the TLS ClientHello this profile sends over TCP."""
    def ja4_r(self) -> str:
        """JA4 in its raw (unhashed) form."""
    def akamai_h2(self) -> Optional[str]:
        """The Akamai HTTP/2 fingerprint, or None without an [http2] section."""
    def validate(self) -> list[str]:
        """Inconsistencies in the profile; empty when none."""
    def to_toml(self) -> str:
        """The profile as TOML, in the format ja4ke-capture writes."""

def builtin_profiles() -> list[str]:
    """Names of the built-in profiles."""
def ja4_from_client_hello(data: bytes) -> str:
    """The JA4 of a raw TLS ClientHello record."""
def run_js_json(
    script: str, expression: Optional[str] = None, timeout: float = 5.0, memory_limit: int = 67108864
) -> Optional[str]: ...

class RequestError(Exception): ...
class Timeout(RequestError): ...
class ProxyError(RequestError): ...
class TLSError(RequestError): ...
class TooManyRedirects(RequestError): ...
class JSError(Exception): ...

class RawResponse:
    status: int
    url: str
    http_version: str
    headers: list[tuple[str, str]]
    history: list[str]
    content: bytes

class RawStream:
    status: int
    url: str
    http_version: str
    headers: list[tuple[str, str]]
    history: list[str]
    def next_chunk(self) -> Optional[bytes]: ...
    def next_chunk_async(self) -> Awaitable[Optional[bytes]]: ...
    def close(self) -> None: ...

# A received message: ("text", str), ("binary", bytes) or ("close", (code, reason) | None);
# None once the connection is gone.
WsMessage = Optional[tuple[str, Any]]

class RawWebSocket:
    protocol: Optional[str]
    extensions: Optional[str]
    def send_text(self, text: str) -> None: ...
    def send_bytes(self, data: bytes) -> None: ...
    def ping(self, data: bytes) -> None: ...
    def recv(self, timeout: Optional[float] = None) -> WsMessage: ...
    def close(self, code: int = 1000, reason: str = "") -> None: ...
    def send_text_async(self, text: str) -> Awaitable[None]: ...
    def send_bytes_async(self, data: bytes) -> Awaitable[None]: ...
    def recv_async(self, timeout: Optional[float] = None) -> Awaitable[WsMessage]: ...
    def close_async(self, code: int = 1000, reason: str = "") -> Awaitable[None]: ...

class RawSession:
    def __init__(
        self,
        profile: Union[str, Profile],
        proxy: Optional[str] = None,
        verify: bool = True,
        timeout: float = 30.0,
        follow_redirects: bool = True,
        max_redirects: int = 10,
        retries: int = 0,
        resume_sessions: bool = True,
        cert: Optional[tuple[str, str]] = None,
        http3: str = "auto",
    ) -> None: ...
    @property
    def profile(self) -> Profile: ...
    def request(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: Optional[bytes],
        kind: str,
        referer: Optional[str],
        timeout: Optional[float] = None,
        follow_redirects: Optional[bool] = None,
        proxy: Optional[str] = None,
    ) -> RawResponse: ...
    def request_async(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: Optional[bytes],
        kind: str,
        referer: Optional[str],
        timeout: Optional[float] = None,
        follow_redirects: Optional[bool] = None,
        proxy: Optional[str] = None,
    ) -> Awaitable[RawResponse]: ...
    def stream(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: Optional[bytes],
        kind: str,
        referer: Optional[str],
        timeout: Optional[float] = None,
        follow_redirects: Optional[bool] = None,
        proxy: Optional[str] = None,
    ) -> RawStream: ...
    def stream_async(
        self,
        method: str,
        url: str,
        headers: list[tuple[str, str]],
        body: Optional[bytes],
        kind: str,
        referer: Optional[str],
        timeout: Optional[float] = None,
        follow_redirects: Optional[bool] = None,
        proxy: Optional[str] = None,
    ) -> Awaitable[RawStream]: ...
    def websocket(
        self,
        url: str,
        protocols: list[str] = ...,
        origin: Optional[str] = None,
        headers: list[tuple[str, str]] = ...,
        proxy: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> RawWebSocket: ...
    def websocket_async(
        self,
        url: str,
        protocols: list[str] = ...,
        origin: Optional[str] = None,
        headers: list[tuple[str, str]] = ...,
        proxy: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> Awaitable[RawWebSocket]: ...
    def close(self) -> None: ...
    def close_connections(self) -> None: ...
    def cookies(self) -> list[tuple[str, str, str, str]]: ...
    def set_cookie(self, url: str, set_cookie: str) -> None: ...
    def clear_cookies(self) -> None: ...
    def save_cookies(self) -> str: ...
    def load_cookies(self, json: str) -> None: ...
