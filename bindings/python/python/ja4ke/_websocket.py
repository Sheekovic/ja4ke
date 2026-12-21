"""WebSockets opened the way the profile's browser opens them."""

from __future__ import annotations

from typing import Any, AsyncIterator, Iterator, Optional, Union

from ._ja4ke import RequestError


class WebSocketClosed(RequestError):
    """The WebSocket is closed; ``code`` and ``reason`` are the server's."""

    def __init__(self, code: Optional[int], reason: str) -> None:
        super().__init__(f"WebSocket closed (code={code}, reason={reason!r})")
        self.code = code
        self.reason = reason


Data = Union[str, bytes]


class _Common:
    def __init__(self, raw: Any) -> None:
        self._raw = raw
        #: The subprotocol the server picked, if any.
        self.protocol: Optional[str] = raw.protocol
        #: The server's ``Sec-WebSocket-Extensions`` answer.
        self.extensions: Optional[str] = raw.extensions
        self.close_code: Optional[int] = None
        self.close_reason: str = ""
        self.closed = False

    def _message(self, m: Any) -> Data:
        if m is None or m[0] == "close":
            if m is not None and m[1] is not None:
                self.close_code, self.close_reason = m[1]
            self.closed = True
            raise WebSocketClosed(self.close_code, self.close_reason)
        return m[1] if m[0] == "text" else bytes(m[1])

    def __repr__(self) -> str:
        state = "closed" if self.closed else "open"
        return f"<{type(self).__name__} {state} protocol={self.protocol!r}>"


class WebSocket(_Common):
    """A blocking WebSocket. Iterate it to receive messages until it closes."""

    def send(self, data: Data) -> None:
        if isinstance(data, str):
            self._raw.send_text(data)
        else:
            self._raw.send_bytes(bytes(data))

    def recv(self, timeout: Optional[float] = None) -> Data:
        """The next message: ``str`` for text, ``bytes`` for binary. Raises
        ``WebSocketClosed`` once the WebSocket is closed, ``Timeout`` after
        ``timeout`` seconds."""
        return self._message(self._raw.recv(timeout))

    def ping(self, data: bytes = b"") -> None:
        self._raw.ping(data)

    def close(self, code: int = 1000, reason: str = "") -> None:
        """Starts the closing handshake and waits for the server's answer."""
        if self.closed:
            return
        self._raw.close(code, reason)
        try:
            while True:
                self._message(self._raw.recv(5.0))
        except (WebSocketClosed, RequestError):
            self.closed = True

    def __iter__(self) -> Iterator[Data]:
        while True:
            try:
                yield self.recv()
            except WebSocketClosed:
                return

    def __enter__(self) -> "WebSocket":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class AsyncWebSocket(_Common):
    """The asyncio form of ``WebSocket``; use ``async for`` to receive."""

    async def send(self, data: Data) -> None:
        if isinstance(data, str):
            await self._raw.send_text_async(data)
        else:
            await self._raw.send_bytes_async(bytes(data))

    async def recv(self, timeout: Optional[float] = None) -> Data:
        return self._message(await self._raw.recv_async(timeout))

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        await self._raw.close_async(code, reason)
        try:
            while True:
                self._message(await self._raw.recv_async(5.0))
        except (WebSocketClosed, RequestError):
            self.closed = True

    def __aiter__(self) -> AsyncIterator[Data]:
        return self._iter()

    async def _iter(self) -> AsyncIterator[Data]:
        while True:
            try:
                yield await self.recv()
            except WebSocketClosed:
                return

    async def __aenter__(self) -> "AsyncWebSocket":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()
