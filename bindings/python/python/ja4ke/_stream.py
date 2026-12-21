"""Streamed responses: bodies read as they arrive, lines, server-sent events."""

from __future__ import annotations

import codecs
import os
from dataclasses import dataclass
from typing import Any, AsyncIterator, Iterator, Optional, Union


@dataclass
class ServerSentEvent:
    """One event from a ``text/event-stream`` response."""

    data: str
    event: str = "message"
    id: Optional[str] = None
    retry: Optional[int] = None


class _EventParser:
    """The WHATWG event-stream format, fed line by line."""

    def __init__(self) -> None:
        self._data: list[str] = []
        self._event = ""
        self._id: Optional[str] = None
        self._retry: Optional[int] = None

    def feed(self, line: str) -> Optional[ServerSentEvent]:
        if line == "":
            if not self._data and not self._event:
                return None
            event = ServerSentEvent("\n".join(self._data), self._event or "message", self._id, self._retry)
            self._data, self._event, self._retry = [], "", None
            return event
        if line.startswith(":"):
            return None  # comment / keep-alive
        field, _, value = line.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if field == "data":
            self._data.append(value)
        elif field == "event":
            self._event = value
        elif field == "id" and "\0" not in value:
            self._id = value
        elif field == "retry" and value.isdigit():
            self._retry = int(value)
        return None


class _Lines:
    """Splits decoded text into lines on CRLF, CR or LF, across chunks."""

    def __init__(self, encoding: str) -> None:
        self._decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
        self._buf = ""

    def feed(self, chunk: bytes, final: bool = False) -> list[str]:
        self._buf += self._decoder.decode(chunk, final)
        lines = []
        while True:
            i = min((p for p in (self._buf.find("\r"), self._buf.find("\n")) if p >= 0), default=-1)
            if i < 0:
                break
            if self._buf[i] == "\r" and i + 1 == len(self._buf) and not final:
                break  # a CR at the end may be followed by LF in the next chunk
            end = i + 2 if self._buf.startswith("\r\n", i) else i + 1
            lines.append(self._buf[:i])
            self._buf = self._buf[end:]
        if final and self._buf:
            lines.append(self._buf)
            self._buf = ""
        return lines


class _StreamBase:
    def __init__(self, raw: Any) -> None:
        from .session import Headers

        self._raw = raw
        self.status_code: int = raw.status
        self.url: str = raw.url
        self.http_version: str = raw.http_version
        self.headers = Headers(raw.headers)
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
                try:
                    codecs.lookup(value.strip("\"'"))
                    return value.strip("\"'")
                except LookupError:
                    break
        return "utf-8"

    def raise_for_status(self) -> "_StreamBase":
        from .session import HTTPStatusError

        if self.status_code >= 400:
            raise HTTPStatusError(f"HTTP {self.status_code} for {self.url}", self)  # type: ignore[arg-type]
        return self

    def close(self) -> None:
        """Stop reading; the rest of the body is not downloaded."""
        self._raw.close()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} [{self.status_code}] {self.http_version}>"


class StreamResponse(_StreamBase):
    """A response whose body is read as it arrives (``Session.stream``)."""

    def iter_bytes(self) -> Iterator[bytes]:
        """Decoded body pieces, as they arrive."""
        while True:
            chunk = self._raw.next_chunk()
            if chunk is None:
                return
            yield chunk

    iter_content = iter_bytes

    def iter_text(self) -> Iterator[str]:
        decoder = codecs.getincrementaldecoder(self.encoding)(errors="replace")
        for chunk in self.iter_bytes():
            text = decoder.decode(chunk)
            if text:
                yield text
        rest = decoder.decode(b"", True)
        if rest:
            yield rest

    def iter_lines(self) -> Iterator[str]:
        lines = _Lines(self.encoding)
        for chunk in self.iter_bytes():
            yield from lines.feed(chunk)
        yield from lines.feed(b"", final=True)

    def iter_events(self) -> Iterator[ServerSentEvent]:
        """Server-sent events, for ``text/event-stream`` responses."""
        parser = _EventParser()
        for line in self.iter_lines():
            event = parser.feed(line)
            if event is not None:
                yield event

    def read(self) -> bytes:
        return b"".join(self.iter_bytes())

    def save(self, path: Union[str, "os.PathLike[str]"]) -> int:
        """Writes the body to ``path`` as it arrives; returns the byte count."""
        total = 0
        with open(path, "wb") as f:
            for chunk in self.iter_bytes():
                f.write(chunk)
                total += len(chunk)
        return total

    def __enter__(self) -> "StreamResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class AsyncStreamResponse(_StreamBase):
    """``StreamResponse`` for asyncio (``AsyncSession.stream``)."""

    async def aiter_bytes(self) -> AsyncIterator[bytes]:
        while True:
            chunk = await self._raw.next_chunk_async()
            if chunk is None:
                return
            yield chunk

    async def aiter_text(self) -> AsyncIterator[str]:
        decoder = codecs.getincrementaldecoder(self.encoding)(errors="replace")
        async for chunk in self.aiter_bytes():
            text = decoder.decode(chunk)
            if text:
                yield text
        rest = decoder.decode(b"", True)
        if rest:
            yield rest

    async def aiter_lines(self) -> AsyncIterator[str]:
        lines = _Lines(self.encoding)
        async for chunk in self.aiter_bytes():
            for line in lines.feed(chunk):
                yield line
        for line in lines.feed(b"", final=True):
            yield line

    async def aiter_events(self) -> AsyncIterator[ServerSentEvent]:
        parser = _EventParser()
        async for line in self.aiter_lines():
            event = parser.feed(line)
            if event is not None:
                yield event

    async def read(self) -> bytes:
        return b"".join([c async for c in self.aiter_bytes()])

    async def save(self, path: Union[str, "os.PathLike[str]"]) -> int:
        total = 0
        with open(path, "wb") as f:
            async for chunk in self.aiter_bytes():
                f.write(chunk)
                total += len(chunk)
        return total

    async def aclose(self) -> None:
        self.close()

    async def __aenter__(self) -> "AsyncStreamResponse":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        self.close()
