"""Request bodies the way browsers build them: multipart forms, auth headers,
Accept-Language lists."""

from __future__ import annotations

import base64
import mimetypes
import os
import re
import secrets
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

# WebKit's boundary alphabet (Chrome, Edge, Safari): 64 symbols, "A" and "B"
# appear twice, as in WebKit's FormDataEncoder.
_WEBKIT_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789AB"


def boundary_for(browser: str) -> str:
    """A multipart boundary in the format the browser uses (measured):

    - Chrome, Edge, Safari: ``----WebKitFormBoundary`` + 16 letters/digits
    - Firefox: ``----geckoformboundary`` + 32 hex digits
    """
    if browser.lower() == "firefox":
        return "----geckoformboundary" + secrets.token_hex(16)
    return "----WebKitFormBoundary" + "".join(secrets.choice(_WEBKIT_ALPHABET) for _ in range(16))


_NEWLINES = re.compile(r"\r\n|\r|\n")


def _normalize(text: str) -> str:
    # HTML: newlines in entry names and string values become CRLF.
    return _NEWLINES.sub("\r\n", text)


def _escape(name: str) -> str:
    # HTML's multipart/form-data encoding: escape ", CR and LF in names.
    return name.replace("\r", "%0D").replace("\n", "%0A").replace('"', "%22")


FileValue = Union[bytes, str, Any, Sequence[Any]]


def _file_part(value: FileValue) -> "tuple[str, bytes, str]":
    """(filename, content, content type) from the forms ``files=`` accepts."""
    filename: Optional[str] = None
    content_type: Optional[str] = None
    if isinstance(value, (tuple, list)):
        filename = value[0]
        content = value[1]
        if len(value) > 2:
            content_type = value[2]
    else:
        content = value
    if hasattr(content, "read"):
        if filename is None:
            name = getattr(content, "name", None)
            filename = os.path.basename(name) if isinstance(name, str) else None
        content = content.read()
    if isinstance(content, str):
        content = content.encode()
    if filename is None:
        filename = "blob"  # what browsers send for a Blob without a name
    if content_type is None:
        content_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    return filename, bytes(content), content_type


def _items(data: Any) -> "list[tuple[str, Any]]":
    if data is None:
        return []
    if isinstance(data, Mapping):
        items: Iterable[Any] = data.items()
    else:
        items = data
    out = []
    for k, v in items:
        if isinstance(v, (list, tuple)) and not isinstance(v, (bytes, str)):
            out.extend((str(k), x) for x in v)
        else:
            out.append((str(k), v))
    return out


def encode_multipart(browser: str, data: Any, files: Any) -> "tuple[bytes, str]":
    """Body and content-type for a form with files, as ``FormData`` sends it."""
    boundary = boundary_for(browser)
    parts: list[bytes] = []
    for name, value in _items(data):
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{_escape(_normalize(name))}"\r\n\r\n'.encode()
            + _normalize(str(value)).encode()
            + b"\r\n"
        )
    file_items = files.items() if isinstance(files, Mapping) else files
    for name, value in file_items:
        filename, content, content_type = _file_part(value)
        parts.append(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{_escape(_normalize(str(name)))}"; '
                f'filename="{_escape(filename)}"\r\nContent-Type: {content_type}\r\n\r\n'
            ).encode()
            + content
            + b"\r\n"
        )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


class BasicAuth:
    """``Authorization: Basic`` credentials."""

    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password

    def header(self) -> str:
        token = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
        return f"Basic {token}"


class BearerAuth:
    """``Authorization: Bearer`` token."""

    def __init__(self, token: str) -> None:
        self.token = token

    def header(self) -> str:
        return f"Bearer {self.token}"


AuthLike = Union[BasicAuth, BearerAuth, "tuple[str, str]", None]


def auth_header(auth: AuthLike) -> Optional[str]:
    if auth is None:
        return None
    if isinstance(auth, tuple):
        return BasicAuth(*auth).header()
    return auth.header()


def accept_language(languages: Union[str, Sequence[str]]) -> str:
    """An Accept-Language value in the browsers' format.

    ``"de-DE"`` becomes ``de-DE,de;q=0.9``; a list such as
    ``["fr-FR", "fr", "en"]`` becomes ``fr-FR,fr;q=0.9,en;q=0.8``. Chrome,
    Firefox and Safari all weight the first language 1 and then step down by
    0.1 (measured on Chrome 159, Firefox 162, Safari 26).
    """
    if isinstance(languages, str):
        tag = languages.strip()
        base = tag.split("-")[0]
        langs = [tag] if base == tag else [tag, base]
    else:
        langs = [l.strip() for l in languages if l.strip()]
    if not langs:
        raise ValueError("no language given")
    out = [langs[0]]
    for i, lang in enumerate(langs[1:], start=1):
        q = max(10 - i, 1) / 10
        out.append(f"{lang};q={q:g}")
    return ",".join(out)
