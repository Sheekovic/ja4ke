"""Connection reuse, streaming, uploads, auth, locale, retries and server-sent
events, against a local server."""

import asyncio
import gzip
import json
import threading
import time
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import ja4ke

BIG = bytes(range(256)) * 4096  # 1 MiB


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    flaky_calls = 0

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _chunk(self, data):
        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
        self.wfile.flush()

    def _echo(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        info = {
            "method": self.command,
            "path": self.path,
            "port": self.client_address[1],
            "headers": self.headers.items(),
            "body": body.decode("latin-1"),
        }
        self._send(200, json.dumps(info).encode(), [("Content-Type", "application/json")])

    def do_GET(self):
        if self.path == "/big":
            body = gzip.compress(BIG)
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(0, len(body), 7000):
                self._chunk(body[i : i + 7000])
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/events":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            info = json.dumps(dict((k.lower(), v) for k, v in self.headers.items()))
            self._chunk(b": hello\n\nevent: headers\ndata: " + info.encode() + b"\n\n")
            self._chunk(b"id: 2\ndata: line one\r\ndata: line two\r\n\r")
            self._chunk(b"\ndata: last\n\n")
            self.wfile.write(b"0\r\n\r\n")
        elif self.path == "/slow":
            time.sleep(2)
            self._send(200, b"late")
        elif self.path == "/flaky":
            Handler.flaky_calls += 1
            if Handler.flaky_calls == 1:
                self.close_connection = True  # drop the connection without answering
                return
            self._send(200, b"ok")
        else:
            self._echo()

    do_POST = do_PUT = _echo


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def headers_of(info):
    return {k.lower(): v for k, v in info["headers"]}


def test_http1_keep_alive_reuses_the_connection(server):
    s = ja4ke.Session()
    ports = {s.get(server + f"/p{i}").json()["port"] for i in range(5)}
    assert len(ports) == 1, ports
    s.close()
    assert s.get(server + "/after").json()["port"] not in ports


def test_streaming_decodes_gzip_in_pieces(server, tmp_path):
    s = ja4ke.Session()
    with s.stream("GET", server + "/big") as r:
        assert r.status_code == 200
        pieces = list(r.iter_bytes())
    assert len(pieces) > 1
    assert b"".join(pieces) == BIG
    out = tmp_path / "big.bin"
    r = s.download(server + "/big", out)
    assert r.status_code == 200 and out.read_bytes() == BIG
    # The connection went back to the pool after the streamed body.
    assert len({s.get(server + "/x").json()["port"] for _ in range(2)}) == 1


def test_server_sent_events(server):
    s = ja4ke.Session()
    events = list(s.events(server + "/events"))
    assert [e.event for e in events] == ["headers", "message", "message"]
    sent = json.loads(events[0].data)
    assert sent["accept"] == "text/event-stream"
    assert sent["cache-control"] == "no-cache"
    assert sent["sec-fetch-mode"] == "cors"
    assert events[1].data == "line one\nline two" and events[1].id == "2"
    assert events[2].data == "last"


@pytest.mark.parametrize(
    "profile,prefix,length",
    [("chrome-159-windows", "----WebKitFormBoundary", 16), ("firefox-162-windows", "----geckoformboundary", 32)],
)
def test_file_upload_like_the_browser(server, tmp_path, profile, prefix, length):
    f = tmp_path / "notes.txt"
    f.write_bytes(b"hello")
    s = ja4ke.Session(profile)
    with open(f, "rb") as fh:
        info = s.post(
            server + "/up",
            data={"name": 'ja"4ke', "note": "a\nb"},
            files={"file": fh, "bin": ("b.bin", b"\x00\x01"), "blob": b"x"},
        ).json()
    ctype = headers_of(info)["content-type"]
    boundary = ctype.split("boundary=")[1]
    assert boundary.startswith(prefix) and len(boundary) == len(prefix) + length
    assert headers_of(info)["sec-fetch-mode"] == "cors"  # a FormData fetch()
    assert info["body"] == (
        f'--{boundary}\r\nContent-Disposition: form-data; name="name"\r\n\r\nja"4ke\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="note"\r\n\r\na\r\nb\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="notes.txt"\r\n'
        "Content-Type: text/plain\r\n\r\nhello\r\n"
        f'--{boundary}\r\nContent-Disposition: form-data; name="bin"; filename="b.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n\x00\x01\r\n"
        f'--{boundary}\r\nContent-Disposition: form-data; name="blob"; filename="blob"\r\n'
        "Content-Type: application/octet-stream\r\n\r\nx\r\n"
        f"--{boundary}--\r\n"
    )


def test_auth_and_locale(server):
    s = ja4ke.Session(locale="de-DE", auth=("user", "pass"))
    h = headers_of(s.get(server + "/a").json())
    assert h["accept-language"] == "de-DE,de;q=0.9"
    assert h["authorization"] == "Basic dXNlcjpwYXNz"
    h = headers_of(s.get(server + "/b", auth=ja4ke.BearerAuth("tok")).json())
    assert h["authorization"] == "Bearer tok"
    assert ja4ke.accept_language(["fr-FR", "fr", "en"]) == "fr-FR,fr;q=0.9,en;q=0.8"


def test_per_request_timeout_redirects_and_retries(server):
    s = ja4ke.Session(timeout=30)
    with pytest.raises(ja4ke.Timeout):
        s.get(server + "/slow", timeout=0.5)
    r = s.get(server + "/loop-free", follow_redirects=False)
    assert r.status_code == 200
    Handler.flaky_calls = 0
    with pytest.raises(ja4ke.RequestError):
        ja4ke.Session().get(server + "/flaky")
    Handler.flaky_calls = 0
    assert ja4ke.Session(retries=2).get(server + "/flaky").text == "ok"


def test_consistency_warnings():
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        ja4ke.Session(
            "chrome-159-windows",
            headers={"user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0"},
        )
    assert any(issubclass(w.category, ja4ke.ConsistencyWarning) and "firefox" in str(w.message) for w in caught)
    chrome = ja4ke.Profile.builtin("chrome-159-windows")
    assert ja4ke.consistency_problems(chrome, [("user-agent", chrome.user_agent)]) == []
    older = chrome.user_agent.replace("Chrome/159", "Chrome/120")
    assert "version 120" in ja4ke.consistency_problems(chrome, [("user-agent", older)])[0]


def test_async_stream_and_events(server):
    async def main():
        async with ja4ke.AsyncSession() as s:
            async with s.stream("GET", server + "/big") as r:
                data = b"".join([c async for c in r.aiter_bytes()])
            events = [e async for e in s.events(server + "/events")]
            return data, events

    data, events = asyncio.run(main())
    assert data == BIG
    assert [e.data for e in events][1:] == ["line one\nline two", "last"]


def _ws_echo_server():
    """A one-connection WebSocket echo server; returns (url, received heads)."""
    import base64
    import hashlib
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    heads = []

    def serve():
        conn, _ = sock.accept()
        f = conn.makefile("rb")
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            head += f.read(1)
        heads.append(head.decode())
        key = [l.split(": ", 1)[1] for l in head.decode().split("\r\n") if l.lower().startswith("sec-websocket-key")][0]
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        while True:
            b0, b1 = f.read(2)
            n = b1 & 0x7F
            if n == 126:
                n = int.from_bytes(f.read(2), "big")
            mask = f.read(4)
            data = bytes(c ^ mask[i % 4] for i, c in enumerate(f.read(n)))
            op = b0 & 0x0F
            if op == 8:
                conn.sendall(b"\x88\x02\x03\xe8")
                conn.close()
                return
            conn.sendall(bytes([0x80 | op, len(data)]) + data)

    threading.Thread(target=serve, daemon=True).start()
    return f"ws://127.0.0.1:{sock.getsockname()[1]}/chat", heads


def test_websocket_echo_and_browser_headers():
    url, heads = _ws_echo_server()
    s = ja4ke.Session("firefox-162-windows", locale="de-DE")
    with s.websocket(url, protocols=["chat"], origin="https://app.example") as ws:
        ws.send("hello")
        assert ws.recv(timeout=5) == "hello"
        ws.send(b"\x00\x01")
        assert ws.recv(timeout=5) == b"\x00\x01"
    assert ws.closed and ws.close_code == 1000
    lines = heads[0].split("\r\n")
    names = [l.split(":")[0] for l in lines[1:] if l]
    assert names[:3] == ["Host", "User-Agent", "Accept"]
    assert "Origin: https://app.example" in lines
    assert "Sec-Fetch-Site: cross-site" in lines
    assert "Accept-Language: de-DE,de;q=0.9" in lines
    assert "Sec-WebSocket-Protocol: chat" in lines


def test_async_websocket():
    url, heads = _ws_echo_server()

    async def main():
        async with ja4ke.AsyncSession() as s:
            ws = await s.websocket(url)
            await ws.send("one")
            got = await ws.recv(timeout=5)
            await ws.close()
            return got, ws.closed

    assert asyncio.run(main()) == ("one", True)
    assert heads[0].split("\r\n")[1].startswith("Host:")
