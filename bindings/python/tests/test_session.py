"""Session tests against local servers (no internet needed).

Set JA4KE_NETWORK=1 to also run the checks against public sites.
"""

import asyncio
import base64
import json
import os
import select
import socket
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import ja4ke


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _echo(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        info = {"method": self.command, "path": self.path, "headers": self.headers.items(), "body": body}
        self._send(200, json.dumps(info).encode(), [("Content-Type", "application/json")])

    def do_GET(self):
        if self.path == "/login":
            self._send(302, headers=[("Location", "/home"), ("Set-Cookie", "sid=abc123; Path=/; HttpOnly")])
        elif self.path == "/loop":
            self._send(302, headers=[("Location", "/loop")])
        else:
            self._echo()

    do_POST = do_PUT = do_DELETE = do_PATCH = _echo


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def names(info):
    return [k.lower() for k, _ in info["headers"]]


def test_navigation_headers_follow_chrome_order(server):
    s = ja4ke.Session()
    info = s.get(server + "/page").json()
    profile = s.profile
    assert info["method"] == "GET"
    headers = dict((k.lower(), v) for k, v in info["headers"])
    assert headers["user-agent"] == profile.user_agent
    assert headers["sec-fetch-site"] == "none"
    assert headers["sec-fetch-mode"] == "navigate"
    assert "priority" not in headers  # Chrome sends it on HTTP/2 only
    assert names(info)[:2] == ["host", "connection"]
    assert names(info).index("sec-ch-ua") < names(info).index("user-agent") < names(info).index("accept")


def test_redirect_cookies_and_referer(server):
    s = ja4ke.Session()
    r = s.get(server + "/login")
    assert r.status_code == 200
    assert r.history == [server + "/login"]
    assert s.cookies == {"sid": "abc123"}
    headers = dict((k.lower(), v) for k, v in r.json()["headers"])
    assert headers["cookie"] == "sid=abc123"

    info = s.get(server + "/next", referer=server + "/home?x=1").json()
    headers = dict((k.lower(), v) for k, v in info["headers"])
    assert headers["referer"] == server + "/home?x=1"
    assert headers["sec-fetch-site"] == "same-origin"


def test_json_post_is_a_fetch(server):
    s = ja4ke.Session()
    info = s.post(server + "/api", json={"a": 1, "b": "ü"}, params={"q": "x y"}).json()
    headers = dict((k.lower(), v) for k, v in info["headers"])
    assert info["path"] == "/api?q=x+y"
    assert json.loads(info["body"]) == {"a": 1, "b": "ü"}
    assert headers["content-type"] == "application/json"
    assert headers["sec-fetch-mode"] == "cors"
    assert headers["origin"] == server
    assert names(info)[2] == "content-length"


def test_form_and_custom_headers(server):
    s = ja4ke.Session(headers={"Accept-Language": "ar-EG,ar;q=0.9"})
    info = s.post(server + "/form", data={"user": "me"}, headers={"X-Test": "1"}).json()
    headers = dict((k.lower(), v) for k, v in info["headers"])
    assert info["body"] == "user=me"
    assert headers["content-type"] == "application/x-www-form-urlencoded"
    assert headers["accept-language"] == "ar-EG,ar;q=0.9"
    assert headers["x-test"] == "1"
    assert names(info).index("x-test") < names(info).index("accept-encoding")


def test_too_many_redirects(server):
    with pytest.raises(ja4ke.TooManyRedirects):
        ja4ke.Session(max_redirects=3).get(server + "/loop")


def test_cookie_jar_save_and_load(server, tmp_path):
    s = ja4ke.Session()
    s.get(server + "/login")
    path = tmp_path / "jar.json"
    s.save_cookies(path)
    t = ja4ke.Session()
    t.load_cookies(path)
    assert t.cookies == {"sid": "abc123"}
    t.clear_cookies()
    assert t.cookies == {}


def test_async_session_runs_requests_concurrently(server):
    async def main():
        async with ja4ke.AsyncSession() as s:
            responses = await asyncio.gather(*(s.get(f"{server}/n{i}") for i in range(10)))
            return [r.json()["path"] for r in responses]

    assert asyncio.run(main()) == [f"/n{i}" for i in range(10)]


def test_connection_errors_are_request_errors():
    port = socket.socket()
    port.bind(("127.0.0.1", 0))
    addr = port.getsockname()[1]
    port.close()
    with pytest.raises(ja4ke.RequestError):
        ja4ke.Session(timeout=5).get(f"http://127.0.0.1:{addr}/")


def test_bad_profile_and_kind():
    with pytest.raises(KeyError):
        ja4ke.Session("netscape-4")
    with pytest.raises(ValueError):
        ja4ke.Session().get("http://127.0.0.1/", kind="prefetch")


# --- proxies -----------------------------------------------------------------


def pipe(a, b):
    socks = [a, b]
    try:
        while True:
            ready, _, _ = select.select(socks, [], [], 10)
            if not ready:
                return
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        pass
    finally:
        a.close()
        b.close()


def run_proxy(handle):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    seen = []

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(conn, seen), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1], seen


def http_connect_proxy(conn, seen):
    head = b""
    while b"\r\n\r\n" not in head:
        head += conn.recv(1)
    lines = head.decode().split("\r\n")
    host, port = lines[0].split()[1].rsplit(":", 1)
    auth = [l.split(": ", 1)[1] for l in lines if l.lower().startswith("proxy-authorization")]
    seen.append(("CONNECT", lines[0], auth))
    if auth != ["Basic " + base64.b64encode(b"user:p@ss").decode()]:
        conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
        conn.close()
        return
    upstream = socket.create_connection((host, int(port)))
    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    pipe(conn, upstream)


def socks5_proxy(conn, seen):
    ver, n = conn.recv(2)
    methods = conn.recv(n)
    assert ver == 5 and 2 in methods
    conn.sendall(b"\x05\x02")
    _, ulen = conn.recv(2)
    user = conn.recv(ulen)
    plen = conn.recv(1)[0]
    password = conn.recv(plen)
    ok = (user, password) == (b"user", b"p@ss")
    conn.sendall(b"\x01\x00" if ok else b"\x01\x01")
    if not ok:
        conn.close()
        return
    _, cmd, _, atyp = conn.recv(4)
    assert cmd == 1 and atyp == 3
    host = conn.recv(conn.recv(1)[0]).decode()
    port = struct.unpack(">H", conn.recv(2))[0]
    seen.append(("SOCKS5", host, port))
    upstream = socket.create_connection((host, port))
    conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", port))
    pipe(conn, upstream)


@pytest.mark.parametrize("kind", ["http", "socks5"])
def test_proxies_with_password(server, kind):
    handler = http_connect_proxy if kind == "http" else socks5_proxy
    srv, port, seen = run_proxy(handler)
    try:
        target = server.replace("127.0.0.1", "localhost")
        s = ja4ke.Session(proxy=f"{kind}://user:p%40ss@127.0.0.1:{port}")
        assert s.get(target + "/via-proxy").json()["path"] == "/via-proxy"
        assert seen and "localhost" in str(seen[0])

        wrong = ja4ke.Session(proxy=f"{kind}://user:nope@127.0.0.1:{port}")
        with pytest.raises(ja4ke.ProxyError):
            wrong.get(target + "/")
    finally:
        srv.close()


# --- public sites (opt-in) ---------------------------------------------------

network = pytest.mark.skipif(os.environ.get("JA4KE_NETWORK") != "1", reason="set JA4KE_NETWORK=1")


@network
def test_fingerprint_seen_by_tls_peet_ws():
    s = ja4ke.Session()
    d = s.get("https://tls.peet.ws/api/all").json()
    assert d["http_version"] == "h2"
    assert d["tls"]["ja4"] == s.profile.ja4()
    assert d["http2"]["akamai_fingerprint"] == s.profile.akamai_h2()


@network
@pytest.mark.parametrize("name", [n for n in ja4ke.builtin_profiles() if n != "chrome-baseline"])
def test_every_profile_seen_by_tls_peet_ws(name):
    """What a public fingerprinting server sees: the profile's JA4, Akamai
    HTTP/2 fingerprint and user agent."""
    s = ja4ke.Session(name)
    d = s.get("https://tls.peet.ws/api/all").json()
    assert d["tls"]["ja4"] == s.profile.ja4(), name
    assert d["http2"]["akamai_fingerprint"] == s.profile.akamai_h2(), name
    frame = next(f for f in d["http2"]["sent_frames"] if f["frame_type"] == "HEADERS")
    sent = dict(h.split(": ", 1) for h in frame["headers"] if not h.startswith(":"))
    assert sent["user-agent"] == s.profile.user_agent, name
