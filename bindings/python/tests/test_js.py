"""run_js (QuickJS) and the browser handoff, Session.browse."""

import http.server
import threading

import pytest

import ja4ke
from ja4ke._browse import BrowseError, find_browser


def test_run_js_values_and_errors():
    assert ja4ke.run_js("1 + 1") == 2
    assert ja4ke.run_js("function t(s) { return s.split('').reverse().join('') }", "t('abc')") == "cba"
    assert ja4ke.run_js("({a: [1, 'x', null]})") == {"a": [1, "x", None]}
    assert ja4ke.run_js("Promise.resolve(41).then(x => x + 1)") == 42
    assert ja4ke.run_js("undefined") is None
    with pytest.raises(ja4ke.JSError, match="boom"):
        ja4ke.run_js("throw new Error('boom')")
    with pytest.raises(ja4ke.JSError, match="document"):
        ja4ke.run_js("document.cookie")  # the language only, no DOM
    with pytest.raises(ja4ke.JSError, match="longer than"):
        ja4ke.run_js("while (true) {}", timeout=0.3)
    with pytest.raises(ja4ke.JSError):
        ja4ke.run_js("let a = []; while (true) a.push(new Array(1e6).fill(1))", memory_limit=16 << 20)


def test_browse_refuses_what_it_cannot_do():
    with pytest.raises(BrowseError, match="WebDriver BiDi"):
        find_browser("firefox")
    s = ja4ke.Session("chrome-159-windows", proxy="socks5://u:p@127.0.0.1:1")
    with pytest.raises(BrowseError, match="SOCKS"):
        s.browse("http://127.0.0.1:1/")


@pytest.mark.parametrize("name, device", [
    ("chrome-157-android", "an Android phone"),
    ("samsung-31-android", "an Android phone"),
    ("safari-26-ios", "an iPhone"),
    ("safari-26-ipados", "an iPad"),
])
def test_browse_refuses_a_phone_profile(name, device):
    # Refused before a browser is looked for or started: nothing listens here.
    with pytest.raises(BrowseError, match=f"{name} is {device}"):
        ja4ke.Session(name).browse("http://127.0.0.1:1/")


@pytest.fixture
def js_page():
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append(dict(self.headers))
            body = b"ok"
            if self.path == "/":
                body = (b"<html><script>document.cookie = 'js_token=' + (6 * 7) + '; path=/';"
                        b"localStorage.setItem('k', 'v');</script><p>page</p></html>")
            elif self.path == "/where":
                # Time zone, its offset, locale and position, as a cookie.
                body = (b"<html><script>navigator.geolocation.getCurrentPosition(p => {"
                        b"document.cookie = 'where=' + [Intl.DateTimeFormat().resolvedOptions().timeZone,"
                        b" new Date().getTimezoneOffset(), Intl.DateTimeFormat().resolvedOptions().locale,"
                        b" p.coords.latitude, p.coords.longitude].join('|') + '; path=/'});"
                        b"</script><p>where</p></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "server_c=1; Path=/; HttpOnly")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}/", seen
    srv.shutdown()


def test_browse_hands_the_browser_cookies_to_the_session(js_page):
    try:
        find_browser("chrome")
    except BrowseError:
        pytest.skip("Chrome is not installed")
    url, seen = js_page
    with ja4ke.Session("chrome-159-windows", locale="de-DE") as s:
        r = s.browse(url, until_cookie="js_token", headless=True, strict_version=False, timeout=60)
        assert "page" in r.html and r.local_storage == {"k": "v"}
        assert r.status == 200 and r.headers["content-type"] == "text/html"
        assert {"js_token", "server_c"} <= {c["name"] for c in r.cookies}
        browser = seen[-1]
        # Headless, yet the browser says what the profile says.
        assert "Headless" not in browser["User-Agent"]
        assert browser["Accept-Language"] == "de-DE,de;q=0.9"
        assert '"Google Chrome";v="159"' in browser["sec-ch-ua"]
        s.get(url + "api")
        assert sorted(seen[-1]["Cookie"].split("; ")) == ["js_token=42", "server_c=1"]


def test_browse_sets_the_place_javascript_sees(js_page):
    try:
        find_browser("chrome")
    except BrowseError:
        pytest.skip("Chrome is not installed")
    url, _ = js_page
    seen_url = url + "where"  # the page writes what it sees into a cookie
    with ja4ke.Session("chrome-159-windows", locale="de-DE") as s:
        r = s.browse(seen_url, headless=True, strict_version=False, timeout=60,
                     timezone="Asia/Tokyo", geolocation=(35.68, 139.69, 50), until_cookie="where")
        where = {c["name"]: c["value"] for c in r.cookies}["where"]
        tz, offset, locale, lat, lon = where.split("|")
        assert tz == "Asia/Tokyo" and offset == "-540"
        assert locale == "de-DE"
        assert (round(float(lat), 2), round(float(lon), 2)) == (35.68, 139.69)


def test_browse_refuses_a_bad_place():
    s = ja4ke.Session("chrome-159-windows")
    with pytest.raises(ValueError, match="geolocation"):
        s.browse("http://127.0.0.1:1/", geolocation=(100, 0))
    with pytest.raises(ValueError, match="geolocation"):
        s.browse("http://127.0.0.1:1/", geolocation="here")


def test_auto_place_comes_from_the_proxy_exit():
    from ja4ke._browse import _where

    asked = []

    class Proxy(http.server.BaseHTTPRequestHandler):
        def do_CONNECT(self):  # noqa: N802 - the tunnel, answered as the geo service
            self.send_response(200, "Connection established")
            self.end_headers()
            request = self.rfile.readline().decode()
            while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                pass
            asked.append((self.path, request.split()[1]))
            body = b'{"ip": "203.0.113.9", "timezone": "Europe/Berlin", "loc": "52.52,13.40"}'
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                             b"Connection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
            self.close_connection = True

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        s = ja4ke.Session("chrome-159-windows", proxy=f"http://127.0.0.1:{srv.server_port}")
        place = _where(s, "auto", "auto", "http://geo.example/json")
        assert place == {"timezone": "Europe/Berlin", "geolocation": (52.52, 13.40, 5000.0)}
        assert asked == [("geo.example:80", "/json")]
        # An explicit value wins; without a proxy "auto" looks nothing up.
        assert _where(s, "Asia/Tokyo", None, "http://geo.example/json") == {"timezone": "Asia/Tokyo"}
        assert _where(ja4ke.Session("chrome-159-windows"), "auto", "auto", "http://geo.example/json") == {}
        assert len(asked) == 1
    finally:
        srv.shutdown()
