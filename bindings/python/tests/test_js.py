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
        assert {"js_token", "server_c"} <= {c["name"] for c in r.cookies}
        browser = seen[-1]
        # Headless, yet the browser says what the profile says.
        assert "Headless" not in browser["User-Agent"]
        assert browser["Accept-Language"] == "de-DE,de;q=0.9"
        assert '"Google Chrome";v="159"' in browser["sec-ch-ua"]
        s.get(url + "api")
        assert sorted(seen[-1]["Cookie"].split("; ")) == ["js_token=42", "server_c=1"]
