import socket
import ssl
import threading

import pytest

import ja4ke


def test_builtin_chrome_profile():
    assert "chrome-baseline" in ja4ke.builtin_profiles()
    p = ja4ke.Profile.builtin("chrome-baseline")
    assert p.browser == "chrome"
    assert p.ja4() == "t13d1516h2_8daaf6152771_d8a2da3f94cd"
    assert p.akamai_h2() == "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
    assert p.validate() == []


def test_builtin_chrome_159_profile():
    p = ja4ke.Profile.builtin("chrome-159-windows")
    assert p.verified
    assert p.version == "159"
    assert p.ja4() == "t13d1517h2_8daaf6152771_cb7bf5808d99"
    assert "Chrome/159." in p.user_agent
    assert p.validate() == []


def test_round_trip_and_errors():
    p = ja4ke.Profile.builtin("chrome-baseline")
    assert ja4ke.Profile.from_toml(p.to_toml()).ja4() == p.ja4()
    with pytest.raises(KeyError):
        ja4ke.Profile.builtin("netscape-4")
    with pytest.raises(ValueError):
        ja4ke.Profile.from_toml("[meta]\nname = 1")


def test_ja4_of_a_real_client_hello():
    """Read the ClientHello Python's own TLS stack sends and fingerprint it."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def client():
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        try:
            with socket.create_connection(("127.0.0.1", port)) as s:
                ctx.wrap_socket(s, server_hostname="example.com")
        except (ssl.SSLError, OSError):
            pass  # the fake server never answers

    t = threading.Thread(target=client)
    t.start()
    conn, _ = server.accept()
    conn.settimeout(5)
    data = conn.recv(65536)
    conn.close()
    server.close()
    t.join()

    ja4 = ja4ke.ja4_from_client_hello(data)
    assert ja4.startswith("t13d"), ja4
    assert ja4[8:10] == "h2", ja4
