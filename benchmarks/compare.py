#!/usr/bin/env python3
"""ja4ke next to curl_cffi and tls-client.

1. Fingerprint: each library's newest Chrome and Firefox target requests
   https://tls.peet.ws/api/all; what the server saw is compared with the real
   browser (ja4ke's profiles were captured from Chrome 159 and Firefox 162 on
   2026-12-21, so they are the reference).
2. Speed: sequential and concurrent requests to a local HTTPS server.

    pip install ja4ke curl_cffi tls-client
    python benchmarks/compare.py            # prints a Markdown report
    python benchmarks/compare.py --no-network

Needs `openssl` on PATH for the local server's certificate.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.metadata as md
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import ja4ke

PEET = "https://tls.peet.ws/api/all"
REAL = {"chrome": "chrome-159-windows", "firefox": "firefox-162-windows"}


def version(pkg: str) -> str:
    try:
        return md.version(pkg)
    except md.PackageNotFoundError:
        return "not installed"


# ---- clients ------------------------------------------------------------------

def newest(names: list[str], prefix: str) -> str:
    nums = [(int(n[len(prefix):]), n) for n in names if n.startswith(prefix) and n[len(prefix):].isdigit()]
    return max(nums)[1]


def curl_cffi_targets() -> dict[str, str]:
    from curl_cffi.requests import BrowserType
    names = [b.value for b in BrowserType]
    return {"chrome": newest(names, "chrome"), "firefox": newest(names, "firefox")}


def tls_client_targets() -> dict[str, str]:
    import tls_client.settings as st
    names = list(st.ClientIdentifiers.__args__)
    return {"chrome": newest(names, "chrome_"), "firefox": newest(names, "firefox_")}


def get_json(lib: str, target: str, url: str) -> dict:
    if lib == "ja4ke":
        with ja4ke.Session(target) as s:
            return s.get(url).json()
    if lib == "curl_cffi":
        from curl_cffi import requests as cr
        return cr.get(url, impersonate=target).json()
    import tls_client
    return tls_client.Session(client_identifier=target).get(url).json()


# ---- 1. fingerprint ------------------------------------------------------------

def seen(d: dict) -> dict:
    frame = next(f for f in d["http2"]["sent_frames"] if f["frame_type"] == "HEADERS")
    names = [h.split(":", 1)[0] if not h.startswith(":") else ":" + h[1:].split(":", 1)[0]
             for h in frame["headers"]]
    return {
        "ja4": d["tls"]["ja4"],
        "akamai": d["http2"]["akamai_fingerprint"],
        "headers": [n.lower() for n in names if not n.startswith(":")],
        "ua": next((h.split(": ", 1)[1] for h in frame["headers"] if h.lower().startswith("user-agent:")), ""),
    }


def fingerprint_report() -> list[str]:
    rows = []
    targets = {"ja4ke": {k: v for k, v in REAL.items()}}
    try:
        targets["curl_cffi"] = curl_cffi_targets()
    except ImportError:
        pass
    try:
        targets["tls-client"] = tls_client_targets()
    except ImportError:
        pass
    for browser, profile in REAL.items():
        real = ja4ke.Profile.builtin(profile)
        # The real browser's navigation headers, in order (from the capture).
        with ja4ke.Session(profile) as s:
            ref = seen(s.get(PEET).json())
        assert ref["ja4"] == real.ja4() and ref["akamai"] == real.akamai_h2()
        for lib, t in targets.items():
            target = t[browser]
            try:
                got = seen(get_json(lib.replace("-", "_"), target, PEET))
            except Exception as e:  # noqa: BLE001 - report any failure
                rows.append(f"| {lib} | `{target}` | failed: {type(e).__name__} | | | |")
                continue
            ver = got["ua"].split("Chrome/" if browser == "chrome" else "Firefox/")[-1].split(".")[0]
            ok = lambda b: "yes" if b else "**no**"  # noqa: E731
            rows.append(
                f"| {lib} | `{target}` ({browser} {ver}) | {ok(got['ja4'] == ref['ja4'])} `{got['ja4']}` "
                f"| {ok(got['akamai'] == ref['akamai'])} | {ok(got['headers'] == ref['headers'])} |"
            )
        rows.append(f"| **real {browser}** | {real.browser} {real.version} | `{ref['ja4']}` | | |")
    return [
        "| library | target | JA4 same as the real browser | HTTP/2 (Akamai) same | header order same |",
        "|---|---|---|---|---|",
        *rows,
    ]


# ---- 2. speed ------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    body = b"x" * 2048

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)


def local_server() -> tuple[str, ThreadingHTTPServer]:
    d = Path(tempfile.mkdtemp())
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"), "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
        check=True, capture_output=True,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(d / "c.pem", d / "k.pem")

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 256

        def get_request(self):
            # The TLS handshake runs in the request's thread, not the accept loop.
            sock, addr = self.socket.accept()
            return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    httpd = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    # 127.0.0.1, not localhost: on Windows a refused ::1 costs seconds, which
    # measures the OS rather than the libraries.
    return f"https://127.0.0.1:{httpd.server_address[1]}/", httpd


def timed(fn, n: int) -> float:
    t = time.perf_counter()
    fn(n)
    return (time.perf_counter() - t) / n * 1000


def speed_report(n: int) -> list[str]:
    url, httpd = local_server()
    rows = []

    def ja4ke_seq(k):
        with ja4ke.Session(verify=False) as s:
            for _ in range(k):
                s.get(url).content

    def ja4ke_new(k):
        for _ in range(k):
            with ja4ke.Session(verify=False) as s:
                s.get(url).content

    async def ja4ke_conc(k):
        async with ja4ke.AsyncSession(verify=False) as s:
            await asyncio.gather(*(s.get(url) for _ in range(k)))

    libs = {"ja4ke": (ja4ke_seq, ja4ke_new, ja4ke_conc)}
    try:
        from curl_cffi import requests as cr

        def cc_seq(k):
            with cr.Session(impersonate="chrome", verify=False) as s:
                for _ in range(k):
                    s.get(url).content

        def cc_new(k):
            for _ in range(k):
                with cr.Session(impersonate="chrome", verify=False) as s:
                    s.get(url).content

        async def cc_conc(k):
            async with cr.AsyncSession(impersonate="chrome", verify=False) as s:
                await asyncio.gather(*(s.get(url) for _ in range(k)))

        libs["curl_cffi"] = (cc_seq, cc_new, cc_conc)
    except ImportError:
        pass
    try:
        import tls_client

        def tc_seq(k):
            s = tls_client.Session(client_identifier="chrome_120", random_tls_extension_order=True)
            for _ in range(k):
                s.get(url, insecure_skip_verify=True).content

        def tc_new(k):
            for _ in range(k):
                s = tls_client.Session(client_identifier="chrome_120")
                s.get(url, insecure_skip_verify=True).content
                s.close()

        libs["tls-client"] = (tc_seq, tc_new, None)
    except ImportError:
        pass

    for lib, (seq, new, conc) in libs.items():
        seq(5)  # warm up
        a = timed(seq, n)
        b = timed(new, max(n // 4, 10))
        c = "n/a (no asyncio API)"
        if conc:
            t = time.perf_counter()
            asyncio.run(conc(n))
            c = f"{(time.perf_counter() - t) * 1000:.0f} ms"
        rows.append(f"| {lib} | {a:.2f} ms | {b:.2f} ms | {c} |")
    httpd.shutdown()
    return [
        f"| library | GET on a kept connection | new session + TLS handshake + GET | {n} concurrent GETs (asyncio) |",
        "|---|---|---|---|",
        *rows,
    ]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-network", action="store_true")
    ap.add_argument("-n", type=int, default=200)
    args = ap.parse_args()
    print(f"Python {sys.version.split()[0]} on {sys.platform}; ja4ke {version('ja4ke')}, "
          f"curl_cffi {version('curl_cffi')}, tls-client {version('tls-client')}\n")
    if not args.no_network:
        print("\n".join(fingerprint_report()), "\n")
    print("\n".join(speed_report(args.n)))


if __name__ == "__main__":
    main()
