"""Browser handoff: run a page in the real browser once, then continue with
ja4ke requests that carry the browser's cookies (see docs/javascript.md).

The browser (Chrome, Edge, Brave or Opera, the profile's own) is driven over the
DevTools protocol, through ja4ke's own WebSocket client, with the session's
proxy. Nothing is faked: the page runs in the real browser.
"""

from __future__ import annotations

import email.utils
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit

from ._ja4ke import RequestError, Timeout

WIN = sys.platform == "win32"
MAC = sys.platform == "darwin"

_EXECUTABLES = {
    "chrome": [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "google-chrome-stable", "google-chrome",
    ],
    "edge": [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "microsoft-edge-stable", "microsoft-edge",
    ],
    "brave": [
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe"),
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "brave-browser", "brave",
    ],
    "opera": [
        r"C:\Program Files\Opera\launcher.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Opera\launcher.exe"),
        "/Applications/Opera.app/Contents/MacOS/Opera",
        "opera",
    ],
}

_PLATFORM_VERSION = {"Windows": "15.0.0", "macOS": "15.0.0", "Linux": "6.8.0"}

#: Where ``timezone="auto"`` / ``geolocation="auto"`` look up the exit IP,
#: through the session's proxy. Any service answering JSON with ``timezone``
#: and ``loc`` ("lat,lon") or ``latitude``/``longitude`` works.
GEO_SERVICE = "https://ipinfo.io/json"


class BrowseError(RequestError):
    """The browser could not be started, or refused the handoff."""


@dataclass
class BrowseResult:
    """What the browser ended with. Its cookies are already in the session."""

    url: str
    html: str
    cookies: list = field(default_factory=list)
    local_storage: dict = field(default_factory=dict)
    browser_version: str = ""
    #: The status of the first response the page got (a challenge page's
    #: 403, say, even if the page then passed it), and its headers.
    status: int = 0
    headers: dict = field(default_factory=dict)


_MOBILE = {"android": "an Android phone", "ios": "an iPhone", "ipados": "an iPad"}


def find_browser(browser: str, executable: Optional[str] = None) -> str:
    if browser not in _EXECUTABLES:
        raise BrowseError(
            f"browse() drives Chromium browsers (chrome, edge, brave, opera); {browser} needs "
            "WebDriver BiDi, which is planned"
        )
    for c in [executable] if executable else _EXECUTABLES[browser]:
        if os.path.isabs(c) and os.path.exists(c):
            return c
        found = shutil.which(c)
        if found:
            return found
    raise BrowseError(f"{browser} is not installed; pass executable=")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _parse_brands(sec_ch_ua: str) -> list:
    brands = []
    for part in sec_ch_ua.split(","):
        name, _, version = part.strip().partition(";v=")
        brands.append({"brand": name.strip().strip('"'), "version": version.strip().strip('"')})
    return brands


class _DevTools:
    """A DevTools protocol connection: commands, and events read while waiting."""

    def __init__(self, ws: Any, auth: Optional[tuple] = None) -> None:
        self.ws = ws
        self.auth = auth
        self.next_id = 0
        self.events: list = []

    def send(self, method: str, params: Optional[dict] = None, session: Optional[str] = None) -> int:
        self.next_id += 1
        msg = {"id": self.next_id, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        self.ws.send(json.dumps(msg))
        return self.next_id

    def _read(self, deadline: float) -> dict:
        left = deadline - time.monotonic()
        if left <= 0:
            raise Timeout("the page did not reach the wait condition in time")
        msg = json.loads(self.ws.recv(timeout=left))
        method = msg.get("method")
        sid = msg.get("sessionId")
        # Requests paused for proxy authentication must be answered right away.
        if method == "Fetch.authRequired":
            rid = msg["params"]["requestId"]
            if self.auth and msg["params"]["authChallenge"].get("source") == "Proxy":
                answer = {"response": "ProvideCredentials", "username": self.auth[0], "password": self.auth[1]}
            else:
                answer = {"response": "Default"}
            self.send("Fetch.continueWithAuth", {"requestId": rid, "authChallengeResponse": answer}, sid)
        elif method == "Fetch.requestPaused":
            self.send("Fetch.continueRequest", {"requestId": msg["params"]["requestId"]}, sid)
        return msg

    def call(self, method: str, params: Optional[dict] = None, session: Optional[str] = None,
             timeout: float = 30) -> dict:
        mid = self.send(method, params, session)
        deadline = time.monotonic() + timeout
        while True:
            msg = self._read(deadline)
            if msg.get("id") == mid:
                if "error" in msg:
                    raise BrowseError(f"{method}: {msg['error'].get('message')}")
                return msg.get("result", {})
            if "method" in msg:
                self.events.append(msg)

    def wait_event(self, match, deadline: float) -> dict:
        for i, ev in enumerate(self.events):
            if match(ev):
                return self.events.pop(i)
        while True:
            msg = self._read(deadline)
            if "method" in msg:
                if match(msg):
                    return msg
                self.events.append(msg)


def browse(
    session: Any,
    url: str,
    *,
    until: str = "load",
    until_cookie: Optional[str] = None,
    timeout: float = 60.0,
    headless: bool = False,
    executable: Optional[str] = None,
    strict_version: bool = True,
    timezone: Optional[str] = None,
    geolocation: Any = None,
    locale: Optional[str] = None,
    geo_service: str = GEO_SERVICE,
) -> BrowseResult:
    profile = session.profile
    # A desktop browser would show the site another device than the
    # session's requests do: a phone's cookies earned by a Windows PC.
    device = _MOBILE.get((profile.platform or "").lower())
    if device:
        raise BrowseError(
            f"browse() opens a desktop browser, and {profile.name} is {device}: the site would "
            "see another device than this session's requests. Use browse() with a desktop "
            "profile, or carry on over HTTP with this one"
        )
    if until not in ("load", "domcontentloaded", "networkidle"):
        raise ValueError('until must be "load", "domcontentloaded" or "networkidle"')
    if geolocation is not None and geolocation != "auto":
        if not (isinstance(geolocation, (tuple, list)) and len(geolocation) in (2, 3)):
            raise ValueError('geolocation must be (latitude, longitude[, accuracy]) or "auto"')
        lat, lon = float(geolocation[0]), float(geolocation[1])
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise ValueError("geolocation: latitude must be within ±90 and longitude within ±180")
    # Everything that can be refused is checked before anything is created.
    proxy_arg = None
    auth = None
    if session.proxy:
        p = urlsplit(session.proxy)
        scheme = {"http": "http", "https": "https", "socks5": "socks5", "socks5h": "socks5"}.get(p.scheme)
        if scheme is None:
            raise BrowseError(f"the browser cannot use a {p.scheme}:// proxy")
        if p.username and scheme == "socks5":
            raise BrowseError("Chrome cannot use a SOCKS proxy with a user name and password")
        proxy_arg = f"--proxy-server={scheme}://{p.hostname}:{p.port}"
        if p.username:
            from urllib.parse import unquote
            auth = (unquote(p.username), unquote(p.password or ""))
    exe = find_browser(profile.browser, executable)
    place = _where(session, timezone, geolocation, geo_service)

    port = _free_port()
    data_dir = tempfile.mkdtemp(prefix="ja4ke-browse-")
    args = [
        exe,
        f"--remote-debugging-port={port}",
        # Only a client claiming this exact origin may connect, so pages in the
        # browser cannot reach DevTools.
        f"--remote-allow-origins=http://127.0.0.1:{port}",
        f"--user-data-dir={data_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-search-engine-choice-screen",
    ]
    if proxy_arg:
        args.append(proxy_arg)
    if headless:
        args.append("--headless=new")
    args.append("about:blank")

    kw: dict = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    if WIN:
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    proc = subprocess.Popen(args, **kw)
    ws = None
    try:
        ws_url = _wait_for_devtools(port, proc)
        from .session import Session

        ws = Session("chrome-baseline").websocket(ws_url, origin=f"http://127.0.0.1:{port}", timeout=10)
        cdp = _DevTools(ws, auth)
        version = cdp.call("Browser.getVersion")
        product = version.get("product", "")  # Chrome/159.0.8154.112 (Edge, Brave: same form)
        full = product.split("/", 1)[-1]
        if profile.browser == "opera":
            # Opera's product is its Chromium; its own version is OPR/x.
            import re

            m = re.search(r"OPR/([\d.]+)", version.get("userAgent", ""))
            if m:
                full, product = m.group(1), f"Opera/{m.group(1)}"
        if strict_version and full.split(".")[0] != profile.version.split(".")[0]:
            raise BrowseError(
                f"the installed browser is {product}, the profile is {profile.browser} {profile.version}: "
                "the site would see two different browsers. Update the browser or the profile, "
                "or pass strict_version=False"
            )
        target = cdp.call("Target.createTarget", {"url": "about:blank"})["targetId"]
        sid = cdp.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
        for method in ("Page.enable", "Network.enable", "Runtime.enable"):
            cdp.call(method, session=sid)
        cdp.call("Page.setLifecycleEventsEnabled", {"enabled": True}, sid)
        if auth:
            cdp.call("Fetch.enable", {"handleAuthRequests": True}, sid)
        _match_identity(cdp, sid, session, full, headless)
        _match_place(cdp, sid, session, url, place, locale)

        deadline = time.monotonic() + timeout
        cdp.call("Page.navigate", {"url": url}, sid)
        if until_cookie:
            _wait_cookie(cdp, until_cookie, deadline)
        elif until == "load":
            cdp.wait_event(lambda e: e.get("method") == "Page.loadEventFired", deadline)
        elif until == "domcontentloaded":
            cdp.wait_event(lambda e: e.get("method") == "Page.domContentEventFired", deadline)
        else:
            cdp.wait_event(
                lambda e: e.get("method") == "Page.lifecycleEvent" and e["params"].get("name") == "networkIdle",
                deadline,
            )

        def evaluate(expr: str) -> Any:
            r = cdp.call("Runtime.evaluate", {"expression": expr, "returnByValue": True}, sid)
            return r.get("result", {}).get("value")

        final_url = evaluate("location.href") or url
        html = evaluate("document.documentElement ? document.documentElement.outerHTML : ''") or ""
        storage = json.loads(evaluate("(() => { try { return JSON.stringify(Object.assign({}, localStorage)) }"
                                      " catch (e) { return '{}' } })()") or "{}")
        cookies = cdp.call("Storage.getCookies").get("cookies", [])
        for c in cookies:
            session.set_cookie(_cookie_url(c), _set_cookie_header(c))
        first = next((e["params"]["response"] for e in cdp.events
                      if e.get("method") == "Network.responseReceived" and e["params"].get("type") == "Document"
                      and e.get("sessionId") == sid), {})
        try:
            cdp.call("Browser.close", timeout=5)
        except Exception:  # noqa: BLE001 - the browser may close before answering
            pass
        return BrowseResult(final_url, html, cookies, storage, full, int(first.get("status") or 0),
                            {k.lower(): v for k, v in (first.get("headers") or {}).items()})
    finally:
        if ws is not None:
            try:
                ws.close()
            except Exception:  # noqa: BLE001
                pass
        _stop(proc, data_dir)


def _wait_for_devtools(port: int, proc: subprocess.Popen) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise BrowseError(f"the browser exited at start (status {proc.returncode})")
        try:
            with opener.open(f"http://127.0.0.1:{port}/json/version", timeout=2) as r:
                return json.loads(r.read())["webSocketDebuggerUrl"]
        except OSError:
            time.sleep(0.2)
    raise BrowseError("the browser did not open its DevTools port")


def _match_identity(cdp: _DevTools, sid: str, session: Any, full_version: str, headless: bool) -> None:
    """The browser must say what the session's later requests say. Headless
    Chrome names itself HeadlessChrome, and a browser on another OS than the
    profile's reports that OS: in those cases its user agent and client hints
    are set from the profile."""
    profile = session.profile
    headers = {k.lower(): v for k, v in session.headers}
    ua = headers.get("user-agent") or profile.user_agent or ""
    platform = {"windows": "Windows", "macos": "macOS", "linux": "Linux"}.get(
        (profile.platform or "").lower(), "Windows")
    here = "Windows" if WIN else "macOS" if MAC else "Linux"
    lang = headers.get("accept-language")
    if not headless and platform == here and not lang:
        return  # the real browser already says exactly this
    sec_ch_ua = dict(profile.headers("navigate")).get("sec-ch-ua", "")
    params: dict = {"userAgent": ua, "platform": {"Windows": "Win32", "macOS": "MacIntel", "Linux": "Linux x86_64"}[platform]}
    if lang:
        # The browser adds the q values itself: give it the languages only.
        params["acceptLanguage"] = ",".join(part.split(";")[0].strip() for part in lang.split(","))
    if sec_ch_ua:
        brands = _parse_brands(sec_ch_ua)
        params["userAgentMetadata"] = {
            "brands": brands,
            "fullVersionList": [
                {"brand": b["brand"], "version": full_version if b["version"] == full_version.split(".")[0]
                 else f"{b['version']}.0.0.0"} for b in brands
            ],
            "fullVersion": full_version,
            "platform": platform,
            "platformVersion": _PLATFORM_VERSION[platform],
            "architecture": "arm" if platform == "macOS" else "x86",
            "model": "",
            "mobile": False,
            "bitness": "64",
            "wow64": False,
        }
    cdp.call("Network.setUserAgentOverride", params, sid)


def _where(session: Any, timezone: Optional[str], geolocation: Any, geo_service: str) -> dict:
    """The time zone and position to give the browser. ``"auto"`` asks
    ``geo_service`` where the session's exit IP is, through the session's
    proxy (with the session's profile); without a proxy the browser already
    is where the machine is, so nothing is looked up or changed."""
    place: dict = {}
    if timezone not in (None, "auto"):
        place["timezone"] = timezone
    if geolocation not in (None, "auto"):
        place["geolocation"] = tuple(float(x) for x in geolocation)
    wanted = {k for k, v in (("timezone", timezone), ("geolocation", geolocation)) if v == "auto"}
    if wanted and session.proxy:
        from .session import Session

        try:
            with Session(session.profile, proxy=session.proxy, timeout=15) as s:
                info = s.get(geo_service, kind="fetch").json()
        except Exception as e:  # noqa: BLE001
            raise BrowseError(f"could not look up the proxy's location at {geo_service}: {e}") from e
        if "timezone" in wanted:
            tz = info.get("timezone")
            if isinstance(tz, dict):  # some services nest it: {"id": "Europe/Berlin", ...}
                tz = tz.get("id") or tz.get("name")
            if not tz:
                raise BrowseError(f"{geo_service} gave no time zone for the proxy's IP")
            place["timezone"] = tz
        if "geolocation" in wanted:
            if info.get("loc"):
                lat, lon = (float(x) for x in str(info["loc"]).split(","))
            elif info.get("latitude") is not None:
                lat, lon = float(info["latitude"]), float(info["longitude"])
            else:
                raise BrowseError(f"{geo_service} gave no position for the proxy's IP")
            # An IP gives a city, not a street: say so, as a browser on Wi-Fi
            # positioning without GPS would.
            place["geolocation"] = (lat, lon, 5000.0)
    return place


def _match_place(cdp: _DevTools, sid: str, session: Any, url: str, place: dict, locale: Optional[str]) -> None:
    """Time zone, position and locale as JavaScript sees them
    (``Intl``, ``Date``, ``navigator.geolocation``, ``navigator.language``)."""
    if "timezone" in place:
        try:
            cdp.call("Emulation.setTimezoneOverride", {"timezoneId": place["timezone"]}, sid)
        except BrowseError as e:
            raise BrowseError(f"unknown time zone {place['timezone']!r}: {e}") from e
    if "geolocation" in place:
        lat, lon, *rest = place["geolocation"]
        cdp.call("Emulation.setGeolocationOverride",
                 {"latitude": lat, "longitude": lon, "accuracy": rest[0] if rest else 100.0}, sid)
        # A position was asked for, so the page gets it without the prompt
        # a person would have answered.
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(url))
        cdp.call("Browser.grantPermissions", {"permissions": ["geolocation"], "origin": origin})
    if locale is None:
        lang = {k.lower(): v for k, v in session.headers}.get("accept-language")
        locale = lang.split(",")[0].split(";")[0].strip() if lang else None
    if locale:
        try:
            cdp.call("Emulation.setLocaleOverride", {"locale": locale}, sid)
        except BrowseError as e:
            raise BrowseError(f"unknown locale {locale!r}: {e}") from e


def _wait_cookie(cdp: _DevTools, name: str, deadline: float) -> None:
    while True:
        cookies = cdp.call("Storage.getCookies").get("cookies", [])
        if any(c["name"] == name for c in cookies):
            return
        if time.monotonic() > deadline:
            raise Timeout(f"cookie {name!r} did not appear in time")
        # Keep reading events meanwhile (paused requests need an answer).
        pause = min(time.monotonic() + 0.25, deadline)
        try:
            while True:
                msg = cdp._read(pause)
                if "method" in msg:
                    cdp.events.append(msg)
        except Timeout:
            pass


def _cookie_url(c: dict) -> str:
    host = c["domain"].lstrip(".")
    return f"{'https' if c.get('secure') else 'http'}://{host}{c.get('path') or '/'}"


def _set_cookie_header(c: dict) -> str:
    parts = [f"{c['name']}={c['value']}", f"Path={c.get('path') or '/'}"]
    if c["domain"].startswith("."):
        parts.append(f"Domain={c['domain'][1:]}")  # host-only cookies get no Domain
    if not c.get("session") and c.get("expires", -1) > 0:
        parts.append("Expires=" + email.utils.formatdate(c["expires"], usegmt=True))
    if c.get("secure"):
        parts.append("Secure")
    if c.get("httpOnly"):
        parts.append("HttpOnly")
    if c.get("sameSite"):
        parts.append(f"SameSite={c['sameSite']}")
    return "; ".join(parts)


def _stop(proc: subprocess.Popen, data_dir: str) -> None:
    """Stops the browser this call started (by process id / group) and
    deletes its throwaway profile folder."""
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        if WIN:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        else:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            pass
    for _ in range(20):
        shutil.rmtree(data_dir, ignore_errors=True)
        if not os.path.exists(data_dir):
            return
        time.sleep(0.25)
