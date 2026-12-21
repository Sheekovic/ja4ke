#!/usr/bin/env python3
"""Captures an installed browser into a ja4ke profile without a person at the
keyboard: starts ja4ke-capture, opens the browser on it with a throwaway
profile folder (certificate warning skipped), waits, and stops only the
processes it started.

    python scripts/capture.py chrome --out chrome.toml
    python scripts/capture.py firefox --exe /usr/bin/firefox --out ff.toml
    python scripts/capture.py edge --compare crates/ja4ke-core/profiles/edge-159-windows.toml
    python scripts/capture.py chrome --quic --out chrome.toml   # adds [quic] (HTTP/3)
    python scripts/capture.py opera --quic --out opera.toml
    python scripts/capture.py safari --throwaway-machine --quic --out safari.toml
    python scripts/capture.py safari --ios-simulator --throwaway-machine --out ios.toml

Safari has no throwaway profile or certificate exception: --throwaway-machine
trusts the capture certificate system-wide (macOS, needs sudo) or in the iOS
Simulator, and quits Safari afterwards. Use it only on a disposable machine
such as a CI runner.

The window is shown (off screen where possible): headless browsers announce
themselves in the user agent and sec-ch-ua. On a Linux server, run it under
`xvfb-run`. Exit status: 0 done, 3 the profile differs from --compare
(drift), anything else failed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WIN = sys.platform == "win32"
MAC = sys.platform == "darwin"

CANDIDATES = {
    "chrome": [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "google-chrome-stable", "google-chrome", "chrome",
    ],
    "edge": [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "microsoft-edge-stable", "microsoft-edge",
    ],
    "brave": [
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
        "brave-browser", "brave",
    ],
    "firefox": [
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        "/Applications/Firefox.app/Contents/MacOS/firefox",
        "firefox",
    ],
    "opera": [
        r"C:\Program Files\Opera\launcher.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Opera\launcher.exe"),
        "/Applications/Opera.app/Contents/MacOS/Opera",
        "opera",
    ],
    "safari": ["/Applications/Safari.app/Contents/MacOS/Safari"],
    "samsung": [],  # Samsung Internet: Android only (--android-emulator)
}


def find_exe(browser: str, given: str | None) -> str:
    for c in [given] if given else CANDIDATES[browser]:
        if os.path.isabs(c) and os.path.exists(c):
            return c
        found = shutil.which(c)
        if found:
            return found
    sys.exit(f"{browser} not found; pass --exe")


def browser_version(exe: str) -> str:
    """Full version, e.g. 159.0.8154.112."""
    if exe.endswith("/Safari"):
        out = subprocess.run(["defaults", "read", str(Path(exe).parent.parent / "Info"),
                              "CFBundleShortVersionString"], capture_output=True, text=True).stdout
    elif WIN:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"(Get-Item '{exe}').VersionInfo.ProductVersion"],
            capture_output=True, text=True,
        ).stdout
    else:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout
    m = re.search(r"(\d+(?:\.\d+)+)", out)
    return m.group(1) if m else "unknown"


IOS = False  # set by --ios-simulator
DEVICE = "iPhone"  # or iPad: --ios-simulator ipad
ANDROID = False  # set by --android-emulator
ACCEPT_TERMS = False  # set by --accept-terms
# On Android the page is opened at this name, which the browser maps to
# 10.0.2.2: the emulator's alias for the host's loopback, where ja4ke-capture
# listens (TCP and UDP alike).
ANDROID_HOST = "ja4ke.test"
ANDROID_PACKAGES = {"chrome": "com.android.chrome", "firefox": "org.mozilla.firefox",
                    "samsung": "com.sec.android.app.sbrowser"}


def platform_name() -> str:
    if IOS:
        return "ipados" if DEVICE == "iPad" else "ios"
    if ANDROID:
        return "android"
    return "windows" if WIN else "macos" if MAC else "linux"


def capture_bin(given: str | None) -> str:
    if given:
        return given
    exe = "ja4ke-capture.exe" if WIN else "ja4ke-capture"
    for d in ("release", "debug"):
        p = ROOT / "target" / d / exe
        if p.exists():
            return str(p)
    sys.exit("ja4ke-capture not built: cargo build --release -p ja4ke-capture")


def start(cmd: list[str], **kw) -> subprocess.Popen:
    if WIN:
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    return subprocess.Popen(cmd, **kw)


def stop(proc: subprocess.Popen) -> None:
    """Stops the process and its children (only these: by process id / group)."""
    if proc.poll() is not None:
        return
    if WIN:
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
    else:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(5)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def stop_by_folder(folder: Path) -> None:
    """Stops processes whose command line names `folder` (this run's browser
    profile): Firefox's launcher on Windows starts the browser outside its
    process tree."""
    if WIN:
        script = (
            "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and "
            f"$_.CommandLine.Contains('{folder}') }} | "
            "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
        )
        subprocess.run(["powershell", "-NoProfile", "-Command", script], capture_output=True)
    else:
        subprocess.run(["pkill", "-f", str(folder)], capture_output=True)


def wait_for(path: Path, pattern: str, timeout: float) -> re.Match | None:
    end = time.time() + timeout
    while time.time() < end:
        if path.exists():
            m = re.search(pattern, path.read_text(errors="replace"))
            if m:
                return m
        time.sleep(0.2)
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("browser", choices=sorted(CANDIDATES))
    ap.add_argument("--exe", help="browser executable (found automatically otherwise)")
    ap.add_argument("--name", help="profile name (default: <browser>-<major>-<platform>)")
    ap.add_argument("--out", type=Path, help="profile file to write")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--timeout", type=float, default=90)
    ap.add_argument("--capture-bin", help="ja4ke-capture executable")
    ap.add_argument("--compare", type=Path,
                    help="profile to compare the capture with (drift check); a folder: the "
                         "newest <browser>-<version>-<platform>.toml in it")
    ap.add_argument("--quic", action="store_true",
                    help="also capture QUIC and HTTP/3 (a second run, forced onto HTTP/3 over "
                         "udp/[::1]:PORT, Firefox udp/127.0.0.1:PORT; Safari moved there by Alt-Svc) "
                         "into the profile's [quic] section")
    ap.add_argument("--headless", action="store_true",
                    help="headless browser: TLS, HTTP/2 and header order are right, but the "
                         "user agent and sec-ch-ua say Headless")
    ap.add_argument("--ios-simulator", nargs="?", const="iphone", choices=["iphone", "ipad"],
                    help="Safari: capture Safari in the newest iPhone (or iPad) simulator (Xcode) instead")
    ap.add_argument("--android-emulator", action="store_true",
                    help="Chrome or Firefox in the running Android emulator (adb): it is rooted, "
                         "its browser data cleared and its flags set, so only an emulator is accepted")
    ap.add_argument("--accept-terms", action="store_true",
                    help="Samsung Internet: tap Continue on its welcome screen, which accepts "
                         "Samsung's Terms and Conditions and Privacy Notice (in the emulator)")
    ap.add_argument("--throwaway-machine", action="store_true",
                    help="Safari: allowed to trust the capture certificate system-wide and to quit "
                         "Safari (it has no throwaway profile). Only on a disposable machine.")
    args = ap.parse_args()

    global IOS, DEVICE, ANDROID, ACCEPT_TERMS
    IOS = bool(args.ios_simulator)
    ANDROID = args.android_emulator
    ACCEPT_TERMS = args.accept_terms
    if ANDROID and args.browser not in ANDROID_PACKAGES:
        raise SystemExit(f"--android-emulator: one of {', '.join(ANDROID_PACKAGES)}")
    DEVICE = "iPad" if args.ios_simulator == "ipad" else "iPhone"
    if args.browser == "safari" and not args.throwaway_machine:
        raise SystemExit("safari: pass --throwaway-machine (it trusts the capture certificate "
                         "system-wide and quits Safari; only on a disposable machine)")
    if IOS and args.browser != "safari":
        raise SystemExit("--ios-simulator: only for safari")
    if IOS:
        exe, version = "ios-simulator", ios_simulator()[1]
    elif ANDROID:
        exe = ANDROID_PACKAGES[args.browser]
        version = android_setup(exe)
    else:
        exe = find_exe(args.browser, args.exe)
        version = browser_version(exe)
    major = version.split(".")[0]
    name = args.name or f"{args.browser}-{major}-{platform_name()}"
    work = Path(tempfile.mkdtemp(prefix=f"ja4ke-{name}-"))
    out = args.out or work / f"{name}.toml"
    log = work / "capture.log"
    print(f"{args.browser} {version} ({exe}) -> {out}", flush=True)

    cap_cmd = [capture_bin(args.capture_bin), "--listen", f"127.0.0.1:{args.port}", "--name", name,
               "--browser", args.browser, "--version", major, "--platform", platform_name(), "--out", str(out),
               "--cert-out", str(work / "cert")]
    with open(log, "w") as log_file:
        cap = start(cap_cmd, stderr=log_file, stdout=log_file)
    browser = None
    try:
        m = wait_for(log, r"Certificate SHA-256: ([0-9A-F:]+)", 15)
        if not m:
            raise SystemExit("ja4ke-capture did not start:\n" + log.read_text(errors="replace"))
        url = f"https://{ANDROID_HOST if ANDROID and args.browser != 'samsung' else 'localhost'}:{args.port}/"
        prof = work / "browser-profile"
        prof.mkdir()
        if ANDROID:
            open_android(args.browser, url, args.port, work, cert_sha256=m.group(1), log=log)
        elif args.browser == "safari":
            open_safari(work / "cert" / "cert.pem", url)
        elif args.browser == "firefox":
            cmd = firefox_command(exe, prof, args.port, m.group(1), args.headless, url)
        else:
            cmd = [exe, *chromium_flags(prof, args.headless), "--ignore-certificate-errors", url]
        if args.browser != "safari" and not ANDROID:
            browser = start(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            cap.wait(args.timeout)
        except subprocess.TimeoutExpired:
            raise SystemExit("timed out; log:\n" + log.read_text(errors="replace"))
    finally:
        if browser:
            stop(browser)
            stop_by_folder(work / "browser-profile")
        if args.browser == "safari":
            quit_safari()
        if ANDROID:
            close_android(args.browser)
        stop(cap)
        time.sleep(1)  # let the browser release its files
        shutil.rmtree(work / "browser-profile", ignore_errors=True)
    print(log.read_text(errors="replace"))
    if args.out:
        shutil.rmtree(work, ignore_errors=True)
    if cap.returncode != 0 or not out.exists():
        return cap.returncode or 1
    if args.quic and args.browser == "samsung":
        # It takes no flags, and Chromium speaks QUIC only to a public root.
        print("samsung: no QUIC capture; the profile stays on TCP", flush=True)
    elif args.quic:
        code = capture_quic(args, exe, out)
        if code != 0:
            return code
    if args.compare:
        old = args.compare
        if old.is_dir():
            old = newest_profile(old, args.browser, platform_name())
            if old is None:
                print(f"no {args.browser} {platform_name()} profile to compare with: this is a new one")
                return 0
        return subprocess.run([cap_cmd[0], "--compare", str(old), str(out)]).returncode
    return 0


FIREFOX_PREFS = [
    'user_pref("browser.shell.checkDefaultBrowser", false);',
    'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
    'user_pref("browser.aboutwelcome.enabled", false);',
]


def firefox_command(exe: str, prof: Path, port: int, sha256: str, headless: bool, url: str,
                    extra_prefs: list[str] = ()) -> list[str]:
    """A throwaway Firefox profile that trusts this run's certificate for
    localhost:PORT only, and the command that opens `url` in it."""
    (prof / "cert_override.txt").write_text(
        "# PSM Certificate Override Settings file\n# This is a generated file!  Do not edit.\n"
        f"localhost:{port}:\tOID.2.16.840.1.101.3.4.2.1\t{sha256}\t\n"
    )
    (prof / "user.js").write_text("\n".join([*FIREFOX_PREFS, *extra_prefs]) + "\n")
    cmd = [exe, "--no-remote", "--new-instance", "--profile", str(prof)]
    if headless:
        cmd.append("--headless")
    return [*cmd, url]


def chromium_flags(prof: Path, headless: bool) -> list[str]:
    flags = [f"--user-data-dir={prof}", "--no-first-run", "--no-default-browser-check",
             "--disable-search-engine-choice-screen", "--window-position=-32000,-32000",
             "--window-size=800,600"]
    if headless:
        flags.append("--headless=new")
    return flags


def capture_quic(args: argparse.Namespace, exe: str, out: Path) -> int:
    """Second run: the browser forced onto HTTP/3; ja4ke-capture --quic adds
    the [quic] section to `out`. The server listens where the browser looks
    for localhost first: [::1] for Chromium, 127.0.0.1 for Firefox."""
    work = Path(tempfile.mkdtemp(prefix="ja4ke-quic-"))
    log = work / "capture.log"
    firefox = args.browser == "firefox"
    safari = args.browser == "safari"
    host = "127.0.0.1" if firefox or ANDROID else "[::1]"
    cmd = [capture_bin(args.capture_bin), "--quic", "--listen", f"{host}:{args.port}",
           "--wait", str(int(args.timeout)), "--out", str(out), "--cert-out", str(work / "cert")]
    alt_svc = None
    with open(log, "w") as log_file:
        cap = start(cmd, stderr=log_file, stdout=log_file)
    browser = None
    try:
        m = wait_for(log, r"spki=(\S+)\s+cert=(\S+)", 15)
        if not m:
            raise SystemExit("ja4ke-capture --quic did not start:\n" + log.read_text(errors="replace"))
        prof = work / "browser-profile"
        prof.mkdir()
        url = f"https://{ANDROID_HOST if ANDROID else 'localhost'}:{args.port}/"
        if ANDROID:
            sha256 = ":".join(f"{b:02X}" for b in hashlib.sha256(base64.b64decode(m.group(2))).digest())
            open_android(args.browser, url, args.port, work, cert_sha256=sha256, spki=m.group(1))
        elif safari:
            # No switch forces Safari onto HTTP/3: a TCP server on the same
            # port announces it (Alt-Svc) and reloads the page until Safari
            # takes it.
            alt_svc = AltSvcServer(work / "cert", args.port)
            open_safari(work / "cert" / "cert.pem", url)
        elif firefox:
            sha256 = ":".join(f"{b:02X}" for b in hashlib.sha256(base64.b64decode(m.group(2))).digest())
            cmd = firefox_command(exe, prof, args.port, sha256, args.headless, url, [
                # HTTP/3 straight away for this origin (a test pref), on loopback,
                # with this run's certificate: Firefox otherwise refuses HTTP/3
                # when the chain does not end at a built-in root.
                f'user_pref("network.http.http3.alt-svc-mapping-for-testing", "localhost;h3=:{args.port}");',
                'user_pref("network.http.http3.force-use-alt-svc-mapping-for-testing", true);',
                'user_pref("network.http.http3.disable_when_third_party_roots_found", false);',
            ])
        else:
            cmd = [exe, *chromium_flags(prof, args.headless),
                   f"--origin-to-force-quic-on=localhost:{args.port}",
                   f"--ignore-certificate-errors-spki-list={m.group(1)}", url]
        if not safari and not ANDROID:
            browser = start(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            cap.wait(args.timeout + 15)
        except subprocess.TimeoutExpired:
            raise SystemExit("QUIC capture timed out; log:\n" + log.read_text(errors="replace"))
    finally:
        if browser:
            stop(browser)
            stop_by_folder(work / "browser-profile")
        if safari:
            quit_safari()
        if ANDROID:
            close_android(args.browser)
        if alt_svc:
            alt_svc.close()
        stop(cap)
        time.sleep(1)
        shutil.rmtree(work / "browser-profile", ignore_errors=True)
    print(log.read_text(errors="replace"))
    shutil.rmtree(work, ignore_errors=True)
    return cap.returncode or 0


def adb(*a: str, check: bool = True) -> str:
    return subprocess.run(["adb", *a], check=check, capture_output=True, text=True).stdout.strip()


def android_setup(package: str) -> str:
    """Root the emulator (refusing a real device) and return the browser's
    version."""
    if adb("shell", "getprop", "ro.kernel.qemu") != "1":
        raise SystemExit("--android-emulator: the adb device is not an emulator")
    # Root (a Google APIs image) lets the browser read its flags and config
    # from /data/local/tmp. A Play Store image has no root: Chrome there reads
    # its flags only with chrome://flags#enable-command-line-on-non-rooted-devices.
    adb("root", check=False)
    adb("wait-for-device")
    adb("shell", "setenforce", "0", check=False)
    m = re.search(r"versionName=(\S+)", adb("shell", "dumpsys", "package", package))
    if not m:
        raise SystemExit(f"{package} is not installed in the emulator")
    return m.group(1)


def open_android(browser: str, url: str, port: int, work: Path, cert_sha256: str,
                 spki: str | None = None, log: Path | None = None) -> None:
    """Open `url` in the emulator's browser with fresh data. With `spki`
    (the QUIC run) the browser is sent to HTTP/3 straight away. With `log`
    (Chrome's first run) the address is typed, as a user would: a link from
    another app (an intent) is a cross-site navigation to Chrome."""
    package = ANDROID_PACKAGES[browser]
    adb("shell", "am", "force-stop", package)
    adb("shell", "pm", "clear", package)  # a fresh profile, like a throwaway one on desktop
    # Lets a release build read its command line / config from /data/local/tmp.
    adb("shell", "am", "set-debug-app", "--persistent", package)
    if browser == "samsung":
        # No flags: the capture certificate goes into the user's certificate
        # store (it is for localhost), and adb carries localhost:PORT to the
        # host over TCP.
        cert = work / "cert" / "cert.pem"
        h = subprocess.run(["openssl", "x509", "-subject_hash_old", "-noout", "-in", str(cert)],
                           check=True, capture_output=True, text=True).stdout.strip()
        store = "/data/misc/user/0/cacerts-added"
        adb("push", str(cert), f"/data/local/tmp/{h}.0")
        adb("shell", "mkdir", "-p", store)
        adb("shell", "cp", f"/data/local/tmp/{h}.0", f"{store}/{h}.0")
        adb("shell", "chown", "-R", "system:system", store)
        adb("shell", "chmod", "644", f"{store}/{h}.0")
        adb("reverse", f"tcp:{port}", f"tcp:{port}")
    elif browser == "chrome":
        flags = ["_", "--no-first-run", "--disable-fre", "--no-default-browser-check",
                 "--disable-search-engine-choice-screen",
                 f'--host-resolver-rules="MAP {ANDROID_HOST} 10.0.2.2"']
        if spki:
            flags += [f"--origin-to-force-quic-on={ANDROID_HOST}:{port}",
                      f"--ignore-certificate-errors-spki-list={spki}"]
        else:
            flags.append("--ignore-certificate-errors")
        (work / "chrome-command-line").write_text(" ".join(flags) + "\n")
        adb("push", str(work / "chrome-command-line"), "/data/local/tmp/chrome-command-line")
        adb("shell", "chmod", "644", "/data/local/tmp/chrome-command-line")
    else:
        prefs = {
            "browser.aboutwelcome.enabled": False,
            "datareporting.policy.dataSubmissionEnabled": False,
            # Every name resolves to the host's loopback.
            "network.dns.forceResolve": "10.0.2.2",
        }
        if spki:
            prefs |= {
                "network.http.http3.alt-svc-mapping-for-testing": f"{ANDROID_HOST};h3=:{port}",
                "network.http.http3.force-use-alt-svc-mapping-for-testing": True,
                "network.http.http3.disable_when_third_party_roots_found": False,
            }
        prof = work / "android-profile"
        prof.mkdir(exist_ok=True)
        (prof / "cert_override.txt").write_text(
            "# PSM Certificate Override Settings file\n# This is a generated file!  Do not edit.\n"
            f"{ANDROID_HOST}:{port}:\tOID.2.16.840.1.101.3.4.2.1\t{cert_sha256}\t\n"
        )
        (prof / "user.js").write_text("".join(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n"
                                              for k, v in prefs.items()))
        adb("shell", "rm", "-rf", "/data/local/tmp/ja4ke-profile")
        adb("push", str(prof), "/data/local/tmp/ja4ke-profile")
        adb("shell", "chmod", "-R", "777", "/data/local/tmp/ja4ke-profile")
        # GeckoView's config file (JSON is YAML): this profile, and the prefs again.
        config = work / "geckoview-config.yaml"
        config.write_text(json.dumps({"args": ["-profile", "/data/local/tmp/ja4ke-profile"], "prefs": prefs}))
        adb("push", str(config), f"/data/local/tmp/{package}-geckoview-config.yaml")
        adb("shell", "chmod", "644", f"/data/local/tmp/{package}-geckoview-config.yaml")
    if browser in ("chrome", "samsung") and log is not None:
        # The browser's start page; tap its address bar, type the address,
        # Enter: a typed navigation, as a user's (a link from another app, an
        # intent, is a cross-site one).
        adb("shell", "am", "start", "-a", "android.intent.action.MAIN", "-c",
            "android.intent.category.LAUNCHER", package)
        box = None
        for _ in range(10):
            time.sleep(5)
            box = android_address_bar(package)
            if box:
                break
            if browser == "samsung" and ACCEPT_TERMS:
                # The terms screen, then the intro screens (sync and the
                # like): Continue, Next. Nothing is signed in to.
                android_tap_id(f"{package}:id/help_intro_vi_continue_button") \
                    or android_tap_id(f"{package}:id/intro_next_button")
            android_dismiss()  # a first-run prompt in the way
        if box:
            adb("shell", "input", "tap", str(box[0]), str(box[1]))
            time.sleep(2)
            adb("shell", "input", "text", url, check=False)
            adb("shell", "input", "keyevent", "KEYCODE_ENTER", check=False)
            for _ in range(6):
                if wait_for(log, r"captured the page load", 5):
                    return
                android_dismiss()
        print("could not type the address (on screen: "
              f"{android_screen_summary()}); opening it through an intent instead", flush=True)
    adb("shell", "am", "start", "-a", "android.intent.action.VIEW", "-d", url, package)
    if browser == "samsung" and log is not None:
        for _ in range(12):
            if wait_for(log, r"captured the page load", 5):
                return
            android_dismiss()
        print(f"samsung: the page did not load (on screen: {android_screen_summary()})", flush=True)

def android_screen() -> str:
    adb("shell", "uiautomator", "dump", "/data/local/tmp/ui.xml", check=False)
    return adb("shell", "cat", "/data/local/tmp/ui.xml", check=False)


NODE = re.compile(r'<node [^>]*?text="([^"]*)" resource-id="([^"]*)" class="([^"]*)"[^>]*?'
                  r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"')


def android_nodes() -> list[tuple[str, str, str, tuple[int, int]]]:
    """(text, resource id, class, centre) of every view on screen."""
    return [(t, rid, cls, ((int(a) + int(c)) // 2, (int(b) + int(d)) // 2))
            for t, rid, cls, a, b, c, d in NODE.findall(android_screen())]


def android_address_bar(package: str) -> tuple[int, int] | None:
    """The centre of the browser's address bar or start-page search box."""
    nodes = android_nodes()
    for want in ("url_bar", "location_bar_edit_text", "search_box_text", "search_box"):
        for _, rid, _, xy in nodes:
            if rid == f"{package}:id/{want}":
                return xy
    for _, rid, _, xy in nodes:
        if rid.startswith(f"{package}:id/") and re.search(r"url|location|address", rid):
            return xy
    for _, rid, cls, xy in nodes:
        if cls == "android.widget.EditText":
            return xy
    return None


def android_tap_id(resource_id: str) -> bool:
    for _, rid, _, xy in android_nodes():
        if rid == resource_id:
            adb("shell", "input", "tap", str(xy[0]), str(xy[1]))
            return True
    return False


DISMISS = ("Not now", "No thanks", "Skip", "Later", "Deny", "Don’t allow", "Don't allow")


def android_dismiss() -> None:
    """Tap away a prompt ("No thanks", "Not now"...) if one is on screen."""
    for text, rid, _, xy in android_nodes():
        if text in DISMISS or rid.endswith(":id/negative_button"):
            adb("shell", "input", "tap", str(xy[0]), str(xy[1]))
            return


def android_screen_summary() -> str:
    screen = android_screen()
    ids = re.findall(r'resource-id="(?:com\.android\.chrome:id/)?([^"]+)"', screen)
    texts = [t for t in re.findall(r' text="([^"]+)"', screen)][:8]
    return f"ids {sorted(set(ids))[:25]}, texts {texts}"


def close_android(browser: str) -> None:
    package = ANDROID_PACKAGES[browser]
    adb("shell", "am", "force-stop", package, check=False)
    adb("shell", "rm", "-f", "/data/local/tmp/chrome-command-line",
        f"/data/local/tmp/{package}-geckoview-config.yaml", check=False)


def ios_simulator() -> tuple[str, str]:
    """The newest available iPhone (or iPad) simulator: (udid, iOS version)."""
    import json

    data = json.loads(subprocess.run(["xcrun", "simctl", "list", "devices", "available", "-j"],
                                     capture_output=True, text=True, check=True).stdout)
    best = None
    for runtime, devices in data["devices"].items():
        m = re.search(r"iOS-(\d+)-(\d+)", runtime)
        if not m:
            continue
        v = (int(m.group(1)), int(m.group(2)))
        for d in devices:
            if d["name"].startswith(DEVICE) and (best is None or v > best[0]):
                best = (v, d["udid"])
    if best is None:
        raise SystemExit(f"no {DEVICE} simulator; install one with Xcode")
    return best[1], f"{best[0][0]}.{best[0][1]}"


def open_safari(cert: Path, url: str) -> None:
    """Trusts this run's certificate (macOS system keychain, or the
    simulator's) and opens `url` in Safari. Only with --throwaway-machine."""
    for _ in range(100):
        if cert.exists():
            break
        time.sleep(0.1)
    if IOS:
        udid = ios_simulator()[0]
        subprocess.run(["xcrun", "simctl", "boot", udid], capture_output=True)
        subprocess.run(["xcrun", "simctl", "bootstatus", udid, "-b"], capture_output=True, check=True)
        subprocess.run(["xcrun", "simctl", "keychain", udid, "add-root-cert", str(cert)], check=True)
        # A freshly booted simulator can still be too busy to open a URL.
        for attempt in range(5):
            r = subprocess.run(["xcrun", "simctl", "openurl", udid, url])
            if r.returncode == 0:
                break
            if attempt == 4:
                raise SystemExit(f"the simulator did not open {url}")
            time.sleep(15)
    else:
        subprocess.run(["sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k",
                        "/Library/Keychains/System.keychain", str(cert)], check=True)
        subprocess.run(["open", "-a", "Safari", url], check=True)


def quit_safari() -> None:
    if IOS:
        subprocess.run(["xcrun", "simctl", "terminate", ios_simulator()[0], "com.apple.mobilesafari"],
                       capture_output=True)
    else:
        subprocess.run(["osascript", "-e", 'tell application "Safari" to quit'], capture_output=True)


class AltSvcServer:
    """HTTPS over TCP on [::1]:PORT with the QUIC capture's certificate:
    every page announces HTTP/3 on the same port and reloads itself, each
    time on a new connection, until the browser moves to HTTP/3."""

    def __init__(self, cert_dir: Path, port: int) -> None:
        import http.server
        import socket
        import ssl
        import threading

        for _ in range(100):
            if (cert_dir / "cert.pem").exists():
                break
            time.sleep(0.1)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = b"<!doctype html><p>Waiting for HTTP/3...<script>setTimeout(()=>location.reload(),1000)</script>"
                self.send_response(200)
                self.send_header("Alt-Svc", f'h3=":{port}"; ma=86400')
                self.send_header("Content-Type", "text/html")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a: object) -> None:
                pass

        class Server(http.server.ThreadingHTTPServer):
            address_family = socket.AF_INET6

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_dir / "cert.pem", cert_dir / "key.pem")
        ctx.set_alpn_protocols(["http/1.1"])
        self.server = Server(("::1", port), Handler)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def newest_profile(folder: Path, browser: str, platform: str) -> Path | None:
    """`<browser>-<version>-<platform>.toml` with the highest version in `folder`."""
    best = None
    for p in folder.glob(f"{browser}-*-{platform}.toml"):
        m = re.fullmatch(rf"{browser}-(\d+)-{platform}\.toml", p.name)
        if m and (best is None or int(m.group(1)) > best[0]):
            best = (int(m.group(1)), p)
    return best[1] if best else None


if __name__ == "__main__":
    sys.exit(main())
