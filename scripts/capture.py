#!/usr/bin/env python3
"""Captures an installed browser into a ja4ke profile without a person at the
keyboard: starts ja4ke-capture, opens the browser on it with a throwaway
profile folder (certificate warning skipped), waits, and stops only the
processes it started.

    python scripts/capture.py chrome --out chrome.toml
    python scripts/capture.py firefox --exe /usr/bin/firefox --out ff.toml
    python scripts/capture.py edge --compare crates/ja4ke-core/profiles/edge-159-windows.toml
    python scripts/capture.py chrome --quic --out chrome.toml   # adds [quic] (HTTP/3)

The window is shown (off screen where possible): headless browsers announce
themselves in the user agent and sec-ch-ua. On a Linux server, run it under
`xvfb-run`. Exit status: 0 done, 3 the profile differs from --compare
(drift), anything else failed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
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
    if WIN:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", f"(Get-Item '{exe}').VersionInfo.ProductVersion"],
            capture_output=True, text=True,
        ).stdout
    else:
        out = subprocess.run([exe, "--version"], capture_output=True, text=True).stdout
    m = re.search(r"(\d+(?:\.\d+)+)", out)
    return m.group(1) if m else "unknown"


def platform_name() -> str:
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
                    help="Chromium browsers and Firefox: also capture QUIC and HTTP/3 (a second run, "
                         "forced onto HTTP/3 over udp/[::1]:PORT, Firefox udp/127.0.0.1:PORT) into "
                         "the profile's [quic] section")
    ap.add_argument("--headless", action="store_true",
                    help="headless browser: TLS, HTTP/2 and header order are right, but the "
                         "user agent and sec-ch-ua say Headless")
    args = ap.parse_args()

    if args.quic and args.browser == "safari":
        raise SystemExit("--quic: not for Safari yet (it cannot be forced onto HTTP/3 from the command line)")
    exe = find_exe(args.browser, args.exe)
    version = browser_version(exe)
    major = version.split(".")[0]
    name = args.name or f"{args.browser}-{major}-{platform_name()}"
    work = Path(tempfile.mkdtemp(prefix=f"ja4ke-{name}-"))
    out = args.out or work / f"{name}.toml"
    log = work / "capture.log"
    print(f"{args.browser} {version} ({exe}) -> {out}", flush=True)

    cap_cmd = [capture_bin(args.capture_bin), "--listen", f"127.0.0.1:{args.port}", "--name", name,
               "--browser", args.browser, "--version", major, "--platform", platform_name(), "--out", str(out)]
    with open(log, "w") as log_file:
        cap = start(cap_cmd, stderr=log_file, stdout=log_file)
    browser = None
    try:
        m = wait_for(log, r"Certificate SHA-256: ([0-9A-F:]+)", 15)
        if not m:
            raise SystemExit("ja4ke-capture did not start:\n" + log.read_text(errors="replace"))
        url = f"https://localhost:{args.port}/"
        prof = work / "browser-profile"
        prof.mkdir()
        if args.browser == "firefox":
            cmd = firefox_command(exe, prof, args.port, m.group(1), args.headless, url)
        else:
            cmd = [exe, *chromium_flags(prof, args.headless), "--ignore-certificate-errors", url]
        browser = start(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            cap.wait(args.timeout)
        except subprocess.TimeoutExpired:
            raise SystemExit("timed out; log:\n" + log.read_text(errors="replace"))
    finally:
        if browser:
            stop(browser)
            stop_by_folder(work / "browser-profile")
        stop(cap)
        time.sleep(1)  # let the browser release its files
        shutil.rmtree(work / "browser-profile", ignore_errors=True)
    print(log.read_text(errors="replace"))
    if args.out:
        shutil.rmtree(work, ignore_errors=True)
    if cap.returncode != 0 or not out.exists():
        return cap.returncode or 1
    if args.quic:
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
    host = "127.0.0.1" if firefox else "[::1]"
    cmd = [capture_bin(args.capture_bin), "--quic", "--listen", f"{host}:{args.port}",
           "--wait", str(int(args.timeout)), "--out", str(out)]
    with open(log, "w") as log_file:
        cap = start(cmd, stderr=log_file, stdout=log_file)
    browser = None
    try:
        m = wait_for(log, r"spki=(\S+)\s+cert=(\S+)", 15)
        if not m:
            raise SystemExit("ja4ke-capture --quic did not start:\n" + log.read_text(errors="replace"))
        prof = work / "browser-profile"
        prof.mkdir()
        url = f"https://localhost:{args.port}/"
        if firefox:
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
        browser = start(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            cap.wait(args.timeout + 15)
        except subprocess.TimeoutExpired:
            raise SystemExit("QUIC capture timed out; log:\n" + log.read_text(errors="replace"))
    finally:
        if browser:
            stop(browser)
            stop_by_folder(work / "browser-profile")
        stop(cap)
        time.sleep(1)
        shutil.rmtree(work / "browser-profile", ignore_errors=True)
    print(log.read_text(errors="replace"))
    shutil.rmtree(work, ignore_errors=True)
    return cap.returncode or 0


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
