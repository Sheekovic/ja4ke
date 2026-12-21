"""ja4ke against sites behind bot protection, compared with the real browser.

For each site: one ja4ke request (the profile's navigation), one plain
urllib request (a client with no browser fingerprint, the control), then the
real Chrome opening the same page from the same machine (ja4ke's browse()).
Each first response is classified as ok, challenge or blocked from its status
and the protection vendor's headers.

A site's IP reputation can block everything, browser included, so a blocked
ja4ke request alone proves nothing. What counts is a difference: the browser
gets through and ja4ke does not. That fails the run (exit 1). The table goes
to stdout and, on GitHub Actions, to the job summary.

    python scripts/protected_sites.py                 # chrome-159-windows
    python scripts/protected_sites.py --profile edge-159-windows --no-browser
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

import ja4ke

#: (name, url, vendor). Picked because they hold fingerprints apart: a plain
#: client is refused where a browser is not, at least from some networks.
SITES = [
    ("adidas", "https://www.adidas.com/us", "Akamai"),
    ("Home Depot", "https://www.homedepot.com/", "Akamai"),
    ("Nike", "https://www.nike.com/", "Akamai"),
    ("leboncoin", "https://www.leboncoin.fr/", "DataDome"),
    ("Etsy", "https://www.etsy.com/", "DataDome"),
    ("Indeed", "https://www.indeed.com/", "Cloudflare"),
    ("Glassdoor", "https://www.glassdoor.com/", "Cloudflare"),
    ("G2", "https://www.g2.com/", "DataDome"),
    ("Discord", "https://discord.com/", "Cloudflare"),
    ("Zillow", "https://www.zillow.com/", "HUMAN"),
    ("Walmart", "https://www.walmart.com/", "HUMAN"),
    ("Hyatt", "https://www.hyatt.com/", "Kasada"),
]

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/159.0.0.0 Safari/537.36")


def classify(status: int, headers: dict) -> str:
    """ok, challenge (a page that runs a check first) or blocked."""
    h = {k.lower(): v for k, v in headers.items()}
    if status == 0:
        return "error"
    # A page that runs a check the browser may pass: Cloudflare's "Just a
    # moment...", Kasada's 429 with its SDK script, DataDome's device check or
    # captcha.
    if h.get("cf-mitigated") == "challenge":
        return "challenge"
    if status == 429 and "x-kpsdk-ct" in h:
        return "challenge"
    if status in (401, 403) and "x-datadome" in h:
        return "challenge"
    if status in (401, 403, 405, 407, 429, 451, 503):
        return "blocked"
    return "ok"


def with_ja4ke(profile: str, url: str) -> tuple:
    try:
        with ja4ke.Session(profile, timeout=25) as s:
            r = s.get(url)
            return r.status_code, dict(r.headers.items()), r.http_version
    except Exception as e:  # noqa: BLE001
        return 0, {}, type(e).__name__


def with_urllib(url: str) -> tuple:
    req = urllib.request.Request(url, headers={
        "User-Agent": UA, "Accept": "text/html,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9"})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.status, dict(r.headers.items())
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items())
    except Exception:  # noqa: BLE001
        return 0, {}


def with_browser(profile: str, url: str, headless: bool) -> tuple:
    try:
        with ja4ke.Session(profile) as s:
            r = s.browse(url, until="domcontentloaded", timeout=45, headless=headless, strict_version=False)
            return r.status, r.headers, r.browser_version
    except Exception as e:  # noqa: BLE001
        return 0, {}, f"{type(e).__name__}: {e}"[:80]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default="chrome-159-windows")
    ap.add_argument("--no-browser", action="store_true", help="skip the real-browser comparison")
    ap.add_argument("--headless", action="store_true",
                    help="run the browser headless (some protections treat that differently)")
    ap.add_argument("--only", nargs="*", help="site names to check")
    ap.add_argument("--json", help="also write the results here")
    args = ap.parse_args()

    rows, results, gaps = [], [], []
    for name, url, vendor in SITES:
        if args.only and name not in args.only:
            continue
        j_status, j_headers, j_version = with_ja4ke(args.profile, url)
        u_status, u_headers = with_urllib(url)
        j, u = classify(j_status, j_headers), classify(u_status, u_headers)
        b, b_status, b_version = "-", 0, ""
        if not args.no_browser:
            time.sleep(1)
            b_status, b_headers, b_version = with_browser(args.profile, url, args.headless)
            b = classify(b_status, b_headers)
        gap = b == "ok" and j != "ok"
        if gap:
            gaps.append(name)
        if b == "-":
            verdict = ""
        elif gap:
            verdict = "**ja4ke differs from the browser**"
        elif j == b:
            verdict = "same as the browser" + ("" if b == "ok" else " (refused from this network)")
        else:
            verdict = "inconclusive (the browser did not get through)"
        rows.append(f"| {name} | {vendor} | {j} ({j_status}) | {u} ({u_status}) | "
                    f"{b if b == '-' else f'{b} ({b_status})'} | {verdict} |")
        results.append({"site": name, "url": url, "vendor": vendor, "ja4ke": [j, j_status, j_version],
                        "urllib": [u, u_status], "browser": [b, b_status, b_version], "gap": gap})
        print(rows[-1], flush=True)

    table = "\n".join([
        f"### Protected sites: ja4ke `{args.profile}` vs a plain client vs the real browser",
        "",
        "| Site | Protection | ja4ke | plain urllib | real browser | |",
        "|---|---|---|---|---|---|",
        *rows,
        "",
        f"ja4ke differs from the browser on: {', '.join(gaps)}" if gaps else
        "ja4ke got the browser's result everywhere the browser got through.",
    ])
    print("\n" + table)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(table + "\n")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
