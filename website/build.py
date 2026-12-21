"""Builds ja4ke.com into website/dist.

    pip install ja4ke          # the profiles page is generated from it
    python website/build.py

Each page in pages/ starts with a comment holding its title, description,
path and priority; this wraps it in the layout below and writes
dist/<path>/index.html, plus the profiles page, 404, sitemap.xml, robots.txt,
the web manifest and .htaccess, and copies static/ to the root as it is.
Nothing is fetched from the network. deploy.sh uploads it.
"""
from __future__ import annotations

import datetime
import hashlib
import html
import json
import re
import shutil
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "dist"
SITE = "https://ja4ke.com"
REPO = "https://github.com/Sheekovic/ja4ke"
DOCS = "https://sheekovic.github.io/ja4ke/"
PYPI = "https://pypi.org/project/ja4ke/"
NAME = "ja4ke"
TAGLINE = "Requests no server can tell from a real browser"
TODAY = datetime.date.today().isoformat()

BROWSERS = {
    "chrome": "Chrome", "firefox": "Firefox", "safari": "Safari", "edge": "Edge",
    "brave": "Brave", "opera": "Opera", "operagx": "Opera GX", "samsung": "Samsung Internet",
}
PLATFORMS = {
    "windows": "Windows", "macos": "macOS", "linux": "Linux", "android": "Android",
    "ios": "iPhone (iOS)", "ipados": "iPad (iPadOS)",
}


def esc(s: str) -> str:
    return html.escape(s, quote=True)


def head_meta(text: str) -> tuple[dict, str]:
    m = re.match(r"\s*<!--(.*?)-->", text, re.S)
    if not m:
        raise SystemExit("a page must start with its <!-- title/description/path --> comment")
    meta = {}
    for line in m.group(1).strip().splitlines():
        key, _, value = line.partition(":")
        meta[key.strip()] = value.strip()
    return meta, text[m.end():]


NAV = [
    ("Features", "/#features"),
    ("Browsers", "/profiles/"),
    ("Compare", "/compare/"),
    ("Docs", DOCS),
]


def header(path: str) -> str:
    links = "".join(
        f'<a href="{href}"{" aria-current=page" if href == path else ""}>{label}</a>'
        for label, href in NAV
    )
    return f"""<a class="skip" href="#main">Skip to content</a>
<header class="top">
  <div class="wrap">
    <a class="brand" href="/" aria-label="{NAME} home"><img src="/assets/logo-mark.svg" alt="" width="32" height="32"><span class="wordmark">ja<b>4</b>ke</span></a>
    <button class="menu" aria-label="Menu" aria-expanded="false" aria-controls="nav">&#9776;</button>
    <nav class="nav" id="nav" aria-label="Main">{links}<a class="btn btn-primary btn-sm" href="{REPO}">GitHub</a></nav>
  </div>
</header>"""


FOOTER = f"""<footer>
  <div class="wrap">
    <div class="foot">
      <div>
        <a class="brand" href="/"><img src="/assets/logo-mark.svg" alt="" width="32" height="32"><span class="wordmark">ja<b>4</b>ke</span></a>
        <p class="tag">The HTTP client for Python that looks exactly like a real browser, on every layer.</p>
      </div>
      <div><h4>Product</h4><ul>
        <li><a href="/#features">Features</a></li>
        <li><a href="/profiles/">Browser profiles</a></li>
        <li><a href="/compare/">vs curl_cffi &amp; tls-client</a></li>
        <li><a href="{REPO}/blob/main/CHANGELOG.md">Changelog</a></li>
      </ul></div>
      <div><h4>Resources</h4><ul>
        <li><a href="{DOCS}">Documentation</a></li>
        <li><a href="{PYPI}">PyPI</a></li>
        <li><a href="{REPO}/tree/main/skills/ja4ke">AI skill</a></li>
        <li><a href="/brand/">Brand kit</a></li>
      </ul></div>
      <div><h4>Community</h4><ul>
        <li><a href="{REPO}">GitHub</a></li>
        <li><a href="{REPO}/issues">Issues</a></li>
        <li><a href="{DOCS}guide/profiles/">Capture a browser</a></li>
        <li><a href="{REPO}/blob/main/README.md#help-ja4ke-support-every-browser">Contribute</a></li>
      </ul></div>
    </div>
    <div class="legal">
      <span>© {datetime.date.today().year} ja4ke contributors · MIT or Apache-2.0</span>
      <span>Use it within each site's terms. Browser names are trademarks of their owners.</span>
    </div>
  </div>
</footer>"""


def jsonld(*objs: dict) -> str:
    return "".join(
        f'<script type="application/ld+json">{json.dumps(o, separators=(",", ":"))}</script>'
        for o in objs
    )


SOFTWARE = {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    "name": NAME,
    "alternateName": "ja-fake",
    "applicationCategory": "DeveloperApplication",
    "operatingSystem": "Linux, Windows, macOS",
    "description": "Python HTTP client with the exact TLS (JA4), HTTP/2, HTTP/3 and header fingerprint of real browsers.",
    "url": SITE + "/",
    "downloadUrl": PYPI,
    "softwareHelp": DOCS,
    "codeRepository": REPO,
    "programmingLanguage": ["Python", "Rust"],
    "license": "https://opensource.org/licenses/MIT",
    "image": SITE + "/assets/og.png",
    "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
}
WEBSITE = {
    "@context": "https://schema.org",
    "@type": "WebSite",
    "name": NAME,
    "url": SITE + "/",
}


def layout(meta: dict, body: str) -> str:
    path = meta["path"]
    url = SITE + path
    title = meta["title"]
    desc = meta["description"]
    extra = [SOFTWARE, WEBSITE] if path == "/" else []
    if path not in ("/", "/404"):
        extra.append({
            "@context": "https://schema.org",
            "@type": "BreadcrumbList",
            "itemListElement": [
                {"@type": "ListItem", "position": 1, "name": NAME, "item": SITE + "/"},
                {"@type": "ListItem", "position": 2, "name": meta.get("crumb", title), "item": url},
            ],
        })
    robots = "noindex" if path == "/404" else "index,follow,max-image-preview:large"
    canonical = "" if path == "/404" else f'<link rel="canonical" href="{url}">'
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<meta name="robots" content="{robots}">
{canonical}
<meta name="theme-color" content="#06080c">
<meta name="color-scheme" content="dark">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
<link rel="icon" href="/favicon.ico" sizes="32x32">
<link rel="apple-touch-icon" href="/assets/apple-touch-icon.png">
<link rel="manifest" href="/site.webmanifest">
<meta property="og:type" content="website">
<meta property="og:site_name" content="{NAME}">
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(desc)}">
<meta property="og:url" content="{url}">
<meta property="og:image" content="{SITE}/assets/og.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="ja4ke: {TAGLINE.lower()}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{esc(title)}">
<meta name="twitter:description" content="{esc(desc)}">
<meta name="twitter:image" content="{SITE}/assets/og.png">
<link rel="stylesheet" href="/assets/style.css?v={VERSION}">
{jsonld(*extra)}
</head>
<body>
{header(path)}
<main id="main">
{body.strip()}
</main>
{FOOTER}
<script src="/assets/site.js?v={VERSION}" defer></script>
</body>
</html>
"""


def profiles_page() -> tuple[dict, str]:
    try:
        import ja4ke
    except ImportError:
        raise SystemExit("pip install ja4ke first: the profiles page is generated from it")
    rows = []
    for name in ja4ke.builtin_profiles():
        if name == "chrome-baseline":
            continue
        p = ja4ke.Profile.builtin(name)
        has_h3 = "quic" in tomllib.loads(p.to_toml())
        rows.append((p.browser, p.platform, p, has_h3))
    order = list(BROWSERS)
    rows.sort(key=lambda r: (order.index(r[0]) if r[0] in order else 99, list(PLATFORMS).index(r[1]), r[2].name))
    trs = []
    for browser, platform, p, h3 in rows:
        trs.append(
            f"<tr><td><code>{esc(p.name)}</code></td>"
            f"<td>{BROWSERS.get(browser, browser)} {esc(p.version)}</td>"
            f"<td>{PLATFORMS.get(platform, platform)}</td>"
            f"<td><code>{esc(p.ja4())}</code></td>"
            f"<td><code>{esc(p.akamai_h2())}</code></td>"
            f"<td>{'<span class=yes>yes</span>' if h3 else '<span class=dim>no</span>'}</td></tr>"
        )
    meta = {
        "title": f"Browser profiles: {len(rows)} real browsers to impersonate · ja4ke",
        "description": f"All {len(rows)} ja4ke browser profiles: Chrome, Firefox, Safari, Edge, Brave, Opera and Samsung on desktop and mobile, with their JA4 and HTTP/2 fingerprints.",
        "path": "/profiles/",
        "priority": "0.9",
        "crumb": "Browser profiles",
    }
    body = f"""
<div class="page-head"><div class="wrap">
  <div class="crumbs"><a href="/">ja4ke</a> / profiles</div>
  <h1>{len(rows)} browsers, <span class="grad">captured from the real thing.</span></h1>
  <p class="lede">Each profile was recorded from the browser on that platform: its TLS ClientHello, HTTP/2 frames, QUIC packets and headers for every kind of request. Pass its name to <code>ja4ke.Session()</code>.</p>
</div></div>
<section style="padding-top:20px"><div class="wrap">
  <div class="table-wrap"><table>
    <thead><tr><th>Profile</th><th>Browser</th><th>Platform</th><th>JA4</th><th>HTTP/2 (Akamai)</th><th>HTTP/3</th></tr></thead>
    <tbody>{"".join(trs)}</tbody>
  </table></div>
  <div class="grid g2" style="margin-top:28px">
    <div class="card"><h3 style="margin-top:0">Which one should I use?</h3><p>The browser and platform your traffic should look like. For a desktop site, <code>chrome-159-windows</code> is the most common browser on the web. Match the profile to your proxy: a mobile proxy with a phone profile, a residential one with a desktop profile.</p></div>
    <div class="card"><h3 style="margin-top:0">Missing a browser?</h3><p>Capture it yourself in about 30 seconds with the bundled <code>ja4ke-capture</code> tool, and send it to us: a new profile is the most valuable contribution there is. <a href="{DOCS}guide/profiles/">How to capture a browser →</a></p></div>
  </div>
<pre class="window" style="margin-top:28px"><span class="k">import</span> ja4ke

<span class="f">print</span>(ja4ke.<span class="f">builtin_profiles</span>())
p = ja4ke.Profile.<span class="f">builtin</span>(<span class="s">"chrome-159-windows"</span>)
<span class="f">print</span>(p.<span class="f">ja4</span>(), p.<span class="f">akamai_h2</span>(), p.user_agent)</pre>
</div></section>
"""
    return meta, body


def htaccess() -> str:
    return f"""# ja4ke.com: written by website/build.py
Options -Indexes
DirectorySlash On
ErrorDocument 404 /404.html

<IfModule mod_rewrite.c>
RewriteEngine On
RewriteCond %{{HTTPS}} off [OR]
RewriteCond %{{HTTP_HOST}} ^www\\. [NC]
RewriteRule ^ https://ja4ke.com%{{REQUEST_URI}} [L,R=301]
RewriteRule ^docs/?(.*)$ {DOCS}$1 [L,R=302]
RewriteRule ^(github|repo)/?$ {REPO} [L,R=302]
RewriteRule ^pypi/?$ {PYPI} [L,R=302]
RewriteRule ^(index\\.html|default\\.php)$ / [L,R=301]
</IfModule>

<IfModule mod_headers.c>
Header always set Strict-Transport-Security "max-age=31536000"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set X-Frame-Options "DENY"
Header always set Permissions-Policy "camera=(), microphone=(), geolocation=(), interest-cohort=()"
Header always set Content-Security-Policy "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'"
<FilesMatch "\\.(css|js|svg|png|ico|webmanifest)$">
Header set Cache-Control "public, max-age=31536000, immutable"
</FilesMatch>
<FilesMatch "\\.(html|xml|txt)$">
Header set Cache-Control "public, max-age=600"
</FilesMatch>
</IfModule>

<IfModule mod_deflate.c>
AddOutputFilterByType DEFLATE text/html text/css application/javascript image/svg+xml application/xml text/plain application/manifest+json
</IfModule>

AddType application/manifest+json .webmanifest
AddType image/svg+xml .svg
AddDefaultCharset utf-8
"""


def main() -> None:
    global VERSION
    shutil.rmtree(OUT, ignore_errors=True)
    shutil.copytree(HERE / "assets", OUT / "assets")
    VERSION = hashlib.sha256((HERE / "assets" / "style.css").read_bytes() + (HERE / "assets" / "site.js").read_bytes()).hexdigest()[:10]

    pages = []
    for f in sorted((HERE / "pages").glob("*.html")):
        pages.append(head_meta(f.read_text(encoding="utf-8")))
    pages.append(profiles_page())

    urls = []
    for meta, body in pages:
        path = meta["path"]
        target = OUT / "404.html" if path == "/404" else OUT / path.strip("/") / "index.html"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(layout(meta, body), encoding="utf-8", newline="\n")
        if path != "/404":
            urls.append((path, meta.get("priority", "0.5")))

    sitemap = "".join(
        f"<url><loc>{SITE}{p}</loc><lastmod>{TODAY}</lastmod><priority>{pr}</priority></url>"
        for p, pr in urls
    )
    (OUT / "sitemap.xml").write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{sitemap}</urlset>\n',
        encoding="utf-8")
    (OUT / "robots.txt").write_text(f"User-agent: *\nAllow: /\n\nSitemap: {SITE}/sitemap.xml\n", encoding="utf-8")
    (OUT / "site.webmanifest").write_text(json.dumps({
        "name": NAME, "short_name": NAME, "start_url": "/", "display": "standalone",
        "background_color": "#06080c", "theme_color": "#06080c",
        "icons": [
            {"src": "/assets/icon-192.png", "sizes": "192x192", "type": "image/png"},
            {"src": "/assets/icon-512.png", "sizes": "512x512", "type": "image/png"},
            {"src": "/assets/favicon.svg", "sizes": "any", "type": "image/svg+xml"},
        ],
    }, indent=2), encoding="utf-8")
    (OUT / ".htaccess").write_text(htaccess(), encoding="utf-8", newline="\n")
    # Files to serve from the root as they are (a search-console
    # verification file, say): website/static/<name> -> /<name>.
    static = HERE / "static"
    if static.is_dir():
        shutil.copytree(static, OUT, dirs_exist_ok=True)
    ico = HERE / "assets" / "favicon.ico"
    if ico.exists():
        shutil.copy(ico, OUT / "favicon.ico")
    print(f"built {len(urls)} pages into {OUT}")


VERSION = "0"
if __name__ == "__main__":
    sys.exit(main())
