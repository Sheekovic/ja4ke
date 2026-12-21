"""Renders the PNG brand images with headless Chrome (run once after a
change to the mark): og.png 1200x630, icon-192/512, apple-touch-icon and
favicon.ico.

    python website/tools/images.py [path/to/chrome]
"""
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ASSETS = Path(__file__).resolve().parent.parent / "assets"
CHROME = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files\Google\Chrome\Application\chrome.exe"
MARK = (ASSETS / "logo-mark.svg").read_text()
FAVICON = (ASSETS / "favicon.svg").read_text()

OG = f"""<!doctype html><html><head><style>
html,body{{margin:0;width:1200px;height:630px;overflow:hidden;background:#06080c;color:#e9eef6;
font-family:"Segoe UI Variable Display","Segoe UI",Inter,Arial,sans-serif}}
.bg{{position:absolute;inset:0;background:
radial-gradient(closest-side at 18% 30%,rgba(79,245,181,.22),transparent 70%),
radial-gradient(closest-side at 88% 85%,rgba(139,124,255,.28),transparent 70%)}}
.grid{{position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.05) 1px,transparent 1px),
linear-gradient(90deg,rgba(255,255,255,.05) 1px,transparent 1px);background-size:60px 60px}}
.c{{position:absolute;left:84px;top:78px;right:84px}}
.brand{{display:flex;align-items:center;gap:22px}}
.brand svg{{width:96px;height:96px}}
.w{{font:800 64px/1 Consolas,"Cascadia Code",monospace;letter-spacing:-1px}}
.w b{{color:#4ff5b5;text-shadow:4px 4px 0 rgba(139,124,255,.9)}}
h1{{font-size:66px;line-height:1.04;letter-spacing:-2px;margin:46px 0 0;font-weight:800;max-width:980px}}
.g{{background:linear-gradient(92deg,#7dffcb,#2ee6a8 45%,#8b7cff);-webkit-background-clip:text;color:transparent}}
.m{{position:absolute;left:84px;bottom:66px;display:flex;gap:16px;font:600 22px/1 Consolas,monospace}}
.m span{{padding:12px 16px;border-radius:10px;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.12);color:#9aa7ba}}
.m span b{{color:#4ff5b5}}
</style></head><body><div class="bg"></div><div class="grid"></div>
<div class="c"><div class="brand">{MARK}<span class="w">ja<b>4</b>ke</span></div>
<h1>Requests no server can tell from a <span class="g">real browser.</span></h1></div>
<div class="m"><span><b>TLS</b> JA4</span><span><b>HTTP/2</b></span><span><b>HTTP/3</b> QUIC</span><span><b>16</b> browsers</span><span>pip install ja4ke</span></div>
</body></html>"""


def icon_page(svg: str, size: int, pad: float = 0) -> str:
    return (f"<!doctype html><html><body style='margin:0;width:{size}px;height:{size}px;background:transparent;overflow:hidden'>"
            f"<div style='width:{size}px;height:{size}px;padding:{pad}px;box-sizing:border-box'>"
            + svg.replace('width="64" height="64"', 'width="100%" height="100%"') + "</div></body></html>")


def render(page: str, out: Path, w: int, h: int) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="ja4ke-img-"))
    try:
        (tmp / "p.html").write_text(page, encoding="utf-8")
        subprocess.run([CHROME, "--headless=new", f"--user-data-dir={tmp / 'prof'}", "--hide-scrollbars",
                        "--force-device-scale-factor=1", "--default-background-color=00000000",
                        f"--window-size={w},{h}", f"--screenshot={out}", (tmp / "p.html").as_uri()],
                       capture_output=True, timeout=60, check=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("wrote", out.name)


def ico(png: Path, out: Path) -> None:
    """A .ico holding one PNG image (Windows Vista and newer read it)."""
    data = png.read_bytes()
    w, h = struct.unpack(">II", data[16:24])
    out.write_bytes(struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", w % 256, h % 256, 0, 0, 1, 32, len(data), 22) + data)
    print("wrote", out.name)


render(OG, ASSETS / "og.png", 1200, 630)
for size in (192, 512):
    render(icon_page(MARK, size), ASSETS / f"icon-{size}.png", size, size)
render(icon_page(MARK, 180), ASSETS / "apple-touch-icon.png", 180, 180)
render(icon_page(FAVICON, 32), ASSETS / "favicon-32.png", 32, 32)
ico(ASSETS / "favicon-32.png", ASSETS / "favicon.ico")
(ASSETS / "favicon-32.png").unlink()
