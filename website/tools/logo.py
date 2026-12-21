"""Writes the ja4ke mark: a fingerprint, and its exact copy behind it."""
import math, sys
from pathlib import Path

out = Path(sys.argv[1])
C = (30.5, 34)

def arc(r, a0, a1):
    """An arc of radius r from angle a0 to a1 (degrees, clockwise, 0 = right)."""
    p = lambda a: (C[0] + r * math.cos(math.radians(a)), C[1] + r * math.sin(math.radians(a)))
    (x0, y0), (x1, y1) = p(a0), p(a1)
    large = 1 if (a1 - a0) % 360 > 180 else 0
    return f"M{x0:.2f} {y0:.2f}A{r} {r} 0 {large} 1 {x1:.2f} {y1:.2f}"

# Ridges: (radius, start, end) — open at the bottom like a fingertip.
RIDGES = [
    (5.5, 205, 360 + 105),
    (11.5, 165, 360 + 50),
    (17.5, 150, 285), (17.5, 305, 360 + 25),
]
SMALL = [(6, 200, 360 + 110), (14, 160, 360 + 40)]
ridges = "".join(arc(*r) for r in RIDGES)
paths = ridges
small = "".join(arc(*r) for r in SMALL)

def mark(bg=True, size=64, d=None, width=3.6, shift=3.2):
    d = d or paths
    defs = (
        '<defs><linearGradient id="g" x1="10" y1="10" x2="54" y2="56" gradientUnits="userSpaceOnUse">'
        '<stop offset="0" stop-color="#6CFFC4"/><stop offset="1" stop-color="#2EE6A8"/></linearGradient></defs>'
    )
    back = '<rect width="64" height="64" rx="15" fill="#0B0F17"/><rect x=".75" y=".75" width="62.5" height="62.5" rx="14.25" fill="none" stroke="#ffffff" stroke-opacity=".08" stroke-width="1.5"/>' if bg else ""
    copy = f'<path d="{d}" fill="none" stroke="#8B7CFF" stroke-width="{width}" stroke-linecap="round" transform="translate({shift} {shift})"/>'
    real = f'<path d="{d}" fill="none" stroke="url(#g)" stroke-width="{width}" stroke-linecap="round"/>'
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="{size}" height="{size}">{defs}{back}{copy}{real}</svg>'

(out / "logo-mark.svg").write_text(mark(True))
(out / "logo-mark-plain.svg").write_text(mark(False))
(out / "favicon.svg").write_text(mark(True, d=small, width=5.5, shift=3.5))
print("ok")
