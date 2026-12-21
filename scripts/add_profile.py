"""Adds captured profiles to the library's built-in ones.

Each file (from scripts/capture.py --out) goes to
crates/ja4ke-core/profiles/<meta.name>.toml, replacing a profile of the same
name, and is registered in the BUILTIN list of crates/ja4ke-core/src/profile.rs.
The capture workflow runs it to open a pull request with each new browser
version.

    python scripts/add_profile.py out/chrome-Linux.toml out/firefox-macOS.toml
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILES = ROOT / "crates" / "ja4ke-core" / "profiles"
REGISTRY = ROOT / "crates" / "ja4ke-core" / "src" / "profile.rs"
NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ENTRY = re.compile(r'^    \("([a-z0-9-]+)", include_str!\("\.\./profiles/([a-z0-9-]+)\.toml"\)\),$')


def add(path: Path) -> tuple[str, bool]:
    """Copies one profile in; returns its name and whether it is new."""
    text = path.read_text(encoding="utf-8")
    meta = tomllib.loads(text).get("meta", {})
    name = meta.get("name", "")
    if not NAME.match(name):
        raise SystemExit(f"{path}: meta.name {name!r} is not a profile name")
    dest = PROFILES / f"{name}.toml"
    new = not dest.exists()
    dest.write_text(text, encoding="utf-8", newline="\n")
    return name, new


def register(names: list[str]) -> None:
    """Puts every name in the BUILTIN list, kept sorted."""
    lines = REGISTRY.read_text(encoding="utf-8").splitlines()
    start = lines.index("const BUILTIN: &[(&str, &str)] = &[")
    end = lines.index("];", start)
    entries = {}
    for line in lines[start + 1:end]:
        m = ENTRY.match(line)
        if not m:
            raise SystemExit(f"unexpected line in BUILTIN: {line!r}")
        entries[m.group(1)] = line
    for name in names:
        entries.setdefault(name, f'    ("{name}", include_str!("../profiles/{name}.toml")),')
    lines[start + 1:end] = [entries[k] for k in sorted(entries)]
    REGISTRY.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main(paths: list[str]) -> int:
    if not paths:
        print(__doc__)
        return 2
    added = [add(Path(p)) for p in paths]
    register([n for n, _ in added])
    for name, new in added:
        print(f"{'added' if new else 'updated'} {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
