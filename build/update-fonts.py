#!/usr/bin/env python3
"""Refreshes the desktop app's fonts from IBM's official npm packages.

The fonts are kept in src/Vera.App/Assets/Fonts, so a normal build needs nothing from the network. Run this only to
move to a newer IBM Plex release:  pip install fonttools  then  python3 build/update-fonts.py
IBM publishes the full fonts as WOFF; fontTools rewrites them as TTF (the same font, a different container), which the
app loads on every platform.
"""
import io, json, shutil, tarfile, urllib.request
from pathlib import Path
from fontTools.ttLib import TTFont

OUT = Path(__file__).resolve().parent.parent / "src/Vera.App/Assets/Fonts"
WANT = {
    "@ibm/plex-sans": ["IBMPlexSans-Regular", "IBMPlexSans-Medium", "IBMPlexSans-SemiBold", "IBMPlexSans-Bold"],
    "@ibm/plex-sans-condensed": ["IBMPlexSansCondensed-SemiBold"],
    "@ibm/plex-mono": ["IBMPlexMono-Regular", "IBMPlexMono-Medium"],
}

def tarball(pkg: str) -> tarfile.TarFile:
    meta = json.load(urllib.request.urlopen(f"https://registry.npmjs.org/{pkg}/latest"))
    print(f"{pkg} {meta['version']}")
    return tarfile.open(fileobj=io.BytesIO(urllib.request.urlopen(meta["dist"]["tarball"]).read()))

for pkg, names in WANT.items():
    t = tarball(pkg)
    for n in names:
        font = TTFont(io.BytesIO(t.extractfile(f"package/fonts/complete/woff/{n}.woff").read()), recalcTimestamp=False)  # same input, same bytes
        font.flavor = None
        font.save(OUT / f"{n}.ttf")
        print(f"  {n}.ttf  {font['name'].getDebugName(16) or font['name'].getDebugName(1)}")
    if pkg == "@ibm/plex-sans":
        (OUT / "OFL.txt").write_bytes(t.extractfile("package/LICENSE.txt").read())
print(f"fonts in {OUT}")
