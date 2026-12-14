#!/usr/bin/env python3
"""Builds demo/site/setup.html: the real setup wizard page with a stand-in for the local server (demo/site/setup-mock.js)."""
from pathlib import Path
root = Path(__file__).resolve().parent.parent
page = (root / "src/Vera.Setup/wizard.html").read_text(encoding="utf-8")
mock = (root / "demo/site/setup-mock.js").read_text(encoding="utf-8")
banner = ('<a class="tbtn" href="index.html" style="text-decoration:none">Live demo</a>'
          '<span style="font-size:12px;color:rgb(255 255 255/.6)">Demo: answers are simulated and nothing is saved</span>')
page = page.replace('<div class="sp"></div>\n  <button class="tbtn" id="importBtn"', f'<div class="sp"></div>\n  {banner}\n  <button class="tbtn" id="importBtn"', 1)
page = page.replace("<title>VERA setup</title>", "<title>VERA setup wizard · demo</title>", 1)
page = page.replace('<script>\n"use strict";', f"<script>\n{mock}\n</script>\n<script>\n\"use strict\";", 1)
assert "VERA_MOCK = async" in page and "Live demo" in page
(root / "demo/site/setup.html").write_text(page, encoding="utf-8")
print("demo/site/setup.html", len(page), "bytes")
