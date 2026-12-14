#!/usr/bin/env python3
"""Bouwt de GUI V2 uit gui2/src/ tot één bestand.
   prototype/index.html      — artefactversie (zonder doctype/html/head/body: de artefactpagina wikkelt dat zelf)
   prototype/standalone.html — volledig document voor lokaal testen en voor /opt/aiverslag/static later
"""
import pathlib, re, hashlib
SRC = pathlib.Path(__file__).parent / "src"
OUT = pathlib.Path(__file__).parent / "prototype"
OUT.mkdir(exist_ok=True)
css = (SRC / "01-style.css").read_text(encoding="utf-8")
body = (SRC / "02-body.html").read_text(encoding="utf-8")
js = "\n".join((SRC / f).read_text(encoding="utf-8") for f in ["03-data.js", "04-core.js", "05-panels-a.js", "06-panels-b.js", "07-app.js"])
assert "</script" not in js, "script-einde in JS"
head = ('<title>AI-verslag GUI V2</title>\n'
        '<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>\n'
        '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&display=swap">\n'
        '<style>\n' + css + '\n</style>\n')
page = head + body + '\n<script>\n' + js + '\n</script>\n'
(OUT / "index.html").write_text(page, encoding="utf-8")
standalone = ('<!doctype html>\n<html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">\n'
              '<meta name="theme-color" content="#141414">\n' + head + '</head><body>\n' + body + '\n<script>\n' + js + '\n</script>\n</body></html>\n')
(OUT / "standalone.html").write_text(standalone, encoding="utf-8")
h = hashlib.sha256(page.encode()).hexdigest()[:12]
print(f"index.html {len(page)/1024:.0f} kB · standalone.html {len(standalone)/1024:.0f} kB · css {len(css)/1024:.0f} kB · js {len(js)/1024:.0f} kB · sha256 {h}")
