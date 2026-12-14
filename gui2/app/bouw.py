#!/usr/bin/env python3
"""Bouwt GUI V2 (ext41) uit gui2/app/ met esbuild naar aiverslag/static/v2/:
     index.html                schil (verwijst naar de gehashte bestanden)
     assets/main-<hash>.js     ES-module + lui geladen panelen (c-<hash>.js), main-<hash>.css, lettertypes, vooraf-<hash>.js
     build.json                build-id, tijd, lijst van assets (de service worker cachet die als app-schil)
   Geen framework; esbuild zoekt zichzelf: $ESBUILD, esbuild op het PATH, /opt/npm-tools/node_modules/esbuild/bin/esbuild of npx.
     python3 gui2/app/bouw.py [--dev]     (--dev: niet verkleind, met bronkaarten)
"""
import os, sys, json, time, shutil, hashlib, subprocess

HIER = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HIER, "..", ".."))
UIT = os.path.join(REPO, "aiverslag", "static", "v2")
TMP = os.path.join(HIER, ".bouw")


def esbuild():
    for k in (os.environ.get("ESBUILD"), shutil.which("esbuild"), "/opt/npm-tools/node_modules/esbuild/bin/esbuild"):
        if k and os.path.exists(k):
            return [k]
    if shutil.which("npx"):
        return ["npx", "--yes", "esbuild@0.28"]
    raise SystemExit("esbuild niet gevonden (zet ESBUILD=/pad/naar/esbuild)")


def draai(args):
    r = subprocess.run(esbuild() + args, cwd=HIER, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit("esbuild faalde:\n" + r.stderr[-4000:])
    return r


def main(argv):
    dev = "--dev" in argv
    if os.path.exists(TMP):
        shutil.rmtree(TMP)
    os.makedirs(os.path.join(TMP, "assets"))
    gemeen = ["--bundle", "--target=es2020,chrome90,safari15,firefox100", "--legal-comments=none", "--charset=utf8",
              "--outdir=" + os.path.join(TMP, "assets"), "--asset-names=[name]-[hash]", "--loader:.woff2=file"]
    gemeen += ["--sourcemap=linked"] if dev else ["--minify"]
    draai(["src/main.js", "--format=esm", "--splitting", "--entry-names=[name]-[hash]", "--chunk-names=c-[hash]",
           "--metafile=" + os.path.join(TMP, "meta.json")] + gemeen)
    draai(["src/vooraf.js", "--format=iife", "--entry-names=[name]-[hash]", "--metafile=" + os.path.join(TMP, "meta-vooraf.json")] + gemeen)
    # ext65: de vertaling voor de klassieke interface (/klassiek), als los script
    draai(["src/klassiek.js", "--format=iife", "--entry-names=[name]-[hash]", "--metafile=" + os.path.join(TMP, "meta-klassiek.json")] + gemeen)
    meta = json.load(open(os.path.join(TMP, "meta.json")))
    meta2 = json.load(open(os.path.join(TMP, "meta-vooraf.json")))
    uit = {**meta["outputs"], **meta2["outputs"]}
    naam = lambda p: os.path.basename(p)
    main_js = next(naam(k) for k, v in meta["outputs"].items() if v.get("entryPoint") == "src/main.js")
    main_css = next((naam(v["cssBundle"]) for k, v in meta["outputs"].items() if v.get("entryPoint") == "src/main.js" and v.get("cssBundle")), None)
    vooraf = next(naam(k) for k, v in meta2["outputs"].items() if v.get("entryPoint") == "src/vooraf.js")
    meta3 = json.load(open(os.path.join(TMP, "meta-klassiek.json")))
    klassiek = next(naam(k) for k, v in meta3["outputs"].items() if v.get("entryPoint") == "src/klassiek.js")
    font = next(naam(k) for k in uit if "latin-400" in k and k.endswith(".woff2"))
    if not main_css:
        raise SystemExit("geen CSS-bundel (import './theme.css' in main.js?)")
    html = open(os.path.join(HIER, "index.html"), encoding="utf-8").read()
    # de chunks die main statisch importeert (schil, store, api, sse …) meteen mee laten laden: één rondgang minder bij de eerste tekening
    hoofd = next(v for k, v in meta["outputs"].items() if v.get("entryPoint") == "src/main.js")
    statisch, gezien = [], set()
    def volg(o):
        for imp in meta["outputs"].get(o, {}).get("imports", []):
            if imp.get("kind") == "import-statement" and imp["path"] not in gezien:
                gezien.add(imp["path"]); statisch.append(naam(imp["path"])); volg(imp["path"])
    volg(next(k for k, v in meta["outputs"].items() if v.get("entryPoint") == "src/main.js"))
    pre = "".join(f'<link rel="modulepreload" href="/v2/assets/{x}">' for x in statisch)
    # ext65: de Engelse catalogus van de panelen (src/taal/en.json) als eigen gehasht bestand; alleen geladen als de taal Engels is
    cat = json.load(open(os.path.join(HIER, "src", "taal", "en.json"), encoding="utf-8"))
    cat_tekst = json.dumps({"exact": cat.get("exact") or {}, "patronen": cat.get("patronen") or {}}, ensure_ascii=False,
                           separators=(",", ":"), sort_keys=True)
    taal_en = "taal-en-" + hashlib.sha256(cat_tekst.encode()).hexdigest()[:8].upper() + ".json"
    open(os.path.join(TMP, "assets", taal_en), "w", encoding="utf-8").write(cat_tekst)
    html = html.replace("@@TAAL_EN@@", "/v2/assets/" + taal_en)
    for k, v in {"@@MAIN@@": "/v2/assets/" + main_js, "@@CSS@@": "/v2/assets/" + main_css, "@@VOORAF@@": "/v2/assets/" + vooraf, "@@FONT@@": "/v2/assets/" + font}.items():
        html = html.replace(k, v)
    html = html.replace('<link rel="modulepreload" href="/v2/assets/' + main_js + '">', '<link rel="modulepreload" href="/v2/assets/' + main_js + '">' + pre)
    assert "@@" not in html
    assets = sorted(x for x in os.listdir(os.path.join(TMP, "assets")) if not x.endswith(".map"))
    h = hashlib.sha256()
    for a in assets:
        h.update(a.encode())
        h.update(open(os.path.join(TMP, "assets", a), "rb").read())
    h.update(html.encode())
    build = {"build": h.hexdigest()[:12], "gebouwd": time.strftime("%Y-%m-%d %H:%M"), "assets": assets, "main": main_js, "css": main_css,
             "klassiek": klassiek, "taal_en": taal_en}
    if os.path.exists(UIT):
        shutil.rmtree(UIT)
    os.makedirs(UIT)
    shutil.copytree(os.path.join(TMP, "assets"), os.path.join(UIT, "assets"))
    open(os.path.join(UIT, "index.html"), "w", encoding="utf-8").write(html)
    json.dump(build, open(os.path.join(UIT, "build.json"), "w"), indent=1)
    shutil.copy(os.path.join(HIER, "src", "fonts", "OFL.txt"), os.path.join(UIT, "assets", "JetBrainsMono-OFL.txt"))
    shutil.rmtree(TMP)
    groot = {a: os.path.getsize(os.path.join(UIT, "assets", a)) for a in assets}
    js = sum(v for k, v in groot.items() if k.endswith(".js"))
    print(f"static/v2: build {build['build']} · {len(assets)} bestanden · JS {js // 1024} kB (main {groot[main_js] // 1024} kB) · "
          f"CSS {groot[main_css] // 1024} kB · fonts {sum(v for k, v in groot.items() if k.endswith('.woff2')) // 1024} kB")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
