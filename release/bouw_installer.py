#!/usr/bin/env python3
"""Bouwt de publieke installer: dist/publiek/aiverslag_install.sh (+ .sha256). Builds the public installer.

Eén script voor een nieuwe server én voor bijwerken (vanaf Inzicht 64.0), met de volledige toepassing als tar.gz erin: de bestanden
onder aiverslag/ die naar de publieke repo gaan (release/publiek.py), plus requirements.txt, het env-voorbeeld en de systemd-units.
Geen oude fase-installers, geen adressen van het eigen netwerk (de lekscan van release/publiek.py loopt mee en stopt bij een treffer).
Reproduceerbaar: dezelfde commit geeft byte voor byte hetzelfde script (tijden = commitdatum of SOURCE_DATE_EPOCH).

    python3 release/bouw_installer.py              uit HEAD (de werkmap moet schoon zijn voor wat erin gaat)
    python3 release/bouw_installer.py --lokaal     uit de werkmap (om te testen; de commit krijgt '+lokaal')
    python3 release/bouw_installer.py --uit DIR    andere uitvoermap (standaard dist/publiek)
"""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile

HIER = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HIER)
sys.path.insert(0, HIER)
import publiek  # noqa: E402

EXTRA = {"requirements.txt": "extra/requirements.txt", "systeem/aiverslag.env.example": "extra/aiverslag.env.example",
         "LICENSE": "extra/LICENSE"}
UNITS = ("aiverslag-web.service", "aiverslag-run.service", "aiverslag-run.timer", "aiverslag-inzicht.service", "aiverslag-inzicht.timer")


def git(*a):
    return subprocess.check_output(["git", "-C", REPO, *a]).decode()


def lees(rel, lokaal):
    if lokaal:
        return open(os.path.join(REPO, rel), "rb").read()
    return subprocess.check_output(["git", "-C", REPO, "show", "HEAD:" + rel])


def versies(lokaal):
    over = lees("aiverslag/kern/over.py", lokaal).decode()
    v = re.search(r'^VERSIE = "([^"]+)"', over, re.M).group(1)
    r = re.search(r'^RELEASE = "([^"]+)"', over, re.M).group(1)
    return v, r


def main(argv):
    lokaal = "--lokaal" in argv
    uit = argv[argv.index("--uit") + 1] if "--uit" in argv else os.path.join(REPO, "dist", "publiek")
    rels = publiek.bestanden(REPO, None if lokaal else "HEAD")
    code = [r for r in rels if r.startswith("aiverslag/") and "/__pycache__/" not in r and not r.endswith(".pyc")]
    treffers = publiek.scan(REPO, rels) if lokaal else []
    if treffers:
        for rel, n, regel in treffers[:20]:
            print(f"  {rel}:{n}: {regel}", file=sys.stderr)
        raise SystemExit(f"lekscan: {len(treffers)} treffer(s) — eerst oplossen (of een regex in .release-allow)")
    versie, release = versies(lokaal)
    commit = git("rev-parse", "--short=12", "HEAD").strip() + ("+lokaal" if lokaal else "")
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH") or git("log", "-1", "--format=%ct", "HEAD").strip())
    stukken = {}
    for r in code:
        stukken["code/" + r[len("aiverslag/"):]] = lees(r, lokaal)
    for r, naar in EXTRA.items():
        stukken[naar] = lees(r, lokaal)
    for u in UNITS:
        stukken["extra/systemd/" + u] = lees("systeem/systemd/" + u, lokaal)
    bestanden = sorted(k[len("code/"):] for k in stukken if k.startswith("code/"))
    manifest = {"naam": "aiverslag", "versie": versie, "release": release, "commit": commit, "gebouwd": epoch, "soort": "vrijgave",
                "bestanden": {r: {"nieuw": hashlib.sha256(stukken["code/" + r]).hexdigest()} for r in bestanden}}
    stukken["manifest.json"] = json.dumps(manifest, indent=1, sort_keys=True).encode()
    stukken["bestanden.txt"] = ("\n".join(bestanden) + "\n").encode()
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=epoch, compresslevel=9) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as t:
        for naam in sorted(stukken):
            data = stukken[naam]
            ti = tarfile.TarInfo(naam)
            ti.size, ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = len(data), epoch, 0, 0, "root", "root"
            ti.mode = 0o755 if naam.endswith(".sh") else 0o644
            t.addfile(ti, io.BytesIO(data))
    tgz = buf.getvalue()
    b64 = base64.encodebytes(tgz).decode()
    sjabloon = open(os.path.join(HIER, "installer.sh"), encoding="utf-8").read()
    script = (sjabloon.replace("@@VERSIE@@", versie).replace("@@RELEASE@@", release).replace("@@COMMIT@@", commit)
              .replace("@@PAKKET@@", f"{len(bestanden)} files, {len(tgz) // 1024} kB, sha256 {hashlib.sha256(tgz).hexdigest()[:16]}…")
              .replace("@@SHA256@@", hashlib.sha256(tgz).hexdigest()).replace("@@PAYLOAD@@", b64.rstrip("\n")))
    assert "@@" not in script.replace("@@VERSIE@@", "")
    os.makedirs(uit, exist_ok=True)
    p = os.path.join(uit, "aiverslag_install.sh")
    open(p, "w", encoding="utf-8").write(script)
    os.chmod(p, 0o755)
    sha = hashlib.sha256(script.encode()).hexdigest()
    open(p + ".sha256", "w").write(f"{sha}  aiverslag_install.sh\n")
    print(f"{p}: AI-verslag {release} (Inzicht {versie}), {len(bestanden)} bestanden, {len(script) // 1024} kB, sha256 {sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
