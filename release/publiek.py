#!/usr/bin/env python3
"""Welke bestanden gaan naar de publieke repo? Which files go to the public repository?

Dezelfde regels als de publicatieworkflow (rsync --exclude-from met de vaste lijst + .publicignore), maar alleen voor de bestanden die
git kent. Gebruikt door release/bouw_installer.py (het pakket van de publieke installer) en door de lekscan in de tests.
Same rules as the publish workflow, for tracked files only.

    python3 release/publiek.py --lijst            de publieke bestanden, één per regel
    python3 release/publiek.py --scan             interne adressen/namen buiten .release-allow (exit 1 bij een treffer)
"""
import fnmatch
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALTIJD = [".git/", ".claude/", "CLAUDE.md", ".env", ".env.*", "*.pem", "*.key", ".github/workflows/", ".github/public-workflows/",
          ".publicignore", ".release-allow", ".release-eigen"]
# zoals blocked_patterns in publish-to-public.yml (de standaard van de herbruikbare workflow)
SCAN = re.compile(r"(^|[^0-9])(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.(?!1\.|0\.)[0-9]{1,3}\.(?![0-9])")
# eigen namen (domein, hostnamen, gebruikersnaam) staan in .release-eigen: dat bestand gaat zelf nooit naar de publieke repo


def _eigen(repo=REPO):
    p = os.path.join(repo, ".release-eigen")
    if not os.path.exists(p):
        return None
    r = [x.strip() for x in open(p, encoding="utf-8") if x.strip() and not x.lstrip().startswith("#")]
    return re.compile("|".join(r)) if r else None


def _patronen(repo=REPO):
    uit = list(ALTIJD)
    p = os.path.join(repo, ".publicignore")
    if os.path.exists(p):
        for r in open(p, encoding="utf-8"):
            r = r.strip()
            if r and not r.startswith("#"):
                uit.append(r)
    return uit


def _past(rel, patroon):
    """rsync-achtig: '/x' = vanaf de wortel, 'x/' = een map (en alles erin), anders op elk niveau (naam of pad)."""
    anker = patroon.startswith("/")
    map_ = patroon.endswith("/")
    p = patroon.strip("/")
    delen = rel.split("/")
    # kandidaten: elk voorvoegsel (mappen) en het volledige pad
    for i in range(1, len(delen) + 1):
        stuk = "/".join(delen[:i])
        is_map = i < len(delen)
        if map_ and not is_map:
            continue
        if anker:
            if fnmatch.fnmatchcase(stuk, p):
                return True
        elif "/" in p:
            # niet verankerd met een schuine streep: past op het einde van het pad
            for j in range(i):
                if fnmatch.fnmatchcase("/".join(delen[j:i]), p):
                    return True
        elif fnmatch.fnmatchcase(delen[i - 1], p):
            return True
    return False


def bestanden(repo=REPO, ref=None):
    """De publieke bestanden (relatief pad), gesorteerd. Met ref: zoals in die commit (git ls-tree), anders de werkmap (git ls-files)."""
    if ref:
        uit = subprocess.check_output(["git", "-C", repo, "ls-tree", "-r", "--name-only", "-z", ref])
    else:
        uit = subprocess.check_output(["git", "-C", repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    pat = _patronen(repo)
    return sorted({r for r in uit.decode().split("\0") if r and not any(_past(r, x) for x in pat)
                   and (ref or os.path.isfile(os.path.join(repo, r)))})


def scan(repo=REPO, rels=None):
    """Treffers [(pad, regelnummer, regel)] van SCAN of .release-eigen die overblijven nadat elke regex uit .release-allow uit
    "pad:regelnummer:regel" is weggeknipt."""
    allow = []
    p = os.path.join(repo, ".release-allow")
    if os.path.exists(p):
        allow = [re.compile(r.rstrip("\n")) for r in open(p, encoding="utf-8") if r.strip()]
    eigen = _eigen(repo)
    treffers = []
    for rel in rels if rels is not None else bestanden(repo):
        try:
            data = open(os.path.join(repo, rel), "rb").read()
        except OSError:
            continue
        if b"\0" in data[:8000]:
            continue                                  # binair (grep -I)
        for n, regel in enumerate(data.decode("utf-8", "replace").split("\n"), 1):
            if SCAN.search(regel) or (eigen and eigen.search(regel)):
                # wat .release-allow toelaat wordt uit de regel geknipt; blijft er nog een treffer over, dan telt die
                # (een echt adres naast een voorbeeld op dezelfde regel glipt zo niet meer door)
                rest = f"{rel}:{n}:{regel}"
                for a in allow:
                    rest = a.sub(" ", rest)
                if SCAN.search(rest) or (eigen and eigen.search(rest)):
                    treffers.append((rel, n, regel.strip()[:160]))
    return treffers


if __name__ == "__main__":
    if "--lijst" in sys.argv:
        print("\n".join(bestanden()))
    elif "--scan" in sys.argv:
        t = scan()
        for rel, n, regel in t[:200]:
            print(f"{rel}:{n}: {regel}")
        print(f"{len(t)} treffer(s)" if t else "schoon", file=sys.stderr)
        sys.exit(1 if t else 0)
    else:
        print(__doc__)
