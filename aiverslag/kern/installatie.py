# kern/installatie.py — hulpstappen voor de installers van ext40 en ext41 (alleen standaardbibliotheek; draait als root vóór en na
# het vervangen van de code, rechtstreeks uit het uitgepakte pakket).
#   python -m kern.installatie controle  <manifest.json> <AIV_DIR> [<vorig-manifest> …]
#                                                                                  lokale wijzigingen (hotfixes) t.o.v. de basis; een
#                                                                                  bestand van een vorige build (standaard .ext40-manifest.json) telt niet als hotfix
#   python -m kern.installatie vereist   <manifest.json> <AIV_DIR>              ext41: staat de ext40-build waarop dit pakket bouwt erop?
#   python -m kern.installatie running   <verslag2.db>                          achtergebleven 'running=1' van vóór ext40 → 0
#   python -m kern.installatie webhosts  <env> <nginx-map> <log-map>             WEB_HOSTS aanvullen met namen uit de access-logs
#   python -m kern.installatie verhuis   <AIV_DIR> <AIV_DATA> <env> <back-up>     gegevens naar AIV_DATA (dienstgebruiker)
#   python -m kern.installatie terugverhuis <back-up>                             omgekeerde verhuis (terugrollen; mag herhaald worden)
#   python -m kern.installatie nginx     <nginx-map> <back-up>                    limit_req op de dure routes (tussen markeringen)
#   python -m kern.installatie nginx-terug <back-up>                              nginx-bestanden terug zoals in de back-up
#   python -m kern.installatie nginx-weg   <nginx-map>                            alleen het ext40-blok en de zones weg (--terug)
#   python -m kern.installatie env-terug   <env>                                  alleen de ext40-blokken weg (--terug)
#   python -m kern.installatie afscherming <systemd-map> <gebruiker> <AIV_DATA> <props-bestand> [<rw-bestand>]
#                                                                                  drop-ins (User=, sandbox) + path-units
#   python -m kern.installatie afscherming-weg <systemd-map>                      drop-ins en path-units van ext40 weg
#   python -m kern.installatie vreemd    <manifest.json> <AIV_DIR>              ext57: haakregels van andere programma's in app.py
#                                                                                  (blijven), eigen oude routemodules (weg), geblokkeerd
#   python -m kern.installatie vreemd-zet <AIV_DIR> <vreemd.json>               ext57: de vreemde haakregels onderaan de nieuwe app.py
#   python -m kern.installatie vreemd-terug <AIV_DIR> <app.py vóór --terug> <app.py van het pakket> [<vreemd.json> …]
#                                                                                  ext57 --terug: de haakregels in app.py afstemmen op
#                                                                                  wat er nu op schijf staat
#   python -m kern.installatie meldwachter <systemd-map> <AIV_DIR> <AIV_DATA> <env> ja|nee
#                                                                                  ext59: aiverslag-meldwachter.service (+ bij 'ja'
#                                                                                  aiverslag-trap.socket; bij 'nee' gaat die weg)
#   python -m kern.installatie meldwachter-weg <systemd-map>                       ext59 --terug: beide units en hun drop-ins weg
#   python -m kern.installatie trapproef [poort]                                  ext59: wie luistert al op UDP 162 (vrij|bezet|eigen)
#   python -m kern.installatie mb-opruimen <werk.db> [<verslag2.db>]              ext59 --terug: de rijen van het meldingsbeleid weg
#                                                                                  (de tabellen en user_version blijven)
#   python -m kern.installatie meldwachter-hart <werk.db>                         ext59: de hartslag van de meldwachter (alleen lezen)
#   python -m kern.installatie meldwachter-uit <werk.db>                          ext59: na het stoppen pas_bron('meldwachter') op 'uit'
#                                                                                  (ook na een crash, SIGKILL of OOM: anders 'oud')
# controle telt app.py ook als gekend zonder de vreemde haakregels (besluiten ext57 §19).
# mb-opruimen, meldwachter-hart en meldwachter-uit draaien als de dienstgebruiker met dit bestand op stdin (python - mb-opruimen …): ze gebruiken alleen de
# standaardbibliotheek en niets uit kern/.
#   python -m kern.installatie schrijfpaden [<systemd-map> <env>]                 BACKUP_KOPIE beschrijfbaar voor de diensten
# Elk commando print één regel JSON; exitcode 0 = gelukt.
import os
import re
import sys
import glob
import gzip
import json
import time
import shutil
import sqlite3
import hashlib
import secrets
import ipaddress
import subprocess

MARK_BEGIN = "# ext40-begin: AI-verslag fase 0 (limit_req op dure routes) — niet met de hand wijzigen"
MARK_EINDE = "# ext40-einde"
ZONES = """# ext40: AI-verslag fase 0 — limit_req-zones voor de dure routes (chat, run, zelftest, onderzoek, CTI, app koppelen)
# Achter de Cloudflare-tunnel komt alles van 127.0.0.1: dan telt het echte adres uit CF-Connecting-IP.
map "$remote_addr|$http_cf_connecting_ip" $aiv_klant {
    "~^127\\.0\\.0\\.1\\|(?<cf>.+)$" $cf;
    default $binary_remote_addr;
}
limit_req_zone $aiv_klant zone=aiv_duur:1m rate=6r/m;
limit_req_zone $aiv_klant zone=aiv_koppel:1m rate=10r/m;
"""
ROUTES = [("= /api/chat", "aiv_duur", 3), ("= /api/run", "aiv_duur", 2), ("= /api/clearall", "aiv_duur", 1), ("= /api/zelftest", "aiv_duur", 3),
          ("^~ /api/investigate/", "aiv_duur", 3), ("= /api/cti/lookup", "aiv_duur", 3), ("= /api/app/pair", "aiv_koppel", 5),
          ("= /app/login", "aiv_koppel", 5)]
DROPIN = "ext40.conf"
EXT40_SLEUTELS = {"AIV_DATA", "DB", "FEED_DIR", "BACKUP_DIR", "CFG_BACKUP_DIR", "PUSH_KEYFILE", "WEB_HOSTS"}
PROPS_STANDAARD = ["NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectSystem=strict", "ProtectHome=yes", "ProtectKernelTunables=yes",
                   "ProtectKernelModules=yes", "ProtectControlGroups=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes"]
ENC = {"encoding": "utf-8", "errors": "surrogateescape"}      # elke byte blijft zoals hij was, ook niet-UTF-8 in nginx/env
SLEUTEL = r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*="
# namen die alleen het eigen netwerk kan oplossen: een aanvaller kan ze niet naar een adres van zijn keuze laten wijzen
LOKALE_TLD = {"lan", "home", "local", "internal", "localdomain", "intranet", "corp", "private", "thuis", "localnet"}
DATABANKEN = ("verslag2.db", "inzicht.db", "intel.db")


def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for stuk in iter(lambda: f.read(1 << 20), b""):
            h.update(stuk)
    return h.hexdigest()


def _uit(x, code=0):
    print(json.dumps(x, ensure_ascii=False))
    return code


def _lees(pad):
    with open(pad, **ENC) as f:
        return f.read()


def _schrijf_atomair(pad, tekst, als=None):
    """Schrijft via een tijdelijk bestand + rename: nooit een half bestand. Het tijdelijke bestand is vanaf het eerste byte alleen
    voor root (0600, O_EXCL) — het env-bestand bevat geheimen. Daarna rechten/eigenaar van `als` of van het origineel."""
    ref = als or (pad if os.path.exists(pad) else None)
    tmp = pad + ".ext40.tmp"
    try:
        os.unlink(tmp)                            # achtergebleven van een onderbroken poging
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", **ENC) as f:
            f.write(tekst)
            f.flush()
            os.fsync(f.fileno())
        if ref and os.path.exists(ref):
            st = os.stat(ref)
            try:
                os.chown(tmp, st.st_uid, st.st_gid)
            except OSError:
                pass
            os.chmod(tmp, st.st_mode & 0o7777)
        os.replace(tmp, pad)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- env-bestand
def env_lezen(pad):
    uit = {}
    try:
        for regel in _lees(pad).split("\n"):
            m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", regel)
            if m:
                w = m.group(2)
                uit[m.group(1)] = w[1:-1] if len(w) >= 2 and w[0] == w[-1] and w[0] in "\"'" else w
    except OSError:
        pass
    return uit


def env_zet(pad, waarden, kop="ext40"):
    """Zet/vervangt sleutels in het env-bestand (bestaande regels met die sleutel worden uitgecommentarieerd, de nieuwe staan onderaan
    in een blok). Ongewijzigde sleutels worden niet opnieuw geschreven. Behoudt rechten en eigenaar."""
    try:
        regels = _lees(pad).split("\n")
    except OSError:
        regels = []
    nu = env_lezen(pad)
    waarden = {k: v for k, v in waarden.items() if nu.get(k) != v}
    if not waarden:
        return
    uit = []
    for r in regels:
        m = re.match(SLEUTEL, r)
        uit.append(f"#{r}  # vervangen door {kop}" if m and m.group(1) in waarden else r)
    while uit and uit[-1] == "":
        uit.pop()
    uit += ["", f"# {kop} ({time.strftime('%d/%m/%Y %H:%M')})"] + [f"{k}={v}" for k, v in waarden.items()] + [""]
    _schrijf_atomair(pad, "\n".join(uit))


def env_terug(env):
    """Voor --terug: de blokken '# ext40 (…)' weg en de regels die ext40 uitcommentarieerde terug; andere wijzigingen die je
    intussen zelf deed (nieuwe sleutels, andere waarden) blijven staan. Een regel die ext40 zelf schreef en bij een latere installatie
    verving (binnen een ext40-blok) komt niet terug."""
    try:
        regels = _lees(env).split("\n")
    except OSError:
        return _uit({"ok": True, "info": "geen env-bestand"})
    uit, in_blok, n = [], False, 0
    for r in regels:
        if re.match(r"^# ext40 \(\d\d/\d\d/\d{4} \d\d:\d\d\)\s*$", r):
            in_blok, n = True, n + 1
            if uit and uit[-1] == "":
                uit.pop()
            continue
        vervangen = re.match(r"^#(.*?)  # vervangen door ext40$", r)
        if in_blok:
            k = re.match(SLEUTEL, r)
            if (k and k.group(1) in EXT40_SLEUTELS) or vervangen:
                continue                          # een sleutel die ext40 zette (of zette en later verving)
            in_blok = False                       # lege regel of iets van jezelf: het blok is voorbij
            if r.strip() == "":
                uit.append(r)
                continue
        uit.append(vervangen.group(1) if vervangen else r)
    if n:
        _schrijf_atomair(env, "\n".join(uit))
    return _uit({"ok": True, "blokken": n})


# ---------------------------------------------------------------- 1. lokale wijzigingen
def controle(manifest, d, *vorige_manifesten):
    """Elk bestand van het pakket: zoals vrijgegeven (de basis), al op deze versie, op een vorige build (die de installer in
    .ext40-manifest.json — of bij ext41 .ext41-manifest.json — noteerde), nieuw — of lokaal gewijzigd (hotfix: dan stopt de installer)."""
    m = json.load(open(manifest))
    vorig, vorige_build = {}, None
    for naam in vorige_manifesten or (".ext40-manifest.json",):
        try:
            vm = json.load(open(os.path.join(d, naam)))
            vorig = {r: h.get("nieuw") for r, h in (vm.get("bestanden") or {}).items()}
            vorige_build = vm.get("gebouwd") if vm.get("versie", "").startswith("41") else vm.get("commit")
            break
        except (OSError, ValueError, AttributeError):
            continue
    # ext57 (besluiten §19.5): app.py telt als gekend zoals hij is, of zonder de haakregels van een ander programma
    k = koppelingen(m, d, _pakket_app(manifest, m))
    gewijzigd, ontbreekt, al_nieuw, basis, nieuw, vorige = [], [], 0, 0, 0, 0
    for rel, h in sorted(m["bestanden"].items()):
        p = os.path.join(d, rel)
        if not os.path.exists(p):
            if h.get("basis") or vorig.get(rel):
                ontbreekt.append(rel)
            else:
                nieuw += 1
            continue
        shas = _app_shas(p, [x["regel"] for x in k["vreemd"]]) if rel == "app.py" else [_sha(p)]
        if h["nieuw"] in shas:
            al_nieuw += 1
        elif h.get("basis") in shas:
            basis += 1
        elif vorig.get(rel) in shas:
            vorige += 1
        else:
            gewijzigd.append(rel)
    # een eigen oude routemodule met een lokale hotfix (bv. ext56.py van 56.0): ook een lokale wijziging (besluiten §19.5)
    gewijzigd += [x["bestand"] for x in k["eigen_gewijzigd"] if x["bestand"] not in gewijzigd]
    return _uit({"ok": not gewijzigd, "gewijzigd": gewijzigd, "ontbreekt": ontbreekt, "al_nieuw": al_nieuw, "basis": basis, "nieuw": nieuw,
                 "vorige": vorige, "vorige_build": vorige_build, "totaal": len(m["bestanden"]),
                 "vreemd": [x["bestand"] for x in k["vreemd"]]}, 0)


# ---------------------------------------------------------------- 1b. koppelingen van andere programma's in app.py (ext57, besluiten §19)
# Een ander programma (ClusterForge) zette zijn eigen ext56.py neer met de regel `import ext56; ext56.routes(app, guard)` onderaan
# app.py. Zo'n koppeling blijft staan: de regel komt letterlijk terug onderaan de nieuwe app.py, de module wordt nooit overschreven.
HAAK = re.compile(r"^import ([A-Za-z_]\w*); \1\.routes\(app, guard\)\s*$")


def _regels(tekst):
    """De regels van een tekst met hun '\\n' (de laatste zonder, als de tekst niet op een regeleinde eindigt)."""
    delen = tekst.split("\n")
    return [x + "\n" for x in delen[:-1]] + ([delen[-1]] if delen[-1] else [])


def haakregels(tekst):
    """De haakregels `import X; X.routes(app, guard)` van een app.py, in hun volgorde: [(regel zonder regeleinde, X)]."""
    uit = []
    for r in _regels(tekst):
        m = HAAK.match(r.rstrip("\n"))
        if m:
            uit.append((r.rstrip("\n"), m.group(1)))
    return uit


def zonder_regels(tekst, regels):
    """De tekst zonder elke regel die (zonder regeleinde) in `regels` staat — ook als ze er meer dan eens staat."""
    weg = set(regels)
    return "".join(r for r in _regels(tekst) if r.rstrip("\n") not in weg)


def _app_shas(p, vreemd):
    """De sha256 van app.py zoals hij is, zonder de vreemde regels, en zonder ze met de lege regels aan het einde samengevoegd (een
    programma dat '\\n<regel>' toevoegde, liet een lege regel achter)."""
    if not vreemd:
        return [_sha(p)]
    tekst = _lees(p)
    zonder = zonder_regels(tekst, vreemd)
    return list(dict.fromkeys(hashlib.sha256(t.encode(**ENC)).hexdigest() for t in (tekst, zonder, zonder.rstrip("\n") + "\n")))


def eigen_shas(d):
    """Per bestand de sha256 van elke eigen vrijgegeven versie: 'nieuw' en 'basis' uit elk manifest .extNN-manifest.json op de server."""
    uit = {}
    for p in sorted(glob.glob(os.path.join(d, ".ext*-manifest.json"))):
        try:
            with open(p, encoding="utf-8") as f:
                bestanden = json.load(f).get("bestanden") or {}
            for rel, h in bestanden.items():
                uit.setdefault(rel, set()).update(v for v in (h.get("nieuw"), h.get("basis")) if isinstance(v, str) and v)
        except (OSError, ValueError, AttributeError):
            continue
    return uit


def _pakket_app(manifest, m):
    """De app.py van het pakket (naast manifest.json in code/), of None als het pakket app.py niet vervangt."""
    if "app.py" not in (m.get("bestanden") or {}):
        return None
    try:
        return _lees(os.path.join(os.path.dirname(os.path.abspath(manifest)), "code", "app.py"))
    except OSError:
        return None


def _eigen_merk(p, x):
    """Draagt X.py het merkteken van een eigen routemodule van aiverslag (`MANIFEST = ".X-manifest.json"`, zoals ext52 … ext56)?"""
    try:
        with open(p, "rb") as f:
            kop = f.read(1 << 20)
    except OSError:
        return False
    return re.search(rb'^MANIFEST = "\.' + re.escape(x.encode()) + rb'-manifest\.json"', kop, re.M) is not None


def _programma(p):
    """Een naam voor de slottekst als de module zichzelf zo noemt (alleen ClusterForge is bekend); anders None."""
    try:
        with open(p, "rb") as f:
            return "ClusterForge" if b"clusterforge" in f.read(1 << 20).lower() else None
    except OSError:
        return None


def koppelingen(m, d, pakket_app):
    """De haakregels in app.py op de server, ingedeeld (besluiten §19.3 en §19.5). Een regel `import X; X.routes(app, guard)` voor een X die
    de app.py van het pakket niet inhaakt, waarvan X.py bestaat en geen bestand van het pakket is:
      vreemd     de sha256 van X.py is geen eigen vrijgegeven versie (manifesten op de server): een ander programma — X.py blijft, de
                 regel komt na het kopiëren letterlijk onderaan de nieuwe app.py;
      eigen_oud  X.py is een eigen vrijgegeven versie (bv. ext56.py van Inzicht 56.0, nu ext56_configuratie.py): de regel verdwijnt met
                 de nieuwe app.py, X.py gaat naar de back-up en weg;
      eigen_gewijzigd  de sha256 is onbekend, maar X.py staat in een eigen manifest op de server en draagt ons merkteken
                 `MANIFEST = ".X-manifest.json"` (een eigen routemodule met een lokale hotfix): telt bij controle als 'Lokaal gewijzigd'
                 (de installatie stopt; met --forceer naar de back-up en weg zoals eigen_oud) — nooit als vreemd terug ingehaakt. Een
                 X.py die een ander programma overschreef, heeft dat merkteken niet en blijft vreemd.
    Los daarvan (vangnet) geblokkeerd: een bestand van het pakket dat op de server bestaat, anders is dan de nieuwe versie, geen basis
    en geen vorige versie heeft (geen manifest op de server kent het) en door een haakregel geladen wordt — dat is van een ander
    programma en wordt nooit overschreven. Zonder app.py in het pakket blijft app.py zoals hij is: dan niets vreemd of eigen_oud."""
    uit = {"vreemd": [], "eigen_oud": [], "eigen_gewijzigd": [], "geblokkeerd": []}
    try:
        server_app = _lees(os.path.join(d, "app.py"))
    except OSError:
        return uit
    bestanden, eigen = m.get("bestanden") or {}, eigen_shas(d)
    pakket = {x for _, x in haakregels(pakket_app)} if pakket_app is not None else set()      # modules die het pakket zelf inhaakt
    gezien = set()
    for regel, x in haakregels(server_app):
        rel, p = x + ".py", os.path.join(d, x + ".py")
        if regel in gezien or not os.path.isfile(p):
            continue
        gezien.add(regel)
        h = bestanden.get(rel)
        if h is not None:
            s = _sha(p)
            if s != h.get("nieuw") and not h.get("basis") and not eigen.get(rel):
                uit["geblokkeerd"].append({"bestand": rel, "regel": regel})
            continue
        if pakket_app is None or x in pakket:
            continue
        s = _sha(p)
        if s in eigen.get(rel, ()):
            uit["eigen_oud"].append({"bestand": rel, "regel": regel, "module": x})
        elif eigen.get(rel) and _eigen_merk(p, x):
            uit["eigen_gewijzigd"].append({"bestand": rel, "regel": regel, "module": x})
        else:
            uit["vreemd"].append({"bestand": rel, "regel": regel, "module": x, "sha": s, "programma": _programma(p)})
    return uit


def vreemd(manifest, d):
    """Voor de installer, vóór de back-up: welke koppelingen van andere programma's blijven, welke eigen oude routemodules weg mogen en
    welke bestanden van het pakket nooit overschreven mogen worden (dan stopt de installatie, ook met --forceer)."""
    m = json.load(open(manifest))
    k = koppelingen(m, d, _pakket_app(manifest, m))
    return _uit(dict(k, ok=not k["geblokkeerd"]))


def vreemd_zet(d, vreemd_json):
    """Na het kopiëren van het pakket: de vreemde haakregels in hun oorspronkelijke volgorde letterlijk onderaan de nieuwe app.py, elk
    één keer en zonder commentaarregel erbij (die zou de volgende controle breken). Staat een regel er al, dan niet nog eens."""
    with open(vreemd_json, encoding="utf-8") as f:
        regels = [x["regel"] for x in json.load(f).get("vreemd") or []]
    p = os.path.join(d, "app.py")
    tekst = _lees(p)
    al = {r.rstrip("\n") for r in _regels(tekst)}
    erbij = [r for r in dict.fromkeys(regels) if r not in al]
    if erbij:
        _schrijf_atomair(p, tekst + ("" if tekst.endswith("\n") or not tekst else "\n") + "".join(r + "\n" for r in erbij))
    return _uit({"ok": True, "gezet": len(erbij), "al": len(set(regels)) - len(erbij)})


def _module_er(d, x):
    """Bestaat de module X in AIV_DIR (X.py of een map X/ met __init__.py)?"""
    return os.path.isfile(os.path.join(d, x + ".py")) or os.path.isfile(os.path.join(d, x, "__init__.py"))


def vreemd_terug(d, app_voor, pakket_app, *vreemd_jsons):
    """--terug van ext57, na het terugzetten van de code: de app.py uit de back-up is die van vóór ext57, maar het andere programma kan
    intussen zijn koppeling weggehaald, hernoemd of toegevoegd hebben. Alleen voor haakregels die de app.py van het pakket niet zelf
    inhaakt (zoals bij koppelingen):
      weg    een haakregel in de teruggezette app.py waarvan de module er niet meer is (anders start de webdienst niet);
      gezet  een haakregel uit de app.py van vóór --terug waarvan de module er nog is en die er nog niet in staat: letterlijk onderaan,
             in haar volgorde, elk één keer (zoals vreemd-zet).
    nog / verdwenen: de koppelingen uit vreemd.json (die de installatie liet staan) die er nu nog staan, met haar regel in app.py, of niet.
    Niets veranderd (het gewone geval): app.py blijft byte voor byte die uit de back-up."""
    p = os.path.join(d, "app.py")
    tekst = _lees(p)
    try:
        voor = _lees(app_voor)
    except OSError:
        voor = ""
    try:
        eigen = {x for _, x in haakregels(_lees(pakket_app))}
    except OSError:
        eigen = set()
    weg = [(r, x) for r, x in haakregels(tekst) if x not in eigen and not _module_er(d, x)]
    nieuw = zonder_regels(tekst, [r for r, _ in weg])
    al = {r.rstrip("\n") for r in _regels(nieuw)}
    erbij = [(r, x) for r, x in dict.fromkeys(haakregels(voor)) if x not in eigen and _module_er(d, x) and r not in al]
    if erbij:
        nieuw += ("" if nieuw.endswith("\n") or not nieuw else "\n") + "".join(r + "\n" for r, _ in erbij)
    if nieuw != tekst:
        _schrijf_atomair(p, nieuw)
    regels = {r.rstrip("\n") for r in _regels(nieuw)}
    nog, verdwenen = [], []
    for vj in vreemd_jsons:
        try:
            with open(vj, encoding="utf-8") as f:
                lijst = json.load(f).get("vreemd") or []
        except (OSError, ValueError, AttributeError):
            continue
        for x in lijst:
            b = x.get("bestand") or ""
            doel = nog if x.get("regel") in regels and _module_er(d, x.get("module") or b[:-3]) else verdwenen
            if b and b not in nog and b not in verdwenen:
                doel.append(b)
    return _uit({"ok": True, "weg": [{"regel": r, "bestand": x + ".py"} for r, x in weg],
                 "gezet": [{"regel": r, "bestand": x + ".py"} for r, x in erbij], "nog": nog, "verdwenen": verdwenen})


def bekend(manifest, d):
    """De publieke installer (release/installer.sh): elk bestand van het pakket vergeleken met ELKE eigen vrijgegeven versie die de server
    kent (alle .ext*-manifest.json, ook .ext-vrijgave-manifest.json van deze installer). gewijzigd = een versie die nooit vrijgegeven werd
    (lokale hotfix: de installer stopt, tenzij --forceer); zonder_geschiedenis = de server kent het bestand uit geen enkel manifest (niet
    blokkerend: oude installaties van vóór de manifesten). app.py telt ook zonder de haakregels van een ander programma."""
    m = json.load(open(manifest))
    gekend = eigen_shas(d)
    k = koppelingen(m, d, _pakket_app(manifest, m))
    gewijzigd, zonder, nieuw, al, ok = [], [], 0, 0, 0
    for rel, h in sorted(m["bestanden"].items()):
        p = os.path.join(d, rel)
        if not os.path.exists(p):
            nieuw += 1
            continue
        shas = _app_shas(p, [x["regel"] for x in k["vreemd"]]) if rel == "app.py" else [_sha(p)]
        if h["nieuw"] in shas:
            al += 1
        elif rel not in gekend:
            zonder.append(rel)
        elif gekend[rel] & set(shas):
            ok += 1
        else:
            gewijzigd.append(rel)
    gewijzigd += [x["bestand"] for x in k["eigen_gewijzigd"] if x["bestand"] not in gewijzigd]
    return _uit({"ok": not gewijzigd, "gewijzigd": gewijzigd, "zonder_geschiedenis": zonder, "nieuw": nieuw, "al_nieuw": al, "vrijgegeven": ok,
                 "totaal": len(m["bestanden"]), "vreemd": [x["bestand"] for x in k["vreemd"]]}, 0)


def vereist(manifest, d):
    """ext41 bouwt op de LAATSTE ext40-build. Het manifest van het pakket noemt die build ("vereist": manifestnaam, versie, gebouwd
    en per bestand de sha256 die ext40 installeerde); .ext40-manifest.json op de server moet dezelfde bestanden beschrijven. Een oudere
    ext40-build (of geen ext40) → eerst de laatste ext40 installeren. Lokale hotfixes in bestanden die ext41 niet raakt, blijven
    gewoon staan: dit vergelijkt de manifesten, niet de bestanden."""
    m = json.load(open(manifest))
    nodig = m.get("vereist") or {}
    if not nodig.get("bestanden"):
        return _uit({"ok": True, "niets": True})
    try:
        vm = json.load(open(os.path.join(d, nodig.get("manifest") or ".ext40-manifest.json")))
        op = {r: h.get("nieuw") for r, h in (vm.get("bestanden") or {}).items()}
    except (OSError, ValueError, AttributeError) as ex:
        return _uit({"ok": False, "geen": True, "fout": f"{type(ex).__name__}: {ex}", "nodig": nodig.get("gebouwd")}, 1)
    anders = sorted(r for r, sha in nodig["bestanden"].items() if op.get(r) != sha)
    return _uit({"ok": not anders, "anders": anders[:40], "aantal": len(anders), "op_server": vm.get("gebouwd"), "nodig": nodig.get("gebouwd")},
                0 if not anders else 1)


# ---------------------------------------------------------------- 2. running van vóór ext40
def running(db):
    if os.path.islink(db):
        return _uit({"ok": True, "info": "symbolische koppeling: overgeslagen"})
    if not os.path.exists(db):
        return _uit({"ok": True, "info": "geen verslag2.db"})
    c = sqlite3.connect(db, timeout=30)
    try:
        r = c.execute("SELECT v FROM meta WHERE k='running'").fetchone()
        if r and str(r[0]).strip() == "1":
            c.execute("UPDATE meta SET v='0' WHERE k='running'")
            c.commit()
            return _uit({"ok": True, "hersteld": True})
        return _uit({"ok": True, "hersteld": False, "waarde": r[0] if r else None})
    except sqlite3.Error as ex:
        return _uit({"ok": False, "fout": str(ex)}, 1)
    finally:
        c.close()


# ---------------------------------------------------------------- 3. WEB_HOSTS uit de access-logs
def _logregels(logmap, max_n=200000):
    n = 0
    for p in sorted(glob.glob(os.path.join(logmap, "access.log*")) + glob.glob(os.path.join(logmap, "*aiverslag*.log*")))[:8]:
        try:
            f = gzip.open(p, "rt", errors="replace") if p.endswith(".gz") else open(p, errors="replace")
            with f:
                for regel in f:
                    yield regel
                    n += 1
                    if n >= max_n:
                        return
        except OSError:
            continue


def _lokale_naam(h):
    if "." not in h or h.endswith(".home.arpa"):
        return True
    return h.rsplit(".", 1)[1] in LOKALE_TLD


def webhosts(env, nginx, logmap):
    """Hostnamen waarmee het verslag echt bezocht wordt (uit de Referer in de access-logs), die nog niet toegelaten zijn.
    Automatisch toegelaten worden ALLEEN lokale namen (zonder punt, .lan, .home, .home.arpa …) die naar een eigen, niet-loopback adres
    van deze server wijzen: een Referer kan iedereen sturen, en een publiek domein kan een aanvaller laten wijzen waar hij wil
    (DNS-rebinding). Al de rest wordt alleen voorgesteld."""
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    os.environ["AIV_NGINX"] = nginx
    for k, v in env_lezen(env).items():
        os.environ.setdefault(k, v)
    try:
        from kern import web as kweb
        toegelaten = kweb.toegelaten_hosts(vers=True)
    except Exception as ex:                    # zonder FastAPI (bv. kapotte venv): geen aanvulling, de hostcontrole doet zelf genoeg
        return _uit({"ok": True, "info": f"overgeslagen: {type(ex).__name__}"})
    if toegelaten is None:
        return _uit({"ok": True, "info": "WEB_HOSTS=* (geen hostcontrole)"})
    namen = {}
    for regel in _logregels(logmap):
        for m in re.finditer(r'"https?://([A-Za-z0-9.-]+)(?::\d+)?/[^"]*"', regel):
            h = m.group(1).lower().rstrip(".")
            if not re.search(r"[a-z]", h):         # IP-adressen zijn altijd toegelaten
                continue
            namen[h] = namen.get(h, 0) + 1
    kandidaten = sorted(h for h, n in namen.items() if n >= 3 and not kweb.host_ok(h))
    eigen = _eigen_adressen()
    nieuw, voorstel = [], []
    for h in kandidaten:
        (nieuw if _lokale_naam(h) and _wijst_naar(h, eigen) else voorstel).append(h)
    if nieuw:
        bestaand = [x.strip() for x in (env_lezen(env).get("WEB_HOSTS") or "").split(",") if x.strip()]
        env_zet(env, {"WEB_HOSTS": ",".join(dict.fromkeys(bestaand + nieuw))})
    return _uit({"ok": True, "toegevoegd": nieuw, "voorstel": voorstel, "gezien": sorted(namen)[:20]})


def _geen_loopback(adressen):
    uit = set()
    for a in adressen:
        try:
            if not ipaddress.ip_address(a.split("%")[0]).is_loopback:
                uit.add(a)
        except ValueError:
            continue
    return uit


def _eigen_adressen():
    import socket
    uit = set()
    try:
        uit |= {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None)}
    except OSError:
        pass
    try:
        r = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5)
        uit |= set(r.stdout.split())
    except (OSError, subprocess.SubprocessError):
        pass
    return _geen_loopback(uit)


def _wijst_naar(naam, eigen):
    import socket
    try:
        return bool(_geen_loopback({a[4][0] for a in socket.getaddrinfo(naam, None)}) & eigen)
    except OSError:
        return False


# ---------------------------------------------------------------- 4. gegevens naar AIV_DATA (en terug)
def _checkpoint(db):
    """WAL leegmaken in het hoofdbestand én nagaan dat niemand anders de databank nog open heeft: sqlite ruimt -wal en -shm zelf op
    wanneer de laatste verbinding sluit — blijven ze staan, dan heeft een ander proces haar nog open (en zou het na het verplaatsen
    een nieuwe, lege databank op de oude plek maken). True = veilig om te verplaatsen."""
    if os.path.islink(db):
        return False
    try:
        c = sqlite3.connect(db, timeout=60)
        try:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            c.close()
    except sqlite3.Error:
        return False
    return not os.path.lexists(db + "-wal") and not os.path.lexists(db + "-shm")


class Log:
    """verhuis.json die na ELKE stap op schijf staat: een onderbroken verhuis (of terugverhuis) kan altijd verder of terug."""

    def __init__(self, pad, data=None, **kop):
        self.pad = pad
        self.data = data if data is not None else {"log": [], **kop}
        if data is None:
            self.bewaar()

    @classmethod
    def laad(cls, pad):
        return cls(pad, data=json.load(open(pad)))

    def bewaar(self):
        _schrijf_atomair(self.pad, json.dumps(self.data, ensure_ascii=False))

    def voeg(self, *stap):
        self.data["log"].append(list(stap))
        self.bewaar()
        return len(self.data["log"]) - 1

    def zet(self, i, soort=None, terug=None):
        stap = self.data["log"][i]
        if soort:
            stap[0] = soort
        if terug is not None:
            del stap[3:]
            stap.append(terug)
        self.bewaar()


def _opzij(pad, ts):
    """Een bestaand bestand/map op `pad` opzij zetten (nooit wissen): pad.voor-ext40-<ts>."""
    doel = f"{pad}.voor-ext40-{ts}"
    n = 1
    while os.path.lexists(doel):
        doel = f"{pad}.voor-ext40-{ts}-{n}"
        n += 1
    os.rename(pad, doel)
    return doel


def _zelfde_fs(a, b):
    try:
        return os.stat(os.path.dirname(a)).st_dev == os.stat(os.path.dirname(b)).st_dev
    except OSError:
        return False


def _wis(p):
    if os.path.isdir(p) and not os.path.islink(p):
        shutil.rmtree(p)
    elif os.path.lexists(p):
        os.unlink(p)


def _kopieer(van, naar):
    if os.path.isdir(van) and not os.path.islink(van):
        shutil.copytree(van, naar, symlinks=True)
    else:
        shutil.copy2(van, naar, follow_symlinks=False)


def _beweeg(van, naar, merk=None):
    """van → naar (naar bestaat niet). Op hetzelfde bestandssysteem een rename (atomair). Anders: kopie naar naar.ext40-kopie, rename
    op zijn plaats, pas dan het origineel weg; merk('kopie') en merk('gekopieerd') noteren de toestand in de log, zodat een
    onderbreking nooit een half origineel én een volledige kopie oplevert waarvan de verkeerde gekozen wordt."""
    if _zelfde_fs(van, naar):
        os.rename(van, naar)
        return
    tmp = naar + ".ext40-kopie"
    if os.path.lexists(tmp):
        _wis(tmp)
    if merk:
        merk("kopie")
    _kopieer(van, tmp)
    os.rename(tmp, naar)
    if merk:
        merk("gekopieerd")
    _wis(van)


def _verplaats(van, naar, log, ts, doel_wint=False):
    """van → naar. Staat er op `naar` al iets (een lege databank die een programma net aanmaakte, een halve vorige poging), dan
    gaat dat eerst opzij — het echte bestand verhuist altijd, en env wijst nooit naar iets dat niet verhuisde.
    doel_wint: de gegevens wonen al in AIV_DATA (herinstallatie); wat er op de OUDE plek opdook (een handmatige run zonder
    /etc/aiverslag.env maakte er een nieuwe databank) gaat dan opzij in plaats van de echte gegevens te verdringen."""
    if not os.path.lexists(van):
        return False
    os.makedirs(os.path.dirname(naar), exist_ok=True)
    if os.path.lexists(naar):
        if doel_wint:
            log.voeg("opzij", van, _opzij(van, ts))
            return False
        log.voeg("opzij", naar, _opzij(naar, ts))
    i = log.voeg("bezig", van, naar)             # staat al in de log vóór de verplaatsing zelf
    _beweeg(van, naar, lambda t: log.zet(i, soort=t))
    log.zet(i, soort="verplaatst")
    return True


def _verplaats_db(van, naar, log, ts, doel_wint=False):
    """Een sqlite-databank met haar -wal/-shm als één geheel: er belandt nooit een -wal van een ándere databank naast de echte
    (sqlite zou die bij het openen afspelen = beschadiging)."""
    if not os.path.lexists(van):
        return
    if doel_wint and os.path.lexists(naar):
        for staart in ("", "-wal", "-shm"):
            if os.path.lexists(van + staart):
                log.voeg("opzij", van + staart, _opzij(van + staart, ts))
        return
    for staart in ("", "-wal", "-shm"):          # wat er op de doelplek stond (ook een losse -wal/-shm) gaat eerst opzij
        if os.path.lexists(naar + staart):
            log.voeg("opzij", naar + staart, _opzij(naar + staart, ts))
    for staart in ("", "-wal", "-shm"):
        _verplaats(van + staart, naar + staart, log, ts)


def verhuis(d, data, env, bk):
    d, data = os.path.abspath(d), os.path.abspath(data)
    e = env_lezen(env)
    ts = time.strftime("%Y%m%d%H%M%S")
    zet, extra_rw, fouten = {}, [], []
    os.makedirs(data, exist_ok=True)
    doel_wint = bool(e.get("AIV_DATA")) and os.path.abspath(e["AIV_DATA"]) == data      # al eerder verhuisd (herinstallatie)
    log = Log(os.path.join(bk, "verhuis.json"), data=None, d=d, doel=data, env_oud={}, doel_wint=doel_wint)

    def standaard(sleutel, naam):
        """(van, naar) als de waarde leeg is of naar de standaardplek in de code wijst, anders None (eigen plek: blijft staan)."""
        w = e.get(sleutel)
        oud = os.path.join(d, naam)
        if not w or os.path.abspath(w) == oud:
            return oud, os.path.join(data, naam)
        if not os.path.abspath(w).startswith(data + os.sep):
            extra_rw.append(os.path.dirname(os.path.abspath(w)) if sleutel in ("DB", "PUSH_KEYFILE") else os.path.abspath(w))
        return None
    x = standaard("DB", "verslag2.db")
    dbs = ([x] if x else []) + [(os.path.join(d, "inzicht.db"), os.path.join(data, "inzicht.db")),
                                (os.path.join(d, "intel.db"), os.path.join(data, "intel.db"))]
    if doel_wint and not x and os.path.abspath(e.get("DB") or "") == os.path.join(data, "verslag2.db"):
        dbs.append((os.path.join(d, "verslag2.db"), os.path.join(data, "verslag2.db")))     # een zwerver op de oude plek: opzij
    for van, naar in dbs:
        if os.path.islink(van) or os.path.islink(naar):
            fouten.append(f"{van if os.path.islink(van) else naar} is een symbolische koppeling")
            continue
        if os.path.exists(van) and not _checkpoint(van):
            fouten.append(f"{van}: nog in gebruik door een ander proces (of geen sqlite-databank) — niet verplaatst")
            continue
        _verplaats_db(van, naar, log, ts, doel_wint)
    if x:
        zet["DB"] = x[1]
    for sleutel, naam in (("FEED_DIR", "feeds"), ("CFG_BACKUP_DIR", "config_backups"), ("PUSH_KEYFILE", "vapid_private.pem")):
        x = standaard(sleutel, naam)
        if x:
            _verplaats(x[0], x[1], log, ts, doel_wint)
            zet[sleutel] = x[1]
    _verplaats(os.path.join(d, "inzicht.d"), os.path.join(data, "inzicht.d"), log, ts, doel_wint)
    x = standaard("BACKUP_DIR", "backups")
    if x:
        # de nieuwe nachtelijke back-ups komen bij de gegevens; de OUDE blijven in /opt/aiverslag/backups (van root): ze bevatten de
        # TLS-sleutels en de dienstgebruiker mag ze niet kunnen lezen
        os.makedirs(x[1], exist_ok=True)
        zet["BACKUP_DIR"] = x[1]
    for k in ("BACKUP_KOPIE",):
        if e.get(k):
            extra_rw.append(os.path.abspath(e[k]))
    zet["AIV_DATA"] = data
    for p in (os.path.join(data, n) for n in ("inzicht.d", "feeds", "config_backups")):
        os.makedirs(p, exist_ok=True)
    # controle: niets wat op een databank lijkt mag op de oude plek achterblijven
    for van, _ in dbs:
        for staart in ("", "-wal", "-shm"):
            if os.path.lexists(van + staart):
                fouten.append(f"{van + staart} staat er nog na het verhuizen")
    if fouten:
        return _uit({"ok": False, "fout": "; ".join(dict.fromkeys(fouten))}, 1)
    log.data["env_oud"] = {k: e.get(k) for k in zet}
    log.data["zet"] = zet
    log.bewaar()
    env_zet(env, zet)
    oude_bk = sorted(glob.glob(os.path.join(d, "backups", "aiverslag-*.tar.gz*")))
    return _uit({"ok": True, "verplaatst": sum(1 for s in log.data["log"] if s[0] == "verplaatst"),
                 "opzij": [s[2] for s in log.data["log"] if s[0] == "opzij"], "zet": zet, "extra_rw": sorted(set(extra_rw)),
                 "oude_backups": len(oude_bk) if zet.get("BACKUP_DIR") else 0})


def _eigenaar_root(pad):
    """Alles onder pad weer van root (lchown: volgt geen symbolische koppelingen)."""
    try:
        os.lchown(pad, 0, 0)
    except OSError:
        pass
    if os.path.isdir(pad) and not os.path.islink(pad):
        for root, dirs, files in os.walk(pad):
            for n in dirs + files:
                try:
                    os.lchown(os.path.join(root, n), 0, 0)
                except OSError:
                    pass


def _ontsmet(boom, verdacht):
    """Symbolische koppelingen, hardlinks en speciale bestanden (fifo, socket) in een map die de dienstgebruiker beheerde, gaan opzij
    vóór die map terug naar root gaat: anders schrijft een dienst die weer als root draait (Inzicht 39) via zo'n koppeling in een
    willekeurig bestand van het systeem."""
    import stat
    weg = []
    if not os.path.isdir(boom) or os.path.islink(boom):
        return weg
    for root, dirs, files in os.walk(boom):
        for n in list(dirs) + files:
            p = os.path.join(root, n)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink == 1):
                continue
            doel = os.path.join(verdacht, os.path.relpath(p, os.path.dirname(boom)))
            os.makedirs(os.path.dirname(doel), exist_ok=True)
            shutil.move(p, doel)
            weg.append(p)
            if n in dirs:
                dirs.remove(n)
    return weg


def _verdacht_bestand(p):
    """Een los bestand of databank die terug moet: een koppeling, hardlink of iets anders dan een gewoon bestand is verdacht."""
    import stat
    try:
        st = os.lstat(p)
    except OSError:
        return False
    return not (stat.S_ISREG(st.st_mode) and st.st_nlink == 1)


def terugverhuis(bk):
    """Draait verhuis.json terug (nieuwste stap eerst) en mag herhaald worden: een stap die al terug is, wordt overgeslagen, een
    onderbroken stap wordt afgemaakt. Databanken gaan als geheel terug: eerst gecheckpoint (en nagegaan dat niemand ze nog open
    heeft), wat er op de oude plek opdook gaat opzij MET zijn -wal/-shm, dan de databank. Symbolische koppelingen, hardlinks en
    speciale bestanden die de dienstgebruiker in de mappen zette, gaan naar <back-up>/verdacht/."""
    p = os.path.join(bk, "verhuis.json")
    if not os.path.exists(p):
        return _uit({"ok": True, "info": "niets verhuisd"})
    log = Log.laad(p)
    ts = time.strftime("%Y%m%d%H%M%S")
    verdacht_map = os.path.join(bk, "verdacht")
    terug, fout, opzij, verdacht = 0, [], [], []
    stappen = log.data.get("log") or []
    db_paden = {s[1] for s in stappen if s[0] != "opzij" and s[1].endswith(".db")}
    sidecar = {b + x for b in db_paden for x in ("-wal", "-shm")}

    def klaar(i, n=1):
        nonlocal terug
        log.zet(i, terug="terug")
        terug += n

    for i in reversed(range(len(stappen))):
        stap = stappen[i]
        soort, van, naar = stap[0], stap[1], stap[2]
        toestand = stap[3] if len(stap) > 3 else ""
        if soort == "opzij" or toestand == "terug" or van in sidecar:
            continue                              # opzij gezet blijft opzij (niets gewist); -wal/-shm gaan mee met hun databank
        try:
            # een onderbroken terugzetting afmaken: staat de kopie al volledig op de oude plek (rename is atomair), dan alleen nog
            # de bron weg; anders de halve kopie weg en opnieuw
            if toestand in ("terug-kopie", "terug-gekopieerd"):
                if os.path.lexists(van + ".ext40-kopie"):
                    _wis(van + ".ext40-kopie")
                if os.path.lexists(van):
                    if os.path.lexists(naar):
                        _wis(naar)
                    _eigenaar_root(van)
                    klaar(i)
                    continue
            # een onderbroken verhuis (heen) tussen twee bestandssystemen: het origineel staat nog volledig op de oude plek
            if soort == "kopie" and os.path.lexists(van):
                for x in (naar + ".ext40-kopie", naar):
                    if os.path.lexists(x):
                        _wis(x)
                klaar(i, 0)
                continue
            if soort == "bezig" and not os.path.lexists(naar):
                klaar(i, 0)                       # de rename gebeurde niet: niets te doen
                continue
            if soort == "gekopieerd" and os.path.lexists(van) and os.path.lexists(naar):
                _wis(van)                         # het (half) gewiste origineel; de kopie in AIV_DATA is volledig
            if not os.path.lexists(naar):
                if os.path.lexists(van):          # al terug (een vorige terugzetting, van vóór deze toestand in de log stond)
                    klaar(i, 0)
                    continue
                fout.append(f"{naar} ontbreekt")
                continue
            if van in db_paden:
                if _verdacht_bestand(naar) or not _checkpoint(naar):
                    fout.append(f"{naar}: nog in gebruik door een proces, of geen gewone sqlite-databank — niet teruggezet")
                    continue
                for staart in ("", "-wal", "-shm"):
                    if os.path.lexists(van + staart):
                        opzij.append(_opzij(van + staart, ts))
                os.makedirs(os.path.dirname(van), exist_ok=True)
                _beweeg(naar, van, lambda t: log.zet(i, terug="terug-" + t))
                for staart in ("-wal", "-shm"):   # na een geslaagde checkpoint al weg; anders horen ze bij deze databank
                    if os.path.lexists(naar + staart) and not _verdacht_bestand(naar + staart):
                        _beweeg(naar + staart, van + staart)
                for staart in ("", "-wal", "-shm"):
                    if os.path.lexists(van + staart):
                        _eigenaar_root(van + staart)
            else:
                if os.path.islink(naar) or (not os.path.isdir(naar) and _verdacht_bestand(naar)):
                    fout.append(f"{naar} is een symbolische koppeling of hardlink — niet teruggezet (kijk na wie die maakte)")
                    continue
                if os.path.lexists(van):
                    opzij.append(_opzij(van, ts))
                verdacht += _ontsmet(naar, verdacht_map)
                os.makedirs(os.path.dirname(van), exist_ok=True)
                _beweeg(naar, van, lambda t: log.zet(i, terug="terug-" + t))
                _eigenaar_root(van)
            klaar(i)
        except OSError as ex:
            fout.append(f"{naar}: {ex}")
    # controle: geen databank (of -wal/-shm) meer in AIV_DATA die terug had gemoeten
    for s in stappen:
        if s[0] != "opzij" and s[1] in db_paden and len(s) > 3 and s[3] == "terug" and os.path.lexists(s[1]):
            for staart in ("", "-wal", "-shm"):
                if os.path.lexists(s[2] + staart):
                    fout.append(f"{s[2] + staart} staat er nog na het terugzetten (schrijft er een proces in?)")
    return _uit({"ok": not fout, "terug": terug, "opzij": opzij, "verdacht": verdacht, "fout": fout}, 0 if not fout else 1)


# ---------------------------------------------------------------- 5. nginx: limit_req
def _blok_einde(tekst, i):
    """Index net na de '}' die hoort bij de '{' op of na positie i (commentaar en aanhalingstekens tellen niet)."""
    diep, j, n = 0, tekst.index("{", i), len(tekst)
    while j < n:
        ch = tekst[j]
        if ch == "#":
            j = tekst.find("\n", j)
            if j < 0:
                return n
            continue
        if ch in "\"'":
            k = tekst.find(ch, j + 1)
            j = n if k < 0 else k + 1
            continue
        if ch == "{":
            diep += 1
        elif ch == "}":
            diep -= 1
            if diep == 0:
                return j + 1
        j += 1
    return n


def _zonder_ext40(tekst):
    """Exact de tekst van vóór nginx_tekst(): het blok tussen de markeringen plus de lege regel erna."""
    return re.sub(r"[ \t]*" + re.escape(MARK_BEGIN) + r".*?" + re.escape(MARK_EINDE) + r"[^\n]*\n\n?", "", tekst, flags=re.S)


def nginx_tekst(tekst):
    """De tekst met de ext40-locations vóór 'location / {' in elke server die naar :8088 doorstuurt. Geeft (tekst, aantal servers)."""
    tekst = _zonder_ext40(tekst)
    uit, pos, n = [], 0, 0
    for m in re.finditer(r"(?m)^[ \t]*server\s*\{", tekst):
        if m.start() < pos:
            continue
        einde = _blok_einde(tekst, m.start())
        server = tekst[m.start():einde]
        lm = re.search(r"(?m)^([ \t]*)location\s+/\s*\{", server)
        if not lm or not re.search(r"proxy_pass\s+http://(127\.0\.0\.1|localhost):8088\b", server):
            continue
        l_einde = _blok_einde(server, lm.start())
        body = server[server.index("{", lm.start()) + 1:l_einde - 1]
        if not re.search(r"proxy_pass\s+http://(127\.0\.0\.1|localhost):8088\b", body):
            continue
        inspring = lm.group(1)
        regels = [r.strip() for r in body.strip().split("\n")]
        blokken = [f"{inspring}{MARK_BEGIN}"]
        for loc, zone, burst in ROUTES:
            blokken.append(f"{inspring}location {loc} {{")
            blokken.append(f"{inspring}    limit_req zone={zone} burst={burst} nodelay;")
            blokken.append(f"{inspring}    limit_req_status 429;")
            blokken += [f"{inspring}    {r}" if r else "" for r in regels]
            blokken.append(f"{inspring}}}")
        blokken.append(f"{inspring}{MARK_EINDE}")
        nieuw_server = server[:lm.start()] + "\n".join(blokken) + "\n\n" + server[lm.start():]
        uit.append(tekst[pos:m.start()])
        uit.append(nieuw_server)
        pos = einde
        n += 1
    uit.append(tekst[pos:])
    return "".join(uit), n


def _nginx_bestanden(nginx):
    paden = []
    for p in sorted(glob.glob(os.path.join(nginx, "sites-enabled", "*")) + glob.glob(os.path.join(nginx, "conf.d", "*.conf"))):
        echt = os.path.realpath(p)
        if os.path.isfile(echt) and echt not in paden and not echt.endswith("aiverslag-limiet.conf"):
            try:
                if re.search(r"127\.0\.0\.1:8088|localhost:8088", _lees(echt)):
                    paden.append(echt)
            except OSError:
                pass
    return paden


def nginx(nmap, bk):
    """Eerst de back-uplijst en het zones-bestand, dan elk bestand atomair: een onderbreking laat nooit een config achter die
    naar een onbestaande zone verwijst, en nginx_terug weet altijd wat er terug moet."""
    doel = os.path.join(bk, "nginx")
    os.makedirs(doel, exist_ok=True)
    zones = os.path.join(nmap, "conf.d", "aiverslag-limiet.conf")
    bestanden = _nginx_bestanden(nmap)
    lijst = {"__zones__": zones if not os.path.exists(zones) else None, "__zones_pad__": zones}
    if os.path.exists(zones):
        shutil.copy2(zones, os.path.join(doel, "zones.conf"))
    for echt in bestanden:
        kopie = os.path.join(doel, hashlib.sha1(echt.encode()).hexdigest()[:12])
        shutil.copy2(echt, kopie)
        lijst[echt] = kopie
    _schrijf_atomair(os.path.join(doel, "lijst.json"), json.dumps(lijst))
    os.makedirs(os.path.dirname(zones), exist_ok=True)
    _schrijf_atomair(zones, ZONES, als=bestanden[0] if bestanden else None)
    gedaan = []
    for echt in bestanden:
        tekst = _lees(echt)
        nieuw, n = nginx_tekst(tekst)
        if n and nieuw != tekst:
            _schrijf_atomair(echt, nieuw)
            gedaan.append({"bestand": echt, "servers": n})
    return _uit({"ok": True, "gewijzigd": gedaan, "zones": zones})


def nginx_terug(bk):
    """Exact terug naar de kopieën in de back-up (bij een mislukte installatie: er veranderde intussen niets anders)."""
    doel = os.path.join(bk, "nginx")
    p = os.path.join(doel, "lijst.json")
    if not os.path.exists(p):
        return _uit({"ok": True, "info": "nginx niet aangepast"})
    lijst = json.load(open(p))
    for echt, kopie in lijst.items():
        if not echt.startswith("__") and os.path.exists(kopie):
            _schrijf_atomair(echt, _lees(kopie), als=kopie)
    zones = lijst.get("__zones__")
    if zones and os.path.exists(zones):
        os.remove(zones)
    elif os.path.exists(os.path.join(doel, "zones.conf")) and lijst.get("__zones_pad__"):
        shutil.copy2(os.path.join(doel, "zones.conf"), lijst["__zones_pad__"])
    for echt in list(lijst) + [lijst.get("__zones_pad__") or ""]:
        if echt and not echt.startswith("__"):
            try:
                os.unlink(echt + ".ext40.tmp")    # achtergebleven van een onderbroken schrijfactie
            except OSError:
                pass
    return _uit({"ok": True, "terug": len([k for k in lijst if not k.startswith("__")])})


def nginx_weg(nmap):
    """Voor --terug (later): alleen het ext40-blok en het zones-bestand weg; wat je intussen zelf in nginx veranderde, blijft."""
    weg = []
    for echt in _nginx_bestanden(nmap):
        tekst = _lees(echt)
        if MARK_BEGIN in tekst:
            _schrijf_atomair(echt, _zonder_ext40(tekst))
            weg.append(echt)
    zones = os.path.join(nmap, "conf.d", "aiverslag-limiet.conf")
    if os.path.exists(zones):
        os.remove(zones)
    return _uit({"ok": True, "weg": weg})


# ---------------------------------------------------------------- 6. systemd: dienstgebruiker en afscherming
def _systemd_pad(p):
    return f'"{p}"' if re.search(r"\s", p) else p


def afscherming(sysd, gebruiker, data, props_bestand, rw_bestand=None):
    props = [r.strip() for r in open(props_bestand).read().split("\n") if r.strip()] if props_bestand and os.path.exists(props_bestand) else []
    extra_rw = [r for r in open(rw_bestand, **ENC).read().split("\n") if r.strip()] if rw_bestand and os.path.exists(rw_bestand) else []
    groepen = [g for g in ("video", "render") if _groep_bestaat(g)]
    syslog = env_lezen(os.environ.get("AIV_ENV") or "/etc/aiverslag.env").get("SYSLOG_DIR") or "/var/log/remote"
    if os.path.isdir(syslog) and _groep_bestaat("adm"):
        groepen.append("adm")                  # ext14 leest het remote syslog (gewoonlijk 0640 root:adm)
    # '-': ontbreekt het pad (NAS niet aangekoppeld), dan start de dienst toch
    rw = " ".join(dict.fromkeys([_systemd_pad(data)] + [_systemd_pad("-" + x) for x in extra_rw if x]))
    gemaakt = []
    for unit in ("aiverslag-web.service", "aiverslag-run.service", "aiverslag-inzicht.service"):
        d = os.path.join(sysd, unit + ".d")
        os.makedirs(d, exist_ok=True)
        regels = ["# ext40: LabSentry draait als eigen gebruiker zonder schrijfrecht op de code (/opt/aiverslag); gegevens in " + data,
                  "[Service]", f"User={gebruiker}", f"Group={gebruiker}"]
        if groepen:
            regels.append("SupplementaryGroups=" + " ".join(groepen))
        regels += [f"Environment=HOME={data}", "UMask=0027"] + props
        if any(p.startswith("ProtectSystem=") for p in props):
            regels.append(f"ReadWritePaths={rw}")
        if unit == "aiverslag-inzicht.service":
            regels.append("TimeoutStartSec=1500")
        if unit in ("aiverslag-run.service", "aiverslag-inzicht.service"):
            naam = "run" if unit == "aiverslag-run.service" else "inzicht"
            regels.append(f"ExecStartPre=-/bin/rm -f {os.path.join(data, 'inzicht.d', naam + '-nu')}")
        _schrijf_atomair(os.path.join(d, DROPIN), "\n".join(regels) + "\n")
        os.chmod(os.path.join(d, DROPIN), 0o644)
        gemaakt.append(os.path.join(d, DROPIN))
    for naam in ("run", "inzicht"):
        p = os.path.join(sysd, f"aiverslag-{naam}-nu.path")
        _schrijf_atomair(p, f"# ext40: de webdienst (gebruiker {gebruiker}) start aiverslag-{naam}.service met een vlagbestand, zonder root of polkit\n"
                            f"[Unit]\nDescription=LabSentry: aiverslag-{naam}.service starten op vraag van de webdienst\n\n"
                            f"[Path]\nPathExists={os.path.join(data, 'inzicht.d', naam + '-nu')}\nUnit=aiverslag-{naam}.service\n\n"
                            f"[Install]\nWantedBy=multi-user.target\n")
        os.chmod(p, 0o644)
        gemaakt.append(p)
    return _uit({"ok": True, "gemaakt": gemaakt, "props": props, "groepen": groepen})


def alleen_timeout(sysd):
    """Zonder dienstgebruiker (--als-root): alleen TimeoutStartSec=1500 voor de 10-minutentaak."""
    d = os.path.join(sysd, "aiverslag-inzicht.service.d")
    os.makedirs(d, exist_ok=True)
    _schrijf_atomair(os.path.join(d, DROPIN), "# ext40: harde grens 25 min; de taak stopt zelf zacht na INZ_DEADLINE_S (600 s)\n"
                                             "[Service]\nTimeoutStartSec=1500\n")
    os.chmod(os.path.join(d, DROPIN), 0o644)
    return _uit({"ok": True})


def afscherming_weg(sysd):
    weg = []
    for unit in ("aiverslag-web.service", "aiverslag-run.service", "aiverslag-inzicht.service"):
        p = os.path.join(sysd, unit + ".d", DROPIN)
        if os.path.exists(p):
            os.remove(p)
            weg.append(p)
            try:
                os.rmdir(os.path.dirname(p))
            except OSError:
                pass
    for naam in ("run", "inzicht"):
        p = os.path.join(sysd, f"aiverslag-{naam}-nu.path")
        if os.path.exists(p):
            os.remove(p)
            weg.append(p)
    return _uit({"ok": True, "weg": weg})


WERKER_UNITS = ("aiverslag-werker.service", "aiverslag-werker.timer", "aiverslag-werker-nu.path")


def werker(sysd, d="/opt/aiverslag", data=None, envf="/etc/aiverslag.env"):
    """ext44 (V5): de werkerunits — aiverslag-werker.service (oneshot: takenwachtrij), .timer (elke 5 min) en -nu.path (vlag van de
    webdienst). De afscherming (gebruiker, ProtectSystem, ReadWritePaths …) is letterlijk die van aiverslag-inzicht.service.d/ext40.conf;
    zonder die drop-in (installatie als root, --als-root bij ext40) draait de werker zoals de 10-minutentaak dan draait."""
    data = data or d
    afsch, bron = [], os.path.join(sysd, "aiverslag-inzicht.service.d", DROPIN)
    if os.path.exists(bron):
        for r in open(bron, **ENC).read().splitlines():
            r = r.strip()
            if not r or r.startswith("#") or r.startswith("[") or r.startswith(("TimeoutStartSec=", "ExecStartPre=")):
                continue
            afsch.append(r)
    vlag = os.path.join(data, "inzicht.d", "werker-nu")
    py = os.path.join(d, "venv", "bin", "python")
    service = ("# ext44 (V5): de werker van LabSentry — takenwachtrij: export, AI-analist, packet capture, bronnen, inspectie, onderhoud.\n"
               f"# Oneshot, gestart door aiverslag-werker.timer (elke 5 min), de vlag {vlag} (webdienst) of de installer. Afscherming = die van\n"
               "# aiverslag-inzicht.service (ext40.conf). De werker stopt zelf binnen V5_WERKER_DEADLINE_S en zet onderbroken taken terug.\n"
               "[Unit]\nDescription=LabSentry: werker (export, AI-analist, packet capture, inspecteur)\nAfter=network-online.target\n"
               "Wants=network-online.target\n\n[Service]\nType=oneshot\n"
               f"WorkingDirectory={_systemd_pad(d)}\nEnvironmentFile=-{envf}\nExecStartPre=-/bin/rm -f {vlag}\n"
               f"ExecStart={py} -m kern.werker\nNice=5\nTimeoutStartSec=1800\nKillMode=mixed\nTimeoutStopSec=60\nMemoryMax=2G\n"
               + "".join(r + "\n" for r in afsch))
    timer = ("# ext44 (V5): de werker elke 5 minuten (gepland werk, wachtrij, onderhoud 1×/dag)\n[Unit]\n"
             "Description=LabSentry: werker elke 5 minuten\n\n[Timer]\nOnCalendar=*:02/5\nAccuracySec=30s\nRandomizedDelaySec=20s\n"
             "Persistent=false\n\n[Install]\nWantedBy=timers.target\n")
    pad = (f"# ext44 (V5): de webdienst start de werker met een vlagbestand, zonder root of polkit\n[Unit]\n"
           f"Description=LabSentry: werker starten op vraag van de webdienst\n\n[Path]\nPathExists={vlag}\nUnit=aiverslag-werker.service\n\n"
           f"[Install]\nWantedBy=multi-user.target\n")
    gemaakt = []
    for naam, inhoud in zip(WERKER_UNITS, (service, timer, pad)):
        p = os.path.join(sysd, naam)
        _schrijf_atomair(p, inhoud)
        os.chmod(p, 0o644)
        gemaakt.append(p)
    try:
        os.makedirs(os.path.dirname(vlag), exist_ok=True)
    except OSError:
        pass
    return _uit({"ok": True, "gemaakt": gemaakt, "afscherming": len(afsch), "van": bron if afsch else None})


def werker_weg(sysd):
    weg = []
    for naam in WERKER_UNITS:
        p = os.path.join(sysd, naam)
        if os.path.exists(p):
            os.remove(p)
            weg.append(p)
        d = p + ".d"
        if os.path.isdir(d):
            import shutil
            shutil.rmtree(d, ignore_errors=True)
            weg.append(d)
    return _uit({"ok": True, "weg": weg})


# ---------------------------------------------------------------- 7. ext59: de meldwachter (besluiten 36, 41–44, 47)
# Stopvolgorde: eerst de socket, dan de dienst (anders start de socket de dienst meteen opnieuw). Elke installer na ext59 stopt beide
# vóór de code en start ze pas na de rooktest; --terug haalt ze weg. De unittekst komt uit kern/passief/eenheid.py (puur).
MELDWACHTER_UNITS = ("aiverslag-trap.socket", "aiverslag-meldwachter.service")
TRAPPOORT = 162
# de rijen die ext59 in werk.db bewaart (--terug: weg; de tabellen zelf blijven, additief zoals bij ext57) en zijn sleutels in meta
MB_TABELLEN = ("mb_verzending", "mb_code", "mb_melding", "mb_beleid", "mb_schema", "pas_treffer", "pas_trap", "pas_regel", "pas_bron")
MB_META = ("mb_zaad", "mb_tik_ok", "mb_onderhoud", "mb_samenvat_gedaan", "mb_kanaal_stand", "trap_engine", "trap_boots")


def _eenheid():
    """kern/passief/eenheid.py rechtstreeks uit het bestand naast dit: niet via kern/passief/__init__.py (dat laadt werk.db en de
    instellingen, en het pakket van de installer bevat alleen wat veranderde)."""
    import importlib.util
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "passief", "eenheid.py")
    spec = importlib.util.spec_from_file_location("_aiv_passief_eenheid", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _dienstgebruiker(sysd):
    """User= uit de drop-in van de 10-minutentaak (ext40.conf), zoals de werker; leeg = installatie als root (--als-root bij ext40)."""
    p = os.path.join(sysd, "aiverslag-inzicht.service.d", DROPIN)
    try:
        for r in open(p, **ENC).read().splitlines():
            if r.strip().startswith("User="):
                return r.strip()[len("User="):].strip()
    except OSError:
        pass
    return ""


def _extra_rw(sysd, data):
    """De eigen schrijfbare paden uit ReadWritePaths van ext40.conf (DB of PUSH_KEYFILE buiten AIV_DATA, BACKUP_KOPIE …), zonder de
    gegevensmap zelf en zonder '-': de meldwachter krijgt dezelfde als de werker (die neemt de regel letterlijk over). Een pad dat
    eenheid._rw_pad weigert (niet absoluut, aanhalingsteken, '..', te lang), slaat hij over: systemd negeert zo'n pad ook, en de
    meldwachter mag er niet op vastlopen."""
    import shlex
    rw_pad = _eenheid()._rw_pad
    p = os.path.join(sysd, "aiverslag-inzicht.service.d", DROPIN)
    uit = []
    try:
        for r in open(p, **ENC).read().splitlines():
            r = r.strip()
            if r.startswith("ReadWritePaths="):
                for x in shlex.split(r[len("ReadWritePaths="):]):
                    x = x[1:] if x.startswith("-") else x
                    try:
                        x = rw_pad(x)
                    except ValueError:
                        continue
                    if os.path.normpath(x) != os.path.normpath(data) and x not in uit:
                        uit.append(x)
    except (OSError, ValueError):
        pass
    return uit


def meldwachter(sysd, d="/opt/aiverslag", data=None, envf="/etc/aiverslag.env", trap="nee"):
    """ext59: aiverslag-meldwachter.service (Type=simple, Restart=always, eigen afscherming: geen video/render, CapabilityBoundingSet= leeg;
    SupplementaryGroups=adm alleen als SYSLOG_DIR bestaat) en, bij trap='ja', aiverslag-trap.socket (UDP 162, Sockets= in de dienst).
    Bij 'nee' gaat een oude socketunit weg (de installer zet hem eerst uit). Schrijft alleen; starten doet de installer na de rooktest."""
    if trap not in ("ja", "nee"):
        raise ValueError("trap: ja of nee")
    e = _eenheid()
    data = data or d
    syslog = env_lezen(envf).get("SYSLOG_DIR") or "/var/log/remote"
    groepen = ["adm"] if os.path.isdir(syslog) and _groep_bestaat("adm") else []
    gebruiker = _dienstgebruiker(sysd)
    paden = {"d": d, "envf": envf, "data": data, "gebruiker": gebruiker, "extra_rw": _extra_rw(sysd, data)}
    teksten = {e.DIENST: e.unit_tekst(paden, groepen, trap == "ja")}
    if trap == "ja":
        teksten[e.SOCKET] = e.socket_tekst(TRAPPOORT)
    gemaakt, weg = [], []
    for naam in MELDWACHTER_UNITS:
        p = os.path.join(sysd, naam)
        if naam in teksten:
            _schrijf_atomair(p, teksten[naam])
            os.chmod(p, 0o644)
            gemaakt.append(p)
        elif os.path.exists(p):
            os.remove(p)
            weg.append(p)
    return _uit({"ok": True, "gemaakt": gemaakt, "weg": weg, "socket": trap == "ja", "poort": TRAPPOORT if trap == "ja" else None,
                 "gebruiker": gebruiker or None, "groepen": groepen})


def meldwachter_weg(sysd):
    """ext59 --terug: beide units en hun drop-ins weg (de installer heeft ze eerst gestopt en uitgezet, de socket eerst)."""
    weg = []
    for naam in MELDWACHTER_UNITS:
        p = os.path.join(sysd, naam)
        if os.path.exists(p):
            os.remove(p)
            weg.append(p)
        if os.path.isdir(p + ".d"):
            shutil.rmtree(p + ".d", ignore_errors=True)
            weg.append(p + ".d")
    return _uit({"ok": True, "weg": weg})


def trapproef(poort=TRAPPOORT):
    """Wie luistert al op UDP <poort>? (eenheid.trapproef: ss en systemctl, in te spuiten met AIV_SS en AIV_SYSTEMCTL)."""
    return _uit(dict(_eenheid().trapproef(int(poort)), ok=True))


def _tabellen(c):
    return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _onderhoud_terug(c, nu):
    """Monitors die een schema van ext59 nu in onderhoud houdt, terug naar hun vorige stand (besluit 21): alleen waar onderhoud_tot nog
    het einde van dat venster is en de reden nog 'Schema: <naam>' (wie het intussen met de hand aanpaste, blijft zoals hij het zette).
    Zoals de tik van de meldkern: per teruggezette monitor een mon_gebeurtenis 'onderhoud opgeheven (schema uit)' en per schema een
    regel in het beslislog (alleen de standaardbibliotheek: dit draait ook als script op stdin)."""
    r = c.execute("SELECT v FROM meta WHERE k='mb_onderhoud'").fetchone()
    try:
        meta = json.loads(r[0]) if r and r[0] else {}
    except ValueError:
        return 0
    t = _tabellen(c)
    n = 0
    for k, e in (meta.items() if isinstance(meta, dict) else ()):
        tot = int((e or {}).get("tot") or 0)
        if tot <= nu:
            continue
        sid = str(k).split("@")[0]
        reden = f"Schema: {e.get('naam')}"[:200]
        terug = 0
        for mid, vorig in ((e.get("monitors") or {}).items()):
            vorig = list(vorig or []) + [None, None]
            m = c.execute("UPDATE mon_monitor SET onderhoud_tot=?, onderhoud_reden=? WHERE id=? AND onderhoud_tot=? AND onderhoud_reden=?",
                          (vorig[0], vorig[1], mid, tot, reden)).rowcount
            if m and "mon_gebeurtenis" in t:
                c.execute("INSERT OR IGNORE INTO mon_gebeurtenis(id, ts, monitor, soort, ernst, tekst, data) VALUES(?,?,?,?,?,?,?)",
                          (f"{mid}:onderhoud:{nu}:{secrets.token_hex(3)}", nu, mid, "onderhoud", "info", "onderhoud opgeheven (schema uit)",
                           json.dumps({"schema": sid})))
            terug += m
        if terug and "beslislog" in t:
            c.execute("INSERT INTO beslislog(ts, soort, sleutel, actie, ip, ua, reden, data) VALUES(?,?,?,?,?,?,?,?)",
                      (nu, "meldbeleid", "schema:" + sid, "onderhoud opgeheven", None, None, "ext59 teruggedraaid (--terug)",
                       json.dumps({"monitors": terug})))
        n += terug
    return n


def mb_opruimen(werk, vdb=None, nu=None):
    """ext59 --terug (besluit 43, zoals aanm_opruimen van ext57): in werk.db de rijen van het meldingsbeleid en de passieve monitors weg
    (mb_*, pas_*, mb_code), de sleutels van ext59 in meta weg, wachtende taken 'meldbeleid' weg, en monitors die een schema in onderhoud
    hield terug (besluit 21). In verslag2.db wordt push_log alarm=2 weer 0 (de oude code toonde ze anders als alarm). De tabellen en
    user_version blijven (additief; een nieuwe installatie zaait opnieuw). Eén transactie per databank; ontbreekt iets, dan telt het 0."""
    nu = int(nu or time.time())
    uit = {"ok": True, "rijen": 0, "meta": 0, "taken": 0, "monitors": 0, "push": 0}
    if werk and os.path.exists(werk):
        c = sqlite3.connect(werk, timeout=30)
        try:
            t = _tabellen(c)
            with c:
                if "meta" in t and "mon_monitor" in t:
                    uit["monitors"] = _onderhoud_terug(c, nu)
                for naam in MB_TABELLEN:
                    if naam in t:
                        uit["rijen"] += c.execute(f"DELETE FROM {naam}").rowcount
                if "meta" in t:
                    uit["meta"] = c.execute(f"DELETE FROM meta WHERE k IN ({','.join('?' * len(MB_META))})", MB_META).rowcount
                if "taak" in t:
                    uit["taken"] = c.execute("DELETE FROM taak WHERE soort=? AND status IN (?, ?)", ("meldbeleid", "wacht", "bezig")).rowcount
        except sqlite3.Error as ex:
            return _uit({"ok": False, "fout": f"werk.db: {type(ex).__name__}: {ex}"}, 1)
        finally:
            c.close()
    if vdb and os.path.exists(vdb):
        c = sqlite3.connect(vdb, timeout=30)
        try:
            if "push_log" in _tabellen(c) and "alarm" in {r[1] for r in c.execute("PRAGMA table_info(push_log)")}:
                with c:
                    uit["push"] = c.execute("UPDATE push_log SET alarm=0 WHERE alarm=2").rowcount
        except sqlite3.Error as ex:
            return _uit({"ok": False, "fout": f"verslag2.db: {type(ex).__name__}: {ex}"}, 1)
        finally:
            c.close()
    return _uit(uit)


def meldwachter_hart(werk):
    """De hartslag van de meldwachter uit pas_bron (alleen lezen): {hart: epoch | None, status, versie}."""
    uit = {"ok": True, "hart": None, "status": None, "versie": None}
    if not os.path.exists(werk):
        return _uit(uit)
    try:
        c = sqlite3.connect(f"file:{werk}?mode=ro", uri=True, timeout=10)
        try:
            r = c.execute("SELECT ts, status, data FROM pas_bron WHERE id='meldwachter'").fetchone()
        finally:
            c.close()
    except sqlite3.Error:
        return _uit(uit)
    if r:
        try:
            data = json.loads(r[2]) if r[2] else {}
        except ValueError:
            data = {}
        uit.update(hart=(data or {}).get("hart") or r[0], status=r[1], versie=(data or {}).get("versie"))
    return _uit(uit)


def meldwachter_uit(werk):
    """Na het stoppen van de meldwachter (mw_stoppen): pas_bron('meldwachter').status = 'uit'. Alleen een nette SIGTERM schrijft dat zelf;
    na een SIGKILL, OOM of een startlus die systemd op 'failed' zette, bleef 'ok' met een oude hartslag staan en gaf het overzicht 'oud'
    (de rooktest --v14 faalde dan en de herinstallatie draaide terug). De hartslag zelf blijft. Ontbreekt werk.db of pas_bron (eerste
    installatie van ext59): niets te doen."""
    uit = {"ok": True, "gezet": 0}
    if not werk or not os.path.exists(werk):
        return _uit(uit)
    try:
        c = sqlite3.connect(werk, timeout=30)
        try:
            if "pas_bron" in _tabellen(c):
                with c:
                    uit["gezet"] = c.execute("UPDATE pas_bron SET status='uit' WHERE id='meldwachter' AND status IS NOT 'uit'").rowcount
        finally:
            c.close()
    except sqlite3.Error as ex:
        return _uit({"ok": False, "fout": f"werk.db: {type(ex).__name__}: {ex}"}, 1)
    return _uit(uit)


# ---------------------------------------------------------------- 8. ext64: zelf bijwerken en de verhuis van de oude standaardwaarden
UPDATE_UNITS = ("aiverslag-update.path", "aiverslag-update.service")


def update(sysd, d="/opt/aiverslag", data=None):
    """ext64: aiverslag-update.path (kijkt naar AIV_DATA/update/aanvraag.json, die de webdienst schrijft) en aiverslag-update.service
    (root, oneshot: zelfupdate.sh). De webdienst krijgt zo nooit rootrechten. De map update/ is van de dienstgebruiker (die schrijft)."""
    data = data or d
    um = os.path.join(data, "update")
    path = ("# ext64: zelf bijwerken — start aiverslag-update.service zodra de webinterface een aanvraag schrijft\n[Unit]\n"
            "Description=LabSentry: update-aanvraag van de webinterface\n\n[Path]\n"
            f"PathExists={_systemd_pad(os.path.join(um, 'aanvraag.json'))}\nUnit=aiverslag-update.service\n\n[Install]\nWantedBy=multi-user.target\n")
    service = ("# ext64: zelf bijwerken (root): installer van de GitHub-vrijgave downloaden, sha256 controleren en uitvoeren\n[Unit]\n"
               "Description=LabSentry: zelf bijwerken naar een nieuwe vrijgave\nAfter=network-online.target\nWants=network-online.target\n\n"
               f"[Service]\nType=oneshot\nEnvironment=AIV_DIR={_systemd_pad(d)} AIV_DATA={_systemd_pad(data)}\n"
               f"ExecStart=/bin/bash {_systemd_pad(os.path.join(d, 'zelfupdate.sh'))}\nTimeoutStartSec=10800\n")
    gemaakt = []
    for naam, inhoud in zip(UPDATE_UNITS, (path, service)):
        p = os.path.join(sysd, naam)
        _schrijf_atomair(p, inhoud)
        os.chmod(p, 0o644)
        gemaakt.append(p)
    fout = ""
    try:
        os.makedirs(um, exist_ok=True)
        # 1.8.4 (AV-01): nooit op naam chown/chmod in een map van de dienstgebruiker (een symlink zou root een andere map laten
        # overdragen): via een descriptor die een link weigert
        fd = os.open(um, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            g = _dienstgebruiker(sysd)
            if g and os.geteuid() == 0:
                import pwd
                pw = pwd.getpwnam(g)
                os.fchown(fd, pw.pw_uid, pw.pw_gid)
            os.fchmod(fd, 0o750)
        finally:
            os.close(fd)
    except (OSError, KeyError) as ex:
        fout = f"{um}: {type(ex).__name__} (geen gewone map? niets gewijzigd)"
    return _uit({"ok": True, "gemaakt": gemaakt, "map": um} | ({"waarschuwing": fout} if fout else {}))


def update_weg(sysd):
    weg = []
    for naam in UPDATE_UNITS:
        p = os.path.join(sysd, naam)
        if os.path.exists(p):
            os.remove(p)
            weg.append(p)
    return _uit({"ok": True, "weg": weg})


WEB_KOPPEN = "aiverslag-proxy.conf"


def web_koppen(sysd):
    """1.8.4 (AV-02, AV-15): uvicorn herschrijft het adres van de bezoeker niet meer uit X-Forwarded-For (kern/web.py leest X-Real-IP
    van de eigen nginx en de keten van de aangegeven proxy's zelf) en stuurt geen 'server: uvicorn' meer. Als drop-in, zodat ook
    bestaande installaties het krijgen zonder hun ExecStart te herschrijven (uvicorn leest UVICORN_* uit de omgeving)."""
    d = os.path.join(sysd, "aiverslag-web.service.d")
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, WEB_KOPPEN)
    _schrijf_atomair(p, "# LabSentry 1.8.4: geen X-Forwarded-For-herschrijving door uvicorn, geen server-kop\n[Service]\n"
                        "Environment=UVICORN_PROXY_HEADERS=false UVICORN_SERVER_HEADER=false\n")
    os.chmod(p, 0o644)
    return _uit({"ok": True, "gemaakt": [p]})


TLS_UNITS = ("aiverslag-tls-backup.service", "aiverslag-tls-backup.timer")


def tls_backup(sysd, d="/opt/aiverslag", data=None, env="/etc/aiverslag.env"):
    """1.1.x: de TLS-sleutels (ca.key, server.key) apart bewaard door root (tls_backup.sh, dagelijks): de nachtelijke back-up draait als
    de dienstgebruiker en mag ze niet lezen."""
    data = data or d
    service = ("# LabSentry: de TLS-sleutels (root) apart bewaren; de gewone back-up draait als de dienstgebruiker\n[Unit]\n"
               "Description=LabSentry: kopie van de TLS-sleutels (root)\n\n"
               f"[Service]\nType=oneshot\nEnvironment=AIV_DIR={_systemd_pad(d)} AIV_DATA={_systemd_pad(data)} AIV_ENV={_systemd_pad(env)}\n"
               f"ExecStart=/bin/bash {_systemd_pad(os.path.join(d, 'tls_backup.sh'))}\nTimeoutStartSec=300\n")
    # 1.8.4 (AV-01): alleen schrijven in zijn eigen mappen; de datamap van de dienst is voor dit script alleen-lezen. Alleen als deze
    # host ProtectSystem=strict ondersteunt (de installer zette het dan ook in de drop-in van de webdienst)
    try:
        web = open(os.path.join(sysd, "aiverslag-web.service.d", DROPIN), **ENC).read()
    except OSError:
        web = ""
    # de statusmap van root moet bestaan vóór de unit start: met ProtectSystem=strict is /var alleen-lezen en slaat systemd een
    # ontbrekend ReadWritePaths-pad ('-') stil over (1.8.4 faalde zo); zelfupdate.sh gebruikt dezelfde map
    if os.geteuid() == 0:
        try:
            os.makedirs("/var/log/aiverslag", mode=0o755, exist_ok=True)
        except OSError:
            pass
    if "ProtectSystem=strict" in web:
        service += ("ProtectSystem=strict\nPrivateTmp=yes\n"
                    f"ReadWritePaths=-{os.path.join(d, 'backups')} -/var/log/aiverslag -/etc/ssl/aiverslag\n")
    timer = ("[Unit]\nDescription=LabSentry: dagelijks de TLS-sleutels bewaren\n\n[Timer]\nOnCalendar=*-*-* 02:40\nPersistent=true\n"
             "RandomizedDelaySec=600\n\n[Install]\nWantedBy=timers.target\n")
    gemaakt = []
    for naam, inhoud in zip(TLS_UNITS, (service, timer)):
        p = os.path.join(sysd, naam)
        _schrijf_atomair(p, inhoud)
        os.chmod(p, 0o644)
        gemaakt.append(p)
    return _uit({"ok": True, "gemaakt": gemaakt})


def tls_backup_weg(sysd):
    weg = []
    for naam in TLS_UNITS:
        p = os.path.join(sysd, naam)
        if os.path.exists(p):
            os.remove(p)
            weg.append(p)
    return _uit({"ok": True, "weg": weg})


# vroeger stonden er eigen standaardwaarden in de code (ext64 haalt ze weg): wie ze niet in /etc/aiverslag.env had, gebruikte ze
# zonder het te weten. De installer leest ze uit de OUDE code op de server (niets daarvan staat in het pakket) en zet ze in het
# env-bestand, alleen als de sleutel daar nog niet staat: het gedrag op die server blijft precies hetzelfde.
_OUDE_STANDAARD = (
    ("WEB_PROXY_IPS", os.path.join("kern", "web.py"), r'_in_netten\(bron_ip\(r\), "WEB_PROXY_IPS", "([^"]+)"\)'),
    ("DOMEINEN", "ext30.py", r'E\("DOMEINEN", "([^"]+)"\)'),
    ("V3_BEHEERDERS", os.path.join("v3", "oordeel.py"), r'beheerders = \{"([a-z0-9_.-]+)", "root", "aiverslag"\}'),
    ("WAN_IP", "ext8.py", r'E\("WAN_IP", "([0-9.,: ]+)"\)'),
    ("NETWORK_NOTES", "investigate.py", r'NOTES = \(((?:\s*"[^"\n]*"\s*)+)\)'),
)


def oude_standaard(d):
    """{sleutel: waarde} uit de geïnstalleerde (oude) code in d; leeg als de code al zonder eigen standaard is."""
    import re as _re
    uit = {}
    for k, rel, pat in _OUDE_STANDAARD:
        try:
            tekst = open(os.path.join(d, rel), **ENC).read()
        except OSError:
            continue
        m = _re.search(pat, tekst)
        if not m:
            continue
        v = m.group(1)
        if k == "NETWORK_NOTES":
            v = "".join(_re.findall(r'"([^"\n]*)"', v))
            if "NETWORK_NOTES" in v:              # de nieuwe, algemene tekst: niets te bewaren
                continue
        if v and '"' not in v and "\n" not in v:
            uit[k] = v
    return uit


def env_ext64(envf, d):
    """ext64: de oude standaardwaarden van deze server in /etc/aiverslag.env zetten (alleen ontbrekende sleutels). Geeft wat gezet werd
    (namen, nooit waarden in de uitvoer: NETWORK_NOTES kan veel zeggen over het netwerk)."""
    oud = oude_standaard(d)
    huidig = env_lezen(envf) if os.path.exists(envf) else {}
    nieuw = {k: v for k, v in oud.items() if k not in huidig}
    if nieuw:
        regels = "".join(f'{k}="{v}"\n' if (" " in v or "'" in v) else f"{k}={v}\n" for k, v in nieuw.items())
        tekst = (open(envf, **ENC).read() if os.path.exists(envf) else "")
        if tekst and not tekst.endswith("\n"):
            tekst += "\n"
        tekst += "# ext64: vroeger de standaard in de code; nu hier, zodat er niets verandert\n" + regels
        st = os.stat(envf) if os.path.exists(envf) else None
        _schrijf_atomair(envf, tekst)
        if st:
            try:
                os.chmod(envf, st.st_mode & 0o7777)
                os.chown(envf, st.st_uid, st.st_gid)
            except OSError:
                pass
    return _uit({"ok": True, "gezet": sorted(nieuw), "al": sorted(k for k in oud if k in huidig)})


def _groep_bestaat(g):
    try:
        import grp
        grp.getgrnam(g)
        return True
    except (KeyError, ImportError):
        return False


SCHRIJF_CONF = "aiverslag-schrijfpaden.conf"


_SYSTEEMMAP = {"", "etc", "usr", "boot", "root", "bin", "sbin", "lib", "lib32", "lib64", "libx32", "proc", "sys", "dev"}
_NIET_HEEL = {"home", "opt", "run", "tmp", "var"}                    # een map erin mag wel, de hele map niet


def kopie_geweigerd(kopie):
    """Waarom de diensten BACKUP_KOPIE niet beschrijfbaar krijgen, of '' als het mag. Een map direct onder / (/backup, /mnt) mag."""
    try:
        p = os.path.normpath(_eenheid()._rw_pad(kopie))
    except ValueError:
        return f"BACKUP_KOPIE={kopie}: geen absoluut pad"
    delen = p.lstrip("/").split("/")
    if delen[0] in _SYSTEEMMAP or (len(delen) == 1 and delen[0] in _NIET_HEEL):
        return f"BACKUP_KOPIE={kopie}: een map van het systeem, kies een andere map"
    return ""


def schrijfpaden(sysd="/etc/systemd/system", env="/etc/aiverslag.env"):
    """De map van BACKUP_KOPIE beschrijfbaar in de sandbox van de webdienst (Nu maken) en de analyse (nachtelijke back-up). Een eigen
    drop-in: hij volgt bij elke update de instellingen. Zonder kopiemap of zonder ProtectSystem is hij niet nodig en gaat hij weg."""
    kopie = env_lezen(env).get("BACKUP_KOPIE") or ""
    if kopie:
        nee = kopie_geweigerd(kopie)
        if nee:
            return _uit({"ok": True, "overgeslagen": nee[:200]})
        kopie = os.path.normpath(_eenheid()._rw_pad(kopie))
    uit = []
    for unit in ("aiverslag-web.service", "aiverslag-run.service"):
        d = os.path.join(sysd, unit + ".d")
        p = os.path.join(d, SCHRIJF_CONF)
        try:
            streng = "ProtectSystem=" in open(os.path.join(d, DROPIN), **ENC).read()
        except OSError:
            streng = False
        if kopie and streng:
            # '-': is de NAS niet aangekoppeld, dan start de dienst toch
            _schrijf_atomair(p, f"# LabSentry: BACKUP_KOPIE uit {env}\n[Service]\nReadWritePaths={_systemd_pad('-' + kopie)}\n")
            os.chmod(p, 0o644)
            uit.append(p)
        elif os.path.exists(p):
            os.remove(p)
    if sysd == "/etc/systemd/system" and os.geteuid() == 0 and shutil.which("systemctl"):
        subprocess.run(["systemctl", "daemon-reload"], check=False, timeout=60)
    return _uit({"ok": True, "gemaakt": uit})


def main(argv=None):
    a = list(sys.argv[1:] if argv is None else argv)
    if not a:
        print(__doc__ or "", file=sys.stderr)
        return 2
    cmd, rest = a[0], a[1:]
    try:
        f = {"controle": controle, "vereist": vereist, "running": running, "webhosts": webhosts, "verhuis": verhuis, "terugverhuis": terugverhuis,
             "nginx": nginx, "nginx-terug": nginx_terug, "nginx-weg": nginx_weg, "env-terug": env_terug, "afscherming": afscherming,
             "afscherming-weg": afscherming_weg, "alleen-timeout": alleen_timeout, "werker": werker, "werker-weg": werker_weg,
             "vreemd": vreemd, "vreemd-zet": vreemd_zet, "vreemd-terug": vreemd_terug, "meldwachter": meldwachter,
             "meldwachter-weg": meldwachter_weg, "trapproef": trapproef, "mb-opruimen": mb_opruimen, "meldwachter-hart": meldwachter_hart,
             "meldwachter-uit": meldwachter_uit, "update": update, "update-weg": update_weg,
             "env-ext64": env_ext64, "bekend": bekend, "tls-backup": tls_backup, "tls-backup-weg": tls_backup_weg,
             "web-koppen": web_koppen, "schrijfpaden": schrijfpaden}[cmd]
    except KeyError:
        return _uit({"ok": False, "fout": f"onbekend commando {cmd}"}, 2)
    try:
        return f(*rest)
    except Exception as ex:
        return _uit({"ok": False, "fout": f"{type(ex).__name__}: {ex}"}, 1)


if __name__ == "__main__":
    sys.exit(main())
