# kern/over.py — ext64 ℹ️ Over & updates: welke versie draait er, is er een nieuwere vrijgave, en zelf bijwerken zonder ClusterForge.
#  - info(): versie (Inzicht + publieke semver), licentie, broncode-link, Buy Me a Coffee-link, beheerwijze (zelf of ClusterForge),
#    laatste updatecontrole en de stand van een lopende update. Geen telemetrie: aiverslag stuurt nooit gebruiksgegevens.
#  - controleer(): vraagt de laatste vrijgave op bij GitHub (AIV_UPDATE_REPO). Alleen als jij op de knop drukt, of dagelijks met
#    AIV_UPDATE_AUTO=1. Het enige wat GitHub ziet, is een gewone API-aanvraag (geen ID, geen gegevens over je netwerk).
#  - vraag_update(): schrijft een aanvraag in AIV_DATA/update/aanvraag.json. De systemd-unit aiverslag-update.path ziet die en start
#    aiverslag-update.service (root), die tools/zelfupdate.sh draait: de installer van de vrijgave downloaden, de sha256 controleren
#    en `bash aiverslag_install.sh` uitvoeren (die maakt zelf een back-up en zet bij een fout alles terug). De webdienst zelf krijgt
#    zo nooit rootrechten.
#  - Beheerd door ClusterForge (AIV_BEHEERD_DOOR=clusterforge of het bestand /etc/aiverslag.clusterforge): zelf bijwerken is dan
#    geblokkeerd, want ClusterForge zou de versie bij de volgende ronde terugzetten. Het antwoord geeft de stappen in ClusterForge.
import json
import os
import re
import time
import urllib.request, urllib.error

from kern import E, OPSLAG

VERSIE = "67.0"
RELEASE = "1.10.0"                    # publieke semver (CHANGELOG.md); Inzicht-nummers (64.0) blijven de interne fasen
LICENTIE = "AGPL-3.0-or-later"
REPO_STANDAARD = "jbogaert-labs/labsentry"
BMC_STANDAARD = "https://buymeacoffee.com/jbogaertlabs"     # AIV_BMC_URL overschrijft
SPONSOR_URL = "https://github.com/sponsors/Jonasz1996"      # 💖 GitHub Sponsors (vast)
STATUSMAP = os.environ.get("AIV_STATUS_DIR") or "/var/log/aiverslag"   # 1.8.4: map van root; de webdienst leest alleen
LIVELOG = os.path.join(STATUSMAP, "zelfupdate.log")   # zelfupdate.sh schrijft hier live mee (root:<dienstgroep> 640)
CF_MERKTEKEN = "/etc/aiverslag.clusterforge"
_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")


def _map():
    p = os.path.join(OPSLAG, "update")
    os.makedirs(p, exist_ok=True)
    return p


def _lees(naam):
    try:
        with open(os.path.join(_map(), naam), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def update_status():
    """1.8.4 (AV-01): de stand van de zelfupdate staat in een map van root (zelfupdate.sh schrijft niets meer in update/). Een oude
    update/status.json (van vóór 1.8.4) telt alleen als er nog geen nieuwe is."""
    try:
        with open(os.path.join(STATUSMAP, "zelfupdate-status.json"), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return _lees("status.json")


def _schrijf(naam, data):
    p = os.path.join(_map(), naam)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, p)


def repo():
    r = (E("AIV_UPDATE_REPO") or REPO_STANDAARD).strip().strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", r):
        raise ValueError("AIV_UPDATE_REPO: verwacht eigenaar/naam, bv. jbogaert-labs/labsentry")
    return r


def _veilig_repo():
    try:
        return repo()
    except ValueError:
        return "?"


def bmc_url():
    u = (E("AIV_BMC_URL") or BMC_STANDAARD).strip()
    return u if re.fullmatch(r"https://(www\.)?buymeacoffee\.com/[A-Za-z0-9_.-]+/?", u) else ""


def beheer():
    """'clusterforge' als ClusterForge deze installatie bijwerkt, anders 'zelf'."""
    if (E("AIV_BEHEERD_DOOR") or "").strip().lower() == "clusterforge" or os.path.exists(CF_MERKTEKEN):
        return "clusterforge"
    return "zelf"


CF_STAPPEN = [
    "Open ClusterForge › Apps › aiverslag.",
    "Kies 'Bijwerken' en selecteer de nieuwe versie (commit- of versietag, niet 'latest').",
    "Laat 'dump/snapshot vóór update' aangevinkt en start de update.",
    "Volg de voortgang in ClusterForge › Taken; na afloop toont dit venster de nieuwe versie.",
]
CF_STAPPEN_EN = [
    "Open ClusterForge › Apps › aiverslag.",
    "Choose 'Update' and select the new version (commit or version tag, not 'latest').",
    "Keep 'dump/snapshot before update' ticked and start the update.",
    "Follow progress in ClusterForge › Tasks; afterwards this page shows the new version.",
]


def _semver(v):
    m = _SEMVER.match(str(v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def nieuwer(a, b):
    """Is versie a nieuwer dan b? (semver, 'v'-voorvoegsel mag)"""
    sa, sb = _semver(a), _semver(b)
    return bool(sa and sb and sa > sb)


def _github(pad, timeout=10):
    req = urllib.request.Request("https://api.github.com/" + pad, headers={
        "Accept": "application/vnd.github+json", "User-Agent": f"aiverslag/{RELEASE}", "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(req, timeout=timeout) as r:                 # noqa: S310 (vaste https-host)
        return json.loads(r.read(2_000_000).decode("utf-8"))


def _notitie(j):
    return {"versie": str(j.get("tag_name") or "").lstrip("v"), "naam": str(j.get("name") or "")[:120],
            "datum": j.get("published_at") or "", "url": j.get("html_url") or "", "notities": str(j.get("body") or "")[:6000]}


def controleer(haal=None):
    """Laatste vrijgave opvragen en bewaren, met de changelog van elke vrijgave nieuwer dan of gelijk aan deze versie.
    haal(pad) kan de GitHub-aanvraag vervangen (tests)."""
    haal = haal or _github
    nu = int(time.time())
    try:
        j = haal(f"repos/{repo()}/releases/latest")
        tag = str(j.get("tag_name") or "")
        if not _semver(tag):
            raise ValueError(f"onverwachte tag {tag[:40]!r}")
        assets = {a.get("name"): a.get("browser_download_url") for a in (j.get("assets") or []) if isinstance(a, dict)}
        r = {"ts": nu, "ok": True, "laatste": tag.lstrip("v"), "url": j.get("html_url") or "",
             "notities": str(j.get("body") or "")[:4000], "gepubliceerd": j.get("published_at") or "",
             "installer": bool(assets.get("aiverslag_install.sh") and assets.get("aiverslag_install.sh.sha256")),
             "nieuwer": nieuwer(tag, RELEASE)}
        # de changelog van alles wat je nog niet hebt (en van de versie die nu draait); mislukt dit, dan blijft de controle geldig
        try:
            lijst = haal(f"repos/{repo()}/releases?per_page=20")
            vg = [_notitie(x) for x in (lijst if isinstance(lijst, list) else [])
                  if isinstance(x, dict) and not x.get("draft") and not x.get("prerelease") and _semver(x.get("tag_name"))]
            vg = [x for x in vg if not nieuwer(RELEASE, x["versie"])]
            vg.sort(key=lambda x: _semver(x["versie"]), reverse=True)
            r["vrijgaven"] = vg[:10]
        except Exception:
            r["vrijgaven"] = [_notitie(j)]
    except urllib.error.HTTPError as ex:
        if ex.code == 404:                                                   # repo of vrijgave bestaat (nog) niet: geen fout
            r = {"ts": nu, "ok": False, "geen_vrijgave": True, "repo": _veilig_repo(),
                 "fout": f"nog geen publieke vrijgave op github.com/{_veilig_repo()}"}
        else:
            r = {"ts": nu, "ok": False, "fout": f"HTTP {ex.code}" + (" (te veel aanvragen, later opnieuw)" if ex.code in (403, 429) else "")}
    except Exception as ex:                                                  # netwerk, ongeldige tag
        r = {"ts": nu, "ok": False, "fout": f"{type(ex).__name__}: {str(ex)[:160]}"}
    _schrijf("controle.json", r)
    return r


def livelog(van=0, max_bytes=65536):
    """Het live logboek van de lopende (of laatste) zelfupdate vanaf byte `van`. Vast pad: nooit een pad uit een verzoek.
    Antwoord: tekst, volgende (offset voor de volgende vraag), grootte en of het bestand opnieuw begon (kleiner dan `van`)."""
    p = LIVELOG
    try:
        van = max(0, int(van or 0))
    except (TypeError, ValueError):
        van = 0
    try:
        grootte = os.path.getsize(p)
        mtime = int(os.path.getmtime(p))
    except OSError:
        return {"bestaat": False, "tekst": "", "volgende": 0, "grootte": 0}
    opnieuw = van > grootte
    if opnieuw:
        van = 0
    if grootte - van > max_bytes and van == 0:
        van = grootte - max_bytes                                            # eerste keer: alleen de staart van een groot logboek
    with open(p, "rb") as f:
        f.seek(van)
        b = f.read(max_bytes)
    return {"bestaat": True, "tekst": b.decode("utf-8", "replace"), "volgende": van + len(b), "grootte": grootte,
            "opnieuw": opnieuw, "gewijzigd": mtime}


def auto_controle():
    """Voor de werker: dagelijks controleren als AIV_UPDATE_AUTO=1 (standaard uit)."""
    if (E("AIV_UPDATE_AUTO") or "0").strip() not in ("1", "ja", "true"):
        return None
    vorige = _lees("controle.json") or {}
    if time.time() - int(vorige.get("ts") or 0) < 86400:
        return None
    return controleer()


def _laatste_controle():
    """De bewaarde updatecontrole, met 'nieuwer' tegen de versie die NU draait (na een update klopt de bewaarde vlag niet meer)."""
    c = _lees("controle.json")
    if isinstance(c, dict) and c.get("ok"):
        c["nieuwer"] = nieuwer(c.get("laatste"), RELEASE)
    return c


def info():
    c = _laatste_controle()
    try:
        from v2 import kern as k2
        inzicht = k2.APPVERSIE
    except Exception:
        inzicht = VERSIE
    try:
        r = repo()
    except ValueError as ex:
        r = ""
        c = {"ok": False, "fout": str(ex)}
    b = beheer()
    return {"versie": RELEASE, "inzicht": inzicht, "licentie": LICENTIE, "repo": r,
            "bron": f"https://github.com/{r}" if r else "", "bmc": bmc_url(), "sponsor": SPONSOR_URL, "beheer": b,
            "changelog": f"https://github.com/{r}/blob/main/CHANGELOG.md" if r else "",
            "cf_merkteken": CF_MERKTEKEN, "livelog": os.path.exists(LIVELOG),
            "cf_stappen": CF_STAPPEN, "cf_stappen_en": CF_STAPPEN_EN,      # ext66: altijd (🔄 Updates toont ze ook zonder merkteken)
            "auto": (E("AIV_UPDATE_AUTO") or "0").strip() in ("1", "ja", "true"), "telemetrie": False,
            "controle": c, "update": update_status(), "aanvraag": _lees("aanvraag.json")}


def vraag_update(door="web"):
    """Zelf bijwerken naar de laatst gecontroleerde vrijgave. Geblokkeerd onder ClusterForge of zonder nieuwere versie."""
    if beheer() == "clusterforge":
        return {"ok": False, "geblokkeerd": "clusterforge", "stappen": CF_STAPPEN, "stappen_en": CF_STAPPEN_EN}
    c = _laatste_controle() or {}
    if not c.get("ok"):
        raise ValueError("controleer eerst op updates")
    if not c.get("nieuwer"):
        raise ValueError(f"je hebt al de nieuwste versie ({RELEASE})")
    if not c.get("installer"):
        raise ValueError("deze vrijgave heeft geen installer (aiverslag_install.sh + .sha256)")
    st = update_status() or {}
    if st.get("bezig") and time.time() - int(st.get("ts") or 0) < 3 * 3600:
        raise ValueError("er loopt al een update")
    a = {"ts": int(time.time()), "versie": c["laatste"], "repo": repo(), "door": str(door)[:60]}
    _schrijf("aanvraag.json", a)
    return {"ok": True, "aanvraag": a}


def werk_plan(nu=None):
    """Werker: de dagelijkse updatecontrole (alleen met AIV_UPDATE_AUTO=1). Fouten breken de werker nooit."""
    try:
        auto_controle()
    except Exception:
        pass
    return []
