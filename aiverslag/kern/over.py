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

VERSIE = "64.0"
RELEASE = "1.4.0"                     # publieke semver (CHANGELOG.md); Inzicht-nummers (64.0) blijven de interne fasen
LICENTIE = "AGPL-3.0-or-later"
REPO_STANDAARD = "jbogaert-labs/aiverslag"
BMC_STANDAARD = ""                    # https://buymeacoffee.com/<naam> zodra het account bestaat; AIV_BMC_URL overschrijft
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


def _schrijf(naam, data):
    p = os.path.join(_map(), naam)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False)
    os.replace(tmp, p)


def repo():
    r = (E("AIV_UPDATE_REPO") or REPO_STANDAARD).strip().strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", r):
        raise ValueError("AIV_UPDATE_REPO: verwacht eigenaar/naam, bv. jbogaert-labs/aiverslag")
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


def controleer(haal=None):
    """Laatste vrijgave opvragen en bewaren. haal(pad) kan de GitHub-aanvraag vervangen (tests)."""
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


def auto_controle():
    """Voor de werker: dagelijks controleren als AIV_UPDATE_AUTO=1 (standaard uit)."""
    if (E("AIV_UPDATE_AUTO") or "0").strip() not in ("1", "ja", "true"):
        return None
    vorige = _lees("controle.json") or {}
    if time.time() - int(vorige.get("ts") or 0) < 86400:
        return None
    return controleer()


def info():
    c = _lees("controle.json")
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
            "bron": f"https://github.com/{r}" if r else "", "bmc": bmc_url(), "beheer": b,
            "cf_stappen": CF_STAPPEN if b == "clusterforge" else [], "cf_stappen_en": CF_STAPPEN_EN if b == "clusterforge" else [],
            "auto": (E("AIV_UPDATE_AUTO") or "0").strip() in ("1", "ja", "true"), "telemetrie": False,
            "controle": c, "update": _lees("status.json"), "aanvraag": _lees("aanvraag.json")}


def vraag_update(door="web"):
    """Zelf bijwerken naar de laatst gecontroleerde vrijgave. Geblokkeerd onder ClusterForge of zonder nieuwere versie."""
    if beheer() == "clusterforge":
        return {"ok": False, "geblokkeerd": "clusterforge", "stappen": CF_STAPPEN, "stappen_en": CF_STAPPEN_EN}
    c = _lees("controle.json") or {}
    if not c.get("ok"):
        raise ValueError("controleer eerst op updates")
    if not c.get("nieuwer"):
        raise ValueError(f"je hebt al de nieuwste versie ({RELEASE})")
    if not c.get("installer"):
        raise ValueError("deze vrijgave heeft geen installer (aiverslag_install.sh + .sha256)")
    st = _lees("status.json") or {}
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
