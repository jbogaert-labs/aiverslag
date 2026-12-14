# kern/inspecteur/profielen.py — hostprofielen van de inspecteur (ext44), in werk.db `host`:
#   {id, hostname, ip, mac, os: linux|proxmox|windows, transport: ssh|ssh+powershell, gebruiker, poort, allowed_commands: [id's],
#    ssh_key (in de sleutelmap van de inspecteur), fingerprint (SHA256:…, door jou bevestigd), aan, notitie}
# Koppelen = de hostsleutel scannen (TOFU) en tonen; pas na jouw bevestiging van de vingerafdruk wordt hij gepind en is de host bruikbaar.
import re, json, secrets, ipaddress
from .. import ip_strikt

from .. import werkdb
from ..werkdb import nu
from . import sets, transport

NAAM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
GEBR_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$")


def _rij(r):
    if r is None:
        return None
    d = dict(r)
    d["allowed_commands"] = werkdb.uit_js(d.get("allowed_commands"), []) or []
    d["aan"] = bool(d.get("aan"))
    d["gepind"] = transport.gepind(d["id"])
    return d


def lijst(c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return [_rij(r) for r in c.execute("SELECT * FROM host ORDER BY hostname")]
    finally:
        if eigen:
            c.close()


def lees(hid, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return _rij(c.execute("SELECT * FROM host WHERE id=?", (str(hid or ""),)).fetchone())
    finally:
        if eigen:
            c.close()


def voor_ip(ip, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return _rij(c.execute("SELECT * FROM host WHERE ip=? ORDER BY aan DESC LIMIT 1", (str(ip or ""),)).fetchone())
    finally:
        if eigen:
            c.close()


def valideer(d, bestaand=None):
    d = dict(d or {})
    uit = {}
    hn = str(d.get("hostname") or "").strip()
    if not NAAM_RE.match(hn):
        raise ValueError("hostnaam: letters, cijfers, punt en streep (max 63)")
    uit["hostname"] = hn
    try:
        uit["ip"] = ip_strikt(d.get("ip") or "")
    except ValueError:
        raise ValueError("ongeldig IP-adres")
    if ipaddress.ip_address(uit["ip"]).is_global and str(d.get("extern_ok") or "") != "1":
        raise ValueError("de inspecteur is voor hosts in je eigen netwerk (geen publiek adres)")
    os_ = str(d.get("os") or "linux").lower()
    if os_ not in sets.OS:
        raise ValueError("os moet linux, proxmox of windows zijn")
    uit["os"] = os_
    uit["transport"] = "ssh+powershell" if os_ == "windows" else "ssh"
    gebr = str(d.get("gebruiker") or "aiv-inspect").strip()
    if not GEBR_RE.match(gebr):
        raise ValueError("ongeldige gebruikersnaam")
    uit["gebruiker"] = gebr
    try:
        uit["poort"] = int(d.get("poort") or 22)
    except (TypeError, ValueError):
        raise ValueError("poort moet een getal zijn")
    if not 1 <= uit["poort"] <= 65535:
        raise ValueError("poort moet tussen 1 en 65535 liggen")
    mac = str(d.get("mac") or "").strip().lower()
    if mac and not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("ongeldig MAC-adres")
    uit["mac"] = mac or None
    cmds = d.get("allowed_commands")
    if cmds in (None, "", []):
        cmds = sets.STANDAARD[os_]
    if not isinstance(cmds, list):
        raise ValueError("allowed_commands moet een lijst zijn")
    uit["allowed_commands"] = sorted({sets.valideer_id(str(x), os_) for x in cmds} | {"ping"})
    key = d.get("ssh_key") or None
    if key:
        import os
        if os.path.realpath(os.path.dirname(str(key))) != os.path.realpath(transport.map_pad("sleutels")):
            raise ValueError("de SSH-sleutel moet in de sleutelmap van de inspecteur staan")
    uit["ssh_key"] = key
    uit["notitie"] = re.sub(r"[\x00-\x1f]", " ", str(d.get("notitie") or ""))[:200] or None
    uit["aan"] = 0 if str(d.get("aan", "1")).lower() in ("0", "false", "nee") or d.get("aan") is False else 1
    return uit


def bewaar(d):
    """Nieuw profiel of bijwerken (met id). Een gewijzigd IP of een gewijzigde poort maakt de koppeling ongedaan."""
    hid = str((d or {}).get("id") or "")
    c = werkdb.verbind()
    try:
        oud = _rij(c.execute("SELECT * FROM host WHERE id=?", (hid,)).fetchone()) if hid else None
        if hid and not oud:
            raise ValueError("onbekende host")
        v = valideer(d, oud)
        dubbel = c.execute("SELECT id FROM host WHERE ip=? AND id<>?", (v["ip"], hid or "")).fetchone()
        if dubbel:
            raise ValueError("er bestaat al een profiel voor dit IP-adres")
        if oud:
            ontkoppel = oud["ip"] != v["ip"] or int(oud.get("poort") or 22) != v["poort"]
            c.execute("UPDATE host SET hostname=?, ip=?, mac=?, os=?, transport=?, gebruiker=?, poort=?, allowed_commands=?, ssh_key=?, notitie=?, aan=?,"
                      " fingerprint=CASE WHEN ? THEN NULL ELSE fingerprint END, status=CASE WHEN ? THEN 'niet gekoppeld' ELSE status END WHERE id=?",
                      (v["hostname"], v["ip"], v["mac"], v["os"], v["transport"], v["gebruiker"], v["poort"], json.dumps(v["allowed_commands"]),
                       v["ssh_key"], v["notitie"], v["aan"], 1 if ontkoppel else 0, 1 if ontkoppel else 0, hid))
            if ontkoppel:
                try:
                    import os
                    os.remove(transport.pin_pad(hid))
                except OSError:
                    pass
            werkdb.beslis_log(c, "host", hid, "gewijzigd", data={k: v[k] for k in ("hostname", "ip", "os", "poort", "allowed_commands")})
        else:
            hid = "h" + secrets.token_hex(4)
            c.execute("INSERT INTO host(id, hostname, ip, mac, os, transport, gebruiker, poort, allowed_commands, ssh_key, notitie, aan, ts, status)"
                      " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (hid, v["hostname"], v["ip"], v["mac"], v["os"], v["transport"], v["gebruiker"], v["poort"], json.dumps(v["allowed_commands"]),
                       v["ssh_key"], v["notitie"], v["aan"], nu(), "niet gekoppeld"))
            werkdb.beslis_log(c, "host", hid, "aangemaakt", data={k: v[k] for k in ("hostname", "ip", "os", "poort", "allowed_commands")})
    finally:
        c.close()
    return lees(hid)


def weg(hid):
    import os
    c = werkdb.verbind()
    try:
        n = c.execute("DELETE FROM host WHERE id=?", (str(hid or ""),)).rowcount
        if n:
            c.execute("DELETE FROM baseline WHERE host=?", (hid,))
            werkdb.beslis_log(c, "host", hid, "verwijderd")
    finally:
        c.close()
    try:
        os.remove(transport.pin_pad(hid))
    except (OSError, ValueError):
        pass
    return n > 0


def koppel(hid):
    """Scant de hostsleutel (TOFU) en geeft de vingerafdruk om te bevestigen. Pint nog niets."""
    p = lees(hid)
    if not p:
        raise ValueError("onbekende host")
    keys = transport.scan(p["ip"], p.get("poort") or 22)
    if not keys:
        raise ValueError("geen SSH-hostsleutel ontvangen (draait sshd? klopt de poort?)")
    typ, b64, fp = keys[0]
    c = werkdb.verbind()
    try:
        c.execute("UPDATE host SET status='te bevestigen', fout=NULL WHERE id=?", (hid,))
        werkdb.beslis_log(c, "host", hid, "sleutel gescand", data={"type": typ, "vingerafdruk": fp})
    finally:
        c.close()
    return {"id": hid, "type": typ, "vingerafdruk": fp, "alle": [{"type": k[0], "vingerafdruk": k[2]} for k in keys],
            "controle": "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" if p["os"] != "windows" else
                        "ssh-keygen -lf C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub"}


def bevestig(hid, vingerafdruk, door="gebruiker"):
    """Jij bevestigt de vingerafdruk: opnieuw scannen, vergelijken, pinnen."""
    p = lees(hid)
    if not p:
        raise ValueError("onbekende host")
    fp = str(vingerafdruk or "").strip()
    if not transport.FP_RE.match(fp):
        raise ValueError("ongeldige vingerafdruk (verwacht SHA256:…)")
    keys = transport.scan(p["ip"], p.get("poort") or 22)
    k = next((x for x in keys if x[2] == fp), None)
    if not k:
        raise ValueError("de host toont nu een andere sleutel dan de bevestigde vingerafdruk — niet gekoppeld")
    transport.pin(hid, p["ip"], p.get("poort") or 22, k[0], k[1])
    c = werkdb.verbind()
    try:
        c.execute("UPDATE host SET fingerprint=?, status='gekoppeld', fout=NULL WHERE id=?", (fp, hid))
        werkdb.beslis_log(c, "host", hid, "sleutel bevestigd", reden=f"door {door}", data={"type": k[0], "vingerafdruk": fp})
    finally:
        c.close()
    return lees(hid)
