# kern/pcap — packet capture op vraag (ext43). Levenscyclus van een opname:
#   queued (aangevraagd) → approved (goedgekeurd) → executed (opname gedaan, bestand opgehaald) → logged (opgeslagen, sha256,
#   beslislog) → analysed (ontleed: feiten + extern bewijs). Zijpaden: rejected, expired (geen besluit op tijd), failed.
# PCAP_APPROVAL_MODE = auto | confirm (standaard) | disabled; V5_PCAP=0 betekent disabled. De AI mag een opname alleen AANVRAGEN.
# Grenzen (hard, ook als de opties hoger staan): ≤ 30 s (clientdeadline: OPNsense kent geen duur), ≤ 2 MB (count × snaplen), één
# opname tegelijk (flock), ≤ V5_PCAP_PER_UUR per uur; `remove` op de firewall altijd (finally). Een opname draait op de firewall als
# root (configd): elke stap staat in werk.db `beslislog`. Bestanden: <OPSLAG>/pcap/<id>.pcap (0600), V5_PCAP_BEWAAR_D dagen.
import os, io, re, json, time, fcntl, struct, zipfile, hashlib, secrets, ipaddress
from .. import ip_strikt

from .. import E, EI, aan, OPSLAG, werkdb
from ..werkdb import nu

STATUS = ("queued", "approved", "executed", "logged", "analysed", "rejected", "expired", "failed")
OPEN = ("queued", "approved")
EIND = ("analysed", "rejected", "expired", "failed")
PROTO = ("any", "tcp", "udp", "icmp")
ID_RE = re.compile(r"^cap-\d{8}-\d{6}-[0-9a-f]{4}$")
IF_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,15}$")
ZIP_MAX_LEDEN = 16


def modus():
    if not aan("V5_PCAP", True):
        return "disabled"
    m = str(E("PCAP_APPROVAL_MODE") or "confirm").strip().lower()
    return m if m in ("auto", "confirm", "disabled") else "confirm"


def grenzen():
    """De harde grenzen: duur ≤ 30 s, grootte ≤ 2 MiB; count volgt uit snaplen zodat 24 + count·(16 + snaplen) ≤ max_bytes."""
    max_s = max(5, min(EI("V5_PCAP_MAX_S", 30), 30))
    try:
        mb = float(E("V5_PCAP_MAX_MB") or 2)
    except ValueError:
        mb = 2.0
    max_bytes = int(max(0.25, min(mb, 2.0)) * 1048576)
    snaplen = max(128, min(EI("V5_PCAP_SNAPLEN", 1600), 9216))
    count = max(1, (max_bytes - 24) // (16 + snaplen))
    return {"max_s": max_s, "max_bytes": max_bytes, "snaplen": snaplen, "count": int(count), "per_uur": EI("V5_PCAP_PER_UUR", 6),
            "goedkeur_min": EI("V5_PCAP_GOEDKEUR_MIN", 30), "bewaar_d": EI("V5_PCAP_BEWAAR_D", 7)}


def map_pad():
    p = os.path.join(OPSLAG, "pcap")
    os.makedirs(p, mode=0o700, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    return p


def nieuw_id():
    return time.strftime("cap-%Y%m%d-%H%M%S-", time.localtime(nu())) + secrets.token_hex(2)


def _rij(r):
    if r is None:
        return None
    d = dict(r)
    d["analyse"] = werkdb.uit_js(d.get("analyse"), None)
    d["heeft_bestand"] = bool(d.get("bestand")) and os.path.isfile(d["bestand"])
    d.pop("bestand", None)
    return d


def rij(pid, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return _rij(c.execute("SELECT * FROM pcap WHERE id=?", (pid,)).fetchone())
    finally:
        if eigen:
            c.close()


def lijst(n=50, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return [_rij(r) for r in c.execute("SELECT * FROM pcap ORDER BY ts DESC, id DESC LIMIT ?", (int(max(1, min(n, 500))),))]
    finally:
        if eigen:
            c.close()


# ---------------------------------------------------------------- validatie
def _ip(x):
    try:
        a = ipaddress.ip_address(ip_strikt(x or ""))
    except ValueError:
        raise ValueError(f"host moet één IP-adres zijn (geen naam, netwerk of scope): {str(x)[:60]!r}")
    if a.is_unspecified or a.is_multicast or a.is_loopback:
        raise ValueError("dit adres kan niet opgenomen worden")
    return str(a)


def _poort(x):
    if x in (None, "", 0, "0"):
        return None
    try:
        p = int(str(x).strip())
    except ValueError:
        raise ValueError("poort moet een getal zijn")
    if not 1 <= p <= 65535:
        raise ValueError("poort moet tussen 1 en 65535 liggen")
    return p


def _proto(x):
    p = str(x or "any").strip().lower()
    if p not in PROTO:
        raise ValueError(f"protocol moet een van {', '.join(PROTO)} zijn")
    return p


def _reden(x):
    r = re.sub(r"[\x00-\x1f\x7f]+", " ", str(x or "")).strip()
    if len(r) < 8:
        raise ValueError("geef een reden (minstens 8 tekens)")
    return r[:300]


def _topo():
    try:
        from v2 import kern as k2
        c = k2.db()
        try:
            return k2.mget(c, "topo_api") or {}
        finally:
            c.close()
    except Exception:
        return {}


def interface_voor(host, dev=None, gevraagd=None):
    """De interface waarop de opname draait: V5_PCAP_INTERFACE (vast), anders het subnet van host (of van het betrokken eigen
    toestel `dev`), anders de WAN-interface. Een gevraagde interface moet een gekende interface zijn."""
    vast = (E("V5_PCAP_INTERFACE") or "").strip()
    if vast:
        if not IF_RE.match(vast):
            raise ValueError("V5_PCAP_INTERFACE is geen geldige interfacenaam")
        return vast
    t = _topo()
    subnets = [s for s in (t.get("subnets") or []) if isinstance(s, (list, tuple)) and len(s) >= 2]
    wan_if = [w for w in (t.get("wan_if") or []) if isinstance(w, str)]
    bekend = {s[1] for s in subnets} | set(wan_if)
    if gevraagd:
        g = str(gevraagd).strip()
        if not IF_RE.match(g) or (bekend and g not in bekend):
            raise ValueError("onbekende interface")
        return g

    def zoek(ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for s in subnets:
            try:
                n = ipaddress.ip_network(s[0], strict=False)
            except ValueError:
                continue
            if a.version == n.version and a in n:
                return s[1]
        return None
    i = zoek(host) or (zoek(dev) if dev else None)
    if i:
        return i
    if wan_if:
        return wan_if[0]
    raise ValueError("geen interface bekend voor deze opname (stel V5_PCAP_INTERFACE in, bv. igc1)")


# ---------------------------------------------------------------- aanvragen en beslissen
def _log(c, pid, actie, reden=None, data=None, ip=None, ua=None):
    werkdb.beslis_log(c, "pcap", pid, actie, ip=ip, ua=ua, reden=reden, data=data)


def aanvragen(host, poort=None, proto=None, reden="", aanvrager="analist", run=None, incident=None, dev=None, interface=None,
              door=None, bevestigd=False, plannen=True, ip=None, ua=None):
    """Nieuwe aanvraag. Volgt PCAP_APPROVAL_MODE: auto → approved, confirm → queued (jij beslist), disabled → rejected.
    Een aanvraag van jou in de GUI (aanvrager='gebruiker', na de bevestigingsdialoog: bevestigd=True) is meteen approved.
    Dezelfde open aanvraag (host/poort/proto) wordt niet verdubbeld. Geeft de rij (+ 'nieuw')."""
    host, poort, proto, reden = _ip(host), _poort(poort), _proto(proto), _reden(reden)
    aanvrager = re.sub(r"[^\w.:-]", "", str(aanvrager or "analist"))[:40] or "analist"
    dev = _ip(dev) if dev else None
    m = modus()
    g = grenzen()
    iface = None
    if m != "disabled":
        iface = interface_voor(host, dev, interface)
    t = nu()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            r = c.execute("SELECT * FROM pcap WHERE host=? AND COALESCE(poort, 0)=? AND proto=? AND status IN ('queued','approved')"
                          " ORDER BY ts DESC LIMIT 1", (host, poort or 0, proto)).fetchone()
            if r:
                return dict(_rij(r), nieuw=False)
            if m != "disabled":
                n_uur = c.execute("SELECT COUNT(*) FROM pcap WHERE ts>=? AND status NOT IN ('rejected','expired')", (t - 3600,)).fetchone()[0]
                if n_uur >= g["per_uur"]:
                    raise ValueError(f"al {n_uur} opnames dit uur (maximum {g['per_uur']}, V5_PCAP_PER_UUR)")
                n_open = c.execute("SELECT COUNT(*) FROM pcap WHERE status IN ('queued','approved')").fetchone()[0]
                if n_open >= EI("V5_PCAP_MAX_OPEN", 5):
                    raise ValueError("te veel openstaande capture-aanvragen; beslis eerst over de vorige")
            pid = nieuw_id()
            fout, goed = None, None
            if m == "disabled":
                status, fout = "rejected", "packet capture staat uit (PCAP_APPROVAL_MODE=disabled of V5_PCAP=0)"
            elif aanvrager == "gebruiker" and bevestigd:
                status, goed = "approved", (door or "gebruiker")[:60]
            elif m == "auto":
                status, goed = "approved", "auto"
            else:
                status = "queued"
            c.execute("INSERT INTO pcap(id, ts, aanvrager, run, incident, reden, host, poort, proto, interface, max_s, max_bytes, status, modus,"
                      " goedgekeurd_door, ts_besluit, fout, gewijzigd) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (pid, t, aanvrager, run, incident, reden, host, poort, proto, iface, g["max_s"], g["max_bytes"], status, m, goed,
                       t if status != "queued" else None, fout, werkdb.stempel()))
            _log(c, pid, "aangevraagd", reden=reden, ip=ip, ua=ua,
                 data={"host": host, "poort": poort, "proto": proto, "interface": iface, "aanvrager": aanvrager, "modus": m, "run": run,
                       "incident": incident, "max_s": g["max_s"], "max_bytes": g["max_bytes"]})
            if status == "approved":
                _log(c, pid, "goedgekeurd", reden=f"door {goed}", ip=ip, ua=ua)
            elif status == "rejected":
                _log(c, pid, "geweigerd", reden=fout)
    finally:
        c.close()
    if status == "approved" and plannen:
        plan_uitvoering(pid)
    return dict(rij(pid), nieuw=True)


def plan_uitvoering(pid):
    from .. import wachtrij
    r = wachtrij.voeg_toe("pcap", {"id": pid}, prio=1, sleutel=f"pcap:{pid}", bron="pcap", max_s=150, max_pogingen=1)
    c = werkdb.verbind()
    try:
        c.execute("UPDATE pcap SET taak=?, gewijzigd=? WHERE id=?", (r["id"], werkdb.stempel(), pid))
    finally:
        c.close()
    try:
        wachtrij.start()
    except Exception:
        pass
    return r


def beslis(pid, besluit, door="gebruiker", ip=None, ua=None):
    """goedkeuren | weigeren van een aanvraag in 'queued'."""
    if not ID_RE.match(str(pid or "")):
        raise ValueError("ongeldige aanvraag-id")
    if besluit not in ("goedkeuren", "weigeren"):
        raise ValueError("besluit moet goedkeuren of weigeren zijn")
    if besluit == "goedkeuren" and modus() == "disabled":
        raise ValueError("packet capture staat uit (PCAP_APPROVAL_MODE=disabled)")
    door = re.sub(r"[\x00-\x1f]", "", str(door or "gebruiker"))[:60]
    nieuw = "approved" if besluit == "goedkeuren" else "rejected"
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            r = c.execute("SELECT status FROM pcap WHERE id=?", (pid,)).fetchone()
            if r is None:
                raise ValueError("onbekende aanvraag")
            if r["status"] != "queued":
                raise ValueError(f"over deze aanvraag is al beslist (status {r['status']})")
            c.execute("UPDATE pcap SET status=?, goedgekeurd_door=?, ts_besluit=?, fout=?, gewijzigd=? WHERE id=? AND status='queued'",
                      (nieuw, door, nu(), None if nieuw == "approved" else f"geweigerd door {door}", werkdb.stempel(), pid))
            _log(c, pid, "goedgekeurd" if nieuw == "approved" else "geweigerd", reden=f"door {door}", ip=ip, ua=ua)
    finally:
        c.close()
    if nieuw == "approved":
        plan_uitvoering(pid)
    return rij(pid)


def verloop(c=None):
    """Aanvragen zonder besluit binnen V5_PCAP_GOEDKEUR_MIN → expired. Geeft het aantal."""
    g = grenzen()
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        grens = nu() - g["goedkeur_min"] * 60
        ids = [r["id"] for r in c.execute("SELECT id FROM pcap WHERE status='queued' AND ts < ?", (grens,))]
        for pid in ids:
            if c.execute("UPDATE pcap SET status='expired', fout=?, gewijzigd=? WHERE id=? AND status='queued'",
                         (f"geen besluit binnen {g['goedkeur_min']} min", werkdb.stempel(), pid)).rowcount:
                _log(c, pid, "verlopen", reden=f"geen besluit binnen {g['goedkeur_min']} min")
        return len(ids)
    finally:
        if eigen:
            c.close()


# ---------------------------------------------------------------- uitvoeren
def _zet(pid, status, **velden):
    velden["status"] = status
    velden["gewijzigd"] = werkdb.stempel()
    if "analyse" in velden and not isinstance(velden["analyse"], (str, type(None))):
        velden["analyse"] = json.dumps(velden["analyse"], ensure_ascii=False, default=str)[:400000]
    kol = ", ".join(f"{k}=?" for k in velden)
    c = werkdb.verbind()
    try:
        c.execute(f"UPDATE pcap SET {kol} WHERE id=?", (*velden.values(), pid))
    finally:
        c.close()


def _slot():
    f = open(os.path.join(map_pad(), ".opname.lock"), "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except BlockingIOError:
        f.close()
        return None


def kap_af(data, max_bytes):
    """Een klassieke pcap (of pcapng) afkappen op een pakketgrens zodat het geheel ≤ max_bytes blijft. Geeft (bytes, pakketten, afgekapt)."""
    if len(data) < 24:
        return data, 0, False
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
        pos, n, pk = 0, len(data), 0
        while pos + 12 <= n:
            typ, lengte = struct.unpack(endian + "II", data[pos:pos + 8])
            if lengte < 12 or pos + lengte > n or pos + lengte > max_bytes:
                break
            if typ in (3, 6):
                pk += 1
            pos += lengte
        return data[:pos], pk, pos < n
    endian = None
    for e in ("<", ">"):
        if struct.unpack(e + "I", data[:4])[0] in (0xA1B2C3D4, 0xA1B23C4D):
            endian = e
    if endian is None:
        return data[:max_bytes], 0, len(data) > max_bytes
    pos, n, pk = 24, len(data), 0
    while pos + 16 <= n:
        incl = struct.unpack(endian + "I", data[pos + 8:pos + 12])[0]
        einde = pos + 16 + incl
        if incl > 262144 or einde > n or einde > max_bytes:
            break
        pk += 1
        pos = einde
    return data[:pos], pk, pos < n


def pcap_uit_zip(data, max_bytes):
    """De .pcap uit de OPNsense-download (zip met <uuid>_<if>.pcap + <uuid>.json), met zipbomcontrole en afkapping."""
    if not data or data[:4] != b"PK\x03\x04":
        raise ValueError("download is geen zip (onbekende job of lege opname)")
    z = zipfile.ZipFile(io.BytesIO(data))
    leden = [i for i in z.infolist() if i.filename.endswith((".pcap", ".pcapng"))]
    if len(z.infolist()) > ZIP_MAX_LEDEN:
        raise ValueError("zip bevat te veel bestanden")
    if not leden:
        raise ValueError("zip bevat geen .pcap")
    i = sorted(leden, key=lambda x: -x.file_size)[0]
    if i.file_size > 64 * 1048576:
        raise ValueError("pcap in de zip is onredelijk groot (zipbom?)")
    ruw = z.read(i)
    return kap_af(ruw, max_bytes) + (len(ruw), len(leden))


def uitvoeren(pid, ctx=None, nazorg=True):
    """Voert een goedgekeurde aanvraag uit: OPNsense-opname (clientdeadline) → zip → .pcap (0600, sha256) → analyse → bewijs.
    Geeft {id, status, …}. Bij een andere lopende opname: {'_terug': True} (de werker probeert later opnieuw). nazorg: kwam de
    aanvraag van de analist (en liep ze niet binnen die run), dan volgt een nazorg-run voor het incident."""
    from .. import bronnen
    from ..bronnen import opnsense as o
    r = rij(pid)
    if r is None:
        raise ValueError("onbekende aanvraag")
    if r["status"] != "approved":
        return {"id": pid, "status": r["status"], "overgeslagen": True}
    if modus() == "disabled":
        _zet(pid, "rejected", fout="packet capture staat uit")
        return {"id": pid, "status": "rejected"}
    slot = _slot()
    if slot is None:
        return {"_terug": True, "reden": "er loopt al een opname"}
    a = bronnen.adapter("pcap")
    g = grenzen()
    max_s = max(5, min(int(r.get("max_s") or g["max_s"]), g["max_s"]))
    max_bytes = max(65536, min(int(r.get("max_bytes") or g["max_bytes"]), g["max_bytes"]))
    snaplen = g["snaplen"]
    count = max(1, (max_bytes - 24) // (16 + snaplen))
    fam = "ip6" if ":" in r["host"] else "ip"
    # OPNsense (scripts/interfaces/capture.py): promiscuous=1 → tcpdump -p, de interface gaat dus NIET in promiscuous mode (standaard,
    # ook beter naast de netmap-modus van Zenarmor); V5_PCAP_PROMISC=1 voor wel
    settings = {"interface": r["interface"] or "", "fam": fam, "protocol": r["proto"] if r["proto"] != "any" else "any", "protocol_not": "0",
                "host": r["host"], "port": str(r["poort"] or ""), "port_not": "0", "promiscuous": "0" if aan("V5_PCAP_PROMISC", False) else "1",
                "snaplen": str(snaplen), "count": str(count), "description": f"aiverslag {pid}"[:60]}
    uuid, data, t0 = None, None, time.time()
    try:
        if ctx:
            ctx.voortgang("opname instellen", 5)
        _zet(pid, "approved", ts_start=nu())
        try:
            uuid = a.zet(settings)
            c = werkdb.verbind()
            try:
                _log(c, pid, "gestart", data={"job": uuid, "settings": settings, "max_s": max_s, "max_bytes": max_bytes})
            finally:
                c.close()
            a.start(uuid)
            einde = time.monotonic() + max_s
            while time.monotonic() < einde:
                if ctx is not None and ctx.stop_gevraagd():
                    break
                time.sleep(max(0.2, min(2.0, einde - time.monotonic())))
                if ctx:
                    ctx.voortgang("opname loopt", int(10 + 70 * (1 - max(0.0, einde - time.monotonic()) / max_s)))
                try:
                    if any(x.get("id") == uuid and x.get("status") == "stopped" for x in a.jobs(uuid)):
                        break
                except o.BronFout:
                    pass
            try:
                a.stop(uuid)
            except o.BronFout:
                pass
            if ctx:
                ctx.voortgang("opname ophalen", 85)
            data = a.download(uuid)
        finally:
            if uuid:
                weg_ok = True
                try:
                    a.verwijder(uuid)
                except Exception:
                    weg_ok = False
                c = werkdb.verbind()
                try:
                    _log(c, pid, "job verwijderd" if weg_ok else "job verwijderen MISLUKT", data={"job": uuid})
                finally:
                    c.close()
        inhoud, pakketten, afgekapt, ruw_bytes, n_if = pcap_uit_zip(data, max_bytes)
        _zet(pid, "executed", ts_klaar=nu(), bytes=len(inhoud), pakketten=pakketten)
        pad = os.path.join(map_pad(), f"{pid}.pcap")
        fd = os.open(pad, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(inhoud)
        os.chmod(pad, 0o600)
        sha = hashlib.sha256(inhoud).hexdigest()
        _zet(pid, "logged", bestand=pad, sha256=sha)
        c = werkdb.verbind()
        try:
            _log(c, pid, "opgeslagen", data={"sha256": sha, "bytes": len(inhoud), "pakketten": pakketten, "afgekapt": afgekapt,
                                             "ruw_bytes": ruw_bytes, "interfaces": n_if, "s": round(time.time() - t0, 1)})
        finally:
            c.close()
        if ctx:
            ctx.voortgang("ontleden", 92)
        from . import analyse
        res = analyse.analyseer_bestand(pid, pad, r)
        res["afgekapt"] = afgekapt
        _zet(pid, "analysed", analyse=res)
        c = werkdb.verbind()
        try:
            _log(c, pid, "geanalyseerd", data={"bewijs": res.get("bewijs"), "treffers": len(res.get("treffers") or [])})
        finally:
            c.close()
        if nazorg and r.get("aanvrager") == "analist" and r.get("incident"):
            try:
                from .. import analist
                analist.start("incident", r["incident"], trigger="nazorg", door=f"pcap {pid}", prio=4)
            except Exception:
                pass
        return {"id": pid, "status": "analysed", "pakketten": pakketten, "bytes": len(inhoud), "sha256": sha,
                "samenvatting": res.get("samenvatting"), "bewijs": res.get("bewijs")}
    except Exception as ex:
        tip = getattr(ex, "tip", None) or (a.tip(ex) if isinstance(ex, o.BronFout) else None)
        fout = (f"{type(ex).__name__}: {ex}" + (f" — {tip}" if tip else ""))[:500]
        _zet(pid, "failed", fout=fout, ts_klaar=nu())
        c = werkdb.verbind()
        try:
            _log(c, pid, "mislukt", reden=fout)
        finally:
            c.close()
        return {"id": pid, "status": "failed", "fout": fout}
    finally:
        try:
            fcntl.flock(slot, fcntl.LOCK_UN)
            slot.close()
        except Exception:
            pass


def bestand(pid):
    """Pad van het pcap-bestand (voor de download), alleen voor een geldige id en een bestand in de pcap-map."""
    if not ID_RE.match(str(pid or "")):
        raise ValueError("ongeldige id")
    c = werkdb.verbind()
    try:
        r = c.execute("SELECT bestand FROM pcap WHERE id=?", (pid,)).fetchone()
    finally:
        c.close()
    if not r or not r["bestand"]:
        return None
    p = os.path.realpath(r["bestand"])
    if os.path.dirname(p) != os.path.realpath(map_pad()) or not os.path.isfile(p):
        return None
    return p


def log_download(pid, ip=None, ua=None):
    c = werkdb.verbind()
    try:
        _log(c, pid, "gedownload", ip=ip, ua=ua)
    finally:
        c.close()


def wacht_n(c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return c.execute("SELECT COUNT(*) FROM pcap WHERE status='queued'").fetchone()[0]
    finally:
        if eigen:
            c.close()


def overzicht(n=50):
    g = grenzen()
    return {"modus": modus(), "grenzen": g, "wacht": wacht_n(), "aanvragen": lijst(n),
            "uitleg": {"auto": "aanvragen van de analist worden meteen uitgevoerd (binnen de grenzen)",
                       "confirm": "de analist vraagt aan; jij keurt goed of weigert",
                       "disabled": "packet capture staat uit; elke aanvraag wordt geweigerd"}[modus()]}


# ---------------------------------------------------------------- werker
def _taak(taak, ctx):
    pid = (taak.get("args") or {}).get("id")
    return uitvoeren(pid, ctx)


def werk_handlers():
    return {"pcap": _taak}


def werk_plan(nu_ts):
    verloop()
    return []


def opruimen(nu_ts):
    g = grenzen()
    grens = nu_ts - g["bewaar_d"] * 86400
    weg = 0
    c = werkdb.verbind()
    try:
        for r in c.execute("SELECT id, bestand FROM pcap WHERE bestand IS NOT NULL AND ts < ?", (grens,)).fetchall():
            try:
                if r["bestand"] and os.path.isfile(r["bestand"]):
                    os.remove(r["bestand"])
                    weg += 1
            except OSError:
                pass
            c.execute("UPDATE pcap SET bestand=NULL, gewijzigd=? WHERE id=?", (werkdb.stempel(), r["id"]))
        rijen = c.execute("DELETE FROM pcap WHERE ts < ? AND status IN ('analysed','rejected','expired','failed')", (nu_ts - 90 * 86400,)).rowcount
        verlopen = verloop(c)
    finally:
        c.close()
    return {"bestanden": weg, "rijen": rijen, "verlopen": verlopen}
