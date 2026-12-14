# kern/export — exportmodus (ext42, V5 fase 3): een analysepakket (zip) waarmee modellen, bewijsgewichten, detecties, prompts
# en drempels bijgestuurd kunnen worden. Momentopname → JSONL/JSON → (anonimiseren) → geheimenscan (blokkeert) → zip < 20 MB.
#   python -m kern.export --dagen 7 [--anoniem] [--prompts 200]
# De werker voert dezelfde maak() uit voor een export uit de GUI (taak 'export'); de mapping export.map (0600) blijft lokaal.
import os, re, json, time, bisect, shutil, secrets, zipfile, hashlib

from .. import E, EI, EF, OPSLAG
from . import bouw, geheimen
from .anoniem import Anonimiseerder, restcontrole

ID_RE = re.compile(r"exp-\d{8}-\d{4,6}(?:-[0-9a-f]{4})?")


def export_map():
    p = E("V5_EXPORT_MAP") or os.path.join(OPSLAG, "export")
    os.makedirs(p, mode=0o700, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    return p


def map_pad():
    return os.path.join(export_map(), "export.map")


def uitzonderingen_pad():
    return os.path.join(export_map(), "geheimen-uitzonderingen.json")


def nieuw_id(ts=None):
    """exp-JJJJMMDD-UUMMSS-xxxx: uniek, ook voor twee exports in dezelfde seconde (CLI en GUI tegelijk)."""
    return time.strftime("exp-%Y%m%d-%H%M%S", time.localtime(ts or time.time())) + "-" + secrets.token_hex(2)


def _zipnaam(ts, map_=None):
    """Reserveert atomair (O_EXCL) een vrije naam: aiverslag_export_JJJJMMDD.zip, anders _UUMMSS, anders _UUMMSS_2 … Geeft het pad.
    Zo overschrijft een export nooit een andere (ook niet twee exports in dezelfde seconde of in twee processen)."""
    map_ = map_ or export_map()
    dag = time.strftime("aiverslag_export_%Y%m%d", time.localtime(ts))
    tijd = time.strftime("aiverslag_export_%Y%m%d_%H%M%S", time.localtime(ts))
    for naam in [dag, tijd] + [f"{tijd}_{i}" for i in range(2, 1000)]:
        p = os.path.join(map_, naam + ".zip")
        try:
            os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600))
            return p
        except FileExistsError:
            continue
    raise RuntimeError("geen vrije naam voor het exportpakket")


def _werk(fn):
    try:
        from .. import werkdb
        c = werkdb.verbind()
        try:
            return fn(c, werkdb)
        finally:
            c.close()
    except Exception:
        return None


def _rij_zet(eid, **kv):
    def f(c, w):
        bestaat = c.execute("SELECT 1 FROM export WHERE id=?", (eid,)).fetchone()
        if not bestaat:
            c.execute("INSERT INTO export(id, ts) VALUES(?, ?)", (eid, w.nu()))
        for k, v in kv.items():
            c.execute(f"UPDATE export SET {k}=? WHERE id=?", (w.js(v) if isinstance(v, (dict, list)) else v, eid))
    return _werk(f)


def _zip(map_, doel):
    tmp = doel + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)
    with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for wortel, _, namen in os.walk(map_):
            for n in sorted(namen):
                p = os.path.join(wortel, n)
                z.write(p, os.path.relpath(p, map_))
    os.chmod(tmp, 0o600)
    os.replace(tmp, doel)
    return os.path.getsize(doel)


def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 16), b""):
            h.update(b)
    return h.hexdigest()


def maak(dagen=7, anoniem=False, prompts=None, uit=None, eid=None, voortgang=None, door="cli"):
    """Maakt een exportpakket. Geeft {'ok', 'id', 'status' (klaar|geblokkeerd|fout), 'bestand', 'bytes', 'sha256', 'tellingen', 'scan', 'fout'}."""
    t0 = time.time()
    dagen = int(dagen)
    if not 1 <= dagen <= EI("V5_EXPORT_DAGEN_MAX", 30):
        raise ValueError(f"dagen moet tussen 1 en {EI('V5_EXPORT_DAGEN_MAX', 30)} liggen")
    prompts = EI("V5_EXPORT_PROMPTS", 50) if prompts is None else max(0, min(1000, int(prompts)))
    eid = eid or nieuw_id()
    if not ID_RE.fullmatch(eid):
        raise ValueError("ongeldige export-id")
    vg = voortgang or (lambda fase, pct=None, **k: None)
    nu = int(time.time())
    werkmap = os.path.join(export_map(), f"tmp-{eid}")
    shutil.rmtree(werkmap, ignore_errors=True)
    os.makedirs(werkmap, mode=0o700)
    _rij_zet(eid, dagen=dagen, anoniem=1 if anoniem else 0, prompts=prompts, status="bezig", door=door, fout=None)
    res = {"ok": False, "id": eid, "status": "fout"}
    verb, doel, klaar_ok = {}, None, False
    try:
        vg("momentopname", 5)
        kopie = bouw.momentopname(os.path.join(werkmap, ".db"))
        verb = {"c": bouw.ro(kopie.get("inzicht")), "c1": bouw.ro(kopie.get("verslag"))}
        try:
            from .. import werkdb
            verb["wc"] = bouw.ro(werkdb.pad())
        except Exception:
            verb["wc"] = None
        try:
            from v4 import intel
            verb["ic"] = bouw.ro(intel.DB)
        except Exception:
            verb["ic"] = None
        if anoniem:
            namen, users = bouw.namen_en_gebruikers(verb["c1"], verb.get("wc"))
            anon = Anonimiseerder(map_pad(), eigen_domeinen=bouw.eigen_domeinen(), namen=namen, gebruikers=users, is_ioc=bouw.is_ioc(),
                                  vast=bouw.vaste_termen())
        else:
            anon = bouw.Doorgeven()
        meta = {"id": eid, "gemaakt": nu, "gemaakt_iso": bouw._iso(nu), "dagen": dagen, "anoniem": bool(anoniem), "prompts": prompts,
                "versie": _versie(), "bijsturing": _bijsturing()}
        lim = dict(bouw.LIMIETEN)
        lim_bestand = {}                                  # na een te groot pakket: maximum aantal regels per .jsonl-bestand
        mb = EF("V5_EXPORT_MAX_MB", 20)                   # ext47: EF — ongeldig, nan/inf of ≤ 0 = 20 (een klein maximum mag: dan inkorten)
        max_bytes = int((mb if mb > 0 else 20) * 1024 * 1024)
        for poging in range(4):
            inhoud = os.path.join(werkmap, "pakket")
            shutil.rmtree(inhoud, ignore_errors=True)
            os.makedirs(inhoud, mode=0o700)
            ctx = {"c": verb["c"], "c1": verb["c1"], "wc": verb["wc"], "ic": verb["ic"], "map": inhoud, "since": nu - dagen * 86400, "nu": nu,
                   "dagen": dagen, "anon": anon, "lim": lim, "lim_bestand": lim_bestand, "tellingen": {}, "meta": meta}
            stappen = bouw.STAPPEN
            for i, (naam, fn) in enumerate(stappen):
                vg(naam, 10 + int(70 * i / len(stappen)))
                fn(ctx)
            vg("prompts", 82)
            bouw.prompts(ctx, prompts)
            if anoniem:
                vg("restcontrole", 85)
                rest = restcontrole(inhoud, anon)
                ctx["tellingen"]["restcontrole"] = {"gevonden": rest["gevonden"], "vervangen": rest["vervangen"]}
                if rest["rest"]:
                    fout = f"anonimisering onvolledig: {len(rest['rest'])} treffer(s) — export geblokkeerd"
                    scan_r = {"ok": False, "n": len(rest["rest"]), "bevindingen": rest["rest"][:50], "soort": "anonimisering"}
                    _rij_zet(eid, status="geblokkeerd", scan=scan_r, klaar=int(time.time()), duur_s=round(time.time() - t0, 1), fout=fout,
                             tellingen=ctx["tellingen"])
                    return {"ok": False, "id": eid, "status": "geblokkeerd", "scan": scan_r, "tellingen": ctx["tellingen"], "fout": fout}
            vg("geheimenscan", 88)
            scan = geheimen.scan(inhoud, waarden=geheimen.geheime_waarden(extra_bestanden=geheimen.sleutelbestanden()), uitz_pad=uitzonderingen_pad())
            if not scan["ok"]:
                _rij_zet(eid, status="geblokkeerd", scan=scan, klaar=int(time.time()), duur_s=round(time.time() - t0, 1),
                         fout=f"geheimenscan: {scan['n']} treffer(s) — export geblokkeerd", tellingen=ctx["tellingen"])
                return {"ok": False, "id": eid, "status": "geblokkeerd", "scan": geheimen.openbaar(scan), "tellingen": ctx["tellingen"],
                        "fout": f"geheimenscan: {scan['n']} treffer(s) — export geblokkeerd"}
            bouw.manifest(ctx, scan)
            vg("zippen", 93)
            if doel is None:
                os.makedirs(uit or export_map(), exist_ok=True)
                doel = _zipnaam(nu, uit or export_map())
            grootte = _zip(inhoud, doel)
            if grootte <= max_bytes:
                break
            # te groot: in verhouding inkorten op basis van wat er écht in het pakket stond — een limiet halveren die de gegevens
            # niet eens haalden, maakte het pakket niet kleiner. Per lid van de zip is de gecomprimeerde grootte gekend: alleen de
            # regels (.jsonl) en de prompts krimpen, de vaste bestanden (stats, schema, README …) niet → doel 90 % van het maximum.
            f = max(0.05, min(0.6, max_bytes / grootte * 0.85))
            try:
                with zipfile.ZipFile(doel) as z:
                    leden = {i.filename: i.compress_size for i in z.infolist()}
                var = sum(v for k, v in leden.items() if k.endswith(".jsonl") or k.startswith("prompts/"))
                vast = sum(leden.values()) - var
                if var and vast < max_bytes * 0.9:
                    f = max(0.02, min(0.9, (max_bytes * 0.9 - vast) / var))
            except (OSError, zipfile.BadZipFile):
                pass
            for naam, tot in (ctx.get("groottes") or {}).items():
                if tot:                                   # zelfde gegevens, zelfde volgorde → de regels die samen f × de grootte halen
                    lim_bestand[naam] = max(50, bisect.bisect_right(tot, tot[-1] * f))
            if poging:                                    # tweede keer nog te groot: ook de teksten korter
                lim["bewijs_per"] = max(8, lim["bewijs_per"] // 2)
                lim["tekst"] = max(300, lim["tekst"] // 2)
            prompts = int(prompts * f)
            meta["ingekort"] = poging + 1
        else:
            raise RuntimeError(f"pakket blijft groter dan {max_bytes // 1048576} MB, ook na inkorten")
        if anoniem:
            anon.bewaar()
        sha = _sha(doel)
        res = {"ok": True, "id": eid, "status": "klaar", "bestand": doel, "naam": os.path.basename(doel), "bytes": grootte, "sha256": sha,
               "tellingen": ctx["tellingen"], "scan": {"ok": True, "n": 0, "bestanden": scan.get("bestanden")},
               "anoniem": anon.samenvatting() if anoniem else None, "duur_s": round(time.time() - t0, 1)}
        _rij_zet(eid, status="klaar", bestand=doel, bytes=grootte, sha256=sha, tellingen=ctx["tellingen"], scan=res["scan"],
                 klaar=int(time.time()), duur_s=res["duur_s"], prompts=prompts)
        vg("klaar", 100, bytes=grootte)
        klaar_ok = True
        return res
    except Exception as ex:
        fout = f"{type(ex).__name__}: {ex}"[:500]
        _rij_zet(eid, status="fout", fout=fout, klaar=int(time.time()), duur_s=round(time.time() - t0, 1))
        res.update(fout=fout)
        raise
    finally:
        for c in verb.values():
            try:
                c and c.close()
            except Exception:
                pass
        shutil.rmtree(werkmap, ignore_errors=True)
        if doel and not klaar_ok:                        # gereserveerde of te grote zip van een mislukte export niet laten staan
            for p in (doel, doel + ".tmp"):
                try:
                    os.remove(p)
                except OSError:
                    pass


def _versie():
    try:
        from v2 import kern as k2
        return k2.APPVERSIE
    except Exception:
        return None


def _bijsturing():
    try:
        from .. import bijsturing
        return bijsturing.versie()
    except Exception:
        return None


# ---------------------------------------------------------------- werker en onderhoud
def _taak(taak, ctx):
    a = taak.get("args") or {}
    r = maak(dagen=a.get("dagen", 7), anoniem=bool(a.get("anoniem")), prompts=a.get("prompts"), eid=a.get("id"), voortgang=ctx.voortgang,
             door=a.get("door") or "gui")
    return {k: r.get(k) for k in ("ok", "id", "status", "naam", "bytes", "sha256", "fout")}


def werk_handlers():
    return {"export": _taak}


def opruimen(nu=None):
    """Bewaart de nieuwste V5_EXPORT_BEWAAR pakketten en niets ouder dan 30 dagen; ruimt achtergebleven werkmappen op."""
    nu = nu or time.time()
    m = export_map()
    zips = sorted((os.path.join(m, n) for n in os.listdir(m) if n.endswith(".zip")), key=os.path.getmtime, reverse=True)
    weg = []
    for i, p in enumerate(zips):
        if i >= EI("V5_EXPORT_BEWAAR", 10) or nu - os.path.getmtime(p) > 30 * 86400:
            try:
                os.remove(p)
                weg.append(os.path.basename(p))
            except OSError:
                pass
    for n in os.listdir(m):
        if n.startswith("tmp-") and nu - os.path.getmtime(os.path.join(m, n)) > 3600:
            shutil.rmtree(os.path.join(m, n), ignore_errors=True)
    if weg:
        _werk(lambda c, w: c.executemany("UPDATE export SET status='opgeruimd' WHERE bestand LIKE ?", [("%" + n,) for n in weg]))
    return {"weg": weg}
