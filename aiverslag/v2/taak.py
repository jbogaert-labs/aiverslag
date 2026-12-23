# v2/taak.py — de 10-minutentaak van Inzicht (systemd: aiverslag-inzicht.timer); met v3 (ext38) ook bronnen, patronen en oordelen.
#   python -m v2.taak             meten + alles wat aan de beurt is
#   python -m v2.taak --alles     alles nu (ook dagelijkse/uurlijkse stappen)
#   python -m v2.taak --geo       GeoIP/ASN-databank nu bijwerken
#   python -m v2.taak --test      zelftest (geeft JSON; --offline = zonder netwerk)
import os, sys, json, time, gzip, glob, shutil, argparse, sqlite3, traceback

from . import kern, topo as topomod, opn as opnmod, geo, feeds, stroom, bevind, gedrag, risico, bloot, trend, digest, score, kennis, cfgxml

try:                                   # v3 (ext38) is optioneel: zonder v3 werkt alles zoals in 37.x
    from v3 import taak as v3taak
except ImportError:
    v3taak = None
try:                                   # v4 (ext39) is optioneel: dreigingsfeeds, spoofing, kwetsbaarheden, datalekken
    from v4 import taak as v4taak
except ImportError:
    v4taak = None
try:                                   # ext40: SIGTERM-afhandeling (kern/run.py)
    from kern import run as krun
except ImportError:
    krun = None

# ext40: zachte deadline (INZ_DEADLINE_S, standaard 600 s) tegenover systemd's TimeoutStartSec: na de deadline lopen alleen nog de
# stappen die de gegevens en het oordeel van deze ronde dragen; de rest (geo, v4-feeds, verbanden, vooruitblik, maandrapport,
# onderhoud …) schuift naar de volgende ronde en wordt dan NIET als gedaan gemarkeerd.
ESSENTIEEL = {"topologie", "meting", "bevindingen", "dns-log", "firewall-log", "crowdsec", "maltrail", "pf-tabellen", "zenarmor", "patronen",
              "gedrag", "gedrag-gebeurtenissen", "risico", "blootstelling", "analyse", "blokkades", "score"}
_D = {"t0": None, "deadline": None, "overgeslagen": False}

BEWAAR = {"dev_uur": ("dag", 35, "dag"), "land_dag": ("dag", 400, "dag"), "inkomend": ("dag", 400, "dag"), "bev": ("dag", 180, "dag"),
          "risico_dag": ("dag", 400, "dag"), "bloot_dag": ("dag", 400, "dag"), "digest": ("dag", 400, "dag"), "score_dag": ("dag", 400, "dag"),
          "p2p": ("dag", 60, "dag"), "steekproef": ("ts", 35, "ts"), "meting": ("ts", 400, "ts"), "gebeurtenis": ("ts", 365, "ts"),
          "in_bron": ("laatst", 35, "ts"), "dreiging_contact": ("laatst", 180, "ts"), "dns_ext": ("laatst", 90, "ts"),
          "bev_item": ("laatst", 365, "ts"), "dev_asn": ("laatst", 120, "ts")}


def over_deadline():
    return _D["deadline"] is not None and _D["t0"] is not None and time.time() - _D["t0"] > _D["deadline"]


def _stap(log, naam, fn, *a, **k):
    if naam not in ESSENTIEEL and over_deadline():
        log[naam] = {"s": 0, "ok": True, "overgeslagen": f"deadline {_D['deadline']:g} s (INZ_DEADLINE_S): volgende ronde"}
        _D["overgeslagen"] = True
        return None
    _D["overgeslagen"] = False
    t0 = time.time()
    try:
        r = fn(*a, **k)
        log[naam] = {"s": round(time.time() - t0, 2), "ok": True}
        return r
    except Exception as ex:
        log[naam] = {"s": round(time.time() - t0, 2), "ok": False, "fout": f"{type(ex).__name__}: {ex}"[:300]}
        kern.log(f"stap '{naam}' mislukt: {ex!r}")
        traceback.print_exc(file=sys.stderr)
        return None


def gelukt(log, naam):
    """Is de stap echt gedaan? Een mislukte of overgeslagen stap komt de volgende ronde opnieuw aan de beurt."""
    x = log.get(naam) or {}
    return bool(x.get("ok")) and not x.get("overgeslagen")


def _aan_de_beurt(c, k, sec):
    return kern.nu() - (kern.mget(c, "stap_" + k) or 0) >= sec


def _gedaan(c, k):
    if _D["overgeslagen"]:
        return                         # de stap ervoor werd door de deadline overgeslagen: volgende ronde opnieuw
    kern.mset(c, "stap_" + k, kern.nu())
    c.commit()                         # meteen vastleggen: de volgende stap wacht op het netwerk en mag inzicht.db niet op slot houden


def onderhoud_leeftijd(c):
    """Seconden sinds het laatste geslaagde onderhoud; nog nooit gelukt: sinds de eerste meting. None = nog geen gegevens."""
    laatst = kern.mget(c, "stap_onderhoud") or c.execute("SELECT MIN(ts) FROM steekproef").fetchone()[0]
    return kern.nu() - laatst if laatst else None


def _onderhoud_achter(c):
    """Al meer dan 36 uur geen onderhoud, dus de nachtelijke stap aan het einde haalt het niet (een ronde die altijd over de deadline
    gaat)? Dan loopt het nu vooraan, vóór de metingen; mislukt het, dan pas na een uur opnieuw."""
    return (onderhoud_leeftijd(c) or 0) > 36 * 3600 and _aan_de_beurt(c, "onderhoud_poging", 3600)


def onderhoud(c):
    """Nachtelijk: oude gegevens weg, back-up van inzicht.db (7 kopieën), optimaliseren."""
    ts = kern.nu()
    weg = {}
    for tabel, (kol, dagen, soort) in BEWAAR.items():
        grens = kern.dag_plus(kern.dag(ts), -dagen) if soort == "dag" else ts - dagen * 86400
        weg[tabel] = c.execute(f"DELETE FROM {tabel} WHERE {kol} < ?", (grens,)).rowcount
    weg["paar"] = c.execute("DELETE FROM paar WHERE status!='ok' AND laatst < ?", (ts - 90 * 86400,)).rowcount      # 'ok' koos je zelf
    if c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='bewijs_extra'").fetchone():
        weg["bewijs_extra"] = c.execute("DELETE FROM bewijs_extra WHERE geldig_tot < ?", (ts - 30 * 86400,)).rowcount     # vervallen
    c.commit()
    # back-up
    bdir = os.path.join(kern.DATA, "backup")
    os.makedirs(bdir, exist_ok=True)
    doel = os.path.join(bdir, f"inzicht-{kern.dag(ts)}.db")
    dst = sqlite3.connect(doel)
    try:
        c.backup(dst)
    finally:
        dst.close()
    with open(doel, "rb") as f, gzip.open(doel + ".gz", "wb", compresslevel=6) as g:
        shutil.copyfileobj(f, g)
    os.unlink(doel)
    kopieen = sorted(glob.glob(os.path.join(bdir, "inzicht-*.db.gz")))
    for oud in kopieen[:-7]:
        os.unlink(oud)
    if v3taak is not None:
        try:
            weg["v3"] = v3taak.onderhoud(c)
        except Exception as ex:
            weg["v3"] = repr(ex)[:120]
    if v4taak is not None:
        try:
            weg["v4"] = v4taak.onderhoud()
        except Exception as ex:
            weg["v4"] = repr(ex)[:120]
    try:                                         # ext40: één bewaarbeleid voor de logtabellen van v1 en verlopen vrijgaven
        from kern import db as kdb
        weg["v1"] = kdb.opruimen_v1()
        weg["labels"] = kdb.opruimen_labels(c)
    except ImportError:
        pass
    except Exception as ex:
        weg["v1"] = repr(ex)[:120]
    c.execute("PRAGMA optimize")
    if time.localtime(ts).tm_mday == 1:
        c.execute("VACUUM")
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return {"verwijderd": weg, "backup": os.path.basename(doel) + ".gz"}


def _gedrag_gebeurtenissen(c, c1, g):
    app = kern.apparaten(c1)
    ts = kern.nu()
    for dev, o in (g or {}).items():
        if o.get("status") == "ok" and o.get("score", 0) >= 7:
            kern.gebeurtenis(c, "gedrag", f"{dev}|{kern.dag(ts)}",
                             f"{kern.toon(dev, app)}: gedragsverandering {o['score']}/10 — {o.get('tekst', '')}", {"dev": dev, "score": o["score"]}, ts)
    c.commit()


def draai(args):
    T0 = time.time()
    dl = kern.EF("INZ_DEADLINE_S", 600)
    _D.update(t0=T0, deadline=dl if dl and dl > 0 else None, overgeslagen=False)
    log = {}
    try:
        return _draai(args, log, T0)
    except BaseException as ex:
        if krun is not None and isinstance(ex, krun.Afgebroken):
            _afgebroken(log, T0)
        raise


def _afgebroken(log, T0):
    """SIGTERM (systemd-timeout, stop of herstart): tonen wat er gedaan was in plaats van stil te verdwijnen."""
    log["totaal_s"] = round(time.time() - T0, 2)
    try:
        c = kern.db()
        try:
            kern.mset(c, "taak_laatst", {"ts": kern.nu(), "stappen": log, "versie": kern.APPVERSIE, "afgebroken": True})
            c.commit()
        finally:
            c.close()
    except Exception as ex:
        kern.log("afgebroken: taak_laatst niet bewaard:", repr(ex))
    kern.log(f"afgebroken na {log['totaal_s']} s (SIGTERM, bv. systemd-timeout); gedaan: {', '.join(k for k in log if k != 'totaal_s')}")


def _draai(args, log, T0):
    with kern.verbindingen() as (c, c1):
        client = opnmod.maak() if kern.aan("INZ_STROOM", True) else None
        t = _stap(log, "topologie", topomod.laad, c, c1, client) or topomod.Topo({})
        if args.geo or args.alles or _aan_de_beurt(c, "geo", 6 * 3600):
            r = _stap(log, "geo", geo.bijwerken, force=args.geo)
            if r and r.get("fout"):                    # een mislukte download: niet gedaan, geo.py wacht zelf een uur tot de volgende poging
                log["geo"].update(ok=False, fout=r["fout"][:300])
            if gelukt(log, "geo"):
                _gedaan(c, "geo")
        if _onderhoud_achter(c):
            _gedaan(c, "onderhoud_poging")
            _stap(log, "onderhoud", onderhoud, c)
            if gelukt(log, "onderhoud"):
                _gedaan(c, "onderhoud")
        vorige = c.execute("SELECT MAX(ts) FROM steekproef").fetchone()[0] or 0
        te_vroeg = not args.alles and kern.nu() - vorige < (stroom.interval_min() - 1) * 60
        if client is not None and not args.zonder_meting and te_vroeg:
            log["meting"] = {"ok": True, "s": 0, "info": f"overgeslagen (INZ_INTERVAL={stroom.interval_min()} min)"}
        elif client is not None and not args.zonder_meting:
            r = _stap(log, "meting", stroom.meet, c, c1, t, client)
            if r and r.get("fout"):
                log["meting"].update(ok=False, fout=r["fout"])
            elif r:
                log["meting"]["states"] = r.get("totaal")
        elif client is None:
            log["meting"] = {"ok": True, "s": 0, "info": "geen OPN_URL/OPN_KEY: verkeersmetingen uit"}
        _stap(log, "bevindingen", bevind.snapshot, c, c1)
        if v3taak is not None:
            v3taak.stappen_bronnen(c, c1, t, client, log, args, _stap, _aan_de_beurt, _gedaan)
        if v4taak is not None:
            _stap(log, "v4", v4taak.stappen_voor, c, c1, t, client, log, args, _stap, _aan_de_beurt, _gedaan)  # een fout in v4 stopt v2/v3 nooit
        g = _stap(log, "gedrag", gedrag.bereken, c) or {}
        _stap(log, "gedrag-gebeurtenissen", _gedrag_gebeurtenissen, c, c1, g)
        _stap(log, "risico", risico.bereken, c, c1, t, g)
        _stap(log, "blootstelling", bloot.bereken, c, c1, t)
        if v3taak is not None:
            v3taak.stappen_analyse(c, c1, t, client, log, args, _stap, _aan_de_beurt, _gedaan)
        if args.alles or _aan_de_beurt(c, "trend", 55 * 60):
            _stap(log, "vooruitblik", trend.bereken, c)
            if gelukt(log, "vooruitblik"):
                _gedaan(c, "trend")
        _stap(log, "score", score.bereken, c, c1, t)
        _stap(log, "dagoverzicht", digest.bewaar_ochtend, c, c1)
        if v4taak is not None:
            _stap(log, "v4-na", v4taak.stappen_na, c, c1, t, client, log, args, _stap, _aan_de_beurt, _gedaan)
        if "onderhoud" in log:
            pass                                   # liep in deze ronde al
        elif args.alles or (kern.uur() >= 3 and _aan_de_beurt(c, "onderhoud", 20 * 3600)):
            _stap(log, "onderhoud", onderhoud, c)
            if gelukt(log, "onderhoud"):
                _gedaan(c, "onderhoud")
        log["totaal_s"] = round(time.time() - T0, 2)
        laatst = {"ts": kern.nu(), "stappen": log, "versie": kern.APPVERSIE}
        if over_deadline():
            laatst["deadline"] = _D["deadline"]
        kern.mset(c, "taak_laatst", laatst)
        c.commit()
    kennis.flush()
    fouten = [k for k, v in log.items() if isinstance(v, dict) and not v.get("ok", True)]
    kern.log(f"klaar in {log['totaal_s']} s" + (f", fouten in: {', '.join(fouten)} (details: 🔭 Inzicht › status of hierboven)" if fouten else ""))
    # Een mislukte stap (bv. geen API-recht) is zichtbaar in Inzicht en hierboven; de timer blijft 'ok' zodat systemd niet
    # elke 10 minuten een mislukte dienst toont. Alleen als bijna alles faalt, geven we een foutcode.
    stappen = [v for v in log.values() if isinstance(v, dict)]
    return 1 if stappen and len(fouten) >= max(3, len(stappen) - 1) else 0


def zelftest(offline=False):
    res, ok = {"versie": kern.APPVERSIE, "base": kern.BASE}, True
    try:
        c = kern.db()
        res["inzicht_db"] = {"ok": True, "tabellen": c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]}
    except Exception as ex:
        res["inzicht_db"] = {"ok": False, "fout": repr(ex)}
        ok = False
        c = None
    try:
        c1 = kern.v1()
        res["verslag2_db"] = {"ok": True, "f_tabellen": len(kern.v1_ftabellen(c1)), "apparaten": len(kern.apparaten(c1))}
    except Exception as ex:
        res["verslag2_db"] = {"ok": False, "fout": repr(ex)}
        c1 = None
    pad = cfgxml.laatste()
    if pad:
        try:
            res["config"] = {"ok": True, "pad": pad, "samenvatting": cfgxml.samenvatting(cfgxml.lees(pad))}
        except Exception as ex:
            res["config"] = {"ok": False, "pad": pad, "fout": repr(ex)}
    else:
        res["config"] = {"ok": True, "info": "geen config-kopie gevonden (ext24); OPNsense-API en v1-items worden gebruikt"}
    res["kennis"] = {"ok": True, "regels": len(kennis.REGELS)}
    res["feeds"] = {"ok": True, "indicatoren": feeds.aantal()}
    res["geo"] = geo.status()
    if not offline:
        cl = opnmod.maak()
        if cl is None:
            res["opnsense"] = {"ok": False, "fout": "OPN_URL/OPN_KEY/OPN_SECRET ontbreken"}
        else:
            try:
                t0 = time.time()
                rows, tot = cl.states(5)
                res["opnsense"] = {"ok": True, "states_totaal": tot, "voorbeeldvelden": sorted(rows[0].keys())[:20] if rows else [],
                                   "s": round(time.time() - t0, 2)}
            except Exception as ex:
                res["opnsense"] = {"ok": False, "fout": f"{type(ex).__name__}: {ex}"[:300]}
    if c is not None and v3taak is not None:
        try:
            res["v3"] = v3taak.zelftest(c, c1)
            ok = ok and not res["v3"].get("ontbreekt")
        except Exception as ex:
            res["v3"] = {"ok": False, "fout": repr(ex)[:300]}
            ok = False
    if c is not None and v4taak is not None:
        try:
            res["v4"] = v4taak.zelftest(c)
            ok = ok and res["v4"].get("ok", False)
        except Exception as ex:
            res["v4"] = {"ok": False, "fout": repr(ex)[:300]}
            ok = False
    if c is not None:
        try:
            t = topomod.laad(c, c1, None)
            res["topologie"] = t.info()
        except Exception as ex:
            res["topologie"] = {"ok": False, "fout": repr(ex)}
            ok = False
        c.close()
    if c1 is not None:
        c1.close()
    print(json.dumps(res, ensure_ascii=False, indent=1, default=str))
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m v2.taak")
    ap.add_argument("--alles", action="store_true")
    ap.add_argument("--geo", action="store_true")
    ap.add_argument("--test", action="store_true")
    ap.add_argument("--offline", action="store_true")
    ap.add_argument("--zonder-meting", dest="zonder_meting", action="store_true")
    args = ap.parse_args(argv)
    kern.env_laden()
    if args.test:
        return zelftest(args.offline)
    if krun is not None:
        krun.sigterm_installeren()
    with kern.slot("taak") as vrij:
        if not vrij:
            kern.log("er loopt al een Inzicht-taak; overgeslagen")
            return 0
        return draai(args)


if __name__ == "__main__":
    sys.exit(main())
