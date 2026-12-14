# v4/taak.py — de v4-stappen in de 10-minutentaak van Inzicht (aangeroepen vanuit v2/taak.draai):
#  vóór de risicoscore:  ARP-tabel en systeemlog (elke ronde), firmware (12 u), pkg audit ('s nachts), SPF/DMARC en
#                        lookalike-domeinen van je eigen domein (dagelijks), daarna de v4-detecties (tellen mee in risico en incidenten)
#  na het dagoverzicht:  dreigingsfeeds die aan de beurt zijn (met tijdslimiet), EPSS van gevonden CVE's, de dagelijkse briefing
#   python -m v4.taak --sync [--force]   alleen de feeds synchroniseren
#   python -m v4.taak --status           status van feeds en bronnen (JSON)
import os, sys, json, time, argparse

from v2 import kern, opn as opnmod
from . import intel, bronnen, detect, ai


def _klaar(c, _gedaan, k):
    """Stap gedaan en meteen vastleggen: inzicht.db nooit vergrendeld houden tijdens netwerkverkeer (web en AI-run schrijven ook)."""
    _gedaan(c, k)
    c.commit()


def stappen_voor(c, c1, t, client, log, args, _stap, _aan_de_beurt, _gedaan):
    if not kern.aan("V4", True):
        return
    c.commit()                                   # wat v2/v3 al schreven: vastleggen vóór de netwerkstappen hieronder
    if client is not None:
        fwc = opnmod.maak("firmware") or client         # ext40: eigen API-gebruiker voor System: Firmware (OPN_KEY_FW) als die er is
        if kern.aan("V4_ARP", True):
            _stap(log, "v4-arp", bronnen.arp, client)
            _stap(log, "v4-syslog", bronnen.syslog, client)
        if kern.aan("V4_FIRMWARE", True) and (args.alles or _aan_de_beurt(c, "v4_fw", 12 * 3600)):
            _stap(log, "v4-firmware", bronnen.firmware, fwc)
            _klaar(c, _gedaan, "v4_fw")
        # pkg audit: 's nachts, hoogstens één poging per nacht (los van het firmware-ritme)
        if kern.aan("V4_FIRMWARE", True) and kern.aan("V4_AUDIT", True) and (args.alles or 2 <= kern.uur() <= 5) \
                and _aan_de_beurt(c, "v4_audit", 20 * 3600):
            _stap(log, "v4-audit", bronnen.audit, fwc)
            _klaar(c, _gedaan, "v4_audit")
    if kern.aan("V4_DOMEIN", True) and (args.alles or _aan_de_beurt(c, "v4_mail", 24 * 3600)):
        _stap(log, "v4-mail", bronnen.mail)
        _klaar(c, _gedaan, "v4_mail")
    if kern.aan("V4_LOOKALIKE", True) and _aan_de_beurt(c, "v4_look", 24 * 3600) and (args.alles or 1 <= kern.uur() <= 6):
        r = _stap(log, "v4-lookalike", bronnen.lookalike)
        _klaar(c, _gedaan, "v4_look")
        if r and r.get("ok"):
            ci = intel.db()
            try:
                if not intel.mget(ci, "lookalike_basis"):
                    intel.mset(ci, "lookalike_basis", kern.nu())
                    ci.commit()
            finally:
                ci.close()
    c.commit()
    _stap(log, "v4-detecties", detect.bereken, c, c1)
    try:                                         # ext45: detecties uit de fysieke laag (switch/AP), als er iets ingesteld is
        from kern.netwerk import detect as netdetect
    except ImportError:
        netdetect = None
    if netdetect is not None and netdetect.actief():
        _stap(log, "v5-netwerk", netdetect.bereken, c, c1)
    try:                                         # ext53: detecties uit de bewaking (monitors)
        from kern.bewaking import detect as bwdetect
    except ImportError:
        bwdetect = None
    if bwdetect is not None:                     # ook als ze uit staat: bereken() lost dan de open toestanden op (niemand meet ze nog)
        _stap(log, "v5-bewaking", bwdetect.bereken, c, c1)
    try:                                         # ext56: geschonden configuratieregels (claim netwerk_beleid, nooit een incident)
        from kern.configuratie import detect as cfgdetect
    except ImportError:
        cfgdetect = None
    if cfgdetect is not None:                    # ook als het uit staat: bereken() lost dan de open regeldetecties op
        _stap(log, "v5-configuratie", cfgdetect.bereken, c, c1)


def _vlag(naam):
    """Vlagbestand van de webdienst ('bronnen nu bijwerken', 'briefing nu') — ext40, i.p.v. systemd-run vanuit de webdienst."""
    p = os.path.join(kern.DATA, f"vlag-{naam}")
    if not os.path.exists(p):
        return False
    try:
        os.remove(p)
    except OSError:
        pass
    return True


def zet_vlag(naam):
    os.makedirs(kern.DATA, exist_ok=True)
    with open(os.path.join(kern.DATA, f"vlag-{naam}"), "w") as f:
        f.write(str(kern.nu()))


def epss_stap(c):
    """EPSS van de CVE's die de detecties zien (ext40: apart van de detectiestap, die zo nooit op het netwerk wacht)."""
    ids = detect.cves_voor_epss(c)
    return {"cves": len(ids), "bijgewerkt": intel.epss_bijwerken(ids) if ids else 0}


def stappen_na(c, c1, t, client, log, args, _stap, _aan_de_beurt, _gedaan):
    if not kern.aan("V4", True):
        return
    c.commit()                                   # niet vergrendeld houden tijdens het downloaden van de feeds
    sync_vlag, brief_vlag = _vlag("v4-sync"), _vlag("v4-briefing")
    if kern.aan("V4_INTEL", True):
        r = _stap(log, "v4-feeds", intel.sync, bool(sync_vlag or (args.alles and not intel.bestaat())), None, kern.EI("V4_INTEL_MAX_S", 240))
        if r and r.get("bezig"):
            log["v4-feeds"]["info"] = "een andere synchronisatie liep al"
        elif r:
            log["v4-feeds"]["bijgewerkt"] = [k for k, v in r.items() if isinstance(v, dict) and v.get("ok")]
            fout = [k for k, v in r.items() if isinstance(v, dict) and not v.get("ok")]
            if fout:
                log["v4-feeds"]["fout"] = ", ".join(fout)
            if sync_vlag:                        # knop 'bronnen bijwerken': daarna meteen de detecties opnieuw
                _stap(log, "v4-detecties-na-sync", detect.bereken, c, c1)
                c.commit()
    if kern.aan("V4_EPSS", True) and (args.alles or _aan_de_beurt(c, "v4_epss", 3600)):
        _stap(log, "v4-epss", epss_stap, c)
        _klaar(c, _gedaan, "v4_epss")
    _stap(log, "v4-briefing", ai.briefing, brief_vlag)


def onderhoud():
    """Nachtelijk: oude ARP- en loggegevens weg, optimaliseren; maandelijks VACUUM."""
    if not intel.bestaat():
        return {}
    c = intel.db()
    try:
        ts = kern.nu()
        weg = {"gebeur": c.execute("DELETE FROM gebeur WHERE ts < ?", (ts - 90 * 86400,)).rowcount,
               "arp": c.execute("DELETE FROM arp WHERE laatst < ?", (ts - 120 * 86400,)).rowcount,
               "lookalike": c.execute("DELETE FROM lookalike WHERE actief=0 AND laatst < ?", (ts - 180 * 86400,)).rowcount}
        c.commit()
        c.execute("PRAGMA optimize")
        if time.localtime(ts).tm_mday == 2:
            c.execute("VACUUM")
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return weg
    finally:
        c.close()


def zelftest(c=None):
    """Snelle controle zonder netwerk: intel.db, tabellen, feeds, detecties op de huidige gegevens."""
    t0 = time.time()
    res = {"ok": True, "versie": kern.APPVERSIE}
    try:
        ci = intel.db()
        tabellen = {r[0] for r in ci.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        ci.close()
        nodig = {"feed", "ioc", "net", "cve", "breach", "arp", "gebeur", "lookalike", "meta"}
        res["ontbreekt"] = sorted(nodig - tabellen)
        st = intel.status()
        res["feeds"] = {"aan": st["aan"], "ok": st["ok"], "fout": st["fout"], "nooit": st["nooit"], "tellers": st["tellers"]}
        if c is not None:
            with kern.verbindingen() as (c_, c1):
                D = detect.IntelDetector(c_, c1)
                try:
                    res["detectie_stappen"] = D.alles()
                    res["detecties"] = len(D.gevonden)
                finally:
                    D.sluit()
        res["ai_blok"] = len(ai.blok("Test 1.1.1.1 CVE-2021-44228 example.com", "categorie")) >= 0
        res["ok"] = not res["ontbreekt"] and not any(str(v).startswith("fout") for v in (res.get("detectie_stappen") or {}).values())
    except Exception as ex:
        res.update(ok=False, fout=f"{type(ex).__name__}: {ex}"[:300])
    res["s"] = round(time.time() - t0, 2)
    return res


def met_slot(fn, *a):
    """Detecties nooit tegelijk met de 10-minutentaak (zelfde rijen in inzicht.db): wacht op het slot, max. V4_SLOT_WACHT_S."""
    t0 = time.time()
    while True:
        with kern.slot("taak") as vrij:
            if vrij:
                return fn(*a)
        if time.time() - t0 >= kern.EI("V4_SLOT_WACHT_S", 240):
            return {"overgeslagen": "de Inzicht-taak liep nog; de detecties volgen in de volgende ronde"}
        time.sleep(2)


def _detecties():
    with kern.verbindingen() as (c, c1):
        return detect.bereken(c, c1)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m v4.taak")
    ap.add_argument("--sync", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--detecties", action="store_true")
    ap.add_argument("--briefing", action="store_true")
    args = ap.parse_args(argv)
    kern.env_laden()
    if args.sync:
        print(json.dumps(intel.sync(force=args.force), ensure_ascii=False, indent=1, default=str))
    if args.detecties:
        print(json.dumps(met_slot(_detecties), ensure_ascii=False, indent=1, default=str))
    if args.briefing:
        print(json.dumps(ai.briefing(force=True), ensure_ascii=False, indent=1, default=str))
    if args.status or not (args.sync or args.detecties or args.briefing):
        print(json.dumps({"intel": intel.status(), "bronnen": bronnen.alle_status()}, ensure_ascii=False, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
