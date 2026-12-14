# kern/netwerk/__main__.py — hulpmiddel op de server, om de adapters op de ECHTE switch en controller na te kijken (alles alleen
# lezen, niets wordt bewaard). Met de instellingen uit /etc/aiverslag.env:
#   cd /opt/aiverslag && set -a && . /etc/aiverslag.env && set +a && venv/bin/python -m kern.netwerk probe [switchnaam]
#       welke pagina's en variabelen de switch heeft — alleen de VORM (geen waarden, namen of adressen), dus veilig om door te
#       sturen; logt in en meteen weer uit
#   … -m kern.netwerk lees [switchnaam]     één leesbeurt, samengevat (model, firmware, poorten met link, PoE, wat ontbreekt)
#   … -m kern.netwerk omada                 controller: vingerafdruk van het certificaat (en of ze klopt met de pin), versie, site,
#                                            aantallen en welke eindpunten werken — het secret gaat alleen naar een gepind certificaat
import sys
import json


def _switch(naam=None):
    from . import switches
    sws = [s for s in switches() if s.get("id") and not s.get("fout")]
    if naam:
        sws = [s for s in sws if s["naam"] == naam]
    if not sws:
        raise SystemExit("geen (geldige) switch in V5_SWITCHES" + (f" met de naam {naam}" if naam else "") + " — zie Netwerk / AP › Instellen")
    return sws[0]


def _maak(sw):
    from . import easysmart, wachtwoord
    from .. import EF
    return easysmart.Switch(sw["naam"], sw["host"], sw["poort"], sw["gebruiker"], wachtwoord(sw["naam"]), timeout=EF("V5_SWITCH_TIMEOUT_S", 8.0),
                            max_s=EF("V5_SWITCH_MAX_S", 45.0))


def probe(naam=None):
    return _maak(_switch(naam)).probe()


def lees(naam=None):
    snap = _maak(_switch(naam)).lees()
    p = snap.get("poorten") or []
    return {"switch": snap.get("naam"), "model": (snap.get("info") or {}).get("model"), "firmware": (snap.get("info") or {}).get("firmware"),
            "poorten": len(p), "met_link": [x["nr"] for x in p if x.get("link")], "poe": bool(snap.get("poe")),
            "poe_budget": (snap.get("poe") or {}).get("budget"), "vlans": len((snap.get("vlan") or {}).get("vlans") or []),
            "lusbeveiliging": (snap.get("lus") or {}).get("aan"), "ontbreekt": snap.get("ontbreekt"), "fouten": snap.get("fouten"),
            "uitgelogd": snap.get("uitgelogd"), "duur_ms": snap.get("duur_ms")}


def omada():
    from . import omada_cfg, omada_pin_voor
    from . import omada as om
    from .. import E, EF
    cfg = omada_cfg()
    if not cfg["url"]:
        raise SystemExit("V5_OMADA_URL staat niet in de env")
    if cfg["fout"]:
        return {"ok": False, "fout": cfg["fout"]}
    pin, bron = omada_pin_voor(cfg)
    o = om.Omada(cfg["url"], E("V5_OMADA_CLIENT_ID"), E("V5_OMADA_CLIENT_SECRET"), cfg["id"], cfg["site"], pin=pin, ca=cfg["ca"], tofu=False,
                 timeout=EF("V5_OMADA_TIMEOUT_S", 10.0), max_s=EF("V5_OMADA_MAX_S", 90.0))
    uit = {"controller": cfg["host"], "pin": pin, "pin_bron": bron}
    try:
        uit["vingerafdruk"] = o.verbind()
        uit["info"] = o.info()
        o.aanmelden()
        o.kies_site()
        uit["site"] = o.site_naam
        uit["apparaten"] = len(o.apparaten())
        uit["clients"] = len(o.clients())
        rr = o.rogues()
        uit["rogue_aps"] = None if rr is None else len(rr)
        uit["werkt"] = o.werkt
        uit["ok"] = True
    except om.PinFout as ex:
        uit.update(ok=False, fout=str(ex), vingerafdruk=ex.vingerafdruk)
    except om.OmadaFout as ex:
        uit.update(ok=False, fout=str(ex)[:300], soort=ex.soort)
    finally:
        o.sluit()
    return uit


def main(argv=None):
    a = list(sys.argv[1:] if argv is None else argv)
    cmd = a[0] if a else ""
    if cmd == "probe":
        r = probe(a[1] if len(a) > 1 else None)
    elif cmd == "lees":
        r = lees(a[1] if len(a) > 1 else None)
    elif cmd == "omada":
        r = omada()
    else:
        print(__doc__ or "gebruik: python -m kern.netwerk probe|lees [switchnaam] | omada")
        return 2
    print(json.dumps(r, ensure_ascii=False, indent=1, default=str))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as ex:                      # nooit een traceback met mogelijk gevoelige context: de soort en de melding
        print(json.dumps({"ok": False, "fout": f"{type(ex).__name__}: {str(ex)[:300]}"}, ensure_ascii=False))
        sys.exit(1)
