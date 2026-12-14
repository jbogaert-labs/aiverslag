# kern/bronnen — OPNsense-bronadapters van ext43 (fase 2): Insight/Netflow, Unbound, WireGuard, OpenVPN, IPsec, IPv6,
# pf_statistics, pfTop, routes, CARP, swap, mbuf, auth-audit, HAProxy, ACME, nginx, Caddy, syslog-instellingen en packet capture
# (+ de bestaande states als toolvorm). Alleen lezen; elke bron heeft een status (ok, recht ontbreekt, plugin ontbreekt …).
from .opnsense import vraag, rijen, BronFout, GeenRecht, NietGeinstalleerd, Onbereikbaar, RaarAntwoord
from .basis import REGISTER, Adapter, alle_status, probe_alle, schoon
from . import adapters  # noqa: F401  (registratie)


def adapter(naam):
    return REGISTER.get(naam)


def _taak(taak, ctx):
    ctx.voortgang("bronnen controleren", 10)
    r = probe_alle()
    return {"ok": r["ok"], "fout": r["fout"], "bronnen": {k: {kk: v.get(kk) for kk in ("ok", "soort_fout", "tip")} for k, v in r["bronnen"].items()}}


def werk_handlers():
    return {"bronnen": _taak}


def werk_plan(nu):
    import time
    from .. import EI, aan, wachtrij
    if not aan("V5_BRONNEN", True):
        return []
    blok = int(nu // (max(1, EI("V5_BRONNEN_INTERVAL_U", 6)) * 3600))      # ext47: minstens 1 u (0 deelde door nul)
    r = wachtrij.voeg_toe("bronnen", sleutel=f"bronnen:{blok}", prio=7, bron="timer", max_s=300, eenmalig=True)
    return ["bronnen"] if r["nieuw"] else []
