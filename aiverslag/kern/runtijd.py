# kern/runtijd.py — ext50: de klok van de uurrun. Eén plek die weet wanneer de run begon, wat het doel is (RUN_TARGET_MIN) en
# waar het plafond ligt (RUN_MAX_MIN), zodat jacht, verkenning, onderzoek en verdieping hun werk daarop afstemmen.
#  start()          bij het begin van de uurrun (ext50 omwikkelt collect.run); stop() aan het einde
#  uiterste()       tijdstip waarop het AI-werk moet stoppen: begin + RUN_MAX_MIN − RUN_RESERVE_S (samenvatting, geheugen en
#                   de haakpunten na de run hebben dan nog tijd). Zonder lopende run of met RUN_MAX_MIN=0: oneindig.
#  rest_tot_doel()  seconden tot het doel; verdieping begint alleen aan een taak die daar nog in past.
#  harde_grens()    ext55: begin + RUN_MAX_MIN + RUN_NALOOP_S; geen AI-oproep van de uurrun mag daarna nog lopen (kern/aiwachter).
#  werkfactor(...)  de automatische sturing: na een korte run groeit het werk (tot RUN_GROEI_MAX), na een lange krimpt het (tot 0,25).
import os, time

E = os.environ.get
_S = {"t0": None}
ONEINDIG = float("inf")


def _omgeving_getal(naam, standaard):
    try:
        return float(E(naam) or standaard)
    except ValueError:
        return float(standaard)


def doel_s():
    return max(60.0, _omgeving_getal("RUN_TARGET_MIN", 12) * 60)


def max_s():
    m = _omgeving_getal("RUN_MAX_MIN", 15) * 60
    return max(m, doel_s()) if m > 0 else 0.0


def reserve_s():
    return max(0.0, _omgeving_getal("RUN_RESERVE_S", 120))


def naloop_s():
    return min(1800.0, max(0.0, _omgeving_getal("RUN_NALOOP_S", 120)))


def groei_max():
    return min(3.0, max(1.0, _omgeving_getal("RUN_GROEI_MAX", 2)))


def start(t=None):
    _S["t0"] = float(t or time.time())


def stop():
    _S["t0"] = None


def begin():
    return _S["t0"]


def verstreken(nu=None):
    return ((nu or time.time()) - _S["t0"]) if _S["t0"] else 0.0


def uiterste():
    if not _S["t0"] or not max_s():
        return ONEINDIG
    return _S["t0"] + max_s() - reserve_s()


def harde_grens():
    """ext55: na dit tijdstip loopt er geen AI-oproep van de uurrun meer (begin + plafond + naloop). Zonder run of plafond: oneindig."""
    if not _S["t0"] or not max_s():
        return ONEINDIG
    return _S["t0"] + max_s() + naloop_s()


def begrens(deadline):
    """Een fasedeadline nooit voorbij het plafond van de run."""
    return min(deadline, uiterste())


def rest_tot_doel(nu=None):
    if not _S["t0"]:
        return ONEINDIG
    return _S["t0"] + doel_s() - reserve_s() - (nu or time.time())


def werkfactor(vorige, duur):
    """Nieuwe werkfactor na een run van `duur` seconden. Binnen 0,85–1,15× het doel blijft ze gelijk; daarbuiten beweegt ze naar het
    doel, met hoogstens ×1,5 of ×0,6 per run. Grenzen: 0,25 en RUN_GROEI_MAX."""
    try:
        f = float(vorige)
    except (TypeError, ValueError):
        f = 1.0
    if not duur or duur <= 0:
        return f
    d = doel_s()
    if 0.85 * d <= duur <= 1.15 * d:
        return round(min(groei_max(), max(0.25, f)), 2)
    stap = min(1.5, max(0.6, d / duur))
    return round(min(groei_max(), max(0.25, f * stap)), 2)
