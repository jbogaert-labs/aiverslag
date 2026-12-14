# kern/passief/regex.py — ext59: veilige regex voor syslogregels (§8.4, besluit 34). Een patroon (ook herstel_patroon en uitsluiten)
# moet de statische controle van kern.import_bijsturing.regex_risico halen (geen kwantor op een groep, geen terugverwijzing, geen
# lookaround) en heeft daarbovenop hoogstens ÉÉN onbegrensde kwantor (de foutmelding wijst op .{0,50}). Daarna een proef in een apart
# proces (python -I, harde grens, RLIMIT_CPU): search op giftige teksten van 2048 tekens, ook een tekst uit de letterlijke stukken van
# het patroon zelf ('ab'*1024 voor a.*b.*c). Te traag → ValueError "te traag op een lange regel (risico op ReDoS)".
# proef() toetst een patroon tegen de laatste regels van de syslogbestanden, ook in een apart proces (grens 3 s).
import os
import sys
import json
import random
import subprocess

from .. import BASE

MAX_PATROON = 200
MAX_ONBEGRENSD = 1
PROEF_S = 1.0                          # de giftige proef
REGEL_PROEF_S = 3.0                    # POST meldbeleid/regel/proef
PROEF_REGELS = 2000                    # per bestand
PROEF_BESTANDEN = 10
LENGTE = 2048
TRAAG = "te traag op een lange regel (risico op ReDoS)"

try:
    import re._parser as _sp
    import re._constants as _sc
except ImportError:                    # pragma: no cover
    import sre_parse as _sp
    import sre_constants as _sc
_HERHAAL = tuple(x for x in (_sc.MAX_REPEAT, _sc.MIN_REPEAT, getattr(_sc, "POSSESSIVE_REPEAT", None)) if x is not None)


def _boom(patroon):
    try:
        return _sp.parse(patroon)
    except Exception as ex:
        raise ValueError(f"geen geldige regex: {ex}") from None


def onbegrensd(patroon):
    """Het aantal onbegrensde kwantoren (* + {n,} of een bovengrens > 50) in het patroon."""
    n = [0]

    def loop(sub):
        for op, av in sub:
            if op in _HERHAAL:
                lo, hi, binnen = av
                if hi == _sc.MAXREPEAT or hi > 50:
                    n[0] += 1
                loop(binnen)
            elif op == _sc.SUBPATTERN:
                loop(av[-1])
            elif op == _sc.BRANCH:
                for alt in av[1]:
                    loop(alt)
            elif op == getattr(_sc, "ATOMIC_GROUP", None):
                loop(av)
    loop(_boom(patroon))
    return n[0]


def letterlijk(patroon):
    """De letterlijke stukken van het patroon op het hoogste niveau, in volgorde ('a.*b.*c' → ['a', 'b', 'c'])."""
    stukken, huidig = [], []
    for op, av in _boom(patroon):
        if op == _sc.LITERAL:
            huidig.append(chr(av))
            continue
        if huidig:
            stukken.append("".join(huidig))
            huidig = []
    if huidig:
        stukken.append("".join(huidig))
    return stukken


def giftig(patroon):
    """De giftige teksten (elk 2048 tekens) voor de proef."""
    rnd = random.Random(59)
    teksten = ["a" * LENGTE, "a " * (LENGTE // 2), "0" * LENGTE + "!", "".join(chr(rnd.randint(33, 126)) for _ in range(LENGTE))]
    try:
        lit = letterlijk(patroon)
    except ValueError:
        lit = []
    for deel in ({"".join(lit[:-1]), "".join(lit)} if lit else set()):
        if deel:
            teksten.append((deel * (LENGTE // len(deel) + 1))[:LENGTE])
    return teksten


_PROEF = r'''
import sys, json, re, time, resource
try:
    resource.setrlimit(resource.RLIMIT_CPU, (int(sys.argv[1]) + 1, int(sys.argv[1]) + 2))
except Exception:
    pass
d = json.loads(sys.stdin.read())
p = re.compile(d["patroon"], 0 if d.get("hoofdletters") else re.I)
t0 = time.monotonic()
for t in d["teksten"]:
    p.search(t)
print(json.dumps({"ok": True, "s": time.monotonic() - t0}))
'''


def _proces(code, invoer, grens, args=(), env=None):
    """Draait code in een apart proces (python -I: geen PYTHON*-variabelen, geen eigen map op sys.path) met invoer als JSON op stdin;
    geeft het JSON-antwoord, of None bij een overschreden grens of een fout (het proces wordt dan gedood). env None = alleen PATH."""
    try:
        r = subprocess.run([sys.executable, "-I", "-c", code, str(max(1, int(grens))), *args], input=json.dumps(invoer),
                           capture_output=True, text=True, timeout=grens,
                           env=env if env is not None else {"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    except subprocess.TimeoutExpired:
        return None
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


def controleer(patroon, hoofdletters=False, veld="patroon", proef=True):
    """Het patroon zoals het bewaard mag worden, of ValueError met een Nederlandse tekst (veld vooraan)."""
    if not isinstance(patroon, str):
        raise ValueError(f"{veld}: tekst verwacht")
    p = patroon.strip()
    if not p:
        raise ValueError(f"{veld}: leeg")
    if len(p) > MAX_PATROON:
        raise ValueError(f"{veld}: hoogstens {MAX_PATROON} tekens")
    if any(ord(ch) < 32 for ch in p):
        raise ValueError(f"{veld}: geen controletekens")
    from ..import_bijsturing import regex_risico
    r = regex_risico(p)
    if r:
        raise ValueError(f"{veld}: {r}")
    if onbegrensd(p) > MAX_ONBEGRENSD:
        raise ValueError(f"{veld}: hoogstens {MAX_ONBEGRENSD} onbegrensde kwantor (* of +); gebruik .{{0,50}} in plaats van .* "
                         "(risico op ReDoS)")
    if proef:
        uit = _proces(_PROEF, {"patroon": p, "hoofdletters": hoofdletters, "teksten": giftig(p)}, PROEF_S)
        if not uit or not uit.get("ok"):
            raise ValueError(f"{veld}: {TRAAG}")
    return p


# ---------------------------------------------------------------- POST meldbeleid/regel/proef
_REGELPROEF = r'''
import sys, os, json, re, time, fnmatch, resource
try:
    resource.setrlimit(resource.RLIMIT_CPU, (int(sys.argv[1]), int(sys.argv[1]) + 1))
except Exception:
    pass
sys.path.insert(0, sys.argv[2])
d = json.loads(sys.stdin.read())
from kern import E
from kern.ipanalyse import regels as R
from kern.ipanalyse.verzamel import zone
from kern.passief.veilig import Veilig
map_ = E("SYSLOG_DIR", "/var/log/remote") or "/var/log/remote"
uit = {"ok": True, "treffers": 0, "bestanden": 0, "gelezen": 0, "voorbeelden": []}
if not os.path.isdir(map_):
    print(json.dumps(dict(uit, ok=False, fout="SYSLOG_DIR bestaat niet")))
    sys.exit(0)
p = re.compile(d["patroon"], 0 if d.get("hoofdletters") else re.I)
hosts, progs = d.get("hosts") or ["*"], d.get("prog") or []
tz, nu, v = zone(), int(time.time()), Veilig()
try:
    namen = sorted(n for n in os.listdir(map_) if n.endswith(".log"))
except PermissionError:
    print(json.dumps(dict(uit, ok=False, fout="SYSLOG_DIR niet leesbaar")))
    sys.exit(0)
for naam in namen:
    host = naam[:-4]
    if not any(fnmatch.fnmatchcase(host.lower(), h.lower()) for h in hosts):
        continue
    if uit["bestanden"] >= d["max_bestanden"]:
        break
    pad = os.path.join(map_, naam)
    try:
        with open(pad, "rb") as f:
            f.seek(0, 2)
            n = f.tell()
            f.seek(max(0, n - 1024 * 1024))
            regels = f.read().split(b"\n")[-d["max_regels"] - 1:]
    except OSError:
        continue
    uit["bestanden"] += 1
    for ruw in regels:
        rec = R.syslog_regel(ruw.decode("utf-8", "replace"), nu, tz)
        if not rec:
            continue
        uit["gelezen"] += 1
        if progs and not any(fnmatch.fnmatchcase((rec["prog"] or "").lower(), x.lower()) for x in progs):
            continue
        if p.search(rec["bericht"][:1024]):
            uit["treffers"] += 1
            if len(uit["voorbeelden"]) < 5:
                uit["voorbeelden"].append({"host": host, "regel": v.voorbeeld(rec["bericht"], host, rec["prog"])})
print(json.dumps(uit))
'''


def proef(patroon, hosts=None, prog=None, hoofdletters=False):
    """Het patroon (eerst controleer()) tegen de laatste ≤ 2000 regels per bestand, ≤ 10 bestanden. Geeft {ok, fout?, treffers,
    bestanden, gelezen, voorbeelden}. Een onveilig patroon → {ok: False, fout}; te traag → {ok: False, fout: TRAAG}."""
    from .regeldef import _lijst
    try:
        p = controleer(patroon, hoofdletters)
        hosts_ = _lijst(hosts, "hosts", 10) or ["*"]
        prog_ = _lijst(prog, "prog", 5)
    except ValueError as ex:
        return {"ok": False, "fout": str(ex), "treffers": 0, "bestanden": 0, "voorbeelden": []}
    uit = _proces(_REGELPROEF, {"patroon": p, "hoofdletters": bool(hoofdletters), "hosts": hosts_, "prog": prog_,
                                "max_regels": PROEF_REGELS, "max_bestanden": PROEF_BESTANDEN}, REGEL_PROEF_S, (BASE,),
                 env=dict(os.environ))
    if uit is None:
        return {"ok": False, "fout": TRAAG, "treffers": 0, "bestanden": 0, "voorbeelden": []}
    return uit
