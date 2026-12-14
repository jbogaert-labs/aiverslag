# python -m kern.ipanalyse proef|lees|status — ext57, alleen lezen (besluiten §17.A17):
#   proef   welke bronnen ingesteld en leesbaar zijn (SYSLOG_DIR, journalctl/auth.log, OPN_URL, PVE_URL, werk.db); opent werk.db met mode=ro
#   lees    een droge ronde: leest elke bron vanaf haar cursor, telt en toont de groepen zoals ze bewaard zouden worden; schrijft niets
#   status  de stand per bron uit aanm_bron (werk.db met mode=ro)
# Op de server, als root:
#   cd /opt/aiverslag && sudo venv/bin/python -m kern.ipanalyse proef      (of … status, … lees)
# De CLI laadt de sleutels die nog niet in de omgeving staan uit /etc/aiverslag.env (kern.ENVBESTAND, zoals kern.vroeg; sudo laadt dat
# bestand niet, de units wel met EnvironmentFile). Als root start hij zichzelf opnieuw met runuser als de dienstgebruiker van de werker
# (User= van aiverslag-werker.service, standaard aiverslag), met diens primaire groep en de groepen van 'id -Gn' plus SupplementaryGroups
# van de unit: zo zegt proef wat de werker kan lezen, niet wat root kan. Zonder runuser, zonder de unit of met een groep die niet bestaat:
# een melding, en dan als root. Heeft de unit geen User=, dan draait de werker als root en geldt de uitkomst als root ook voor de werker.
import os
import re
import sys
import json
import shutil
import sqlite3

# De opdrachten en de unit voor de herstart als werker (een test vervangt ze door nepscripts).
RUNUSER = "runuser"
SYSTEMCTL = "systemctl"
WERKER_UNIT = "aiverslag-werker.service"
WERKER_GEBRUIKER = "aiverslag"                       # als systemctl de User= van de unit niet kan tonen
ALS_WERKER = "AIV_IPANALYSE_ALS_WERKER"              # gezet in de herstart: niet nog eens herstarten (een merkteken, geen instelling)
WERKER_IS_ROOT = False                               # de unit heeft geen User=: de werker draait zelf als root (gezet door als_werker)


def laad_env():
    """De sleutels uit kern.ENVBESTAND die nog niet in os.environ staan (dezelfde ontleding als kern.vroeg; laatste waarde wint).
    Geeft het aantal toegevoegde sleutels; zonder leesrecht of zonder bestand: 0."""
    from .. import ENVBESTAND
    w = {}
    try:
        with open(ENVBESTAND, encoding="utf-8", errors="replace") as f:
            for regel in f:
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", regel)
                if m:
                    v = m.group(2)
                    w[m.group(1)] = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'" else v
    except OSError:
        return 0
    n = 0
    for k, v in w.items():
        if k not in os.environ:
            os.environ.setdefault(k, v)
            n += 1
    return n


def _toon(sc, eigenschap):
    """De waarde van een eigenschap van de unit ('' als ze leeg is), of None als systemctl ze niet kon tonen."""
    import subprocess
    try:
        r = subprocess.run([sc, "show", "-p", eigenschap, "--value", WERKER_UNIT], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def als_werker(argv):
    """Als root: dezelfde opdracht opnieuw via runuser als de dienstgebruiker van de werker, met de groepen van de werker. Geeft de
    returncode daarvan, of None als het hier verder moet (geen root, al herstart, de werker draait als root, of een terugval)."""
    import subprocess
    global WERKER_IS_ROOT
    if not hasattr(os, "geteuid") or os.geteuid() != 0 or ALS_WERKER in os.environ:
        return None
    sbin = "/usr/sbin:/sbin:/usr/bin:/bin"                      # sudo zonder secure_path of een PATH zonder sbin
    ru = shutil.which(RUNUSER) or shutil.which(RUNUSER, path=sbin)
    sc = shutil.which(SYSTEMCTL) or shutil.which(SYSTEMCTL, path=sbin)
    terug = "De uitkomst geldt dan voor root, niet voor de werker."
    if not ru:
        print(f"Let op: {RUNUSER} ontbreekt, dus niet herstart als de werker. {terug}")
        return None
    if not sc or _toon(sc, "LoadState") in (None, "", "not-found"):
        print(f"Let op: {WERKER_UNIT} niet gevonden (of systemctl ontbreekt), dus de groepen van de werker zijn onbekend. {terug}")
        return None
    import pwd
    import grp
    gebr = _toon(sc, "User")
    if gebr is None:
        gebr = WERKER_GEBRUIKER
    if gebr in ("", "root", "0"):                     # geen User=: systemd start de werker als root, dus root is hier de juiste blik
        WERKER_IS_ROOT = True
        print(f"{WERKER_UNIT} heeft geen andere User= dan root: de werker draait als root, dus de uitkomst als root geldt ook voor de werker.")
        return None
    try:
        pw = pwd.getpwnam(gebr)
    except KeyError:
        print(f"Let op: de gebruiker {gebr} van {WERKER_UNIT} bestaat niet. {terug}")
        return None
    try:
        prim = grp.getgrgid(pw.pw_gid).gr_name
    except KeyError:
        prim = str(pw.pw_gid)
    try:
        eigen = subprocess.run(["id", "-Gn", gebr], capture_output=True, text=True, timeout=20).stdout.split()
    except (OSError, subprocess.SubprocessError):
        eigen = []
    groepen = list(dict.fromkeys(eigen + (_toon(sc, "SupplementaryGroups") or "").split()))
    weg = []
    for g in groepen:
        try:
            grp.getgrnam(g)
        except KeyError:
            weg.append(g)
    if weg:                                           # runuser zou weigeren; systemd start de werker zo evenmin
        print(f"Let op: de groep {', '.join(weg)} uit SupplementaryGroups van {WERKER_UNIT} bestaat niet (systemd start de werker zo niet), "
              f"dus niet herstart als de werker. {terug}")
        return None
    cmd = [ru, "-u", gebr, "-g", prim] + [x for g in groepen for x in ("-G", g)] + ["--", sys.executable, "-m", "kern.ipanalyse", *argv]
    print(f"als de werker: gebruiker {gebr}, groep {prim}, groepen {' '.join(groepen) or '-'} (zoals {WERKER_UNIT})", flush=True)
    env = dict(os.environ)
    env[ALS_WERKER] = gebr
    try:
        return subprocess.run(cmd, env=env).returncode
    except OSError as ex:
        print(f"Let op: {RUNUSER} kon niet starten ({type(ex).__name__}). {terug}")
        return None


def _ro():
    from .. import werkdb
    p = werkdb.pad()
    if not os.path.exists(p):
        return None
    c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA query_only=1")
    try:
        c.execute("SELECT 1 FROM aanm_bron LIMIT 1")
    except sqlite3.Error:
        c.close()
        return None
    return c


def _tijd(ts):
    import time
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "-"


def proef():
    from .. import E
    from . import instellingen, verzamel
    if hasattr(os, "geteuid") and os.geteuid() == 0 and not WERKER_IS_ROOT:
        print("Let op: dit draait als root. De uitkomst geldt voor root, niet voor de werker (gebruiker aiverslag).")
    print("instellingen:", json.dumps(instellingen(), ensure_ascii=False))
    d = E("SYSLOG_DIR", "/var/log/remote") or "/var/log/remote"
    if not os.path.isdir(d):
        print(f"syslog: {d} bestaat niet (nvt)")
    else:
        try:
            n = len([x for x in os.listdir(d) if x.endswith(".log")])
            onleesbaar = [x for x in os.listdir(d) if x.endswith(".log") and not os.access(os.path.join(d, x), os.R_OK)]
            print(f"syslog: {d}: {n} bestanden" + (f", {len(onleesbaar)} niet leesbaar" if onleesbaar else ", leesbaar"))
        except PermissionError:
            print(f"syslog: {d} niet leesbaar (recht)")
    jc = verzamel.JOURNALCTL or shutil.which("journalctl")
    print("server: journalctl " + ("gevonden" if jc else "ontbreekt") + "; " + verzamel.AUTHLOG + " " +
          ("leesbaar" if os.access(verzamel.AUTHLOG, os.R_OK) else "niet leesbaar of afwezig"))
    print("opnsense/openvpn/portaal/wireguard: " + ("OPN_URL ingesteld" if E("OPN_URL") and E("OPN_KEY") else "geen OPN_URL/OPN_KEY (nvt)"))
    print("proxmox: " + ("PVE_URL ingesteld" if E("PVE_URL") and E("PVE_TOKEN") else "geen PVE_URL/PVE_TOKEN (nvt)"))
    c = _ro()
    print("werk.db: " + ("leesbaar (mode=ro), migratie 9 aanwezig" if c is not None else "nog niet aangemaakt of zonder migratie 9 (de werker maakt ze)"))
    if c is not None:
        c.close()
    return 0


def lees():
    from . import verzamel
    c = _ro()
    if c is None:
        print("werk.db bestaat nog niet of heeft migratie 9 niet: start eerst de werker.")
        return 1
    try:
        uit = verzamel.ronde(c, droog=True)
    finally:
        c.close()
    for b, u in uit.items():
        d = u.get("data") or {}
        print(f"{b:11} {u['status']:7} gelezen {d.get('gelezen', 0):>6}  nieuw {d.get('nieuw', 0):>5}  groepen {d.get('groepen', 0):>5}"
              + (f"  afgekapt {d['afgekapt']}" if d.get("afgekapt") else "") + (f"  ({u['fout']})" if u.get("fout") else ""))
        for k, x in list((u.get("rijen") or {}).items())[:20]:
            uur, _, van, gebr, doel, dienst, methode, res = k
            print(f"    {_tijd(uur)}  {van:>18} → {doel:<16} {dienst:<10} {res:<7} {gebr[:30]:<30} n={x['n']}")
    print("(droog: niets geschreven)")
    return 0


def status():
    from . import bronstand
    c = _ro()
    if c is None:
        print("werk.db bestaat nog niet of heeft migratie 9 niet.")
        return 1
    try:
        for b in bronstand(c):
            print(f"{b['id']:11} {str(b['status']):7} laatst ok {_tijd(b['laatst_ok'])}" + (f"  {b['fout']}" if b["fout"] else "")
                  + (f"\n    tip: {b['tip']}" if b["tip"] else ""))
        n = c.execute("SELECT COUNT(*), COALESCE(SUM(n), 0) FROM aanm").fetchone()
        print(f"aanm: {n[0]} groepen, {n[1]} pogingen")
    finally:
        c.close()
    return 0


def main(argv):
    cmd = argv[0] if argv else ""
    if cmd not in ("proef", "lees", "status"):
        print("gebruik: python -m kern.ipanalyse proef|lees|status")
        return 2
    laad_env()                                       # vóór alles wat instellingen leest
    rc = als_werker([cmd])
    if rc is not None:
        return rc
    return {"proef": proef, "lees": lees, "status": status}[cmd]()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
