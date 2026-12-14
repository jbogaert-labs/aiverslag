# python -m kern.passief meldwachter|proef|status|trap-test|trapproef — ext59:
#   meldwachter        de residente dienst (ExecStart van aiverslag-meldwachter.service)
#   proef              droog: SYSLOG_DIR leesbaar, de trapstand, en per syslogregel het aantal treffers in het laatste uur (besluit 8);
#                      schrijft niets
#   status             de stand van syslog, trap en meldwachter uit pas_bron (zonder community of adressen)
#   trap-test [poort]  stuurt één v2c-trap (coldStart) naar 127.0.0.1 (standaard V5_TRAP_POORT, anders 162) met de eerste community uit
#                      V5_TRAP_COMMUNITY; de community wordt nooit getoond
#   trapproef [poort]  wie luistert al op UDP 162 (voor de installer): één JSON-regel
# Op de server: cd /opt/aiverslag && sudo -u aiverslag venv/bin/python -m kern.passief proef
import os
import sys
import json
import time
import socket


def _env():
    try:
        from ..ipanalyse.__main__ import laad_env
        laad_env()
    except Exception:
        pass


def proef():
    from .. import werkdb
    from . import instellingen, syslog_dir, regels as alle_regels
    from ..ipanalyse import regels as R
    from ..ipanalyse.verzamel import zone
    from .regeldef import host_past, prog_past
    import re
    print("instellingen:", json.dumps(instellingen(), ensure_ascii=False))
    d = syslog_dir()
    if not os.path.isdir(d):
        print(f"syslog: {d} bestaat niet (nvt)")
        bestanden = []
    else:
        try:
            bestanden = sorted(x for x in os.listdir(d) if x.endswith(".log"))
            onleesbaar = [x for x in bestanden if not os.access(os.path.join(d, x), os.R_OK)]
            print(f"syslog: {d}: {len(bestanden)} bestanden" + (f", {len(onleesbaar)} niet leesbaar" if onleesbaar else ", leesbaar"))
            bestanden = [x for x in bestanden if x not in onleesbaar]
        except PermissionError:
            print(f"syslog: {d} niet leesbaar (recht)")
            bestanden = []
    try:
        regels = [x for x in alle_regels() if x["soort"] == "syslog"]
    except Exception as ex:
        print("regels: werk.db niet leesbaar:", type(ex).__name__)
        regels = []
    nu, tz = int(time.time()), zone()
    tel = {x["id"]: 0 for x in regels}
    pat = {x["id"]: re.compile(x["def"]["patroon"], 0 if x["def"].get("hoofdletters") else re.I) for x in regels}
    for naam in bestanden:
        host = naam[:-4]
        try:
            with open(os.path.join(d, naam), "rb") as f:
                f.seek(0, 2)
                f.seek(max(0, f.tell() - 4 * 1024 * 1024))
                ruw = f.read().split(b"\n")[1:]
        except OSError:
            continue
        for r in ruw[-20000:]:
            rec = R.syslog_regel(r.decode("utf-8", "replace"), nu, tz)
            if not rec or rec["ts"] is None or rec["ts"] < nu - 3600:
                continue
            for x in regels:
                if host_past(host, x["def"].get("hosts")) and prog_past(rec["prog"], x["def"].get("prog")) and \
                        pat[x["id"]].search(rec["bericht"][:1024]):
                    tel[x["id"]] += 1
    for x in regels:
        print(f"  {x['id']:18} {x['modus']:6} {tel[x['id']]:6} treffers in het laatste uur  {x['def']['naam']}")
    from .eenheid import trapproef
    print("trap:", json.dumps(trapproef(), ensure_ascii=False))
    print("werk.db:", "aanwezig" if os.path.exists(werkdb.pad()) else "nog niet aangemaakt")
    return 0


def status():
    from . import bronstand
    for b in bronstand():
        d = dict(b["data"])
        d.pop("laatste", None)
        d.pop("afzenders", None)
        print(f"{b['id']:12} {b['status'] or '-':8} ts={b['ts'] or '-'}  {json.dumps(d, ensure_ascii=False)[:600]}")
    return 0


def trap_test(argv):
    from . import trap_poort, _communities, trap
    poort = int(argv[0]) if argv and argv[0].isdigit() else (trap_poort() or 162)
    comm = (_communities() or [b"public"])[0]
    pakket = trap.maak_trap2(comm, "1.3.6.1.6.3.1.1.5.1", uptime=int(time.monotonic() * 100) & 0xFFFFFFFF)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(pakket, ("127.0.0.1", poort))
    print(f"één v2c-trap (coldStart) naar 127.0.0.1:{poort} gestuurd ({len(pakket)} bytes)")
    return 0


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__ or "python -m kern.passief meldwachter|proef|status|trap-test [poort]|trapproef [poort]")
        return 0 if argv else 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "meldwachter":
        from .meldwachter import main as mw
        return mw(rest)
    if cmd == "trapproef":
        from .eenheid import main as tp
        return tp(rest)
    _env()
    if cmd == "proef":
        return proef()
    if cmd == "status":
        return status()
    if cmd == "trap-test":
        return trap_test(rest)
    print("onbekend commando:", cmd, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
