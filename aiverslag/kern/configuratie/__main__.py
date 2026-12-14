# kern/configuratie/__main__.py — hulpmiddel op de server (ext56), alleen lezen: niets wordt bewaard, werk.db wordt alleen gelezen.
#   cd /opt/aiverslag && set -a && . /etc/aiverslag.env && set +a && venv/bin/python -m kern.configuratie proef
#       haalt config.xml één keer op, maakt er de canonieke vorm van (geredigeerd, zoals de taak) en vergelijkt met de nieuwste
#       bewaarde versie: alleen de PADEN die verschillen (geen waarden), om na te gaan dat er niets vluchtigs overblijft — een uur
#       zonder wijzigingen moet 0 gewijzigde paden geven.
import os
import sys
import json
import sqlite3
import secrets
import zlib

GEBRUIK = "gebruik: python -m kern.configuratie proef"


def _lees_db():
    """(zout, tekst van de nieuwste firewallversie, id, ts) uit werk.db, alleen lezen (mode=ro: geen migratie, geen nieuw bestand)."""
    from .. import werkdb
    p = werkdb.pad()
    if not os.path.exists(p):
        return None, "", None, None
    c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=10)
    try:
        c.execute("PRAGMA query_only=1")
        zout = None
        try:
            r = c.execute("SELECT v FROM meta WHERE k='conf_zout'").fetchone()
            z = json.loads(r[0]) if r else None
            if isinstance(z, str) and len(z) == 64:
                zout = bytes.fromhex(z)
        except (sqlite3.Error, ValueError):
            zout = None
        try:
            r = c.execute("SELECT id, ts, inhoud FROM conf_versie WHERE bron='opnsense' ORDER BY id DESC LIMIT 1").fetchone()
        except sqlite3.Error:
            r = None
        if not r:
            return zout, "", None, None
        return zout, zlib.decompress(r[2]).decode("utf-8", errors="replace"), r[0], r[1]
    finally:
        c.close()


def proef():
    from . import geheim, canon, bronnen
    st = bronnen.opnsense_status()
    if st:
        return {"ok": False, "fout": "configuratiebeheer of de firewall staat uit" if st == "uit" else "geen OPN_URL ingesteld"}
    zout, tekst, vid, ts = _lees_db()
    eigen_zout = zout is None
    red = geheim.Redactor(zout or secrets.token_bytes(32))
    r = bronnen.opnsense(red)
    if r["status"] != "ok":
        return {"ok": False, "fout": r.get("fout")}
    uit = {"ok": True, "regels": len(r["regels"]), "geheimen": red.geheimen}
    if eigen_zout:
        uit["let_op"] = "nog geen zout in werk.db: de merktekens van geheimen verschillen sowieso van een bewaarde versie"
    if not tekst:
        uit["vergeleken_met"] = None
        uit["gewijzigd"] = []
        return uit
    oud, nieuw = canon.regels_van(tekst), r["regels"]
    v = canon.verschil(oud, nieuw, context=0, max_regels=0)
    plus, min_ = set(), set()
    for groep in canon._opcodes(oud, nieuw, 0):
        for tag, i1, i2, j1, j2 in groep:
            if tag == "equal":
                continue
            min_.update(canon.splits(x)[0] for x in oud[i1:i2])
            plus.update(canon.splits(x)[0] for x in nieuw[j1:j2])
    gewijzigd = sorted(p for p in plus & min_)
    uit.update({"vergeleken_met": {"versie": vid, "ts": ts}, "plus": v["plus"], "min": v["min"], "migratie": v["migratie"],
                "gewijzigd": [f"~ {p}" for p in gewijzigd] + [f"+ {p}" for p in sorted(plus - min_)] + [f"- {p}" for p in sorted(min_ - plus)]})
    return uit


def main(argv):
    if len(argv) < 1 or argv[0] != "proef":
        print(GEBRUIK, file=sys.stderr)
        return 2
    try:
        uit = proef()
    except Exception as ex:                              # nooit de tekst van de fout (die kan een waarde bevatten)
        uit = {"ok": False, "fout": f"{type(ex).__name__}"}
    print(json.dumps(uit, ensure_ascii=False, indent=1))
    return 0 if uit.get("ok") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
