# kern/verrijk — verrijkingen voor de AI-analist (ext43): DNS-over-HTTPS/TLS-detectie, ASN en geolocatie, reverse DNS met
# cache, TLS-vingerafdrukken (JA3), risicoscores en servicebanners (alleen eigen netwerk en eigen WAN). Gedeelde cache in
# werk.db (verrijk_cache) met terugval op het procesgeheugen.
import json, time

_GEHEUGEN = {}


def cache_lees(sleutel):
    nu = int(time.time())
    try:
        from .. import werkdb
        c = werkdb.verbind(timeout=2)
        try:
            r = c.execute("SELECT data, geldig_tot FROM verrijk_cache WHERE sleutel=?", (sleutel,)).fetchone()
        finally:
            c.close()
        if r and r["geldig_tot"] >= nu:
            return json.loads(r["data"]) if r["data"] else None, True
        return None, False
    except Exception:
        v = _GEHEUGEN.get(sleutel)
        if v and v[1] >= nu:
            return v[0], True
        return None, False


def cache_schrijf(sleutel, data, geldig_s):
    nu = int(time.time())
    _GEHEUGEN[sleutel] = (data, nu + int(geldig_s))
    try:
        from .. import werkdb
        c = werkdb.verbind(timeout=2)
        try:
            c.execute("INSERT OR REPLACE INTO verrijk_cache(sleutel, ts, geldig_tot, data) VALUES(?,?,?,?)",
                      (sleutel, nu, nu + int(geldig_s), json.dumps(data, ensure_ascii=False) if data is not None else None))
        finally:
            c.close()
    except Exception:
        pass


def budget_neem(soort, max_dag):
    """Telt één opzoeking voor `soort` vandaag; False als het dagbudget op is."""
    dag = time.strftime("%Y-%m-%d")
    try:
        from .. import werkdb
        c = werkdb.verbind(timeout=3)
        try:
            with werkdb.transactie(c):
                r = c.execute("SELECT n FROM budget_dag WHERE dag=? AND soort=?", (dag, soort)).fetchone()
                n = r["n"] if r else 0
                if n >= max_dag:
                    return False
                c.execute("INSERT INTO budget_dag(dag, soort, n) VALUES(?,?,1) ON CONFLICT(dag, soort) DO UPDATE SET n=n+1", (dag, soort))
                return True
        finally:
            c.close()
    except Exception:
        k = ("budget", dag, soort)
        n = _GEHEUGEN.get(k, 0)
        if n >= max_dag:
            return False
        _GEHEUGEN[k] = n + 1
        return True
