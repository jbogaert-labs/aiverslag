# kern/verrijk/tls.py — TLS-vingerafdrukken (JA3) en eenvoudige kenmerken van een ClientHello: geen SNI, oude TLS, zeldzaam op
# dit toestel, en een treffer op een lijst van gekende kwaadaardige JA3-hashes (tabel `ja3` in intel.db als die er is).
from ..pcap.ontleed import ja3_van, client_hello, tls_versie  # noqa: F401


def ja3(hello):
    return ja3_van(hello)


def laad_lijst():
    try:
        from v4 import intel
        c = intel.db()
        try:
            if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ja3'").fetchone():
                return {}
            return {r["md5"]: dict(r) for r in c.execute("SELECT * FROM ja3")}
        finally:
            c.close()
    except Exception:
        return {}


_LIJST = {"t": 0, "d": {}}


def beoordeel(fp, gezien_op_toestel=0):
    import time
    if time.time() - _LIJST["t"] > 600:
        _LIJST.update(t=time.time(), d=laad_lijst())
    md5 = fp.get("ja3_md5")
    slecht = _LIJST["d"].get(md5)
    versie = str(fp.get("versie") or "")
    return {"ja3_md5": md5, "geen_sni": not fp.get("sni"), "oude_tls": versie in ("TLS 1.0", "TLS 1.1", "SSL 3.0"),
            "zeldzaam": gezien_op_toestel <= 1, "bekend_slecht": bool(slecht), "label": (slecht or {}).get("label")}
