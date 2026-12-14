# kern/bewering.py — hallucinatiecontrole van de AI-analist (ext43). Elke bewering in het verhaal moet aan echte feiten hangen.
# Een bewering {tekst, bron, ts, bewijs: [ids]} is BEWEZEN als:
#   1. ze minstens één bewijs-id noemt en elk id bestaat: E… (bewijs van het incident), X… (extern bewijs), T<n>.<k> (feit uit
#      tool-aanroep n) of P<pcap>.<k> (feit uit een packet capture);
#   2. de bron bestaat en de bron is van minstens één geciteerd feit;
#   3. het tijdstip (epoch of ISO) binnen `tolerantie_s` ligt van het tijdstip van een geciteerd feit (een feit zonder eigen tijd
#      krijgt dat van zijn container: het incident, de tool-aanroep);
#   4. elk IP-adres (ook privé), domein en CVE in de tekst in de geciteerde feiten staat (kern.ioc.onbekend).
# Anders ONBEWEZEN, met de eerste reden. Een bewering wordt nooit stil weggelaten: de GUI toont ze met het label ONBEWEZEN.
import re, time, datetime

from . import ioc

BEWEZEN, ONBEWEZEN = "BEWEZEN", "ONBEWEZEN"
ID_RE = re.compile(r"^(E\d{1,4}|X[0-9a-f]{10}|T\d{1,3}\.\d{1,3}|P[\w-]{1,40}\.\d{1,4})$")


def ts_van(x):
    """Epoch (int/float/cijfers) of ISO 8601 ('2026-10-05T12:00:00Z', '+02:00', '2026-10-05 12:00[:00]' = lokale tijd) → epoch."""
    if x is None or x == "" or isinstance(x, bool):
        return None
    if isinstance(x, (int, float)):
        v = float(x)
        return v / 1000.0 if v > 1e11 else v
    s = str(x).strip()
    if re.fullmatch(r"\d{9,13}(\.\d+)?", s):
        v = float(s)
        return v / 1000.0 if v > 1e11 else v
    s = s.replace("Z", "+00:00")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}", s):
        s += ":00"
    try:
        d = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    if d.tzinfo is None:
        return time.mktime(d.timetuple())
    return d.timestamp()


def iso(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except (TypeError, ValueError):
        return None


def _bronnen(*xs):
    return {str(x).strip().lower() for x in xs if x not in (None, "")}


def index(incident=None, extra=None, tool_feiten=None, pcap_feiten=None):
    """id → {bron, bronnen, ts, tekst, soort}. incident = v3.incident.lees(); extra = bewijs_extra-rijen; tool_feiten en pcap_feiten
    = [{id, tekst, ts, bron, container_ts?}]."""
    idx = {}
    if incident:
        c_ts = incident.get("laatst") or incident.get("ts")
        for b in incident.get("bewijs") or []:
            if b.get("id"):
                idx[b["id"]] = {"bron": b.get("fam"), "bronnen": _bronnen(b.get("fam"), "incident", "bewijsmodel"),
                                "ts": b.get("ts") or c_ts, "tekst": f"{b.get('tekst') or ''} {b.get('ref') or ''}", "soort": "incident"}
    for x in extra or []:
        if x.get("id"):
            idx[x["id"]] = {"bron": x.get("bron"), "bronnen": _bronnen(x.get("bron"), x.get("fam"), "bewijs_extra"),
                            "ts": x.get("ts"), "tekst": f"{x.get('tekst') or ''} {x.get('ref') or ''} {x.get('ent') or ''}", "soort": "extra"}
    for soort, lijst in (("tool", tool_feiten), ("pcap", pcap_feiten)):
        for f in lijst or []:
            if f.get("id"):
                idx[f["id"]] = {"bron": f.get("bron"), "bronnen": _bronnen(f.get("bron"), soort if soort == "pcap" else None),
                                "ts": f.get("ts") or f.get("container_ts"), "tekst": str(f.get("tekst") or ""), "soort": soort}
    return idx


def controleer(bewering, idx, tolerantie_s=300):
    """(status, reden) voor één bewering."""
    from v3 import bewijs as _b
    if not isinstance(bewering, dict):
        return ONBEWEZEN, "geen geldige bewering"
    tekst = str(bewering.get("tekst") or "").strip()
    if not tekst:
        return ONBEWEZEN, "lege bewering"
    ids = bewering.get("bewijs") or []
    if isinstance(ids, str):
        ids = [x for x in re.split(r"[,\s]+", ids) if x]
    ids = [str(i).strip().strip("[]") for i in ids if str(i).strip()][:12]
    if not ids:
        return ONBEWEZEN, "geen bewijs-id"
    for i in ids:
        if i not in idx:
            return ONBEWEZEN, f"onbekend bewijs-id {i[:20]}"
    feiten = [idx[i] for i in ids]
    bron = str(bewering.get("bron") or "").strip().lower()
    if not bron:
        return ONBEWEZEN, "geen bron"
    if not any(bron in f["bronnen"] for f in feiten):
        return ONBEWEZEN, f"bron '{bron[:30]}' hoort bij geen van de geciteerde feiten"
    ts = ts_van(bewering.get("ts"))
    if ts is None:
        return ONBEWEZEN, "geen (geldig) tijdstip"
    fts = [t for t in (ts_van(f["ts"]) for f in feiten) if t is not None]
    if not fts:
        return ONBEWEZEN, "de geciteerde feiten hebben geen tijdstip"
    if min(abs(ts - t) for t in fts) > tolerantie_s:
        return ONBEWEZEN, "tijdstip past bij geen geciteerd feit"
    blob = " ".join(f["tekst"] for f in feiten)
    onb = ioc.onbekend(tekst, blob, domeinen=_b.domeinen, basis=_b.basis)
    if onb:
        return ONBEWEZEN, f"noemt {str(onb[0])[:60]}, dat niet in de geciteerde feiten staat"
    return BEWEZEN, None


def controleer_alle(beweringen, idx, tolerantie_s=300):
    uit = []
    for i, b in enumerate(beweringen or [], 1):
        st, reden = controleer(b, idx, tolerantie_s)
        b = b if isinstance(b, dict) else {"tekst": str(b)}
        ids = b.get("bewijs") or []
        if isinstance(ids, str):
            ids = [x for x in re.split(r"[,\s]+", ids) if x]
        uit.append({"volgnr": i, "tekst": str(b.get("tekst") or "")[:600], "bron": str(b.get("bron") or "")[:60], "ts": b.get("ts"),
                    "ts_epoch": ts_van(b.get("ts")), "bewijs": [str(x)[:40] for x in ids][:12], "status": st, "reden": reden})
    return uit
