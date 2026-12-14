# kern/export/schema.py — schema.json van het exportpakket: een JSON Schema (2020-12) per bestand en de CREATE TABLE's van
# de brontabellen (uit sqlite_master van de momentopname), zodat een analyse weet wat elk veld betekent.
import json

S, N, I, B, A, O = {"type": "string"}, {"type": ["number", "null"]}, {"type": ["integer", "null"]}, {"type": ["boolean", "null"]}, \
    {"type": ["array", "null"]}, {"type": ["object", "null"]}
T = {"type": ["string", "null"]}


def _obj(props, verplicht=(), extra=True):
    return {"type": "object", "properties": props, "required": list(verplicht), "additionalProperties": extra}


BEWIJS = _obj({"fam": S, "teken": {"enum": ["+", "-", "0", "i"]}, "w": N, "tekst": T, "ts": I, "hard": B, "ref": T, "id": T})

BESTANDEN = {
    "items.jsonl": _obj({"type": {"enum": ["item", "historiek"]}, "cat": S, "key": S, "severity": T, "titel": T, "uitleg": T,
                         "actie_nodig": I, "status": T, "first_seen": I, "last_seen": I, "count": I, "events": I, "total_events": I,
                         "onderzoek": T, "labels": {"type": "array", "items": S}, "oordeel": O}, ["type", "cat", "key"]),
    "oordelen.jsonl": _obj({"type": {"enum": ["oordeel", "log"]}, "key": S, "cat": T, "ts": I, "claim": T, "ernst": N, "vertrouwen": N,
                            "prio": N, "graad": T, "sev_ai": T, "sev_nieuw": T, "reden": T, "bewijs": {"type": ["array", "null"], "items": BEWIJS},
                            "bron": T}, ["type", "key"]),
    "incidenten.jsonl": _obj({"id": S, "ent": T, "soort": T, "titel": T, "eerst": I, "laatst": I, "ernst": N, "vertrouwen": N, "prio": N,
                              "graad": T, "claim": T, "fasen": A, "signalen": A, "bewijs": {"type": ["array", "null"], "items": BEWIJS},
                              "graaf": O, "verhaal": T, "status": T, "label": T, "label_ts": I}, ["id"]),
    "detecties.jsonl": _obj({"sleutel": S, "soort": S, "dev": T, "doel": T, "ernst": N, "vertrouwen": N, "titel": T, "uitleg": T,
                             "bewijs": A, "eerst": I, "laatst": I, "n": I, "status": T, "claim": T, "graad": T}, ["sleutel", "soort"]),
    "blokkades.jsonl": _obj({"type": {"enum": ["stand", "log"]}, "ip": T, "ts": I, "toestand": T, "actie": T, "ok": I}, ["type"]),
    "bewijsmodel.jsonl": _obj({
        "container": _obj({"soort": {"enum": ["oordeel", "incident", "detectie", "extra"]}, "id": S, "claim": T, "groep": T, "ts": I,
                           "ernst": N, "vertrouwen": N, "graad": T, "sev_ai": T, "sev_nieuw": T, "label": T, "bron": T}),
        "bewijs": T, "fam": S, "fam_label": T, "bron": T, "teken": S, "tegenbewijs": B, "gewicht": N, "rel": N, "gewicht_eff": N,
        "rol": {"enum": ["vol", "25%", "genegeerd", "telt_niet"]}, "hard": B, "ref": T, "ts": I, "ts_bron": {"enum": ["stuk", "container"]},
        "feit_id": S}, ["container", "fam", "teken", "gewicht", "rol"]),
    "analist_acties.jsonl": _obj({"run": S, "incident": T, "playbook": T, "stap": I, "soort": S, "tool": T, "args": O,
                                  "tokens": _obj({"in": I, "uit": I}), "runtime_ms": I, "api_calls": I, "resultaat": O, "fout": T}, ["run", "soort"]),
    # ext59: één bestand met vijf soorten regels; 'id' is een getal (melding) of een tekst (beleid, schema, regel), traps hebben er geen
    "meldbeleid.jsonl": _obj({"type": {"enum": ["melding", "beleid", "schema", "regel", "traps"]}, "id": {}, "bron": T, "sleutel": T,
                              "staat": T, "ernst": T, "titel": T, "tekst": T, "toestel": T, "groep": T, "rol": T, "eerst": I, "laatst": I,
                              "opgelost_ts": I, "n": I, "beleid": T, "stap": I, "herhaald": I, "stil_tot": I, "bevestigd_ts": I,
                              "bevestigd_door": T, "data": O,
                              "verzendingen": {"type": ["array", "null"], "items": _obj({"ts": I, "soort": T, "kanaal": T, "stap": I, "ok": I,
                                                                                          "fout": T, "bundel": B})},
                              "naam": T, "actief": I, "volgorde": I, "def": O, "aan_ts": I, "gewijzigd": I, "soort": T, "regelsoort": T,
                              "ingebouwd": I, "geldig": T, "regel": T, "versie": T}, ["type"]),
    "prompts/prompt_NNN.json": _obj({"rol": T, "fase": T, "model": T, "model_echt": T, "ts": I, "ms": O, "tokens": O, "done_reason": T,
                                     "ok": B, "fout": T, "bijsturing": T, "prompt": T, "antwoord": T}, ["rol", "prompt"]),
    "stats.json": {"type": "object"}, "performance.json": {"type": "object"}, "config.json": {"type": "object"},
    "manifest.json": {"type": "object"},
}

TABELLEN = {"verslag": ["approved", "deleted", "normaal", "feedback", "apparaat", "status"],
            "inzicht": ["oordeel", "oordeel_log", "incident", "detectie", "label", "blokkade", "blokkade_log", "bev_item", "meting",
                        "kennis", "bewijs_extra"],
            "werk": ["promptlog", "analist_run", "analist_actie", "analist_bewering", "prestatie", "taak", "pcap", "inspectie",
                     "mb_melding", "mb_verzending", "mb_beleid", "mb_schema", "pas_regel", "pas_trap"]}


def databank(verbindingen):
    """{db: {tabel: CREATE-statement}} voor de exporttabellen (f_<cat> als één voorbeeld)."""
    uit = {}
    for naam, c in verbindingen.items():
        if c is None:
            continue
        d = {}
        try:
            rijen = c.execute("SELECT name, sql FROM sqlite_master WHERE type='table'").fetchall()
        except Exception:
            continue
        f_gezien = False
        for r in rijen:
            t, sql = r[0], r[1]
            if t.startswith("f_") and naam == "verslag":
                if not f_gezien:
                    d["f_<cat>"] = (sql or "").replace(t, "f_<cat>", 1)
                    f_gezien = True
                continue
            if t in TABELLEN.get(naam, []):
                d[t] = sql
        uit[naam] = d
    return uit


def maak(verbindingen):
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "versie": 1, "bestanden": BESTANDEN,
            "databank": databank(verbindingen),
            "noten": {"tijden": "epoch-seconden", "bewijs.teken": "+ voor, - tegen, 0 bron werkt maar zag niets (alleen dreiging), i info",
                      "rol": "vol = sterkste feit van de familie, 25% = 2e/3e ander feit, genegeerd = zelfde feit of > 3e, telt_niet = info of 0 buiten dreiging"}}


def valideer(record, schema):
    """Kleine validator (type, enum, required) — genoeg voor de tests en een zelfcontrole bij het bouwen."""
    fouten = []

    def tp(v, t):
        typen = t if isinstance(t, list) else [t]
        for x in typen:
            if x == "null" and v is None or x == "string" and isinstance(v, str) or x == "boolean" and isinstance(v, bool) \
                    or x == "integer" and isinstance(v, int) and not isinstance(v, bool) \
                    or x == "number" and isinstance(v, (int, float)) and not isinstance(v, bool) \
                    or x == "array" and isinstance(v, list) or x == "object" and isinstance(v, dict):
                return True
        return False

    def loop(v, s, pad):
        if "enum" in s and v not in s["enum"]:
            fouten.append(f"{pad}: {v!r} niet in {s['enum']}")
        if "type" in s and not tp(v, s["type"]):
            fouten.append(f"{pad}: type {type(v).__name__} ≠ {s['type']}")
            return
        if isinstance(v, dict) and s.get("type") in ("object", ["object", "null"]):
            for k in s.get("required", []):
                if k not in v:
                    fouten.append(f"{pad}.{k} ontbreekt")
            for k, sub in s.get("properties", {}).items():
                if k in v and v[k] is not None:
                    loop(v[k], sub, f"{pad}.{k}")
        if isinstance(v, list) and isinstance(s.get("items"), dict):
            for i, x in enumerate(v[:50]):
                loop(x, s["items"], f"{pad}[{i}]")
    loop(record, schema, "$")
    return fouten


def json_bytes(x):
    return json.dumps(x, ensure_ascii=False, indent=1, default=str).encode("utf-8")
