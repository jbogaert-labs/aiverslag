# kern/export/teksten.py — vaste teksten van het exportpakket: README.md, de analyse-opdracht (chat-sjabloon) en het
# sjabloon voor bijsturing.json (het formaat dat kern/import_bijsturing.py aanvaardt).
import json

BESTANDEN = [
    ("items.jsonl", "v1-bevindingen (f_<cat>) uit de periode + historiek (bev_item); labels (✓ goedgekeurd, ✕ gewist, normaal, item-label) en het v3-oordeel per item"),
    ("oordelen.jsonl", "v3-oordelen (claim, ernst, vertrouwen, graad, sev_ai → sev_nieuw, reden, bewijs) en de wijzigingen uit oordeel_log (type 'log')"),
    ("incidenten.jsonl", "incidenten met fasen, signalen (ingekort), bewijs, graaf-samenvatting, verhaal en jouw label (terecht/vals/opgelost)"),
    ("detecties.jsonl", "patroon- en v4-detecties met ernst, vertrouwen, bewijs, claim en graad; status 'normaal' = door jou als normaal gemarkeerd"),
    ("blokkades.jsonl", "geblokkeerde eigen toestellen (type 'stand') en het blokkadelog (type 'log')"),
    ("bewijsmodel.jsonl", "één regel per bewijsstuk per oordeel/incident/detectie: bewijs, bron, familie, gewicht, REL, effectief gewicht, rol (vol/25%/genegeerd/telt_niet), tegenbewijs, timestamp"),
    ("analist_acties.jsonl", "elke stap van de AI-analist (fase 2): tool, argumenten, tokens, runtime, API-oproepen, resultaat"),
    ("meldbeleid.jsonl", "ext59: meldingen van het meldbeleid met hun verzendingen (soort, kanaal, stap, ok, foutwoord), de beleiden, de schema's, de syslog- en trapregels en de traps geteld per naam (geen ruwe logregel, voorbeeld, varbinds, afzender of code)"),
    ("prompts/prompt_NNN.json", "steekproef van AI-oproepen: rol, model, duur, tokens, prompt en antwoord"),
    ("stats.json", "runs, fasetijden, AI-statistiek, kalibratie, AI-controle, feeds, bronnen, labels, tellingen"),
    ("performance.json", "API-latenties (OPNsense, Ollama), AI-tijden per rol/model, wachtrijtijden, plannerduur, DB-querytijden, weblatentie"),
    ("config.json", "instellingen zonder geheimen, effectieve drempels, REL, priors, DET_FAM, actieve bijsturing"),
    ("schema.json", "JSON-schema per bestand en de CREATE TABLE's van de brontabellen"),
    ("bijsturing_sjabloon.json", "leeg sjabloon voor het antwoord (bijsturing.json)"),
    ("manifest.json", "bestanden met sha256, regels en bytes; exportmeta; uitslag van de geheimenscan"),
]

OPDRACHT = """Je krijgt een exportpakket van AI-verslag (thuisnetwerk achter OPNsense, lokale AI). Analyseer het en stel een
bijsturing voor in het formaat van bijsturing_sjabloon.json. Werk zo:

1. Vals alarm per detectiesoort en bewijsfamilie: welke incidenten/detecties kregen het label 'vals' of 'normaal', welke
   bewijsfamilies (bewijsmodel.jsonl: fam, rol, gewicht_eff) droegen ze, en welke REL-gewichten of priors dat zouden verhelpen.
2. Gemiste hoog-items: items of incidenten met label 'terecht' die laag of midden bleven; welk bewijs ontbrak of te licht woog.
3. Drempels: zou een andere V3_HOOG_PRIO / V3_MIDDEN_PRIO / V3_INCIDENT_* / V4_* de labels beter volgen? Reken op de gegevens.
4. Prompts en kosten: tokens en duur per rol (performance.json → ai, stats.json → promptlog), afgekapte antwoorden, prompts die
   te lang zijn; stel korte promptfragmenten per rol voor waar dat de kwaliteit aantoonbaar verbetert.
5. Poortwachter: meldingen die je liever niet had gekregen → alleen dempende regels (niet_melden, score_max:N, wacht_min:N).
6. Kennis- en normaal-regels voor terugkerende onschuldige patronen (eigen diensten, beheerverkeer).

Regels: elke wijziging krijgt reason, expected_improvement en confidence (0–1). Verwijs naar pseudoniemen (HOST_003,
198.51.100.7) zoals ze in het pakket staan; die worden bij de import teruggezet. Stel niets voor wat niet uit de gegevens volgt.
"""

SJABLOON = {
    "export": "<id van dit pakket>",
    "knowledge_rules": [{"id": "bs-voorbeeld", "patroon": "rustdesk", "titel": "RustDesk is beheerverkeer", "uitleg": "…", "actie": "",
                         "ernst_max": "laag", "richting": "uit", "reason": "…", "expected_improvement": "…", "confidence": 0.7}],
    "normal_rules": [{"bereik": "apparaat", "ent": "HOST_001", "soort": "jacht:beacon", "titel": "…", "actie": "laag", "reason": "…",
                      "expected_improvement": "…", "confidence": 0.6}],
    "weights": {"REL.extern.dns": {"value": 0.5, "reason": "…", "expected_improvement": "…", "confidence": 0.6}},
    "thresholds": {"V3_HOOG_PRIO": {"value": 5.8, "reason": "…", "expected_improvement": "…", "confidence": 0.6}},
    "prompt_fragments": [{"rol": "samenvatting", "tekst": "…", "reason": "…", "expected_improvement": "…", "confidence": 0.5}],
    "gatekeeper_rules": [{"id": "gk-voorbeeld", "wanneer": {"regel": ["beacon"], "key_prefix": ["zx:beacon:"], "titel_bevat": "…"},
                          "actie": "niet_melden", "verloopt": "2026-12-31", "reason": "…", "expected_improvement": "…", "confidence": 0.6}],
}


def readme(meta, anoniem):
    regels = [f"# AI-verslag exportpakket {meta.get('id')}", "",
              f"Gemaakt {meta.get('gemaakt_iso')} · periode {meta.get('dagen')} dagen · AI-verslag {meta.get('versie')} · "
              f"{'geanonimiseerd' if anoniem else 'NIET geanonimiseerd'} · {meta.get('prompts')} prompts in de steekproef.", "",
              "## Bestanden", ""]
    regels += [f"- `{n}` — {u}" for n, u in BESTANDEN]
    regels += ["", "## Tijden", "", "Alle tijden zijn epoch-seconden (UTC); velden `*_iso` zijn leesbaar in de tijdzone van de server.", ""]
    if anoniem:
        regels += ["## Anonimisering", "",
                   "- Publieke IPv4-adressen zijn vervangen door adressen uit RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24);",
                   "  bij meer dan 762 adressen uit RFC 2544 (198.18.0.0/15), daarna uit 240.0.0.0/4. Publieke IPv6 → 2001:db8::/32 (RFC 3849).",
                   "- Privé-adressen (192.168.x, 10.x, 172.16–31.x, CGNAT, ULA, link-local) zijn ongewijzigd: ze beschrijven de VLAN's.",
                   "- MAC-adressen → MAC_001 …, toestel- en hostnamen → HOST_001 …, gebruikers → USER_001 …",
                   "- Eigen domeinen → EIGEN_001.example; andere domeinen → DOMAIN_001.<tld> met generieke sublabels (www, mail, api …)",
                   "  behouden en andere sublabels als h1, h2 …; bekende infrastructuur (Google, Microsoft, Apple, CDN's …) en domeinen",
                   "  op een dreigingslijst blijven leesbaar.",
                   "- De mapping blijft lokaal op de server (export.map, 0600) en zit niet in dit pakket. Dezelfde echte waarde krijgt",
                   "  over exports heen hetzelfde pseudoniem; een bijsturing mag pseudoniemen gebruiken.", ""]
    regels += ["## Geheimenscan", "", "Elk bestand is vóór het zippen gescand op API-sleutels, JWT's, OAuth-tokens, wachtwoorden,",
               "private keys en certificaten; bij een treffer wordt geen pakket gemaakt.", "",
               "## Analyse-opdracht", "", OPDRACHT, "", "## Formaat van het antwoord (bijsturing.json)", "", "```json",
               json.dumps(SJABLOON, ensure_ascii=False, indent=2), "```", "",
               "Toegestane drempels, families en rollen: zie `config.json` → `bijsturing_whitelist`.", ""]
    return "\n".join(regels)
