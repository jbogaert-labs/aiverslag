# python -m kern.export --dagen 7 [--anoniem] [--prompts 200] [--uit MAP] [--json]
# Exitcode: 0 = pakket gemaakt, 2 = geblokkeerd door de geheimenscanner, 1 = fout.
import sys, json, argparse


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m kern.export", description="AI-verslag: exportpakket voor analyse en bijsturing")
    p.add_argument("--dagen", type=int, default=7, help="periode in dagen (1–30, standaard 7)")
    p.add_argument("--anoniem", action="store_true", help="publieke IP's → RFC 5737, namen/MAC's/gebruikers/domeinen → pseudoniemen")
    p.add_argument("--prompts", type=int, default=None, help="aantal AI-prompts in de steekproef (standaard V5_EXPORT_PROMPTS = 50)")
    p.add_argument("--uit", default=None, help="map voor het zipbestand (standaard AIV_DATA/export)")
    p.add_argument("--json", action="store_true", help="uitslag als JSON")
    a = p.parse_args(argv)
    try:
        from v2 import kern as k2
        k2.env_laden()
    except Exception:
        pass
    from kern import meet, export
    meet.instrumenteer("cli")

    def vg(fase, pct=None, **k):
        if not a.json:
            print(f"  {fase:16} {'' if pct is None else str(pct) + ' %'}", file=sys.stderr, flush=True)
    try:
        r = export.maak(dagen=a.dagen, anoniem=a.anoniem, prompts=a.prompts, uit=a.uit, voortgang=vg, door="cli")
    except ValueError as ex:
        print(f"fout: {ex}", file=sys.stderr)
        return 1
    except Exception as ex:
        print(f"fout: {type(ex).__name__}: {ex}", file=sys.stderr)
        return 1
    finally:
        meet.flush("cli")
    if a.json:
        print(json.dumps(r, ensure_ascii=False, default=str))
    elif r.get("status") == "klaar":
        print(f"{r['bestand']}  {round(r['bytes'] / 1048576, 2)} MB  sha256 {r['sha256'][:16]}…  ({r['duur_s']} s)")
        for naam, t in sorted((r.get("tellingen") or {}).items()):
            print(f"  {naam:28} {t}")
    else:
        print(r.get("fout") or r.get("status"), file=sys.stderr)
        for b in (r.get("scan") or {}).get("bevindingen", [])[:20]:
            print(f"  {b['bestand']}:{b['regel']}  {b['soort']}  ({b['lengte']} tekens, {b.get('sha256_kort')})", file=sys.stderr)
    return 0 if r.get("status") == "klaar" else 2 if r.get("status") == "geblokkeerd" else 1


if __name__ == "__main__":
    sys.exit(main())
