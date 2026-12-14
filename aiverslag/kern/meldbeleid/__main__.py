# python -m kern.meldbeleid — ext59: de meldkern vanaf de commandoregel (als de dienstgebruiker, met de env van de dienst).
#   status            het overzicht (kanalen, bronnen, tellers, meldwachter) als JSON
#   proef             wat de volgende tik zou doen (droog: niets schrijven, niets versturen) en de beleiden met hun waarschuwingen
#   tik [--droog]     één tik (zelfde als de meldwachter en de werker)
#   test <kanaal>     een testbericht naar één kanaal (ntfy, telegram, webhook, email, webpush, app)
import json
import sys

from kern import meldbeleid as MB


def main(argv):
    cmd = argv[0] if argv else "status"
    if cmd == "status":
        uit = MB.overzicht()
    elif cmd == "proef":
        from kern.meldbeleid import beheer
        uit = {"tik": MB.tik(droog=True), "beleid": beheer.beleid_lijst(), "instellingen": MB.instellingen()}
    elif cmd == "tik":
        uit = MB.tik(droog="--droog" in argv[1:])
    elif cmd == "test" and len(argv) > 1:
        try:
            uit = MB.test(argv[1])
        except ValueError as ex:
            print(f"fout: {ex}", file=sys.stderr)
            return 2
    else:
        print(__doc__ or "gebruik: python -m kern.meldbeleid status | proef | tik [--droog] | test <kanaal>", file=sys.stderr)
        return 2
    print(json.dumps(uit, ensure_ascii=False, indent=1, default=str))
    return 0 if not (isinstance(uit, dict) and uit.get("fout")) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
