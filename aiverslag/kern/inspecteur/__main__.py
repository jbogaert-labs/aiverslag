# python -m kern.inspecteur wrapper linux|windows   → de ForceCommand-wrapper op stdout (om op de host te zetten)
# python -m kern.inspecteur sleutel                 → maakt (indien nodig) de SSH-sleutel van de inspecteur en toont de publieke sleutel
# python -m kern.inspecteur hosts                   → de hostprofielen
import sys, json


def main(argv=None):
    a = list(sys.argv[1:] if argv is None else argv)
    from . import wrapper, transport, profielen
    if a[:1] == ["wrapper"] and len(a) == 2 and a[1] in ("linux", "proxmox", "windows"):
        sys.stdout.write(wrapper.windows() if a[1] == "windows" else wrapper.linux())
        return 0
    if a[:1] == ["sleutel"]:
        s = transport.sleutel(maak=True)
        print(s["publiek"])
        print(s["vingerafdruk"], file=sys.stderr)
        return 0
    if a[:1] == ["hosts"]:
        print(json.dumps(profielen.lijst(), indent=1, ensure_ascii=False, default=str))
        return 0
    print(__doc__ or "gebruik: python -m kern.inspecteur wrapper linux|windows | sleutel | hosts", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
