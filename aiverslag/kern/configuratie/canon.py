# kern/configuratie/canon.py — de canonieke vorm (ext56): één regel per blad, 'pad = waarde', in een vaste volgorde. Die tekst wordt
# gehasht, bewaard, vergeleken, door de eigen regels doorzocht en getoond. Elke waarde gaat eerst door de Redactor (geheim.py).
#   lijnen_xml(root, redactor, bron)        OPNsense config.xml (zonder vluchtige metadata; herhaalde elementen met een sleutel)
#   lijnen_dict(d, redactor, bron, …)       switch en Omada (dict → regels; vluchtige sleutels weg; MAC-waarden weg)
#   verschil(a, b)                          hunks met sectielabels, tellingen en kale sectienamen
# CANON_VERSIE verhogen als de vorm verandert (dan is de volgende versie een 'formaat', geen wijziging).
import re
import bisect
import difflib

from .geheim import CaptureFout, geheime_broers, is_geheime_naam, is_marker

CANON_VERSIE = 1
MAX_REGELS = 200000
MAX_DIEPTE = 40
KLEIN = 4_000_000                   # tot zoveel (regels a × regels b) in het gewijzigde midden: gewoon SequenceMatcher

# §3.1 vaste vluchtige metadata van OPNsense
_WEG_TOP = ("revision", "lastchange")
_WEG_ACME = ("lastupdate", "statuscode", "statuslastupdate")
_SLEUTEL_KINDEREN = ("name", "descr", "description", "if", "tag", "vlanif", "interface", "hostname", "username", "ssid")
# §3.2 natuurlijke sleutels van lijsten van dicts
SLEUTELS = ("nr", "vid", "naam", "name", "ssidName", "ssid", "networkName", "profileName", "id")
_KAAL = ("nr", "vid")                # poort[3], vlan[10]: zonder 'nr='
_MACACHTIG = re.compile(r"^[0-9A-Fa-f]{2}(?:[-:.]?[0-9A-Fa-f]{2}){5}$")
_SEG_WEG = re.compile(r"[/\[\]=\x00-\x1f\x7f«»]")
_SLEUTELDEEL = re.compile(r"\[[^\]]*\]|#\d+")


def _seg(x, n=60):
    """Een padstuk: nooit '/', '[', ']', '=' of stuurtekens (zodat ' = ' een regel altijd juist splitst)."""
    s = _SEG_WEG.sub("", str(x))
    s = " ".join(s.split())
    return s[:n] or "_"


def splits(regel):
    """'pad = waarde' → (pad, waarde)."""
    p, _, w = regel.partition(" = ")
    return p, w


def kaal(pad):
    """Het pad zonder sleutels en volgnummers."""
    return _SLEUTELDEEL.sub("", pad)


def sectie(pad):
    """§3.3 de kale sectienaam: het eerste padstuk (de eerste twee onder OPNsense/), zonder sleutels."""
    delen = [d for d in kaal(pad).split("/") if d]
    if not delen:
        return ""
    if delen[0] == "OPNsense" and len(delen) > 1:
        return delen[0] + "/" + delen[1]
    return delen[0]


# ---------------------------------------------------------------- §3.1 XML
def _weg(el, diepte, onder_acme):
    tag = el.tag
    if diepte == 1 and tag in _WEG_TOP:
        return True
    if tag in ("created", "updated") and any(isinstance(k.tag, str) and k.tag in ("time", "username") for k in el):
        return True
    if onder_acme and tag.lower() in _WEG_ACME:
        return True
    return False


def lijnen_xml(root, redactor, bron="opnsense", max_regels=MAX_REGELS, max_diepte=MAX_DIEPTE):
    """config.xml (ElementTree-wortel <opnsense>) → canonieke regels. De wortel hoort niet bij de paden; documentvolgorde blijft
    (de volgorde van regels telt). Een naam/waarde-paar (IDS fileTags property/value, Caddy HeaderType/HeaderValue, HAProxy
    *_header_name/*_header_content, HAProxy-ACL cust_hdr*_name/cust_hdr* en url_param/url_param_value …) met een geheime naam in de
    naambroer: de waarde wordt een merkteken (geheim.geheime_broers)."""
    uit = []

    def blad(pad, naam, waarde, geheim=False):
        w = redactor.waarde(bron, pad, naam, waarde, geheim=True) if geheim else redactor.waarde(bron, pad, naam, waarde)
        uit.append(f"{pad} = {w}")
        if len(uit) > max_regels:
            raise CaptureFout("config.xml te groot om te vergelijken")

    def sleutels(groep, pad):
        """Sleutels voor herhaalde elementen met dezelfde tag: uuid[:8] → t=<tracker> → <kind>=<tekst> (uniek) → [n]; dubbel → #n."""
        tekst_van = []
        for el in groep:
            d = {}
            for k in el:
                if isinstance(k.tag, str) and k.tag not in d and len(k) == 0:
                    d[k.tag] = (k.text or "").strip()
            tekst_van.append(d)
        uit_k = []
        for i, el in enumerate(groep):
            k = None
            u = el.attrib.get("uuid")
            if u:
                k = _seg(u, 8)
            elif tekst_van[i].get("tracker"):
                t = _seg(tekst_van[i]["tracker"], 40)
                if redactor.waarde(bron, f"{pad}/{el.tag}/tracker", "tracker", tekst_van[i]["tracker"]) == tekst_van[i]["tracker"]:
                    k = "t=" + t
            if k is None:
                for veld in _SLEUTEL_KINDEREN:
                    w = tekst_van[i].get(veld)
                    if not w or is_geheime_naam(veld):
                        continue
                    if sum(1 for d in tekst_van if d.get(veld) == w) != 1:
                        continue
                    if redactor.waarde(bron, f"{pad}/{el.tag}/{veld}", veld, w) != w or _MACACHTIG.match(w):
                        continue                                  # nooit een (mogelijk) geheim of een MAC in een pad
                    k = veld + "=" + _seg(w, 40)
                    break
            if k is None:
                k = str(i + 1)
            uit_k.append(k)
        gezien = {}
        uit_n = []
        for k in uit_k:
            gezien[k] = gezien.get(k, 0) + 1
            uit_n.append((k, gezien[k]))
        return uit_n

    uuid_sleutel = set()

    def loop(el, pad, diepte, onder_acme, geheim=False):
        if diepte > max_diepte:
            raise CaptureFout("config.xml te diep genest")
        kinderen = [k for k in el if isinstance(k.tag, str) and not _weg(k, diepte + 1, onder_acme or pad == "OPNsense/AcmeClient")]
        tekst = (el.text or "").strip()
        if pad:
            if not kinderen:
                blad(pad, el.tag, tekst, geheim)
            elif tekst:
                blad(pad + "/#tekst", el.tag, tekst, geheim)
            for a in sorted(el.attrib):
                if a == "persisted_at" or (a == "uuid" and id(el) in uuid_sleutel):
                    continue
                blad(f"{pad}/@{_seg(a)}", a, el.attrib[a])
        groepen = {}
        for k in kinderen:
            groepen.setdefault(k.tag, []).append(k)
        segs = {}
        for tag, groep in groepen.items():
            if len(groep) > 1:
                for el_k, (s, n) in zip(groep, sleutels(groep, pad)):
                    if el_k.attrib.get("uuid"):
                        uuid_sleutel.add(id(el_k))           # de uuid is de sleutel: niet nog eens als @uuid
                    segs[id(el_k)] = f"{_seg(tag)}[{s}]" + (f"#{n}" if n > 1 else "")
            else:
                segs[id(groep[0])] = _seg(tag)
        broers = geheime_broers([(k.tag, k.text) for k in kinderen if not any(isinstance(g.tag, str) for g in k)])
        for k in kinderen:
            s = segs[id(k)]
            loop(k, f"{pad}/{s}" if pad else s, diepte + 1, onder_acme or (pad == "OPNsense" and k.tag == "AcmeClient"), k.tag in broers)

    loop(root, "", 0, False)
    return uit


# ---------------------------------------------------------------- §3.2 dict
class Overgedragen:
    """Regels van de vorige versie voor een sectie die nu niet gelezen kon worden (sessie verlopen, deel mislukt): ze komen op dezelfde
    plaats terug. `regels` = [(relatief pad, waarde)] — al geredigeerd (de Redactor laat merktekens ongemoeid). Het relatieve pad
    begint met '/' of '[' (lijstsecties) of is leeg (de regel van de sectie zelf)."""

    def __init__(self, regels):
        self.regels = list(regels)

    @classmethod
    def uit_tekst(cls, tekst, prefix):
        """De regels onder `prefix` (een pad zonder '/' op het einde) uit een bewaarde canonieke tekst."""
        uit = []
        for r in (tekst or "").split("\n"):
            p, w = splits(r)
            if p == prefix or p.startswith(prefix + "/") or p.startswith(prefix + "["):
                uit.append((p[len(prefix):], w))
        return cls(uit)


def _scalair(v):
    return v is None or isinstance(v, (str, int, float, bool))


def _als_tekst(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _natuurlijk(w):
    """Sorteersleutel: getallen als getal (poort 2 voor poort 10), de rest als tekst."""
    return (0, int(w), "") if w.isascii() and w.isdigit() else (1, 0, w.lower() + "\x00" + w)


def lijnen_dict(d, redactor, bron, sleutels=SLEUTELS, weg=(), pad="", max_regels=MAX_REGELS):
    """Een dict (switch, Omada) → canonieke regels: sleutels gesorteerd, geneste dicts met '/', lijsten van dicts met een sleutel
    (de eerste natuurlijke sleutel die elk item uniek heeft; op die sleutel gesorteerd; een gemaskeerde waarde als '#' + 8 hex van een
    HMAC), lijsten van scalars als één regel (≤ 600 tekens). `weg`: vluchtige
    sleutels (hoofdletterongevoelig, zonder '_'). Een waarde die op een MAC-adres lijkt, valt weg (de regel verdwijnt)."""
    wegset = {str(k).lower().replace("_", "") for k in weg}
    uit = []

    def regel(p, naam, w):
        uit.append(f"{p} = {w}")
        if len(uit) > max_regels:
            raise CaptureFout("configuratie te groot om te vergelijken")

    def blad(p, naam, v):
        t = _als_tekst(v).strip()
        if _MACACHTIG.match(t):
            return
        regel(p, naam, redactor.waarde(bron, p, naam, t))

    def loop(x, p, naam, diepte):
        if diepte > MAX_DIEPTE:
            raise CaptureFout("configuratie te diep genest")
        if isinstance(x, Overgedragen):
            for rel, w in x.regels:
                q = (p + rel) if p else rel.lstrip("/")
                laatste = q.rsplit("/", 1)[-1].lstrip("@")
                regel(q, laatste, redactor.waarde(bron, q, kaal(laatste), w))
            return
        if isinstance(x, dict):
            if not x and p:
                regel(p, naam, "")
                return
            for k in sorted(x, key=lambda z: str(z)):
                if str(k).lower().replace("_", "") in wegset:
                    continue
                s = _seg(k)
                loop(x[k], f"{p}/{s}" if p else s, str(k), diepte + 1)
            return
        if isinstance(x, (list, tuple)):
            if not x:
                if p:
                    regel(p, naam, "")
                return
            if all(_scalair(v) for v in x):
                delen = []
                for i, v in enumerate(x):
                    t = _als_tekst(v).strip()
                    if _MACACHTIG.match(t):
                        continue
                    delen.append(redactor.waarde(bron, p, naam, t))
                w = ",".join(delen)
                if len(w) > 600:
                    w = redactor.samenvatting(bron, p, w)
                regel(p, naam, w)
                return
            items = list(x)
            kies = None
            for k in sleutels:
                waarden = []
                for it in items:
                    v = it.get(k) if isinstance(it, dict) else None
                    if not _scalair(v) or v is None or _als_tekst(v).strip() == "":
                        break
                    waarden.append(_als_tekst(v).strip())
                else:
                    if len(set(waarden)) == len(waarden) and not any(_MACACHTIG.match(w) for w in waarden):
                        # nooit een (mogelijk) geheim in een pad: een waarde die de Redactor niet ongemoeid laat, wordt '#' + 8 hex
                        # van een HMAC (zoals de toestellen van Omada) — één gemaskeerde naam zet zo niet de hele lijst op volgorde.
                        # Niet voor 'id' (een ObjectId is bijna altijd gemaskeerd): een lijst met dubbele namen houdt haar volgorde.
                        sleutel = [w if redactor.waarde(bron, f"{p}/{k}", k, w) == w else None for w in waarden]
                        if all(x is not None for x in sleutel) or k != "id":
                            kies = (k, [x if x is not None else "#" + redactor._hmac(bron, f"{p}/{k}", w)[:8]
                                        for x, w in zip(sleutel, waarden)])
                            break
            gezien = {}
            volgorde = range(len(items))
            if kies:                                  # op de sleutel gesorteerd: een toestel dat de volgorde wisselt, is geen wijziging
                volgorde = sorted(volgorde, key=lambda i: _natuurlijk(kies[1][i]))
            for i in volgorde:
                it = items[i]
                if kies:
                    k, waarden = kies
                    s = _seg(waarden[i], 40)
                    s = s if k in _KAAL else f"{_seg(k)}={s}"
                else:
                    s = str(i + 1)
                gezien[s] = gezien.get(s, 0) + 1
                seg = f"[{s}]" + (f"#{gezien[s]}" if gezien[s] > 1 else "")
                q = p + seg
                if isinstance(it, dict) and kies:
                    it = {kk: vv for kk, vv in it.items() if kk != kies[0]}
                loop(it, q, naam, diepte + 1)
            return
        if p:
            blad(p, naam, x)

    loop(d, pad, "", 0)
    return uit


# ---------------------------------------------------------------- §3.3 verschil
def _gemeen_voorvoegsel(a, b):
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    return i


def _lis(paren):
    """De langste stijgende deelrij van de j's in paren (i, j) die op i gesorteerd zijn (geduldsortering, O(n log n))."""
    staart, staart_n, vorige = [], [], [None] * len(paren)
    for n, (_, j) in enumerate(paren):
        k = bisect.bisect_left(staart, j)
        if k == len(staart):
            staart.append(j)
            staart_n.append(n)
        else:
            staart[k] = j
            staart_n[k] = n
        vorige[n] = staart_n[k - 1] if k else None
    uit = []
    n = staart_n[-1] if staart_n else None
    while n is not None:
        uit.append(paren[n])
        n = vorige[n]
    uit.reverse()
    return uit


def _ankerblokken(a, b):
    """Overeenkomende blokken (i, j, n) van a en b zoals een 'patience diff': geankerd op regels die in beide stukken precies één keer
    voorkomen (canonieke regels beginnen met hun pad, dus bijna allemaal), de stukken tussen twee ankers opnieuw zo; een klein stuk of
    een stuk zonder ankers met SequenceMatcher. Bijna lineair: 100 000 regels met duizend verspreide wijzigingen in ruim een seconde."""
    blokken = []
    stapel = [(0, len(a), 0, len(b))]
    while stapel:
        a0, a1, b0, b1 = stapel.pop()
        while a0 < a1 and b0 < b1 and a[a0] == b[b0]:
            blokken.append((a0, b0, 1))
            a0 += 1
            b0 += 1
        while a0 < a1 and b0 < b1 and a[a1 - 1] == b[b1 - 1]:
            a1 -= 1
            b1 -= 1
            blokken.append((a1, b1, 1))
        if a0 >= a1 or b0 >= b1:
            continue
        paren = []
        if (a1 - a0) * (b1 - b0) > 10_000:
            tel_a = {}
            for i in range(a0, a1):
                tel_a[a[i]] = tel_a.get(a[i], 0) + 1
            pos_b = {}
            for j in range(b0, b1):
                pos_b[b[j]] = -1 if b[j] in pos_b else j
            for i in range(a0, a1):
                if tel_a[a[i]] == 1 and pos_b.get(a[i], -1) >= 0:
                    paren.append((i, pos_b[a[i]]))
        if not paren:
            groot = (a1 - a0) * (b1 - b0) > KLEIN       # zonder ankers en groot: autojunk tegen kwadratisch gedrag
            sm = difflib.SequenceMatcher(None, a[a0:a1], b[b0:b1], autojunk=groot)
            blokken.extend((i + a0, j + b0, n) for i, j, n in sm.get_matching_blocks() if n)
            continue
        pi, pj = a0, b0
        for i, j in _lis(paren):
            blokken.append((i, j, 1))
            if pi < i and pj < j:
                stapel.append((pi, i, pj, j))
            pi, pj = i + 1, j + 1
        if pi < a1 and pj < b1:
            stapel.append((pi, a1, pj, b1))
    blokken.sort()
    samen = []
    for i, j, n in blokken:                          # aansluitende blokken samenvoegen (zoals SequenceMatcher ze geeft)
        if samen and samen[-1][0] + samen[-1][2] == i and samen[-1][1] + samen[-1][2] == j:
            samen[-1] = (samen[-1][0], samen[-1][1], samen[-1][2] + n)
        else:
            samen.append((i, j, n))
    samen.append((len(a), len(b), 0))
    return samen


class _Geankerd(difflib.SequenceMatcher):
    """SequenceMatcher met vooraf berekende blokken: get_opcodes en get_grouped_opcodes werken zoals altijd."""

    def __init__(self, a, b):
        self.a, self.b = a, b
        self.matching_blocks = _ankerblokken(a, b)
        self.opcodes = None


def _opcodes(a, b, context):
    """Gegroepeerde opcodes, met het gemeenschappelijke begin en einde vooraf weggeknipt (snel bij een kleine wijziging in een grote
    config). Een groot gewijzigd midden (boven KLEIN) met ankerblokken in plaats van SequenceMatcher: die is daar kwadratisch (een
    config van 100 000 regels met duizend verspreide wijzigingen kostte een halve minuut)."""
    v = _gemeen_voorvoegsel(a, b)
    ra, rb = a[v:], b[v:]
    s = 0
    m = min(len(ra), len(rb))
    while s < m and ra[len(ra) - 1 - s] == rb[len(rb) - 1 - s]:
        s += 1
    ma, mb = ra[:len(ra) - s] if s else ra, rb[:len(rb) - s] if s else rb
    if not ma and not mb:
        return []
    # context rond het midden: tot `context` regels voor en na
    va, vb = max(0, v - context), max(0, v - context)
    ea, eb = min(len(a), v + len(ma) + context), min(len(b), v + len(mb) + context)
    sa, sb = a[va:ea], b[vb:eb]
    if len(ma) * len(mb) > KLEIN:
        sm = _Geankerd(sa, sb)
    else:
        sm = difflib.SequenceMatcher(None, sa, sb, autojunk=False)
    groepen = []
    for g in sm.get_grouped_opcodes(context):
        groepen.append([(tag, i1 + va, i2 + va, j1 + vb, j2 + vb) for tag, i1, i2, j1, j2 in g])
    return groepen


def _label(paden):
    if not paden:
        return ""
    delen = [p.split("/") for p in paden]
    n = 0
    eerste = delen[0]
    while n < len(eerste) and all(len(d) > n and d[n] == eerste[n] for d in delen):
        n += 1
    n = max(1, min(n, 3))
    if n == 1 and len(eerste) > 1 and eerste[0] == "OPNsense":
        n = min(2, len(eerste))
    return "/".join(eerste[:n])


def verschil(a_lines, b_lines, context=3, max_regels=4000):
    """§3.3 het verschil tussen twee canonieke versies (lijsten van regels): {plus, min, secties: [[naam, n]] (≤ 12, kaal), hunks:
    [{sectie: label met sleutels, regels: [[teken, tekst]]}], afgekapt, migratie}."""
    a = list(a_lines or [])
    b = list(b_lines or [])
    plus = mn = 0
    tel = {}
    hunks = []
    n_regels = 0
    afgekapt = False
    alle_paden = []
    for groep in _opcodes(a, b, context):
        regels = []
        paden = []
        for tag, i1, i2, j1, j2 in groep:
            if tag == "equal":
                for r in a[i1:i2]:
                    regels.append([" ", r])
                continue
            if tag in ("replace", "delete"):
                for r in a[i1:i2]:
                    regels.append(["-", r])
                    mn += 1
                    p = splits(r)[0]
                    paden.append(p)
                    s = sectie(p)
                    tel[s] = tel.get(s, 0) + 1
            if tag in ("replace", "insert"):
                for r in b[j1:j2]:
                    regels.append(["+", r])
                    plus += 1
                    p = splits(r)[0]
                    paden.append(p)
                    s = sectie(p)
                    tel[s] = tel.get(s, 0) + 1
        alle_paden.extend(paden)
        if afgekapt:
            continue
        if n_regels + len(regels) > max_regels:
            regels = regels[:max(0, max_regels - n_regels)]
            afgekapt = True
        n_regels += len(regels)
        if regels:
            hunks.append({"sectie": _label(paden), "regels": regels})
    secties = sorted(tel.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    migratie = bool(alle_paden) and all(p.endswith("/@version") for p in alle_paden)
    return {"plus": plus, "min": mn, "secties": [[s, n] for s, n in secties], "hunks": hunks, "afgekapt": afgekapt,
            "migratie": migratie}


def tekst_van(regels):
    return "\n".join(regels)


def regels_van(tekst):
    return [r for r in (tekst or "").split("\n") if r]


def is_merkteken(w):
    return is_marker(w)
