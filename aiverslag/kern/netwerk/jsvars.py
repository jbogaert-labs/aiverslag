# kern/netwerk/jsvars.py — leest de `var NAAM = WAARDE;`-blokken uit de webpagina's van een TP-Link Easy Smart-switch, zonder
# JavaScript uit te voeren. Elke *Rpm.htm-pagina begint met een <script> vol declaraties (getallen, tekst, arrays, objecten,
# soms `new Array(...)`), daarna de HTML. Een eenvoudige regex (`var x = ([^;]+);`) breekt op een ';' in een tekst (de
# switchnaam of een VLAN-naam die iedereen op het LAN kan instellen), dus hier een kleine parser die strings, haakjes en
# commentaar respecteert. Wat niet herkend wordt (functie-oproep, optelling …) wordt overgeslagen, nooit uitgevoerd.
# Grenzen tegen een vijandige pagina: grootte, diepte, aantal elementen, lengte van teksten, aantal variabelen.
import re

MAX_BYTES = 512 * 1024
MAX_DIEPTE = 8
MAX_ITEMS = 4096
MAX_TEKST = 4096
MAX_VARS = 600
MAX_PORTEN = 128

_ID = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}")
_LAAG = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_GETAL = re.compile(r"-?(?:0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)")


class Fout(ValueError):
    pass


class _Overslaan(Exception):
    """Een waarde die geen letterlijke waarde is: de declaratie wordt overgeslagen."""


def _controleer(html):
    if not isinstance(html, str):
        html = (html or b"").decode("utf-8", "replace")
    if len(html) > MAX_BYTES:
        raise Fout(f"pagina te groot ({len(html)} bytes)")
    if "\x00" in html:
        raise Fout("pagina bevat NUL-tekens")
    return html.lstrip("﻿")


def tags(html, naam, inhoud=True):
    """[(attributen, inhoud)] van elke <naam …>…</naam> (inhoud=False: alleen de openingstags) — LINEAIR met str.find. Een regex van de vorm '<script[^>]*>(.*?)</script>'
    is kwadratisch op een vijandige pagina ('<script ' × 65536 zonder '>': minuten CPU per leesbeurt)."""
    html = _controleer(html)
    laag, open_, sluit, uit, i = html.translate(_LAAG), "<" + naam, "</" + naam, [], 0     # translate: zelfde lengte (lower() niet altijd)
    while len(uit) < 200:
        i = laag.find(open_, i)
        if i < 0:
            break
        j = i + len(open_)
        if j < len(laag) and laag[j] not in " \t\r\n/>":
            i = j                                       # <scripts>, <scriptx …: geen script-tag
            continue
        k = laag.find(">", j)
        if k < 0:
            break
        if not inhoud:
            uit.append((html[j:k], ""))
            i = k + 1
            continue
        e = laag.find(sluit, k + 1)
        if e < 0:
            break
        uit.append((html[j:k], html[k + 1:e]))
        f = laag.find(">", e)
        if f < 0:
            break
        i = f + 1
    return uit


def scripts(html):
    return [inhoud for _, inhoud in tags(html, "script")]


def lees(html, alleen_eerste=False):
    """{naam: waarde} van alle top-level `var`-declaraties in de <script>-blokken (de eerste declaratie van een naam wint).
    Werpt Fout bij een te grote of ongeldige pagina; een onleesbare waarde wordt overgeslagen (naam ontbreekt dan)."""
    uit = {}
    blokken = scripts(html)
    for blok in blokken[:1] if alleen_eerste else blokken:
        for naam, waarde in _Parser(blok).declaraties():
            if naam not in uit:
                uit[naam] = waarde
            if len(uit) >= MAX_VARS:
                return uit
    return uit


def telling(d, sleutel, standaard=None):
    """Een door de pagina opgegeven aantal (poorten, VLAN's) — begrensd, zodat een vijandige pagina geen enorme lus kan uitlokken."""
    v = d.get(sleutel, standaard) if isinstance(d, dict) else standaard
    if isinstance(v, bool) or not isinstance(v, int):
        if standaard is None:
            raise Fout(f"{sleutel} ontbreekt of is geen geheel getal")
        return standaard
    if not 0 <= v <= MAX_PORTEN:
        raise Fout(f"{sleutel}={v} buiten 0..{MAX_PORTEN}")
    return v


class _Parser:
    def __init__(self, t):
        self.t, self.i, self.n = t, 0, len(t)

    # ------------------------------------------------------------ hulp
    def _wit(self):
        t, n = self.t, self.n
        while self.i < n:
            c = t[self.i]
            if c in " \t\r\n\f\v ﻿":
                self.i += 1
            elif t.startswith("//", self.i):
                j = t.find("\n", self.i)
                self.i = n if j < 0 else j + 1
            elif t.startswith("/*", self.i):
                j = t.find("*/", self.i + 2)
                self.i = n if j < 0 else j + 2
            elif t.startswith("<!--", self.i):
                self.i += 4
            elif t.startswith("-->", self.i):
                self.i += 3
            else:
                break

    def _volgende_puntkomma(self):
        """Naar het einde van de huidige opdracht: de eerste ';' op diepte 0, buiten teksten en commentaar."""
        diepte, t, n = 0, self.t, self.n
        while self.i < n:
            c = t[self.i]
            if c in "\"'`":
                self._tekst_overslaan(c)
                continue
            if t.startswith("//", self.i) or t.startswith("/*", self.i):
                self._wit()
                continue
            if c in "([{":
                diepte += 1
            elif c in ")]}":
                diepte = max(0, diepte - 1)
            elif c == ";" and diepte == 0:
                self.i += 1
                return
            elif c == "\n" and diepte == 0 and self._regel_eindigt():
                self.i += 1
                return
            self.i += 1

    def _regel_eindigt(self):
        """Zonder ';' eindigt een declaratie aan het einde van de regel als de volgende regel met 'var' begint."""
        j = self.i + 1
        while j < self.n and self.t[j] in " \t\r":
            j += 1
        return self.t.startswith("var ", j)

    def _tekst_overslaan(self, q):
        self.i += 1
        while self.i < self.n:
            c = self.t[self.i]
            if c == "\\":
                self.i += 2
                continue
            self.i += 1
            if c == q:
                return

    # ------------------------------------------------------------ declaraties
    def declaraties(self):
        while True:
            self._wit()
            if self.i >= self.n:
                return
            if self.t.startswith("var", self.i) and (self.i + 3 >= self.n or not (self.t[self.i + 3].isalnum() or self.t[self.i + 3] in "_$")):
                self.i += 3
                yield from self._var()
            else:
                self._volgende_puntkomma()

    def _var(self):
        while True:
            self._wit()
            m = _ID.match(self.t, self.i)
            if not m:
                self._volgende_puntkomma()
                return
            naam = m.group(0)
            self.i = m.end()
            self._wit()
            if self.i < self.n and self.t[self.i] == "=":
                self.i += 1
                start = self.i
                try:
                    w = self._waarde(0)
                    self._wit()
                    if self.i < self.n and self.t[self.i] not in ",;\n}":
                        raise _Overslaan()
                    yield naam, w
                except _Overslaan:
                    self.i = start
                    self._volgende_puntkomma()
                    return
                except RecursionError:
                    raise Fout("te diep genest")
            self._wit()
            if self.i < self.n and self.t[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.t[self.i] == ";":
                self.i += 1
            return

    # ------------------------------------------------------------ waarden
    def _waarde(self, diepte):
        if diepte > MAX_DIEPTE:
            raise Fout("te diep genest")
        self._wit()
        if self.i >= self.n:
            raise _Overslaan()
        c = self.t[self.i]
        if c in "\"'":
            return self._tekst(c)
        if c == "[":
            self.i += 1
            return self._lijst(diepte, "]")
        if c == "{":
            return self._object(diepte)
        if self.t.startswith("new", self.i):
            j = self.i + 3
            while j < self.n and self.t[j] in " \t":
                j += 1
            if self.t.startswith("Array", j):
                j += 5
                while j < self.n and self.t[j] in " \t":
                    j += 1
                if j < self.n and self.t[j] == "(":
                    self.i = j + 1
                    return self._lijst(diepte, ")")
            raise _Overslaan()
        m = _GETAL.match(self.t, self.i)
        if m and m.group(0) not in ("-", "."):
            self.i = m.end()
            s = m.group(0)
            if self.i < self.n and (self.t[self.i].isalpha() or self.t[self.i] in "_$"):
                raise _Overslaan()
            neg = s.startswith("-")
            k = s[1:] if neg else s
            if len(k) > 40:
                raise _Overslaan()                           # geen echt getal van de switch; int() van > 4300 cijfers werpt zelfs
            if k[:2].lower() == "0x":
                v = int(k, 16)
            elif re.fullmatch(r"\d+", k):
                v = int(k)
            else:
                v = float(k)
            return -v if neg else v
        m = _ID.match(self.t, self.i)
        if m:
            w = m.group(0)
            if w in ("true", "false", "null", "undefined"):
                self.i = m.end()
                return {"true": True, "false": False}.get(w)
        raise _Overslaan()

    def _tekst(self, q):
        self.i += 1
        uit = []
        t, n = self.t, self.n
        while self.i < n:
            c = t[self.i]
            if c == q:
                self.i += 1
                # surrogaatparen (\uD83D\uDE00) samenvoegen, losse surrogaten → U+FFFD: anders faalt elke latere encode (opslag, JSON)
                return "".join(uit).encode("utf-16", "surrogatepass").decode("utf-16", "replace")
            if c == "\n":
                raise _Overslaan()
            if c == "\\":
                if self.i + 1 >= n:
                    raise _Overslaan()
                e = t[self.i + 1]
                if e == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", t[self.i + 2:self.i + 4]):
                    uit.append(chr(int(t[self.i + 2:self.i + 4], 16)))
                    self.i += 4
                elif e == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", t[self.i + 2:self.i + 6]):
                    uit.append(chr(int(t[self.i + 2:self.i + 6], 16)))
                    self.i += 6
                else:
                    uit.append({"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}.get(e, e))
                    self.i += 2
            else:
                uit.append(c)
                self.i += 1
            if len(uit) > MAX_TEKST:
                raise Fout("tekst te lang")
        raise _Overslaan()

    def _lijst(self, diepte, sluit):
        uit = []
        while True:
            self._wit()
            if self.i >= self.n:
                raise _Overslaan()
            if self.t[self.i] == sluit:
                self.i += 1
                return uit
            uit.append(self._waarde(diepte + 1))
            if len(uit) > MAX_ITEMS:
                raise Fout("te veel elementen")
            self._wit()
            if self.i < self.n and self.t[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.t[self.i] == sluit:
                self.i += 1
                return uit
            raise _Overslaan()

    def _object(self, diepte):
        self.i += 1
        uit = {}
        while True:
            self._wit()
            if self.i >= self.n:
                raise _Overslaan()
            c = self.t[self.i]
            if c == "}":
                self.i += 1
                return uit
            if c in "\"'":
                k = self._tekst(c)
            else:
                m = _ID.match(self.t, self.i) or re.compile(r"\d+").match(self.t, self.i)
                if not m:
                    raise _Overslaan()
                k = m.group(0)
                self.i = m.end()
            self._wit()
            if self.i >= self.n or self.t[self.i] != ":":
                raise _Overslaan()
            self.i += 1
            uit[k] = self._waarde(diepte + 1)
            if len(uit) > MAX_ITEMS:
                raise Fout("te veel sleutels")
            self._wit()
            if self.i < self.n and self.t[self.i] == ",":
                self.i += 1
                continue
            if self.i < self.n and self.t[self.i] == "}":
                self.i += 1
                return uit
            raise _Overslaan()
