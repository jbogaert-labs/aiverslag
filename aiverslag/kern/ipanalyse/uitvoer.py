# kern/ipanalyse/uitvoer.py — ext57: de CSV van 🔎 IP-analyse. Dezelfde vraag als de lijst (zoek.Vraag, zonder paging), gestreamd:
#  UTF-8 met BOM, scheidingsteken ';', regeleinde CRLF (Excel nl-BE), hoogstens V5_ANALYSE_CSV_MAX rijen, verrijkt per blok van 500.
#   schoon_cel(x)          een cel onschadelijk: formule-injectie (= + - @, ook full-width, na witruimte en na een komma, ook met
#                          aanhalingstekens ertussen), controle-, bidi- en zero-width-tekens weg, \r \n \t → spatie, ≤ 500 tekens;
#                          getallen blijven getallen (§17.B6)
#   antwoord(v, ip, ua)    neemt het CSV-slot (een lease, §17.C13), schrijft de beslislogrij ('gestart') en geeft een CsvAntwoord
#   CsvAntwoord            StreamingResponse die altijd opruimt (vóór het laatste bericht, en als de client afbreekt): sluiten, het slot
#                          vrijgeven, het beslislog aanvullen met rijen/afgekapt/afgebroken — afgeschermd van de annulering, in een thread
# In het beslislog alleen of een filter gezet was (en vaste keuzes zoals groep, periode, bron), nooit adressen of gebruikersnamen.
import io, re, csv, time, threading

from . import log, csv_max
from . import zoek

BOM = "﻿"
MAX_CEL = 500
FORMULE = frozenset("=+-@＝＋－＠")          # ook de full-width vormen
AANHALING = frozenset("\"'‘’‚‛“”„‟＂＇")     # tussen een komma en een formuleteken overgeslagen (§17.B6)
_WEG = frozenset(list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)) + list(range(0x200B, 0x2010)) + [0x2060, 0xFEFF, 0x180E])
# weg uit elke cel: controletekens (C0, DEL, C1), bidi- en zero-width-tekens; als tabel voor str.translate (in C: de CSV schrijft
# miljoenen cellen, en Python per teken kost de GIL die de lijstvragen ernaast nodig hebben)
_WEG_TABEL = dict.fromkeys(sorted(set(range(32)) | {127} | set(range(0x80, 0xA0)) | _WEG))
# een komma, eventueel met witruimte of aanhalingstekens, vóór een formuleteken: daar komt de ' tussen
_NA_KOMMA = re.compile("(,[\\s" + re.escape("".join(sorted(AANHALING))) + "]*)(?=[" + re.escape("".join(sorted(FORMULE))) + "])")
VELDEN = (("naam", "naam"), ("rol", "rol"), ("vlan", "VLAN"), ("land", "land"), ("asn", "AS"), ("vlag", "vlaggen"))
BLOK = 500


class Bezet(Exception):
    """Er loopt al een CSV-download (het slot is genomen)."""


def schoon_cel(x):
    """Een cel voor de CSV (zie de kop van dit bestand). None → ''; int/float blijven getallen."""
    if x is None:
        return ""
    if isinstance(x, bool):
        return "1" if x else "0"
    if isinstance(x, (int, float)):
        return x
    if isinstance(x, (list, tuple, set)):
        x = ", ".join("" if y is None else str(y) for y in x)
    s = str(x).replace("\r", " ").replace("\n", " ").replace("\t", " ").translate(_WEG_TABEL)[:MAX_CEL]
    if s.lstrip()[:1] in FORMULE:                      # het eerste teken dat geen witruimte is
        s = "'" + s
    if "," in s:                                       # na een komma (eventueel met spaties of aanhalingstekens) ook geen formule:
        s = _NA_KOMMA.sub("\\1'", s)                   #  'x,"=1+1' wordt in de CSV "x,""=1+1" en een lezer met ',' maakt daar '=1+1' van
    return s


def _tijd(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(ts))) if ts not in (None, "") else ""
    except (TypeError, ValueError, OverflowError):
        return ""


def kolommen_csv(kols):
    """[(sleutel, titel, soort)]: de kolommen van de groepering en de verrijking bij elke ip- en doelkolom (zonder doel_ip/naar_ip)."""
    bij_doel = {c.get("ip") for c in kols if c["soort"] == "doel"}
    uit = []
    for c in kols:
        uit.append((c["k"], c["l"], c["soort"]))
    for c in kols:
        if c["soort"] in ("ip", "doel") and c["k"] not in bij_doel:
            uit += [(f"{c['k']}_{veld}", f"{c['l']} ({titel})", "lijst" if veld == "vlag" else "tekst") for veld, titel in VELDEN]
    return uit


def waarde(r, k, soort):
    x = r.get(k)
    if soort == "tijd":
        return _tijd(x)
    return x


class _Schrijver:
    def __init__(self):
        self.buf = io.StringIO()
        self.w = csv.writer(self.buf, delimiter=";", lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)

    def regels(self, rijen):
        for r in rijen:
            self.w.writerow([schoon_cel(x) for x in r])
        s = self.buf.getvalue()
        self.buf.seek(0)
        self.buf.truncate()
        return s.encode("utf-8")


# ---------------------------------------------------------------- het CSV-slot: één download tegelijk, een lease (§17.C13)
_SLOT = {"eigenaar": None, "start": 0.0}
_SLOT_LOCK = threading.Lock()


def lease_s():
    return zoek.CSV_TIJD_S + 60


def neem_slot(eigenaar):
    with _SLOT_LOCK:
        if _SLOT["eigenaar"] is not None and time.monotonic() - _SLOT["start"] < lease_s():
            return False
        _SLOT.update(eigenaar=eigenaar, start=time.monotonic())
        return True


def geef_slot(eigenaar):
    with _SLOT_LOCK:
        if _SLOT["eigenaar"] is eigenaar:
            _SLOT.update(eigenaar=None, start=0.0)


def slot_vrij():
    with _SLOT_LOCK:
        return _SLOT["eigenaar"] is None or time.monotonic() - _SLOT["start"] >= lease_s()


# ---------------------------------------------------------------- een download
class Download:
    def __init__(self, v, ip=None, ua=None):
        self.v, self.ip, self.ua = v, ip, ua
        self.eigenaar = object()
        self.rijen, self.afgekapt, self.einde, self.fout = 0, False, False, None
        self.log_id, self._opgeruimd, self._lock = None, False, threading.Lock()
        self.limiet = csv_max()

    def _data(self, stand):
        return {"filters": dict(self.v.filters_log), "groep": self.v.groep, "stand": stand, "rijen": self.rijen,
                "afgekapt": self.afgekapt, "afgebroken": stand == "klaar" and not self.einde, "fout": self.fout}

    def start(self):
        """Vóór de eerste byte: het slot nemen (anders Bezet) en de beslislogrij 'gestart' schrijven."""
        if not neem_slot(self.eigenaar):
            raise Bezet("Er loopt al een CSV-download; probeer het over een minuut opnieuw.")
        try:
            from .. import werkdb
            c = werkdb.verbind(timeout=5)
            try:
                werkdb.beslis_log(c, "csv", f"ipanalyse:{self.v.weergave}", "download", ip=self.ip, ua=self.ua, data=self._data("gestart"))
                self.log_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            finally:
                c.close()
        except BaseException:
            geef_slot(self.eigenaar)
            raise

    def stroom(self):
        """De generator: BOM + kopregel meteen, dan blokken van 500 rijen. Geeft het slot niet vrij (dat doet opruimen)."""
        v = self.v
        kols = kolommen_csv(v.kols)
        sch = _Schrijver()
        yield BOM.encode("utf-8") + sch.regels([[t for _, t, _ in kols]])
        try:
            if not v.leeg:
                sql, par = v.csv_sql(self.limiet + 1)
                cur = v.c.execute(sql, par)
                while not self.afgekapt:
                    blok = cur.fetchmany(BLOK)
                    if not blok:
                        break
                    if self.rijen + len(blok) > self.limiet:
                        blok, self.afgekapt = blok[:self.limiet - self.rijen], True
                    rijen = v.omg.verrijk([v.rij(r) for r in blok], v.kols)
                    self.rijen += len(rijen)
                    yield sch.regels([[waarde(r, k, s) for k, _, s in kols] for r in rijen])
            if self.afgekapt:
                yield sch.regels([[f"… afgekapt na {self.limiet} rijen: kies een kortere periode of een filter"]])
        except Exception as ex:
            self.fout = "tijd" if zoek._afgebroken(ex) else type(ex).__name__
            log("csv:", self.fout)
            tekst = f"de tijd van {zoek.CSV_TIJD_S} s was op" if self.fout == "tijd" else self.fout
            yield sch.regels([[f"… fout: {tekst}"]])
        self.einde = True

    def opruimen(self):
        """Idempotent: de verbinding sluiten, het slot vrijgeven, het beslislog aanvullen (rijen, afgekapt, afgebroken)."""
        with self._lock:
            if self._opgeruimd:
                return
            self._opgeruimd = True
        try:
            self.v.sluit()
        finally:
            geef_slot(self.eigenaar)
        if self.log_id is None:
            return
        try:
            from .. import werkdb
            c = werkdb.verbind(timeout=5)
            try:
                c.execute("UPDATE beslislog SET data=? WHERE rowid=?", (werkdb.js(self._data("klaar")), self.log_id))
            finally:
                c.close()
        except Exception as ex:
            log("csv beslislog:", type(ex).__name__)


def _csv_antwoord_klasse():
    import anyio
    from starlette.concurrency import run_in_threadpool
    from starlette.responses import StreamingResponse

    class CsvAntwoord(StreamingResponse):
        """StreamingResponse die altijd opruimt, afgeschermd van de annulering: vóór het laatste bericht (more_body False), dus nadat
        de generator zijn laatste regel gaf maar voordat de client het einde ziet (een volgende CSV vindt het slot dan vrij), en bij
        afbreken door de client in de finally (opruimen is idempotent). De generator geeft het slot zelf niet vrij (§17.C13)."""

        def __init__(self, inhoud, opruimen, **k):
            super().__init__(inhoud, **k)
            self._opruimen = opruimen

        async def _ruim_op(self):
            with anyio.CancelScope(shield=True):
                await run_in_threadpool(self._opruimen)

        async def __call__(self, scope, receive, send):
            async def zend(bericht):
                if bericht.get("type") == "http.response.body" and not bericht.get("more_body", False):
                    await self._ruim_op()
                await send(bericht)
            try:
                await super().__call__(scope, receive, zend)
            finally:
                await self._ruim_op()
    return CsvAntwoord


def bestandsnaam(weergave):
    return f"aiverslag-{weergave}-{time.strftime('%Y%m%d-%H%M', time.localtime(zoek._nu()))}.csv"


def koppen(weergave):
    return {"Content-Disposition": f'attachment; filename="{bestandsnaam(weergave)}"', "Cache-Control": "no-store"}


MEDIA = "text/csv; charset=utf-8"


def antwoord(v, ip=None, ua=None):
    """Na de controles (filters, herkomst): slot + beslislog, dan het CsvAntwoord. Bezet → de beller geeft 429. Sluit v bij een fout."""
    d = Download(v, ip, ua)
    try:
        d.start()
        return _csv_antwoord_klasse()(d.stroom(), d.opruimen, media_type=MEDIA, headers=koppen(v.weergave))
    except BaseException:
        d.opruimen()
        raise
