# v2/kern.py — gedeelde kern van Inzicht (AI-verslag v2 + v3): paden, instellingen, databanken, tijd en statistiek.
#  - inzicht.db is van v2 alleen (WAL); verslag2.db van v1 wordt uitsluitend ALLEEN-LEZEN geopend.
#  - Alles werkt ook zonder v1-databank of zonder netwerk: functies geven dan lege resultaten terug.
import os, re, sys, json, math, time, fcntl, sqlite3, ipaddress, contextlib
from collections import Counter

APPVERSIE = "67.0"                     # ext42–ext44: export/bijsturing, AI-analist, inspecteur · ext45 switch/AP · ext46 Android · ext47 afronding · ext48 toegang van buitenaf, AI-pijplijn · ext49 onderhoud en bewaking · ext50 verdieping · ext51 lessen uit de export · ext52 naspeeltests en consolidatie · ext53 bewaking (WhatsUp Gold fase 1) · ext54 prestaties (fase 2) · ext55 ontdekking, rollen en kaart (fase 3), AI-wachter · ext56 configuratiebeheer (fase 4) · ext57 IP-analyse (aanmeldingen en verbindingen) · ext58 minder vals alarm (beheertoestellen, HA-VIP's, verhaalcontrole) · ext59 meldingsbeleid en passieve monitors · ext60 derde nazicht (claims, CDN-lijsten, kortere AI-stappen, schijfwachter) · ext61 toegang na Authentik, vlotte herstart · ext62 rustige meldingen (meldfilter) · ext63 minder troep (tegelijk plat, al lang plat, geleerde ruis) · ext64 klaar voor publiek (Over & updates, EN/NL) · ext66 🔄 Updates en 🐞 Crashrapporten · ext67 schakelaar V1/V2
SCHEMAVERSIE = 5

BASE = os.environ.get("AIV_DIR", "/opt/aiverslag")
ENVBESTAND = os.environ.get("AIV_ENV", "/etc/aiverslag.env")
try:                                   # ext40: gegevens los van de code (AIV_DATA); verslag2.db volgt DB zoals in collect.py
    from kern import vroeg as _vroeg
except ImportError:
    def _vroeg(k):
        return os.environ.get(k) or None
OPSLAG = _vroeg("AIV_DATA") or BASE
DB = os.path.join(OPSLAG, "inzicht.db")
DB1 = _vroeg("DB") or os.path.join(OPSLAG, "verslag2.db")
DATA = os.path.join(OPSLAG, "inzicht.d")
FEEDS = _vroeg("FEED_DIR") or os.path.join(OPSLAG, "feeds")

SEV = ("laag", "midden", "hoog")
IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")

# ---------------------------------------------------------------- instellingen
_ENV_OK = False


def env_laden():
    """Leest /etc/aiverslag.env aan voor waarden die nog niet in de omgeving staan (de webdienst heeft
    niet altijd alles). Laatste waarde wint, net als bij systemd. Zet ook de tijdzone (TZ)."""
    global _ENV_OK
    if _ENV_OK:
        return
    _ENV_OK = True
    gevonden = {}
    try:
        with open(ENVBESTAND, encoding="utf-8", errors="replace") as f:
            for regel in f:
                regel = regel.strip()
                if not regel or regel.startswith("#") or "=" not in regel:
                    continue
                k, v = regel.split("=", 1)
                k = k.strip()
                if k.startswith("export "):
                    k = k[7:].strip()
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
                    v = v[1:-1]
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k):
                    gevonden[k] = v
    except OSError:
        pass
    for k, v in gevonden.items():
        os.environ.setdefault(k, v)
    try:
        time.tzset()
    except Exception:
        pass


def E(k, d=None):
    env_laden()
    _bs_env()
    v = os.environ.get(k)
    return d if v is None or v == "" else v


def EI(k, d):
    try:
        return int(float(E(k, d)))
    except (TypeError, ValueError):
        return d


def EF(k, d):
    try:
        return float(E(k, d))
    except (TypeError, ValueError):
        return d


def aan(k, d=True):
    v = str(E(k, "1" if d else "0")).strip().lower()
    return v not in ("0", "nee", "no", "false", "uit", "off")


def _bs_env():
    """ext42: drempels uit de actieve bijsturing (kern._bijsturing_env, hoogstens elke 2 s een stat)."""
    try:
        import kern as _k
        _k._bijsturing_env()
    except Exception:
        pass


# ---------------------------------------------------------------- tijd
def nu():
    v = os.environ.get("INZ_NU")          # alleen voor tests: gesimuleerde tijd
    return int(float(v)) if v else int(time.time())


def dag(ts=None):
    env_laden()
    return time.strftime("%Y-%m-%d", time.localtime(nu() if ts is None else ts))


def uur(ts=None):
    env_laden()
    return time.localtime(nu() if ts is None else ts).tm_hour


def dagstart(d):
    env_laden()
    return int(time.mktime(time.strptime(d, "%Y-%m-%d")))


def dag_plus(d, n):
    """Kalenderdag n dagen na d (n mag negatief zijn); veilig rond zomer-/wintertijd."""
    return dag(dagstart(d) + 43200 + n * 86400)


def tijdstip(ts, met_dag=True):
    if not ts:
        return "-"
    env_laden()
    return time.strftime("%d/%m %H:%M" if met_dag else "%H:%M", time.localtime(ts))


def duur(s):
    s = int(max(0, s or 0))
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{round(s / 60)} min"
    if s < 172800:
        return f"{round(s / 3600)} u"
    return f"{round(s / 86400)} dagen"


def geleden(ts):
    if not ts:
        return "nooit"
    return duur(nu() - ts) + " geleden"


# ---------------------------------------------------------------- logging
def log(*a):
    print("inzicht:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- databanken
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS steekproef(ts INTEGER PRIMARY KEY, states INTEGER, totaal INTEGER, flows INTEGER, duur_ms INTEGER, fout TEXT);
CREATE TABLE IF NOT EXISTS dev_uur(dev TEXT, dag TEXT, uur INTEGER, n INTEGER DEFAULT 0, flows REAL DEFAULT 0, ext REAL DEFAULT 0,
  dns REAL DEFAULT 0, dns_ext REAL DEFAULT 0, lan REAL DEFAULT 0, landen REAL DEFAULT 0, p2p REAL DEFAULT 0, inkomend REAL DEFAULT 0,
  up REAL DEFAULT 0, down REAL DEFAULT 0, PRIMARY KEY(dev, dag, uur)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS dev_uur_dag ON dev_uur(dag);
CREATE TABLE IF NOT EXISTS land_dag(dag TEXT, land TEXT, richting TEXT, flows INTEGER DEFAULT 0, ips INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0,
  PRIMARY KEY(dag, land, richting)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS land_eerst(land TEXT PRIMARY KEY, eerst INTEGER, laatst INTEGER, flows INTEGER DEFAULT 0, devs TEXT);
CREATE TABLE IF NOT EXISTS dev_land(dev TEXT, land TEXT, eerst INTEGER, laatst INTEGER, flows INTEGER DEFAULT 0, dagen INTEGER DEFAULT 0,
  laatste_dag TEXT, PRIMARY KEY(dev, land)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dev_asn(dev TEXT, asn INTEGER, naam TEXT, eerst INTEGER, laatst INTEGER, flows INTEGER DEFAULT 0,
  PRIMARY KEY(dev, asn)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS paar(src TEXT, dst TEXT, poort INTEGER, proto TEXT, src_net TEXT, dst_net TEXT, eerst INTEGER, laatst INTEGER,
  n INTEGER DEFAULT 0, dagen INTEGER DEFAULT 0, laatste_dag TEXT, status TEXT DEFAULT 'nieuw', PRIMARY KEY(src, dst, poort, proto)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS inkomend(fwd TEXT, dag TEXT, flows INTEGER DEFAULT 0, bronnen INTEGER DEFAULT 0, dreiging INTEGER DEFAULT 0,
  bytes INTEGER DEFAULT 0, PRIMARY KEY(fwd, dag)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS in_bron(fwd TEXT, ip TEXT, land TEXT, eerst INTEGER, laatst INTEGER, n INTEGER DEFAULT 0, dreiging TEXT,
  PRIMARY KEY(fwd, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dreiging_contact(dev TEXT, ip TEXT, lijst TEXT, richting TEXT, poort INTEGER, land TEXT, eerst INTEGER,
  laatst INTEGER, n INTEGER DEFAULT 0, PRIMARY KEY(dev, ip, richting)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dns_ext(dev TEXT, server TEXT, soort TEXT, eerst INTEGER, laatst INTEGER, n INTEGER DEFAULT 0,
  PRIMARY KEY(dev, server, soort)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS p2p(dev TEXT, dag TEXT, metingen INTEGER DEFAULT 0, PRIMARY KEY(dev, dag)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bev(dag TEXT, cat TEXT, key TEXT, sev INTEGER, ev INTEGER DEFAULT 0, runs INTEGER DEFAULT 0, titel TEXT,
  actie INTEGER DEFAULT 0, ls INTEGER DEFAULT 0, PRIMARY KEY(dag, cat, key)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS bev_key ON bev(key);
CREATE TABLE IF NOT EXISTS bev_item(cat TEXT, key TEXT, eerst INTEGER, laatst INTEGER, dagen INTEGER DEFAULT 0, max_sev INTEGER DEFAULT 0,
  titel TEXT, devs TEXT, laatste_dag TEXT, PRIMARY KEY(cat, key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meting(m TEXT, ts INTEGER, v REAL, PRIMARY KEY(m, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS gebeurtenis(id INTEGER PRIMARY KEY, ts INTEGER, soort TEXT, sleutel TEXT, tekst TEXT, data TEXT, UNIQUE(soort, sleutel));
CREATE INDEX IF NOT EXISTS geb_ts ON gebeurtenis(ts);
CREATE TABLE IF NOT EXISTS risico(dev TEXT PRIMARY KEY, ts INTEGER, score REAL, rang INTEGER, delen TEXT, gedrag REAL, gedrag_tekst TEXT,
  p2p INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS risico_dag(dag TEXT, dev TEXT, score REAL, rang INTEGER, gedrag REAL, PRIMARY KEY(dag, dev)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bloot_dag(dag TEXT PRIMARY KEY, ts INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS digest(dag TEXT PRIMARY KEY, ts INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS score_dag(dag TEXT PRIMARY KEY, ts INTEGER, score INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS kennis(id TEXT PRIMARY KEY, patroon TEXT, titel TEXT, uitleg TEXT, actie TEXT, ernst_max TEXT, richting TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS kennis_stat(id TEXT PRIMARY KEY, aan INTEGER DEFAULT 1, hits INTEGER DEFAULT 0, laatst INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS eigen(id INTEGER PRIMARY KEY, waarde TEXT UNIQUE, label TEXT, soort TEXT DEFAULT 'eigen', ts INTEGER);
-- v3: extra bronnen
CREATE TABLE IF NOT EXISTS dns_q(ts INTEGER, dev TEXT, dom TEXT, typ TEXT, rcode TEXT, blok INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS dns_q_ts ON dns_q(ts);
CREATE INDEX IF NOT EXISTS dns_q_dev ON dns_q(dev, ts);
CREATE TABLE IF NOT EXISTS dns_dom(dom TEXT PRIMARY KEY, basis TEXT, eerst INTEGER, laatst INTEGER, n INTEGER DEFAULT 0, nx INTEGER DEFAULT 0,
  blok INTEGER DEFAULT 0, devs TEXT, ndevs INTEGER DEFAULT 0, dagen INTEGER DEFAULT 0, laatste_dag TEXT);
CREATE INDEX IF NOT EXISTS dns_dom_basis ON dns_dom(basis);
CREATE TABLE IF NOT EXISTS dns_dag(dag TEXT, dev TEXT, n INTEGER DEFAULT 0, nx INTEGER DEFAULT 0, blok INTEGER DEFAULT 0, nieuw INTEGER DEFAULT 0,
  PRIMARY KEY(dag, dev)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS fw_log(uur INTEGER, src TEXT, dst TEXT, dport INTEGER, proto TEXT, actie TEXT, richting TEXT, intf TEXT, label TEXT,
  n INTEGER DEFAULT 0, eerst INTEGER, laatst INTEGER, PRIMARY KEY(uur, src, dst, dport, proto, actie)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS fw_log_src ON fw_log(src, uur);
CREATE INDEX IF NOT EXISTS fw_log_laatst ON fw_log(laatst);
CREATE TABLE IF NOT EXISTS cs_alert(id TEXT PRIMARY KEY, ts INTEGER, scenario TEXT, ip TEXT, land TEXT, asn TEXT, n INTEGER, beslissing TEXT,
  eigen INTEGER DEFAULT 0, bericht TEXT);
CREATE INDEX IF NOT EXISTS cs_alert_ip ON cs_alert(ip);
CREATE TABLE IF NOT EXISTS zen_rec(dag TEXT, soort TEXT, dev TEXT, dst TEXT, poort INTEGER, app TEXT, host TEXT, cat TEXT, blok INTEGER DEFAULT 0,
  dreiging INTEGER DEFAULT 0, n INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0, eerst INTEGER, laatst INTEGER,
  PRIMARY KEY(dag, soort, dev, dst, poort, host)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS zen_rec_dst ON zen_rec(dst);
CREATE INDEX IF NOT EXISTS zen_rec_dev ON zen_rec(dev);
-- v3: bestemmingen en apps per toestel
CREATE TABLE IF NOT EXISTS contact(dev TEXT, ip TEXT, poort INTEGER, proto TEXT, richting TEXT, eerst INTEGER, laatst INTEGER, n INTEGER DEFAULT 0,
  up INTEGER DEFAULT 0, down INTEGER DEFAULT 0, land TEXT, asn INTEGER, app TEXT, PRIMARY KEY(dev, ip, poort, proto, richting)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS contact_ip ON contact(ip);
CREATE INDEX IF NOT EXISTS contact_laatst ON contact(laatst);
CREATE TABLE IF NOT EXISTS contact_uur(dev TEXT, dag TEXT, uur INTEGER, ip TEXT, poort INTEGER, up INTEGER DEFAULT 0, land TEXT, asn INTEGER,
  PRIMARY KEY(dev, dag, uur, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS app_dag(dag TEXT, dev TEXT, app TEXT, flows INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0, PRIMARY KEY(dag, dev, app)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS app_eerst(dev TEXT, app TEXT, eerst INTEGER, laatst INTEGER, PRIMARY KEY(dev, app)) WITHOUT ROWID;
-- v3: detecties, oordelen, conflicten, oorzaken, verbanden, incidenten
CREATE TABLE IF NOT EXISTS detectie(sleutel TEXT PRIMARY KEY, soort TEXT, dev TEXT, doel TEXT, ernst REAL, vertrouwen REAL, titel TEXT,
  uitleg TEXT, bewijs TEXT, eerst INTEGER, laatst INTEGER, n INTEGER DEFAULT 1, status TEXT DEFAULT 'open');
CREATE INDEX IF NOT EXISTS detectie_dev ON detectie(dev, laatst);
CREATE TABLE IF NOT EXISTS oordeel(key TEXT PRIMARY KEY, cat TEXT, ts INTEGER, titel TEXT, claim TEXT, ernst REAL, vertrouwen REAL, prio REAL,
  graad TEXT, sev_ai TEXT, sev_nieuw TEXT, reden TEXT, bewijs TEXT, entiteiten TEXT, oorzaak TEXT, conflict TEXT, regel TEXT, bron TEXT);
CREATE TABLE IF NOT EXISTS oordeel_log(ts INTEGER, key TEXT, claim TEXT, sev_ai TEXT, sev_nieuw TEXT, ernst REAL, vertrouwen REAL,
  PRIMARY KEY(ts, key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS conflict(id TEXT PRIMARY KEY, ts INTEGER, eerst INTEGER, soort TEXT, a_key TEXT, b_key TEXT, a TEXT, b TEXT,
  oplossing TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS oorzaak(id TEXT PRIMARY KEY, ts INTEGER, eerst INTEGER, comp TEXT, label TEXT, status TEXT, vertrouwen REAL,
  gevolgen TEXT, oplossing TEXT, bewijs TEXT, actief INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS verband(a TEXT, b TEXT, samen INTEGER, na INTEGER, nb INTEGER, lift REAL, voor REAL, ts INTEGER, ta TEXT, tb TEXT,
  PRIMARY KEY(a, b)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS run_item(run INTEGER, key TEXT, PRIMARY KEY(run, key)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS incident(id TEXT PRIMARY KEY, ent TEXT, soort TEXT, titel TEXT, eerst INTEGER, laatst INTEGER, ernst REAL,
  vertrouwen REAL, prio REAL, graad TEXT, claim TEXT, fasen TEXT, signalen TEXT, bewijs TEXT, graaf TEXT, verhaal TEXT, verhaal_ts INTEGER,
  verhaal_sig TEXT, handtekening TEXT, status TEXT DEFAULT 'open', label TEXT, label_ts INTEGER, keys TEXT, geheugen TEXT, ts INTEGER);
CREATE INDEX IF NOT EXISTS incident_ent ON incident(ent);
CREATE TABLE IF NOT EXISTS feit(key TEXT PRIMARY KEY, ts INTEGER, tekst TEXT);
CREATE TABLE IF NOT EXISTS maand(maand TEXT PRIMARY KEY, ts INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS label(sleutel TEXT PRIMARY KEY, soort TEXT, label TEXT, ts INTEGER, notitie TEXT);
CREATE TABLE IF NOT EXISTS mt_event(uur INTEGER, src TEXT, dst TEXT, dport INTEGER, proto TEXT, ttype TEXT, trail TEXT, info TEXT, ref TEXT,
  n INTEGER DEFAULT 0, eerst INTEGER, laatst INTEGER, f2b INTEGER DEFAULT 0, PRIMARY KEY(uur, src, dst, trail)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS mt_event_src ON mt_event(src, laatst);
CREATE INDEX IF NOT EXISTS mt_event_dst ON mt_event(dst);
CREATE TABLE IF NOT EXISTS cs_besluit(id TEXT PRIMARY KEY, ip TEXT, origin TEXT, scenario TEXT, type TEXT, duur TEXT, tot INTEGER, ts INTEGER,
  alert_id TEXT, via TEXT, gezien INTEGER);
CREATE INDEX IF NOT EXISTS cs_besluit_ip ON cs_besluit(ip);
CREATE TABLE IF NOT EXISTS pf_tabel(tabel TEXT, ip TEXT, ts INTEGER, eerst INTEGER, teller TEXT, PRIMARY KEY(tabel, ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS blokkade(ip TEXT PRIMARY KEY, ts INTEGER, toestand TEXT, sinds INTEGER, advies TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS blokkade_log(id INTEGER PRIMARY KEY, ts INTEGER, ip TEXT, actie TEXT, doel TEXT, ok INTEGER, resultaat TEXT, api TEXT);
"""

_SCHEMA_OK = set()


def _factory():
    """ext42: getimede verbinding (kern.meet) als die er is; anders de gewone sqlite3.Connection."""
    try:
        from kern import meet
        return meet.factory()
    except Exception:
        return sqlite3.Connection


def db():
    """Verbinding met inzicht.db (aangemaakt en bijgewerkt waar nodig)."""
    os.makedirs(DATA, exist_ok=True)
    c = sqlite3.connect(DB, timeout=20, factory=_factory())
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=20000")
    if DB not in _SCHEMA_OK:
        c.execute("PRAGMA journal_mode=WAL")
        if c.execute("PRAGMA user_version").fetchone()[0] < SCHEMAVERSIE:
            c.executescript(SCHEMA)
            c.execute(f"PRAGMA user_version={SCHEMAVERSIE}")
            c.commit()
        _SCHEMA_OK.add(DB)
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def v1():
    """Alleen-lezen verbinding met verslag2.db van v1 (werpt een fout als die er niet is)."""
    if not os.path.exists(DB1):
        raise FileNotFoundError(DB1)
    c = sqlite3.connect(f"file:{DB1}?mode=ro", uri=True, timeout=15, factory=_factory())
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=15000")
    c.execute("PRAGMA query_only=1")
    return c


@contextlib.contextmanager
def verbindingen():
    """(c, c1): inzicht.db en verslag2.db (c1 = None als v1 er niet is)."""
    c = db()
    try:
        c1 = v1()
    except Exception:
        c1 = None
    try:
        yield c, c1
    finally:
        try:
            if c1 is not None:
                c1.close()
        finally:
            c.close()


def mget(c, k, d=None):
    try:
        r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return json.loads(r[0]) if r and r[0] is not None else d
    except Exception:
        return d


def mset(c, k, v):
    c.execute("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, jd(v)))


def v1meta(c1, k, d=None):
    if c1 is None:
        return d
    try:
        r = c1.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else d
    except Exception:
        return d


def v1_ftabellen(c1):
    if c1 is None:
        return []
    try:
        return [r[0] for r in c1.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'f\\_%' ESCAPE '\\' ORDER BY name")]
    except Exception:
        return []


def v1_items(c1, alleen_open=True):
    """Alle bevindingen van v1 als dicts met 'cat' erbij."""
    out = []
    for t in v1_ftabellen(c1):
        try:
            cols = [r[1] for r in c1.execute(f'PRAGMA table_info("{t}")')]
            q = f'SELECT * FROM "{t}"' + (" WHERE status='open' OR status IS NULL" if alleen_open and "status" in cols else "")
            for r in c1.execute(q):
                d = dict(zip(cols, tuple(r)))
                d["cat"] = t[2:]
                out.append(d)
        except Exception:
            continue
    return out


def gebeurtenis(c, soort, sleutel, tekst, data=None, ts=None):
    """Legt een gebeurtenis één keer vast (soort+sleutel uniek). Geeft True als ze nieuw is."""
    cur = c.execute("INSERT OR IGNORE INTO gebeurtenis(ts, soort, sleutel, tekst, data) VALUES(?,?,?,?,?)",
                    (ts or nu(), soort, sleutel, tekst, jd(data) if data is not None else None))
    return cur.rowcount > 0


def meting(c, m, v, ts=None):
    if v is None:
        return
    try:
        v = float(v)
    except (TypeError, ValueError):
        return
    if math.isnan(v) or math.isinf(v):
        return
    c.execute("INSERT OR REPLACE INTO meting(m, ts, v) VALUES(?,?,?)", (m, int(ts or nu()), v))


# ---------------------------------------------------------------- hulpfuncties
def jd(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":"), default=str)


def clip(s, n):
    s = "" if s is None else str(s)
    return s if len(s) <= n else s[: max(0, n - 1)].rstrip() + "…"


def ip_obj(s):
    try:
        return ipaddress.ip_address(str(s).strip().split("%")[0])
    except ValueError:
        return None


def is_ip(s):
    return ip_obj(s) is not None


def publiek(ip):
    a = ip_obj(ip) if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ip
    return bool(a and a.is_global and not a.is_multicast)


def privaat(ip):
    a = ip_obj(ip) if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ip
    return bool(a and not a.is_global and not a.is_multicast and not a.is_loopback and not a.is_unspecified)


def interne_ips(*teksten):
    """Private IPv4-adressen die in de tekst(en) voorkomen, in volgorde, zonder dubbels."""
    out = []
    for t in teksten:
        for ip in IPRE.findall(t or ""):
            if ip not in out and privaat(ip):
                out.append(ip)
    return out


def sev_num(s):
    s = (s or "").lower()
    return 2 if s.startswith("hoog") else 1 if s.startswith("midden") else 0


def apparaten(c1):
    """ip -> info uit v1 (apparaat + aliassen). Alias-naam wint van de apparaatnaam."""
    out = {}
    if c1 is None:
        return out
    try:
        cols = [r[1] for r in c1.execute("PRAGMA table_info(apparaat)")]
        for r in c1.execute("SELECT * FROM apparaat"):
            d = dict(zip(cols, tuple(r)))
            ip = str(d.get("ip") or "").strip()
            if not ip or not is_ip(ip):
                continue
            oud = out.get(ip)
            if oud and (oud.get("laatst") or 0) > (d.get("laatst") or 0):
                continue
            out[ip] = {"ip": ip, "mac": (d.get("mac") or d.get("sleutel") or "").lower(), "naam": d.get("naam") or "",
                       "vendor": d.get("vendor") or "", "os": d.get("os") or "", "soort": d.get("soort") or "",
                       "intf": d.get("intf") or "", "eerst": d.get("eerst") or 0, "laatst": d.get("laatst") or 0,
                       "bekend": int(d.get("bekend") or 0), "notitie": d.get("notitie") or ""}
    except Exception:
        pass
    try:
        for r in c1.execute("SELECT naam, waarde, soort, beschrijving FROM aliassen"):
            if (r[2] or "ip") in ("ip", "host") and is_ip(r[1] or ""):
                d = out.setdefault(r[1], {"ip": r[1], "mac": "", "naam": "", "vendor": "", "os": "", "soort": "", "intf": "",
                                          "eerst": 0, "laatst": 0, "bekend": 0, "notitie": ""})
                d["alias"] = r[0]
                if r[3]:
                    d["beschrijving"] = r[3]
    except Exception:
        pass
    return out


def toon(ip, app):
    d = app.get(ip) or {}
    n = d.get("alias") or d.get("naam") or ""
    return f"{n} ({ip})" if n else str(ip)


def kortnaam(ip, app):
    d = app.get(ip) or {}
    return d.get("alias") or d.get("naam") or str(ip)


def fmt_bytes(n):
    n = float(n or 0)
    for e in ("B", "kB", "MB", "GB", "TB"):
        if abs(n) < 1000 or e == "TB":
            return (f"{n:.0f} {e}" if e in ("B", "kB") or abs(n) >= 100 else f"{n:.1f} {e}").replace(".", ",")
        n /= 1000.0
    return f"{n:.1f} TB"


def getal(x, d=1):
    if x is None:
        return "-"
    if abs(x - round(x)) < 1e-9:
        return f"{int(round(x)):,}".replace(",", ".")
    return f"{x:,.{d}f}".replace(",", "_").replace(".", ",").replace("_", ".")


# ---------------------------------------------------------------- statistiek
def mediaan(xs):
    s = sorted(x for x in xs if x is not None)
    n = len(s)
    if not n:
        return None
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def mad(xs, med=None):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None
    if med is None:
        med = mediaan(xs)
    return mediaan([abs(x - med) for x in xs])


def theil_sen(xs, ys):
    """Robuuste helling (mediaan van alle paarsgewijze hellingen) en snijpunt."""
    n = len(xs)
    sl = [(ys[j] - ys[i]) / (xs[j] - xs[i]) for i in range(n) for j in range(i + 1, n) if xs[j] != xs[i]]
    if not sl:
        return None, None
    b = mediaan(sl)
    a = mediaan([y - b * x for x, y in zip(xs, ys)])
    return b, a


def mann_kendall(ys):
    """Mann-Kendall-trendtoets: (S, z, tweezijdige p). Met correctie voor gelijke waarden."""
    n = len(ys)
    if n < 3:
        return 0, 0.0, 1.0
    s = 0
    for i in range(n - 1):
        yi = ys[i]
        for j in range(i + 1, n):
            d = ys[j] - yi
            s += (d > 0) - (d < 0)
    var = (n * (n - 1) * (2 * n + 5) - sum(t * (t - 1) * (2 * t + 5) for t in Counter(ys).values())) / 18.0
    if var <= 0:
        return s, 0.0, 1.0
    z = (s - 1) / math.sqrt(var) if s > 0 else (s + 1) / math.sqrt(var) if s < 0 else 0.0
    return s, z, math.erfc(abs(z) / math.sqrt(2))


def verval(ts, halfwaarde_d, nu_ts=None):
    """Gewicht 1 voor nu, 0,5 na één halfwaardetijd."""
    age = max(0.0, ((nu_ts or nu()) - (ts or 0)) / 86400.0)
    return 0.5 ** (age / max(0.1, halfwaarde_d))


def verzadig(e, schaal):
    """0..1: hoeveel bewijs 'genoeg' is (63 % bij e = schaal)."""
    return 1.0 - math.exp(-max(0.0, e) / max(1e-9, schaal))


# ---------------------------------------------------------------- vergrendeling
@contextlib.contextmanager
def slot(naam, wacht=False):
    os.makedirs(DATA, exist_ok=True)
    f = open(os.path.join(DATA, f"{naam}.lock"), "w")
    try:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | (0 if wacht else fcntl.LOCK_NB))
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        try:
            fcntl.flock(f, fcntl.LOCK_UN)
        except Exception:
            pass
        f.close()
