# kern/passief/trap.py — ext59: de SNMP-trap-ontvanger (§9, besluiten 4, 28, 29, 35, 39, 51, 53d). Alleen v1-TRAP en v2c-TRAP; v3 en
# INFORM komen in een latere fase (geteld als afgewezen, geen antwoord). Standaard uit (V5_TRAP=0).
# Twee lagen per datagram (besluit 39):
#   1. goedkoop: aan/uit, grootte (≤ 16 KiB), afzenderfilter (V5_TRAP_VAN; leeg = alleen privé-adressen en loopback; publieke afzenders
#      alleen als één totaalteller), ontleden (kern.snmp.ontleed_trap), versie, community (hmac.compare_digest; de community wordt
#      NOOIT bewaard). Wat hier sneuvelt, telt alleen in een eigen afwijzingsteller;
#   2. budget: per afzender V5_TRAP_PER_MIN (token-emmer, LRU van hoogstens 1 024 emmers) en samen 600 per minuut → 'te_veel'.
# Een afzender-IP wordt één keer omgezet (a.ipv4_mapped or a, besluit 35) en die vorm geldt overal.
# Openen of sluiten (signaal) alleen met een GECONTROLEERDE community en een GEKENDE afzender (V5_SNMP_TOESTELLEN, ont_toestel,
# mon_monitor; met V5_TRAP_VAN en V5_TRAP_ONBEKEND=bewaar ook een onbekende uit die lijst). Zonder community: bewaard als
# 'ongecontroleerd', nooit signaal(). Een herstel-trap lost alleen op als hij van hetzelfde IP komt als de trap die opende; herstel op tijd
# alleen als er sinds de opening nog een gecontroleerde trap van die afzender binnenkwam (besluit 53d).
# Opslag: pas_trap (geldig ok | ongecontroleerd | onbekend), elke 1 000 inserts het plafond van 50 000 rijen; tijdens een storm (> 100
# traps per minuut samen) worden traps zonder regel alleen geteld. Tellers en de open toestand in pas_bron('trap').data.
import os
import hmac
import time
import socket
import select
import hashlib
import ipaddress
import sqlite3
from collections import OrderedDict, deque

from .. import werkdb, snmp
from ..werkdb import js
from . import (log, bron_lees, bron_zet, trap_aan, trap_van, trap_onbekend, trap_per_min, trap_v1, _communities, toestelkaart,
               TRAP_TIP, COMMUNITY_TIP)
from . import trapnamen as TN
from .ingebouwd import LINKDOWN

MAX_DATAGRAM = 16 * 1024
SAMEN_PER_MIN = 600
STORM_PER_MIN = 100
MAX_EMMERS = 1024
MAX_AFZENDERS = 20
MAX_LAATSTE = 20
MAX_GEZIEN = 1024
PLAFOND = 50000
PLAFOND_ELKE = 1000
MAX_OPEN = 500                        # open trapmeldingen tegelijk; daarboven één melding 'Te veel trapmeldingen' per regel (besluit 39)
GEBEURTENIS_S = 600                   # herstel_min 0 zonder herstel_oid: na 10 min vanzelf opgelost
BEWAAR_S = 5.0
REDENEN = ("uit", "stuk", "filter", "publiek", "v1", "v3", "inform", "community", "te_veel", "onbekend", "storm")
_PRIVE = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
                                             "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def adres(x):
    """Het afzender-IP in één vorm (IPv4-mapped → IPv4; een scope weg), of None."""
    try:
        a = ipaddress.ip_address(str(x).split("%", 1)[0])
    except ValueError:
        return None
    return getattr(a, "ipv4_mapped", None) or a


def netwerk(x):
    """Een netwerk uit een regel of instelling; een IPv4-mapped netwerk (prefix ≥ 96) als IPv4, zoals de afzender (besluit 35)."""
    n = ipaddress.ip_network(x, strict=False)
    if n.version == 6 and n.prefixlen >= 96 and n.network_address.ipv4_mapped:
        n = ipaddress.ip_network(f"{n.network_address.ipv4_mapped}/{n.prefixlen - 96}")
    return n


def prive(a):
    return any(a.version == n.version and a in n for n in _PRIVE)


def oid_past(patroon, oid):
    """Exacte OID, een prefix met .* of alternatieven met |."""
    for deel in str(patroon or "").split("|"):
        deel = deel.strip()
        if not deel:
            continue
        if deel.endswith(".*"):
            if oid.startswith(deel[:-1]):
                return True
        elif oid == deel:
            return True
    return False


class Emmer:
    """Token-emmer: per_min tokens per minuut, hoogstens per_min in voorraad."""
    __slots__ = ("n", "t", "per_min")

    def __init__(self, per_min, t):
        self.per_min, self.n, self.t = per_min, float(per_min), t

    def neem(self, t):
        if t < self.t:                            # de klok sprong terug: niet bijvullen, niet leegmaken
            self.t = t
        self.n = min(self.per_min, self.n + (t - self.t) * self.per_min / 60.0)
        self.t = t
        if self.n >= 1:
            self.n -= 1
            return True
        return False


# ---------------------------------------------------------------- traps maken (trap-test, tests): alleen naar 127.0.0.1
def maak_trap2(community, trap_oid, vbs=(), uptime=12345, reqid=1, inform=False):
    """Een v2c-TRAP (of INFORM) als bytes; vbs = [(oid, tag, waarde)] volgens kern.snmp.codeer."""
    lijst = [(snmp.SEQUENCE, [(snmp.OID, snmp.SYS_UPTIME), (snmp.TIMETICKS, uptime)]),
             (snmp.SEQUENCE, [(snmp.OID, snmp.TRAP_OID), (snmp.OID, trap_oid)])]
    lijst += [(snmp.SEQUENCE, [(snmp.OID, o), (t, w)]) for o, t, w in vbs]
    pdu = (snmp.INFORM if inform else snmp.TRAP2, [(snmp.INTEGER, reqid), (snmp.INTEGER, 0), (snmp.INTEGER, 0), (snmp.SEQUENCE, lijst)])
    return snmp.codeer(snmp.SEQUENCE, [(snmp.INTEGER, 1), (snmp.OCTET_STRING, community), pdu])


def maak_trap1(community, enterprise, generiek, specifiek=0, vbs=(), agent="192.0.2.1", tijd=12345):
    """Een v1-Trap-PDU (0xA4) als bytes."""
    lijst = [(snmp.SEQUENCE, [(snmp.OID, o), (t, w)]) for o, t, w in vbs]
    pdu = (snmp.TRAP1, [(snmp.OID, enterprise), (snmp.IPADDRESS, agent), (snmp.INTEGER, generiek), (snmp.INTEGER, specifiek),
                        (snmp.TIMETICKS, tijd), (snmp.SEQUENCE, lijst)])
    return snmp.codeer(snmp.SEQUENCE, [(snmp.INTEGER, 0), (snmp.OCTET_STRING, community), pdu])


# ---------------------------------------------------------------- sockets
def systemd_socket():
    """De socket van aiverslag-trap.socket (fd 3) als LISTEN_PID dit proces is en LISTEN_FDS ≥ 1; anders None. Daarna gaan
    LISTEN_PID en LISTEN_FDS uit de omgeving (zoals sd_listen_fds), zodat een kindproces ze niet erft."""
    try:
        pid, n = int(os.environ.get("LISTEN_PID", "0")), int(os.environ.get("LISTEN_FDS", "0"))
    except ValueError:
        return None
    if pid != os.getpid() or n < 1:
        return None
    for k in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(k, None)
    try:
        s = socket.socket(fileno=3)
    except OSError:
        return None
    if s.type != socket.SOCK_DGRAM:
        s.detach()
        return None
    s.setblocking(False)
    return s


def eigen_socket(poort, host="::"):
    """Zelf binden op een poort ≥ 1024 (V5_TRAP_POORT): dual-stack op ::, anders IPv4 op 0.0.0.0."""
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except OSError:
            pass
        s.bind((host, poort))
    except OSError:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("0.0.0.0" if host in ("::", "") else host, poort))
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
    except OSError:
        pass
    s.setblocking(False)
    return s


# ---------------------------------------------------------------- de ontvanger
class Ontvanger:
    def __init__(self, sock=None, soort=None, poort=None, klok=time.time):
        self.sock, self.soort, self.poort, self.klok = sock, soort, poort, klok
        self.emmers = OrderedDict()
        self.samen = Emmer(SAMEN_PER_MIN, klok())
        self.minuut = [0, 0]                     # [minuut, aantal] voor de storm
        self.gezien = OrderedDict()              # afzender → ts van de laatste gecontroleerde trap
        self.reeks = OrderedDict()               # sleutel → deque van ts (drempel)
        self.inserts = 0
        self.schijf, self.schijf_tot, self.terugval = None, 0.0, 0      # schijf vol / I/O-fout: terugvallen (besluit 59)
        self.vuil = True
        self.laatst_bewaard = 0.0
        self.instelling_t = -1e9
        self._kaart_t, self._kaart = -1e9, {"ip": {}, "naam": {}}
        self._regels_t, self._regels, self._regels_ok = -1e9, [], False
        self._veilig = None
        self.c = werkdb.verbind()
        b = bron_lees(self.c, "trap") or {}
        d = b.get("data") or {}
        self.t = {"ontvangen": int(d.get("ontvangen") or 0), "ok": int(d.get("ok") or 0), "bewaard": int(d.get("bewaard") or 0),
                  "afgewezen": {k: int(v) for k, v in (d.get("afgewezen") or {}).items() if k in REDENEN},
                  "afzenders": {k: int(v) for k, v in list((d.get("afzenders") or {}).items())[:MAX_AFZENDERS]},
                  "overige": int(d.get("overige") or 0), "publiek": int(d.get("publiek") or 0), "storm": int(d.get("storm") or 0),
                  "laatste": list(d.get("laatste") or [])[-MAX_LAATSTE:], "laatste_trap": d.get("laatste_trap"),
                  "niet_bewaard": int(d.get("niet_bewaard") or 0)}
        self.open = dict(d.get("open") or {})
        for k, v in list((d.get("gezien") or {}).items())[-MAX_GEZIEN:]:
            self.gezien[k] = v
        self.instellingen()

    # -- instellingen en tabellen, hoogstens elke 60 s / 30 s opnieuw. De omgeving zelf (/etc/aiverslag.env via EnvironmentFile) krijgt
    #    het proces alleen bij zijn start: een gewijzigd env-bestand vraagt een herstart van de meldwachter (passief.HERSTART_TIP).
    def instellingen(self, nu=None):
        nu = self.klok() if nu is None else nu
        if nu - self.instelling_t < 60:
            return
        self.instelling_t = nu
        self.aan, self.van, self.onbekend = trap_aan(), trap_van(), trap_onbekend()
        self.per_min, self.v1, self.comm = trap_per_min(), trap_v1(), _communities()

    def kaart(self):
        if time.monotonic() - self._kaart_t > 60:
            try:
                self._kaart = toestelkaart(self.c)
            except sqlite3.Error:
                pass
            self._kaart_t = time.monotonic()
        return self._kaart

    def regels(self):
        if time.monotonic() - self._regels_t > 30:
            from .regeldef import werkend
            try:
                self.c.execute("SELECT COUNT(*) FROM pas_regel").fetchone()     # werkend() slikt een leesfout: eerst zelf proberen
                self._regels = [x for x in werkend(self.c, "trap") if x["modus"] == "aan"]
                self._regels_ok = True
            except sqlite3.Error:
                pass
            self._regels_t = time.monotonic()
        return self._regels

    def veilig(self):
        if self._veilig is None:
            from .veilig import Veilig
            self._veilig = Veilig()
        return self._veilig

    # -- tellers (begrensd, besluit 39)
    def _wijs_af(self, reden, a, nu):
        self.t["afgewezen"][reden] = self.t["afgewezen"].get(reden, 0) + 1
        van = "publiek" if a is None or reden == "publiek" else str(a)
        self.t["laatste"] = (self.t["laatste"] + [{"ts": int(nu), "van": van, "reden": reden}])[-MAX_LAATSTE:]
        self.vuil = True
        return {"geldig": None, "reden": reden}

    def _tel_afzender(self, van):
        a = self.t["afzenders"]
        if van in a or len(a) < MAX_AFZENDERS:
            a[van] = a.get(van, 0) + 1
        else:
            self.t["overige"] += 1

    def _budget(self, van, nu):
        e = self.emmers.get(van)
        if e is None or e.per_min != self.per_min:
            e = Emmer(self.per_min, nu)
            self.emmers[van] = e
            while len(self.emmers) > MAX_EMMERS:
                self.emmers.popitem(last=False)
        else:
            self.emmers.move_to_end(van)
        return e.neem(nu) and self.samen.neem(nu)

    # -- één datagram
    def verwerk(self, data, afzender, nu=None):
        """Eén datagram van afzender (ip of (ip, poort)). Geeft {geldig, reden, id?, regel?, signaal?}."""
        nu = self.klok() if nu is None else nu
        self.instellingen(nu)
        self.t["ontvangen"] += 1
        a = adres(afzender[0] if isinstance(afzender, (tuple, list)) else afzender)
        if not self.aan:
            return self._wijs_af("uit", a, nu)
        if a is None or len(data) > MAX_DATAGRAM:
            return self._wijs_af("stuk", a, nu)
        if self.van:
            if not any(a.version == n.version and a in n for n in self.van):
                if not prive(a):
                    self.t["publiek"] += 1
                    return self._wijs_af("publiek", None, nu)
                return self._wijs_af("filter", a, nu)
        elif not prive(a):
            self.t["publiek"] += 1
            return self._wijs_af("publiek", None, nu)
        try:
            m = snmp.ontleed_trap(data)
        except snmp.SnmpFout:
            return self._wijs_af("stuk", a, nu)
        if m["versie"] == "3":
            return self._wijs_af("v3", a, nu)
        if m["versie"] == "1" and not self.v1:
            return self._wijs_af("v1", a, nu)
        if m["pdu"] == "inform":
            return self._wijs_af("inform", a, nu)
        gecontroleerd = False
        if self.comm:
            ok = False
            for x in self.comm:                       # elke vergelijking in constante tijd, en altijd allemaal
                ok = hmac.compare_digest(x, m["community"]) or ok
            if not ok:
                return self._wijs_af("community", a, nu)
            gecontroleerd = True
        m["community"] = None                         # nooit verder dragen
        van = str(a)
        if not self._budget(van, nu):
            return self._wijs_af("te_veel", a, nu)
        self._tel_afzender(van)
        kaart = self.kaart()
        gekend = van in kaart["ip"]
        if not gekend and self.onbekend == "tel":
            return self._wijs_af("onbekend", a, nu)
        mag = gecontroleerd and (gekend or bool(self.van))
        geldig = "ok" if mag else ("ongecontroleerd" if not gecontroleerd else "onbekend")
        return self._verwerk_geldig(m, van, geldig, nu)

    def _verwerk_geldig(self, m, van, geldig, nu):
        self.t["ok"] += 1
        self.t["laatste_trap"] = int(nu)
        minuut = int(nu) // 60
        if self.minuut[0] != minuut:
            self.minuut = [minuut, 0]
        self.minuut[1] += 1
        oid = m["trap_oid"]
        naam, ernst = TN.trapnaam(oid)
        info = self.kaart()["ip"].get(van) or {}
        toestel = info.get("naam") or van
        regel, herstel = self._regel(oid, van, toestel)
        if self.minuut[1] > STORM_PER_MIN and regel is None and herstel is None:
            self.t["storm"] += 1
            self.vuil = True
            return {"geldig": geldig, "reden": "storm"}
        v = self.veilig()
        vbs = [dict(x, waarde=v.waarde(x["waarde"], van)) for x in TN.leesbaar(m["vbs"])]
        rid = (regel or herstel or {}).get("id")
        id_ = self._bewaar_trap(nu, van, toestel if toestel != van else None, m, oid, naam, ernst, geldig, vbs, rid)
        uit = {"geldig": geldig, "reden": None, "id": id_, "regel": rid}
        if geldig != "ok":
            self.vuil = True
            return uit
        self.gezien[van] = int(nu)
        self.gezien.move_to_end(van)
        while len(self.gezien) > MAX_GEZIEN:
            self.gezien.popitem(last=False)
        if herstel is not None:
            uit["signaal"] = self._herstel_trap(herstel, m, van, nu)
        if regel is not None:
            uit["signaal"] = self._open_trap(regel, m, van, toestel, info, naam, nu)
        self.vuil = True
        return uit

    def _regel(self, oid, van, toestel):
        """De eerste regel waarvan oid past (openen) en de eerste waarvan herstel_oid past (sluiten), met het afzenderfilter."""
        regel = herstel = None
        for x in self.regels():
            d = x["def"]
            if d.get("van") and not self._van_past(d["van"], van, toestel):
                continue
            if regel is None and oid_past(d.get("oid"), oid):
                regel = x
            elif herstel is None and d.get("herstel_oid") and oid_past(d["herstel_oid"], oid):
                herstel = x
        return regel, herstel

    @staticmethod
    def _van_past(lijst, van, toestel):
        a = adres(van)
        for x in lijst:
            try:
                n = netwerk(x)
                if a is not None and a.version == n.version and a in n:
                    return True
            except ValueError:
                if str(toestel).lower() == str(x).lower():
                    return True
        return False

    def _bewaar_trap(self, nu, van, toestel, m, oid, naam, ernst, geldig, vbs, rid):
        """Eén rij in pas_trap (kleine transactie) en elke 1 000 inserts het plafond van 50 000 rijen (besluit 28). Na 'database or
        disk is full' of 'disk I/O error' worden de inserts overgeslagen (geteld in niet_bewaard) tot een herkansing na 10 s, oplopend
        tot 5 min (besluit 59); één logregel tot het weer lukt."""
        if self.schijf is not None and time.monotonic() < self.schijf_tot:
            self.t["niet_bewaard"] += 1
            return None
        try:
            with werkdb.transactie(self.c):
                cur = self.c.execute("INSERT INTO pas_trap(ts, van, toestel, versie, pdu, oid, naam, ernst, geldig, gebruiker, varbinds, regel) "
                                     "VALUES(?,?,?,?,?,?,?,?,?,NULL,?,?)", (int(nu), van, toestel, m["versie"], m["pdu"], oid,
                                                                             naam[:120], ernst, geldig, js(vbs), rid))
                self.inserts += 1
                if self.inserts % PLAFOND_ELKE == 0:
                    self.c.execute("DELETE FROM pas_trap WHERE id <= (SELECT MAX(id) FROM pas_trap) - ?", (PLAFOND,))
            self.t["bewaard"] += 1
            self.schijf, self.terugval = None, 0
            return cur.lastrowid
        except sqlite3.Error as ex:
            if self._schijffout(ex, "pas_trap"):
                self.t["niet_bewaard"] += 1
            else:
                log("pas_trap:", type(ex).__name__)
            return None

    def _schijffout(self, ex, waar):
        """Een schijffout (vol of I/O): terugvallen, één logregel zolang ze duurt; geeft True. Een andere fout: False."""
        from .meldwachter import SCHIJF, FOUT_WACHT_S, SCHIJF_MAX_S
        tekst = str(ex).lower()
        if not any(x in tekst for x in SCHIJF):
            return False
        self.terugval = min(SCHIJF_MAX_S, max(FOUT_WACHT_S, self.terugval * 2 or FOUT_WACHT_S))
        self.schijf_tot = time.monotonic() + self.terugval
        if self.schijf is None:
            log(f"{waar}: {type(ex).__name__} (schijf), terugvallen tot {SCHIJF_MAX_S} s")
        self.schijf = "vol" if "full" in tekst else "io"
        return True

    def _sleutel(self, regel, m, van):
        d = regel["def"]
        s = d.get("sleutel") or "geen"
        basis = f"{regel['id']}:{van}"
        if s == "ifIndex":
            i = TN.if_index(m["vbs"])
            return f"{basis}:{i}" if i is not None else basis, i
        if s.startswith("varbind:"):
            for oid, tag, w in m["vbs"]:
                if oid == s[8:]:
                    t = TN.waarde(tag, w)[:60]
                    return f"{basis}:{hashlib.sha1(t.encode('utf-8', 'replace')).hexdigest()[:8]}", None
        return basis, None

    def _signaal(self, sleutel, open_, **kw):
        try:
            from .. import meldbeleid as MB
            return MB.signaal("trap", sleutel, open_, **kw)
        except Exception as ex:
            log("signaal(trap):", type(ex).__name__)
            return None

    def _open_trap(self, regel, m, van, toestel, info, naam, nu):
        d = regel["def"]
        sleutel, ifindex = self._sleutel(regel, m, van)
        drempel, venster = int(d.get("drempel") or 1), int(d.get("venster_min") or 5) * 60
        r = self.reeks.get(sleutel)
        if r is None:
            r = self.reeks[sleutel] = deque(maxlen=1000)
            while len(self.reeks) > MAX_EMMERS:
                self.reeks.popitem(last=False)
        r.append(int(nu))
        n = sum(1 for t in r if t >= nu - venster)
        o = self.open.get(sleutel)
        if n < drempel and not o:
            return None
        if o is None and len(self.open) >= MAX_OPEN:
            return self._te_veel(regel, van, nu)
        gebeurtenis = int(d.get("herstel_min") or 0) == 0 and not d.get("herstel_oid")
        if m["trap_oid"] == LINKDOWN and ifindex is not None:
            titel = f"Poort {ifindex} van {toestel} is down"
            intern = f"Poort {TN.if_naam(m['vbs']) or ifindex} van {toestel} is down"
        else:
            titel = intern = f"{naam} van {toestel}"
        v = self.veilig()
        data = {"van": van, "versie": m["versie"], "oid": m["trap_oid"], "naam": naam, "regel": regel["id"], "gecontroleerd": True,
                "n": n, "gebeurtenis": gebeurtenis, "titel_intern": v.waarde(intern, van)[:120],
                "varbinds": [dict(x, waarde=v.waarde(x["waarde"], van)) for x in TN.leesbaar(m["vbs"])]}
        if ifindex is not None:
            data["ifIndex"] = ifindex
        if gebeurtenis:                     # ook zonder deze ontvanger (herstart, andere lezer) sluit de meldkern hem na 10 min
            data["auto_op"] = int((o or {}).get("eerst", nu)) + GEBEURTENIS_S
        id_ = self._signaal(sleutel, True, titel=titel[:120], tekst=f"{naam} van {toestel} ({van}).", ernst=d.get("ernst", "midden"),
                            toestel=van, groep=info.get("groep"), rol=info.get("rol"), link="#meldbeleid/traps", data=data, nu=int(nu))
        self.open[sleutel] = {"regel": regel["id"], "van": van, "versie": m["versie"], "eerst": (o or {}).get("eerst", int(nu)),
                              "laatst": int(nu), "gebeurtenis": gebeurtenis, "herstel_min": int(d.get("herstel_min") or 0),
                              "melding": id_ if id_ is not None else (o or {}).get("melding")}
        return {"open": sleutel, "id": id_}

    def _te_veel(self, regel, van, nu):
        """Boven MAX_OPEN open sleutels: geen nieuwe sleutel en geen signaal per trap, maar één melding per regel (zoals syslog). Ze
        sluit vanzelf zodra er weer minder dan MAX_OPEN open zijn (onderhoud)."""
        sleutel = f"{regel['id']}:te_veel"
        o = self.open.get(sleutel)
        if o is not None:
            o["laatst"] = int(nu)
            return None
        d = regel["def"]
        id_ = self._signaal(sleutel, True, titel="Te veel trapmeldingen", ernst=d.get("ernst", "midden"),
                            tekst=f"Meer dan {MAX_OPEN} open trapmeldingen: nieuwe traps van {d.get('naam') or regel['id']} worden alleen "
                                  "bewaard, niet gemeld.", link="#meldbeleid/traps", data={"regel": regel["id"], "te_veel": True},
                            nu=int(nu))
        self.open[sleutel] = {"regel": regel["id"], "van": "*", "eerst": int(nu), "laatst": int(nu), "gebeurtenis": False,
                              "herstel_min": 0, "te_veel": True, "melding": id_}
        return {"open": sleutel, "id": id_}

    def _herstel_trap(self, regel, m, van, nu):
        """Het herstel-trap: alleen van hetzelfde afzender-IP als de opening (besluit 29.2); de community is hier al gecontroleerd."""
        sleutel, _ = self._sleutel(regel, m, van)
        o = self.open.get(sleutel)
        if not o or o.get("van") != van:
            return None
        del self.open[sleutel]
        self.reeks.pop(sleutel, None)
        self._signaal(sleutel, False, data={"opgelost_door": "trap", "van": van, "oid": m["trap_oid"]}, nu=int(nu))
        return {"opgelost": sleutel}

    def onderhoud(self, nu=None):
        """Herstel op tijd (herstel_min, alleen als er sinds de opening nog iets van die afzender kwam) en gebeurtenissen na 10 min;
        daarna de tellers bewaren (hoogstens elke 5 s, of meteen na een wijziging)."""
        nu = self.klok() if nu is None else nu
        self.instellingen(nu)
        if not self.aan:
            self._bron_uit(nu)
            self.bewaar(nu)
            return
        self._verlaten(nu)
        n_te_veel = sum(1 for o in self.open.values() if o.get("te_veel")) if len(self.open) > MAX_OPEN // 2 else 0
        for sleutel, o in list(self.open.items()):
            if o.get("te_veel"):
                if len(self.open) - n_te_veel >= MAX_OPEN:
                    continue
                n_te_veel -= 1
                door = {"opgelost_door": "tijd", "te_veel": True}
            elif o.get("gebeurtenis"):
                if nu - o.get("eerst", nu) < GEBEURTENIS_S:
                    continue
                door = {"opgelost_door": "tijd", "reden": "gebeurtenis"}
            else:
                hm = int(o.get("herstel_min") or 0)
                if hm <= 0 or nu - o.get("laatst", nu) < hm * 60:
                    continue
                if (self.gezien.get(o.get("van")) or 0) <= o.get("laatst", 0):
                    continue                          # niets meer van die afzender sinds de opening: open houden (besluit 53d)
                door = {"opgelost_door": "tijd"}
            del self.open[sleutel]
            self._signaal(sleutel, False, data=dict(door, van=o.get("van")), nu=int(nu))
            self.vuil = True
        self.bewaar(nu)

    def _bron_uit(self, nu):
        """V5_TRAP=0 met een draaiende ontvanger (bv. de socket van systemd bleef): de bron is bewust uitgezet (besluit 60). Elke open
        sleutel één keer sluiten met 'bron uit' (zonder opgelost-bericht); een verouderde bron (besluit 53) komt hier niet."""
        from . import BRON_UIT
        for sleutel, o in list(self.open.items()):
            del self.open[sleutel]
            self.reeks.pop(sleutel, None)
            self._signaal(sleutel, False, data={"opgelost_door": BRON_UIT, "reden": BRON_UIT, "regel": o.get("regel"), "van": o.get("van")},
                          nu=int(nu))
            self.vuil = True

    def _verlaten(self, nu):
        """Open sleutels van een trapregel die uit staat, gewist werd of niet meer 'aan' is: één keer sluiten met 'regel uit' (zonder
        opgelost-bericht, zoals syslog._verlaten). Alleen na een geslaagde lezing van de regels: een sqlite-fout sluit niets."""
        regels = self.regels()
        if not self._regels_ok:
            return
        aan = {x["id"] for x in regels}
        for sleutel, o in list(self.open.items()):
            if o.get("regel") in aan:
                continue
            del self.open[sleutel]
            self.reeks.pop(sleutel, None)
            self._signaal(sleutel, False, data={"opgelost_door": "regel uit", "reden": "regel uit", "regel": o.get("regel"),
                                                "van": o.get("van")}, nu=int(nu))
            self.vuil = True

    def stand(self):
        status = "ok" if self.aan and self.sock is not None else ("nvt" if not self.aan else "uit")
        tip = None if status == "ok" else TRAP_TIP
        if status == "ok" and not self.comm:
            status, tip = "let_op", COMMUNITY_TIP
        return status, tip

    def bewaar(self, nu=None, forceer=False):
        nu = self.klok() if nu is None else nu
        if not forceer and (not self.vuil or time.monotonic() - self.laatst_bewaard < BEWAAR_S):
            return False
        if not forceer and self.schijf is not None and time.monotonic() < self.schijf_tot:
            return False                                  # schijffout: pas na de terugval (tot 5 min) opnieuw (besluit 59)
        status, tip = self.stand()
        gezien = {k: v for k, v in self.gezien.items() if any(o.get("van") == k for o in self.open.values())}
        data = dict(self.t, open=self.open, gezien=gezien, socket=self.soort, poort=self.poort, community=bool(self.comm),
                    emmers=len(self.emmers))
        try:
            with werkdb.transactie(self.c):
                bron_zet(self.c, "trap", status, nu, nu if status in ("ok", "let_op") else None, None, tip, None, data)
            self.vuil = False
            self.laatst_bewaard = time.monotonic()
            self.schijf, self.terugval = None, 0         # de schijf schrijft weer: ook zonder nieuwe trap geen blijvende let_op
            return True
        except sqlite3.Error as ex:
            if not self._schijffout(ex, "pas_bron(trap)"):
                log("pas_bron(trap):", type(ex).__name__)
            self.laatst_bewaard = time.monotonic()
            return False

    def lus(self, stop, wacht_s=1.0):
        """De lus van de trapthread: select op de socket, elk datagram meteen verwerken, elke seconde onderhoud()."""
        volgende = 0.0
        while not stop.is_set():
            if self.sock is not None:
                try:
                    klaar, _, _ = select.select([self.sock], [], [], wacht_s)
                except (OSError, ValueError):
                    break
                for _ in range(1000 if klaar else 0):
                    try:
                        data, afz = self.sock.recvfrom(65535)
                    except (BlockingIOError, InterruptedError):
                        break
                    except OSError:
                        break
                    try:
                        self.verwerk(data, afz)
                    except Exception as ex:                # nooit de thread verliezen op één datagram
                        log("trap:", type(ex).__name__)
            else:
                stop.wait(wacht_s)
            if time.monotonic() >= volgende:
                volgende = time.monotonic() + 1.0
                try:
                    self.onderhoud()
                except Exception as ex:
                    log("trap/onderhoud:", type(ex).__name__)
        self.bewaar(forceer=True)

    def sluit(self):
        try:
            self.c.close()
        except Exception:
            pass
