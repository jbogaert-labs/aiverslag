# kern/passief/veilig.py — ext59: een veilig voorbeeld van een logregel of varbindwaarde (besluit 33), voor pas_treffer.voorbeeld,
# mb_melding.data, e-mail, app, GUI en de regelproef:
#   1. de exacte waarden van de geheimen uit de env (kern.export.geheimen) worden een merkteken (elke community van V5_TRAP_COMMUNITY/V5_SNMP_COMMUNITY apart);
#   2. URL's (userinfo, geheime queryparameters zoals ?token=) en key=value-paren met pass/token/key/secret/auth (ext57 §17.B2);
#   3. herkent kern.ipanalyse.regels een aanmeldregel, dan krijgt de naam het merkteken van gebruiker_veilig (zelfde reikwijdte als
#      ext57); bij een MISLUKTE aanmelding wordt het voorbeeld weggelaten: "(aanmeldregel, niet bewaard)".
# Daarna model.schoon_uit (besluit 37) en hoogstens 200 tekens. Puur op de geheimen en het zout na (één keer per Veilig gelezen).
import os
import re

from ..ipanalyse import regels as R

MAX = 200
NIET_BEWAARD = "(aanmeldregel, niet bewaard)"


def _schoon(t, n=MAX):
    from ..meldbeleid.model import schoon_uit
    return schoon_uit(t, n)


class Veilig:
    """Eén keer de geheimen en het zout lezen, daarna voorbeeld() zo vaak als nodig."""

    def __init__(self, geheimen=None, zout=None):
        if geheimen is None:
            try:
                from ..export.geheimen import geheime_waarden
                geheimen = geheime_waarden()
            except Exception:
                geheimen = {}
            geheimen = set(geheimen) | self._communities(geheimen)
        self.geheimen = tuple(sorted((w for w in geheimen if w and len(w) >= 4), key=len, reverse=True))
        from ..configuratie.geheim import Redactor
        self.red = Redactor(zout if zout is not None else self._zout())
        self.gekend = self._gekend()

    @staticmethod
    def _communities(geheimen):
        """Elke community apart (V5_TRAP_COMMUNITY is een komma-lijst; geheime_waarden splitst die ook, maar laat de bekende standaarden
        zoals 'public' weg): uit de env en uit de *_COMMUNITY-waarden die geheime_waarden (ook uit /etc/aiverslag.env) vond."""
        uit = set()
        try:
            from .. import E
            lijsten = [E(k, "") or "" for k in ("V5_TRAP_COMMUNITY", "V5_SNMP_COMMUNITY")]
        except Exception:
            lijsten = []
        if isinstance(geheimen, dict):
            lijsten += [w for w, k in geheimen.items() if str(k).upper().endswith("COMMUNITY")]
        for lijst in lijsten:
            uit.update(x.strip() for x in str(lijst).split(",") if x.strip())
        return uit

    @staticmethod
    def _zout():
        try:
            from .. import werkdb
            c = werkdb.verbind(schrijven=False)
            try:
                z = werkdb.meta_lees(c, "conf_zout")
            finally:
                c.close()
            if isinstance(z, str) and re.fullmatch(r"[0-9a-f]{64}", z):
                return bytes.fromhex(z)
        except Exception:
            pass
        return os.urandom(32)                 # zonder zout: merktekens alleen binnen dit proces stabiel

    @staticmethod
    def _gekend():
        from ..ipanalyse import GEBRUIKERS_ENV
        from .. import E
        uit = set(R.GANGBAAR)
        for k in GEBRUIKERS_ENV:
            for x in str(E(k, "") or "").split(","):
                if x.strip():
                    uit.add(x.strip().lower())
        return frozenset(uit)

    def _merk(self, host):
        return lambda w: self.red.merk("pas", f"syslog/{host}", w)

    def voorbeeld(self, bericht, host="", prog=None):
        """Het bericht (zonder tijd en host) als veilig voorbeeld, ≤ 200 tekens."""
        t = R.schoon(bericht, R.MAX_BERICHT)
        try:
            g = R.ontleed(prog, t, "syslog")
        except Exception:
            g = None
        if g is not None and "mislukt" in (g.vorm, g.resultaat):
            return NIET_BEWAARD
        merk = self._merk(host)
        if g is not None and g.gebruiker:
            veilig, _ = R.gebruiker_veilig(g.gebruiker, g.resultaat, self.geheimen, self.gekend, R.publiek(g.van), "syslog", host, g.van,
                                           self.red, g.dienst)
            t = R.voorbeeld_veilig(t, g.gebruiker, veilig, g.resultaat, self.geheimen, merk, g.onbegrensd) or NIET_BEWAARD
        else:
            for w in self.geheimen:
                if w in t:
                    t = t.replace(w, merk(w))
            t = R._url_vervang(t, merk)
            t = R._KV.sub(lambda m: m.group(1) + m.group(2) + (m.group(3) if R.is_merkteken(m.group(3)) else merk(m.group(3))), t)
        return _schoon(t)

    def waarde(self, w, host=""):
        """Een varbindwaarde (tekst): geheimen, URL's en key=value-paren weg, geschoond, ≤ 200 tekens."""
        t = str(w if w is not None else "")
        merk = self._merk(host)
        for g in self.geheimen:
            if g in t:
                t = t.replace(g, merk(g))
        t = R._url_vervang(t, merk)
        t = R._KV.sub(lambda m: m.group(1) + m.group(2) + (m.group(3) if R.is_merkteken(m.group(3)) else merk(m.group(3))), t)
        return _schoon(t)


_STANDAARD = []


def veilig_voorbeeld(regel, host="", prog=None):
    """Besluit 33: het veilige voorbeeld van één logregel (bericht na 'prog[pid]: '). Gebruikt een gedeelde Veilig per proces."""
    if not _STANDAARD:
        _STANDAARD.append(Veilig())
    return _STANDAARD[0].voorbeeld(regel, host, prog)
