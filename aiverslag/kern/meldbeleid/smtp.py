# kern/meldbeleid/smtp.py — ext59: e-mail over SMTP (§7.2). smtplib met ssl.create_default_context (certificaat- en hostnaamcontrole
# aan, minimum TLS 1.2, eigen CA via V5_SMTP_CA), STARTTLS (587) of SSL (465); 'geen' alleen naar een privé-adres (eigen relay) en dan
# nooit met een wachtwoord. Eén bericht aan alle ontvangers, met Message-ID en In-Reply-To/References zodat de mails van één melding één
# draad vormen. Een harde totale grens per bericht (V5_SMTP_TIMEOUT_S, in een thread zoals bewaking._post); wie die overschrijdt, krijgt
# nog hoogstens NA_S om af te ronden en anders 'onbekend' (geen herkansing). Fouten worden een vast woord (timeout, tls, auth, geweigerd,
# verbinding, ontvanger, inhoud, onbekend): nooit de tekst van de server, een adres of het wachtwoord.
import ipaddress
import secrets
import smtplib
import socket
import ssl
import sys
import threading
from email.message import EmailMessage
from email.utils import formatdate

NA_S = 10                                             # extra wachten na de totale grens (de thread kan nog afleveren)
ROUTES = ("1) een provider met een app-wachtwoord over 587 (starttls) of 465 (ssl); 2) de postfix van een Proxmox-node als relay "
          "(V5_SMTP_HOST=<node>, V5_SMTP_TLS=geen, poort 25, een privé-adres; op de node: mynetworks += <adres van deze CT>/32 en "
          "inet_interfaces); 3) Microsoft 365 alleen met SMTP AUTH aan op de mailbox.")


def log(*a):
    from . import log as _log
    _log("smtp:", *a)


def tip(fout, host=""):
    """Een tip bij een fout (besluit 57); Microsoft weigert vaak basisaanmelding."""
    h = str(host or "").lower().rstrip(".")
    if fout == "auth" and (h.endswith("outlook.com") or h.endswith("office365.com")):
        return "Microsoft weigert vaak basisaanmelding; gebruik route 2 (de postfix van een Proxmox-node als relay)."
    return {"tls": "Controleer V5_SMTP_TLS, de poort en het certificaat (V5_SMTP_CA voor een eigen CA).",
            "auth": "Controleer V5_SMTP_GEBRUIKER en V5_SMTP_WACHTWOORD (bij een provider: een app-wachtwoord).",
            "ontvanger": "De server weigert een ontvanger uit V5_SMTP_AAN.",
            "verbinding": "Geen verbinding met V5_SMTP_HOST op V5_SMTP_POORT (firewall, poort 25 dicht bij de provider?).",
            "timeout": "De server antwoordt niet binnen V5_SMTP_TIMEOUT_S.",
            "onbekend": "De server deed er samen langer over dan V5_SMTP_TIMEOUT_S; de mail kan toch aangekomen zijn (niet opnieuw verstuurd)."}.get(fout, "") + (" Routes: " + ROUTES if fout else "")


def prive(host):
    """Wijst host (naam of adres) alleen naar privé-adressen (LAN, CGNAT, loopback, link-local)?"""
    from . import _LAN
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    adressen = set()
    for i in infos:
        try:
            a = ipaddress.ip_address(i[4][0].split("%")[0])
            adressen.add(getattr(a, "ipv4_mapped", None) or a)
        except ValueError:
            return False
    return bool(adressen) and all(any(a in n for n in _LAN if n.version == a.version) for a in adressen)


def context(ca=""):
    ctx = ssl.create_default_context(cafile=ca or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def fout_woord(ex):
    if isinstance(ex, smtplib.SMTPAuthenticationError):
        return "auth"
    if isinstance(ex, smtplib.SMTPRecipientsRefused):
        return "ontvanger"
    if isinstance(ex, smtplib.SMTPNotSupportedError):
        return "tls"
    if isinstance(ex, (ssl.SSLError, ssl.CertificateError)):
        return "tls"
    if isinstance(ex, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(ex, smtplib.SMTPServerDisconnected):  # smtplib maakt van een time-out bij het lezen een 'disconnected'
        return "timeout" if isinstance(ex.__context__, TimeoutError) or "timed out" in str(ex) else "verbinding"
    if isinstance(ex, (smtplib.SMTPSenderRefused, smtplib.SMTPDataError, smtplib.SMTPResponseException)):
        return "geweigerd"
    if isinstance(ex, (ConnectionError, OSError)):
        return "verbinding"
    if isinstance(ex, ValueError):
        return "inhoud"
    return "verbinding"


def bericht(cfg, onderwerp, tekst, melding=None, antwoord_op=None, nu=None):
    """De EmailMessage. Een koptekst die niet kan (ValueError) → het vaste onderwerp '[aiverslag] Melding #{id}' (besluit 37)."""
    import time
    nu = int(nu or time.time())
    msg = EmailMessage()
    msgid = f"<mb{melding or 0}.{nu}.{secrets.token_hex(4)}@{socket.gethostname() or 'aiverslag'}>"
    try:
        msg["Subject"] = str(onderwerp)[:150]
    except ValueError:
        del msg["Subject"]
        msg["Subject"] = f"[aiverslag] Melding #{melding or 0}"
    msg["From"] = cfg["van"]
    msg["To"] = ", ".join(cfg["aan"])
    msg["Date"] = formatdate(nu, localtime=True)
    msg["Message-ID"] = msgid
    if antwoord_op:
        msg["In-Reply-To"] = antwoord_op
        msg["References"] = antwoord_op
    msg["Auto-Submitted"] = "auto-generated"
    if melding:
        msg["X-Aiverslag-Melding"] = str(melding)
    msg.set_content(str(tekst), charset="utf-8")
    return msg, msgid


def _zend(cfg, wachtwoord, msg):
    t = cfg["timeout_s"]
    if cfg["tls"] == "ssl":
        s = smtplib.SMTP_SSL(cfg["host"], cfg["poort"], timeout=t, context=context(cfg.get("ca")))
    else:
        s = smtplib.SMTP(cfg["host"], cfg["poort"], timeout=t)
    try:
        s.ehlo()
        if cfg["tls"] == "starttls":
            if not s.has_extn("starttls"):
                raise smtplib.SMTPNotSupportedError("geen STARTTLS")
            s.starttls(context=context(cfg.get("ca")))
            s.ehlo()
        if cfg["gebruiker"]:
            s.login(cfg["gebruiker"], wachtwoord or "")
        s.send_message(msg, from_addr=cfg["van"], to_addrs=list(cfg["aan"]))
    finally:
        try:
            s.quit()
        except Exception:
            try:
                s.close()
            except Exception:
                pass


def stuur(cfg, wachtwoord, onderwerp, tekst, melding=None, antwoord_op=None, nu=None):
    """Verstuurt één e-mail. cfg = meldbeleid.smtp(). Geeft (ok, fout, msgid)."""
    try:                                              # ext65: in de taal van de server (AIV_TAAL)
        from .. import taal
        onderwerp, tekst = taal.uit(onderwerp), taal.uit(tekst)
    except Exception:
        pass
    if not cfg.get("host") or not cfg.get("aan"):
        return False, "niet ingesteld", None
    if cfg["tls"] == "geen":
        if wachtwoord:
            log("geen wachtwoord over een onversleutelde verbinding")
            return False, "tls", None
        if not prive(cfg["host"]):
            log("V5_SMTP_TLS=geen mag alleen naar een privé-adres")
            return False, "tls", None
    try:
        msg, msgid = bericht(cfg, onderwerp, tekst, melding, antwoord_op, nu)
    except ValueError:
        return False, "inhoud", None
    uit = []

    def doe():
        try:
            _zend(cfg, wachtwoord, msg)
            uit.append(None)
        except Exception as ex:
            uit.append(ex)

    th = threading.Thread(target=doe, name="meldbeleid-smtp", daemon=True)
    th.start()
    th.join(cfg["timeout_s"] + 1)
    if not uit:
        # de totale grens is voorbij, maar elke stap kreeg zijn eigen timeout: de thread kan de mail nog afleveren. Nog even wachten;
        # zonder uitslag is de uitkomst onzeker: 'onbekend' en geen herkansing (besluit 11: nooit dubbel)
        th.join(min(cfg["timeout_s"], NA_S))
    if not uit:
        log("geen uitslag binnen de grens")
        return False, "onbekend", None
    if uit[0] is not None:
        log(type(uit[0]).__name__)                    # nooit de tekst van de server
        return False, fout_woord(uit[0]), None
    return True, None, msgid


class _Module(sys.modules[__name__].__class__):
    """meldbeleid.smtp() blijft de instellingen geven, ook nu het attribuut 'smtp' van het pakket deze module is."""

    def __call__(self):
        from . import smtp_instellingen
        return smtp_instellingen()


sys.modules[__name__].__class__ = _Module
