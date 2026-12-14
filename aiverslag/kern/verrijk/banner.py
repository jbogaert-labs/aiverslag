# kern/verrijk/banner.py — servicebanner van een dienst op het EIGEN netwerk (of het eigen WAN-IP): leest passief de eerste
# bytes (SSH, FTP, SMTP, POP3, IMAP, MySQL …), voor HTTP een HEAD-verzoek (Server-kop), voor TLS-poorten het certificaat
# (onderwerp/uitgever, zonder verificatie). Extern alleen met V5_ACTIEF_EXTERN=1: contact maken met een verdachte host is geen
# passieve actie. V5_BANNERS=0 zet het uit. Elke banner gaat door een paar regexen voor product en versie.
import re, ssl, socket, ipaddress
from .. import ip_strikt

PRODUCTEN = [(re.compile(r"OpenSSH[_-]([\w.]+)", re.I), "OpenSSH"), (re.compile(r"dropbear[_-]?([\w.]+)?", re.I), "Dropbear"),
             (re.compile(r"nginx/([\w.]+)", re.I), "nginx"), (re.compile(r"Apache/([\w.]+)", re.I), "Apache"),
             (re.compile(r"Microsoft-IIS/([\w.]+)", re.I), "IIS"), (re.compile(r"lighttpd/([\w.]+)", re.I), "lighttpd"),
             (re.compile(r"vsFTPd ([\w.]+)", re.I), "vsFTPd"), (re.compile(r"ProFTPD ([\w.]+)", re.I), "ProFTPD"),
             (re.compile(r"Postfix", re.I), "Postfix"), (re.compile(r"Exim ([\w.]+)", re.I), "Exim"), (re.compile(r"Dovecot", re.I), "Dovecot"),
             (re.compile(r"MiniUPnPd/([\w.]+)", re.I), "MiniUPnPd"), (re.compile(r"(\d+\.\d+\.\d+)[\w.-]*-MariaDB", re.I), "MariaDB"),
             (re.compile(r"Caddy", re.I), "Caddy"), (re.compile(r"Synology", re.I), "Synology"), (re.compile(r"RouterOS ?([\w.]+)?", re.I), "RouterOS")]
HTTP_POORTEN = {80, 8000, 8008, 8080, 8081, 8088, 8888, 5000, 9000}
TLS_POORTEN = {443, 8443, 993, 995, 465, 636, 5001, 9443}


def toegestaan(ip):
    """(ok, reden): alleen eigen netwerk/eigen WAN, tenzij V5_ACTIEF_EXTERN=1."""
    from .. import E, aan
    if not aan("V5_BANNERS", True):
        return False, "banners staan uit (V5_BANNERS=0)"
    try:
        a = ipaddress.ip_address(ip_strikt(ip))
    except ValueError:
        return False, "ongeldig IP-adres"
    wan = set()
    if E("WAN_IP"):
        wan |= {x.strip() for x in E("WAN_IP").split(",")}
    try:
        from v2 import kern as k2
        c = k2.db()
        try:
            t = k2.mget(c, "topo_api") or {}
        finally:
            c.close()
        wan |= set(t.get("wan") or [])
        netten = [ipaddress.ip_network(s[0], strict=False) for s in (t.get("subnets") or []) if s and s[0]]
    except Exception:
        netten = []
    if str(a) in wan:
        return True, "eigen WAN-adres"
    if not a.is_global:
        if not netten or any(a.version == n.version and a in n for n in netten):
            return True, "eigen netwerk"
        return False, "privé-adres buiten de gekende subnetten"
    if aan("V5_ACTIEF_EXTERN", False):
        return True, "extern toegestaan (V5_ACTIEF_EXTERN=1)"
    return False, "extern adres: banners alleen met V5_ACTIEF_EXTERN=1 (actief contact met een verdachte host)"


def herken(tekst):
    for rx, naam in PRODUCTEN:
        m = rx.search(tekst or "")
        if m:
            return naam, (m.group(1) if m.groups() and m.group(1) else None)
    return None, None


def grijp(ip, poort, timeout=3.0):
    ok, reden = toegestaan(ip)
    poort = int(poort)
    if not 1 <= poort <= 65535:
        raise ValueError("ongeldige poort")
    if not ok:
        return {"ok": False, "ip": ip, "poort": poort, "fout": reden}
    uit = {"ok": True, "ip": str(ip), "poort": poort, "banner": "", "product": None, "versie": None}
    try:
        if poort in TLS_POORTEN:
            ctx = ssl.create_default_context()
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            with socket.create_connection((str(ip), poort), timeout=timeout) as s:
                with ctx.wrap_socket(s, server_hostname=None) as t:
                    der = t.getpeercert(binary_form=True)
                    uit["tls"] = t.version()
            uit["certificaat"] = _cert_info(der)
            uit["banner"] = f"TLS {uit.get('tls')} certificaat {uit['certificaat'].get('onderwerp') or '?'}"
        else:
            with socket.create_connection((str(ip), poort), timeout=timeout) as s:
                s.settimeout(timeout)
                if poort in HTTP_POORTEN:
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + str(ip).encode() + b"\r\nUser-Agent: aiverslag-inspectie\r\n\r\n")
                data = b""
                try:
                    while len(data) < 512:
                        b = s.recv(512 - len(data))
                        if not b:
                            break
                        data += b
                        if poort not in HTTP_POORTEN:
                            break
                except socket.timeout:
                    pass
            tekst = data[:512].decode("utf-8", "replace")
            if poort in HTTP_POORTEN:
                m = re.search(r"^Server:\s*(.+?)\r?$", tekst, re.I | re.M)
                tekst = (m.group(1) if m else tekst.split("\r\n", 1)[0])
            uit["banner"] = re.sub(r"[\x00-\x08\x0b-\x1f]", "", tekst).strip()[:300]
        uit["product"], uit["versie"] = herken(uit["banner"])
    except Exception as ex:
        uit.update(ok=False, fout=f"{type(ex).__name__}: {ex}"[:200])
    return uit


def _cert_info(der):
    """Onderwerp en uitgever uit een DER-certificaat (cryptography als die er is), plus sha1 (voor SSLBL)."""
    import hashlib
    info = {"sha1": hashlib.sha1(der).hexdigest() if der else None}
    try:
        from cryptography import x509
        c = x509.load_der_x509_certificate(der)
        info["onderwerp"] = c.subject.rfc4514_string()[:200]
        info["uitgever"] = c.issuer.rfc4514_string()[:200]
        info["geldig_tot"] = c.not_valid_after_utc.isoformat() if hasattr(c, "not_valid_after_utc") else str(c.not_valid_after)
    except Exception:
        pass
    return info
