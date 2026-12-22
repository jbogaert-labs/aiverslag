import re, ipaddress, json, os, shlex, requests
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY
ALIAS = os.environ.get("BLOCK_ALIAS", "AI_Blocklist")
DENY = {"pf", "routing", "webgui", "configd", "login", "openssh", "sysctl"}

def clean(fix, ctx, services):
    if not isinstance(fix, dict): return None
    t = str(fix.get("type", "")); p = str(fix.get("param") or "").strip()
    if t == "manueel": return {"type": t, "param": ""}
    if t == "block_ip":
        try: ip = ipaddress.ip_address(p)
        except ValueError: return None
        if not ip.is_global: return None
        if not re.search(r"(?<![\d.])" + re.escape(p) + r"(?!\d)(?!\.\w)", ctx): return None
        return {"type": t, "param": str(ip)}
    if t in ("restart_service", "start_service") and re.fullmatch(r"[A-Za-z0-9_.\-]+", p) and p in services and p not in DENY:
        return {"type": t, "param": p}
    return None

def plan(fix):
    if fix["type"] == "block_ip":
        return "POST", f"/api/firewall/alias_util/add/{ALIAS}", {"address": fix["param"]}
    if fix["type"] == "restart_service":
        return "POST", f"/api/core/service/restart/{fix['param']}", {}
    if fix["type"] == "start_service":
        return "POST", f"/api/core/service/start/{fix['param']}", {}
    return None

def describe(fix, base):
    pl = plan(fix)
    if not pl: return {"call": None, "curl": "", "note": "Handmatige stap, geen automatische call."}
    m, path, body = pl; url = base + path
    curl = (f"curl -k -u \"$OPN_WKEY:$OPN_WSECRET\" -X {m} -H 'Content-Type: application/json' "
            f"-d {shlex.quote(json.dumps(body))} {shlex.quote(url)}")
    note = (f"Vereist alias '{ALIAS}' met een block-regel. Wijziging geldt direct in de pf-tabel."
            if fix["type"] == "block_ip" else ("De service wordt gestart." if fix["type"] == "start_service" else "De service wordt kort herstart."))
    return {"call": {"method": m, "url": url, "body": body}, "curl": curl, "note": note}

def execute(fix, base, auth):
    m, path, body = plan(fix)
    r = requests.request(m, base + path, json=body, auth=auth, verify=_tlsv.opn(), timeout=30)
    return f"HTTP {r.status_code}: {r.text[:400]}"


def gelukt(res):
    """Heeft de firewall of CrowdSec de fix aanvaard? OPNsense geeft een weigering soms met HTTP 200 en result: failed."""
    return bool(re.match(r"HTTP 2\d\d\b", res or "")) and not re.search(r'"(?:result|status)"\s*:\s*"(?:fail|error)', res, re.I)
