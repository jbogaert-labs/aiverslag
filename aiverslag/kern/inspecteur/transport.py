# kern/inspecteur/transport.py — SSH-transport van de inspecteur (ext44) met de OpenSSH-client van het systeem.
# Afgedwongen: geen ssh_config (-F /dev/null), alleen de eigen sleutel (IdentitiesOnly, IdentityAgent=none), geen agent-, X11- of
# poortdoorgifte, geen TTY, geen wachtwoorden, een gepinde hostsleutel (StrictHostKeyChecking=yes met een eigen known_hosts per
# host, TOFU via Koppelen + jouw bevestiging), één commando per verbinding, time-out 20 s, uitvoer ≤ 256 KB, sha256 van de uitvoer.
import os, re, time, base64, shutil, hashlib, threading, subprocess
from .. import ip_strikt

from .. import E, EI, OPSLAG, aan  # noqa: F401

LIMIET = 256 * 1024
TIMEOUT_S = 20
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
HOSTKEY_ALG = {"ssh-rsa": "rsa-sha2-512,rsa-sha2-256"}   # een gepinde RSA-sleutel nooit met SHA-1-handtekeningen (ssh-rsa) controleren
SLEUTELTYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa")


def map_pad(*delen):
    p = os.path.join(OPSLAG, "inspecteur", *delen)
    os.makedirs(p, mode=0o700, exist_ok=True)
    try:
        os.chmod(p, 0o700)
    except OSError:
        pass
    return p


def sleutel_pad():
    return os.path.join(map_pad("sleutels"), "id_ed25519")


def sleutel(maak=False):
    """De eigen sleutel van de inspecteur: {pad, publiek, vingerafdruk} (maak=True: aanmaken als hij ontbreekt)."""
    p = sleutel_pad()
    if not os.path.exists(p):
        if not maak:
            return {"pad": None, "publiek": None, "vingerafdruk": None}
        if not shutil.which("ssh-keygen"):
            raise ValueError("ssh-keygen ontbreekt op deze server: installeer het pakket openssh-client (apt-get install openssh-client)")
        r = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", f"aiverslag-inspecteur@{os.uname().nodename}"[:60], "-f", p],
                           capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
        if r.returncode != 0:
            raise RuntimeError(f"ssh-keygen mislukt: {(r.stderr or r.stdout).strip()[:200]}")
        os.chmod(p, 0o600)
    pub = open(p + ".pub", encoding="utf-8").read().strip() if os.path.exists(p + ".pub") else None
    fp = vingerafdruk(pub.split()[1]) if pub and len(pub.split()) > 1 else None
    return {"pad": p, "publiek": pub, "vingerafdruk": fp}


def vingerafdruk(b64):
    blob = base64.b64decode(b64.encode() + b"=" * (-len(b64) % 4))
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _ip(ip):
    return ip_strikt(ip)


def _hostnaam(ip, poort):
    return ip if int(poort) == 22 else f"[{ip}]:{int(poort)}"


UIT = "de inspecteur staat uit (V5_INSPECTEUR=0): geen verbinding gemaakt"


def aan_():
    """ext47: de hoofdschakelaar geldt voor ELKE verbinding met een host (knop, planner, analist, taak in de wachtrij, test, koppelen)."""
    return aan("V5_INSPECTEUR", True)


def scan(ip, poort=22, timeout=5):
    """ssh-keyscan: [(type, b64, vingerafdruk)] — sterkste type eerst."""
    if not aan_():
        raise ValueError(UIT)
    ip = _ip(ip)
    r = subprocess.run(["ssh-keyscan", "-T", str(int(timeout)), "-p", str(int(poort)), "-t", "ed25519,ecdsa,rsa", "--", ip],
                       capture_output=True, text=True, timeout=timeout + 10, stdin=subprocess.DEVNULL)
    uit = []
    for regel in (r.stdout or "").splitlines():
        if regel.startswith("#") or not regel.strip():
            continue
        delen = regel.split()
        if len(delen) >= 3 and delen[1] in SLEUTELTYPES and re.fullmatch(r"[A-Za-z0-9+/=]{20,4000}", delen[2]):
            uit.append((delen[1], delen[2], vingerafdruk(delen[2])))
    uit.sort(key=lambda x: SLEUTELTYPES.index(x[0]) if x[0] in SLEUTELTYPES else 99)
    return uit


def pin_pad(hid):
    if not re.fullmatch(r"h[0-9a-f]{8}", hid or ""):
        raise ValueError("ongeldige host-id")
    return os.path.join(map_pad("known_hosts"), hid)


def pin(hid, ip, poort, sleuteltype, b64):
    p = pin_pad(hid)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"{_hostnaam(_ip(ip), poort)} {sleuteltype} {b64}\n")
    return p


def gepind(hid):
    try:
        regel = open(pin_pad(hid), encoding="utf-8").read().split()
        return {"type": regel[1], "vingerafdruk": vingerafdruk(regel[2])} if len(regel) >= 3 else None
    except (OSError, ValueError):
        return None


def argv(profiel, regel_):
    """De volledige ssh-opdracht (lijst, geen shell)."""
    hid = profiel["id"]
    st = gepind(hid)
    if not st:
        raise ValueError("host niet gekoppeld (geen gepinde hostsleutel): eerst Koppelen en de vingerafdruk bevestigen")
    if profiel.get("fingerprint") and st["vingerafdruk"] != profiel["fingerprint"]:
        raise ValueError("de gepinde hostsleutel komt niet overeen met de bevestigde vingerafdruk")
    key = profiel.get("ssh_key") or sleutel_pad()
    if os.path.realpath(os.path.dirname(key)) != os.path.realpath(map_pad("sleutels")) or not os.path.isfile(key):
        raise ValueError("de SSH-sleutel moet in de sleutelmap van de inspecteur staan")
    gebruiker = profiel.get("gebruiker") or "aiv-inspect"
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}", gebruiker):
        raise ValueError("ongeldige gebruikersnaam")
    if not re.fullmatch(r"aiv [a-z0-9.]{1,30}( \d{1,5})?", regel_):
        raise ValueError("ongeldige opdrachtregel")
    return ["ssh", "-T", "-F", "/dev/null",
            "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
            "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "RequestTTY=no", "-o", "Tunnel=no",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={pin_pad(hid)}", "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", f"HostKeyAlgorithms={HOSTKEY_ALG.get(st['type'], st['type'])}", "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no",
            "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "PreferredAuthentications=publickey",
            "-o", f"ConnectTimeout={min(10, max(2, EI('V5_INSPECTEUR_CONNECT_S', 5)))}", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "LogLevel=ERROR",
            "-i", key, "-p", str(int(profiel.get("poort") or 22)), "-l", gebruiker, "--", _ip(profiel["ip"]), regel_]


def _lees(stroom, buf, limiet, vol):
    """Leest tot EOF; bewaart hoogstens `limiet` bytes en zet `vol` zodra er méér komt (ook als de buffer precies vol was)."""
    try:
        while True:
            b = stroom.read(65536)
            if not b:
                break
            ruimte = limiet - len(buf[0])
            if ruimte > 0:
                buf[0] += b[:ruimte]
            if len(b) > max(0, ruimte):
                vol.set()
    except Exception:
        pass


def voer_uit(profiel, regel_, timeout=TIMEOUT_S, limiet=LIMIET):
    """Eén commando over één verbinding. Geeft {rc, ms, bytes, sha256, uitvoer (tekst), afgekapt, fout, stderr}."""
    if not aan_():
        return {"rc": None, "ms": 0, "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest(), "uitvoer": "", "afgekapt": False,
                "fout": UIT, "stderr": ""}
    cmd = argv(profiel, regel_)
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C", "HOME": map_pad()}
    t0 = time.monotonic()
    p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, close_fds=True,
                         start_new_session=True)
    out, err, vol = [b""], [b""], threading.Event()
    t1 = threading.Thread(target=_lees, args=(p.stdout, out, limiet, vol), daemon=True)
    t2 = threading.Thread(target=_lees, args=(p.stderr, err, 8192, threading.Event()), daemon=True)
    t1.start()
    t2.start()
    fout = None
    deadline = t0 + float(timeout)
    while p.poll() is None:
        if vol.is_set():
            fout = f"uitvoer groter dan {limiet // 1024} KB: afgebroken"
            break
        if time.monotonic() >= deadline:
            fout = f"time-out ({int(timeout)} s)"
            break
        time.sleep(0.05)
    if p.poll() is None:
        try:
            os.killpg(p.pid, 9)
        except Exception:
            p.kill()
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        pass
    t1.join(2)
    t2.join(2)
    ruw = out[0][:limiet]
    ms = int((time.monotonic() - t0) * 1000)
    stderr = err[0][:4000].decode("utf-8", "replace").strip()
    rc = p.returncode if fout is None else None
    if fout is None and rc not in (0,):
        if rc == 255:
            fout = "SSH-verbinding mislukt: " + (stderr.splitlines()[-1] if stderr else "onbekende fout")
        elif rc == 126:
            fout = "de wrapper op de host weigerde: " + (stderr.splitlines()[-1] if stderr else "")
        elif rc == 124:
            fout = "time-out op de host (20 s)"
    return {"rc": rc, "ms": ms, "bytes": len(ruw), "sha256": hashlib.sha256(ruw).hexdigest(), "uitvoer": ruw.decode("utf-8", "replace"),
            "afgekapt": vol.is_set(), "fout": fout[:300] if fout else None, "stderr": stderr[:500]}
