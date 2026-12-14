# kern/pcap/ontleed.py — pcap/pcapng-ontleding in pure Python (ext43): geen scapy/dpkt nodig op de server.
# Leest klassiek pcap (µs en ns, beide byte-volgordes), pcapng (SHB/IDB/EPB/SPB) en de zip die OPNsense bij een download levert.
# Linklagen: Ethernet (+802.1Q/QinQ), Linux SLL/SLL2, RAW, BSD NULL/LOOP. Netwerk: IPv4 (eerste fragment), IPv6 met
# extensieheaders. Transport: TCP, UDP, ICMP/ICMPv6. Toepassing: DNS (UDP/TCP 53, compressie met lusbescherming), TLS-ClientHello
# (SNI, ALPN, versies, JA3; herassemblage over meerdere TCP-segmenten; GREASE genegeerd), HTTP-verzoeken (Host, User-Agent) en
# QUIC-detectie. Kapotte of afgekapte pakketten geven nooit een uitzondering: ze worden geteld.
import io, struct, hashlib, zipfile, ipaddress
from collections import namedtuple, defaultdict

Pakket = namedtuple("Pakket", "ts linktype data lengte afgekapt")
MAX_BYTES = 2 * 1024 * 1024 + 4096
MAX_PAKKETTEN = 200000
MAX_SEGMENTEN = 64                     # per TLS-stroom: een ClientHello past in een paar segmenten
GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}
HTTP_METHODES = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
DNS_TYPEN = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}


class Teller:
    def __init__(self):
        self.d = defaultdict(int)

    def __getitem__(self, k):
        return self.d[k]

    def plus(self, k, n=1):
        self.d[k] += n


# ---------------------------------------------------------------- bestanden
def lees(bron, tellers=None):
    """Iterator van Pakket uit bytes, een pad of een zip (zoals de OPNsense-download)."""
    t = tellers if tellers is not None else Teller()
    if isinstance(bron, (str, bytes)) and not isinstance(bron, bytes):
        with open(bron, "rb") as f:
            data = f.read(MAX_BYTES * 8)
    else:
        data = bytes(bron or b"")
    if data[:4] == b"PK\x03\x04":
        try:
            z = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            t.plus("fouten")
            return
        for info in sorted(z.infolist(), key=lambda i: i.filename)[:16]:
            if not info.filename.endswith((".pcap", ".pcapng", ".cap")):
                continue
            if info.file_size > MAX_BYTES * 4:                 # zipbom/te groot: niet uitpakken
                t.plus("te_groot_in_zip")
                continue
            try:
                inhoud = z.read(info)
            except Exception:
                t.plus("fouten")
                continue
            yield from lees(inhoud[: MAX_BYTES], t)
        return
    if len(data) > MAX_BYTES:
        t.plus("afgekapt_bestand")
        data = data[:MAX_BYTES]
    if len(data) < 24:
        if data:
            t.plus("fouten")
        return
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(data, t)
        return
    for endian, ns in (("<", False), (">", False), ("<", True), (">", True)):
        m = struct.unpack(endian + "I", magic)[0]
        if (m == 0xA1B2C3D4 and not ns) or (m == 0xA1B23C4D and ns):
            yield from _pcap(data, endian, ns, t)
            return
    t.plus("geen_pcap")


def _pcap(data, e, ns, t):
    linktype = struct.unpack(e + "I", data[20:24])[0] & 0x0FFFFFFF
    pos, n = 24, 0
    deler = 1e9 if ns else 1e6
    while pos + 16 <= len(data) and n < MAX_PAKKETTEN:
        sec, frac, incl, orig = struct.unpack(e + "IIII", data[pos:pos + 16])
        pos += 16
        if incl > 262144 or pos + incl > len(data):
            t.plus("afgekapt")
            break
        yield Pakket(sec + frac / deler, linktype, data[pos:pos + incl], orig, incl < orig)
        pos += incl
        n += 1
    if pos < len(data) and n < MAX_PAKKETTEN and len(data) - pos < 16:
        t.plus("afgekapt")


def _pcapng(data, t):
    pos, e, ifs, n = 0, "<", [], 0
    while pos + 12 <= len(data) and n < MAX_PAKKETTEN:
        btype = struct.unpack(e + "I", data[pos:pos + 4])[0]
        if btype == 0x0A0D0D0A:
            bom = data[pos + 8:pos + 12]
            e = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else None
            if e is None:
                t.plus("fouten")
                return
            ifs = []
        blen = struct.unpack(e + "I", data[pos + 4:pos + 8])[0]
        if blen < 12 or blen % 4 or pos + blen > len(data):
            t.plus("afgekapt")
            return
        body = data[pos + 8:pos + blen - 4]
        btype = struct.unpack(e + "I", data[pos:pos + 4])[0]
        if btype == 1 and len(body) >= 8:
            lt = struct.unpack(e + "H", body[:2])[0]
            res = 6
            opt = body[8:]
            while len(opt) >= 4:
                code, ol = struct.unpack(e + "HH", opt[:4])
                if code == 0:
                    break
                if code == 9 and ol >= 1 and len(opt) >= 5:
                    v = opt[4]
                    res = (v & 0x7F) if not v & 0x80 else -(v & 0x7F)
                opt = opt[4 + ol + ((4 - ol % 4) % 4):]
            ifs.append((lt, res))
        elif btype == 6 and len(body) >= 20:
            iid, hi, lo, cap, orig = struct.unpack(e + "IIIII", body[:20])
            if iid < len(ifs) and 20 + cap <= len(body):
                lt, res = ifs[iid]
                ruw = (hi << 32) | lo
                ts = ruw / (10 ** res) if res >= 0 else ruw / (2 ** -res)
                yield Pakket(ts, lt, body[20:20 + cap], orig, cap < orig)
                n += 1
            else:
                t.plus("fouten")
        elif btype == 3 and len(body) >= 4 and ifs:
            orig = struct.unpack(e + "I", body[:4])[0]
            cap = min(orig, len(body) - 4)
            yield Pakket(0.0, ifs[0][0], body[4:4 + cap], orig, cap < orig)
            n += 1
        pos += blen


# ---------------------------------------------------------------- decoderen
def _ip(b):
    try:
        return str(ipaddress.ip_address(b))
    except ValueError:
        return None


def decodeer(p):
    """Pakket → dict {src, dst, proto, sport, dport, payload, tcp: {seq, flags}} of None."""
    d, lt = p.data, p.linktype
    try:
        if lt == 1:
            if len(d) < 14:
                return None
            et, off = struct.unpack("!H", d[12:14])[0], 14
            while et in (0x8100, 0x88A8, 0x9100) and len(d) >= off + 4:
                et, off = struct.unpack("!H", d[off + 2:off + 4])[0], off + 4
            return _l3(et, d[off:])
        if lt == 113:
            if len(d) < 16:
                return None
            return _l3(struct.unpack("!H", d[14:16])[0], d[16:])
        if lt == 276:
            if len(d) < 20:
                return None
            return _l3(struct.unpack("!H", d[0:2])[0], d[20:])
        if lt in (101, 12, 14, 228, 229):
            if not d:
                return None
            v = d[0] >> 4
            return _l3(0x0800 if v == 4 else 0x86DD if v == 6 else 0, d)
        if lt in (0, 108):
            if len(d) < 4:
                return None
            fam = struct.unpack("<I", d[:4])[0] if lt == 0 else struct.unpack("!I", d[:4])[0]
            if fam > 0xFFFF:
                fam = struct.unpack("!I", d[:4])[0] if lt == 0 else fam
            return _l3(0x0800 if fam == 2 else 0x86DD if fam in (24, 28, 30, 10) else 0, d[4:])
    except (struct.error, IndexError):
        return None
    return None


def _l3(et, d):
    if et == 0x0800 and len(d) >= 20 and d[0] >> 4 == 4:
        ihl = (d[0] & 0x0F) * 4
        tot = struct.unpack("!H", d[2:4])[0]
        frag = struct.unpack("!H", d[6:8])[0]
        if ihl < 20 or len(d) < ihl:
            return None
        if frag & 0x1FFF:
            return {"src": _ip(d[12:16]), "dst": _ip(d[16:20]), "proto": d[9], "fragment": True, "payload": b""}
        return _l4(d[9], _ip(d[12:16]), _ip(d[16:20]), d[ihl:max(ihl, min(len(d), tot or len(d)))])
    if et == 0x86DD and len(d) >= 40:
        nh, off = d[6], 40
        src, dst = _ip(d[8:24]), _ip(d[24:40])
        for _ in range(8):
            if nh in (0, 43, 60) and len(d) >= off + 2:
                nh, off = d[off], off + (d[off + 1] + 1) * 8
            elif nh == 44 and len(d) >= off + 8:
                if struct.unpack("!H", d[off + 2:off + 4])[0] & 0xFFF8:
                    return {"src": src, "dst": dst, "proto": d[off], "fragment": True, "payload": b""}
                nh, off = d[off], off + 8
            else:
                break
        return _l4(nh, src, dst, d[off:])
    return None


def _l4(proto, src, dst, d):
    r = {"src": src, "dst": dst, "proto": proto, "sport": None, "dport": None, "payload": b""}
    if proto == 6 and len(d) >= 20:
        r["sport"], r["dport"], seq = struct.unpack("!HHI", d[:8])
        off = (d[12] >> 4) * 4
        r["tcp"] = {"seq": seq, "flags": d[13]}
        r["payload"] = d[off:] if off >= 20 else b""
    elif proto == 17 and len(d) >= 8:
        r["sport"], r["dport"] = struct.unpack("!HH", d[:4])
        r["payload"] = d[8:]
    elif proto in (1, 58) and len(d) >= 2:
        r["icmp"] = (d[0], d[1])
    return r


# ---------------------------------------------------------------- DNS
def _naam(b, off, diepte=0):
    labels, sprongen, eind = [], 0, None
    while off < len(b):
        n = b[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(b):
                return None, len(b)
            if eind is None:
                eind = off + 2
            off = ((n & 0x3F) << 8) | b[off + 1]
            sprongen += 1
            if sprongen > 20:
                return None, eind
            continue
        off += 1
        labels.append(b[off:off + n].decode("ascii", "replace"))
        off += n
        if len(labels) > 64:
            return None, len(b)
    return ".".join(labels).lower(), (eind if eind is not None else off)


def dns(payload):
    if len(payload) < 12:
        return None
    tid, flags, qd, an = struct.unpack("!HHHH", payload[:8])
    off = 12
    vragen, antwoorden = [], []
    for _ in range(min(qd, 4)):
        naam, off = _naam(payload, off)
        if naam is None or off + 4 > len(payload):
            return None
        qt = struct.unpack("!H", payload[off:off + 2])[0]
        off += 4
        vragen.append((naam, DNS_TYPEN.get(qt, str(qt))))
    for _ in range(min(an, 30)):
        naam, off = _naam(payload, off)
        if naam is None or off + 10 > len(payload):
            break
        at, _, _, rl = struct.unpack("!HHIH", payload[off:off + 10])
        off += 10
        rd = payload[off:off + rl]
        if at == 1 and rl == 4:
            antwoorden.append(_ip(rd))
        elif at == 28 and rl == 16:
            antwoorden.append(_ip(rd))
        elif at in (5, 12):
            n2, _ = _naam(payload, off)
            if n2:
                antwoorden.append(n2)
        off += rl
    return {"id": tid, "antwoord": bool(flags & 0x8000), "rcode": flags & 0x0F, "vragen": vragen, "antwoorden": [a for a in antwoorden if a]}


# ---------------------------------------------------------------- TLS
def client_hello(b):
    """Ontleedt een TLS-record (of de handshake) met een ClientHello. Geeft dict of None."""
    if len(b) < 9 or b[0] != 0x16:
        return None
    rlen = struct.unpack("!H", b[3:5])[0]
    h = b[5:5 + rlen]
    if len(h) < 4 or h[0] != 1:
        return None
    hlen = int.from_bytes(h[1:4], "big")
    h = h[4:4 + hlen]
    if len(h) < 38:
        return None
    versie = struct.unpack("!H", h[:2])[0]
    off = 34
    sid = h[off]
    off += 1 + sid
    if off + 2 > len(h):
        return None
    cl = struct.unpack("!H", h[off:off + 2])[0]
    ciphers = [struct.unpack("!H", h[off + 2 + i:off + 4 + i])[0] for i in range(0, cl - 1, 2) if off + 4 + i <= len(h)]
    off += 2 + cl
    if off >= len(h):
        return None
    off += 1 + h[off]
    uit = {"versie": versie, "ciphers": ciphers, "extensies": [], "groepen": [], "punten": [], "sni": None, "alpn": [], "versies": []}
    if off + 2 > len(h):
        return uit
    el = struct.unpack("!H", h[off:off + 2])[0]
    off += 2
    eind = min(len(h), off + el)
    while off + 4 <= eind:
        et, ln = struct.unpack("!HH", h[off:off + 4])
        ed = h[off + 4:off + 4 + ln]
        uit["extensies"].append(et)
        if et == 0 and len(ed) >= 5:
            nl = struct.unpack("!H", ed[3:5])[0]
            uit["sni"] = ed[5:5 + nl].decode("ascii", "replace").lower() or None
        elif et == 16 and len(ed) >= 2:
            p = 2
            while p < len(ed):
                n = ed[p]
                uit["alpn"].append(ed[p + 1:p + 1 + n].decode("ascii", "replace"))
                p += 1 + n
        elif et == 10 and len(ed) >= 2:
            gl = struct.unpack("!H", ed[:2])[0]
            uit["groepen"] = [struct.unpack("!H", ed[2 + i:4 + i])[0] for i in range(0, gl - 1, 2) if 4 + i <= len(ed)]
        elif et == 11 and len(ed) >= 1:
            uit["punten"] = list(ed[1:1 + ed[0]])
        elif et == 43 and len(ed) >= 1:
            uit["versies"] = [struct.unpack("!H", ed[1 + i:3 + i])[0] for i in range(0, ed[0] - 1, 2) if 3 + i <= len(ed)]
        off += 4 + ln
    return uit


def ja3_van(hello):
    """(JA3-string, md5) volgens de definitie van Salesforce; GREASE-waarden weggelaten."""
    deel = lambda xs: "-".join(str(x) for x in xs if x not in GREASE)
    s = ",".join([str(hello.get("versie") or 0), deel(hello.get("ciphers") or []), deel(hello.get("extensies") or []),
                  deel(hello.get("groepen") or []), "-".join(str(x) for x in hello.get("punten") or [])])
    return s, hashlib.md5(s.encode()).hexdigest()


def tls_versie(hello):
    vs = [v for v in hello.get("versies") or [] if v not in GREASE]
    v = max(vs) if vs else hello.get("versie")
    return {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}.get(v, hex(v or 0))


# ---------------------------------------------------------------- HTTP
def http_verzoek(b):
    if not b.startswith(HTTP_METHODES):
        return None
    kop = b[:4096].split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace").split("\r\n")
    delen = kop[0].split(" ")
    uit = {"methode": delen[0], "pad": (delen[1] if len(delen) > 1 else "")[:200], "host": None, "ua": None}
    for r in kop[1:60]:
        k, _, v = r.partition(":")
        if k.strip().lower() == "host":
            uit["host"] = v.strip().lower()[:200]
        elif k.strip().lower() == "user-agent":
            uit["ua"] = v.strip()[:200]
    return uit


# ---------------------------------------------------------------- alles samen
def analyseer(pakketten, tellers=None):
    t = tellers if tellers is not None else Teller()
    flows, dnsl, tls, http, quic = {}, [], [], [], []
    icmp = defaultdict(int)
    stromen = {}
    eerst = laatst = None
    for p in pakketten:
        t.plus("pakketten")
        t.plus("bytes", p.lengte)
        if p.afgekapt:
            t.plus("afgekapt")
        eerst = p.ts if eerst is None else min(eerst, p.ts)
        laatst = p.ts if laatst is None else max(laatst, p.ts)
        try:
            d = decodeer(p)
        except Exception:
            d = None
        if not d or not d.get("src"):
            t.plus("niet_ontleed")
            continue
        proto = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp6"}.get(d["proto"], str(d["proto"]))
        t.plus("proto:" + proto)
        k = (d["src"], d["dst"], d.get("sport"), d.get("dport"), proto)
        f = flows.get(k)
        if f is None:
            if len(flows) >= 5000:
                t.plus("te_veel_flows")
            else:
                f = flows[k] = {"src": d["src"], "dst": d["dst"], "sport": d.get("sport"), "dport": d.get("dport"), "proto": proto,
                                "pakketten": 0, "bytes": 0, "eerst": p.ts, "laatst": p.ts}
        if f is not None:
            f["pakketten"] += 1
            f["bytes"] += p.lengte
            f["laatst"] = p.ts
        if d.get("icmp"):
            icmp[f"{proto}:{d['icmp'][0]}"] += 1
        pl = d.get("payload") or b""
        try:
            if proto in ("udp", "tcp") and (d.get("sport") == 53 or d.get("dport") == 53) and pl:
                q = dns(pl[2:] if proto == "tcp" else pl)
                if q:
                    for naam, typ in q["vragen"]:
                        dnsl.append({"ts": p.ts, "client": d["dst"] if q["antwoord"] else d["src"], "server": d["src"] if q["antwoord"] else d["dst"],
                                     "id": q["id"], "vraag": naam, "type": typ, "rcode": q["rcode"], "antwoorden": q["antwoorden"][:10],
                                     "richting": "antwoord" if q["antwoord"] else "vraag"})
                else:
                    t.plus("dns_kapot")
            elif proto == "tcp" and pl:
                sk = (d["src"], d.get("sport"), d["dst"], d.get("dport"))
                s = stromen.get(sk)
                if s is None and pl[:1] == b"\x16" and len(pl) >= 3 and pl[1] == 3:
                    s = stromen[sk] = {"seq0": d["tcp"]["seq"], "delen": {}, "klaar": False, "ts": p.ts}
                if s is not None and not s["klaar"]:
                    rel = (d["tcp"]["seq"] - s["seq0"]) & 0xFFFFFFFF
                    if len(s["delen"]) >= MAX_SEGMENTEN:     # duizenden mini-segmenten: kwadratisch samenvoegen → opgeven
                        s["klaar"] = True
                        t.plus("tls_te_veel_segmenten")
                    elif rel < 16384:
                        s["delen"][rel] = pl
                        buf = _aaneen(s["delen"])
                        if len(buf) >= 5:
                            nodig = 5 + struct.unpack("!H", buf[3:5])[0]
                            if len(buf) >= nodig:
                                s["klaar"] = True
                                h = client_hello(buf[:nodig])
                                if h:
                                    js, md5 = ja3_van(h)
                                    tls.append({"ts": s["ts"], "src": d["src"], "dst": d["dst"], "dport": d.get("dport"), "sni": h["sni"],
                                                "alpn": h["alpn"][:5], "versie": tls_versie(h), "ciphers_n": len([c for c in h["ciphers"] if c not in GREASE]),
                                                "ja3": js, "ja3_md5": md5})
                elif s is None:
                    v = http_verzoek(pl)
                    if v:
                        http.append(dict(v, ts=p.ts, src=d["src"], dst=d["dst"], dport=d.get("dport")))
            elif proto == "udp" and d.get("dport") == 443 and len(pl) >= 5 and pl[0] & 0x80:
                quic.append({"ts": p.ts, "src": d["src"], "dst": d["dst"], "dport": 443, "versie": pl[1:5].hex()})
        except Exception:
            t.plus("fouten")
    fl = sorted(flows.values(), key=lambda x: -x["bytes"])[:500]
    gezien_q = set()
    quic_uniek = []
    for q in quic:
        k = (q["src"], q["dst"])
        if k not in gezien_q:
            gezien_q.add(k)
            quic_uniek.append(q)
    return {"flows": fl, "dns": dnsl[:2000], "tls": tls[:1000], "http": http[:1000], "icmp": dict(icmp), "quic": quic_uniek[:200],
            "tellers": dict(t.d), "periode": {"eerst": eerst, "laatst": laatst}}


def _aaneen(delen):
    buf, pos = b"", 0
    for rel in sorted(delen):
        if rel > pos:
            break
        stuk = delen[rel]
        buf += stuk[pos - rel:]
        pos = len(buf)
    return buf


def ontleed(bron):
    """Gemak: bytes/pad/zip → analyse-dict (met tellers, ook voor fouten)."""
    t = Teller()
    return analyseer(lees(bron, t), t)
