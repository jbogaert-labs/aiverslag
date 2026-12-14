# kern/export/anoniem.py — anonimisering van een exportpakket (ext42).
#  - publieke IPv4 → RFC 5737 (192.0.2.x, 198.51.100.x, 203.0.113.x), overloop → RFC 2544 (198.18.0.0/15) → 240.0.0.0/4 (gereserveerd);
#    publieke IPv6 → RFC 3849 (2001:db8::/32); privé-, link-local-, CGNAT-, ULA-, loopback- en multicastadressen blijven
#  - MAC-adressen → MAC_001 …, toestel- en hostnamen → HOST_001 …, gebruikers → USER_001 …
#  - domeinen: eigen/lokale → EIGEN_001.example (lokale achtervoegsels .lan/.local/.home.arpa/.internal blijven), bekende
#    infrastructuur en domeinen op een dreigingslijst blijven ongewijzigd (geen persoonsgegevens, wel nodig voor de analyse),
#    alle andere → DOMAIN_001.<tld> met generieke sublabels (www, mail, api …) behouden en andere sublabels als h1, h2 …
# De mapping is persistent (export.map, 0600, nooit in het pakket) zodat pseudoniemen over exports heen gelijk blijven en een
# bijsturing die naar HOST_003 of 198.51.100.7 verwijst, teruggezet kan worden.
import os, re, json, time, functools, ipaddress, threading

RFC5737 = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
RFC2544 = ipaddress.ip_network("198.18.0.0/15")
RESERVE4 = ipaddress.ip_network("240.0.0.0/4")        # derde overloop: gereserveerd, nooit routeerbaar (268 miljoen adressen)
POOL4 = [*RFC5737, RFC2544, RESERVE4]                  # in deze volgorde uitgedeeld (de teller in export.map blijft geldig)
RFC3849 = ipaddress.ip_network("2001:db8::/32")
LOKAAL_ACHTER = ("lan", "local", "home.arpa", "internal", "localdomain", "home", "intranet", "corp", "private")
GENERIEK = {"www", "www2", "mail", "smtp", "imap", "pop", "pop3", "mx", "mx1", "mx2", "api", "cdn", "static", "img", "images", "m", "mobile",
            "login", "auth", "sso", "account", "accounts", "update", "updates", "dl", "download", "downloads", "ns", "ns1", "ns2", "ns3",
            "dns", "app", "apps", "web", "portal", "admin", "vpn", "remote", "webmail", "autodiscover", "time", "ntp", "push", "edge", "ws"}
INFRA = {
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com", "gvt1.com", "gvt2.com", "youtube.com",
    "ytimg.com", "ggpht.com", "doubleclick.net", "google-analytics.com", "googletagmanager.com", "android.com", "1e100.net", "dns.google",
    "apple.com", "icloud.com", "icloud-content.com", "mzstatic.com", "apple-dns.net", "aaplimg.com", "cdn-apple.com",
    "microsoft.com", "windowsupdate.com", "windows.com", "windows.net", "live.com", "office.com", "office.net", "office365.com",
    "microsoftonline.com", "msftncsi.com", "msftconnecttest.com", "msn.com", "bing.com", "azure.com", "azureedge.net", "skype.com",
    "xboxlive.com", "outlook.com", "sharepoint.com", "onedrive.com", "msedge.net", "trafficmanager.net", "visualstudio.com",
    "akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net", "edgekey.net", "edgesuite.net", "cloudflare.com", "cloudflare.net",
    "cloudflare-dns.com", "one.one.one.one", "amazonaws.com", "amazon.com", "cloudfront.net", "aws.amazon.com", "fastly.net",
    "fastlylb.net", "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.net", "whatsapp.com", "meta.com", "netflix.com",
    "nflxvideo.net", "nflximg.net", "nflxso.net", "spotify.com", "scdn.co", "github.com", "githubusercontent.com", "github.io",
    "ubuntu.com", "canonical.com", "debian.org", "mozilla.org", "mozilla.net", "firefox.com", "opnsense.org", "zenarmor.com",
    "sunnyvalley.io", "crowdsec.net", "abuse.ch", "spamhaus.org", "proxmox.com", "docker.com", "docker.io", "pypi.org",
    "pythonhosted.org", "npmjs.org", "ntp.org", "pool.ntp.org", "steampowered.com", "steamcontent.com", "valvesoftware.com",
    "twitch.tv", "ttvnw.net", "tiktokcdn.com", "samsung.com", "samsungcloud.com", "lgtvsdp.com", "roku.com", "sonos.com",
    "ui.com", "ubnt.com", "tplinkcloud.com", "tp-link.com", "omadanetworks.com", "letsencrypt.org", "lencr.org", "digicert.com",
    "sectigo.com", "globalsign.com", "verisign.com", "quad9.net", "opendns.com", "nextdns.io", "adguard-dns.com", "ollama.com",
    "huggingface.co", "openai.com", "anthropic.com", "claude.ai", "wikipedia.org", "wikimedia.org", "yahoo.com", "duckduckgo.com",
    "telenet.be", "proximus.be", "skynet.be", "orange.be", "base.be", "belgium.be", "fgov.be", "kbc.be", "belfius.be", "ing.be",
}
TLDS = set("""com net org edu gov mil int io be nl de fr uk eu info biz ru cn xyz top online site app dev cloud me tv co us ca au jp br in it
es pl se no dk fi ch at cz tk ml ga cf gq link club shop live store tech ai gg cc ws su ir kp arpa local lan home internal example test
invalid localhost name mobi pro asia tel travel jobs ly to nu am fm im is lu li lt lv ee sk si hr hu ro bg gr pt ie tr ua by kz il sa ae
za ng ke eg ma tn mx ar cl pe ve uy kr tw hk sg my th vn id ph nz pk bd lk np ir iq sy jo lb kw qa om bh ye af tj uz tm kg mn ge az am
work today world news email cam icu buzz bar rest fit lol fun win bid loan date racing review stream download zip mov ooo quest vip
website space press host press network digital solutions services media agency""".split())

# topleveldomeinen (ICANN-deel van de Public Suffix List, versie 2025-04-07; IDN als punycode) — voor de herkenning van domeinen
_TLD_LIJST = (
    "aaa aarp abb abbott abbvie abc able abogado abudhabi ac academy accenture accountant accountants aco actor ad ads adult ae aeg "
    "aero aetna af afl africa ag agakhan agency ai aig airbus airforce airtel akdn al alibaba alipay allfinanz allstate ally alsace "
    "alstom am amazon americanexpress americanfamily amex amfam amica amsterdam analytics android anquan anz ao aol apartments app "
    "apple aq aquarelle ar arab aramco archi army arpa art arte as asda asia associates at athleta attorney au auction audi audible "
    "audio auspost author auto autos aw aws ax axa az azure ba baby baidu banamex band bank bar barcelona barclaycard barclays barefoot "
    "bargains baseball basketball bauhaus bayern bb bbc bbt bbva bcg bcn bd be beats beauty beer bentley berlin best bestbuy bet bf bg "
    "bh bharti bi bible bid bike bing bingo bio biz bj black blackfriday blockbuster blog bloomberg blue bm bms bmw bn bnpparibas bo "
    "boats boehringer bofa bom bond boo book booking bosch bostik boston bot boutique box br bradesco bridgestone broadway broker "
    "brother brussels bs bt build builders business buy buzz bv bw by bz bzh ca cab cafe cal call calvinklein cam camera camp canon "
    "capetown capital capitalone car caravan cards care career careers cars casa case cash casino cat catering catholic cba cbn cbre cc "
    "cd center ceo cern cf cfa cfd cg ch chanel channel charity chase chat cheap chintai christmas chrome church ci cipriani circle "
    "cisco citadel citi citic city ck cl claims cleaning click clinic clinique clothing cloud club clubmed cm cn co coach codes coffee "
    "college cologne com commbank community company compare computer comsec condos construction consulting contact contractors cooking "
    "cool coop corsica country coupon coupons courses cpa cr credit creditcard creditunion cricket crown crs cruise cruises cu "
    "cuisinella cv cw cx cy cymru cyou cz dad dance data date dating datsun day dclk dds de deal dealer deals degree delivery dell "
    "deloitte delta democrat dental dentist desi design dev dhl diamonds diet digital direct directory discount discover dish diy dj dk "
    "dm dnp do docs doctor dog domains dot download drive dtv dubai dunlop dupont durban dvag dvr dz earth eat ec eco edeka edu "
    "education ee eg email emerck energy engineer engineering enterprises epson equipment er ericsson erni es esq estate et eu "
    "eurovision eus events exchange expert exposed express extraspace fage fail fairwinds faith family fan fans farm farmers fashion "
    "fast fedex feedback ferrari ferrero fi fidelity fido film final finance financial fire firestone firmdale fish fishing fit fitness "
    "fj fk flickr flights flir florist flowers fly fm fo foo food football ford forex forsale forum foundation fox fr free fresenius "
    "frl frogans frontier ftr fujitsu fun fund furniture futbol fyi ga gal gallery gallo gallup game games gap garden gay gb gbiz gd "
    "gdn ge gea gent genting george gf gg ggee gh gi gift gifts gives giving gl glass gle global globo gm gmail gmbh gmo gmx gn godaddy "
    "gold goldpoint golf goo goodyear goog google gop got gov gp gq gr grainger graphics gratis green gripe grocery group gs gt gu "
    "gucci guge guide guitars guru gw gy hair hamburg hangout haus hbo hdfc hdfcbank health healthcare help helsinki here hermes hiphop "
    "hisamitsu hitachi hiv hk hkt hm hn hockey holdings holiday homedepot homegoods homes homesense honda horse hospital host hosting "
    "hot hotels hotmail house how hr hsbc ht hu hughes hyatt hyundai ibm icbc ice icu id ie ieee ifm ikano il im imamat imdb immo "
    "immobilien in inc industries infiniti info ing ink institute insurance insure int international intuit investments io ipiranga iq "
    "ir irish is ismaili ist istanbul it itau itv jaguar java jcb je jeep jetzt jewelry jio jll jm jmp jnj jo jobs joburg jot joy jp "
    "jpmorgan jprs juegos juniper kaufen kddi ke kerryhotels kerryproperties kfh kg kh ki kia kids kim kindle kitchen kiwi km kn koeln "
    "komatsu kosher kp kpmg kpn kr krd kred kuokgroup kw ky kyoto kz la lacaixa lamborghini lamer lancaster land landrover lanxess "
    "lasalle lat latino latrobe law lawyer lb lc lds lease leclerc lefrak legal lego lexus lgbt li lidl life lifeinsurance lifestyle "
    "lighting like lilly limited limo lincoln link live living lk llc llp loan loans locker locus lol london lotte lotto love lpl "
    "lplfinancial lr ls lt ltd ltda lu lundbeck luxe luxury lv ly ma madrid maif maison makeup man management mango map market "
    "marketing markets marriott marshalls mattel mba mc mckinsey md me med media meet melbourne meme memorial men menu merck merckmsd "
    "mg mh miami microsoft mil mini mint mit mitsubishi mk ml mlb mls mm mma mn mo mobi mobile moda moe moi mom monash money monster "
    "mormon mortgage moscow moto motorcycles mov movie mp mq mr ms msd mt mtn mtr mu museum music mv mw mx my mz na nab nagoya name "
    "navy nba nc ne nec net netbank netflix network neustar new news next nextdirect nexus nf nfl ng ngo nhk ni nico nike nikon ninja "
    "nissan nissay nl no nokia norton now nowruz nowtv np nr nra nrw ntt nu nyc nz obi observer office okinawa olayan olayangroup ollo "
    "om omega one ong onion onl online ooo open oracle orange org organic origins osaka otsuka ott ovh pa page panasonic paris pars "
    "partners parts party pay pccw pe pet pf pfizer pg ph pharmacy phd philips phone photo photography photos physio pics pictet "
    "pictures pid pin ping pink pioneer pizza pk pl place play playstation plumbing plus pm pn pnc pohl poker politie porn post pr "
    "pramerica praxi press prime pro prod productions prof progressive promo properties property protection pru prudential ps pt pub pw "
    "pwc py qa qpon quebec quest racing radio re read realestate realtor realty recipes red redstone redumbrella rehab reise reisen "
    "reit reliance ren rent rentals repair report republican rest restaurant review reviews rexroth rich richardli ricoh ril rio rip ro "
    "rocks rodeo rogers room rs rsvp ru rugby ruhr run rw rwe ryukyu sa saarland safe safety sakura sale salon samsclub samsung sandvik "
    "sandvikcoromant sanofi sap sarl sas save saxo sb sbi sbs sc scb schaeffler schmidt scholarships school schule schwarz science scot "
    "sd se search seat secure security seek select sener services seven sew sex sexy sfr sg sh shangrila sharp shell shia shiksha shoes "
    "shop shopping shouji show si silk sina singles site sj sk ski skin sky skype sl sling sm smart smile sn sncf so soccer social "
    "softbank software sohu solar solutions song sony soy spa space sport spot sr srl ss st stada staples star statebank statefarm stc "
    "stcgroup stockholm storage store stream studio study style su sucks supplies supply support surf surgery suzuki sv swatch swiss sx "
    "sy sydney systems sz tab taipei talk taobao target tatamotors tatar tattoo tax taxi tc tci td tdk team tech technology tel temasek "
    "tennis teva tf tg th thd theater theatre tiaa tickets tienda tips tires tirol tj tjmaxx tjx tk tkmaxx tl tm tmall tn to today "
    "tokyo tools top toray toshiba total tours town toyota toys tr trade trading training travel travelers travelersinsurance trust trv "
    "tt tube tui tunes tushu tv tvs tw tz ua ubank ubs ug uk unicom university uno uol ups us uy uz va vacations vana vanguard vc ve "
    "vegas ventures verisign versicherung vet vg vi viajes video vig viking villas vin vip virgin visa vision viva vivo vlaanderen vn "
    "vodka volvo vote voting voto voyage vu wales walmart walter wang wanggou watch watches weather weatherchannel webcam weber website "
    "wed wedding weibo weir wf whoswho wien wiki williamhill win windows wine winners wme wolterskluwer woodside work works world wow "
    "ws wtc wtf xbox xerox xihuan xin xn--11b4c3d xn--1ck2e1b xn--1qqw23a xn--2scrj9c xn--30rr7y xn--3bst00m xn--3ds443g xn--3e0b707e "
    "xn--3hcrj9c xn--3pxu8k xn--42c2d9a xn--45br5cyl xn--45brj9c xn--45q11c xn--4dbrk0ce xn--4gbrim xn--54b7fta0cc xn--55qw42g xn-- "
    "55qx5d xn--5su34j936bgsg xn--5tzm5g xn--6frz82g xn--6qq986b3xl xn--80adxhks xn--80ao21a xn--80aqecdr1a xn--80asehdb xn--80aswg xn "
    "--8y0a063a xn--90a3ac xn--90ae xn--90ais xn--9dbq2a xn--9et52u xn--9krt00a xn--b4w605ferd xn--bck1b9a5dre4c xn--c1avg xn--c2br7g "
    "xn--cck2b3b xn--cckwcxetd xn--cg4bki xn--clchc0ea0b2g2a9gcd xn--czr694b xn--czrs0t xn--czru2d xn--d1acj3b xn--d1alf xn--e1a4c xn-- "
    "eckvdtc9d xn--efvy88h xn--fct429k xn--fhbei xn--fiq228c5hs xn--fiq64b xn--fiqs8s xn--fiqz9s xn--fjq720a xn--flw351e xn--fpcrj9c3d "
    "xn--fzc2c9e2c xn--fzys8d69uvgm xn--g2xx48c xn--gckr3f0f xn--gecrj9c xn--gk3at1e xn--h2breg3eve xn--h2brj9c xn--h2brj9c8c xn-- "
    "hxt814e xn--i1b6b1a6a2e xn--imr513n xn--io0a7i xn--j1aef xn--j1amh xn--j6w193g xn--jlq480n2rg xn--jvr189m xn--kcrx77d1x4a xn-- "
    "kprw13d xn--kpry57d xn--kput3i xn--l1acc xn--lgbbat1ad8j xn--mgb2ddes xn--mgb9awbf xn--mgba3a3ejt xn--mgba3a4f16a xn--mgba3a4fra "
    "xn--mgba7c0bbn0a xn--mgbaam7a8h xn--mgbab2bd xn--mgbah1a3hjkrd xn--mgbai9a5eva00b xn--mgbai9azgqp6j xn--mgbayh7gpa xn--mgbbh1a xn "
    "--mgbbh1a71e xn--mgbc0a9azcg xn--mgbca7dzdo xn--mgbcpq6gpa1a xn--mgberp4a5d4a87g xn--mgberp4a5d4ar xn--mgbgu82a xn--mgbi4ecexp xn "
    "--mgbpl2fh xn--mgbqly7c0a67fbc xn--mgbqly7cvafr xn--mgbt3dhd xn--mgbtf8fl xn--mgbtx2b xn--mgbx4cd0ab xn--mix082f xn--mix891f xn-- "
    "mk1bu44c xn--mxtq1m xn--ngbc5azd xn--ngbe9e0a xn--ngbrx xn--nnx388a xn--node xn--nqv7f xn--nqv7fs00ema xn--nyqy26a xn--o3cw4h xn-- "
    "ogbpf8fl xn--otu796d xn--p1acf xn--p1ai xn--pgbs0dh xn--pssy2u xn--q7ce6a xn--q9jyb4c xn--qcka1pmc xn--qxa6a xn--qxam xn--rhqv96g "
    "xn--rovu88b xn--rvc1e0am3e xn--s9brj9c xn--ses554g xn--t60b56a xn--tckwe xn--tiq49xqyj xn--unup4y xn--vermgensberater-ctb xn-- "
    "vermgensberatung-pwb xn--vhquv xn--vuq861b xn--w4r85el8fhu5dnra xn--w4rs40l xn--wgbh1c xn--wgbl6a xn--xhq521b xn--xkc2al3hye2a xn "
    "--xkc2dl3a5ee0h xn--y9a3aq xn--yfro4i67o xn--ygbi2ammx xn--zfr164b xxx xyz yachts yahoo yamaxun yandex ye yodobashi yoga yokohama "
    "you youtube yt yun za zappos zara zero zip zm zone zuerich zw "
)
TLD_ALLE = frozenset(_TLD_LIJST.split())

_IP4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")      # ook naast _, letters en leestekens ("ip_1.2.3.4", "… 1.2.3.4.")
_IP6 = re.compile(r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![0-9A-Za-z:])")
# ext55: ook een MAC direct na een letter die geen hexcijfer is (of '_') plus ':' of '-': 'ap:aa:bb:…', 'sw:…', 'ap_weg:ap:…' en de
# monitor-id's 'bw-auto-ap-ap-aa-bb-…'. Nooit [A-Za-z] of een losse '-' ervoor: a–f zijn hexcijfers, dan viel de staart van een IPv6-adres
# of van een reeks van 7+ groepen eronder. Erna mag een ':' die geen groep of '::' begint ('<mac>: geen toestel …' in een feit)
_MAC = re.compile(r"(?:(?<![0-9A-Fa-f:\-])|(?<=[G-Zg-z_][:\-]))(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f\-]|:[0-9A-Fa-f:])")
# ext52: een MAC zonder scheidingsteken ('Device (a1b2c3d4e5f6)' in de export van 18/10) en in de Cisco-vorm (a1b2.c3d4.e5f6).
# Minstens een letter en een cijfer: geen getal (bytes, tijd in ms) en geen woord; niet aan een letter of cijfer, en niet als
# staart van een UUID (…-0016d3cca427).
_MAC_LOS = re.compile(r"(?<![0-9A-Za-z])(?<![0-9A-Fa-f]{4}-)(?=[0-9A-Fa-f]{0,11}[A-Fa-f])(?=[0-9A-Fa-f]{0,11}\d)[0-9A-Fa-f]{12}(?![0-9A-Za-z])")
_MAC_PUNT = re.compile(r"(?<![0-9A-Za-z.])(?=[0-9A-Fa-f.]{0,13}[A-Fa-f])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Za-z]|\.[0-9A-Za-z])")
_MAIL = re.compile(r"(?<![\w.+-])([\w.+-]{1,64})@((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})(?![\w-])")
_FQDN = re.compile(r"(?<![\w.@-])((?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z][A-Za-z0-9-]{1,23}))(?![\w-]|\.\w)")
_LABEL_PSEUDO = re.compile(r"h\d{1,6}")
_PSEUDO = re.compile(r"\b(?:HOST|USER|MAC|DOMAIN|EIGEN)_\d{3,}\b")

VELD_HOST = {"naam", "name", "hostname", "alias", "apparaat", "toestel_naam", "dev_naam", "host_naam", "hostnaam", "vendor_naam"}
VELD_USER = {"gebruiker", "user", "username", "login", "account", "door_gebruiker"}
VELD_MAC = {"mac", "esrc", "edst"}
VELD_DOM = {"dom", "domein", "domain", "sni", "vraag", "basis", "fqdn", "server_naam"}


def is_pseudo4(a):
    """Ligt dit IPv4-adres in een van de pseudoniemreeksen (RFC 5737, RFC 2544, 240.0.0.0/4)?"""
    return any(a in n for n in POOL4)


def is_tld(t):
    t = (t or "").lower()
    return t in TLD_ALLE or t in TLDS


class Anonimiseerder:
    def __init__(self, map_pad, eigen_domeinen=(), namen=(), gebruikers=(), is_ioc=None, actief=True, vast=()):
        self.pad, self.actief = map_pad, actief
        self.is_ioc = is_ioc or (lambda d: False)
        self.vast = {str(x).lower() for x in vast if x}     # vaste termen van het product (feeds, bronnen, families …): nooit een naam
        self._lock = threading.Lock()
        self.m = {"ip4": {}, "ip6": {}, "mac": {}, "host": {}, "user": {}, "dom": {}, "label": {}, "teller": {}, "versie": 1}
        try:
            with open(map_pad, encoding="utf-8") as f:
                oud = json.load(f)
            for k in self.m:
                if isinstance(oud.get(k), dict):
                    self.m[k].update(oud[k])
        except (OSError, ValueError):
            pass
        self.eigen = {d.lower().strip(".") for d in eigen_domeinen if d}
        self.namen = {}
        for n in namen:
            self._voeg_naam(n, "host")
        for n in gebruikers:
            self._voeg_naam(n, "user")
        self._ioc_cache = {}
        self._dom_memo = {}
        self._naam_rx = None
        self._labels_uit = set(self.m["label"].values())
        self.tellers = {"ip4": 0, "ip6": 0, "mac": 0, "host": 0, "user": 0, "dom": 0}

    # ------------------------------------------------ hulp
    def _voeg_naam(self, n, soort):
        n = (n or "").strip()
        if len(n) < 3 or n.isdigit() or _IP4.fullmatch(n) or self._is_ip(n.strip("[]")) or len(n) > 80 or n.lower() in self.vast:
            return                                             # een adres (ook IPv6, bv. een monitornaam 'fd00::10') doet ip() zelf
        self.namen[n.lower()] = soort
        self._naam_rx = None

    def _nieuw(self, soort, voorvoegsel):
        t = self.m["teller"].get(soort, 0) + 1
        self.m["teller"][soort] = t
        return f"{voorvoegsel}_{t:03d}"

    def _pseudo(self, soort, waarde, voorvoegsel):
        k = waarde.lower()
        with self._lock:
            p = self.m[soort].get(k)
            if p is None:
                p = self.m[soort][k] = self._nieuw(soort, voorvoegsel)
        self.tellers[soort] = self.tellers.get(soort, 0) + 0
        return p

    # ------------------------------------------------ IP's
    def _ip4_nieuw(self):
        t = self.m["teller"].get("ip4", 0)
        self.m["teller"]["ip4"] = t + 1
        for net in POOL4:                                  # 3 × 254 (RFC 5737) → 131 070 (RFC 2544) → 268 miljoen (240/4)
            n = net.num_addresses - 2                      # zonder netwerk- en broadcastadres
            if t < n:
                return str(net.network_address + t + 1)
            t -= n
        raise RuntimeError("anonimisering: geen IPv4-pseudoniemen meer")

    def ip(self, s):
        if not self.actief:
            return s
        try:
            a = ipaddress.ip_address(s)
        except ValueError:
            return s
        if not a.is_global or a.is_multicast:
            return s
        if a.version == 4 and is_pseudo4(a):
            return s
        if a.version == 6 and a in RFC3849:
            return s
        k = str(a)
        with self._lock:
            if a.version == 4:
                p = self.m["ip4"].get(k)
                if p is None:
                    p = self.m["ip4"][k] = self._ip4_nieuw()
            else:
                p = self.m["ip6"].get(k)
                if p is None:
                    t = self.m["teller"].get("ip6", 0) + 1
                    self.m["teller"]["ip6"] = t
                    p = self.m["ip6"][k] = str(RFC3849.network_address + t)
        return p

    # ------------------------------------------------ namen
    def mac(self, s):
        if not self.actief or not s:
            return s
        h = re.sub(r"[^0-9a-f]", "", s.lower())             # ext52: elke vorm van hetzelfde adres krijgt hetzelfde pseudoniem
        return self._pseudo("mac", ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 else s.replace("-", ":").lower(), "MAC")

    def host(self, s):
        if not self.actief or not s or _PSEUDO.fullmatch(s) or s.strip().lower() in self.vast:
            return s
        if _IP4.fullmatch(s.strip()) or ":" in s and self._is_ip(s):
            return self.ip(s.strip())
        self._voeg_naam(s, "host")
        return self._pseudo("host", s.strip(), "HOST")

    def user(self, s):
        if not self.actief or not s or _PSEUDO.fullmatch(s) or s.strip().lower() in self.vast:
            return s
        self._voeg_naam(s, "user")
        return self._pseudo("user", s.strip(), "USER")

    @staticmethod
    def _is_ip(s):
        try:
            ipaddress.ip_address(s.strip())
            return True
        except ValueError:
            return False

    # ------------------------------------------------ domeinen
    def _apex(self, d):
        delen = d.split(".")
        if len(delen) >= 3 and delen[-2] in ("co", "com", "org", "net", "ac", "gov", "edu") and len(delen[-1]) == 2:
            return ".".join(delen[-3:])
        return ".".join(delen[-2:])

    def _ioc(self, d):
        if d not in self._ioc_cache:
            if len(self._ioc_cache) > 200000:              # begrensd geheugen, ook bij een uitzonderlijk grote export
                self._ioc_cache.clear()
            try:
                self._ioc_cache[d] = bool(self.is_ioc(d))
            except Exception:
                self._ioc_cache[d] = False
        return self._ioc_cache[d]

    def domein(self, fqdn):
        if not self.actief or not fqdn:
            return fqdn
        r = self._dom_memo.get(fqdn)
        if r is not None:
            return r
        r = self._domein(fqdn)
        d = fqdn.strip().strip(".").lower()
        if len(self._dom_memo) < 200000 and not any(d == a or d.endswith("." + a) for a in LOKAAL_ACHTER):
            self._dom_memo[fqdn] = r                     # lokale namen niet: die hangen af van de namenlijst, die tijdens de export groeit
        return r

    def _domein(self, fqdn):
        d = fqdn.strip().strip(".").lower()
        if not d or _PSEUDO.search(d.upper()) or self._is_ip(d):
            return fqdn
        for achter in LOKAAL_ACHTER:                     # lokale namen: de hostnaam is persoonlijk, het achtervoegsel niet
            if d == achter:
                return fqdn
            if d.endswith("." + achter):
                kop = d[: -len(achter) - 1]
                return ".".join(self._label(x, host=True) for x in kop.split(".")) + "." + achter
        apex = self._apex(d)
        delen = d.split(".")
        if apex in INFRA or d in INFRA or any(".".join(delen[j:]) in INFRA for j in range(1, len(delen) - 1)):   # ook *.<infra>
            return fqdn
        eigen = apex in self.eigen or d in self.eigen or any(d == e or d.endswith("." + e) for e in self.eigen)
        if not eigen and self._ioc(d):
            return fqdn
        with self._lock:
            p = self.m["dom"].get(apex)
            if p is None:
                if eigen:
                    t = self.m["teller"].get("eigen", 0) + 1
                    self.m["teller"]["eigen"] = t
                    p = f"EIGEN_{t:03d}.example"
                else:
                    t = self.m["teller"].get("dom", 0) + 1
                    self.m["teller"]["dom"] = t
                    p = f"DOMAIN_{t:03d}.{apex.split('.')[-1]}"
                self.m["dom"][apex] = p
        sub = d[: -len(apex)].rstrip(".")
        if not sub:
            return p
        return ".".join(self._label(x) for x in sub.split(".")) + "." + p

    def _label(self, x, host=False):
        if x in GENERIEK or _PSEUDO.fullmatch(x.upper()):
            return x
        if host and x.lower() in self.namen:
            return self.host(x)
        with self._lock:
            if _LABEL_PSEUDO.fullmatch(x) and x in self._labels_uit:
                return x                                   # al een pseudoniem: idempotent (nas.lan → h3.lan blijft h3.lan)
            p = self.m["label"].get(x)
            if p is None:
                t = self.m["teller"].get("label", 0) + 1
                self.m["teller"]["label"] = t
                p = self.m["label"][x] = f"h{t}"
                self._labels_uit.add(p)
        return p

    # ------------------------------------------------ vrije tekst
    def _naam_regex(self):
        if self._naam_rx is None:
            namen = sorted((n for n in self.namen if len(n) >= 3), key=len, reverse=True)[:5000]
            self._naam_rx = re.compile(r"(?<![\w.-])(" + "|".join(re.escape(n) for n in namen) + r")(?![\w-])", re.I) if namen else False
        return self._naam_rx

    def tekst(self, s):
        if not self.actief or not s or not isinstance(s, str):
            return s
        if "@" in s:                                     # elk patroon heeft een kenmerkend teken nodig: zonder dat teken overslaan
            s = _MAIL.sub(lambda m: f"{self.user(m.group(1))}@{self.domein(m.group(2))}", s)
        if ":" in s or "-" in s:
            s = _MAC.sub(lambda m: self.mac(m.group(0)), s)
        s = _MAC_LOS.sub(lambda m: self.mac(m.group(0)), s)
        if ":" in s:
            s = _IP6.sub(lambda m: self.ip(m.group(0)) if self._is_ip(m.group(0)) else m.group(0), s)
        if "." in s:
            s = _MAC_PUNT.sub(lambda m: self.mac(m.group(0)), s)
            s = _IP4.sub(lambda m: self.ip(m.group(0)), s)
            s = _FQDN.sub(lambda m: self.domein(m.group(1)) if is_tld(m.group(2)) and not m.group(1)[0].isdigit() else m.group(1), s)
        rx = self._naam_regex()
        if rx:
            s = rx.sub(lambda m: self.host(m.group(1)) if self.namen.get(m.group(1).lower()) == "host" else self.user(m.group(1)), s)
        return s

    def waarde(self, x, sleutel=None, velden=True):
        """Anonimiseert een JSON-achtige waarde recursief; veldnamen sturen het soort pseudoniem. velden=False: alles als vrije tekst
        (voor stats/config, waar 'naam' de naam van een feed, bron of meting is en geen toestel)."""
        if not self.actief:
            return x
        if isinstance(x, dict):
            return {(self.tekst(k) if isinstance(k, str) else k): self.waarde(v, k, velden) for k, v in x.items()}   # ook sleutels (bv. per IP)
        if isinstance(x, (list, tuple)):
            return [self.waarde(v, sleutel, velden) for v in x]
        if not isinstance(x, str):
            return x
        if not velden:
            return self.tekst(x)
        k = (sleutel or "").lower()
        if k in VELD_MAC and _MAC.fullmatch(x.strip()):
            return self.mac(x.strip())
        if k in VELD_HOST and x.strip() and not self._is_ip(x):
            return self.host(x)
        if k in VELD_USER and x.strip() and not self._is_ip(x):
            return self.user(x)
        if k in VELD_DOM and x.strip() and "." in x and " " not in x.strip():
            return self.domein(x)
        return self.tekst(x)

    # ------------------------------------------------ terug (import van een bijsturing)
    def omgekeerd(self):
        inv = {}
        for soort in ("ip4", "ip6", "mac", "host", "user"):
            for echt, p in self.m[soort].items():
                inv[p.lower()] = echt
        for apex, p in self.m["dom"].items():
            inv[p.lower()] = apex
        return inv

    def terug(self, waarde):
        if not isinstance(waarde, str):
            return waarde
        inv = self.omgekeerd()
        w = waarde.strip()
        if w.lower() in inv:
            return inv[w.lower()]
        return self.vertaal_terug(waarde)

    def vertaal_terug(self, tekst):
        if not isinstance(tekst, str):
            return tekst
        inv = self.omgekeerd()
        if not inv:
            return tekst
        sleutels = sorted(inv, key=len, reverse=True)
        rx = re.compile("|".join(re.escape(k) for k in sleutels), re.I)

        def sub(m):
            k = m.group(0).lower()
            return inv.get(k, m.group(0))
        return rx.sub(sub, tekst)

    def onbekende_pseudoniemen(self, tekst):
        """Pseudoniemen (HOST_…, RFC 5737-adressen) die niet in de mapping staan."""
        inv = self.omgekeerd()
        uit = [p for p in _PSEUDO.findall(tekst or "") if p.lower() not in inv and not p.upper().startswith(("DOMAIN_", "EIGEN_"))]
        for ip in _IP4.findall(tekst or ""):
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if is_pseudo4(a) and ip.lower() not in inv:
                uit.append(ip)
        return sorted(set(uit))

    # ------------------------------------------------ bewaren
    def bewaar(self):
        if not self.pad:
            return
        os.makedirs(os.path.dirname(self.pad) or ".", exist_ok=True)
        tmp = self.pad + f".tmp{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            self.m["bijgewerkt"] = int(time.time())
            json.dump(self.m, f, ensure_ascii=False, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.pad)

    def samenvatting(self):
        return {k: len(self.m.get(k) or {}) for k in ("ip4", "ip6", "mac", "host", "user", "dom")}


def laad(map_pad):
    """Alleen-lezen: de mapping (voor de import), of een lege anonimiseerder."""
    return Anonimiseerder(map_pad, actief=True)


# ---------------------------------------------------------------- restcontrole (vangnet na het schrijven)
_TEKST_EXT = (".json", ".jsonl", ".md", ".txt", ".csv")
STATISCH = {"README.md", "schema.json"}


@functools.lru_cache(maxsize=65536)
def _publiek(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if not a.is_global or a.is_multicast:
        return False
    if a.version == 4:
        return not is_pseudo4(a)
    return a not in RFC3849


def restcontrole(map_, anon, herstel=True):
    """Laatste controle van een geanonimiseerd pakket (map met de bestanden, vóór de geheimenscan en het zippen): geen publiek IP
    buiten de documentatiereeksen, geen echt MAC-adres, geen gekende toestel- of gebruikersnaam en geen eigen domein meer.
    Wat er toch nog staat (vrije tekst die aan een veld ontsnapte), wordt met herstel=True alsnog vervangen door hetzelfde
    pseudoniem; blijft er daarna iets over, dan blokkeert de export. Geeft {'gevonden', 'vervangen', 'rest': [{bestand, regel,
    soort, lengte}]} — nooit de waarde zelf."""
    uit = {"gevonden": 0, "vervangen": 0, "rest": []}
    if not getattr(anon, "actief", False):
        return uit
    eigen = sorted(anon.eigen, key=len, reverse=True)
    eigen_rx = re.compile(r"(?<![\w-])(?:[\w-]+\.)*(" + "|".join(re.escape(e) for e in eigen) + r")(?![\w-])", re.I) if eigen else None

    def treffers(regel):
        t = []
        for m in _IP4.finditer(regel):
            if _publiek(m.group(0)):
                t.append(("ip4", m.start(), m.end(), lambda w: anon.ip(w)))
        for m in _IP6.finditer(regel):
            if anon._is_ip(m.group(0)) and _publiek(m.group(0)):
                t.append(("ip6", m.start(), m.end(), lambda w: anon.ip(w)))
        for rx_ in (_MAC, _MAC_LOS, _MAC_PUNT):
            for m in rx_.finditer(regel):
                t.append(("mac", m.start(), m.end(), lambda w: anon.mac(w)))
        rx = anon._naam_regex()
        if rx:
            for m in rx.finditer(regel):
                soort = anon.namen.get(m.group(1).lower())
                t.append(("naam", m.start(1), m.end(1), (lambda w: anon.host(w)) if soort == "host" else (lambda w: anon.user(w))))
        if eigen_rx:
            for m in eigen_rx.finditer(regel):
                t.append(("eigen_domein", m.start(), m.end(), lambda w: anon.domein(w)))
        for m in _FQDN.finditer(regel):                 # elk ander domein dat de anonimisering zou veranderen (niet infra/IOC/pseudoniem)
            w = m.group(1)
            if is_tld(m.group(2)) and not w[0].isdigit() and anon.domein(w) != w:
                t.append(("domein", m.start(1), m.end(1), lambda w: anon.domein(w)))
        # overlappende treffers: de eerste (langste vooraan) wint
        t.sort(key=lambda x: (x[1], -(x[2] - x[1])))
        schoon, tot = [], -1
        for x in t:
            if x[1] >= tot:
                schoon.append(x)
                tot = x[2]
        return schoon

    for wortel, _, namen in os.walk(map_):
        for n in sorted(namen):
            if not n.lower().endswith(_TEKST_EXT):
                continue
            p = os.path.join(wortel, n)
            rel = os.path.relpath(p, map_)
            if rel in STATISCH:                         # vaste documentatie uit de code (geen gegevens)
                continue
            try:
                with open(p, encoding="utf-8") as f:
                    regels = f.read().split("\n")
            except (OSError, UnicodeDecodeError):
                continue
            gewijzigd = False
            for i, regel in enumerate(regels):
                t = treffers(regel)
                if not t:
                    continue
                uit["gevonden"] += len(t)
                if herstel:
                    nieuw, pos = [], 0
                    for soort, a, b, fn in t:
                        nieuw.append(regel[pos:a])
                        w = regel[a:b]
                        v = fn(w)
                        if n.lower().endswith((".json", ".jsonl")):
                            v = json.dumps(v, ensure_ascii=False)[1:-1]         # veilig binnen een JSON-string
                        nieuw.append(v)
                        pos = b
                    nieuw.append(regel[pos:])
                    regel2 = "".join(nieuw)
                    if regel2 != regel:
                        regels[i], gewijzigd = regel2, True
                        uit["vervangen"] += len(t)
                for soort, a, b, _ in treffers(regels[i]):
                    uit["rest"].append({"bestand": rel, "regel": i + 1, "soort": soort, "lengte": b - a})
            if gewijzigd:
                tmp = p + ".rc"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write("\n".join(regels))
                os.replace(tmp, p)
    uit["rest"] = uit["rest"][:200]
    return uit
