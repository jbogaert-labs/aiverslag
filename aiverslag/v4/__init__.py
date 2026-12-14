# v4 — AI-verslag v4 (interne naam; in de GUI heet alles gewoon 🔭 Inzicht en de startpagina).
#  Bouwt op v2 (kern, metingen) en v3 (bewijsmodel, patronen, incidenten) en voegt toe:
#  - intel: gesynchroniseerde dreigingsbronnen in intel.db (KEV, Exploit-DB, EPSS, URLhaus, ThreatFox, Feodo, OpenPhish,
#    Phishing Army, Spamhaus DROP, ET, Tor, HIBP-datalekken) met snelle opzoekingen voor het bewijsmodel en de AI;
#  - bronnen: ARP-tabel en systeemlog (spoofing), firmware en pkg audit (kwetsbare pakketten), e-mail- en lookalike-controle
#    van je eigen domein(en);
#  - detect: phishing, C2, exploits en kwetsbare blootstelling, datalekken, onversleutelde logins, ARP/IP-spoofing,
#    e-mailspoofing en lookalike-domeinen, als v3-detecties met ernst, vertrouwen en bewijs;
#  - ai: dreigingsinformatie in de AI-prompts, controle op verzonnen CVE's/domeinen en een dagelijkse dreigingsbriefing;
#  - web + start.js: API en de startpagina als SOC-dashboard.
VERSIE = "40.0"
