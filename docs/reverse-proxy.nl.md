# Reverse proxy en toegang van buitenaf

LabSentry beslist per verzoek of het van je eigen netwerk of van buitenaf komt. Bezoekers van buitenaf krijgen minder: standaard
mogen ze alleen lezen (met weblogin) of hebben ze de gekoppelde app nodig (zonder weblogin). Deze pagina legt uit wat de toepassing
van een reverse proxy ervoor verwacht, zodat die beslissing op de echte bezoeker gebeurt.

## Hoe het adres van de bezoeker gevonden wordt

1. uvicorn draait met `--no-proxy-headers` (sinds 1.8.4, ook voor bestaande installaties via de drop-in
   `aiverslag-web.service.d/aiverslag-proxy.conf`). Het adres dat uvicorn ziet, is de echte verbinding.
2. Komt die verbinding van de server zelf (de lokale nginx of de Cloudflare-tunnel), dan telt `X-Real-IP` van de lokale nginx. Wie de
   dienst rechtstreeks bereikt, kan die kop niet kiezen.
3. Is dat adres een **aangegeven proxy** (`WEB_PROXY_IPS`), dan telt het adres dat die proxy aan `X-Forwarded-For` toevoegde, enzovoort.
   Wat een bezoeker er zelf in zette, telt nooit.
4. Een verzoek met `X-Forwarded-For` of `Forwarded` van een privé-adres dat **niet** aangegeven is, telt als buiten. De zelftest (🩺,
   regel *Beveiliging › Webtoegang*) toont zulke adressen: zet je proxy in `WEB_PROXY_IPS`.
   Wordt zo'n verzoek geweigerd (HTTP 403), dan noemt ook het antwoord `WEB_PROXY_IPS`.
5. Een aangegeven proxy die het adres van de bezoeker niet doorgeeft, telt ook als buiten: de bezoeker is dan onbekend. De zelftest
   toont ook die proxy. Zet alleen proxy's in `WEB_PROXY_IPS`, geen heel netwerk met gewone toestellen.

Elke proxy die naar LabSentry doorstuurt, moet er dus in staan:

```ini
# /etc/aiverslag.env
WEB_PROXY_IPS=192.0.2.10,192.0.2.11      # elke node van de proxy, niet alleen het virtuele IP
```

De meegeleverde nginx-vhosts zetten `X-Real-IP $remote_addr` en voegen het verbindende adres toe aan `X-Forwarded-For`
(`$proxy_add_x_forwarded_for`). Je eigen proxy moet hetzelfde doen.

**Regel van nginx om te onthouden:** een `location` met minstens één eigen `proxy_set_header` erft geen enkele `proxy_set_header` meer
van de niveaus erboven. Herhaal de vier doorstuurkoppen in elke zo'n `location`, zoals in het voorbeeld hieronder.

## Toegang van buitenaf (`WEB_WAN`)

| Waarde | Betekenis |
| --- | --- |
| `lezen` | van buitenaf lezen; schrijven alleen met de gekoppelde app (standaard **met** weblogin) |
| `app` | van buitenaf alles alleen met de gekoppelde app (standaard **zonder** weblogin) |
| `open` | geen verschil tussen thuis en buiten (niet aangeraden) |

## Forward-authenticatie met Authentik (Nginx Proxy Manager)

Met `WEB_PROXY_IPS` telt een verzoek van die proxy met `X-authentik-username` zoals de gekoppelde app. Een bezoeker kan die kop ook
sturen, dus de proxy moet bewijzen dat hij de Authentik-controle deed. Sinds 1.8.4 kan dat met een gedeeld geheim:

```ini
# /etc/aiverslag.env
WEB_AUTHENTIK_GEHEIM=<lange willekeurige waarde, bv. openssl rand -hex 32>
# WEB_AUTHENTIK_GEHEIM_KOP=X-Aiverslag-Proxy-Secret   (standaard)
```

In Nginx Proxy Manager (host › Advanced): stuur het geheim **alleen** mee in de locatie die door Authentik ging, en maak de
gebruikerskop leeg in de locaties die de controle overslaan. Beide locaties herhalen de doorstuurkoppen:

```nginx
# paden die de app en de meldingsknoppen zonder Authentik gebruiken
location ~ ^/(api/app/|app/|api/actie$|api/meldbeleid/knop$|aiverslag\.apk$|ca\.|ca/) {
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-authentik-username "";
    proxy_set_header X-Aiverslag-Proxy-Secret "";
    proxy_pass $forward_scheme://$server:$port;
}

location / {
    # ... het forward-auth-fragment van je Authentik-versie (auth_request /outpost.goauthentik.io/auth/nginx; …)
    auth_request_set $authentik_username $upstream_http_x_authentik_username;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-authentik-username $authentik_username;
    proxy_set_header X-Aiverslag-Proxy-Secret "<dezelfde lange willekeurige waarde>";
    proxy_pass $forward_scheme://$server:$port;
}
```

Met het geheim hoeft wie door Authentik kwam, zich niet nog eens aan te melden als LabSentry ook een weblogin heeft. Zonder het geheim
verschijnt de weblogin toch, en van buitenaf wordt de bezoeker daarna geweigerd: zet het geheim als je beide gebruikt.

De toepassing negeert de Authentik-kop ook bij een app-sleutel, bij elke `Cookie`-kop met `av_app` erin (ook leeg) en op de paden
van de eerste locatie hierboven.

## HTTP op het LAN (poort 8089)

`systeem/nginx/aiverslag.conf` is een optionele HTTP-vhost op poort 8089, bv. voor de Zenarmor-push van de firewall. Hij is
bedoeld voor rechtstreekse verbindingen: gebruik de HTTPS-vhost voor browsers en als doel van een reverse proxy.
