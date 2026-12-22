# Reverse proxy and outside access

LabSentry decides per request whether it comes from your own network or from outside. Outside visitors get less: by default they
can only read (with a web login) or need the paired app (without a web login). This page explains what the application expects from
a reverse proxy in front of it, so that this decision is based on the real visitor.

## How the visitor's address is found

1. uvicorn runs with `--no-proxy-headers` (since 1.8.4, also for existing installations through the drop-in
   `aiverslag-web.service.d/aiverslag-proxy.conf`). The address uvicorn sees is the real connection.
2. When that connection comes from the server itself (the local nginx or the Cloudflare tunnel), `X-Real-IP` set by the local nginx
   counts. A client that reaches the service directly cannot choose this header.
3. When that address is a **declared proxy** (`WEB_PROXY_IPS`), the address that proxy added to `X-Forwarded-For` counts, and so on.
   Entries a visitor wrote itself are never used.
4. A request that carries `X-Forwarded-For` or `Forwarded` from a private address that is **not** declared counts as outside.
   The self-test (🩺, line *Security › Web access*) lists such addresses: put your proxy in `WEB_PROXY_IPS`.
   When such a request is refused (HTTP 403), the answer names `WEB_PROXY_IPS` too.
5. A declared proxy that does not pass on the visitor's address counts as outside too, because the visitor is unknown. The self-test
   lists that proxy as well. List only proxies in `WEB_PROXY_IPS`, not a whole network with ordinary devices in it.

Every proxy that forwards to LabSentry must therefore be listed:

```ini
# /etc/aiverslag.env
WEB_PROXY_IPS=192.0.2.10,192.0.2.11      # every node of the proxy, not only its virtual IP
```

The shipped nginx vhosts set `X-Real-IP $remote_addr` and append the connecting address to `X-Forwarded-For`
(`$proxy_add_x_forwarded_for`). Your own proxy must do the same.

**nginx rule to remember:** a `location` with at least one `proxy_set_header` of its own no longer inherits any `proxy_set_header`
from the levels above it. Repeat the four forwarding headers in every such `location`, as in the example below.

## Outside access modes (`WEB_WAN`)

| Value | Meaning |
| --- | --- |
| `lezen` | outside visitors may read; writing only with the paired app (default **with** a web login) |
| `app` | everything from outside only with the paired app (default **without** a web login) |
| `open` | no difference between home and outside (not recommended) |

## Forward authentication with Authentik (Nginx Proxy Manager)

With `WEB_PROXY_IPS` set, a request from that proxy that carries `X-authentik-username` is treated like the paired app. A visitor
can send that header too, so the proxy must prove that it ran the Authentik check. Since 1.8.4 the application supports a shared
secret for that:

```ini
# /etc/aiverslag.env
WEB_AUTHENTIK_GEHEIM=<long random value, e.g. openssl rand -hex 32>
# WEB_AUTHENTIK_GEHEIM_KOP=X-Aiverslag-Proxy-Secret   (default)
```

In Nginx Proxy Manager (host › Advanced), send the secret **only** in the location that passed Authentik, and clear the user header
in the locations that skip the check. Both locations repeat the forwarding headers:

```nginx
# paths the app and the notification buttons use without Authentik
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
    # ... the Authentik forward-auth snippet of your Authentik version (auth_request /outpost.goauthentik.io/auth/nginx; …)
    auth_request_set $authentik_username $upstream_http_x_authentik_username;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-authentik-username $authentik_username;
    proxy_set_header X-Aiverslag-Proxy-Secret "<the same long random value>";
    proxy_pass $forward_scheme://$server:$port;
}
```

With the secret set, a visitor who passed Authentik does not have to sign in a second time when LabSentry has a web login too. Without
it the web login still appears, and from outside the visitor is refused afterwards: set the secret when you use both.

The application also ignores the Authentik header when the request carries an app key, or any `Cookie` header that contains
`av_app` (also an empty one), and on the paths in the first location above.

## Plain HTTP on the LAN (port 8089)

`systeem/nginx/aiverslag.conf` is an optional plain-HTTP vhost on port 8089, for example for the Zenarmor push from the firewall.
It is meant for direct connections: use the HTTPS vhost for browsers and as the target of a reverse proxy.
