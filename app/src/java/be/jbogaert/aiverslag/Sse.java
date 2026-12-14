package be.jbogaert.aiverslag;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.cert.X509Certificate;

import javax.net.ssl.HttpsURLConnection;

/** Minimale Server-Sent-Events-client: één verbinding met /api/events (Bearer = app-token), regels lezen, per gebeurtenis
 *  (event/data/id, lege regel = einde) de luisteraar oproepen. De server stuurt elke 20 s een 'ping': blijft er 65 s niets
 *  binnenkomen, dan geldt de verbinding als dood (leestime-out) en begint de dienst opnieuw. */
final class Sse {
    interface Luisteraar {
        void gebeurtenis(String soort, String data, String id);
    }

    private static final int MAX_DATA = 512 * 1024;
    private volatile HttpURLConnection h;
    private volatile boolean dicht;

    void sluit() {
        dicht = true;
        HttpURLConnection x = h;
        if (x != null) {
            try { x.disconnect(); } catch (Exception e) { /* al dicht */ }
        }
    }

    /** Blokkeert tot de verbinding wegvalt. Geeft de reden ("geweigerd 401", "HTTP 502", "verbinding verbroken" …). */
    String luister(String url, String token, X509Certificate ca, String laatsteId, Luisteraar l) {  // gitleaks:allow (parameternaam, geen geheim)
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            if (c instanceof HttpsURLConnection) ((HttpsURLConnection) c).setSSLSocketFactory(Net.context(ca, false).getSocketFactory());
            c.setConnectTimeout(15000);
            c.setReadTimeout(65000);
            c.setUseCaches(false);
            c.setInstanceFollowRedirects(false);        // een proxy met login (Authentik-outpost) stuurt 302: niet stil volgen
            c.setRequestProperty("Accept", "text/event-stream");
            c.setRequestProperty("Cache-Control", "no-cache");
            c.setRequestProperty("Authorization", "Bearer " + token);
            if (laatsteId != null && laatsteId.length() > 0) c.setRequestProperty("Last-Event-ID", laatsteId);
            h = c;
            if (dicht) return "gesloten";
            int code = c.getResponseCode();
            if (code == 401 || code == 403) return "geweigerd " + code;
            if (code == 404) return "HTTP 404";
            if (code >= 300 && code < 400) return "proxy vraagt login (HTTP " + code + ")";
            if (code != 200) return "HTTP " + code;
            String ct = c.getContentType();
            if (ct == null || !ct.toLowerCase(java.util.Locale.ROOT).startsWith("text/event-stream")) return "geen event-stream (proxy?)";
            BufferedReader r = new BufferedReader(new InputStreamReader(c.getInputStream(), "UTF-8"), 8192);
            String soort = "message", id = null, regel;
            StringBuilder data = new StringBuilder();
            while (!dicht && (regel = r.readLine()) != null) {
                if (regel.length() == 0) {
                    if (data.length() > 0) l.gebeurtenis(soort, data.toString(), id);
                    soort = "message";
                    data.setLength(0);
                    continue;
                }
                if (regel.startsWith(":")) continue;
                int i = regel.indexOf(':');
                String veld = i < 0 ? regel : regel.substring(0, i);
                String w = i < 0 ? "" : regel.substring(i + 1);
                if (w.startsWith(" ")) w = w.substring(1);
                if ("event".equals(veld)) soort = w;
                else if ("data".equals(veld)) {
                    if (data.length() + w.length() > MAX_DATA) return "gebeurtenis te groot";
                    if (data.length() > 0) data.append('\n');
                    data.append(w);
                } else if ("id".equals(veld)) id = w;
            }
            return dicht ? "gesloten" : "verbinding verbroken";
        } catch (java.net.SocketTimeoutException e) {
            return "geen hartslag van de server";
        } catch (javax.net.ssl.SSLException e) {
            return "certificaat niet vertrouwd";
        } catch (Exception e) {
            return e.getClass().getSimpleName() + (e.getMessage() != null ? ": " + e.getMessage() : "");
        } finally {
            h = null;
            if (c != null) {
                try { c.disconnect(); } catch (Exception e) { /* */ }
            }
        }
    }
}
