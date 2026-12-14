package be.jbogaert.aiverslag;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;

/** Instellingen van de app: serveradres, sleutel (versleuteld in de Keystore, zie Sec), het eigen CA-certificaat, de schakelaars
 *  "Meteen melden" en "http toestaan", en welke alarmen al getoond werden (SSE en peiling tonen elk alarm maar één keer). */
final class Store {
    private Store() {}

    private static volatile String tokenCache;

    static SharedPreferences p(Context c) { return c.getSharedPreferences("cfg", Context.MODE_PRIVATE); }

    static String server(Context c) { return p(c).getString("server", ""); }

    /** Het serveradres als het gebruikt mag worden: https, of http na de expliciete schakelaar. Anders "". */
    static String basis(Context c) {
        String s = server(c);
        if (s.startsWith("https://")) return s;
        if (s.startsWith("http://")) {
            SharedPreferences sp = p(c);
            if (!sp.contains("http_ok")) {
                // update van een versie zonder schakelaar: je koppelde toen zelf met http:// — dat blijft je keuze (de
                // instellingen tonen het, met de schakelaar om het uit te zetten), anders zou de peiling stil stoppen
                sp.edit().putBoolean("http_ok", true).putBoolean("http_gemigreerd", true).apply();
            }
            if (httpOk(c)) return s;
        }
        return "";
    }

    static boolean httpOk(Context c) { return p(c).getBoolean("http_ok", false); }
    static void setHttpOk(Context c, boolean v) { p(c).edit().putBoolean("http_ok", v).apply(); }

    static String token(Context c) {
        String t = tokenCache;
        if (t != null) return t;
        SharedPreferences sp = p(c);
        String enc = sp.getString("token_enc", "");
        if (enc.length() > 0) {
            t = Sec.ontsleutel(enc);
            if (t == null) return "";                           // Keystore even niet beschikbaar: niet onthouden, later opnieuw
        } else {
            t = sp.getString("token", "");                      // oude versie: platte tekst → meteen versleutelen
            if (t.length() > 0) {
                String v = Sec.versleutel(t);
                if (v != null) sp.edit().putString("token_enc", v).remove("token").apply();
            }
        }
        tokenCache = t;
        return t;
    }

    static boolean paired(Context c) { return basis(c).length() > 0 && token(c).length() > 0; }

    static boolean meteen(Context c) { return p(c).getBoolean("meteen", false); }
    static void setMeteen(Context c, boolean v) { p(c).edit().putBoolean("meteen", v).remove("server_zonder_meteen").apply(); }

    /** De server kende 'Meteen melden' (de lichte stroom van ext46) niet: 6 u niet opnieuw proberen (de peiling blijft werken). */
    static boolean serverZonderMeteen(Context c) {
        long t = p(c).getLong("server_zonder_meteen", 0);
        return t > 0 && System.currentTimeMillis() / 1000 - t < 6 * 3600;
    }

    /** Geheim van deze installatie in onze eigen PendingIntents: een andere app kan MainActivity (geëxporteerd) geen URL laten openen. */
    static synchronized String nonce(Context c) {
        String n = p(c).getString("nonce", "");
        if (n.length() < 16) {
            byte[] b = new byte[18];
            new java.security.SecureRandom().nextBytes(b);
            n = Base64.encodeToString(b, Base64.NO_WRAP | Base64.URL_SAFE);
            p(c).edit().putString("nonce", n).apply();
        }
        return n;
    }

    static X509Certificate ca(Context c) {
        String b = p(c).getString("ca", "");
        if (b.length() == 0) return null;
        try { return parse(Base64.decode(b, Base64.NO_WRAP)); } catch (Exception e) { return null; }
    }

    static void save(Context c, String server, String token, X509Certificate ca, String naam, boolean http) throws Exception {  // gitleaks:allow (parameternaam, geen geheim)
        String v = Sec.versleutel(token);
        SharedPreferences.Editor e = p(c).edit()
                .putString("server", server).putString("naam", naam).putBoolean("http_ok", http)
                .putLong("last_ts", 0).putLong("last_ok", System.currentTimeMillis() / 1000).putBoolean("offline_gemeld", false);
        if (v != null) e.putString("token_enc", v).remove("token");
        else e.putString("token", token).remove("token_enc");      // geen Keystore: zoals vroeger (privé-voorkeuren van de app)
        if (ca != null) e.putString("ca", Base64.encodeToString(ca.getEncoded(), Base64.NO_WRAP));
        else e.remove("ca");
        e.apply();
        tokenCache = token;
    }

    static void clear(Context c) {
        p(c).edit().clear().apply();
        tokenCache = null;
        Sec.wis();
        Cache.wis(c);
    }

    // ---- alarmen maar één keer tonen (SSE, peiling en de herhaling na een herstart van de server)
    static synchronized boolean alGetoond(Context c, long id) {
        String s = "," + p(c).getString("getoond", "") + ",";
        return s.contains("," + id + ",");
    }

    static synchronized void getoond(Context c, long id) {
        String s = p(c).getString("getoond", "");
        String[] d = s.length() == 0 ? new String[0] : s.split(",");
        StringBuilder b = new StringBuilder(String.valueOf(id));
        for (int i = 0; i < d.length && i < 59; i++) if (!d[i].equals(String.valueOf(id))) b.append(',').append(d[i]);
        p(c).edit().putString("getoond", b.toString()).apply();
    }

    static X509Certificate parse(byte[] data) throws Exception {
        CertificateFactory f = CertificateFactory.getInstance("X.509");
        return (X509Certificate) f.generateCertificate(new ByteArrayInputStream(data));
    }

    static String sha256(X509Certificate x) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(x.getEncoded());
            StringBuilder s = new StringBuilder();
            for (int i = 0; i < d.length; i++) {
                if (i > 0) s.append(':');
                s.append(String.format("%02X", d[i] & 0xff));
            }
            return s.toString();
        } catch (Exception e) { return ""; }
    }

    /** Klopt de hostnaam met het servercertificaat? SAN dNSName (met één wildcard-label) of iPAddress; zonder SAN de CN. */
    static boolean hostKlopt(X509Certificate x, String host) {
        if (host == null || host.length() == 0) return false;
        String h = host.toLowerCase(java.util.Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]")) h = h.substring(1, h.length() - 1);
        try {
            java.util.Collection<java.util.List<?>> san = x.getSubjectAlternativeNames();
            if (san != null && !san.isEmpty()) {
                for (java.util.List<?> e : san) {
                    if (e.size() < 2 || !(e.get(1) instanceof String)) continue;
                    int soort = (Integer) e.get(0);
                    String w = ((String) e.get(1)).toLowerCase(java.util.Locale.ROOT);
                    if (soort == 7 && w.equals(h)) return true;
                    if (soort == 2 && naamKlopt(w, h)) return true;
                }
                return false;
            }
            String dn = x.getSubjectX500Principal().getName();
            for (String deel : dn.split(",")) {
                String d = deel.trim();
                if (d.toUpperCase(java.util.Locale.ROOT).startsWith("CN=") && naamKlopt(d.substring(3).toLowerCase(java.util.Locale.ROOT), h)) return true;
            }
        } catch (Exception e) { /* onleesbaar certificaat */ }
        return false;
    }

    private static boolean naamKlopt(String patroon, String host) {
        if (patroon.equals(host)) return true;
        if (patroon.startsWith("*.")) {
            int i = host.indexOf('.');
            return i > 0 && host.substring(i).equals(patroon.substring(1));
        }
        return false;
    }

    static String norm(String server) {
        String s = server == null ? "" : server.trim();
        if (s.length() == 0) return s;
        if (!s.startsWith("http://") && !s.startsWith("https://")) s = "https://" + s;
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        return s;
    }
}
