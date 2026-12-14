package be.jbogaert.aiverslag;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** HTTP(S) met vertrouwen in het systeem + het eigen CA van het AI-verslag. */
final class Net {
    private Net() {}

    static final class Res {
        int code; String body; String fout;
        boolean ok() { return fout == null && code >= 200 && code < 300; }
    }

    private static X509TrustManager tm(KeyStore ks) throws Exception {
        TrustManagerFactory f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        f.init(ks);
        for (TrustManager t : f.getTrustManagers()) if (t instanceof X509TrustManager) return (X509TrustManager) t;
        throw new IllegalStateException("geen trustmanager");
    }

    static SSLContext context(X509Certificate ca, boolean trustAll) throws Exception {
        final X509TrustManager sys = tm(null);
        X509TrustManager own0 = null;
        if (ca != null) {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            ks.setCertificateEntry("aiverslag-ca", ca);
            own0 = tm(ks);
        }
        final X509TrustManager own = own0;
        final boolean all = trustAll;
        X509TrustManager t = new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] chain, String a) throws CertificateException { sys.checkClientTrusted(chain, a); }
            public void checkServerTrusted(X509Certificate[] chain, String a) throws CertificateException {
                if (all) return;
                if (own != null) {
                    try { own.checkServerTrusted(chain, a); return; } catch (CertificateException e) { /* probeer systeem */ }
                }
                sys.checkServerTrusted(chain, a);
            }
            public X509Certificate[] getAcceptedIssuers() { return sys.getAcceptedIssuers(); }
        };
        SSLContext c = SSLContext.getInstance("TLS");
        c.init(null, new TrustManager[]{t}, null);
        return c;
    }

    static Res call(String method, String url, String body, String token, X509Certificate ca, boolean trustAll) {  // gitleaks:allow (parameternaam, geen geheim)
        Res r = new Res();
        HttpURLConnection h = null;
        try {
            h = (HttpURLConnection) new URL(url).openConnection();
            if (h instanceof HttpsURLConnection) {
                HttpsURLConnection s = (HttpsURLConnection) h;
                s.setSSLSocketFactory(context(ca, trustAll).getSocketFactory());
                if (trustAll) s.setHostnameVerifier(new HostnameVerifier() {
                    public boolean verify(String host, SSLSession session) { return true; }
                });
            }
            h.setConnectTimeout(10000);
            h.setReadTimeout(20000);
            h.setRequestMethod(method);
            h.setRequestProperty("Accept", "application/json");
            if (token != null && token.length() > 0) h.setRequestProperty("Authorization", "Bearer " + token);
            if (body != null) {
                h.setDoOutput(true);
                h.setRequestProperty("Content-Type", "application/json");
                OutputStream o = h.getOutputStream();
                o.write(body.getBytes("UTF-8"));
                o.close();
            }
            r.code = h.getResponseCode();
            InputStream in = r.code >= 400 ? h.getErrorStream() : h.getInputStream();
            r.body = in == null ? "" : read(in);
        } catch (javax.net.ssl.SSLException e) {
            r.fout = "certificaat niet vertrouwd (" + e.getMessage() + ")";
        } catch (Exception e) {
            r.fout = e.getClass().getSimpleName() + ": " + e.getMessage();
        } finally {
            if (h != null) h.disconnect();
        }
        return r;
    }

    /** Haalt een klein bestand op. trustAll=false: gewone https-controle (systeem-CA's + hostnaam). trustAll=true alleen om het
     *  eigen CA-certificaat zelf op te halen; de gebruiker moet dan de vingerafdruk vergelijken (zie MainActivity.koppel). */
    static byte[] bytes(String url, boolean trustAll) throws Exception {
        HttpURLConnection h = (HttpURLConnection) new URL(url).openConnection();
        try {
            if (h instanceof HttpsURLConnection && trustAll) {
                HttpsURLConnection s = (HttpsURLConnection) h;
                s.setSSLSocketFactory(context(null, true).getSocketFactory());
                s.setHostnameVerifier(new HostnameVerifier() {
                    public boolean verify(String host, SSLSession session) { return true; }
                });
            }
            h.setConnectTimeout(10000);
            h.setReadTimeout(15000);
            int code = h.getResponseCode();
            if (code != 200) throw new Exception("HTTP " + code);
            InputStream in = h.getInputStream();
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
            in.close();
            return b.toByteArray();
        } finally { h.disconnect(); }
    }

    static String read(InputStream in) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        in.close();
        return b.toString("UTF-8");
    }
}
