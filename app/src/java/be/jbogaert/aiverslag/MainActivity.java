package be.jbogaert.aiverslag;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.net.http.SslCertificate;
import android.net.http.SslError;
import android.os.Build;
import android.os.Bundle;
import android.os.PowerManager;
import android.app.NotificationManager;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.SslErrorHandler;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URLEncoder;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.Locale;

public class MainActivity extends Activity {
    private static final String SETUP = "file:///android_asset/setup.html";
    private static final String OFFLINE = "file:///android_asset/offline.html";
    private static final int REQ_CA = 7;
    private static final int BG = 0xFF0D0F12;

    private WebView web;
    private TextView gear;
    private volatile String curUrl = "";
    private volatile X509Certificate pendingCa;
    private volatile boolean pendingCaOnzeker;      // opgehaald zonder geldige https-controle: vingerafdruk moet vergeleken zijn
    private String pickCb;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().getDecorView().setBackgroundColor(BG);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(BG);
        web = new WebView(this);
        web.setBackgroundColor(BG);
        root.addView(web, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        gear = new TextView(this);
        gear.setText("⚙");
        gear.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        gear.setTextColor(Color.WHITE);
        gear.setGravity(Gravity.CENTER);
        gear.setAlpha(0.55f);
        gear.setBackgroundColor(0x99222831);
        int s = dp(42);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(s, s, Gravity.BOTTOM | Gravity.END);
        lp.setMargins(0, 0, dp(12), dp(12));
        root.addView(gear, lp);
        gear.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { loadSetup(""); }
        });

        root.setOnApplyWindowInsetsListener(new View.OnApplyWindowInsetsListener() {
            public WindowInsets onApplyWindowInsets(View v, WindowInsets in) {
                if (Build.VERSION.SDK_INT >= 30) {
                    android.graphics.Insets i = in.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.ime() | WindowInsets.Type.displayCutout());
                    v.setPadding(i.left, i.top, i.right, i.bottom);
                    return WindowInsets.CONSUMED;
                }
                v.setPadding(in.getSystemWindowInsetLeft(), in.getSystemWindowInsetTop(), in.getSystemWindowInsetRight(), in.getSystemWindowInsetBottom());
                return in.consumeSystemWindowInsets();
            }
        });
        setContentView(root);

        WebSettings ws = web.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setMediaPlaybackRequiresUserGesture(false);
        ws.setAllowFileAccess(false);
        ws.setAllowContentAccess(false);
        ws.setUserAgentString(ws.getUserAgentString() + " AIverslagApp/" + Version.NAME);
        CookieManager.getInstance().setAcceptCookie(true);
        web.addJavascriptInterface(new Bridge(), "AiApp");
        web.addJavascriptInterface(new Native(), "AiNative");
        web.addJavascriptInterface(new Offline(), "AiOffline");
        web.setWebChromeClient(new WebChromeClient());
        web.setWebViewClient(new Client());

        if (Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, new OnBackInvokedCallback() {
                public void onBackInvoked() { back(); }
            });
            if (checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED)
                requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
        }
        Poller.channels(this);
        AlarmService.kanaal(this);
        if (Store.paired(this)) Poller.schedule(this);
        if (Store.paired(this) && Store.meteen(this)) {
            try { AlarmService.start(this); } catch (Exception e) { /* */ }
        }
        handle(getIntent());
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        handle(i);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (Store.paired(this)) bg(new Runnable() { public void run() { Poller.run(getApplicationContext()); } });
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() { back(); }

    private void back() {
        if (web.canGoBack()) web.goBack();
        else if (curUrl.startsWith(SETUP) && Store.paired(this)) loadServer();
        else finish();
    }

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    private static void bg(Runnable r) { new Thread(r, "aiverslag").start(); }

    // ---------- navigatie ----------
    private void handle(Intent i) {
        Uri d = i == null ? null : i.getData();
        if (d != null && "aiverslag".equals(d.getScheme())) {
            String q = d.getEncodedQuery();
            loadSetup(q == null ? "" : "?" + q);
            return;
        }
        String open = i == null ? null : i.getStringExtra("open_url");
        // alleen uit onze eigen meldingen (nonce) en alleen een http(s)-adres op de eigen server: MainActivity is geëxporteerd
        // (launcher), dus elke app kan haar een extra meegeven — nooit javascript:, file: of een vreemde site in de ingelogde WebView
        boolean eigen = open != null && Store.nonce(this).equals(i.getStringExtra("open_nonce"))
                && (open.startsWith("https://") || open.startsWith("http://")) && ownHost(open);
        if (eigen) {
            if (open.endsWith(".apk")) { external(open); return; }
            if (Store.paired(this)) { cookie(); web.loadUrl(open); return; }
        }
        if (Store.paired(this)) loadServer();
        else loadSetup("");
    }

    private void cookie() {
        String server = Store.basis(this);
        CookieManager cm = CookieManager.getInstance();
        // sessiecookie (geen Max-Age): niet maandenlang onversleuteld op schijf naast de Keystore; elke start zet hem opnieuw
        cm.setCookie(server, "av_app=" + Store.token(this) + "; Path=/; HttpOnly; SameSite=Lax"
                + (server.startsWith("https") ? "; Secure" : ""));
        cm.flush();
    }

    void loadServer() {
        cookie();
        gear.setVisibility(View.VISIBLE);
        web.clearHistory();
        curUrl = Store.basis(this) + "/";            // meteen zetten: de pagina roept de brug op vóór onPageStarted
        web.loadUrl(curUrl);
    }

    void loadSetup(String query) {
        gear.setVisibility(View.GONE);
        curUrl = SETUP + query;                      // meteen zetten: setup.html roept config op vóór onPageStarted (Waydroid-test 14/12)
        web.loadUrl(curUrl);
    }

    private void external(String url) {
        try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); }
        catch (ActivityNotFoundException e) { /* geen browser */ }
    }

    /** De URL die de WebView nu echt toont (curUrl uit onPageStarted kan achterlopen bij snelle navigatie). JS-bruggen draaien
     *  op een eigen thread; WebView.getUrl() mag alleen op de UI-thread, dus even daarheen en max. 2 s wachten. */
    private String echteUrl() {
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) { String u = web.getUrl(); return u == null ? "" : u; }
        final String[] uit = {""};
        final java.util.concurrent.CountDownLatch klaar = new java.util.concurrent.CountDownLatch(1);
        runOnUiThread(new Runnable() { public void run() { String u = web.getUrl(); uit[0] = u == null ? "" : u; klaar.countDown(); } });
        try { klaar.await(2, java.util.concurrent.TimeUnit.SECONDS); } catch (InterruptedException e) { /* */ }
        return uit[0];
    }

    private boolean ownHost(String url) {
        String s = Store.server(this);
        if (s.length() == 0 || url == null) return false;
        Uri a = Uri.parse(s), b = Uri.parse(url);
        return a.getHost() != null && a.getHost().equalsIgnoreCase(b.getHost()) && a.getPort() == b.getPort();
    }

    private class Client extends WebViewClient {
        @Override
        public void onPageStarted(WebView v, String url, android.graphics.Bitmap icon) { curUrl = url == null ? "" : url; }

        @Override
        public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
            String url = r.getUrl().toString();
            if (url.startsWith("aiverslag:")) { handle(new Intent(Intent.ACTION_VIEW, r.getUrl())); return true; }
            if (url.startsWith("file:///android_asset/") || ownHost(url)) {
                if (url.endsWith(".apk")) { external(url); return true; }
                return false;
            }
            external(url);
            return true;
        }

        @Override
        public void onReceivedSslError(WebView v, SslErrorHandler h, SslError e) {
            X509Certificate ca = Store.ca(MainActivity.this);
            if (ca == null) ca = pendingCa;
            try {
                if (ca != null && ownHost(e.getUrl())) {
                    Bundle st = SslCertificate.saveState(e.getCertificate());
                    X509Certificate leaf = Store.parse(st.getByteArray("x509-certificate"));
                    leaf.checkValidity();
                    leaf.verify(ca.getPublicKey());
                    if (!Store.hostKlopt(leaf, Uri.parse(e.getUrl()).getHost())) throw new Exception("hostnaam");
                    h.proceed();
                    return;
                }
            } catch (Exception ex) { /* niet door ons CA ondertekend */ }
            h.cancel();
            if (ownHost(e.getUrl())) loadSetup("?fout=" + enc(Taal.t("Het servercertificaat wordt niet vertrouwd. Haal het CA-certificaat opnieuw op en koppel opnieuw.", "The server certificate is not trusted. Fetch the CA certificate again and pair again.")));
        }

        @Override
        public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError err) {
            if (!r.isForMainFrame() || !ownHost(r.getUrl().toString())) return;
            if (Cache.start(MainActivity.this) != null) {                      // ext46: de laatste stand i.p.v. de setup-pagina
                gear.setVisibility(View.VISIBLE);
                curUrl = OFFLINE + "?fout=" + enc(String.valueOf(err.getDescription()));
                web.loadUrl(curUrl);
            } else {
                loadSetup("?fout=" + enc(Taal.t("Server niet bereikbaar: ", "Server unreachable: ") + err.getDescription() + Taal.t(". Zit je op je eigen netwerk (of VPN)?", ". Are you on your own network (or VPN)?")));
            }
        }
    }

    private static String enc(String s) {
        try { return URLEncoder.encode(s, "UTF-8"); } catch (Exception e) { return ""; }
    }

    // ---------- CA-bestand kiezen ----------
    @Override
    @SuppressWarnings("deprecation")
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req != REQ_CA) return;
        final String cb = pickCb;
        if (res != RESULT_OK || data == null || data.getData() == null) { reply(cb, err(Taal.t("geen bestand gekozen", "no file chosen"))); return; }
        try {
            InputStream in = getContentResolver().openInputStream(data.getData());
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0 && b.size() < 200000) b.write(buf, 0, n);
            in.close();
            X509Certificate x = Store.parse(b.toByteArray());
            pendingCa = x;
            pendingCaOnzeker = false;                       // zelf gekozen bestand
            reply(cb, caJson(x, true));
        } catch (Exception ex) {
            reply(cb, err(Taal.t("geen geldig certificaat: ", "not a valid certificate: ") + ex.getMessage()));
        }
    }

    private static String caJson(X509Certificate x, boolean geverifieerd) {
        try {
            JSONObject j = new JSONObject();
            j.put("ok", true);
            j.put("geverifieerd", geverifieerd);
            j.put("sha256", Store.sha256(x));
            j.put("naam", x.getSubjectX500Principal().getName());
            j.put("tot", new SimpleDateFormat("dd/MM/yyyy", Locale.ROOT).format(x.getNotAfter()));
            j.put("ca", x.getBasicConstraints() >= 0);
            return j.toString();
        } catch (Exception e) { return err(e.getMessage()); }
    }

    private static String err(String m) {
        try { return new JSONObject().put("ok", false).put("fout", m == null ? "fout" : m).toString(); }
        catch (Exception e) { return "{\"ok\":false}"; }
    }

    private void reply(final String cb, final String json) {
        if (cb == null) return;
        runOnUiThread(new Runnable() {
            public void run() { web.evaluateJavascript("window.__cb&&window.__cb(" + JSONObject.quote(cb) + "," + json + ")", null); }
        });
    }

    // ---------- ext46: batterij, volledig scherm, autostart (HyperOS) ----------
    boolean batterijVrij() {
        PowerManager pm = getSystemService(PowerManager.class);
        return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
    }

    boolean volledigSchermMag() {
        if (Build.VERSION.SDK_INT < 34) return true;
        NotificationManager nm = getSystemService(NotificationManager.class);
        return nm != null && nm.canUseFullScreenIntent();
    }

    @SuppressWarnings("BatteryLife")
    void vraagBatterij() {
        runOnUiThread(new Runnable() {
            public void run() {
                if (batterijVrij()) return;
                Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:" + getPackageName()));
                try { startActivity(i); }
                catch (ActivityNotFoundException e) {
                    try { startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)); } catch (ActivityNotFoundException x) { /* */ }
                }
            }
        });
    }

    /** Xiaomi/HyperOS: "Autostart" staat in de beveiligingsapp; lukt dat niet, dan de app-info (daar staat ook Batterijbesparing). */
    void openAutostart() {
        Intent[] probeer = {
                new Intent().setComponent(new android.content.ComponentName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity")),
                new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName()))};
        for (Intent i : probeer) {
            try { startActivity(i); return; } catch (Exception e) { /* volgende */ }
        }
    }

    // ---------- ext46: de offline-pagina (laatste stand uit Cache) ----------
    private class Offline {
        private boolean ok() { return curUrl.startsWith(OFFLINE) && echteUrl().startsWith(OFFLINE); }

        @JavascriptInterface
        public String data() {
            if (!ok()) return "{}";
            JSONObject j = Cache.start(MainActivity.this);
            try {
                JSONObject u = j == null ? new JSONObject() : j;
                u.put("_server", Store.server(MainActivity.this)).put("_meteen", Store.meteen(MainActivity.this))
                        .put("_sse", Store.p(MainActivity.this).getString("sse_status", ""));
                return u.toString();
            } catch (Exception e) { return "{}"; }
        }

        @JavascriptInterface
        public void opnieuw() {
            if (!ok()) return;
            runOnUiThread(new Runnable() { public void run() { if (Store.paired(MainActivity.this)) loadServer(); } });
        }

        @JavascriptInterface
        public void instellingen() {
            if (!ok()) return;
            runOnUiThread(new Runnable() { public void run() { loadSetup(""); } });
        }
    }

    // ---------- kleine brug voor de verslagpagina zelf (alleen op je eigen server) ----------
    private class Native {
        private boolean ok() { return ownHost(curUrl) && ownHost(echteUrl()); }

        @JavascriptInterface
        public String status() {
            if (!ok()) return "{}";
            try {
                long last = Store.p(MainActivity.this).getLong("last_ok", 0);
                return new JSONObject().put("meldingen", Poller.mayNotify(MainActivity.this))
                        .put("naam", Store.p(MainActivity.this).getString("naam", ""))
                        .put("laatst", last == 0 ? "" : new SimpleDateFormat("dd/MM HH:mm", Locale.ROOT).format(new java.util.Date(last * 1000)))
                        .put("versie", Version.NAME).toString();
            } catch (Exception e) { return "{}"; }
        }

        @JavascriptInterface
        public String test() {
            if (!ok()) return err(Taal.t("niet toegestaan", "not allowed"));
            if (!Poller.mayNotify(MainActivity.this)) return err(Taal.t("Meldingen staan uit voor de app: tik op 'Android-meldingsinstellingen'.", "Notifications are off for the app: tap 'Android notification settings'."));
            Poller.notify(MainActivity.this, 9, Poller.CH_ALARM, Taal.t("Test: noodmelding", "Test: emergency alert"), Taal.t("Zo ziet en klinkt een noodmelding van het AI-verslag.", "This is how an AI-verslag emergency alert looks and sounds."), null);
            return "{\"ok\":true}";
        }

        @JavascriptInterface
        public void rechten() {
            if (!ok()) return;
            runOnUiThread(new Runnable() {
                public void run() {
                    if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED)
                        requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1);
                    else {
                        Intent i = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
                        try { startActivity(i); } catch (ActivityNotFoundException e) { /* */ }
                    }
                }
            });
        }

        @JavascriptInterface
        public void poll() {
            if (!ok()) return;
            bg(new Runnable() { public void run() { Poller.run(getApplicationContext()); } });
        }
    }

    // ---------- brug naar de instellingenpagina (alleen voor de lokale pagina) ----------
    private class Bridge {
        @JavascriptInterface
        public void call(final String name, final String args, final String cb) {
            if (!curUrl.startsWith(SETUP) || !echteUrl().startsWith(SETUP)) return;
            bg(new Runnable() {
                public void run() {
                    String out;
                    try { out = exec(name, args == null || args.length() == 0 ? new JSONObject() : new JSONObject(args), cb); }
                    catch (Exception e) { out = err(e.getMessage()); }
                    if (out != null) reply(cb, out);
                }
            });
        }
    }

    private String exec(String name, JSONObject a, String cb) throws Exception {
        final MainActivity me = this;
        if ("config".equals(name)) {
            JSONObject j = new JSONObject();
            X509Certificate ca = Store.ca(this);
            j.put("ok", true).put("server", Store.server(this)).put("gekoppeld", Store.paired(this))
                    .put("naam", Store.p(this).getString("naam", "")).put("ca", ca == null ? "" : Store.sha256(ca))
                    .put("versie", Version.NAME + " (" + Version.CODE + ")")
                    .put("meldingen", Poller.mayNotify(this)).put("android", Build.VERSION.RELEASE)
                    .put("open_hoog", Store.p(this).getInt("open_hoog", 0))
                    .put("meteen", Store.meteen(this)).put("batterij", batterijVrij()).put("volledig_scherm", volledigSchermMag())
                    .put("sse", Store.p(this).getString("sse_status", "")).put("sse_hartslag", Store.p(this).getLong("sse_hartslag", 0))
                    .put("http", Store.httpOk(this)).put("http_server", Store.server(this).startsWith("http://"))
                    .put("http_gemigreerd", Store.p(this).getBoolean("http_gemigreerd", false))
                    .put("server_zonder_meteen", Store.serverZonderMeteen(this))
                    .put("token_kluis", Store.p(this).getString("token_enc", "").length() > 0);
            return j.toString();
        }
        if ("caServer".equals(name)) {
            String server = Store.norm(a.optString("server"));
            if (!server.startsWith("https://")) return err(Taal.t("Alleen nodig bij https.", "Only needed with https."));
            X509Certificate x;
            boolean onzeker = false;
            try {
                x = Store.parse(Net.bytes(server + "/aiverslag-ca.crt", false));
            } catch (javax.net.ssl.SSLException e) {
                // de server gebruikt zijn eigen CA: dat kan alleen zonder controle opgehaald worden → vingerafdruk vergelijken
                x = Store.parse(Net.bytes(server + "/aiverslag-ca.crt", true));
                onzeker = true;
            }
            pendingCa = x;
            pendingCaOnzeker = onzeker;
            return caJson(x, !onzeker);
        }
        if ("caKies".equals(name)) {
            pickCb = cb;
            runOnUiThread(new Runnable() {
                @SuppressWarnings("deprecation")
                public void run() {
                    Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*");
                    startActivityForResult(i, REQ_CA);
                }
            });
            return null;
        }
        if ("koppel".equals(name)) {
            String server = Store.norm(a.optString("server"));
            String code = a.optString("code").trim();
            String verwacht = a.optString("ca_verwacht").trim().toUpperCase(Locale.ROOT);
            boolean http = a.optBoolean("http", false);
            if (server.length() == 0 || code.length() < 8) return err(Taal.t("Vul het serveradres en de koppelcode in.", "Enter the server address and the pairing code."));
            if (server.startsWith("http://") && !http)
                return err(Taal.t("Onversleuteld (http://): zet eerst de schakelaar 'http toestaan' aan — alleen op je eigen netwerk. Liever https.", "Unencrypted (http://): first turn on 'allow http' — only on your own network. Prefer https."));
            X509Certificate ca = pendingCa != null ? pendingCa : Store.ca(this);
            if (verwacht.length() > 0) {
                if (ca == null) return err(Taal.t("Haal eerst het CA-certificaat van de server op.", "Fetch the CA certificate from the server first."));
                if (!verwacht.equals(Store.sha256(ca))) return err(Taal.t("De vingerafdruk van het CA-certificaat klopt NIET met de QR-code. Niet koppelen: mogelijk een vals certificaat.", "The CA certificate fingerprint does NOT match the QR code. Do not pair: possibly a fake certificate."));
            } else if (pendingCa != null && pendingCaOnzeker && !a.optBoolean("ca_bevestigd", false)) {
                return err(Taal.t("Vergelijk eerst de vingerafdruk van het certificaat met 📱 App op je pc en vink het vakje aan.", "First compare the certificate fingerprint with 📱 App on your PC and tick the box."));
            }
            Net.Res ping = Net.call("GET", server + "/api/app/ping", null, null, ca, false);
            if (!ping.ok()) return err(Taal.t("Server niet bereikbaar: ", "Server unreachable: ") + (ping.fout != null ? ping.fout : "HTTP " + ping.code));
            JSONObject pj = new JSONObject(ping.body);
            if (!"aiverslag".equals(pj.optString("app"))) return err(Taal.t("Dit adres is geen AI-verslag.", "This address is not an AI-verslag."));
            Net.Res r = Net.call("POST", server + "/api/app/pair", new JSONObject().put("code", code).toString(), null, ca, false);
            if (!r.ok()) {
                String d = "HTTP " + r.code;
                try { d = new JSONObject(r.body).optString("detail", d); } catch (Exception e) { /* */ }
                return err(Taal.t("Koppelen mislukt: ", "Pairing failed: ") + d);
            }
            JSONObject rj = new JSONObject(r.body);
            Store.save(this, server, rj.getString("token"), ca, rj.optString("naam", "telefoon"), server.startsWith("http://") && http);
            Poller.schedule(this);
            String st = Poller.run(getApplicationContext());
            return new JSONObject().put("ok", true).put("naam", rj.optString("naam")).put("status", st).toString();
        }
        if ("open".equals(name)) {
            runOnUiThread(new Runnable() { public void run() { if (Store.paired(me)) loadServer(); } });
            return new JSONObject().put("ok", Store.paired(this)).toString();
        }
        if ("poll".equals(name)) return new JSONObject().put("ok", true).put("status", Poller.run(getApplicationContext())).toString();
        if ("test".equals(name)) {
            if (!Poller.mayNotify(this)) return err(Taal.t("Meldingen staan uit voor deze app.", "Notifications are off for this app."));
            Poller.notify(this, 9, Poller.CH_ALARM, Taal.t("Test: noodmelding", "Test: emergency alert"), Taal.t("Zo ziet en klinkt een noodmelding van het AI-verslag.", "This is how an AI-verslag emergency alert looks and sounds."), null);
            return new JSONObject().put("ok", true).toString();
        }
        if ("rechten".equals(name)) {
            runOnUiThread(new Runnable() {
                public void run() {
                    Intent i = new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
                    try { startActivity(i); } catch (ActivityNotFoundException e) { /* */ }
                }
            });
            return new JSONObject().put("ok", true).toString();
        }
        if ("meteen".equals(name)) {
            boolean aan = a.optBoolean("aan", false);
            Store.setMeteen(this, aan);
            if (aan) {
                if (!Store.paired(this)) { Store.setMeteen(this, false); return err(Taal.t("Eerst koppelen.", "Pair first.")); }
                AlarmService.start(getApplicationContext());
                if (!batterijVrij()) vraagBatterij();
            } else {
                AlarmService.stop(getApplicationContext());
                Store.p(this).edit().putString("sse_status", "uit").apply();
            }
            return new JSONObject().put("ok", true).put("meteen", aan).put("batterij", batterijVrij()).toString();
        }
        if ("batterij".equals(name)) {
            vraagBatterij();
            return new JSONObject().put("ok", true).toString();
        }
        if ("volledigScherm".equals(name)) {
            runOnUiThread(new Runnable() {
                public void run() {
                    Intent i = Build.VERSION.SDK_INT >= 34
                            ? new Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT, Uri.parse("package:" + getPackageName()))
                            : new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName());
                    try { startActivity(i); } catch (ActivityNotFoundException e) { /* */ }
                }
            });
            return new JSONObject().put("ok", true).toString();
        }
        if ("autostart".equals(name)) {
            runOnUiThread(new Runnable() {
                public void run() { openAutostart(); }
            });
            return new JSONObject().put("ok", true).toString();
        }
        if ("testalarm".equals(name)) {
            if (!Store.paired(this)) return err(Taal.t("Eerst koppelen.", "Pair first."));
            Net.Res r = Net.call("POST", Store.basis(this) + "/api/app/testalarm", "{}", Store.token(this), Store.ca(this), false);
            if (!r.ok()) return err(Taal.t("Testalarm mislukt: ", "Test alarm failed: ") + (r.fout != null ? r.fout : "HTTP " + r.code + Taal.t(" (server bijgewerkt naar ext46?)", " (server updated to ext46?)")));
            return new JSONObject().put("ok", true).put("meteen", Store.meteen(this)).toString();
        }
        if ("http".equals(name)) {
            boolean aan = a.optBoolean("aan", false);
            Store.setHttpOk(this, aan);
            Store.p(this).edit().remove("http_gemigreerd").apply();
            if (!aan && Store.server(this).startsWith("http://")) {        // http uit bij een http-server: dan ook geen verbinding meer
                AlarmService.stop(getApplicationContext());
            }
            return new JSONObject().put("ok", true).put("http", Store.httpOk(this)).put("gekoppeld", Store.paired(this)).toString();
        }
        if ("ontkoppel".equals(name)) {
            Poller.cancel(this);
            AlarmService.stop(getApplicationContext());
            Store.clear(this);
            pendingCa = null;
            runOnUiThread(new Runnable() { public void run() { CookieManager.getInstance().removeAllCookies(null); } });
            return new JSONObject().put("ok", true).toString();
        }
        return err("onbekende opdracht " + name);
    }
}
