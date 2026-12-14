package be.jbogaert.aiverslag;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;
import android.os.SystemClock;

import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** "Meteen melden": een voorgronddienst (type specialUse, geen tijdslimiet zoals dataSync op Android 15) die één open verbinding
 *  houdt met het verslag zelf — /api/events?soort=alarm,niveau met het app-token (geen Google-push, geen extern account).
 *  Een alarm komt zo binnen enkele seconden binnen, ook met het scherm uit (de app staat op de uitzonderingslijst van de
 *  batterijoptimalisatie). De server stuurt elke 20 s een hartslag; valt de verbinding weg, dan opnieuw met back-off (2 s … 1 min),
 *  meteen bij een nieuw netwerk, en minstens elke ~10 min via AlarmManager. De 15-minutenpeiling (PollJob) blijft het vangnet.
 *  De vaste, stille melding "AI-verslag luistert" (kanaal Status) is de prijs van een voorgronddienst. */
public class AlarmService extends Service {
    static final int ID = 77;
    static final String CH_STATUS = "status";
    private static final long MAX_WACHT_MS = 60000;

    private volatile boolean loopt;
    private volatile Sse sse;
    private volatile String laatsteId;
    private Thread draad;
    private PowerManager.WakeLock wl;
    private ConnectivityManager.NetworkCallback nc;
    private final Object wacht = new Object();

    static void start(Context c) {
        Intent i = new Intent(c, AlarmService.class);
        if (Build.VERSION.SDK_INT >= 26) c.startForegroundService(i);
        else c.startService(i);
    }

    static void stop(Context c) {
        c.stopService(new Intent(c, AlarmService.class));
        AlarmManager am = c.getSystemService(AlarmManager.class);
        if (am != null) am.cancel(wekker(c));
    }

    private static PendingIntent wekker(Context c) {
        Intent i = new Intent(c, AlarmService.class);
        return Build.VERSION.SDK_INT >= 26
                ? PendingIntent.getForegroundService(c, 7, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT)
                : PendingIntent.getService(c, 7, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    static void kanaal(Context c) {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationChannel s = new NotificationChannel(CH_STATUS, Taal.t("Status (AI-verslag luistert)", "Status (AI-verslag is listening)"), NotificationManager.IMPORTANCE_MIN);
        s.setDescription(Taal.t("Vaste stille melding zolang 'Meteen melden' aan staat", "Permanent silent notification while 'Instant alerts' is on"));
        s.setShowBadge(false);
        s.setSound(null, null);
        c.getSystemService(NotificationManager.class).createNotificationChannel(s);
    }

    private Notification melding(String tekst) {
        kanaal(this);
        PendingIntent open = PendingIntent.getActivity(this, 1, new Intent(this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, CH_STATUS)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle(Taal.t("AI-verslag luistert", "AI-verslag is listening"))
                .setContentText(tekst)
                .setOngoing(true)
                .setShowWhen(false)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setContentIntent(open)
                .build();
    }

    private void voorgrond(String tekst) {
        Notification n = melding(tekst);
        if (Build.VERSION.SDK_INT >= 34) startForeground(ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        else startForeground(ID, n);
    }

    private void status(String tekst) {
        Store.p(this).edit().putString("sse_status", tekst).putLong("sse_status_ts", System.currentTimeMillis() / 1000).apply();
        try { getSystemService(NotificationManager.class).notify(ID, melding(tekst)); } catch (Exception e) { /* */ }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        voorgrond("verbinden…");
        PowerManager pm = getSystemService(PowerManager.class);
        wl = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "aiverslag:meteen");
        wl.setReferenceCounted(false);
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm != null) {
            nc = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network n) { wek(); }
            };
            try { cm.registerDefaultNetworkCallback(nc); } catch (Exception e) { nc = null; }
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        voorgrond(Store.p(this).getString("sse_status", "verbinden…"));
        if (!Store.meteen(this) || !Store.paired(this) || Store.serverZonderMeteen(this)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        if (draad == null || !draad.isAlive()) {
            loopt = true;
            draad = new Thread(new Runnable() { public void run() { lus(); } }, "aiverslag-sse");
            draad.start();
        } else {
            wek();
        }
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        loopt = false;
        Sse s = sse;
        if (s != null) s.sluit();
        wek();
        if (nc != null) {
            try { getSystemService(ConnectivityManager.class).unregisterNetworkCallback(nc); } catch (Exception e) { /* */ }
        }
        if (wl != null && wl.isHeld()) wl.release();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent i) { return null; }

    private void wek() {
        synchronized (wacht) { wacht.notifyAll(); }
    }

    private void lus() {
        int fouten = 0;
        // 14/12/2026: eerst /api/app/events (gaat door een forward-auth-proxy zoals /api/app/*); een oudere server kent dat pad
        // niet (404) → terug naar /api/events?soort=alarm,niveau
        boolean oudPad = false;
        while (loopt && Store.meteen(this) && Store.paired(this)) {
            sse = new Sse();
            String url = Store.basis(this) + (oudPad ? "/api/events?soort=alarm,niveau" : "/api/app/events?soort=alarm,niveau");
            final boolean[] verbonden = {false};
            final boolean[] teOud = {false};
            String reden = sse.luister(url, Store.token(this), Store.ca(this), laatsteId, new Sse.Luisteraar() {
                public void gebeurtenis(String soort, String data, String id) {
                    if ("hallo".equals(soort) && !verbonden[0]) {
                        // ext46: de lichte stroom zegt hub=licht. Een oudere server (bv. na --terug) negeert ?soort= en stuurt de
                        // volle GUI-stroom: die niet dag en nacht openhouden — de 15-minutenpeiling blijft het werk doen
                        String hub = "";
                        try { hub = new JSONObject(data).optString("hub", ""); } catch (Exception e) { /* */ }
                        if (!"licht".equals(hub)) {
                            teOud[0] = true;
                            Sse s = sse;
                            if (s != null) s.sluit();
                            return;
                        }
                    }
                    if (id != null && id.length() > 0) laatsteId = id;
                    if (!verbonden[0]) {
                        verbonden[0] = true;
                        status(Taal.t("verbonden sinds ", "connected since ") + new SimpleDateFormat("HH:mm", Locale.ROOT).format(new Date()));
                    }
                    Store.p(AlarmService.this).edit().putLong("sse_hartslag", System.currentTimeMillis() / 1000).apply();
                    verwerk(soort, data);
                }
            });
            if (!loopt) break;
            if (teOud[0]) {
                Store.p(this).edit().putLong("server_zonder_meteen", System.currentTimeMillis() / 1000).apply();
                status(Taal.t("de server kent 'Meteen melden' nog niet (eerst ext46 installeren) — de 15-minutenpeiling blijft werken", "the server does not support 'Instant alerts' yet (install ext46 first) — the 15-minute check keeps working"));
                break;
            }
            if (!oudPad && "HTTP 404".equals(reden)) { oudPad = true; continue; }
            if (verbonden[0]) fouten = 0;
            fouten++;
            if (reden.startsWith("geweigerd")) {
                status(Taal.t("koppeling geweigerd door de server: koppel opnieuw via ⚙", "pairing refused by the server: pair again via ⚙"));
                slaap(30 * 60 * 1000L, false);
                continue;
            }
            long ms = Math.min(MAX_WACHT_MS, 2000L << Math.min(fouten - 1, 5));
            status(Taal.t("geen verbinding (", "no connection (") + reden + Taal.t("), opnieuw over ", "), retrying in ") + (ms / 1000) + Taal.t(" s — de 15-minutenpeiling blijft werken", " s — the 15-minute check keeps working"));
            plan(10 * 60 * 1000L);
            slaap(ms, fouten <= 6);                     // de eerste ~2 min wakker blijven; daarna netwerk-callback en AlarmManager
        }
        loopt = false;
        stopSelf();
    }

    private void slaap(long ms, boolean wakker) {
        if (wakker && wl != null) wl.acquire(ms + 5000);
        try {
            synchronized (wacht) { wacht.wait(ms); }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            if (wakker && wl != null && wl.isHeld()) wl.release();
        }
    }

    /** Vangnet als het toestel diep slaapt: de dienst minstens om de ~10 min opnieuw wekken (Doze laat dat toe, onnauwkeurig). */
    private void plan(long ms) {
        AlarmManager am = getSystemService(AlarmManager.class);
        if (am == null) return;
        try { am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + ms, wekker(this)); } catch (Exception e) { /* */ }
    }

    private void verwerk(String soort, String data) {
        try {
            if ("alarm".equals(soort)) {
                if (wl != null) wl.acquire(10000);
                Alarm.toon(this, new JSONObject(data), "sse");
            } else if ("niveau".equals(soort)) {
                Cache.zetNiveau(this, new JSONObject(data));
                Widget.ververs(this);
            }
        } catch (Exception e) { /* één kapotte gebeurtenis: de stroom gaat door */ }
    }
}
