package be.jbogaert.aiverslag;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.media.AudioAttributes;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

/** Haalt nieuwe noodmeldingen op bij het AI-verslag en toont ze als Android-melding (elke ~15 min via PollJob: het vangnet naast
 *  "Meteen melden"). Sinds ext46 ook de knoppen per alarm, de stand voor de widget en het herstarten van de SSE-dienst. */
final class Poller {
    private Poller() {}

    static final String CH_ALARM = "alarm";
    static final String CH_INFO = "info";
    static final int JOB_ID = 4242;
    private static final Object LOCK = new Object();

    static void channels(Context c) {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        NotificationChannel a = new NotificationChannel(CH_ALARM, "Noodmeldingen", NotificationManager.IMPORTANCE_HIGH);
        a.setDescription(Taal.t("Alleen bij een echt probleem (zelfde regels als in 🔔 Meldingen)", "Only for a real problem (same rules as 🔔 Notifications)"));
        a.enableVibration(true);
        a.setVibrationPattern(new long[]{0, 400, 200, 400, 200, 800});
        a.setSound(RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM),
                new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build());
        NotificationChannel i = new NotificationChannel(CH_INFO, Taal.t("Status van de app", "App status"), NotificationManager.IMPORTANCE_DEFAULT);
        i.setDescription(Taal.t("Server onbereikbaar, koppeling verlopen, nieuwe versie", "Server unreachable, pairing expired, new version"));
        nm.createNotificationChannel(a);
        nm.createNotificationChannel(i);
    }

    static void schedule(Context c) {
        JobScheduler js = c.getSystemService(JobScheduler.class);
        if (js == null) return;
        for (JobInfo j : js.getAllPendingJobs()) if (j.getId() == JOB_ID) return;
        JobInfo info = new JobInfo.Builder(JOB_ID, new ComponentName(c, PollJob.class))
                .setPeriodic(15 * 60 * 1000L)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(true)
                .build();
        js.schedule(info);
    }

    static void cancel(Context c) {
        JobScheduler js = c.getSystemService(JobScheduler.class);
        if (js != null) js.cancel(JOB_ID);
    }

    static boolean mayNotify(Context c) {
        if (Build.VERSION.SDK_INT >= 33
                && c.checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) return false;
        return true;
    }

    static void notify(Context c, int id, String ch, String titel, String tekst, String url) {
        if (!mayNotify(c)) return;
        channels(c);
        Intent open = new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        if (url != null) open.putExtra("open_url", url).putExtra("open_nonce", Store.nonce(c));
        PendingIntent pi = PendingIntent.getActivity(c, id, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(c, ch)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle(titel)
                .setContentText(tekst)
                .setStyle(new Notification.BigTextStyle().bigText(tekst))
                .setColor(0xFF3987E5)
                .setAutoCancel(true)
                .setContentIntent(pi)
                .setCategory(CH_ALARM.equals(ch) ? Notification.CATEGORY_ALARM : Notification.CATEGORY_STATUS)
                .build();
        c.getSystemService(NotificationManager.class).notify(id, n);
    }

    /** Eén ophaalronde. Geeft een korte statustekst terug (voor de app). */
    static String run(Context c) {
        synchronized (LOCK) {
            if (!Store.paired(c)) return Store.server(c).startsWith("http://") && !Store.httpOk(c) ? "http staat uit (zie ⚙)" : "niet gekoppeld";
            SharedPreferences p = Store.p(c);
            String server = Store.basis(c);
            long last = p.getLong("last_ts", 0);
            long now = System.currentTimeMillis() / 1000;
            Net.Res r = Net.call("GET", server + "/api/app/meldingen?sinds=" + last, null, Store.token(c), Store.ca(c), false);
            if (r.code == 401 || r.code == 403) {
                if (!p.getBoolean("auth_gemeld", false)) {
                    notify(c, 2, CH_INFO, Taal.t("AI-verslag: koppeling ongeldig", "AI-verslag: pairing invalid"), Taal.t("De server weigert deze app. Koppel opnieuw via ⚙ in de app.", "The server refuses this app. Pair again via ⚙ in the app."), null);
                    p.edit().putBoolean("auth_gemeld", true).apply();
                }
                return "koppeling ongeldig (HTTP " + r.code + ")";
            }
            if (r.fout != null && r.fout.startsWith("certificaat") && Store.ca(c) == null && !p.getBoolean("ca_gemeld", false)) {
                // sinds 14/12/2026 vertrouwt de app geen zelf in Android geïnstalleerde CA's meer: CA één keer in de app ophalen
                notify(c, 5, CH_INFO, Taal.t("AI-verslag: certificaat ophalen", "AI-verslag: fetch certificate"), Taal.t("De app vertrouwt het servercertificaat niet meer. Koppel één keer opnieuw: ⚙ → Ontkoppelen, daarna de QR-code in 📱 App op je pc scannen.", "The app no longer trusts the server certificate. Pair once more: ⚙ → Unpair, then scan the QR code in 📱 App on your PC."), null);
                p.edit().putBoolean("ca_gemeld", true).apply();
            }
            if (!r.ok()) {
                long ok = p.getLong("last_ok", now);
                if (now - ok > 3 * 3600 && !p.getBoolean("offline_gemeld", false)) {
                    notify(c, 3, CH_INFO, Taal.t("AI-verslag niet bereikbaar", "AI-verslag unreachable"), Taal.t("Al meer dan 3 uur geen contact met ", "No contact for more than 3 hours with ") + server + Taal.t(". Ben je buiten je netwerk, of staat de server uit?", ". Are you outside your network, or is the server off?"), null);
                    p.edit().putBoolean("offline_gemeld", true).apply();
                }
                return r.fout != null ? r.fout : "HTTP " + r.code;
            }
            try {
                JSONObject j = new JSONObject(r.body);
                long nu = j.optLong("nu", now);
                JSONArray L = j.optJSONArray("meldingen");
                int n = 0;
                if (last > 0 && L != null) {
                    for (int i = 0; i < L.length(); i++) {
                        JSONObject m = L.getJSONObject(i);
                        if (Store.alGetoond(c, m.optLong("id", -1))) continue;        // al binnen via "Meteen melden" (SSE)
                        // ext46: de knoppen bij dit alarm ophalen (oudere server zonder /api/app/alarm: zonder knoppen)
                        Net.Res d = Net.call("GET", server + "/api/app/alarm?id=" + m.optLong("id"), null, Store.token(c), Store.ca(c), false);
                        JSONObject a = m;
                        if (d.ok()) {
                            try { a = new JSONObject(d.body); } catch (Exception ex) { a = m; }
                        }
                        if (Alarm.toon(c, a, "peiling")) n++;
                    }
                }
                SharedPreferences.Editor e = p.edit().putLong("last_ts", nu).putLong("last_ok", now)
                        .putBoolean("offline_gemeld", false).putBoolean("auth_gemeld", false)
                        .putInt("open_hoog", j.optInt("open_hoog", 0));
                long apk = j.optLong("apk_versie", 0);
                if (apk > Version.CODE && p.getLong("apk_gemeld", 0) < apk) {
                    notify(c, 4, CH_INFO, Taal.t("AI-verslag: nieuwe app-versie", "AI-verslag: new app version"), Taal.t("Tik om de update te downloaden en te installeren.", "Tap to download and install the update."), server + "/aiverslag.apk");
                    e.putLong("apk_gemeld", apk);
                }
                e.apply();
                vernieuwStart(c, server);
                if (Store.meteen(c) && !Store.serverZonderMeteen(c)) {
                    long hart = p.getLong("sse_hartslag", 0);
                    if (now - hart > 300) {                  // "Meteen melden" staat aan maar de dienst zweeg 5 min: opnieuw starten
                        try { AlarmService.start(c); } catch (Exception ex) { /* niet toegestaan vanuit de achtergrond */ }
                    }
                }
                return n == 0 ? Taal.t("ok, geen nieuwe meldingen", "ok, no new alerts") : ("ok, " + n + Taal.t(" nieuwe melding(en)", " new alert(s)"));
            } catch (Exception ex) {
                return "onverwacht antwoord: " + ex.getMessage();
            }
        }
    }

    /** ext46: de kleine stand (/api/app/start) voor de widget en de offline-weergave. */
    static void vernieuwStart(Context c, String server) {
        Net.Res r = Net.call("GET", server + "/api/app/start", null, Store.token(c), Store.ca(c), false);
        if (!r.ok()) return;
        try {
            Cache.zetStart(c, new JSONObject(r.body));
            Widget.ververs(c);
        } catch (Exception e) { /* */ }
    }

    static Uri uri(String s) { return Uri.parse(s); }
}
