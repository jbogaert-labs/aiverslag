package be.jbogaert.aiverslag;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

/** Een noodmelding tonen zoals een wekker: kanaal Noodmeldingen (alarmgeluid, trilpatroon), CATEGORY_ALARM, scherm aan via
 *  setFullScreenIntent (AlarmActivity, ook op het vergrendelscherm), het geluid herhaalt tot je reageert, en de knoppen van de
 *  server (✓ Gezien · 🚧 Quarantaine · ⛔ Blokkeer · 🔓 Vrijgeven · 🧪 test) — via /api/app/actie met de eenmalige code.
 *  Elk alarm maar één keer (SSE en de 15-minutenpeiling kunnen hetzelfde alarm brengen). */
final class Alarm {
    private Alarm() {}

    static int nid(long id) { return 1000 + (int) (id % 100000); }

    /** Knoppen die iets veranderen (quarantaine, blokkeren, vrijgeven): alleen na ontgrendelen — via het alarmscherm, dat
     *  daarvoor om je pincode/vingerafdruk vraagt. ✓ Gezien en 🧪 test mogen vanaf het vergrendelscherm. */
    static boolean gevoelig(String soort) { return "q".equals(soort) || "b".equals(soort) || "v".equals(soort); }

    /** De PendingIntent van een knop: gevoelig → het alarmscherm (dat ontgrendelen vraagt en dan uitvoert), anders de receiver. */
    static PendingIntent knop(Context c, int n, int code, String actie, long alarmId, JSONObject x, String data) {
        String soort = x.optString("soort");
        if (gevoelig(soort)) {
            Intent i = new Intent(c, AlarmActivity.class).setAction("be.jbogaert.aiverslag.DOE." + actie)
                    .putExtra("alarm", data).putExtra("doe", x.toString())
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            return PendingIntent.getActivity(c, code, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        }
        Intent i = new Intent(c, ActionReceiver.class).setAction("be.jbogaert.aiverslag." + actie)
                .putExtra("nid", n).putExtra("alarm", alarmId).putExtra("soort", soort)
                .putExtra("token", x.optString("token", "")).putExtra("titel", x.optString("titel")).putExtra("data", data);
        return PendingIntent.getBroadcast(c, code, i, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    /** Nieuw alarm (van de SSE-stroom of de peiling). Geeft true als het getoond werd. */
    static boolean toon(Context c, JSONObject a, String bron) {
        long id = a.optLong("id", -1);
        if (id < 0 || Store.alGetoond(c, id)) return false;
        Store.getoond(c, id);
        Cache.voegAlarmToe(c, a);
        Widget.ververs(c);
        long nu = System.currentTimeMillis() / 1000;
        if (a.optBoolean("herhaald") && a.optLong("ts", nu) < nu - 6 * 3600) return false;   // herhaling na een serverherstart: te oud
        if (!Poller.mayNotify(c)) return false;
        Poller.channels(c);
        c.getSystemService(NotificationManager.class).notify(nid(id), bouw(c, a, true));
        return true;
    }

    static Notification bouw(Context c, JSONObject a, boolean luid) {
        long id = a.optLong("id");
        int n = nid(id);
        String titel = a.optString("titel", "AI-verslag");
        String tekst = a.optString("tekst", "");
        Intent scherm = new Intent(c, AlarmActivity.class).putExtra("alarm", a.toString())
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_NO_USER_ACTION | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pi = PendingIntent.getActivity(c, n, scherm, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification.Builder b = new Notification.Builder(c, luid ? Poller.CH_ALARM : Poller.CH_INFO)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle((a.optBoolean("test") ? "🧪 " : "🚨 ") + titel)
                .setContentText(tekst)
                .setStyle(new Notification.BigTextStyle().bigText(tekst))
                .setColor(0xFFE5484D)
                .setCategory(Notification.CATEGORY_ALARM)
                .setContentIntent(pi)
                .setOnlyAlertOnce(!luid)
                .setAutoCancel(false)
                .setWhen(a.optLong("ts", System.currentTimeMillis() / 1000) * 1000)
                .setShowWhen(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(new Notification.Builder(c, Poller.CH_ALARM).setSmallIcon(R.drawable.ic_stat)
                        .setContentTitle(Taal.t("AI-verslag: noodmelding", "AI-verslag: emergency alert")).setContentText(Taal.t("Ontgrendel om te zien wat er is.", "Unlock to see what is going on.")).build());
        if (luid) b.setFullScreenIntent(pi, true);
        JSONArray ac = a.optJSONArray("acties");
        for (int k = 0; ac != null && k < ac.length() && k < 3; k++) {
            JSONObject x = ac.optJSONObject(k);
            if (x == null) continue;
            PendingIntent ap = knop(c, n, n * 10 + k, "ACTIE." + n + "." + k, id, x, a.toString());
            b.addAction(new Notification.Action.Builder(Icon.createWithResource(c, R.drawable.ic_stat), x.optString("titel", "?"), ap).build());
        }
        Notification nt = b.build();
        if (luid) nt.flags |= Notification.FLAG_INSISTENT;             // het alarmgeluid herhaalt tot je reageert
        return nt;
    }

    /** Het alarm stil maken maar laten staan (knoppen blijven): zelfde id, zonder volledig scherm en zonder herhaling. */
    static void stil(Context c, JSONObject a) {
        if (!Poller.mayNotify(c)) return;
        c.getSystemService(NotificationManager.class).notify(nid(a.optLong("id")), bouw(c, a, false));
    }

    /** Een knop uitvoeren (achtergrond-thread!). Geeft {ok, tekst, vervolg}. */
    static JSONObject actie(Context c, String soort, String token, long alarmId) {
        try {
            String basis = Store.basis(c);
            if (basis.length() == 0) return new JSONObject().put("ok", false).put("tekst", Taal.t("niet gekoppeld", "not paired"));
            JSONObject body = "gezien".equals(soort) ? new JSONObject().put("gezien", alarmId) : new JSONObject().put("token", token);
            Net.Res r = Net.call("POST", basis + "/api/app/actie", body.toString(), Store.token(c), Store.ca(c), false);
            if (r.fout != null) return new JSONObject().put("ok", false).put("tekst", Taal.t("server niet bereikbaar: ", "server unreachable: ") + r.fout);
            JSONObject j;
            try { j = new JSONObject(r.body); } catch (Exception e) { j = new JSONObject(); }
            if (r.code >= 400) return new JSONObject().put("ok", false).put("tekst", j.optString("detail", "HTTP " + r.code));
            return j;
        } catch (Exception e) {
            try { return new JSONObject().put("ok", false).put("tekst", String.valueOf(e.getMessage())); } catch (Exception x) { return new JSONObject(); }
        }
    }

    /** Na een knop: Gezien → melding weg; anders de uitkomst tonen, met de vervolgknop (🔓 Vrijgeven) als die er is. */
    static void naActie(Context c, int n, long alarmId, String soort, JSONObject res, JSONObject alarmData) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        boolean ok = res.optBoolean("ok", false);
        if ("gezien".equals(soort) && ok) {
            nm.cancel(n);
            return;
        }
        if (!Poller.mayNotify(c)) return;
        Poller.channels(c);
        String tekst = res.optString("tekst", ok ? "uitgevoerd" : "mislukt");
        Notification.Builder b = new Notification.Builder(c, Poller.CH_INFO)
                .setSmallIcon(R.drawable.ic_stat)
                .setContentTitle((ok ? "✓ " : "✕ ") + tekst)
                .setContentText(alarmData != null ? alarmData.optString("titel", "AI-verslag") : "AI-verslag")
                .setColor(ok ? 0xFF46A758 : 0xFFE5484D)
                .setOnlyAlertOnce(true)
                .setAutoCancel(true);
        JSONArray v = res.optJSONArray("vervolg");
        JSONArray knoppen = new JSONArray();
        try {
            for (int k = 0; v != null && k < v.length(); k++) knoppen.put(v.getJSONObject(k));
            knoppen.put(new JSONObject().put("soort", "gezien").put("titel", "✓ Gezien").put("id", alarmId));
        } catch (Exception e) { /* */ }
        for (int k = 0; k < knoppen.length() && k < 3; k++) {
            JSONObject x = knoppen.optJSONObject(k);
            PendingIntent ap = knop(c, n, n * 10 + 5 + k, "VERVOLG." + n + "." + k, alarmId, x, alarmData != null ? alarmData.toString() : "{}");
            b.addAction(new Notification.Action.Builder(Icon.createWithResource(c, R.drawable.ic_stat), x.optString("titel", "?"), ap).build());
        }
        if (Build.VERSION.SDK_INT >= 26) b.setTimeoutAfter(6 * 3600 * 1000L);
        nm.notify(n, b.build());
    }
}
