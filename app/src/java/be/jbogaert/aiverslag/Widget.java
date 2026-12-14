package be.jbogaert.aiverslag;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.widget.RemoteViews;

import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Widget op het startscherm: dreigingsniveau, score en open 'hoog' uit /api/app/start (bewaard in Cache; bijgewerkt door de
 *  peiling, door de SSE-stroom (niveau) en bij elk alarm). Tik = de app openen. */
public class Widget extends AppWidgetProvider {
    @Override
    public void onUpdate(Context c, AppWidgetManager m, int[] ids) {
        teken(c, m, ids);
    }

    static void ververs(Context c) {
        try {
            AppWidgetManager m = AppWidgetManager.getInstance(c);
            if (m == null) return;
            int[] ids = m.getAppWidgetIds(new ComponentName(c, Widget.class));
            if (ids != null && ids.length > 0) teken(c, m, ids);
        } catch (Exception e) { /* geen widgets */ }
    }

    /** Dreigingsniveau van het verslag: kritiek · verhoogd · waakzaam · normaal. */
    static String niveauTekst(String n) {
        if ("kritiek".equals(n)) return Taal.t("🔴 kritiek", "🔴 critical");
        if ("verhoogd".equals(n)) return Taal.t("🟠 verhoogd", "🟠 elevated");
        if ("waakzaam".equals(n)) return Taal.t("🟡 waakzaam", "🟡 watchful");
        if ("normaal".equals(n)) return Taal.t("🟢 normaal", "🟢 normal");
        return n == null || n.length() == 0 || "null".equals(n) ? Taal.t("⚪ onbekend", "⚪ unknown") : "⚪ " + n;
    }

    static void teken(Context c, AppWidgetManager m, int[] ids) {
        JSONObject j = Cache.start(c);
        RemoteViews v = new RemoteViews(c.getPackageName(), R.layout.widget);
        if (j == null) {
            v.setTextViewText(R.id.w_niveau, "🛡️ AI-verslag");
            v.setTextViewText(R.id.w_score, Store.paired(c) ? Taal.t("nog geen gegevens", "no data yet") : Taal.t("niet gekoppeld", "not paired"));
            v.setTextViewText(R.id.w_hoog, "");
            v.setTextViewText(R.id.w_tijd, "");
        } else {
            v.setTextViewText(R.id.w_niveau, niveauTekst(j.optString("niveau", null)));
            Object sc = j.opt("score");
            v.setTextViewText(R.id.w_score, sc == null || JSONObject.NULL.equals(sc) ? "score —" : "score " + Math.round(j.optDouble("score", 0)));
            v.setTextViewText(R.id.w_hoog, Taal.t("open hoog: ", "open high: ") + j.optInt("open_hoog", 0));
            long t = j.optLong("_bewaard", 0);
            boolean oud = t > 0 && System.currentTimeMillis() / 1000 - t > 3600;
            v.setTextViewText(R.id.w_tijd, t > 0 ? (oud ? "⚠ " : "") + Taal.t("bijgewerkt ", "updated ") + new SimpleDateFormat("dd/MM HH:mm", Locale.ROOT).format(new Date(t * 1000)) : "");
        }
        PendingIntent pi = PendingIntent.getActivity(c, 3, new Intent(c, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        v.setOnClickPendingIntent(R.id.w_root, pi);
        m.updateAppWidget(ids, v);
    }
}
