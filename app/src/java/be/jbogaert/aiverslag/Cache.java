package be.jbogaert.aiverslag;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;

/** De laatste stand van het verslag op de telefoon (offline-weergave en widget): /api/app/start (niveau, score, open 'hoog',
 *  laatste alarmen) met het tijdstip waarop ze binnenkwam. Alleen in de privémap van de app. */
final class Cache {
    private Cache() {}

    private static File f(Context c) { return new File(c.getFilesDir(), "start.json"); }

    static synchronized void zetStart(Context c, JSONObject j) {
        try {
            j.put("_bewaard", System.currentTimeMillis() / 1000);
            File tmp = new File(c.getFilesDir(), "start.json.tmp");
            FileOutputStream o = new FileOutputStream(tmp);
            o.write(j.toString().getBytes("UTF-8"));
            o.getFD().sync();
            o.close();
            if (!tmp.renameTo(f(c))) tmp.delete();
        } catch (Exception e) { /* volgende keer */ }
    }

    /** Het niveau uit de SSE-stroom bijwerken in de bewaarde stand (zonder de alarmenlijst te verliezen). */
    static synchronized void zetNiveau(Context c, JSONObject n) {
        JSONObject j = start(c);
        if (j == null) j = new JSONObject();
        try {
            for (String k : new String[]{"niveau", "score", "redenen", "incidenten", "open_hoog", "ts"}) if (n.has(k)) j.put(k, n.get(k));
            j.put("nu", System.currentTimeMillis() / 1000);
        } catch (Exception e) { return; }
        zetStart(c, j);
    }

    /** Een alarm dat binnenkwam (SSE of peiling) vooraan in de bewaarde lijst. */
    static synchronized void voegAlarmToe(Context c, JSONObject a) {
        JSONObject j = start(c);
        if (j == null) j = new JSONObject();
        try {
            JSONArray oud = j.optJSONArray("meldingen");
            JSONArray nieuw = new JSONArray();
            nieuw.put(new JSONObject().put("id", a.optLong("id")).put("ts", a.optLong("ts")).put("titel", a.optString("titel"))
                    .put("tekst", a.optString("tekst")).put("gezien", false));
            for (int i = 0; oud != null && i < oud.length() && nieuw.length() < 10; i++) {
                JSONObject x = oud.getJSONObject(i);
                if (x.optLong("id") != a.optLong("id")) nieuw.put(x);
            }
            j.put("meldingen", nieuw);
        } catch (Exception e) { return; }
        zetStart(c, j);
    }

    static synchronized JSONObject start(Context c) {
        try {
            File x = f(c);
            if (!x.exists() || x.length() > 512 * 1024) return null;
            FileInputStream in = new FileInputStream(x);
            byte[] b = new byte[(int) x.length()];
            int n = 0;
            while (n < b.length) {
                int r = in.read(b, n, b.length - n);
                if (r < 0) break;
                n += r;
            }
            in.close();
            return new JSONObject(new String(b, 0, n, "UTF-8"));
        } catch (Exception e) {
            return null;
        }
    }

    static synchronized void wis(Context c) {
        f(c).delete();
    }
}
