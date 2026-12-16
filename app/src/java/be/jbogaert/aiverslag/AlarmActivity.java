package be.jbogaert.aiverslag;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/** Het alarmscherm (volledig scherm, ook op het vergrendelscherm, scherm gaat aan): wat er is, wanneer, en de knoppen
 *  (✓ Gezien · 🚧 Quarantaine · 🔓 Vrijgeven …). "Stil" stopt het geluid maar laat de melding met haar knoppen staan. */
public class AlarmActivity extends Activity {
    private JSONObject a;
    private LinearLayout knoppen;
    private TextView status;
    private boolean hersteld;                                    // na een rotatie/herstart van de activiteit: een knop niet opnieuw uitvoeren

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        hersteld = b != null;
        if (Build.VERSION.SDK_INT >= 27) {
            setShowWhenLocked(true);
            setTurnScreenOn(true);
        } else {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED | WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON);
        }
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        toon(getIntent());
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        setIntent(i);
        toon(i);
    }

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    private TextView tekst(String s, int sp, int kleur, boolean vet) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(kleur);
        if (vet) t.setTypeface(t.getTypeface(), android.graphics.Typeface.BOLD);
        t.setPadding(0, dp(6), 0, dp(6));
        return t;
    }

    private Button knop(String titel, int kleur, View.OnClickListener l) {
        Button k = new Button(this);
        k.setText(titel);
        k.setAllCaps(false);
        k.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        k.setTextColor(Color.WHITE);
        GradientDrawable g = new GradientDrawable();
        g.setColor(kleur);
        g.setCornerRadius(dp(12));
        k.setBackground(g);
        k.setMinHeight(dp(56));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(8), 0, 0);
        k.setLayoutParams(lp);
        k.setOnClickListener(l);
        return k;
    }

    private void toon(Intent i) {
        try { a = new JSONObject(i.getStringExtra("alarm")); } catch (Exception e) { a = new JSONObject(); }
        ScrollView sv = new ScrollView(this);
        sv.setBackgroundColor(0xFF1A0D0F);
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(22), dp(48), dp(22), dp(28));
        sv.addView(l);
        TextView ico = tekst(a.optBoolean("test") ? "🧪" : "🚨", 54, Color.WHITE, false);
        ico.setGravity(Gravity.CENTER_HORIZONTAL);
        l.addView(ico);
        TextView kop = tekst(a.optString("titel", Taal.t("AI-verslag: noodmelding", "AI-verslag: emergency alert")), 23, Color.WHITE, true);
        kop.setGravity(Gravity.CENTER_HORIZONTAL);
        l.addView(kop);
        long ts = a.optLong("ts", System.currentTimeMillis() / 1000);
        TextView wanneer = tekst(new SimpleDateFormat("EEEE d MMMM · HH:mm", new Locale("nl", "BE")).format(new Date(ts * 1000)), 14, 0xFFE8A0A6, false);
        wanneer.setGravity(Gravity.CENTER_HORIZONTAL);
        l.addView(wanneer);
        l.addView(tekst(a.optString("tekst", ""), 17, 0xFFF2F2F2, false));
        knoppen = new LinearLayout(this);
        knoppen.setOrientation(LinearLayout.VERTICAL);
        l.addView(knoppen);
        status = tekst("", 14, 0xFFBBBBBB, false);
        l.addView(status);
        final JSONArray ac = a.optJSONArray("acties");
        for (int k = 0; ac != null && k < ac.length() && k < 4; k++) {
            final JSONObject x = ac.optJSONObject(k);
            if (x == null) continue;
            String s = x.optString("soort");
            int kleur = "gezien".equals(s) ? 0xFF2F7D4F : "q".equals(s) || "b".equals(s) ? 0xFFB3363F : 0xFF3A4452;
            knoppen.addView(knop(x.optString("titel", "?"), kleur, new View.OnClickListener() {
                public void onClick(View v) { druk(x); }
            }));
        }
        knoppen.addView(knop(Taal.t("🔕 Stil (melding blijft staan)", "🔕 Silence (notification stays)"), 0xFF2A2F36, new View.OnClickListener() {
            public void onClick(View v) { Alarm.stil(getApplicationContext(), a); finish(); }
        }));
        knoppen.addView(knop(Taal.t("Open het verslag", "Open the report"), 0xFF2A2F36, new View.OnClickListener() {
            public void onClick(View v) {
                Alarm.stil(getApplicationContext(), a);
                startActivity(new Intent(AlarmActivity.this, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                finish();
            }
        }));
        setContentView(sv);
        String doe = i.getStringExtra("doe");                   // een knop uit de melding (quarantaine …): meteen, na ontgrendelen
        if (doe != null) {
            i.removeExtra("doe");
            if (!hersteld) {
                try {
                    final JSONObject x = new JSONObject(doe);
                    sv.post(new Runnable() { public void run() { druk(x); } });     // na het tonen: ontgrendelen vragen kan dan
                } catch (Exception e) { /* */ }
            }
        }
    }

    /** Quarantaine, blokkeren en vrijgeven alleen na ontgrendelen: het alarmscherm staat boven het vergrendelscherm, maar wie je
     *  telefoon even vastheeft mag geen quarantaine opheffen of een toestel blokkeren. */
    private void druk(final JSONObject x) {
        KeyguardManager km = getSystemService(KeyguardManager.class);
        if (Alarm.gevoelig(x.optString("soort")) && km != null && km.isKeyguardLocked()) {
            status.setText(Taal.t("ontgrendel je telefoon om dit uit te voeren…", "unlock your phone to do this…"));
            km.requestDismissKeyguard(this, new KeyguardManager.KeyguardDismissCallback() {
                @Override
                public void onDismissSucceeded() { voerUit(x); }

                @Override
                public void onDismissCancelled() { status.setText(Taal.t("niet uitgevoerd: de telefoon bleef vergrendeld", "not done: the phone stayed locked")); }

                @Override
                public void onDismissError() { status.setText(Taal.t("niet uitgevoerd: ontgrendelen lukte niet", "not done: unlocking failed")); }
            });
            return;
        }
        voerUit(x);
    }

    private void voerUit(final JSONObject x) {
        for (int k = 0; k < knoppen.getChildCount(); k++) knoppen.getChildAt(k).setEnabled(false);
        status.setText(Taal.t("bezig…", "working…"));
        final String soort = x.optString("soort");
        new Thread(new Runnable() {
            public void run() {
                final JSONObject r = Alarm.actie(getApplicationContext(), soort, x.optString("token", ""), a.optLong("id"));
                Alarm.naActie(getApplicationContext(), Alarm.nid(a.optLong("id")), a.optLong("id"), soort, r, a);
                runOnUiThread(new Runnable() {
                    public void run() {
                        boolean ok = r.optBoolean("ok", false);
                        status.setText((ok ? "✓ " : "✕ ") + r.optString("tekst", ok ? "uitgevoerd" : "mislukt"));
                        status.setTextColor(ok ? 0xFF8FD6A4 : 0xFFE58B8B);
                        if (ok && "gezien".equals(soort)) { finish(); return; }
                        knoppen.removeAllViews();
                        JSONArray v = r.optJSONArray("vervolg");
                        for (int k = 0; v != null && k < v.length(); k++) {
                            final JSONObject y = v.optJSONObject(k);
                            if (y != null) knoppen.addView(knop(y.optString("titel", "?"), 0xFF3A4452, new View.OnClickListener() {
                                public void onClick(View w) { druk(y); }
                            }));
                        }
                        knoppen.addView(knop("Sluiten", 0xFF2A2F36, new View.OnClickListener() {
                            public void onClick(View w) { finish(); }
                        }));
                    }
                });
            }
        }, "aiverslag-alarmknop").start();
    }
}
