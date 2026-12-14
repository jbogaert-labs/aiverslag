package be.jbogaert.aiverslag;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import org.json.JSONObject;

/** Een knop in een noodmelding (niet geëxporteerd: alleen onze eigen PendingIntents). Het netwerkverkeer gebeurt in een eigen
 *  thread (goAsync: Android wacht tot finish()). */
public class ActionReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, final Intent intent) {
        final Context c = context.getApplicationContext();
        final PendingResult pr = goAsync();
        new Thread(new Runnable() {
            public void run() {
                try {
                    int n = intent.getIntExtra("nid", 0);
                    long alarm = intent.getLongExtra("alarm", -1);
                    String soort = intent.getStringExtra("soort");
                    if (Alarm.gevoelig(soort)) return;           // gaat via het alarmscherm (ontgrendelen); zie Alarm.knop
                    JSONObject data;
                    try { data = new JSONObject(intent.getStringExtra("data")); } catch (Exception e) { data = new JSONObject(); }
                    JSONObject res = Alarm.actie(c, soort, intent.getStringExtra("token"), alarm);
                    Alarm.naActie(c, n, alarm, soort, res, data);
                } finally {
                    pr.finish();
                }
            }
        }, "aiverslag-actie").start();
    }
}
