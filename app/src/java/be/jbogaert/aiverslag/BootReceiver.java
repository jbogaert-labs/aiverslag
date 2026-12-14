package be.jbogaert.aiverslag;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Na een herstart van de gsm (of een update van de app): de peiling opnieuw plannen en "Meteen melden" weer starten. Een
 *  voorgronddienst van het type specialUse mag op Android 15 nog vanuit BOOT_COMPLETED starten (dataSync niet meer). */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String a = intent == null ? null : intent.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(a) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)
                && !"android.intent.action.QUICKBOOT_POWERON".equals(a)) return;
        Context c = context.getApplicationContext();
        if (!Store.paired(c)) return;
        Poller.channels(c);
        Poller.schedule(c);
        if (Store.meteen(c)) {
            try { AlarmService.start(c); } catch (Exception e) { /* niet toegestaan (batterijbeperking): de 15-minutenpeiling blijft */ }
        }
        Widget.ververs(c);
    }
}
