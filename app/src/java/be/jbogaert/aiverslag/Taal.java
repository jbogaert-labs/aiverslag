package be.jbogaert.aiverslag;

import java.util.Locale;

/** Tweetalige teksten (EN standaard, NL als de telefoon Nederlands spreekt) — bevinding A6, 14/12/2026. */
final class Taal {
    private Taal() {}

    static boolean nl() { return "nl".equals(Locale.getDefault().getLanguage()); }

    static String t(String nl, String en) { return nl() ? nl : en; }
}
