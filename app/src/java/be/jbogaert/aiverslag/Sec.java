package be.jbogaert.aiverslag;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.Charset;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Het app-token versleuteld bewaren: AES-256-GCM met een sleutel in de Android Keystore (verlaat de hardware/TEE nooit).
 *  Formaat in de voorkeuren: "v1:" + base64(iv[12] + ciphertext). Zonder Keystore (zeer oude of kapotte toestellen) → null. */
final class Sec {
    private Sec() {}

    private static final String ALIAS = "aiverslag-token";
    private static final String KS = "AndroidKeyStore";
    private static final Charset UTF8 = Charset.forName("UTF-8");

    private static SecretKey sleutel() throws Exception {
        KeyStore ks = KeyStore.getInstance(KS);
        ks.load(null);
        KeyStore.Entry e = ks.getEntry(ALIAS, null);
        if (e instanceof KeyStore.SecretKeyEntry) return ((KeyStore.SecretKeyEntry) e).getSecretKey();
        KeyGenerator g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KS);
        g.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build());
        return g.generateKey();
    }

    static String versleutel(String tekst) {
        if (tekst == null || tekst.length() == 0) return "";
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, sleutel());
            byte[] iv = c.getIV();
            byte[] ct = c.doFinal(tekst.getBytes(UTF8));
            byte[] uit = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, uit, 0, iv.length);
            System.arraycopy(ct, 0, uit, iv.length, ct.length);
            return "v1:" + Base64.encodeToString(uit, Base64.NO_WRAP);
        } catch (Exception e) {
            return null;
        }
    }

    static String ontsleutel(String s) {
        if (s == null || !s.startsWith("v1:")) return null;
        try {
            byte[] b = Base64.decode(s.substring(3), Base64.NO_WRAP);
            if (b.length < 13) return null;
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, sleutel(), new GCMParameterSpec(128, b, 0, 12));
            return new String(c.doFinal(b, 12, b.length - 12), UTF8);
        } catch (Exception e) {
            return null;
        }
    }

    static void wis() {
        try {
            KeyStore ks = KeyStore.getInstance(KS);
            ks.load(null);
            if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS);
        } catch (Exception e) { /* niets te wissen */ }
    }
}
