package org.kobziev.tlsprotocol.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;

public final class Hkdf {
    private static final String HMAC = "HmacSHA256";

    public static byte[] extract(byte[] salt, byte[] ikm) throws Exception {
        Mac mac = Mac.getInstance(HMAC);
        mac.init(new SecretKeySpec(salt, HMAC));
        return mac.doFinal(ikm);
    }

    public static byte[] expand(byte[] prk, byte[] info, int len) throws Exception {
        Mac mac = Mac.getInstance(HMAC);
        mac.init(new SecretKeySpec(prk, HMAC));

        int hashLen = mac.getMacLength();
        int n = (int) Math.ceil((double) len / hashLen);
        if (n > 255) throw new IllegalArgumentException("HKDF expand too long");

        byte[] t = new byte[0];
        byte[] okm = new byte[0];

        for (int i = 1; i <= n; i++) {
            mac.reset();
            mac.update(t);
            mac.update(info);
            mac.update((byte) i);
            t = mac.doFinal();
            okm = concat(okm, t);
        }

        return Arrays.copyOf(okm, len);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
}
