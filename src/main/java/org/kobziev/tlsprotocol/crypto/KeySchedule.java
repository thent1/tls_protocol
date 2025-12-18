package org.kobziev.tlsprotocol.crypto;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;

public final class KeySchedule {
    public SessionKeys derive(byte[] clientRandom, byte[] serverRandom, byte[] premaster) throws Exception {
        byte[] salt = concat(clientRandom, serverRandom);

        byte[] prk = Hkdf.extract(salt, premaster);
        byte[] c2sKeyBytes = Hkdf.expand(prk, "c2s".getBytes(StandardCharsets.UTF_8), 32);
        byte[] s2cKeyBytes = Hkdf.expand(prk, "s2c".getBytes(StandardCharsets.UTF_8), 32);

        byte[] c2sNonceBase = Hkdf.expand(prk, "c2s-nonce".getBytes(StandardCharsets.UTF_8), 12);
        byte[] s2cNonceBase = Hkdf.expand(prk, "s2c-nonce".getBytes(StandardCharsets.UTF_8), 12);

        SecretKey c2s = new SecretKeySpec(c2sKeyBytes, "AES");
        SecretKey s2c = new SecretKeySpec(s2cKeyBytes, "AES");
        return new SessionKeys(c2s, s2c, c2sNonceBase, s2cNonceBase);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
}
