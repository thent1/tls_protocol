package org.kobziev.tlsprotocol.crypto;

import javax.crypto.Cipher;
import java.security.PrivateKey;
import java.security.PublicKey;

public final class RsaCipher {
    private static final String TRANSFORM = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";

    public byte[] encrypt(byte[] data, PublicKey pk) throws Exception {
        Cipher c = Cipher.getInstance(TRANSFORM);
        c.init(Cipher.ENCRYPT_MODE, pk);
        return c.doFinal(data);
    }

    public byte[] decrypt(byte[] data, PrivateKey sk) throws Exception {
        Cipher c = Cipher.getInstance(TRANSFORM);
        c.init(Cipher.DECRYPT_MODE, sk);
        return c.doFinal(data);
    }
}
