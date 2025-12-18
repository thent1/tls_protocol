package org.kobziev.tlsprotocol.crypto;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public final class AesGcmCipher {
    public byte[] encrypt(SecretKey key, byte[] nonce12, byte[] aad, byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce12);
        c.init(Cipher.ENCRYPT_MODE, key, spec);
        if (aad != null) c.updateAAD(aad);
        return c.doFinal(plaintext);
    }

    public byte[] decrypt(SecretKey key, byte[] nonce12, byte[] aad, byte[] ciphertext) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce12);
        c.init(Cipher.DECRYPT_MODE, key, spec);
        if (aad != null) c.updateAAD(aad);
        return c.doFinal(ciphertext);
    }
}
