package org.kobziev.tlsprotocol.crypto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

public final class RsaKeyPairService {
    public KeyPair generate() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
