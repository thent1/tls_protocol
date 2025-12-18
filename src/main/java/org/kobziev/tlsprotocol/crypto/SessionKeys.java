package org.kobziev.tlsprotocol.crypto;

import javax.crypto.SecretKey;

public record SessionKeys(
        SecretKey c2sKey,
        SecretKey s2cKey,
        byte[] c2sNonceBase,
        byte[] s2cNonceBase
) {}
