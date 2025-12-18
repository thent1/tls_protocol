package org.kobziev.tlsprotocol.util;

import java.security.SecureRandom;

public final class RandomBytes {
    private static final SecureRandom RND = new SecureRandom();
    private RandomBytes() {}

    public static byte[] ofLen(int n) {
        byte[] b = new byte[n];
        RND.nextBytes(b);
        return b;
    }
}
