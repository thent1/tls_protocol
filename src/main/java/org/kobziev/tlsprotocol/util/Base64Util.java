package org.kobziev.tlsprotocol.util;

import java.util.Base64;

public final class Base64Util {
    private Base64Util() {}

    public static String enc(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    public static byte[] dec(String s) {
        return Base64.getDecoder().decode(s);
    }
}
