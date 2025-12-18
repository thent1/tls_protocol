package org.kobziev.tlsprotocol.util;

public final class HexUtil {
    private HexUtil() {}

    public static String hex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
