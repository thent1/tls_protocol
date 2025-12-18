package org.kobziev.tlsprotocol.util;

import java.time.LocalTime;

public final class Logger {
    private Logger() {}

    public static void info(String s) {
        System.out.println("[" + LocalTime.now() + "][INFO] " + s);
    }

    public static void error(String s) {
        System.err.println("[" + LocalTime.now() + "][ERROR] " + s);
    }
}
