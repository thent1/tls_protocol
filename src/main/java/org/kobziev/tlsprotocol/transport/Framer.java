package org.kobziev.tlsprotocol.transport;

import java.io.*;
import java.nio.ByteBuffer;

public final class Framer {
    private Framer() {}

    public static void writeFrame(OutputStream out, byte[] payload) throws IOException {
        byte[] len = ByteBuffer.allocate(4).putInt(payload.length).array();
        out.write(len);
        out.write(payload);
        out.flush();
    }

    public static byte[] readFrame(InputStream in) throws IOException {
        byte[] lenBytes = in.readNBytes(4);
        if (lenBytes.length < 4) throw new EOFException("Stream closed (length header).");

        int len = ByteBuffer.wrap(lenBytes).getInt();
        if (len < 0 || len > 50_000_000) throw new IOException("Invalid frame length: " + len);

        byte[] payload = in.readNBytes(len);
        if (payload.length < len) throw new EOFException("Stream closed (payload).");
        return payload;
    }
}
