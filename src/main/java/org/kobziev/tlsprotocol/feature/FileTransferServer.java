package org.kobziev.tlsprotocol.feature;

import org.kobziev.tlsprotocol.session.SecureChannel;
import org.kobziev.tlsprotocol.util.Logger;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

public class FileTransferServer {
    private final SecureChannel channel;

    public FileTransferServer(SecureChannel channel) {
        this.channel = channel;
    }

    public void receiveToDir(String dirPath) throws Exception {
        File dir = new File(dirPath);
        if (!dir.exists() && !dir.mkdirs()) throw new IllegalStateException("Cannot create dir: " + dirPath);

        String filename = null;
        long size = -1;
        FileOutputStream fos = null;

        while (true) {
            SecureChannel.Packet p = channel.receive();

            switch (p.type()) {
                case FILE_META -> {
                    ByteBuffer bb = ByteBuffer.wrap(p.data());
                    int nameLen = bb.getInt();
                    byte[] nameBytes = new byte[nameLen];
                    bb.get(nameBytes);
                    filename = new String(nameBytes, StandardCharsets.UTF_8);
                    size = bb.getLong();
                    File out = new File(dir, filename);
                    fos = new FileOutputStream(out);
                    Logger.info("Receiving file: " + filename + " (" + size + " bytes)");
                }
                case FILE_CHUNK -> {
                    if (fos == null) throw new IllegalStateException("No FILE_META yet");
                    fos.write(p.data());
                }
                case FILE_END -> {
                    if (fos != null) fos.close();
                    Logger.info("File received: " + filename);
                    return;
                }
                default -> {
                    // ignore
                }
            }
        }
    }
}
