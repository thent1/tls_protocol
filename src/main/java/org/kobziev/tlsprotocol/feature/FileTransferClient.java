package org.kobziev.tlsprotocol.feature;

import org.kobziev.tlsprotocol.session.SecureChannel;

import java.io.File;
import java.io.FileInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

public class FileTransferClient {
    private final SecureChannel channel;

    public FileTransferClient(SecureChannel channel) {
        this.channel = channel;
    }

    public void sendFile(String path) throws Exception {
        File f = new File(path);
        String name = f.getName();

        // FILE_META = [nameLen(int)][nameUtf8][size(long)]
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        byte[] meta = ByteBuffer.allocate(4 + nameBytes.length + 8)
                .putInt(nameBytes.length).put(nameBytes).putLong(f.length())
                .array();

        channel.send(SecureChannel.PacketType.FILE_META, meta);

        try (FileInputStream fis = new FileInputStream(f)) {
            byte[] buf = new byte[32 * 1024];
            int r;
            while ((r = fis.read(buf)) != -1) {
                byte[] chunk = new byte[r];
                System.arraycopy(buf, 0, chunk, 0, r);
                channel.send(SecureChannel.PacketType.FILE_CHUNK, chunk);
            }
        }

        channel.send(SecureChannel.PacketType.FILE_END, new byte[0]);
    }
}
