package org.kobziev.tlsprotocol.feature;

import org.kobziev.tlsprotocol.session.SecureChannel;
import org.kobziev.tlsprotocol.util.Logger;

import java.nio.charset.StandardCharsets;

public class ChatServer {
    private final SecureChannel channel;

    public ChatServer(SecureChannel channel) {
        this.channel = channel;
    }

    public void run() throws Exception {
        Logger.info("ChatServer: waiting for messages (Ctrl+C to stop)...");
        while (true) {
            SecureChannel.Packet p = channel.receive();
            if (p.type() == SecureChannel.PacketType.CHAT) {
                String msg = new String(p.data(), StandardCharsets.UTF_8);
                Logger.info("Client says: " + msg);

                String reply = "Server echo: " + msg;
                channel.send(SecureChannel.PacketType.CHAT, reply.getBytes(StandardCharsets.UTF_8));
            }
        }
    }
}
