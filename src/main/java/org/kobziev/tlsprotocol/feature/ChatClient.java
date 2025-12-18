package org.kobziev.tlsprotocol.feature;

import org.kobziev.tlsprotocol.session.SecureChannel;
import org.kobziev.tlsprotocol.util.Logger;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

public class ChatClient {
    private final SecureChannel channel;

    public ChatClient(SecureChannel channel) {
        this.channel = channel;
    }

    public void run() throws Exception {
        Logger.info("ChatClient: type messages and press Enter. Type /quit to exit.");
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));

        Thread reader = new Thread(() -> {
            try {
                while (true) {
                    SecureChannel.Packet p = channel.receive();
                    if (p.type() == SecureChannel.PacketType.CHAT) {
                        System.out.println(new String(p.data(), StandardCharsets.UTF_8));
                    }
                }
            } catch (Exception e) {
                Logger.error("Receiver stopped: " + e.getMessage());
            }
        });
        reader.setDaemon(true);
        reader.start();

        while (true) {
            String line = br.readLine();
            if (line == null || "/quit".equalsIgnoreCase(line.trim())) return;
            channel.send(SecureChannel.PacketType.CHAT, line.getBytes(StandardCharsets.UTF_8));
        }
    }
}
