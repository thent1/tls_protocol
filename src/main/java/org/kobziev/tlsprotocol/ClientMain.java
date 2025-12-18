package org.kobziev.tlsprotocol;

import org.kobziev.tlsprotocol.feature.ChatClient;
import org.kobziev.tlsprotocol.handshake.ClientHandshake;
import org.kobziev.tlsprotocol.session.SecureChannel;
import org.kobziev.tlsprotocol.transport.Connection;
import org.kobziev.tlsprotocol.transport.TcpClient;
import org.kobziev.tlsprotocol.util.Logger;

public class ClientMain {
    public static void main(String[] args) throws Exception {
        String host = args.length >= 1 ? args[0] : "127.0.0.1";
        int port = args.length >= 2 ? Integer.parseInt(args[1]) : 8443;

        Logger.info("TLS-IM Client connecting to " + host + ":" + port + " ...");
        try (Connection conn = TcpClient.connect(host, port)) {
            SecureChannel channel = new ClientHandshake().run(conn);
            Logger.info("Handshake complete. Secure channel established.");

            new ChatClient(channel).run();
        }
    }
}
