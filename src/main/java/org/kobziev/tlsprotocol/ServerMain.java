package org.kobziev.tlsprotocol;

import org.kobziev.tlsprotocol.feature.ChatServer;
import org.kobziev.tlsprotocol.handshake.ServerHandshake;
import org.kobziev.tlsprotocol.session.SecureChannel;
import org.kobziev.tlsprotocol.transport.Connection;
import org.kobziev.tlsprotocol.transport.TcpServer;
import org.kobziev.tlsprotocol.util.Logger;

public class ServerMain {
    public static void main(String[] args) throws Exception {
        int port = args.length >= 1 ? Integer.parseInt(args[0]) : 8443;

        Logger.info("TLS-IM Server starting on port " + port + " ...");
        try (TcpServer server = new TcpServer(port)) {
            try (Connection conn = server.accept()) {
                Logger.info("Client connected: " + conn.remote());
                SecureChannel channel = new ServerHandshake().accept(conn);
                Logger.info("Handshake complete. Secure channel established.");

                new ChatServer(channel).run();
            }
        }
    }
}
