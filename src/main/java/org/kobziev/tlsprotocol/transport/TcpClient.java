package org.kobziev.tlsprotocol.transport;

import java.io.IOException;
import java.net.Socket;

public final class TcpClient {
    private TcpClient() {}

    public static Connection connect(String host, int port) throws IOException {
        Socket socket = new Socket(host, port);
        socket.setTcpNoDelay(true);
        return new Connection(socket);
    }
}
