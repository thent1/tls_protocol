package org.kobziev.tlsprotocol.transport;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;

public class TcpServer implements AutoCloseable {
    private final ServerSocket serverSocket;

    public TcpServer(int port) throws IOException {
        this.serverSocket = new ServerSocket(port);
    }

    public Connection accept() throws IOException {
        Socket socket = serverSocket.accept();
        socket.setTcpNoDelay(true);
        return new Connection(socket);
    }

    @Override
    public void close() throws IOException {
        serverSocket.close();
    }
}
