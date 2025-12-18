package org.kobziev.tlsprotocol.transport;

import org.kobziev.tlsprotocol.protocol.TlsMessage;

import java.io.*;
import java.net.Socket;

public class Connection implements AutoCloseable {
    private final Socket socket;
    private final InputStream in;
    private final OutputStream out;

    public Connection(Socket socket) throws IOException {
        this.socket = socket;
        this.in = new BufferedInputStream(socket.getInputStream());
        this.out = new BufferedOutputStream(socket.getOutputStream());
    }

    public void send(TlsMessage msg) throws IOException {
        byte[] payload = JsonCodec.encode(msg);
        Framer.writeFrame(out, payload);
    }

    public TlsMessage receive() throws IOException {
        byte[] payload = Framer.readFrame(in);
        return JsonCodec.decode(payload);
    }

    public String remote() {
        return socket.getRemoteSocketAddress().toString();
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}
