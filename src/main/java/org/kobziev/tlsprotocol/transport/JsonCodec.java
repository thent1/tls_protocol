package org.kobziev.tlsprotocol.transport;

import org.kobziev.tlsprotocol.protocol.MessageType;
import org.kobziev.tlsprotocol.protocol.TlsMessage;
import org.kobziev.tlsprotocol.protocol.appdata.SecureData;
import org.kobziev.tlsprotocol.protocol.handshake.ClientHello;
import org.kobziev.tlsprotocol.protocol.handshake.ClientKeyExchange;
import org.kobziev.tlsprotocol.protocol.handshake.ServerHello;

import java.io.*;

public final class JsonCodec {
    private JsonCodec() {}

    public static byte[] encode(TlsMessage msg) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);

        dos.writeByte(msg.type().id());

        switch (msg.type()) {
            case CLIENT_HELLO -> {
                ClientHello m = (ClientHello) msg;
                writeBytes(dos, m.clientRandom());
            }
            case SERVER_HELLO -> {
                ServerHello m = (ServerHello) msg;
                writeBytes(dos, m.serverRandom());
                writeBytes(dos, m.serverPublicKeyEncoded());
            }
            case CLIENT_KEY_EXCHANGE -> {
                ClientKeyExchange m = (ClientKeyExchange) msg;
                writeBytes(dos, m.encryptedPremaster());
            }
            case SECURE_DATA -> {
                SecureData m = (SecureData) msg;
                dos.writeByte(m.direction());   // 0=C2S, 1=S2C
                dos.writeLong(m.seq());
                writeBytes(dos, m.nonce());
                writeBytes(dos, m.ciphertext());
            }
            default -> throw new IOException("Unsupported message type: " + msg.type());
        }

        dos.flush();
        return baos.toByteArray();
    }

    public static TlsMessage decode(byte[] bytes) throws IOException {
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(bytes));
        int typeId = dis.readUnsignedByte();
        MessageType type = MessageType.fromId(typeId);

        return switch (type) {
            case CLIENT_HELLO -> new ClientHello(readBytes(dis));
            case SERVER_HELLO -> new ServerHello(readBytes(dis), readBytes(dis));
            case CLIENT_KEY_EXCHANGE -> new ClientKeyExchange(readBytes(dis));
            case SECURE_DATA -> {
                byte dir = dis.readByte();
                long seq = dis.readLong();
                byte[] nonce = readBytes(dis);
                byte[] ct = readBytes(dis);
                yield new SecureData(dir, seq, nonce, ct);
            }
            default -> throw new IOException("Unsupported message type: " + type);
        };
    }

    private static void writeBytes(DataOutputStream dos, byte[] b) throws IOException {
        dos.writeInt(b.length);
        dos.write(b);
    }

    private static byte[] readBytes(DataInputStream dis) throws IOException {
        int len = dis.readInt();
        if (len < 0 || len > 50_000_000) throw new IOException("Invalid bytes length: " + len);
        return dis.readNBytes(len);
    }
}
