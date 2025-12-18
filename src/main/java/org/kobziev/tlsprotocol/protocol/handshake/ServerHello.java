package org.kobziev.tlsprotocol.protocol.handshake;

import org.kobziev.tlsprotocol.protocol.MessageType;
import org.kobziev.tlsprotocol.protocol.TlsMessage;

public record ServerHello(byte[] serverRandom, byte[] serverPublicKeyEncoded) implements TlsMessage {
    @Override public MessageType type() { return MessageType.SERVER_HELLO; }
}
