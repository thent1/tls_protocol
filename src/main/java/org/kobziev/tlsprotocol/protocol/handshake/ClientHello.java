package org.kobziev.tlsprotocol.protocol.handshake;

import org.kobziev.tlsprotocol.protocol.MessageType;
import org.kobziev.tlsprotocol.protocol.TlsMessage;

public record ClientHello(byte[] clientRandom) implements TlsMessage {
    @Override public MessageType type() { return MessageType.CLIENT_HELLO; }
}
