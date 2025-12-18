package org.kobziev.tlsprotocol.protocol.handshake;

import org.kobziev.tlsprotocol.protocol.MessageType;
import org.kobziev.tlsprotocol.protocol.TlsMessage;

public record ClientKeyExchange(byte[] encryptedPremaster) implements TlsMessage {
    @Override public MessageType type() { return MessageType.CLIENT_KEY_EXCHANGE; }
}
