package org.kobziev.tlsprotocol.protocol.appdata;

import org.kobziev.tlsprotocol.protocol.MessageType;
import org.kobziev.tlsprotocol.protocol.TlsMessage;

public record SecureData(byte direction, long seq, byte[] nonce, byte[] ciphertext) implements TlsMessage {
    @Override public MessageType type() { return MessageType.SECURE_DATA; }
}
