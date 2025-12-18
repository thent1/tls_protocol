package org.kobziev.tlsprotocol.handshake;

public enum HandshakeState {
    START,
    HELLO_EXCHANGED,
    PREMASTER_EXCHANGED,
    KEYS_DERIVED,
    READY_EXCHANGED,
    ESTABLISHED
}
