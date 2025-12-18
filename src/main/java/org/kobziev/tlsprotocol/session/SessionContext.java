package org.kobziev.tlsprotocol.session;

import org.kobziev.tlsprotocol.crypto.SessionKeys;

public record SessionContext(
        byte[] clientRandom,
        byte[] serverRandom,
        byte[] premaster,
        SessionKeys keys
) {}
