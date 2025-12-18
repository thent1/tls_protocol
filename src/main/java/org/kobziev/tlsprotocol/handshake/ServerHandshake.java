package org.kobziev.tlsprotocol.handshake;

import org.kobziev.tlsprotocol.crypto.KeySchedule;
import org.kobziev.tlsprotocol.crypto.RsaCipher;
import org.kobziev.tlsprotocol.crypto.RsaKeyPairService;
import org.kobziev.tlsprotocol.protocol.handshake.ClientHello;
import org.kobziev.tlsprotocol.protocol.handshake.ClientKeyExchange;
import org.kobziev.tlsprotocol.protocol.handshake.ServerHello;
import org.kobziev.tlsprotocol.session.SecureChannel;
import org.kobziev.tlsprotocol.transport.Connection;
import org.kobziev.tlsprotocol.util.Logger;
import org.kobziev.tlsprotocol.util.RandomBytes;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

public class ServerHandshake {

    public SecureChannel accept(Connection conn) throws Exception {
        HandshakeState state = HandshakeState.START;

        var msg = conn.receive();
        if (!(msg instanceof ClientHello ch)) {
            throw new IllegalStateException("Expected ClientHello");
        }
        byte[] clientRandom = ch.clientRandom();

        byte[] serverRandom = RandomBytes.ofLen(32);
        KeyPair kp = new RsaKeyPairService().generate();

        conn.send(new ServerHello(serverRandom, kp.getPublic().getEncoded()));
        state = HandshakeState.HELLO_EXCHANGED;

        var msg2 = conn.receive();
        if (!(msg2 instanceof ClientKeyExchange ckx)) {
            throw new IllegalStateException("Expected ClientKeyExchange");
        }
        byte[] premaster = new RsaCipher().decrypt(ckx.encryptedPremaster(), kp.getPrivate());
        state = HandshakeState.PREMASTER_EXCHANGED;

        var keys = new KeySchedule().derive(clientRandom, serverRandom, premaster);
        state = HandshakeState.KEYS_DERIVED;

        SecureChannel channel = new SecureChannel(
                conn,
                keys.s2cKey(), keys.c2sKey(),
                keys.s2cNonceBase(), keys.c2sNonceBase(),
                SecureChannel.DIR_S2C, SecureChannel.DIR_C2S
        );

        var p = channel.receive();
        if (p.type() != SecureChannel.PacketType.READY) {
            throw new IllegalStateException("Expected READY from client");
        }
        channel.send(SecureChannel.PacketType.READY, "готовий".getBytes(StandardCharsets.UTF_8));
        state = HandshakeState.READY_EXCHANGED;

        Logger.info("Server handshake state: " + state);
        return channel;
    }
}
