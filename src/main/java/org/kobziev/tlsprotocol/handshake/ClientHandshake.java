package org.kobziev.tlsprotocol.handshake;

import org.kobziev.tlsprotocol.crypto.KeySchedule;
import org.kobziev.tlsprotocol.crypto.RsaCipher;
import org.kobziev.tlsprotocol.protocol.handshake.ClientHello;
import org.kobziev.tlsprotocol.protocol.handshake.ClientKeyExchange;
import org.kobziev.tlsprotocol.protocol.handshake.ServerHello;
import org.kobziev.tlsprotocol.session.SecureChannel;
import org.kobziev.tlsprotocol.util.Logger;
import org.kobziev.tlsprotocol.util.RandomBytes;
import org.kobziev.tlsprotocol.transport.Connection;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.nio.charset.StandardCharsets;

public class ClientHandshake {

    public SecureChannel run(Connection conn) throws Exception {
        HandshakeState state = HandshakeState.START;

        byte[] clientRandom = RandomBytes.ofLen(32);
        conn.send(new ClientHello(clientRandom));
        state = HandshakeState.HELLO_EXCHANGED;

        var msg = conn.receive();
        if (!(msg instanceof ServerHello sh)) {
            throw new IllegalStateException("Expected ServerHello");
        }
        byte[] serverRandom = sh.serverRandom();
        PublicKey serverPublic = decodePublicKey(sh.serverPublicKeyEncoded());

        byte[] premaster = RandomBytes.ofLen(48);
        byte[] encryptedPremaster = new RsaCipher().encrypt(premaster, serverPublic);
        conn.send(new ClientKeyExchange(encryptedPremaster));
        state = HandshakeState.PREMASTER_EXCHANGED;

        var keys = new KeySchedule().derive(clientRandom, serverRandom, premaster);
        state = HandshakeState.KEYS_DERIVED;

        SecureChannel channel = new SecureChannel(
                conn,
                keys.c2sKey(), keys.s2cKey(),
                keys.c2sNonceBase(), keys.s2cNonceBase(),
                SecureChannel.DIR_C2S, SecureChannel.DIR_S2C
        );

        channel.send(SecureChannel.PacketType.READY, "готовий".getBytes(StandardCharsets.UTF_8));
        var p = channel.receive();
        if (p.type() != SecureChannel.PacketType.READY) {
            throw new IllegalStateException("Expected READY from server");
        }
        state = HandshakeState.READY_EXCHANGED;

        Logger.info("Client handshake state: " + state);
        return channel;
    }

    private static PublicKey decodePublicKey(byte[] x509) throws Exception {
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePublic(new X509EncodedKeySpec(x509));
    }
}
