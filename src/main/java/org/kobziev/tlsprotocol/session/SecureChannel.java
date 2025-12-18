package org.kobziev.tlsprotocol.session;

import org.kobziev.tlsprotocol.crypto.AesGcmCipher;
import org.kobziev.tlsprotocol.protocol.appdata.SecureData;
import org.kobziev.tlsprotocol.transport.Connection;

import javax.crypto.SecretKey;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

public class SecureChannel {
    public enum PacketType {
        READY((byte)1),
        CHAT((byte)2),
        FILE_META((byte)3),
        FILE_CHUNK((byte)4),
        FILE_END((byte)5);

        private final byte id;
        PacketType(byte id) { this.id = id; }
        public byte id() { return id; }

        public static PacketType from(byte b) {
            for (PacketType t : values()) if (t.id == b) return t;
            throw new IllegalArgumentException("Unknown PacketType: " + b);
        }
    }

    public record Packet(PacketType type, byte[] data) {}

    public static final byte DIR_C2S = 0;
    public static final byte DIR_S2C = 1;

    private final Connection conn;
    private final SecretKey sendKey;
    private final SecretKey recvKey;
    private final byte[] sendNonceBase12;
    private final byte[] recvNonceBase12;
    private final byte sendDir;
    private final byte recvDir;

    private final AtomicLong sendSeq = new AtomicLong(0);
    private final AtomicLong recvSeq = new AtomicLong(0);

    private final AesGcmCipher gcm = new AesGcmCipher();

    public SecureChannel(Connection conn,
                         SecretKey sendKey, SecretKey recvKey,
                         byte[] sendNonceBase12, byte[] recvNonceBase12,
                         byte sendDir, byte recvDir) {
        this.conn = conn;
        this.sendKey = sendKey;
        this.recvKey = recvKey;
        this.sendNonceBase12 = Arrays.copyOf(sendNonceBase12, 12);
        this.recvNonceBase12 = Arrays.copyOf(recvNonceBase12, 12);
        this.sendDir = sendDir;
        this.recvDir = recvDir;
    }

    public void send(PacketType type, byte[] data) throws Exception {
        long seq = sendSeq.getAndIncrement();
        byte[] nonce = deriveNonce(sendNonceBase12, seq);
        byte[] plaintext = new byte[1 + data.length];
        plaintext[0] = type.id();
        System.arraycopy(data, 0, plaintext, 1, data.length);

        byte[] aad = aad(sendDir, seq);
        byte[] ct = gcm.encrypt(sendKey, nonce, aad, plaintext);

        conn.send(new SecureData(sendDir, seq, nonce, ct));
    }

    public Packet receive() throws Exception {
        var msg = conn.receive();
        if (!(msg instanceof SecureData sd)) {
            throw new IllegalStateException("Expected SecureData, got: " + msg.getClass().getSimpleName());
        }
        if (sd.direction() != recvDir) {
            throw new IllegalStateException("Wrong direction. Expected " + recvDir + " got " + sd.direction());
        }

        long expected = recvSeq.getAndIncrement();
        if (sd.seq() != expected) {
            throw new IllegalStateException("Bad sequence");
        }

        byte[] aad = aad(sd.direction(), sd.seq());
        byte[] pt = gcm.decrypt(recvKey, sd.nonce(), aad, sd.ciphertext());
        if (pt.length < 1) throw new IllegalStateException("Bad plaintext");

        PacketType type = PacketType.from(pt[0]);
        byte[] data = Arrays.copyOfRange(pt, 1, pt.length);
        return new Packet(type, data);
    }

    private static byte[] aad(byte dir, long seq) {
        ByteBuffer bb = ByteBuffer.allocate(1 + 8);
        bb.put(dir);
        bb.putLong(seq);
        return bb.array();
    }

    private static byte[] deriveNonce(byte[] base12, long seq) {
        byte[] nonce = Arrays.copyOf(base12, 12);
        byte[] seqBytes = ByteBuffer.allocate(8).putLong(seq).array();
        for (int i = 0; i < 8; i++) {
            nonce[4 + i] ^= seqBytes[i];
        }
        return nonce;
    }
}
