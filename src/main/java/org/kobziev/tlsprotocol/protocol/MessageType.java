package org.kobziev.tlsprotocol.protocol;

public enum MessageType {
    CLIENT_HELLO(1),
    SERVER_HELLO(2),
    CLIENT_KEY_EXCHANGE(3),
    SECURE_DATA(20);

    private final int id;

    MessageType(int id) { this.id = id; }
    public int id() { return id; }

    public static MessageType fromId(int id) {
        for (MessageType t : values()) if (t.id == id) return t;
        throw new IllegalArgumentException("Unknown MessageType id: " + id);
    }
}
