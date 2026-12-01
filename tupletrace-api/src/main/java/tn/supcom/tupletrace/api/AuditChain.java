package tn.supcom.tupletrace.api;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.sql.*;
import java.time.Instant;
import java.util.*;

/** A single ordered SELECT sees one PostgreSQL MVCC snapshot. Use the audit reader. */
public final class AuditChain {
    private AuditChain() {}

    public record Head(long position, String hash) {
        public Head {
            if (position < 0 || !hash.matches("[a-f0-9]{64}")) throw new IllegalArgumentException("Invalid head");
        }
    }

    public static Head verify(Connection reader) throws SQLException, GeneralSecurityException {
        byte[] previous = new byte[32];
        long last = 0;
        try (var statement = reader.prepareStatement("SELECT sequence_no, occurred_at, organization_id, actor_id,"
                + "correlation_id,target_id,event_type,previous_hash,event_hash FROM tt.audit_event ORDER BY sequence_no")) {
            statement.setFetchSize(512);
            try (var rows = statement.executeQuery()) {
                while (rows.next()) {
                    long position = rows.getLong(1);
                    byte[] hash = hash(previous, position, rows.getTimestamp(2).toInstant(),
                            rows.getObject(3, UUID.class), rows.getObject(4, UUID.class),
                            rows.getObject(5, UUID.class), rows.getObject(6, UUID.class), rows.getString(7));
                    if (position <= last || !Arrays.equals(previous, rows.getBytes(8))
                            || !Arrays.equals(hash, rows.getBytes(9))) throw new SignatureException("Invalid audit chain");
                    previous = hash;
                    last = position;
                }
            }
        }
        return new Head(last, HexFormat.of().formatHex(previous));
    }

    static byte[] hash(byte[] previous, long position, Instant time, UUID org, UUID actor, UUID correlation,
                       UUID target, String kind) throws GeneralSecurityException {
        var digest = MessageDigest.getInstance("SHA-256");
        digest.update(previous);
        long micros = Math.addExact(Math.multiplyExact(time.getEpochSecond()-946684800L, 1000000L), time.getNano()/1000);
        digest.update(ByteBuffer.allocate(16).putLong(position).putLong(micros).array());
        nullable(digest, org);
        nullable(digest, actor);
        digest.update(bytes(correlation));
        nullable(digest, target);
        return digest.digest(kind.getBytes(StandardCharsets.UTF_8));
    }

    private static void nullable(MessageDigest digest, UUID id) {
        digest.update((byte)(id == null ? 0 : 1));
        if (id != null) digest.update(bytes(id));
    }

    private static byte[] bytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }

    /** LF-delimited ASCII, final LF, Unix epoch seconds; keys supplied by a dedicated audit keystore. */
    public record Checkpoint(UUID journal, Head head, Instant time, String kid) {
        public Checkpoint {
            Objects.requireNonNull(journal);
            Objects.requireNonNull(head);
            if (time.getNano() != 0 || !kid.matches("[A-Za-z0-9_-]{1,64}"))
                throw new IllegalArgumentException("Invalid checkpoint");
        }

        private byte[] canonical() {
            return ("TupleTrace-Audit-v1\n" + journal + "\n" + head.position() + "\n" + head.hash() + "\n"
                    + time.getEpochSecond() + "\n" + kid + "\n").getBytes(StandardCharsets.US_ASCII);
        }

        public byte[] sign(PrivateKey auditKey) throws GeneralSecurityException {
            var signature = Signature.getInstance("Ed25519");
            signature.initSign(auditKey);
            signature.update(canonical());
            return signature.sign();
        }

        public boolean verify(Map<String, PublicKey> trustedAuditKeys, byte[] signed) throws GeneralSecurityException {
            var key = trustedAuditKeys.get(kid);
            if (key == null) return false;
            var signature = Signature.getInstance("Ed25519");
            signature.initVerify(key);
            signature.update(canonical());
            return signature.verify(signed);
        }
    }
}
