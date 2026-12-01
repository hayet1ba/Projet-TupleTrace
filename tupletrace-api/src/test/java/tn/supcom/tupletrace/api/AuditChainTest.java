package tn.supcom.tupletrace.api;

import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class AuditChainTest {
    @Test void problemResponsesExposeOnlyFixedFieldsAndServerCorrelation() {
        String id = UUID.randomUUID().toString();
        for (int code : new int[]{400,401,403,404,409,429,500}) {
            String title = jakarta.ws.rs.core.Response.Status.fromStatusCode(code).getReasonPhrase();
            assertEquals("{\"type\":\"about:blank\",\"title\":\"" + title + "\",\"status\":" + code
                    + ",\"instance\":\"urn:uuid:" + id + "\",\"traceId\":\"" + id + "\"}",ProblemResponses.body(code,id));
        }
        assertThrows(IllegalArgumentException.class, () -> ProblemResponses.body(500,"untrusted\r\nvalue"));
    }

    @Test void matchesPostgresBinaryLayoutWithNullableIds() throws Exception {
        // V3 at the PostgreSQL epoch, seq=5, nil correlation UUID and absent optional IDs.
        String input = "00".repeat(32) + "0000000000000005" + "00".repeat(8) + "0000"
                + "00".repeat(16) + "00" + "54455354";
        byte[] expected = java.security.MessageDigest.getInstance("SHA-256").digest(HexFormat.of().parseHex(input));
        assertArrayEquals(expected, AuditChain.hash(new byte[32],5,Instant.parse("2000-01-01T00:00:00Z"),
                null,null,new UUID(0,0),null,"TEST"));
    }

    @Test void bindsHeadJournalTimeAndKey() throws Exception {
        var key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        var head = new AuditChain.Head(5, "ab".repeat(32));
        var journal = UUID.randomUUID();
        var cp = new AuditChain.Checkpoint(journal, head, Instant.EPOCH, "audit1");
        var signature = cp.sign(key.getPrivate());
        var keys = Map.of("audit1", key.getPublic());
        assertTrue(cp.verify(keys, signature));
        var rotated = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        assertTrue(cp.verify(Map.of("audit1",key.getPublic(),"audit2",rotated.getPublic()),signature));
        assertFalse(cp.verify(Map.of("audit1",rotated.getPublic()),signature));
        assertFalse(cp.verify(Map.of(), signature));
        assertFalse(new AuditChain.Checkpoint(journal, head, Instant.ofEpochSecond(1), "audit1").verify(keys, signature));
        assertFalse(new AuditChain.Checkpoint(UUID.randomUUID(), head, Instant.EPOCH, "audit1").verify(keys, signature));
        assertFalse(new AuditChain.Checkpoint(journal,new AuditChain.Head(6,head.hash()), Instant.EPOCH,"audit1")
                .verify(keys, signature));
    }
}
