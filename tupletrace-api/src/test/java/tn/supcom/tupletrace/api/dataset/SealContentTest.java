package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.engine.SealCipher;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Arrays;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Format du contenu du sceau (cahier des charges §6.3) et sa signature, sans moteur ni fichier. */
class SealContentTest {
    private final UUID dataset = UUID.randomUUID();
    private final UUID organization = UUID.randomUUID();
    private final UUID keyId = UUID.randomUUID();
    private final byte[] sha256 = new byte[32];
    private final Instant date = Instant.parse("2026-12-05T10:15:30Z");

    {
        new Random(4).nextBytes(sha256);
    }

    private static KeyPair ed25519() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    private byte[] build(KeyPair pair) throws Exception {
        return SealContent.build(dataset, organization, sha256, date, keyId, pair.getPrivate(), pair.getPublic());
    }

    @Test
    void theLayoutIsTheOneOfTheSpecification() throws Exception {
        assertEquals(SealCipher.PLAINTEXT_BYTES,
                SealContent.SIGNED_BYTES + SealContent.SIGNATURE_BYTES + SealContent.PUBLIC_KEY_BYTES);
        assertEquals(53, SealContent.SIGNED_BYTES, "1 + 16 + 8 + 16 + 4 + 8 (§6.3)");
        var pair = ed25519();
        byte[] content = build(pair);
        assertEquals(149, content.length);
        var fields = SealContent.parse(content);
        assertEquals(1, fields.format());
        assertEquals(dataset, fields.datasetId());
        assertTrue(fields.ownedBy(organization));
        assertFalse(fields.ownedBy(UUID.randomUUID()));
        assertTrue(fields.sealsOriginal(sha256));
        assertArrayEquals(Arrays.copyOf(sha256, 16), fields.originalSha256Prefix());
        assertEquals(date, fields.sealedAt());
        assertTrue(fields.signedWith(keyId));
        assertArrayEquals(SealContent.rawPublicKey(pair.getPublic()), fields.publicKey());
    }

    @Test
    void theSignatureBindsEveryFieldToTheKey() throws Exception {
        var pair = ed25519();
        byte[] content = build(pair);
        assertTrue(SealContent.verify(pair.getPublic(), content));
        assertTrue(SealContent.carries(pair.getPublic(), content));
        assertTrue(SealContent.verify(SealContent.embeddedKey(content), content), "vérification autoportée");
        for (int i = 0; i < SealContent.SIGNED_BYTES + SealContent.SIGNATURE_BYTES; i++) {
            byte[] changed = content.clone();
            changed[i] ^= 1;
            assertFalse(SealContent.verify(pair.getPublic(), changed), "octet " + i);
        }
        var other = ed25519();
        assertFalse(SealContent.verify(other.getPublic(), content));
        assertFalse(SealContent.carries(other.getPublic(), content));
    }

    @Test
    void invalidInputsAreRefused() throws Exception {
        var pair = ed25519();
        assertThrows(IllegalArgumentException.class, () -> SealContent.parse(new byte[148]));
        assertThrows(IllegalArgumentException.class, () -> SealContent.build(dataset, organization, new byte[31], date,
                keyId, pair.getPrivate(), pair.getPublic()));
        assertThrows(IllegalArgumentException.class, () -> SealContent.build(dataset, organization, sha256,
                Instant.ofEpochSecond(1L << 32), keyId, pair.getPrivate(), pair.getPublic()));
        var ec = KeyPairGenerator.getInstance("EC").generateKeyPair();
        assertThrows(IllegalArgumentException.class, () -> SealContent.rawPublicKey(ec.getPublic()));
        // Signer avec une clé et annoncer une autre : refusé avant d'insérer quoi que ce soit.
        var other = ed25519();
        assertThrows(java.security.GeneralSecurityException.class, () -> SealContent.build(dataset, organization,
                sha256, date, keyId, pair.getPrivate(), other.getPublic()));
    }
}
