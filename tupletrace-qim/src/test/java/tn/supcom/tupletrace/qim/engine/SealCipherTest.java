package tn.supcom.tupletrace.qim.engine;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;
import tn.supcom.tupletrace.qim.testing.SyntheticSensors;

import java.util.Arrays;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Chiffrement et codage du sceau, sans données : nonce aléatoire, authentification, liaison au jeu. */
class SealCipherTest {
    private static byte[] content() {
        var content = new byte[SealCipher.PLAINTEXT_BYTES];
        new Random(1).nextBytes(content);
        return content;
    }

    @Test
    void sealsAndOpensWithAFreshNonceEachTime() {
        try (var key = MarkingKey.generate()) {
            var first = SealCipher.seal(key, SyntheticSensors.SCHEMA, content());
            var second = SealCipher.seal(key, SyntheticSensors.SCHEMA, content());
            assertEquals(SealCodec.SEALED_BYTES, first.length);
            assertFalse(Arrays.equals(Arrays.copyOf(first, 12), Arrays.copyOf(second, 12)), "nonce jamais réutilisé");
            assertArrayEquals(content(), SealCipher.open(key, SyntheticSensors.SCHEMA, first).orElseThrow());
            assertArrayEquals(content(), SealCipher.open(key, SyntheticSensors.SCHEMA, second).orElseThrow());
        }
    }

    @Test
    void anyChangeOrAnotherKeyOrDatasetIsRejected() {
        try (var key = MarkingKey.generate(); var other = MarkingKey.generate()) {
            var sealed = SealCipher.seal(key, SyntheticSensors.SCHEMA, content());
            for (int i = 0; i < sealed.length; i += 11) {
                var changed = sealed.clone();
                changed[i] ^= 1;
                assertTrue(SealCipher.open(key, SyntheticSensors.SCHEMA, changed).isEmpty(), "octet " + i);
            }
            assertTrue(SealCipher.open(other, SyntheticSensors.SCHEMA, sealed).isEmpty());
            var elsewhere = new DatasetSchema(UUID.randomUUID(), 1, SyntheticSensors.SCHEMA.attributes());
            assertTrue(SealCipher.open(key, elsewhere, sealed).isEmpty());
            var nextVersion = new DatasetSchema(SyntheticSensors.SCHEMA.datasetId(), 2, SyntheticSensors.SCHEMA.attributes());
            assertTrue(SealCipher.open(key, nextVersion, sealed).isEmpty());
        }
    }

    @Test
    void sizesAreChecked() {
        try (var key = MarkingKey.generate()) {
            assertThrows(IllegalArgumentException.class, () -> SealCipher.seal(key, SyntheticSensors.SCHEMA, new byte[148]));
            assertThrows(IllegalArgumentException.class, () -> SealCipher.open(key, SyntheticSensors.SCHEMA, new byte[176]));
        }
    }

    @Test
    void theCodecRoundTripsAndCountsErasures() {
        var sealed = new byte[SealCodec.SEALED_BYTES];
        new Random(2).nextBytes(sealed);
        boolean[] bits = SealCodec.encode(sealed);
        assertEquals(2848, bits.length);
        int[] zeros = new int[bits.length];
        int[] ones = new int[bits.length];
        var random = new Random(3);
        int[] coverage = new int[bits.length];
        for (int p = 0; p < bits.length; p++) {
            if (random.nextDouble() < 0.99) {           // 1 % de positions jamais lues (~8 % d'octets effacés)
                (bits[p] ? ones : zeros)[p] = 2;
                coverage[p] = 2;
            }
        }
        var decoded = SealCodec.decode(zeros, ones);
        assertArrayEquals(sealed, decoded.sealed().orElseThrow());
        assertTrue(decoded.erasedBytes() > 0);
        assertTrue(SealCodec.worstBlockErasures(coverage) <= SealCodec.ACTIVATION_MAX_ERASURES);
        assertEquals(SealCodec.CODED_BYTES / 2, SealCodec.worstBlockErasures(new int[bits.length]), "rien de lu");
        // Égalité des votes : position indécise, donc effacement, jamais un bit choisi au hasard.
        zeros[0] = 1;
        ones[0] = 1;
        assertTrue(SealCodec.decode(zeros, ones).sealed().isPresent());
        assertThrows(IllegalArgumentException.class, () -> SealCodec.decode(new int[3], new int[3]));
        assertThrows(IllegalArgumentException.class, () -> SealCodec.encode(new byte[10]));
    }
}
