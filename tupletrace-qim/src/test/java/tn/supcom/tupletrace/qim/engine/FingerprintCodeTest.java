package tn.supcom.tupletrace.qim.engine;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.testing.SyntheticSensors;

import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Code d'empreinte par copie : Ki = HKDF(Km, "fp" ‖ id_jeu ‖ version ‖ id_copie) (SR-CON-05). */
class FingerprintCodeTest {
    private static final UUID DATASET = SyntheticSensors.SCHEMA.datasetId();

    private static UUID uuid(Random random) {
        return new UUID(random.nextLong(), random.nextLong());
    }

    @Test
    void theCopySubkeyDependsOnDatasetVersionAndCopyAndIsDistinctFromEveryOtherUsage() {
        var copy = UUID.fromString("00000000-0000-4000-8000-0000000000c1");
        var other = UUID.fromString("00000000-0000-4000-8000-0000000000c2");
        try (var key = MarkingKey.generate()) {
            var all = new HashSet<String>();
            all.add(HexFormat.of().formatHex(key.copySubkey(DATASET, 1, copy)));
            all.add(HexFormat.of().formatHex(key.copySubkey(DATASET, 1, other)));
            all.add(HexFormat.of().formatHex(key.copySubkey(DATASET, 2, copy)));
            all.add(HexFormat.of().formatHex(key.copySubkey(UUID.randomUUID(), 1, copy)));
            for (var usage : KeyUsage.values()) {
                all.add(HexFormat.of().formatHex(key.subkey(usage, DATASET, 1)));
            }
            assertEquals(4 + KeyUsage.values().length, all.size());
            assertArrayEquals(key.copySubkey(DATASET, 1, copy), key.copySubkey(DATASET, 1, copy), "déterministe");
        }
    }

    @Test
    void theSameCopyAlwaysGetsTheSameCodeAndAnotherKeyAnotherCode() {
        var copy = UUID.randomUUID();
        var bytes = new byte[MarkingKey.LENGTH];
        new Random(3).nextBytes(bytes);
        try (var first = MarkingKey.of(bytes); var second = MarkingKey.of(bytes); var other = MarkingKey.generate()) {
            var code = FingerprintCode.derive(first, SyntheticSensors.SCHEMA, copy);
            assertEquals(code, FingerprintCode.derive(second, SyntheticSensors.SCHEMA, copy));
            assertNotEquals(code, FingerprintCode.derive(other, SyntheticSensors.SCHEMA, copy));
            assertEquals("FingerprintCode[****]", code.toString());
        }
    }

    /** Graine fixe : chaque bit vaut 1 pour environ la moitié des copies, deux codes diffèrent sur ~32 bits. */
    @Test
    void codesLookUniformlyRandom() {
        var random = new Random(2026);
        int copies = 2_000;
        var ones = new int[FingerprintCode.LENGTH];
        long distances = 0;
        FingerprintCode previous = null;
        try (var key = MarkingKey.of(new byte[MarkingKey.LENGTH])) {
            for (int i = 0; i < copies; i++) {
                var code = FingerprintCode.derive(key, SyntheticSensors.SCHEMA, uuid(random));
                for (int j = 0; j < FingerprintCode.LENGTH; j++) {
                    ones[j] += code.bit(j);
                }
                if (previous != null) {
                    distances += code.distance(previous);
                }
                previous = code;
            }
        }
        for (int j = 0; j < FingerprintCode.LENGTH; j++) {
            // Écart type √(2000/4) ≈ 22 : ±150 est à plus de 6 écarts types.
            assertTrue(Math.abs(ones[j] - copies / 2) < 150, "position " + j + " : " + ones[j]);
        }
        double meanDistance = (double) distances / (copies - 1);
        assertEquals(32, meanDistance, 1.0);
        var last = previous;
        assertThrows(IndexOutOfBoundsException.class, () -> last.bit(64));
    }

    @Test
    void subkeysAreErasedOnceLoadedAndTheErasedMasterKeyIsUnusable() {
        var copy = UUID.randomUUID();
        try (var key = MarkingKey.generate()) {
            var subkey = key.copySubkey(DATASET, 1, copy);
            assertFalse(Arrays.equals(new byte[subkey.length], subkey));
            new KeyedPrf(subkey);
            assertArrayEquals(new byte[subkey.length], subkey, "Ki est effacée dès qu'elle est chargée");
            assertFalse(Arrays.equals(new byte[subkey.length], key.copySubkey(DATASET, 1, copy)),
                    "chaque appel rend un nouveau tableau");

            key.close();
            var refused = assertThrows(IllegalStateException.class, () -> key.copySubkey(DATASET, 1, copy));
            assertEquals("clé de marquage déjà effacée", refused.getMessage());
            assertThrows(IllegalStateException.class, () -> FingerprintCode.derive(key, SyntheticSensors.SCHEMA, copy));
        }
    }
}
