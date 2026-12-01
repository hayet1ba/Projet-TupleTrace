package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.ByteBuffer;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class MarkingKeysTest {
    @TempDir Path keyDir;

    private final UUID org = UUID.randomUUID();
    private final UUID dataset = UUID.randomUUID();
    private final UUID source = UUID.randomUUID();

    @Test
    void theInfoIsALabelThenThreeFixedSizeIdentifiers() {
        byte[] info = MarkingKeys.info(org, dataset, source);
        assertEquals(MarkingKeys.LABEL.length + 1 + 48, info.length);
        assertEquals(MarkingKeys.INFO_BYTES, info.length);
        assertArrayEquals(MarkingKeys.LABEL, Arrays.copyOf(info, MarkingKeys.LABEL.length));
        assertEquals(0, info[MarkingKeys.LABEL.length]);
        var ids = ByteBuffer.wrap(info, MarkingKeys.LABEL.length + 1, 48);
        for (var id : new UUID[] {org, dataset, source}) {
            assertEquals(id, new UUID(ids.getLong(), ids.getLong()));
        }
        // Permuter deux identifiants change l'info : aucune ambiguïté de concaténation.
        assertFalse(Arrays.equals(info, MarkingKeys.info(dataset, org, source)));
        assertThrows(NullPointerException.class, () -> MarkingKeys.info(org, null, source));
    }

    @Test
    void derivationIsReproducibleAndBoundToEachIdentifierAndSecret() throws Exception {
        ImportFixtures.markingKeys(keyDir, 1, 2);
        var secret1 = ImportFixtures.markingSecret(keyDir, 1);
        var secret2 = ImportFixtures.markingSecret(keyDir, 2);
        byte[] reference = MarkingKeys.deriveBytes(secret1, MarkingKeys.info(org, dataset, source));
        assertEquals(32, reference.length);
        assertArrayEquals(reference, MarkingKeys.deriveBytes(secret1, MarkingKeys.info(org, dataset, source)));
        for (byte[] other : new byte[][] {
                MarkingKeys.deriveBytes(secret2, MarkingKeys.info(org, dataset, source)),
                MarkingKeys.deriveBytes(secret1, MarkingKeys.info(UUID.randomUUID(), dataset, source)),
                MarkingKeys.deriveBytes(secret1, MarkingKeys.info(org, UUID.randomUUID(), source)),
                MarkingKeys.deriveBytes(secret1, MarkingKeys.info(org, dataset, UUID.randomUUID()))}) {
            assertFalse(Arrays.equals(reference, other));
        }
        assertFalse(Arrays.equals(reference, secret1.getEncoded()), "jamais le secret lui-même");
    }

    @Test
    void theCurrentVersionIsTheHighestAliasAndOldOnesStayReadable() throws Exception {
        var keys = ImportFixtures.markingKeys(keyDir, 1);
        try (var first = keys.current(org, dataset, source)) {
            assertEquals(1, first.version());
        }
        ImportFixtures.markingKeys(keyDir, 3);
        try (var current = keys.current(org, dataset, source); var old = keys.version(1, org, dataset, source)) {
            assertEquals(3, current.version());
            assertEquals(1, old.version());
            assertFalse(current.toString().contains("key=") && !current.toString().contains("redacted"));
            assertTrue(current.toString().contains("redacted"));
            assertFalse(keys.toString().contains("tt-marking-v"));
        }
        assertThrows(GeneralSecurityException.class, () -> keys.version(2, org, dataset, source));
    }

    @Test
    void aMissingOrLockedStoreFailsOnlyWhenUsed() throws Exception {
        var keys = new MarkingKeys(keyDir, ImportFixtures.PASSWORD::clone); // aucune lecture ici
        assertThrows(NoSuchFileException.class, () -> keys.current(org, dataset, source));
        ImportFixtures.markingKeys(keyDir, 1);
        assertThrows(GeneralSecurityException.class,
                () -> new MarkingKeys(keyDir, () -> new char[0]).current(org, dataset, source));
        assertThrows(java.io.IOException.class,
                () -> new MarkingKeys(keyDir, "faux"::toCharArray).current(org, dataset, source));
        assertThrows(IllegalArgumentException.class, () -> new MarkingKeys(Path.of("relatif"), "x"::toCharArray));
        // Les clés des jeux et de marquage sont dans des magasins distincts.
        assertThrows(NoSuchFileException.class, () -> new DatasetKeys(keyDir, ImportFixtures.PASSWORD::clone).current());
    }

    @Test
    void closingTheDerivedKeyErasesIt() throws Exception {
        var keys = ImportFixtures.markingKeys(keyDir, 1);
        var derived = keys.current(org, dataset, source);
        derived.close();
        assertThrows(IllegalStateException.class, () -> new tn.supcom.tupletrace.qim.TupleTraceEngine(
                ImportConfigParser.parse(ImportFixtures.SENSOR_CONFIG.getBytes()).qimSchema(dataset),
                tn.supcom.tupletrace.qim.ingest.CsvFormat.COMMA_DOT, tn.supcom.tupletrace.qim.ingest.CsvLimits.DEFAULT,
                tn.supcom.tupletrace.qim.engine.MarkingParameters.DEFAULT)
                .protect(() -> new java.io.ByteArrayInputStream(ImportFixtures.SENSOR_CSV.getBytes()), derived.key(),
                        java.io.OutputStream.nullOutputStream()));
    }
}
