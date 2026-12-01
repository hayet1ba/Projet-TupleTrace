package tn.supcom.tupletrace.domain.dataset;

import org.junit.jupiter.api.Test;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;

/** Invariants du modèle : ce sont les mêmes règles que les CHECK de la migration V10. */
class DatasetModelTest {
    private static final UUID ID = UUID.fromString("00000000-0000-4000-8000-000000000001");

    private static BigDecimal d(String value) {
        return new BigDecimal(value);
    }

    static DatasetAttribute key(int id, String name) {
        return new DatasetAttribute(id, name, DataType.INTEGER, null, null, AttributeRole.CLE, BigDecimal.ZERO, null);
    }

    static DatasetAttribute temperature(int id) {
        return new DatasetAttribute(id, "temperature", DataType.DECIMAL, 5, 2, AttributeRole.ELIGIBLE, d("0.05"), d("0.01"));
    }

    @Test
    void acceptsTheColumnsOfASensorDataset() {
        assertDoesNotThrow(() -> key(1, "record_id"));
        assertDoesNotThrow(() -> temperature(4));
        assertDoesNotThrow(() -> new DatasetAttribute(5, "count", DataType.INTEGER, null, null,
                AttributeRole.ELIGIBLE, d("2"), d("1")));
        assertDoesNotThrow(() -> new DatasetAttribute(2, "sensor_id", DataType.CATEGORY, null, null,
                AttributeRole.INTERDIT, BigDecimal.ZERO, null));
    }

    @Test
    void refusesInvalidEligibleColumns() {
        // pas plus grand que la tolérance, pas absent, colonne non numérique, tolérance nulle
        assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(4, "t", DataType.DECIMAL, 5, 2,
                AttributeRole.ELIGIBLE, d("0.01"), d("0.02")));
        assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(4, "t", DataType.DECIMAL, 5, 2,
                AttributeRole.ELIGIBLE, d("0.05"), null));
        assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(4, "t", DataType.TEXT, null, null,
                AttributeRole.ELIGIBLE, d("1"), d("1")));
        assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(4, "t", DataType.INTEGER, null, null,
                AttributeRole.ELIGIBLE, BigDecimal.ZERO, d("1")));
    }

    @Test
    void refusesToleranceOrStepOnUnmarkableColumns() {
        assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(1, "id", DataType.INTEGER, null, null,
                AttributeRole.CLE, d("1"), null));
        assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(2, "code", DataType.INTEGER, null, null,
                AttributeRole.INTERDIT, BigDecimal.ZERO, d("1")));
    }

    @Test
    void precisionAndScaleBelongToDecimalOnly() {
        assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(4, "t", DataType.DECIMAL, null, 2,
                AttributeRole.INTERDIT, BigDecimal.ZERO, null));
        assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(4, "t", DataType.INTEGER, 5, null,
                AttributeRole.INTERDIT, BigDecimal.ZERO, null));
        for (int[] spec : new int[][] {{0, 0}, {19, 2}, {5, 6}, {5, -1}}) {
            assertThrows(IllegalArgumentException.class, () -> new DatasetAttribute(4, "t", DataType.DECIMAL,
                    spec[0], spec[1], AttributeRole.INTERDIT, BigDecimal.ZERO, null));
        }
    }

    @Test
    void refusesBadColumnNamesAndIds() {
        for (var name : List.of("", " t", "t ", "a\nb", "x".repeat(201))) {
            assertThrows(IllegalArgumentException.class, () -> key(1, name), name);
        }
        assertThrows(IllegalArgumentException.class, () -> key(0, "id"));
    }

    @Test
    void schemaIsSortedAndRequiresUniqueIdsNamesAndAKey() {
        var schema = new DatasetSchemaDefinition(1, List.of(temperature(4), key(1, "record_id")));
        assertEquals(List.of(1, 4), schema.attributes().stream().map(DatasetAttribute::attributeId).toList());

        assertThrows(IllegalArgumentException.class, () -> new DatasetSchemaDefinition(1, List.of(temperature(4))));
        assertThrows(IllegalArgumentException.class,
                () -> new DatasetSchemaDefinition(1, List.of(key(1, "id"), key(1, "other"))));
        assertThrows(IllegalArgumentException.class,
                () -> new DatasetSchemaDefinition(1, List.of(key(1, "ID"), key(2, "id"))));
        assertThrows(IllegalArgumentException.class, () -> new DatasetSchemaDefinition(1, List.of()));
        assertThrows(IllegalArgumentException.class, () -> new DatasetSchemaDefinition(0, List.of(key(1, "id"))));

        var tooMany = new ArrayList<DatasetAttribute>();
        IntStream.rangeClosed(1, 65).forEach(i -> tooMany.add(key(i, "c" + i)));
        assertThrows(IllegalArgumentException.class, () -> new DatasetSchemaDefinition(1, tooMany));
        assertEquals(64, new DatasetSchemaDefinition(1, tooMany.subList(0, 64)).attributes().size());
    }

    @Test
    void statusOnlyMovesFromImportedToProtectedOrFailed() {
        assertTrue(DatasetStatus.IMPORTED.canBecome(DatasetStatus.PROTECTED));
        assertTrue(DatasetStatus.IMPORTED.canBecome(DatasetStatus.FAILED));
        for (var from : DatasetStatus.values()) {
            for (var to : DatasetStatus.values()) {
                boolean allowed = from == DatasetStatus.IMPORTED && to != DatasetStatus.IMPORTED;
                assertEquals(allowed, from.canBecome(to), from + " -> " + to);
            }
        }
    }

    @Test
    void datasetNamesFollowTheDatabaseRule() {
        assertDoesNotThrow(() -> new NewDataset(ID, ID, "mesures_capteurs.csv", ID));
        for (var name : List.of("", "   ", "a\tb", "x".repeat(201))) {
            assertThrows(IllegalArgumentException.class, () -> new NewDataset(ID, ID, name, ID), name);
        }
        assertThrows(NullPointerException.class, () -> new NewDataset(ID, null, "ok", ID));
        assertThrows(NullPointerException.class, () -> new Dataset(ID, ID, "ok", DatasetStatus.IMPORTED, ID, null));
    }

    @Test
    void digestIsCopiedAndComparedByContent() {
        var bytes = new byte[32];
        bytes[0] = 7;
        var digest = Sha256Digest.of(bytes);
        bytes[0] = 9;
        assertEquals(7, digest.bytes()[0], "le tableau d'entrée est copié");
        digest.bytes()[0] = 9;
        assertEquals(7, digest.bytes()[0], "le tableau de sortie est copié");
        var same = new byte[32];
        same[0] = 7;
        assertEquals(Sha256Digest.of(same), digest);
        assertEquals(Sha256Digest.of(same).hashCode(), digest.hashCode());
        assertTrue(digest.hex().startsWith("07"));
        assertThrows(IllegalArgumentException.class, () -> Sha256Digest.of(new byte[31]));
    }

    @Test
    void versionRulesMatchTheDatabase() {
        var digest = Sha256Digest.of(new byte[32]);
        var original = new NewDatasetVersion(ID, ID, ID, 1, 1, VersionKind.ORIGINAL, null, 3, digest, ID, 1, 1, ID);
        assertEquals("00000000-0000-4000-8000-000000000001.ttseg", original.storageRef());
        assertThrows(IllegalArgumentException.class,
                () -> new NewDatasetVersion(ID, ID, ID, 1, 1, VersionKind.ORIGINAL, ID, 3, digest, ID, 1, 1, ID));
        assertThrows(IllegalArgumentException.class,
                () -> new NewDatasetVersion(ID, ID, ID, 2, 1, VersionKind.PROTECTED, null, 3, digest, ID, 1, 1, ID));
        assertThrows(IllegalArgumentException.class,
                () -> new NewDatasetVersion(ID, ID, ID, 1, 1, VersionKind.ORIGINAL, null, 1_000_001, digest, ID, 1, 1, ID));
        assertThrows(IllegalArgumentException.class,
                () -> new NewDatasetVersion(ID, ID, ID, 0, 1, VersionKind.ORIGINAL, null, 3, digest, ID, 1, 1, ID));
        assertDoesNotThrow(() -> new DatasetVersion(original, Instant.EPOCH));
        assertThrows(IllegalArgumentException.class,
                () -> new DatasetSummary(new Dataset(ID, ID, "ok", DatasetStatus.IMPORTED, ID, Instant.EPOCH), 0, 3));
    }
}
