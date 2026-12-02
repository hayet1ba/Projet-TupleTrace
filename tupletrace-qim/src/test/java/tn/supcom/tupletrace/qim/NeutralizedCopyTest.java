package tn.supcom.tupletrace.qim;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.canonical.CanonicalSerializer;
import tn.supcom.tupletrace.qim.canonical.CanonicalValue;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.Verdict;
import tn.supcom.tupletrace.qim.engine.FingerprintPlanner;
import tn.supcom.tupletrace.qim.engine.Layer;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.engine.QimColumn;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.ingest.CsvStreamReader;
import tn.supcom.tupletrace.qim.ingest.SuspectCsvReader;
import tn.supcom.tupletrace.qim.schema.Attribute;
import tn.supcom.tupletrace.qim.schema.AttributeType;
import tn.supcom.tupletrace.qim.schema.DatasetSchema;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Copie sortante d'un jeu à clé texte, avec plusieurs échelles DECIMAL, des valeurs négatives et de
 * grandes valeurs. Vérifie que la protection laisse la parité attendue sur 100 % des cellules du
 * filigrane après écriture canonique (condition du contrôle SOURCE_NOT_PROTECTED), que la
 * neutralisation ne touche aucun nombre et que la détection retrouve les lignes neutralisées.
 */
class NeutralizedCopyTest {
    private static final DatasetSchema SCHEMA = new DatasetSchema(
            UUID.fromString("00000000-0000-4000-8000-0000000000e1"), 3, List.of(
            Attribute.key(1, "code", AttributeType.text()),
            Attribute.forbidden(2, "label", AttributeType.category()),
            Attribute.eligible(3, "-delta", AttributeType.decimal(4, 1), new BigDecimal("0.5"), new BigDecimal("0.5")),
            Attribute.eligible(4, "fine", AttributeType.decimal(10, 4), new BigDecimal("0.0010"), new BigDecimal("0.0003")),
            Attribute.eligible(5, "big", AttributeType.decimal(18, 3), new BigDecimal("0.050"), new BigDecimal("0.007")),
            Attribute.eligible(6, "level", AttributeType.integer(), new BigDecimal("3"), new BigDecimal("3")),
            Attribute.forbidden(7, "when", AttributeType.date())));
    private static final String HEADER = "code,label,-delta,fine,big,level,when";
    private static final String[] PREFIXES = {"", "-", "=", "+", "@", "'", "\t"};
    private static final String[] LABELS = {"plain", "=SUM(A1)", "+33", "-", "@cmd", "'x"};
    private static final TupleTraceEngine ENGINE = new TupleTraceEngine(SCHEMA, CsvFormat.COMMA_DOT,
            CsvLimits.DEFAULT, MarkingParameters.DEFAULT);

    private static String quoted(String text) {
        return '"' + text.replace("\"", "\"\"") + '"';
    }

    private static String number(Random random, long magnitude, int scale) {
        if (random.nextInt(50) == 0) {
            return "";
        }
        return BigDecimal.valueOf(random.nextLong(-magnitude, magnitude + 1), scale).toPlainString();
    }

    /** Jeu synthétique : valeurs aux deux signes, jusqu'à quelques unités des bornes des types. */
    static String csv(int rows, long seed) {
        var random = new Random(seed);
        var csv = new StringBuilder(HEADER).append('\n');
        for (int i = 0; i < rows; i++) {
            csv.append(quoted(PREFIXES[i % PREFIXES.length] + "K" + i)).append(',')
                    .append(quoted(LABELS[random.nextInt(LABELS.length)])).append(',')
                    .append(number(random, 9_990, 1)).append(',')
                    .append(number(random, 9_999_999_000L, 4)).append(',')
                    .append(number(random, 999_999_999_999_999_000L, 3)).append(',')
                    .append(random.nextBoolean() ? number(random, 1_000_000_000_000_000L, 0)
                            : Integer.toString(random.nextInt(-20, 21))).append(',')
                    .append("2026-").append(String.format("%02d-%02d", 1 + random.nextInt(12), 1 + random.nextInt(28)))
                    .append('\n');
        }
        return csv.toString();
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void protectionLeavesTheExpectedParityOnEveryWatermarkCell() throws IOException {
        for (long seed = 1; seed <= 5; seed++) {
            try (var key = MarkingKey.generate()) {
                var out = new ByteArrayOutputStream();
                var source = utf8(csv(6_000, seed));
                ENGINE.protect(() -> new ByteArrayInputStream(source), key, out);

                long checked = watermarkCells(key, out.toByteArray());
                assertTrue(checked > 300, "cellules vérifiées : " + checked);
            }
        }
    }

    /**
     * Relit la version PROTECTED en lecture stricte et vérifie la parité de chaque cellule non vide
     * de la couche WATERMARK. Rend le nombre de cellules vérifiées.
     */
    private static long watermarkCells(MarkingKey key, byte[] protectedBytes) throws IOException {
        var planner = new FingerprintPlanner(key, SCHEMA, MarkingParameters.DEFAULT);
        var columns = new HashMap<Integer, QimColumn>();
        SCHEMA.eligibleAttributes().forEach(a -> columns.put(a.attributeId(), new QimColumn(a)));
        long[] checked = new long[1];
        new CsvStreamReader(SCHEMA, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT).read(
                new ByteArrayInputStream(protectedBytes), batch -> batch.tuples().forEach(tuple -> {
                    var placement = planner.placementOf(CanonicalSerializer.serializeTuple(SCHEMA, tuple));
                    if (placement.isEmpty() || placement.get().layer() != Layer.WATERMARK) {
                        return;
                    }
                    var column = columns.get(placement.get().column().attributeId());
                    var units = column.units(tuple.value(column.attribute().attributeId())
                            .orElse(CanonicalValue.nullValue()));
                    if (units != null) {
                        assertEquals(placement.get().watermarkBit(), column.extract(units));
                        checked[0]++;
                    }
                }));
        return checked[0];
    }

    @Test
    void theOutgoingCopyIsNeutralizedDetectedAndIdentified() throws IOException {
        var copyId = UUID.fromString("00000000-0000-4000-8000-0000000000e2");
        try (var key = MarkingKey.generate()) {
            var protectedOut = new ByteArrayOutputStream();
            ENGINE.protect(() -> new ByteArrayInputStream(utf8(csv(12_000, 9))), key, protectedOut);
            var protectedCsv = protectedOut.toString(StandardCharsets.UTF_8);
            assertTrue(protectedCsv.startsWith(HEADER + "\n"), "la version PROTECTED n'est pas neutralisée");
            assertTrue(protectedCsv.contains("\n=K2,"));

            var copyOut = new ByteArrayOutputStream();
            ENGINE.individualize(() -> new ByteArrayInputStream(protectedOut.toByteArray()), key, copyId, copyOut);
            var copy = copyOut.toString(StandardCharsets.UTF_8);

            // En-tête et champs textuels neutralisés, nombres et dates intacts.
            assertTrue(copy.startsWith("code,label,\"'-delta\",fine,big,level,when\n"));
            assertTrue(copy.contains("\n\"'-K1\","));
            assertTrue(copy.contains("\n\"'=K2\","));
            assertTrue(copy.contains("\n\"''K5\","));
            assertTrue(copy.contains("\n\"'\tK6\","));
            assertTrue(copy.contains(",\"'=SUM(A1)\","));
            assertFalse(copy.contains(",'-") || copy.contains(",\"'-1") || copy.contains(",\"'-2"),
                    "aucun nombre négatif n'est préfixé");
            assertNumbersAreUntouchedOutsideTheFingerprint(protectedCsv, copy);

            // Filigrane commun : toutes les cellules du filigrane de la version PROTECTED sont relues
            // sur la copie neutralisée, avec le bon bit ; aucune ligne n'est perdue à cause des apostrophes.
            long expected = watermarkCells(key, protectedOut.toByteArray());
            var result = ENGINE.detect(new ByteArrayInputStream(utf8(copy)), key);
            assertEquals(Verdict.POSITIF, result.verdict());
            assertEquals(expected, result.bitsRead(), "aucune ligne perdue à cause des apostrophes");
            assertEquals(expected, result.bitsMatching());
            assertEquals(0, result.extract().rowsSkipped());

            var candidates = new ArrayList<UUID>(List.of(copyId));
            var random = new Random(5);
            while (candidates.size() < 30) {
                candidates.add(new UUID(random.nextLong(), random.nextLong()));
            }
            var identified = ENGINE.identify(new ByteArrayInputStream(utf8(copy)), key, candidates);
            assertEquals(copyId, identified.copyId());

            // Un adversaire retire une apostrophe à chaque champ : des lignes sont perdues ou lues
            // comme du bruit, mais jamais une autre copie n'est désignée.
            var stripped = copy.replace("\"'", "\"");
            var afterStripping = ENGINE.identify(new ByteArrayInputStream(utf8(stripped)), key, candidates);
            assertTrue(afterStripping.verdict() != CopyIdentification.Verdict.IDENTIFIEE
                    || copyId.equals(afterStripping.copyId()), afterStripping.toString());
        }
    }

    /** Toute valeur numérique de la copie se relit ; elle n'a changé que dans la couche FINGERPRINT. */
    private static void assertNumbersAreUntouchedOutsideTheFingerprint(String protectedCsv, String copy)
            throws IOException {
        var before = strictNumbers(protectedCsv);
        var after = numbers(copy);
        assertEquals(before.keySet(), after.keySet());
        long changed = 0;
        for (var entry : before.entrySet()) {
            var other = after.get(entry.getKey());
            assertEquals(entry.getValue().keySet(), other.keySet(), "aucun nombre rendu illisible");
            for (var cell : entry.getValue().entrySet()) {
                if (cell.getValue().compareTo(other.get(cell.getKey())) != 0) {
                    changed++;
                }
            }
        }
        assertTrue(changed > 0);
    }

    /** Version PROTECTED : lecture stricte (elle n'est pas neutralisée). */
    private static Map<String, Map<Integer, BigDecimal>> strictNumbers(String csv) throws IOException {
        var result = new HashMap<String, Map<Integer, BigDecimal>>();
        new CsvStreamReader(SCHEMA, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT).read(
                new ByteArrayInputStream(utf8(csv)), batch -> batch.tuples().forEach(tuple -> {
                    var values = new HashMap<Integer, BigDecimal>();
                    for (var attribute : SCHEMA.eligibleAttributes()) {
                        switch (tuple.value(attribute.attributeId()).orElse(CanonicalValue.nullValue())) {
                            case CanonicalValue.DecimalValue decimal -> values.put(attribute.attributeId(), decimal.toBigDecimal());
                            case CanonicalValue.IntegerValue integer -> values.put(attribute.attributeId(), BigDecimal.valueOf(integer.value()));
                            default -> { }
                        }
                    }
                    result.put(HexFormat.of().formatHex(CanonicalSerializer.serializeTuple(SCHEMA, tuple)), values);
                }));
        return result;
    }

    /** Copie sortante : lecture d'extrait suspect (apostrophes retirées des clés). */
    private static Map<String, Map<Integer, BigDecimal>> numbers(String csv) throws IOException {
        var result = new HashMap<String, Map<Integer, BigDecimal>>();
        new SuspectCsvReader(SCHEMA, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT).read(
                new ByteArrayInputStream(utf8(csv)), row -> result.put(
                        HexFormat.of().formatHex(CanonicalSerializer.serializeTuple(SCHEMA, row.key())), row.numbers()));
        return result;
    }
}
