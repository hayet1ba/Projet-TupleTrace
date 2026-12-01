package tn.supcom.tupletrace.api.dataset;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.engine.QualityReport;
import tn.supcom.tupletrace.qim.engine.QualityReport.ColumnQuality;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class QualityReportJsonTest {

    private static ColumnQuality column(int id, String name) {
        return new ColumnQuality(id, name, 100, 20, 18, new BigDecimal("0.03"), new BigDecimal("0.015"),
                new BigDecimal("-12.50"), new BigDecimal("48.75"), new BigDecimal("-12.52"), new BigDecimal("48.77"),
                20.5, 20.501, 4.25, 4.2501);
    }

    private static QualityReport report(ColumnQuality... columns) {
        return new QualityReport(100, 21, 20, 20, 1, List.of(columns));
    }

    /** Vrai si une des clés interdites apparaît à n'importe quelle profondeur. */
    private static boolean hasForbiddenKey(Object value) {
        if (value instanceof Map<?, ?> map) {
            for (var entry : map.entrySet()) {
                if (QualityReportJson.FORBIDDEN_KEYS.contains(String.valueOf(entry.getKey())) || hasForbiddenKey(entry.getValue())) {
                    return true;
                }
            }
        }
        if (value instanceof List<?> list) {
            return list.stream().anyMatch(QualityReportJsonTest::hasForbiddenKey);
        }
        return false;
    }

    @Test
    void keepsTheBfWm02StatisticsAndNeverTheExtremes() {
        var json = QualityReportJson.of(report(column(3, "temperature")));
        assertEquals(List.of("tuples", "selectedRows", "watermarkRows", "markedCells", "skippedNullCells", "columns"),
                List.copyOf(json.keySet()));
        @SuppressWarnings("unchecked")
        var columnJson = (Map<String, Object>) ((List<?>) json.get("columns")).getFirst();
        assertEquals(List.of("attributeId", "name", "values", "markedCells", "changedCells", "maxAbsoluteError",
                "meanAbsoluteError", "meanBefore", "meanAfter", "varianceBefore", "varianceAfter"),
                List.copyOf(columnJson.keySet()));
        assertFalse(hasForbiddenKey(json));

        String text = QualityReportJson.text(json);
        for (var key : QualityReportJson.FORBIDDEN_KEYS) {
            assertFalse(text.contains(key), key);
        }
        for (var extreme : new String[] {"-12.5", "48.75", "48.77"}) {
            assertFalse(text.contains(extreme), "valeur de tuple " + extreme);
        }
        assertTrue(text.contains("\"maxAbsoluteError\":0.03"));
    }

    @Test
    void theStoredTextIsReadBackStrictlyAndFilteredAgain() {
        String text = QualityReportJson.text(QualityReportJson.of(report(column(3, "temp\"é\\rature"))));
        var reread = QualityReportJson.stored(text);
        assertEquals(text, JsonText.write(reread), "relu à l'identique");
        // Même si une ligne ancienne ou altérée contenait des extrêmes, ils ne ressortent jamais.
        var tampered = "{\"tuples\": 1, \"minBefore\": 3, \"columns\": [{\"name\": \"t\", \"maxAfter\": 9,"
                + " \"inner\": {\"minAfter\": 1}}]}";
        var filtered = QualityReportJson.stored(tampered);
        assertFalse(hasForbiddenKey(filtered));
        assertEquals("{\"tuples\":1,\"columns\":[{\"name\":\"t\",\"inner\":{}}]}", JsonText.write(filtered));
    }

    @Test
    void notANumberBecomesNullAndControlCharactersAreEscaped() {
        var nan = new ColumnQuality(1, "a\u0001b", 0, 0, 0, null, null, null, null, null, null,
                Double.NaN, Double.POSITIVE_INFINITY, Double.NaN, 1e-7);
        String text = QualityReportJson.text(QualityReportJson.of(report(nan)));
        assertTrue(text.contains("\"meanBefore\":null"));
        assertTrue(text.contains("\"meanAfter\":null"));
        assertTrue(text.contains("\"varianceAfter\":1.0E-7"));
        assertTrue(text.contains("a\\u0001b"));
        assertDoesNotThrow(() -> QualityReportJson.stored(text));
    }

    @Test
    void sixtyFourColumnsFitWithinTheDatabaseBound() {
        var columns = new ArrayList<ColumnQuality>();
        for (int i = 1; i <= 64; i++) {
            columns.add(column(i, "c".repeat(200 - String.valueOf(i).length()) + i));
        }
        String text = QualityReportJson.text(QualityReportJson.of(report(columns.toArray(ColumnQuality[]::new))));
        assertTrue(text.length() < 65_536, "longueur " + text.length());
    }

    @Test
    void anOversizedReportIsRefused() {
        var huge = Map.<String, Object>of("note", "x".repeat(70_000));
        var refusal = assertThrows(DatasetProtectionException.class, () -> QualityReportJson.text(huge));
        assertEquals(DatasetProtectionException.Reason.UNAVAILABLE, refusal.reason());
    }
}
