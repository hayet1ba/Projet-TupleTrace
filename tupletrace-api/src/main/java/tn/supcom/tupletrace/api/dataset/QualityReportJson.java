package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.domain.dataset.NewDatasetProtection;
import tn.supcom.tupletrace.qim.engine.QualityReport;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Rapport de qualité (BF-WM-02) tel qu'il est stocké et renvoyé : comptes de cellules marquées et
 * modifiées, écarts maximal et moyen, moyenne et variance avant et après, par colonne.
 *
 * <p>Les extrêmes du {@link QualityReport} (minBefore, maxBefore, minAfter, maxAfter) n'y entrent
 * jamais : ce sont de vraies valeurs de tuples, qui seraient en clair en base et dans les réponses
 * alors que le contenu est chiffré sur disque. La base les refuse aussi (CHECK de V12), à toute
 * profondeur ; à la relecture, {@link #stored(String)} les retire encore par prudence.
 */
final class QualityReportJson {
    static final Set<String> FORBIDDEN_KEYS = Set.of("minBefore", "maxBefore", "minAfter", "maxAfter");

    private QualityReportJson() {}

    /** Le rapport du moteur, réduit aux champs autorisés, dans un ordre stable. */
    static Map<String, Object> of(QualityReport report) {
        var root = new LinkedHashMap<String, Object>();
        root.put("tuples", report.tuples());
        root.put("selectedRows", report.selectedRows());
        root.put("watermarkRows", report.watermarkRows());
        root.put("markedCells", report.markedCells());
        root.put("skippedNullCells", report.skippedNullCells());
        var columns = new ArrayList<Object>();
        for (var column : report.columns()) {
            var entry = new LinkedHashMap<String, Object>();
            entry.put("attributeId", column.attributeId());
            entry.put("name", column.name());
            entry.put("values", column.values());
            entry.put("markedCells", column.markedCells());
            entry.put("changedCells", column.changedCells());
            entry.put("maxAbsoluteError", column.maxAbsoluteError());
            entry.put("meanAbsoluteError", column.meanAbsoluteError());
            entry.put("meanBefore", column.meanBefore());
            entry.put("meanAfter", column.meanAfter());
            entry.put("varianceBefore", column.varianceBefore());
            entry.put("varianceAfter", column.varianceAfter());
            columns.add(entry);
        }
        root.put("columns", columns);
        return root;
    }

    /** Texte JSON à enregistrer ; refuse un rapport qui dépasserait la borne de la base (64 Kio). */
    static String text(Map<String, Object> report) {
        String json = JsonText.write(withoutForbiddenKeys(report));
        if (json.getBytes(StandardCharsets.UTF_8).length > NewDatasetProtection.MAX_REPORT_BYTES) {
            throw new DatasetProtectionException(DatasetProtectionException.Reason.UNAVAILABLE,
                    "rapport de qualité au-delà de 64 Kio");
        }
        return json;
    }

    /** Relit un rapport enregistré (JSON strict et borné) pour le renvoyer, sans clé interdite. */
    static Object stored(String json) {
        return withoutForbiddenKeys(new ImportConfigParser.StrictJson(json).document());
    }

    /** Copie de {@code value} sans les clés interdites, à toute profondeur. */
    static Object withoutForbiddenKeys(Object value) {
        if (value instanceof Map<?, ?> object) {
            var copy = new LinkedHashMap<String, Object>();
            object.forEach((key, child) -> {
                if (!FORBIDDEN_KEYS.contains(String.valueOf(key))) {
                    copy.put(String.valueOf(key), withoutForbiddenKeys(child));
                }
            });
            return copy;
        }
        if (value instanceof List<?> list) {
            var copy = new ArrayList<Object>(list.size());
            list.forEach(child -> copy.add(withoutForbiddenKeys(child)));
            return copy;
        }
        return value;
    }
}
