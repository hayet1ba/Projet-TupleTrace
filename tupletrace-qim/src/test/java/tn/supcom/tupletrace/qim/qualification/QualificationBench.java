package tn.supcom.tupletrace.qim.qualification;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.DetectionResult;
import tn.supcom.tupletrace.qim.detect.Verdict;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.engine.SealCipher;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.testing.SyntheticSensors;

import java.io.BufferedOutputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryPoolMXBean;
import java.lang.management.MemoryType;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Banc de qualification scientifique et de performance du moteur (docs/qualification-scientifique.md).
 * Hors du build normal : il ne tourne qu'avec {@code -Dqualification=true}, par exemple
 * <pre>./mvnw -pl tupletrace-qim test -Dtest=QualificationBench -Dqualification=true -DargLine=-Xmx256m</pre>
 * Chaque mesure s'affiche sur une ligne {@code QUAL|...} au format d'un tableau markdown. Clés tirées par
 * des graines fixes (MarkingKey.of) : les mesures sont reproductibles.
 */
class QualificationBench {
    private static final TupleTraceEngine ENGINE = new TupleTraceEngine(SyntheticSensors.SCHEMA, CsvFormat.COMMA_DOT,
            CsvLimits.DEFAULT, MarkingParameters.DEFAULT);
    private static final int ROWS = 20_000;

    @TempDir static Path directory;

    @BeforeAll
    static void onlyOnDemand() {
        assumeTrue(Boolean.getBoolean("qualification"), "banc lancé seulement avec -Dqualification=true");
    }

    // ------------------------------------------------------------------------------------ H0 : faux positifs

    /**
     * Données non marquées, 1 000 clés : sous H0 les bits relus sont au hasard. On compte les p-valeurs sous
     * plusieurs seuils (calibration du test) et les verdicts POSITIF (faux positifs).
     */
    @Test
    void falsePositivesAndCalibrationUnderH0() throws IOException {
        String unmarked = SyntheticSensors.csv(ROWS, 5);
        String marked;
        try (var owner = key(999)) {
            marked = protect(unmarked, owner);
        }
        print("| Données | Clés | p < 0,05 | p < 0,01 | p < 0,001 | POSITIF (p < 1e-6) | INDETERMINE | n moyen |");
        print("|---|---|---|---|---|---|---|---|");
        for (var data : List.of(new String[] {"non marquées", unmarked}, new String[] {"marquées par une autre clé", marked})) {
            int keys = 1_000;
            int[] below = new int[4];
            var verdicts = new EnumMap<Verdict, Integer>(Verdict.class);
            long bits = 0;
            for (int i = 0; i < keys; i++) {
                try (var key = key(10_000 + i)) {
                    var result = detect(data[1], key);
                    verdicts.merge(result.verdict(), 1, Integer::sum);
                    bits += result.bitsRead();
                    double p = result.pValue();
                    if (p < 0.05) below[0]++;
                    if (p < 0.01) below[1]++;
                    if (p < 0.001) below[2]++;
                    if (p < 1e-6) below[3]++;
                }
            }
            print("| %s | %d | %s | %s | %s | %d | %d | %.0f |", data[0], keys, share(below[0], keys),
                    share(below[1], keys), share(below[2], keys), verdicts.getOrDefault(Verdict.POSITIF, 0),
                    verdicts.getOrDefault(Verdict.INDETERMINE, 0), bits / (double) keys);
        }
    }

    // ------------------------------------------------------------------------------------ robustesse

    /** 30 jeux marqués (30 clés) ; pour chaque transformation, verdicts et statistiques médianes. */
    @Test
    void robustnessToTransformations() throws IOException {
        int keys = 30;
        var marked = new ArrayList<String>();
        for (int i = 0; i < keys; i++) {
            try (var key = key(i)) {
                marked.add(protect(SyntheticSensors.csv(ROWS, 100 + i), key));
            }
        }
        print("| Transformation (jeu de 20 000 lignes, γ = 5) | POSITIF | NEGATIF | INDETERMINE | n médian | k/n médian | log10 p médian |");
        print("|---|---|---|---|---|---|---|");
        for (var transformation : Transformations.catalogue(7)) {
            var verdicts = new EnumMap<Verdict, Integer>(Verdict.class);
            var n = new ArrayList<Long>();
            var ratio = new ArrayList<Double>();
            var log10 = new ArrayList<Double>();
            for (int i = 0; i < keys; i++) {
                try (var key = key(i)) {
                    var result = detect(transformation.apply().apply(marked.get(i)), key);
                    verdicts.merge(result.verdict(), 1, Integer::sum);
                    n.add(result.bitsRead());
                    ratio.add(result.bitsRead() == 0 ? 0 : result.bitsMatching() / (double) result.bitsRead());
                    log10.add(result.log10PValue());
                }
            }
            print("| %s | %d/%d | %d | %d | %d | %.2f | %.1f |", transformation.name(),
                    verdicts.getOrDefault(Verdict.POSITIF, 0), keys, verdicts.getOrDefault(Verdict.NEGATIF, 0),
                    verdicts.getOrDefault(Verdict.INDETERMINE, 0), median(n), medianDouble(ratio), medianDouble(log10));
        }

        print("");
        print("| Lignes dans l'extrait | POSITIF | INDETERMINE | NEGATIF | n médian |");
        print("|---|---|---|---|---|");
        for (int size : new int[] {50, 100, 200, 300, 500, 1_000, 2_000}) {
            var verdicts = new EnumMap<Verdict, Integer>(Verdict.class);
            var n = new ArrayList<Long>();
            for (int i = 0; i < keys; i++) {
                try (var key = key(i)) {
                    var result = detect(Transformations.first(marked.get(i), size, 11 + i), key);
                    verdicts.merge(result.verdict(), 1, Integer::sum);
                    n.add(result.bitsRead());
                }
            }
            print("| %d | %d/%d | %d | %d | %d |", size, verdicts.getOrDefault(Verdict.POSITIF, 0), keys,
                    verdicts.getOrDefault(Verdict.INDETERMINE, 0), verdicts.getOrDefault(Verdict.NEGATIF, 0), median(n));
        }
    }

    // ------------------------------------------------------------------------------------ attribution

    /**
     * 5 jeux, 30 copies chacun (le maximum OM-2) : identification sur des extraits de 20 % et 5 %, un innocent
     * (la vraie copie retirée des candidats) et une collusion de deux copies.
     */
    @Test
    void attributionAmongThirtyCopies() throws IOException {
        int datasets = 5;
        int copies = CopyIdentification.MAX_CANDIDATES;
        int[] right20 = new int[2];
        int[] right5 = new int[2];
        int[] innocent = new int[3];
        int[] collusion = new int[4];
        for (int d = 0; d < datasets; d++) {
            try (var key = key(500 + d)) {
                String protectedCsv = protect(SyntheticSensors.csv(ROWS, 600 + d), key);
                var ids = new ArrayList<UUID>();
                var texts = new ArrayList<String>();
                for (int c = 0; c < copies; c++) {
                    var id = new UUID(d, c + 1L);
                    ids.add(id);
                    texts.add(individualize(protectedCsv, key, id));
                }
                for (int c = 0; c < copies; c++) {
                    count(right20, identify(Transformations.sample(texts.get(c), 0.20, c), key, ids), ids.get(c));
                    count(right5, identify(Transformations.sample(texts.get(c), 0.05, c), key, ids), ids.get(c));
                    var others = new ArrayList<>(ids);
                    others.remove(c);
                    var result = identify(Transformations.sample(texts.get(c), 0.20, c), key, others);
                    innocent[result.verdict().ordinal()]++;
                    String mix = Transformations.sample(alternate(texts.get(c), texts.get((c + 1) % copies)), 0.20, c);
                    var mixed = identify(mix, key, ids);
                    if (mixed.verdict() != CopyIdentification.Verdict.IDENTIFIEE) {
                        collusion[mixed.verdict() == CopyIdentification.Verdict.INDETERMINE ? 2 : 3]++;
                    } else if (mixed.copyId().equals(ids.get(c)) || mixed.copyId().equals(ids.get((c + 1) % copies))) {
                        collusion[0]++;
                    } else {
                        collusion[1]++;
                    }
                }
            }
        }
        int trials = datasets * copies;
        print("| Cas (%d extraits, 30 candidats, α = 1e-3) | Bonne copie | Autre copie accusée | Pas de conclusion |", trials);
        print("|---|---|---|---|");
        print("| Extrait 20 %% d'une copie | %d | %d | %d |", right20[0], right20[1], trials - right20[0] - right20[1]);
        print("| Extrait 5 %% d'une copie | %d | %d | %d |", right5[0], right5[1], trials - right5[0] - right5[1]);
        print("| Vraie copie absente des candidats (innocents seulement) | — | %d | %d (NON_IDENTIFIEE %d, INDETERMINE %d) |",
                innocent[CopyIdentification.Verdict.IDENTIFIEE.ordinal()],
                innocent[CopyIdentification.Verdict.NON_IDENTIFIEE.ordinal()]
                        + innocent[CopyIdentification.Verdict.INDETERMINE.ordinal()],
                innocent[CopyIdentification.Verdict.NON_IDENTIFIEE.ordinal()],
                innocent[CopyIdentification.Verdict.INDETERMINE.ordinal()]);
        print("| Collusion de 2 copies (une ligne sur deux), extrait 20 %% | %d complice(s) désigné(s) | %d innocent(s) | %d INDETERMINE, %d NON_IDENTIFIEE |",
                collusion[0], collusion[1], collusion[2], collusion[3]);
    }

    // ------------------------------------------------------------------------------------ distorsion

    @Test
    void distortion() throws IOException {
        String original = SyntheticSensors.csv(100_000, 41);
        try (var key = key(41)) {
            var out = new ByteArrayOutputStream();
            var protection = ENGINE.protect(() -> stream(original), key, out);
            var copy = new ByteArrayOutputStream();
            var individualization = ENGINE.individualize(() -> new ByteArrayInputStream(out.toByteArray()), key,
                    UUID.randomUUID(), copy);
            print("| Étape | Colonne (pas, tolérance) | Cellules marquées | Modifiées | Écart max | Écart moyen | Δ moyenne | Δ variance relative |");
            print("|---|---|---|---|---|---|---|---|");
            for (var step : List.of(new Object[] {"protection", protection.quality()},
                    new Object[] {"empreinte (copie)", individualization.quality()})) {
                for (var column : ((tn.supcom.tupletrace.qim.engine.QualityReport) step[1]).columns()) {
                    var attribute = SyntheticSensors.SCHEMA.attribute(column.attributeId()).orElseThrow();
                    print("| %s | %s (%s, %s) | %d | %d | %s | %s | %.5f | %.2e |", step[0], column.name(),
                            attribute.step().toPlainString(), attribute.tolerance().toPlainString(),
                            column.markedCells(), column.changedCells(), column.maxAbsoluteError().toPlainString(),
                            column.meanAbsoluteError().setScale(4, java.math.RoundingMode.HALF_EVEN).toPlainString(),
                            column.meanAfter() - column.meanBefore(),
                            (column.varianceAfter() - column.varianceBefore()) / column.varianceBefore());
                }
            }
        }
    }

    // ------------------------------------------------------------------------------------ performance

    /**
     * Temps, débit et pic de mémoire du tas, sur des fichiers lus et écrits en flux. Lancer avec
     * {@code -DargLine=-Xmx256m} : un fichier de ~45 Mo est traité sans jamais être chargé en entier.
     */
    @Test
    void performanceAndMemory() throws IOException {
        long maxHeap = Runtime.getRuntime().maxMemory();
        print("Tas maximal de la JVM : %d Mio", maxHeap / (1024 * 1024));
        print("| Lignes | Taille | Opération | Durée | Débit | Pic du tas |");
        print("|---|---|---|---|---|---|");
        byte[] sealContent = new byte[SealCipher.PLAINTEXT_BYTES];
        new Random(3).nextBytes(sealContent);
        for (int rows : new int[] {100_000, 999_000}) {     // 999 000 : sous la borne d'un million de lignes
            Path original = directory.resolve("original-" + rows + ".csv");
            writeSynthetic(original, rows);
            Path protectedFile = directory.resolve("protected-" + rows + ".csv");
            Path copyFile = directory.resolve("copy-" + rows + ".csv");
            long bytes = Files.size(original);
            String size = String.format(Locale.ROOT, "%.1f Mo", bytes / 1e6);
            UUID copyId = UUID.randomUUID();
            var candidates = new ArrayList<UUID>(List.of(copyId));
            for (int i = 1; i < CopyIdentification.MAX_CANDIDATES; i++) {
                candidates.add(UUID.randomUUID());
            }
            try (var key = key(77)) {
                var seal = new String[1];
                measure(rows, size, bytes, "protection avec sceau (2 passes)", () -> {
                    try (var out = new BufferedOutputStream(Files.newOutputStream(protectedFile))) {
                        seal[0] = ENGINE.protect(() -> Files.newInputStream(original), key, out, sealContent)
                                .seal().status().name();
                    }
                });
                print("|  |  | (sceau : %s) |  |  |  |", seal[0]);
                measure(rows, size, bytes, "individualisation (2 passes)", () -> {
                    try (var out = new BufferedOutputStream(Files.newOutputStream(copyFile))) {
                        ENGINE.individualize(protectedFile, key, copyId, out);
                    }
                });
                measure(rows, size, bytes, "détection du filigrane", () -> {
                    try (var in = Files.newInputStream(copyFile)) {
                        ENGINE.detect(in, key);
                    }
                });
                measure(rows, size, bytes, "identification (30 candidats)", () -> {
                    try (var in = Files.newInputStream(copyFile)) {
                        ENGINE.identify(in, key, candidates);
                    }
                });
                measure(rows, size, bytes, "lecture du sceau", () -> {
                    try (var in = Files.newInputStream(copyFile)) {
                        ENGINE.readSeal(in, key);
                    }
                });
            }
            for (var file : List.of(original, protectedFile, copyFile)) {
                Files.deleteIfExists(file);
            }
        }
    }

    // ------------------------------------------------------------------------------------ outils

    @FunctionalInterface
    private interface Operation {
        void run() throws IOException;
    }

    private static void measure(int rows, String size, long bytes, String name, Operation operation) throws IOException {
        List<MemoryPoolMXBean> heap = ManagementFactory.getMemoryPoolMXBeans().stream()
                .filter(pool -> pool.getType() == MemoryType.HEAP).toList();
        System.gc();
        heap.forEach(MemoryPoolMXBean::resetPeakUsage);
        long start = System.nanoTime();
        operation.run();
        double seconds = (System.nanoTime() - start) / 1e9;
        long peak = heap.stream().mapToLong(pool -> pool.getPeakUsage().getUsed()).sum();
        print("| %,d | %s | %s | %.2f s | %,.0f lignes/s (%.1f Mo/s) | %d Mio |", rows, size, name, seconds,
                rows / seconds, bytes / 1e6 / seconds, peak / (1024 * 1024));
    }

    /** Même format que SyntheticSensors, écrit en flux (jamais tout le fichier en mémoire). */
    private static void writeSynthetic(Path file, int rows) throws IOException {
        var random = new Random(9);
        try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(file), 1 << 16)) {
            out.write((SyntheticSensors.HEADER + "\n").getBytes(StandardCharsets.US_ASCII));
            for (int i = 0; i < rows; i++) {
                var temperature = i % 97 == 0 ? "" : BigDecimal.valueOf(random.nextInt(-4_000, 6_001), 2).toPlainString();
                String line = i + ",S" + random.nextInt(20) + ",2026-"
                        + String.format(Locale.ROOT, "%02d-%02d", 1 + random.nextInt(12), 1 + random.nextInt(28))
                        + "," + temperature + "," + BigDecimal.valueOf(random.nextInt(0, 10_001), 2).toPlainString()
                        + "," + random.nextInt(-50, 501) + ",note-" + i + "\n";
                out.write(line.getBytes(StandardCharsets.US_ASCII));
            }
        }
    }

    private static MarkingKey key(long seed) {
        byte[] bytes = new byte[MarkingKey.LENGTH];
        new Random(seed).nextBytes(bytes);
        return MarkingKey.of(bytes);
    }

    private static String protect(String csv, MarkingKey key) throws IOException {
        var out = new ByteArrayOutputStream();
        ENGINE.protect(() -> stream(csv), key, out);
        return out.toString(StandardCharsets.UTF_8);
    }

    private static String individualize(String protectedCsv, MarkingKey key, UUID copyId) throws IOException {
        var out = new ByteArrayOutputStream();
        ENGINE.individualize(() -> stream(protectedCsv), key, copyId, out);
        return out.toString(StandardCharsets.UTF_8);
    }

    private static DetectionResult detect(String csv, MarkingKey key) throws IOException {
        return ENGINE.detect(stream(csv), key);
    }

    private static CopyIdentification identify(String csv, MarkingKey key, List<UUID> candidates) throws IOException {
        return ENGINE.identify(stream(csv), key, candidates);
    }

    /** [bonne copie, autre copie accusée] ; le reste = pas de conclusion. */
    private static void count(int[] tally, CopyIdentification result, UUID truth) {
        if (result.verdict() == CopyIdentification.Verdict.IDENTIFIEE) {
            tally[result.copyId().equals(truth) ? 0 : 1]++;
        }
    }

    /** Une ligne de chaque copie à tour de rôle (même ordre de lignes dans les deux copies). */
    private static String alternate(String first, String second) {
        var a = first.split("\n");
        var b = second.split("\n");
        var out = new StringBuilder(a[0]).append('\n');
        for (int i = 1; i < a.length; i++) {
            out.append(i % 2 == 0 ? a[i] : b[i]).append('\n');
        }
        return out.toString();
    }

    private static ByteArrayInputStream stream(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String share(int count, int total) {
        return String.format(Locale.ROOT, "%d (%.1f %%)", count, 100.0 * count / total);
    }

    private static long median(List<Long> values) {
        var sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        return sorted.get(sorted.size() / 2);
    }

    private static double medianDouble(List<Double> values) {
        var sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        return sorted.get(sorted.size() / 2);
    }

    private static void print(String format, Object... arguments) {
        System.out.println("QUAL|" + String.format(Locale.ROOT, format, arguments));
    }
}
