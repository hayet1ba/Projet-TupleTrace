package tn.supcom.tupletrace.qim;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.canonical.CanonicalSerializer;
import tn.supcom.tupletrace.qim.canonical.CanonicalTuple;
import tn.supcom.tupletrace.qim.canonical.CanonicalValue.IntegerValue;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.CopyIdentification.Reason;
import tn.supcom.tupletrace.qim.detect.DetectionResult;
import tn.supcom.tupletrace.qim.detect.Verdict;
import tn.supcom.tupletrace.qim.engine.FingerprintPlanner;
import tn.supcom.tupletrace.qim.engine.Layer;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.engine.MarkingRefusedException;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.testing.SyntheticSensors;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Copies individualisées (couche FINGERPRINT) et identification d'une copie. Données entièrement
 * synthétiques, graines fixes : chaque test est déterministe.
 */
class IndividualizationTest {
    private static final int ROWS = 20_000;
    private static final TupleTraceEngine ENGINE = new TupleTraceEngine(
            SyntheticSensors.SCHEMA, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, MarkingParameters.DEFAULT);
    private static final UUID COPY_A = UUID.fromString("00000000-0000-4000-8000-00000000000a");
    private static final UUID COPY_B = UUID.fromString("00000000-0000-4000-8000-00000000000b");
    private static final UUID COPY_C = UUID.fromString("00000000-0000-4000-8000-00000000000c");
    /** Colonnes ELIGIBLE du jeu synthétique : position dans la ligne et pas δ. */
    private static final int[] ELIGIBLE = {3, 4, 5};
    private static final BigDecimal[] STEP = {new BigDecimal("0.01"), new BigDecimal("0.02"), BigDecimal.ONE};

    private static MarkingKey key;
    private static FingerprintPlanner planner;
    private static String original;
    private static String protectedCsv;
    private static Copy copyA;
    private static Copy copyB;
    private static Copy copyC;

    private record Copy(String text, TupleTraceEngine.Individualization info) {}

    @BeforeAll
    static void prepare() throws IOException {
        var bytes = new byte[MarkingKey.LENGTH];
        new Random(42).nextBytes(bytes);
        key = MarkingKey.of(bytes);
        planner = new FingerprintPlanner(key, SyntheticSensors.SCHEMA, MarkingParameters.DEFAULT);
        original = SyntheticSensors.csv(ROWS, 21);
        protectedCsv = protect(original);
        copyA = individualize(protectedCsv, COPY_A, key);
        copyB = individualize(protectedCsv, COPY_B, key);
        copyC = individualize(protectedCsv, COPY_C, key);
    }

    @AfterAll
    static void eraseKey() {
        key.close();
    }

    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static String protect(String csv) throws IOException {
        var out = new ByteArrayOutputStream();
        ENGINE.protect(() -> new ByteArrayInputStream(utf8(csv)), key, out);
        return out.toString(StandardCharsets.UTF_8);
    }

    private static Copy individualize(String source, UUID copy, MarkingKey with) throws IOException {
        var out = new ByteArrayOutputStream();
        var info = ENGINE.individualize(() -> new ByteArrayInputStream(utf8(source)), with, copy, out);
        return new Copy(out.toString(StandardCharsets.UTF_8), info);
    }

    private static DetectionResult detect(String csv) throws IOException {
        return ENGINE.detect(new ByteArrayInputStream(utf8(csv)), key);
    }

    private static CopyIdentification identify(String csv, List<UUID> candidates) throws IOException {
        return ENGINE.identify(new ByteArrayInputStream(utf8(csv)), key, candidates);
    }

    private static List<String[]> rows(String csv) {
        return csv.lines().skip(1).map(line -> line.split(",", -1)).toList();
    }

    private static String join(List<String[]> rows) {
        return rows.stream().map(f -> String.join(",", f))
                .collect(Collectors.joining("\n", SyntheticSensors.HEADER + "\n", "\n"));
    }

    private static byte[] identity(String recordId) {
        return CanonicalSerializer.serializeTuple(SyntheticSensors.SCHEMA,
                CanonicalTuple.of(Map.of(1, new IntegerValue(Long.parseLong(recordId)))));
    }

    /** 29 identifiants tirés avec une graine fixe, plus {@code copy} à une place tirée elle aussi. */
    private static List<UUID> candidatesWith(UUID copy, long seed) {
        var random = new Random(seed);
        var list = new ArrayList<UUID>();
        while (list.size() < 29) {
            list.add(new UUID(random.nextLong(), random.nextLong()));
        }
        list.add(random.nextInt(30), copy);
        return list;
    }

    /** Extrait mélangé d'une fraction des lignes, chaque ligne passée par {@code transform}. */
    private static String extract(List<String[]> rows, double fraction, long seed,
                                  BiFunction<String[], Random, String[]> transform) {
        var shuffled = new ArrayList<>(rows);
        Collections.shuffle(shuffled, new Random(seed));
        var random = new Random(seed + 1);
        var kept = shuffled.subList(0, (int) (rows.size() * fraction)).stream()
                .map(f -> transform.apply(f.clone(), random)).toList();
        return join(kept);
    }

    /** Bruit uniforme strictement inférieur à δ/2 sur la température et l'humidité. */
    private static String[] smallNoise(String[] f, Random random) {
        if (!f[3].isEmpty()) {
            f[3] = new BigDecimal(f[3]).add(BigDecimal.valueOf(random.nextInt(-4, 5), 3)).toPlainString();
        }
        f[4] = new BigDecimal(f[4]).add(BigDecimal.valueOf(random.nextInt(-9, 10), 3)).toPlainString();
        return f;
    }

    private static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(utf8(text)));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException(unavailable);
        }
    }

    private static boolean differ(String left, String right) {
        if (left.isEmpty() || right.isEmpty()) {
            return !left.equals(right);
        }
        return new BigDecimal(left).compareTo(new BigDecimal(right)) != 0;
    }

    @Test
    void twoCopiesDifferOnlyInFingerprintCellsAndNoCellIsModifiedTwice() {
        var originalRows = rows(original);
        var protectedRows = rows(protectedCsv);
        var copies = List.of(rows(copyA.text()), rows(copyB.text()), rows(copyC.text()));
        long differencesAB = 0;
        long fingerprintCells = 0;
        for (int i = 0; i < ROWS; i++) {
            var o = originalRows.get(i);
            var p = protectedRows.get(i);
            var placement = planner.placementOf(identity(o[0]));
            for (int c = 0; c < ELIGIBLE.length; c++) {
                int at = ELIGIBLE[c];
                boolean chosen = placement.isPresent()
                        && placement.get().column().attributeId() == at + 1;   // attribute_id = position + 1
                if (differ(o[at], p[at])) {
                    assertTrue(chosen && placement.get().layer() == Layer.WATERMARK, "ligne " + i);
                }
                for (var copy : copies) {
                    var x = copy.get(i)[at];
                    if (differ(p[at], x)) {
                        assertTrue(chosen && placement.get().layer() == Layer.FINGERPRINT,
                                "seule la couche FINGERPRINT change, ligne " + i);
                    }
                    if (!x.isEmpty()) {
                        // Une seule modification par cellule depuis l'original : écart ≤ δ ≤ T.
                        assertTrue(new BigDecimal(x).subtract(new BigDecimal(o[at])).abs().compareTo(STEP[c]) <= 0,
                                "ligne " + i + ", colonne " + at);
                    }
                }
                if (differ(copies.get(0).get(i)[at], copies.get(1).get(i)[at])) {
                    differencesAB++;
                }
                if (chosen && placement.get().layer() == Layer.FINGERPRINT && !o[at].isEmpty()) {
                    fingerprintCells++;
                }
            }
            for (var copy : copies) {
                for (int at : new int[] {0, 1, 2, 6}) {
                    assertEquals(p[at], copy.get(i)[at], "colonnes CLE et INTERDIT intactes");
                }
            }
        }
        assertTrue(differencesAB > 0, "deux copies d'un même jeu diffèrent");
        assertNotEquals(copyA.text(), copyB.text());
        assertEquals(fingerprintCells, copyA.info().quality().markedCells());
        System.out.printf("%d cellules d'empreinte ; %d diffèrent entre les copies A et B%n", fingerprintCells, differencesAB);
    }

    @Test
    void theCommonWatermarkIsDetectedIdenticallyOnEveryCopy() throws IOException {
        var reference = detect(protectedCsv);
        assertEquals(Verdict.POSITIF, reference.verdict());
        for (var copy : List.of(copyA, copyB, copyC)) {
            var result = detect(copy.text());
            assertEquals(Verdict.POSITIF, result.verdict());
            assertEquals(reference.bitsRead(), result.bitsRead());
            assertEquals(reference.bitsMatching(), result.bitsMatching());
            assertEquals(reference.log10PValue(), result.log10PValue());
        }
        var extract = extract(rows(copyB.text()), 0.2, 5, IndividualizationTest::smallNoise);
        assertEquals(Verdict.POSITIF, detect(extract).verdict(), "extrait de 20 % bruité d'une copie");
    }

    @Test
    void reportAndHashesDescribeTheBytesActuallyWritten() {
        for (var copy : List.of(copyA, copyB)) {
            assertEquals(sha256(protectedCsv), copy.info().sourceSha256());
            assertEquals(sha256(copy.text()), copy.info().copySha256());
            var quality = copy.info().quality();
            assertEquals(ROWS, quality.tuples());
            assertTrue(quality.markedCells() > 0);
            for (int c = 0; c < ELIGIBLE.length; c++) {
                var column = quality.columns().get(c);
                assertTrue(column.maxAbsoluteError().compareTo(STEP[c]) <= 0, column.name());
            }
        }
        assertNotEquals(copyA.info().copySha256(), copyB.info().copySha256());
    }

    @Test
    void eachCopyIsIdentifiedByItsIdAndByNoOther() throws IOException {
        var whole = identify(copyA.text(), candidatesWith(COPY_A, 1));
        assertEquals(CopyIdentification.Verdict.IDENTIFIEE, whole.verdict());
        assertEquals(COPY_A, whole.copyId());
        assertEquals(64, whole.positionsDecided());
        assertEquals(0.0, whole.minorityShare());

        long seed = 10;
        for (var copy : List.of(copyA, copyB, copyC)) {
            var id = copy == copyA ? COPY_A : copy == copyB ? COPY_B : COPY_C;
            var extract = extract(rows(copy.text()), 0.2, seed++, IndividualizationTest::smallNoise);
            var result = identify(extract, candidatesWith(id, seed));
            assertEquals(CopyIdentification.Verdict.IDENTIFIEE, result.verdict(), result.toString());
            assertEquals(id, result.copyId());
            assertEquals(Reason.NONE, result.reason());
            for (var score : result.candidates()) {
                assertEquals(score.copyId().equals(id), score.pValue() < result.threshold(), score.toString());
            }
            // Le bon identifiant absent de la liste : personne n'est désigné.
            var others = new ArrayList<>(candidatesWith(id, seed));
            others.remove(id);
            others.add(id == COPY_A ? COPY_B : COPY_A);
            var nobody = identify(extract, others);
            assertEquals(CopyIdentification.Verdict.NON_IDENTIFIEE, nobody.verdict());
            assertNull(nobody.copyId());
        }
    }

    /**
     * Sous H0 (l'extrait ne vient d'aucun candidat), l'accord moyen d'un code avec le code relu est
     * de 50 % et un faux positif n'arrive qu'avec la probabilité α/N par candidat : sur 1 020
     * candidats, on en attend 0,03. Graine fixe : le test est déterministe.
     */
    @Test
    void candidatesThatAreNotTheSourceAgreeAboutHalfTheTimeAndAreNotIdentified() throws IOException {
        var extract = extract(rows(copyA.text()), 0.2, 77, IndividualizationTest::smallNoise);
        var random = new Random(2026);
        long agreements = 0;
        long positions = 0;
        int falsePositives = 0;
        for (int batch = 0; batch < 34; batch++) {
            var candidates = new ArrayList<UUID>();
            while (candidates.size() < CopyIdentification.MAX_CANDIDATES) {
                candidates.add(new UUID(random.nextLong(), random.nextLong()));
            }
            var result = identify(extract, candidates);
            assertNotEquals(CopyIdentification.Verdict.INDETERMINE, result.verdict());
            for (var score : result.candidates()) {
                agreements += score.matches();
                positions += result.positionsDecided();
                if (score.pValue() < result.threshold()) {
                    falsePositives++;
                }
            }
        }
        double meanAgreement = (double) agreements / positions;
        System.out.printf("H0 : accord moyen %.4f sur 1 020 candidats, %d faux positifs%n", meanAgreement, falsePositives);
        assertEquals(0.5, meanAgreement, 0.02);
        assertTrue(falsePositives <= 1, "attendu ≈ 0,03 faux positif ; obtenu " + falsePositives);
    }

    @Test
    void indeterminateCases() throws IOException {
        var tiny = extract(rows(copyA.text()), 0.0075, 3, (f, r) -> f);          // 150 lignes
        var result = identify(tiny, candidatesWith(COPY_A, 2));
        assertEquals(CopyIdentification.Verdict.INDETERMINE, result.verdict());
        assertEquals(Reason.INSUFFICIENT_POSITIONS, result.reason());
        assertTrue(result.positionsDecided() < CopyIdentification.MINIMUM_POSITIONS);

        var withoutKey = copyA.text().lines().map(line -> line.substring(line.indexOf(',') + 1))
                .collect(Collectors.joining("\n", "", "\n"));
        assertEquals(Reason.MISSING_KEY_COLUMN, identify(withoutKey, List.of(COPY_A)).reason());

        var twice = copyA.text().lines().map(line -> line + "," + line.split(",", -1)[3])
                .collect(Collectors.joining("\n"))
                .replaceFirst("note,temperature", "note,Temperature");
        assertEquals(Reason.AMBIGUOUS_HEADER, identify(twice, List.of(COPY_A)).reason());

        var none = identify(copyA.text(), List.of());
        assertEquals(CopyIdentification.Verdict.INDETERMINE, none.verdict());
        assertEquals(Reason.NO_CANDIDATE, none.reason());

        var tooMany = new ArrayList<>(candidatesWith(COPY_A, 4));
        tooMany.add(COPY_B);
        assertThrows(IllegalArgumentException.class, () -> identify(copyA.text(), tooMany));
        assertThrows(IllegalArgumentException.class, () -> identify(copyA.text(), List.of(COPY_A, COPY_A)));
        assertThrows(IllegalArgumentException.class,
                () -> identify(copyA.text(), Arrays.asList(COPY_A, null)));
    }

    @Test
    void aSourceThatIsNotProtectedWithThisKeyIsRefusedBeforeAnyByte() throws IOException {
        for (var source : List.of(original, protectedCsv)) {
            try (var otherKey = MarkingKey.generate()) {
                var with = source == original ? key : otherKey;
                var out = new ByteArrayOutputStream();
                var refused = assertThrows(MarkingRefusedException.class,
                        () -> ENGINE.individualize(() -> new ByteArrayInputStream(utf8(source)), with, COPY_A, out));
                assertEquals(MarkingRefusedException.Code.SOURCE_NOT_PROTECTED, refused.code());
                assertEquals("SOURCE_NOT_PROTECTED", refused.getMessage());
                assertEquals(0, out.size(), "aucun octet de copie");
            }
        }
    }

    @Test
    void aSourceThatChangesBetweenThePassesIsRefused() {
        var opened = new AtomicInteger();
        var changed = protectedCsv.replace("note-1\n", "note-X\n");
        var refused = assertThrows(MarkingRefusedException.class, () -> ENGINE.individualize(
                () -> new ByteArrayInputStream(utf8(opened.getAndIncrement() == 0 ? protectedCsv : changed)),
                key, COPY_A, new ByteArrayOutputStream()));
        assertEquals(MarkingRefusedException.Code.SOURCE_CHANGED, refused.code());
        assertEquals(2, opened.get());
    }

    /**
     * Mesure de la part de votes contraires selon l'altération de l'extrait, pour fixer le seuil
     * de CONFLICTING_VOTES. Dans tous les cas : aucun innocent n'est désigné.
     */
    @Test
    void measuresTheMinorityShareAndNeverAccusesAnInnocent() throws IOException {
        var a = rows(copyA.text());
        var b = rows(copyB.text());
        var c = rows(copyC.text());
        var candidates = new ArrayList<>(candidatesWith(COPY_A, 9));
        candidates.set(candidates.indexOf(COPY_A) == 0 ? 1 : 0, COPY_B);
        candidates.set(candidates.indexOf(COPY_A) == 2 ? 3 : 2, COPY_C);
        var colluders = List.of(COPY_A, COPY_B, COPY_C);

        var scenarios = new java.util.LinkedHashMap<String, List<String[]>>();
        scenarios.put("copie A seule", a);
        scenarios.put("copie A, 10 % des lignes retouchées au hasard", randomized(a, 0.10, 31));
        scenarios.put("copie A, 20 % des lignes retouchées au hasard", randomized(a, 0.20, 32));
        scenarios.put("mélange de A et B", mix(List.of(a, b), 33));
        scenarios.put("mélange de A, B et C", mix(List.of(a, b, c), 34));
        scenarios.put("copie A arrondie au dixième", rounded(a));

        var shares = new java.util.LinkedHashMap<String, Double>();
        for (var scenario : scenarios.entrySet()) {
            for (double fraction : new double[] {1.0, 0.2}) {
                var text = extract(scenario.getValue(), fraction, 40, IndividualizationTest::smallNoise);
                var result = identify(text, candidates);
                System.out.printf("%-48s %3.0f %% : part contraire %.3f, m = %d, verdict %s %s%n",
                        scenario.getKey(), fraction * 100, result.minorityShare(), result.positionsDecided(),
                        result.verdict(), result.reason());
                shares.put(scenario.getKey() + " " + fraction, result.minorityShare());
                if (result.verdict() == CopyIdentification.Verdict.IDENTIFIEE) {
                    assertTrue(colluders.contains(result.copyId()), "jamais un innocent");
                }
                if (scenario.getKey().equals("copie A seule")) {
                    assertEquals(COPY_A, result.copyId());
                    assertEquals(0.0, result.minorityShare());
                }
                if (scenario.getKey().startsWith("mélange")) {
                    assertNotEquals(CopyIdentification.Verdict.IDENTIFIEE, result.verdict(),
                            "un mélange de copies n'est jamais attribué à une seule");
                }
            }
        }
        double threshold = CopyIdentification.MAXIMUM_MINORITY_SHARE;
        assertTrue(shares.get("copie A, 10 % des lignes retouchées au hasard 1.0") < threshold);
        assertTrue(shares.get("mélange de A et B 1.0") > threshold);
    }

    /** Une fraction des lignes reçoit des valeurs tirées au hasard dans les colonnes ELIGIBLE. */
    private static List<String[]> randomized(List<String[]> rows, double fraction, long seed) {
        var random = new Random(seed);
        return rows.stream().map(f -> {
            var g = f.clone();
            if (random.nextDouble() < fraction) {
                g[3] = BigDecimal.valueOf(random.nextInt(-4_000, 6_001), 2).toPlainString();
                g[4] = BigDecimal.valueOf(random.nextInt(0, 10_001), 2).toPlainString();
                g[5] = Integer.toString(random.nextInt(-50, 501));
            }
            return g;
        }).toList();
    }

    /** Chaque ligne vient d'une des copies, tirée au hasard (collusion). */
    private static List<String[]> mix(List<List<String[]>> copies, long seed) {
        var random = new Random(seed);
        var mixed = new ArrayList<String[]>();
        for (int i = 0; i < copies.getFirst().size(); i++) {
            mixed.add(copies.get(random.nextInt(copies.size())).get(i));
        }
        return mixed;
    }

    /** Nettoyage par arrondi plus grossier que δ. */
    private static List<String[]> rounded(List<String[]> rows) {
        return rows.stream().map(f -> {
            var g = f.clone();
            for (int at : new int[] {3, 4}) {
                if (!g[at].isEmpty()) {
                    g[at] = new BigDecimal(g[at]).setScale(1, RoundingMode.HALF_UP).toPlainString();
                }
            }
            return g;
        }).toList();
    }

    @Test
    void oneHundredThousandRows() throws IOException {
        var source = SyntheticSensors.csv(100_000, 7);
        var protectedSource = protect(source);
        long start = System.nanoTime();
        var copy = individualize(protectedSource, COPY_A, key);
        long millis = (System.nanoTime() - start) / 1_000_000;

        assertEquals(Verdict.POSITIF, detect(copy.text()).verdict());
        start = System.nanoTime();
        var result = identify(copy.text(), candidatesWith(COPY_A, 100));
        long identifyMillis = (System.nanoTime() - start) / 1_000_000;
        assertEquals(COPY_A, result.copyId());
        assertEquals(64, result.positionsDecided());
        // Indication seulement : la mesure officielle (cible < 60 s sur 4 vCPU) se fait au jalon J2.
        System.out.printf("100 000 lignes individualisées (2 passes) en %d ms ; %d cellules d'empreinte, "
                        + "≈ %.0f par bit ; identification parmi 30 en %d ms%n",
                millis, copy.info().quality().markedCells(), copy.info().quality().markedCells() / 64.0, identifyMillis);
    }
}
