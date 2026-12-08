package tn.supcom.tupletrace.qim;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.TupleTraceEngine.SealOutcome;
import tn.supcom.tupletrace.qim.detect.SealReading;
import tn.supcom.tupletrace.qim.detect.Verdict;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.engine.SealCipher;
import tn.supcom.tupletrace.qim.engine.SealCodec;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.testing.SyntheticSensors;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Sceau d'intégrité (BF-STG-01, cahier des charges §6.3 et §6.4), données synthétiques, graines fixes.
 *
 * <p>Mesures faites pendant le lot (synthétique, 7 colonnes dont 3 ELIGIBLE) : il faut environ 13 000
 * cellules de sceau, soit ~200 000 lignes avec γ = 5 ou ~80 000 avec γ = 2. Sous ce seuil, le jeu est
 * protégé sans sceau. Quand le sceau est actif, il se relit sur un extrait de 70 % des lignes et est
 * refusé (jamais faux) sur un extrait de 50 %. Ici : γ = 2 et 80 000 lignes, pour un test rapide.
 */
class SealTest {
    private static final int ROWS = 80_000;
    private static final MarkingParameters GAMMA_2 = new MarkingParameters(2);
    private static final TupleTraceEngine ENGINE = new TupleTraceEngine(
            SyntheticSensors.SCHEMA, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, GAMMA_2);

    private static MarkingKey key;
    private static byte[] content;
    private static String original;
    private static String sealed;
    private static TupleTraceEngine.Protection sealedProtection;
    private static String unsealed;
    private static TupleTraceEngine.Protection unsealedProtection;

    @BeforeAll
    static void protect() throws IOException {
        var bytes = new byte[MarkingKey.LENGTH];
        new Random(77).nextBytes(bytes);
        key = MarkingKey.of(bytes);
        content = new byte[SealCipher.PLAINTEXT_BYTES];
        new Random(78).nextBytes(content);
        original = SyntheticSensors.csv(ROWS, 31);
        var out = new ByteArrayOutputStream();
        sealedProtection = ENGINE.protect(() -> stream(original), key, out, content);
        sealed = out.toString(StandardCharsets.UTF_8);
        var plain = new ByteArrayOutputStream();
        unsealedProtection = ENGINE.protect(() -> stream(original), key, plain);
        unsealed = plain.toString(StandardCharsets.UTF_8);
    }

    @AfterAll
    static void eraseKey() {
        key.close();
    }

    @Test
    void theSealIsEmbeddedAndRecoveredFromTheFullFile() throws IOException {
        var outcome = sealedProtection.seal();
        assertEquals(SealOutcome.Status.EMBEDDED, outcome.status());
        assertTrue(outcome.worstBlockErasures() <= SealCodec.ACTIVATION_MAX_ERASURES);
        var reading = ENGINE.readSeal(stream(sealed), key);
        assertEquals(SealReading.Status.RECOVERED, reading.status());
        assertArrayEquals(content, reading.content().orElseThrow());
        assertEquals(0, reading.correctedErrors(), "aucune cellule modifiée : aucune erreur");
    }

    @Test
    void theSealSurvivesRowAndColumnPermutationAndA70PercentExtract() throws IOException {
        var extract = sample(sealed, 0.70, 5, true);
        var reading = ENGINE.readSeal(stream(extract), key);
        assertEquals(SealReading.Status.RECOVERED, reading.status(), () -> describe(reading));
        assertArrayEquals(content, reading.content().orElseThrow());
    }

    @Test
    void aHalfExtractIsRefusedNeverMisread() throws IOException {
        var reading = ENGINE.readSeal(stream(sample(sealed, 0.50, 6, false)), key);
        assertNotEquals(SealReading.Status.RECOVERED, reading.status());
        assertTrue(reading.content().isEmpty());
    }

    /**
     * Cellules modifiées après coup : la température d'une partie des lignes prend 0,01 de plus, ce qui
     * inverse la parité si elle porte un bit. Avec γ = 2, chaque position reçoit ~4,7 votes : à 2 % de
     * lignes touchées, la majorité absorbe le bruit. À 15 %, des majorités basculent : Reed-Solomon
     * corrige ou refuse, mais ne rend jamais un faux contenu.
     */
    @Test
    void modifiedCellsAreAbsorbedOrCorrectedNeverMisread() throws IOException {
        var light = ENGINE.readSeal(stream(perturb(sealed, 0.02, 9)), key);
        assertEquals(SealReading.Status.RECOVERED, light.status(), () -> describe(light));
        assertArrayEquals(content, light.content().orElseThrow());

        var heavy = ENGINE.readSeal(stream(perturb(sealed, 0.15, 10)), key);
        System.out.println("Sceau, 15 % de lignes modifiées : " + describe(heavy));
        heavy.content().ifPresent(recovered -> assertArrayEquals(content, recovered));
    }

    @Test
    void noSealIsEverReadWithoutTheSealOrWithAnotherKey() throws IOException {
        for (var data : List.of(original, unsealed)) {
            var reading = ENGINE.readSeal(stream(data), key);
            assertNotEquals(SealReading.Status.RECOVERED, reading.status());
        }
        for (int i = 0; i < 3; i++) {
            try (var other = MarkingKey.generate()) {
                var reading = ENGINE.readSeal(stream(sealed), other);
                assertNotEquals(SealReading.Status.RECOVERED, reading.status());
                assertTrue(reading.content().isEmpty());
            }
        }
        // Même clé, autre jeu : l'AAD et les sous-clés lient le sceau à id_jeu.
        var otherDataset = new tn.supcom.tupletrace.qim.schema.DatasetSchema(UUID.randomUUID(), 1,
                SyntheticSensors.SCHEMA.attributes());
        var elsewhere = new TupleTraceEngine(otherDataset, CsvFormat.COMMA_DOT, CsvLimits.DEFAULT, GAMMA_2);
        assertNotEquals(SealReading.Status.RECOVERED, elsewhere.readSeal(stream(sealed), key).status());
    }

    @Test
    void theSealSurvivesIndividualizationAndKeepsTheWatermark() throws IOException {
        var copy = new ByteArrayOutputStream();
        ENGINE.individualize(() -> stream(sealed), key, UUID.randomUUID(), copy);
        var text = copy.toString(StandardCharsets.UTF_8);
        var reading = ENGINE.readSeal(stream(text), key);
        assertEquals(SealReading.Status.RECOVERED, reading.status(), "couches SEAL et FINGERPRINT disjointes");
        assertArrayEquals(content, reading.content().orElseThrow());
        assertEquals(Verdict.POSITIF, ENGINE.detect(stream(text), key).verdict());
    }

    @Test
    void theSealOnlyAddsItsOwnCellsWithinTolerance() {
        var withSeal = sealedProtection.quality();
        var without = unsealedProtection.quality();
        assertEquals(without.watermarkRows(), withSeal.watermarkRows());
        assertEquals(without.markedCells() + sealedProtection.seal().sealCells(), withSeal.markedCells());
        for (int i = 0; i < withSeal.columns().size(); i++) {
            var column = withSeal.columns().get(i);
            var attribute = SyntheticSensors.SCHEMA.attribute(column.attributeId()).orElseThrow();
            assertTrue(column.maxAbsoluteError().compareTo(attribute.tolerance()) <= 0, column.name());
        }
    }

    @Test
    void aSmallDatasetIsProtectedWithoutSealExactlyAsBefore() throws IOException {
        var small = SyntheticSensors.csv(5_000, 32);
        var withRequest = new ByteArrayOutputStream();
        var protection = ENGINE.protect(() -> stream(small), key, withRequest, content);
        assertEquals(SealOutcome.Status.INSUFFICIENT_CAPACITY, protection.seal().status());
        assertTrue(protection.seal().worstBlockErasures() > SealCodec.ACTIVATION_MAX_ERASURES);
        var plain = new ByteArrayOutputStream();
        assertEquals(SealOutcome.Status.NOT_REQUESTED, ENGINE.protect(() -> stream(small), key, plain).seal().status());
        assertArrayEquals(plain.toByteArray(), withRequest.toByteArray(), "couche SEAL intacte, octet pour octet");
    }

    @Test
    void aMissingKeyColumnIsReported() throws IOException {
        var withoutKey = new StringBuilder();
        for (var line : sealed.split("\n")) {
            withoutKey.append(line.substring(line.indexOf(',') + 1)).append('\n');
        }
        assertEquals(SealReading.Status.MISSING_KEY_COLUMN, ENGINE.readSeal(stream(withoutKey.toString()), key).status());
    }

    @Test
    void theContentMustHaveTheExactSize() {
        assertThrows(IllegalArgumentException.class,
                () -> ENGINE.protect(() -> stream(original), key, new ByteArrayOutputStream(), new byte[10]));
    }

    // ------------------------------------------------------------------------------------------ outils

    /** Ajoute 0,01 à la température d'une fraction {@code share} des lignes. */
    private static String perturb(String csv, double share, long seed) {
        var random = new Random(seed);
        var lines = csv.split("\n");
        var out = new StringBuilder(lines[0]).append('\n');
        for (int i = 1; i < lines.length; i++) {
            var fields = lines[i].split(",", -1);
            if (random.nextDouble() < share && !fields[3].isEmpty()) {
                fields[3] = new java.math.BigDecimal(fields[3]).add(new java.math.BigDecimal("0.01")).toPlainString();
            }
            out.append(String.join(",", fields)).append('\n');
        }
        return out.toString();
    }

    private static ByteArrayInputStream stream(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    /** Garde chaque ligne avec la probabilité {@code keep} ; mélange lignes et colonnes si demandé. */
    private static String sample(String csv, double keep, long seed, boolean permute) {
        var random = new Random(seed);
        var lines = csv.split("\n");
        var rows = new ArrayList<String>();
        for (int i = 1; i < lines.length; i++) {
            if (random.nextDouble() < keep) {
                rows.add(lines[i]);
            }
        }
        if (!permute) {
            return lines[0] + "\n" + String.join("\n", rows) + "\n";
        }
        Collections.shuffle(rows, random);
        int[] order = {6, 3, 0, 5, 1, 4, 2};
        var out = new StringBuilder(reorder(lines[0], order)).append('\n');
        rows.forEach(row -> out.append(reorder(row, order)).append('\n'));
        return out.toString();
    }

    private static String reorder(String line, int[] order) {
        var fields = line.split(",", -1);
        return String.join(",", Arrays.stream(order).mapToObj(i -> fields[i]).toList());
    }

    private static String describe(SealReading reading) {
        return reading.status() + " cells=" + reading.cellsRead() + " covered=" + reading.positionsCovered()
                + " erased=" + reading.erasedBytes() + " corrected=" + reading.correctedErrors();
    }
}
