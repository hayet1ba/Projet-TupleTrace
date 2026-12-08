package tn.supcom.tupletrace.qim.qualification;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.qim.TupleTraceEngine;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.Verdict;
import tn.supcom.tupletrace.qim.engine.MarkingKey;
import tn.supcom.tupletrace.qim.engine.MarkingParameters;
import tn.supcom.tupletrace.qim.ingest.CsvFormat;
import tn.supcom.tupletrace.qim.ingest.CsvLimits;
import tn.supcom.tupletrace.qim.testing.SyntheticSensors;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Version courte, dans le build normal, des propriétés mesurées par {@link QualificationBench}
 * (docs/qualification-scientifique.md) : si une modification du moteur les casse, le build échoue.
 */
class QualificationTest {
    private static final TupleTraceEngine ENGINE = new TupleTraceEngine(SyntheticSensors.SCHEMA, CsvFormat.COMMA_DOT,
            CsvLimits.DEFAULT, MarkingParameters.DEFAULT);

    private static MarkingKey key(long seed) {
        byte[] bytes = new byte[MarkingKey.LENGTH];
        new Random(seed).nextBytes(bytes);
        return MarkingKey.of(bytes);
    }

    private static ByteArrayInputStream stream(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String protect(String csv, MarkingKey key) throws IOException {
        var out = new ByteArrayOutputStream();
        ENGINE.protect(() -> stream(csv), key, out);
        return out.toString(StandardCharsets.UTF_8);
    }

    /** H0 : 200 clés sur des données non marquées, aucun POSITIF, et un test qui n'est pas trop libéral. */
    @Test
    void noFalsePositiveAndACalibratedTestOnUnmarkedData() throws IOException {
        String unmarked = SyntheticSensors.csv(5_000, 5);
        int positives = 0;
        int belowFivePercent = 0;
        for (int i = 0; i < 200; i++) {
            try (var key = key(20_000 + i)) {
                var result = ENGINE.detect(stream(unmarked), key);
                assertNotEquals(Verdict.INDETERMINE, result.verdict(), "assez de bits pour conclure");
                if (result.verdict() == Verdict.POSITIF) {
                    positives++;
                }
                if (result.pValue() < 0.05) {
                    belowFivePercent++;
                }
            }
        }
        assertEquals(0, positives);
        // Sous H0, P(p < 0,05) ≤ 0,05 (test binomial discret, donc conservateur) ; marge pour 200 tirages.
        assertTrue(belowFivePercent <= 20, belowFivePercent + " p-valeurs sous 0,05 sur 200");
    }

    /** Extrait de 20 %, lignes mélangées, colonnes permutées, 2 % de valeurs retouchées : toujours reconnu. */
    @Test
    void aRealisticAttackIsStillRecognized() throws IOException {
        var attack = Transformations.catalogue(3).getLast();
        for (int i = 0; i < 5; i++) {
            try (var key = key(i)) {
                var marked = protect(SyntheticSensors.csv(20_000, 200 + i), key);
                assertEquals(Verdict.POSITIF, ENGINE.detect(stream(attack.apply().apply(marked)), key).verdict(),
                        attack.name());
            }
        }
    }

    /** La vraie copie retirée des candidats : personne n'est désigné. */
    @Test
    void anInnocentIsNeverIdentified() throws IOException {
        try (var key = key(31)) {
            var protectedCsv = protect(SyntheticSensors.csv(20_000, 31), key);
            var ids = new ArrayList<UUID>();
            var copies = new ArrayList<String>();
            for (int c = 0; c < 6; c++) {
                var id = UUID.randomUUID();
                var out = new ByteArrayOutputStream();
                ENGINE.individualize(() -> stream(protectedCsv), key, id, out);
                ids.add(id);
                copies.add(out.toString(StandardCharsets.UTF_8));
            }
            for (int c = 0; c < copies.size(); c++) {
                var extract = Transformations.sample(copies.get(c), 0.20, c);
                assertEquals(ids.get(c), ENGINE.identify(stream(extract), key, ids).copyId(), "la bonne copie");
                var others = new ArrayList<>(ids);
                others.remove(c);
                assertNotEquals(CopyIdentification.Verdict.IDENTIFIEE,
                        ENGINE.identify(stream(extract), key, others).verdict(), "jamais un innocent");
            }
        }
    }
}
