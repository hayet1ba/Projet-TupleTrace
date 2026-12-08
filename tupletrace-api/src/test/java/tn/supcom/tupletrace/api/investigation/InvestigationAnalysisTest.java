package tn.supcom.tupletrace.api.investigation;

import org.junit.jupiter.api.Test;
import tn.supcom.tupletrace.api.investigation.InvestigationAnalysis.Attribution;
import tn.supcom.tupletrace.api.investigation.InvestigationAnalysis.Conclusion;
import tn.supcom.tupletrace.api.investigation.InvestigationAnalysis.Detection;
import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.DetectionResult;
import tn.supcom.tupletrace.qim.detect.Verdict;
import tn.supcom.tupletrace.qim.ingest.SuspectSummary;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** La règle de décision seule, avec des résultats statistiques choisis (aucune clé, aucun extrait). */
class InvestigationAnalysisTest {
    private static final SuspectSummary READ = new SuspectSummary(500, 0, 0, 0, true, false);

    private static InvestigationTarget target() {
        return new InvestigationTarget(UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                UUID.randomUUID(), 2, 1, 1, 1, 5, Instant.EPOCH, new byte[32]);
    }

    private static DetectionResult result(Verdict verdict, double log10P, DetectionResult.Reason reason) {
        return new DetectionResult(verdict, 100, 80, Math.pow(10, log10P), log10P, DetectionResult.THRESHOLD,
                DetectionResult.MINIMUM_BITS, reason, READ);
    }

    private static Detection detection(Verdict verdict, double log10P, int comparisons) {
        var result = result(verdict, log10P, verdict == Verdict.INDETERMINE
                ? DetectionResult.Reason.INSUFFICIENT_BITS : DetectionResult.Reason.NONE);
        return new Detection(target(), result, InvestigationAnalysis.significant(result, comparisons));
    }

    @Test
    void bonferroniDividesTheThresholdByTheNumberOfProtections() {
        assertEquals(1e-6, InvestigationAnalysis.correctedThreshold(1), 0);
        assertEquals(1e-7, InvestigationAnalysis.correctedThreshold(10), 1e-20);
        var borderline = result(Verdict.POSITIF, -6.2, DetectionResult.Reason.NONE);   // p ≈ 6,3e-7
        assertTrue(InvestigationAnalysis.significant(borderline, 1));
        assertFalse(InvestigationAnalysis.significant(borderline, 2), "6,3e-7 n'est pas sous 5e-7");
        // log10 reste exact quand p est arrondi à 0.
        assertTrue(InvestigationAnalysis.significant(result(Verdict.POSITIF, -400, DetectionResult.Reason.NONE), 10));
        assertFalse(InvestigationAnalysis.significant(result(Verdict.NEGATIF, -1, DetectionResult.Reason.NONE), 1));
        assertThrows(IllegalArgumentException.class, () -> InvestigationAnalysis.correctedThreshold(0));
    }

    @Test
    void aPositiveThatDoesNotSurviveTheCorrectionIsIndeterminate() {
        var outcome = InvestigationAnalysis.conclude(List.of(detection(Verdict.POSITIF, -6.2, 2),
                detection(Verdict.NEGATIF, -0.3, 2)), null);
        assertEquals(Conclusion.INDETERMINATE, outcome.conclusion());
        assertEquals(List.of("NOT_SIGNIFICANT_AFTER_CORRECTION"), outcome.reasons());
    }

    @Test
    void twoRecognizedProtectionsAreIndeterminate() {
        var outcome = InvestigationAnalysis.conclude(List.of(detection(Verdict.POSITIF, -30, 2),
                detection(Verdict.POSITIF, -25, 2)), null);
        assertEquals(Conclusion.INDETERMINATE, outcome.conclusion());
        assertEquals(List.of("SEVERAL_PROTECTIONS_MATCH"), outcome.reasons());
    }

    @Test
    void noMarkOnlyWhenEveryProtectionIsNegative() {
        assertEquals(Conclusion.NO_MARK, InvestigationAnalysis.conclude(List.of(detection(Verdict.NEGATIF, -0.5, 2),
                detection(Verdict.NEGATIF, -1, 2)), null).conclusion());
        var mixed = InvestigationAnalysis.conclude(List.of(detection(Verdict.NEGATIF, -0.5, 2),
                detection(Verdict.INDETERMINE, -1, 2)), null);
        assertEquals(Conclusion.INDETERMINATE, mixed.conclusion());
        assertEquals(List.of("INSUFFICIENT_BITS"), mixed.reasons());
    }

    @Test
    void aRecognizedMarkWithoutSureCopyIsMarkRecognized() {
        var recognized = detection(Verdict.POSITIF, -30, 1);
        var identification = new CopyIdentification(CopyIdentification.Verdict.INDETERMINE, null, 200, 60, 50, 0.3,
                1e-3 / 3, List.of(), CopyIdentification.Reason.CONFLICTING_VOTES, READ);
        var attribution = new Attribution(recognized.target(), List.of(), identification, null, null, false);
        var outcome = InvestigationAnalysis.conclude(List.of(recognized), attribution);
        assertEquals(Conclusion.MARK_RECOGNIZED, outcome.conclusion());
        assertEquals(List.of("CONFLICTING_VOTES"), outcome.reasons());

        var skipped = new Attribution(recognized.target(), List.of(), null, "TOO_MANY_CANDIDATES", null, false);
        assertEquals(List.of("TOO_MANY_CANDIDATES"),
                InvestigationAnalysis.conclude(List.of(recognized), skipped).reasons());
        assertThrows(IllegalArgumentException.class,
                () -> new Attribution(recognized.target(), List.of(), identification, "NO_COPY_ISSUED", null, false));
    }
}
