package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.domain.investigation.IssuedCopy;
import tn.supcom.tupletrace.qim.detect.CopyIdentification;
import tn.supcom.tupletrace.qim.detect.DetectionResult;
import tn.supcom.tupletrace.qim.detect.Verdict;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;

/**
 * Règle de décision de l'enquête, sans base ni clé : elle ne voit que les résultats statistiques rendus
 * par le moteur (SR-INT-10). Quatre conclusions (README, « verdict à 4 statuts ») :
 * <ul>
 *   <li><b>COPY_IDENTIFIED</b> : une seule protection reconnue, une seule copie identifiée, son entrée au
 *       registre est signée, vérifiée et non corrigée ;</li>
 *   <li><b>MARK_RECOGNIZED</b> : la marque de l'organisation est reconnue, mais aucune copie n'est
 *       attribuée de façon sûre (motifs dans {@code reasons}) ;</li>
 *   <li><b>NO_MARK</b> : chaque protection a été testée avec assez de bits et aucune n'est reconnue ;</li>
 *   <li><b>INDETERMINATE</b> : tout le reste (SR-INT-14) ; aucune conclusion.</li>
 * </ul>
 *
 * <h2>Comparaisons multiples (Bonferroni)</h2>
 * Un jeu peut avoir été protégé plusieurs fois (k protections, chacune avec sa clé) : l'enquête fait alors
 * k tests de détection sur le même extrait. Pour que le risque global de fausse reconnaissance reste sous
 * le seuil du moteur (10⁻⁶), une protection n'est retenue que si sa p-valeur est sous 10⁻⁶ / k. La
 * comparaison se fait sur log10(p), toujours exact, même quand p est arrondi à 0. L'identification fait
 * déjà sa propre correction α/N entre les N copies candidates (moteur qim).
 */
final class InvestigationAnalysis {
    /** Au plus 10 protections testées par enquête, les plus récentes. */
    static final int MAX_PROTECTIONS = 10;

    enum Conclusion { COPY_IDENTIFIED, MARK_RECOGNIZED, INDETERMINATE, NO_MARK }

    /** Résultat de la détection pour une protection ; {@code significant} après correction de Bonferroni. */
    record Detection(InvestigationTarget target, DetectionResult result, boolean significant) {
        Detection {
            Objects.requireNonNull(target, "protection");
            Objects.requireNonNull(result, "résultat");
        }
    }

    /**
     * Identification de la copie pour la protection reconnue.
     *
     * @param candidates       copies inscrites au registre pour cette version protégée
     * @param identification   résultat du moteur, ou {@code null} si l'identification n'a pas été tentée
     * @param skippedBecause   {@code NO_COPY_ISSUED} ou {@code TOO_MANY_CANDIDATES}, ou {@code null}
     * @param copy             l'entrée du registre de la copie identifiée, ou {@code null}
     * @param registryVerified sa signature Ed25519 a été revérifiée avec le certificat REGISTRY
     */
    record Attribution(InvestigationTarget target, List<IssuedCopy> candidates, CopyIdentification identification,
                       String skippedBecause, IssuedCopy copy, boolean registryVerified) {
        Attribution {
            Objects.requireNonNull(target, "protection");
            candidates = List.copyOf(candidates);
            if ((identification == null) == (skippedBecause == null)) {
                throw new IllegalArgumentException("identification tentée ou motif d'abandon, pas les deux");
            }
        }
    }

    record Outcome(Conclusion conclusion, List<String> reasons) {
        Outcome {
            Objects.requireNonNull(conclusion, "conclusion");
            reasons = List.copyOf(reasons);
        }
    }

    private InvestigationAnalysis() {}

    /** Seuil de détection corrigé pour {@code comparisons} protections testées. */
    static double correctedThreshold(int comparisons) {
        if (comparisons < 1) {
            throw new IllegalArgumentException("au moins une comparaison");
        }
        return DetectionResult.THRESHOLD / comparisons;
    }

    /** Reconnue : verdict POSITIF du moteur ET p-valeur sous le seuil corrigé. */
    static boolean significant(DetectionResult result, int comparisons) {
        return result.verdict() == Verdict.POSITIF
                && result.log10PValue() < Math.log10(correctedThreshold(comparisons));
    }

    /** Les protections reconnues. */
    static List<Detection> recognized(List<Detection> detections) {
        return detections.stream().filter(Detection::significant).toList();
    }

    static Outcome conclude(List<Detection> detections, Attribution attribution) {
        if (detections.isEmpty()) {
            throw new IllegalArgumentException("au moins une protection testée");
        }
        var recognized = recognized(detections);
        if (recognized.size() > 1) {
            return new Outcome(Conclusion.INDETERMINATE, List.of("SEVERAL_PROTECTIONS_MATCH"));
        }
        if (recognized.size() == 1) {
            Objects.requireNonNull(attribution, "identification attendue pour la protection reconnue");
            if (attribution.skippedBecause() != null) {
                return new Outcome(Conclusion.MARK_RECOGNIZED, List.of(attribution.skippedBecause()));
            }
            var identification = attribution.identification();
            if (identification.verdict() != CopyIdentification.Verdict.IDENTIFIEE) {
                String reason = identification.reason() != CopyIdentification.Reason.NONE
                        ? identification.reason().name() : "NO_CANDIDATE_ABOVE_THRESHOLD";
                return new Outcome(Conclusion.MARK_RECOGNIZED, List.of(reason));
            }
            if (attribution.copy() == null || !attribution.registryVerified()) {
                return new Outcome(Conclusion.MARK_RECOGNIZED, List.of("REGISTRY_SIGNATURE_NOT_VERIFIED"));
            }
            if (attribution.copy().corrected()) {
                return new Outcome(Conclusion.MARK_RECOGNIZED, List.of("REGISTRY_ENTRY_CORRECTED"));
            }
            return new Outcome(Conclusion.COPY_IDENTIFIED, List.of());
        }
        if (detections.stream().allMatch(d -> d.result().verdict() == Verdict.NEGATIF)) {
            return new Outcome(Conclusion.NO_MARK, List.of());
        }
        var reasons = new LinkedHashSet<String>();
        for (var detection : detections) {
            switch (detection.result().verdict()) {
                case POSITIF -> reasons.add("NOT_SIGNIFICANT_AFTER_CORRECTION");
                case INDETERMINE -> reasons.add(detection.result().reason().name());
                case NEGATIF -> { }
            }
        }
        return new Outcome(Conclusion.INDETERMINATE, new ArrayList<>(reasons));
    }
}
