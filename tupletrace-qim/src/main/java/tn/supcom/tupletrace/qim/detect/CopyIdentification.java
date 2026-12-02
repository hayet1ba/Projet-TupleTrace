package tn.supcom.tupletrace.qim.detect;

import tn.supcom.tupletrace.qim.ingest.SuspectSummary;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Résultat de l'identification d'une copie parmi des candidats (cahier des charges §6.2 : vote par
 * bit, puis test binomial au seuil α/N). Tout est calculé par le moteur à partir de l'extrait seul
 * et des ids des candidats (SR-INT-10) ; aucune valeur de tuple, aucun code d'empreinte.
 *
 * @param verdict              IDENTIFIEE, NON_IDENTIFIEE ou INDETERMINE
 * @param copyId               copie identifiée, ou {@code null}
 * @param cellsRead            cellules d'empreinte retrouvées et lisibles, hors lignes écartées
 * @param positionsWithVotes   positions du code (sur 64) qui ont reçu au moins un vote
 * @param positionsDecided     m : positions décidées par une majorité stricte
 * @param minorityShare        part des votes contraires à la majorité, sur toutes les positions
 *                             votées ; 0 pour l'extrait non bruité d'une seule copie
 * @param threshold            seuil de décision α/N
 * @param candidates           score de chaque candidat, dans l'ordre fourni
 * @param reason               raison d'un verdict INDETERMINE, {@link Reason#NONE} sinon
 * @param extract              bilan de lecture de l'extrait
 */
public record CopyIdentification(Verdict verdict, UUID copyId, long cellsRead, int positionsWithVotes,
                                 int positionsDecided, double minorityShare, double threshold,
                                 List<CandidateScore> candidates, Reason reason, SuspectSummary extract) {

    /** Risque global de première espèce, partagé entre les N candidats (Bonferroni). */
    public static final double ALPHA = 1e-3;

    /** Au plus 30 destinataires par jeu (OM-2) : autant de candidats au plus. */
    public static final int MAX_CANDIDATES = 30;

    /** m minimal : 2^-16 ≈ 1,5e-5 est sous α/30 ≈ 3,3e-5 ; en dessous, aucune conclusion possible. */
    public static final int MINIMUM_POSITIONS = 16;

    /**
     * Au-delà de cette part de votes contraires, l'extrait ne ressemble pas à une seule copie
     * (mélange de copies ou bruit trop fort) : INDETERMINE. Valeur fixée par mesure
     * (IndividualizationTest#measuresTheMinorityShareAndNeverAccusesAnInnocent, docs/qim-empreinte.md) :
     * une seule copie, même avec 20 % de lignes retouchées, reste sous 0,09 ; un mélange de deux ou
     * trois copies dépasse 0,17.
     */
    public static final double MAXIMUM_MINORITY_SHARE = 0.15;

    public CopyIdentification {
        candidates = List.copyOf(candidates);
    }

    public enum Verdict {
        /** Un seul candidat passe le seuil α/N. */
        IDENTIFIEE,
        /** Lecture concluante, mais aucun candidat ne passe le seuil. */
        NON_IDENTIFIEE,
        /** Impossible de conclure ; voir {@link Reason}. */
        INDETERMINE
    }

    public enum Reason {
        NONE,
        /** Une colonne de la clé stable manque dans l'extrait. */
        MISSING_KEY_COLUMN,
        /** Un nom de colonne apparaît plusieurs fois. */
        AMBIGUOUS_HEADER,
        /** Aucun candidat fourni. */
        NO_CANDIDATE,
        /** Moins de {@link #MINIMUM_POSITIONS} positions décidées. */
        INSUFFICIENT_POSITIONS,
        /** Trop de votes contradictoires : mélange de copies (collusion) ou bruit trop fort. */
        CONFLICTING_VOTES,
        /** Plusieurs candidats passent le seuil (SR-INT-14). */
        SEVERAL_PLAUSIBLE
    }

    /**
     * @param copyId      id du candidat
     * @param matches     k : positions décidées où le code du candidat concorde
     * @param pValue      P(X ≥ k), X ~ Binomiale(m, 1/2)
     * @param log10PValue log10 de la p-valeur
     */
    public record CandidateScore(UUID copyId, int matches, double pValue, double log10PValue) {}

    public Optional<UUID> identifiedCopy() {
        return Optional.ofNullable(copyId);
    }
}
