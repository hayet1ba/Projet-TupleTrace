package tn.supcom.tupletrace.api.distribution;

import java.util.Objects;

/**
 * Échec d'une validation asynchrone. Le code est exposé dans {@code validation.lastFailure} du détail
 * d'une distribution ; le détail technique reste dans le journal du serveur.
 */
final class ValidationFailure extends RuntimeException {
    enum Code {
        /** Refus déterministe du moteur : la distribution passe à FAILED (TOLERANCE_EXCEEDED). */
        TOLERANCE_EXCEEDED,
        /** Source non protégée par cette clé, source modifiée, empreinte ou nombre de lignes différent. */
        INTEGRITY,
        /** Base, stockage, magasin de clés ou signature indisponible. */
        UNAVAILABLE,
        /** La base refuse la transaction finale (destinataire, compte ou validateur devenu inéligible, état). */
        REFUSED,
        /** Délai maximal dépassé avant la transaction finale. */
        TIMEOUT,
        /** Issue de la transaction finale inconnue : les fichiers sont conservés. */
        OUTCOME_UNKNOWN
    }

    private final Code code;

    ValidationFailure(Code code, String detail) {
        this(code, detail, null);
    }

    ValidationFailure(Code code, String detail, Throwable cause) {
        super(code + " : " + detail, cause);
        this.code = Objects.requireNonNull(code);
    }

    Code code() {
        return code;
    }
}
