package tn.supcom.tupletrace.api.dataset;

import java.util.Objects;

/**
 * Refus d'une protection, avec un motif fermé. Comme pour l'import, seul le code HTTP sort du
 * serveur : le corps est écrit par ProblemResponses (problem+json + traceId), sans aucun détail.
 */
public final class DatasetProtectionException extends RuntimeException {
    public enum Reason {
        /** Corps JSON invalide : syntaxe, champ inconnu ou en double, mauvais type, encodage. */
        INVALID_PARAMETERS(400),
        /** Le flux de la requête s'est interrompu. */
        UNREADABLE_BODY(400),
        /** Jeu inexistant ou d'une autre organisation : même réponse (anti-IDOR). */
        NOT_FOUND(404),
        /** Jeu déjà protégé (ou en échec définitif) : une seule protection par jeu. */
        ALREADY_PROTECTED(409),
        /** Corps de plus de 1 Kio. */
        TOO_LARGE(413),
        /** Corps non vide qui n'est pas application/json. */
        NOT_JSON(415),
        /** Paramètre bien formé mais hors bornes (gamma hors de [2, 20]). */
        PARAMETERS_OUT_OF_RANGE(422),
        /** Refus déterministe du moteur (précision, tolérance, aucune colonne éligible...). */
        MARKING_REFUSED(422),
        /** Une opération lourde (import ou protection) est déjà en cours pour l'organisation. */
        BUSY(429),
        /** Tous les créneaux d'opérations lourdes du serveur sont occupés. */
        CAPACITY(503),
        /** Contenu stocké incohérent (empreinte, nombre de lignes, déchiffrement, source modifiée). */
        INTEGRITY(503),
        /** Clé, stockage ou base de données indisponible. */
        UNAVAILABLE(503);

        private final int status;

        Reason(int status) {
            this.status = status;
        }

        public int status() {
            return status;
        }

        /** Les refus 4xx sont des décisions sur la requête : ils sont audités. */
        public boolean clientRejection() {
            return status < 500;
        }
    }

    private final Reason reason;
    private final String detail;

    public DatasetProtectionException(Reason reason, String detail) {
        this(reason, detail, null);
    }

    public DatasetProtectionException(Reason reason, String detail, Throwable cause) {
        super(reason + (detail == null ? "" : " : " + detail), cause, false, false);
        this.reason = Objects.requireNonNull(reason);
        this.detail = detail;
    }

    public Reason reason() {
        return reason;
    }

    /** Précision pour le journal serveur uniquement (code qim, attribut), jamais une valeur ni une clé. */
    public String detail() {
        return detail;
    }
}
