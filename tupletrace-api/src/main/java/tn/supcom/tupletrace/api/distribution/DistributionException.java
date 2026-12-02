package tn.supcom.tupletrace.api.distribution;

import java.util.Objects;

/**
 * Refus d'une opération sur les destinataires ou les distributions, avec un motif fermé. Seul le code
 * HTTP sort du serveur : le corps est écrit par ProblemResponses (problem+json + traceId), sans détail.
 */
public final class DistributionException extends RuntimeException {
    public enum Reason {
        /** Corps ou paramètre invalide : JSON mal formé, champ inconnu ou manquant, mauvais type, doublon. */
        INVALID_REQUEST(400),
        /** Le flux de la requête s'est interrompu. */
        UNREADABLE_BODY(400),
        /** La base refuse l'acteur (rôle ou statut changé depuis l'émission du jeton). */
        FORBIDDEN(403),
        /** Ressource inexistante ou d'une autre organisation : même réponse (anti-IDOR). */
        NOT_FOUND(404),
        /** État incompatible : profil déjà actif ou déjà révoqué, distribution plus PENDING, jeu non protégé. */
        CONFLICT(409),
        /** Corps trop gros. */
        TOO_LARGE(413),
        /** Limiteur de validations plein : réessayer plus tard (Retry-After). */
        TOO_MANY_REQUESTS(429),
        /** Corps qui n'est pas application/json. */
        NOT_JSON(415),
        /**
         * Requête bien formée mais refusée par les règles : compte non éligible, destinataire inconnu,
         * révoqué ou expiré, validité hors bornes, limite de 30 destinataires par jeu.
         */
        UNPROCESSABLE(422),
        /** Base de données indisponible. */
        UNAVAILABLE(503);

        private final int status;

        Reason(int status) {
            this.status = status;
        }

        public int status() {
            return status;
        }
    }

    private final Reason reason;
    private final String detail;

    public DistributionException(Reason reason, String detail) {
        this(reason, detail, null);
    }

    public DistributionException(Reason reason, String detail, Throwable cause) {
        super(reason + (detail == null ? "" : " : " + detail), cause, false, false);
        this.reason = Objects.requireNonNull(reason);
        this.detail = detail;
    }

    public Reason reason() {
        return reason;
    }

    /** Précision pour le journal serveur uniquement, jamais une valeur saisie. */
    public String detail() {
        return detail;
    }
}
