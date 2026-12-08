package tn.supcom.tupletrace.api.investigation;

import java.util.Objects;

/**
 * Refus d'une enquête, avec un motif fermé. Seul le code HTTP sort du serveur : le corps est écrit par
 * ProblemResponses (problem+json + traceId), sans détail.
 */
public final class InvestigationException extends RuntimeException {
    public enum Reason {
        /** Le flux de la requête s'est interrompu. */
        UNREADABLE_BODY(400),
        /** Jeton expiré, révoqué, ou session révoquée pendant l'enquête (revérifiés avant la remise). */
        UNAUTHORIZED(401),
        /** Rôle ENQUETEUR ou permission investigations:run retirés pendant l'enquête (revérifiés avant la remise). */
        FORBIDDEN(403),
        /** Jeu inexistant ou d'une autre organisation : même réponse (anti-IDOR). */
        NOT_FOUND(404),
        /** Le jeu n'a jamais été protégé : aucune marque à chercher. */
        NOT_PROTECTED(409),
        /** Extrait plus gros que la limite. */
        TOO_LARGE(413),
        /** Corps qui n'est pas text/csv. */
        UNSUPPORTED_MEDIA_TYPE(415),
        /** Extrait refusé par les bornes du lecteur (ligne trop longue, trop de colonnes...). */
        UNPROCESSABLE(422),
        /** Une enquête déjà en cours pour cet enquêteur, ou tous les créneaux occupés (SR-DIS-04). */
        TOO_MANY_REQUESTS(429),
        /** Base, clés ou stockage indisponibles, ou incohérence d'intégrité (journalisée côté serveur). */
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

    public InvestigationException(Reason reason, String detail) {
        this(reason, detail, null);
    }

    public InvestigationException(Reason reason, String detail, Throwable cause) {
        super(reason + (detail == null ? "" : " : " + detail), cause, false, false);
        this.reason = Objects.requireNonNull(reason);
        this.detail = detail;
    }

    public Reason reason() {
        return reason;
    }

    /** Précision pour le journal serveur uniquement, jamais une valeur de l'extrait. */
    public String detail() {
        return detail;
    }
}
