package tn.supcom.tupletrace.api.dataset;

import java.util.Objects;

/**
 * Refus d'un import, avec un motif fermé. Seul le code HTTP du motif sort du serveur : le corps
 * de la réponse est ensuite écrit par le filtre ProblemResponses (title standard + traceId), donc
 * aucun détail (valeur, ligne, nom de colonne) ne fuit vers le client.
 *
 * <p>Le motif et le numéro de ligne éventuel servent au journal serveur uniquement.
 */
public final class DatasetImportException extends RuntimeException {

    public enum Reason {
        /** Le corps n'est pas du multipart/form-data. */
        NOT_MULTIPART(415),
        /** Structure multipart invalide (délimiteur, en-têtes de partie, fin de flux). */
        MALFORMED_MULTIPART(400),
        /** La partie « file » est arrivée avant la partie « config » (contrat : config en premier). */
        PARTS_OUT_OF_ORDER(400),
        /** Partie inconnue, en double, ou manquante. */
        UNEXPECTED_PART(400),
        /** Type de contenu de la partie refusé (ni CSV ni texte). */
        UNSUPPORTED_PART_TYPE(415),
        /** Nom de fichier absent ou inutilisable comme nom de jeu. */
        INVALID_FILE_NAME(400),
        /** JSON de configuration invalide : syntaxe, champ inconnu ou en double, nombre mal formé. */
        INVALID_CONFIG(400),
        /** Configuration bien formée mais schéma contraire aux règles (ex. pas > tolérance). */
        INVALID_SCHEMA(422),
        /** Corps, configuration ou fichier trop gros, ou trop de lignes. */
        TOO_LARGE(413),
        /** CSV contraire au schéma déclaré (en-tête, type, doublon de pk, encodage...). */
        CSV_REJECTED(422),
        /** Le flux de la requête s'est interrompu (client déconnecté). */
        UNREADABLE_BODY(400),
        /** Un import est déjà en cours pour cette organisation. */
        BUSY(429),
        /** Tous les créneaux d'import du serveur sont occupés. */
        CAPACITY(503),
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

    public DatasetImportException(Reason reason, String detail) {
        this(reason, detail, null);
    }

    public DatasetImportException(Reason reason, String detail, Throwable cause) {
        super(reason + (detail == null ? "" : " : " + detail), cause, false, false);
        this.reason = Objects.requireNonNull(reason);
        this.detail = detail;
    }

    public Reason reason() {
        return reason;
    }

    /** Précision pour le journal serveur (code qim, numéro de ligne), jamais une valeur du fichier. */
    public String detail() {
        return detail;
    }
}
