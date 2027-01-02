package tn.supcom.tupletrace.api.dataset;

import java.sql.Connection;

/**
 * Exécute un travail sur <b>une</b> connexion, dans <b>une</b> transaction : tout est validé, ou
 * rien. Le service d'import n'en connaît que cette interface ; en production c'est
 * {@link JtaBusinessTransactions} (UserTransaction de WildFly), en test une transaction JDBC simple.
 */
public interface BusinessTransactions {

    final class Denied extends RuntimeException {}

    @FunctionalInterface
    interface Work<T> {
        T run(Connection connection) throws Exception;
    }

    /**
     * @throws OutcomeUnknownException si la validation a échoué d'une façon qui ne permet pas de
     *                                 savoir si les données ont été écrites
     * @throws Exception               tout autre échec : la transaction a été annulée
     */
    <T> T run(Work<T> work) throws Exception;

    /**
     * Issue incertaine (échec heuristique du gestionnaire de transactions). L'appelant ne doit
     * alors <em>pas</em> supprimer le fichier : la base peut y faire référence.
     */
    final class OutcomeUnknownException extends Exception {
        public OutcomeUnknownException(Throwable cause) {
            super("Issue de la transaction inconnue", cause);
        }
    }
}
