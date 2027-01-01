package tn.supcom.tupletrace.api.dataset;

import jakarta.transaction.HeuristicMixedException;
import jakarta.transaction.HeuristicRollbackException;
import jakarta.transaction.Status;
import jakarta.transaction.SystemException;
import jakarta.transaction.UserTransaction;

import javax.sql.DataSource;
import java.util.Objects;

/**
 * Même patron que {@code OAuthTransactions.run} (Chaima), recopié ici car celui-ci est réservé à son
 * paquetage : begin → connexion → travail → commit. Si une transaction échoue,
 * le nettoyage préserve l'exception qui décrit son issue.
 *
 * <p>La UserTransaction est fournie par {@link DatasetResource}, un EJB en transactions gérées par
 * le bean ({@code @TransactionManagement(BEAN)}) : c'est le seul cas où un EJB a le droit de
 * l'obtenir, et il garantit qu'aucune transaction n'est ouverte pendant le traitement lourd.
 */
public final class JtaBusinessTransactions implements BusinessTransactions {
    private final UserTransaction transaction;
    private final DataSource database;

    public JtaBusinessTransactions(UserTransaction transaction, DataSource database) {
        this.transaction = Objects.requireNonNull(transaction);
        this.database = Objects.requireNonNull(database);
    }

    @Override
    public <T> T run(Work<T> work) throws Exception {
        transaction.begin();
        try {
            T result;
            try (var connection = database.getConnection()) {
                result = work.run(connection);
            }
            try {
                transaction.commit();
            } catch (HeuristicMixedException | HeuristicRollbackException | SystemException uncertain) {
                throw new OutcomeUnknownException(uncertain);
            }
            return result;
        } catch (Exception | Error failure) {
            rollbackAfterFailure(failure);
            throw failure;
        }
    }

    private void rollbackAfterFailure(Throwable failure) {
        try {
            int status = transaction.getStatus();
            if (status == Status.STATUS_ACTIVE || status == Status.STATUS_MARKED_ROLLBACK) {
                transaction.rollback();
            }
        } catch (Exception | Error cleanupFailure) {
            if (cleanupFailure != failure) {
                failure.addSuppressed(cleanupFailure);
            }
        }
    }
}
