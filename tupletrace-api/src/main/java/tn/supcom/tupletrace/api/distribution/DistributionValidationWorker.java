package tn.supcom.tupletrace.api.distribution;

import jakarta.annotation.Resource;
import jakarta.ejb.Asynchronous;
import jakarta.ejb.Stateless;
import jakarta.ejb.TransactionManagement;
import jakarta.ejb.TransactionManagementType;
import jakarta.inject.Inject;
import jakarta.transaction.UserTransaction;
import tn.supcom.tupletrace.api.dataset.JtaBusinessTransactions;

import javax.sql.DataSource;

/**
 * Exécute la partie asynchrone d'une validation acceptée (copies hors transaction, puis transaction JTA
 * courte), sur le modèle de {@code ResetDelivery}. Appelé seulement par {@link DistributionResource},
 * après les contrôles synchrones ; ne lève jamais (le résultat va dans {@link ValidationTracker}).
 */
@Stateless
@TransactionManagement(TransactionManagementType.BEAN)
public class DistributionValidationWorker {
    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    @Inject ValidationTracker tracker;
    @Inject ValidationEnvironment environment;

    @Asynchronous
    public void validate(DistributionValidationService.Accepted accepted) {
        DistributionValidationService.create(tracker, environment::resources)
                .run(new JtaBusinessTransactions(transaction, database), accepted);
    }
}
