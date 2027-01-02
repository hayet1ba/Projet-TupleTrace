package tn.supcom.tupletrace.api.distribution;

import jakarta.annotation.Resource;
import jakarta.annotation.security.DenyAll;
import jakarta.annotation.security.RolesAllowed;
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
 * courte). Appelé seulement par {@link DistributionResource#validate}, après les contrôles synchrones (IAM,
 * MFA récente, quatre yeux, limiteur) ; ne lève jamais (le résultat va dans {@link ValidationTracker}).
 *
 * <p>Sécurité EJB : {@code jboss-ejb3.xml} place tous les EJB dans le domaine {@code TupleTrace}, et WildFly
 * refuse alors toute méthode sans métadonnée de sécurité (WFLYEJB0364). Le bean est donc fermé par défaut
 * ({@code @DenyAll}) et {@link #validate} n'admet que le rôle de la route appelante, PROPRIETAIRE : l'identité
 * de l'appelant est propagée à l'appel asynchrone. Aucun {@code @PermitAll}.
 */
@Stateless
@TransactionManagement(TransactionManagementType.BEAN)
@DenyAll
public class DistributionValidationWorker {
    @Resource UserTransaction transaction;
    @Resource(lookup = "java:/jdbc/TupleTraceDS") DataSource database;
    @Inject ValidationTracker tracker;
    @Inject ValidationEnvironment environment;

    @Asynchronous
    @RolesAllowed("PROPRIETAIRE")
    public void validate(DistributionValidationService.Accepted accepted) {
        DistributionValidationService.create(tracker, environment::resources)
                .run(new JtaBusinessTransactions(transaction, database, accepted.who()), accepted);
    }
}
