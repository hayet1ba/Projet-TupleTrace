package tn.supcom.tupletrace.api.distribution;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.domain.distribution.Distribution;
import tn.supcom.tupletrace.domain.distribution.NewDistribution;
import tn.supcom.tupletrace.domain.distribution.NewRecipient;
import tn.supcom.tupletrace.domain.distribution.PlannedRecipient;
import tn.supcom.tupletrace.domain.distribution.Recipient;
import tn.supcom.tupletrace.domain.distribution.jdbc.DistributionRepository;
import tn.supcom.tupletrace.domain.distribution.jdbc.RecipientRepository;
import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Ce que les services de distribution lisent et écrivent en base, toujours sur la connexion de la
 * transaction en cours et toujours filtré par l'organisation. En production : {@link Jdbc} (dépôts du
 * module domain + AuditTrail) ; dans les tests unitaires : une version en mémoire.
 */
interface DistributionStore {
    void insertRecipient(Connection db, NewRecipient recipient) throws SQLException;

    Optional<Recipient> recipient(Connection db, UUID organization, UUID recipient) throws SQLException;

    List<Recipient> recipients(Connection db, UUID organization) throws SQLException;

    boolean revokeRecipient(Connection db, UUID organization, UUID recipient) throws SQLException;

    Optional<DistributionRepository.Target> target(Connection db, UUID organization, UUID dataset) throws SQLException;

    void insertDistribution(Connection db, NewDistribution distribution) throws SQLException;

    void insertPlannedRecipients(Connection db, NewDistribution distribution) throws SQLException;

    Optional<Distribution> distribution(Connection db, UUID organization, UUID distribution) throws SQLException;

    List<Distribution> distributions(Connection db, UUID organization) throws SQLException;

    List<PlannedRecipient> plannedRecipients(Connection db, UUID organization, UUID distribution) throws SQLException;

    boolean cancel(Connection db, UUID organization, UUID distribution, UUID actor) throws SQLException;

    void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target, UUID correlation)
            throws SQLException;

    /** Implémentation PostgreSQL. */
    final class Jdbc implements DistributionStore {
        private final RecipientRepository recipients = new RecipientRepository();
        private final DistributionRepository distributions = new DistributionRepository();

        @Override
        public void insertRecipient(Connection db, NewRecipient recipient) throws SQLException {
            recipients.insert(db, recipient);
        }

        @Override
        public Optional<Recipient> recipient(Connection db, UUID organization, UUID recipient) throws SQLException {
            return recipients.find(db, organization, recipient);
        }

        @Override
        public List<Recipient> recipients(Connection db, UUID organization) throws SQLException {
            return recipients.list(db, organization, RecipientRepository.MAX_LIST);
        }

        @Override
        public boolean revokeRecipient(Connection db, UUID organization, UUID recipient) throws SQLException {
            return recipients.revoke(db, organization, recipient);
        }

        @Override
        public Optional<DistributionRepository.Target> target(Connection db, UUID organization, UUID dataset)
                throws SQLException {
            return distributions.target(db, organization, dataset);
        }

        @Override
        public void insertDistribution(Connection db, NewDistribution distribution) throws SQLException {
            distributions.insertDistribution(db, distribution);
        }

        @Override
        public void insertPlannedRecipients(Connection db, NewDistribution distribution) throws SQLException {
            distributions.insertRecipients(db, distribution);
        }

        @Override
        public Optional<Distribution> distribution(Connection db, UUID organization, UUID distribution)
                throws SQLException {
            return distributions.find(db, organization, distribution);
        }

        @Override
        public List<Distribution> distributions(Connection db, UUID organization) throws SQLException {
            return distributions.list(db, organization, DistributionRepository.MAX_LIST);
        }

        @Override
        public List<PlannedRecipient> plannedRecipients(Connection db, UUID organization, UUID distribution)
                throws SQLException {
            return distributions.recipients(db, organization, distribution);
        }

        @Override
        public boolean cancel(Connection db, UUID organization, UUID distribution, UUID actor) throws SQLException {
            return distributions.cancel(db, organization, distribution, actor);
        }

        @Override
        public void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target,
                          UUID correlation) throws SQLException {
            AuditTrail.append(db, who, event, target, correlation);
        }
    }
}
