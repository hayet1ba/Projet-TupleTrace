package tn.supcom.tupletrace.api.dataset;

import tn.supcom.tupletrace.api.AuditTrail;
import tn.supcom.tupletrace.domain.dataset.Dataset;
import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.DatasetStatus;
import tn.supcom.tupletrace.domain.dataset.DatasetVersion;
import tn.supcom.tupletrace.domain.dataset.NewDatasetProtection;
import tn.supcom.tupletrace.domain.dataset.NewDatasetVersion;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetProtectionRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetVersionRepository;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository;
import tn.supcom.tupletrace.security.AccessTokens;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Optional;
import java.util.UUID;

/**
 * Ce que le service de protection lit et écrit en base, toujours sur la connexion de la transaction
 * en cours et toujours filtré par organisation. En production : {@link Jdbc} (dépôts du module
 * domain + AuditTrail) ; dans les tests unitaires : une version en mémoire.
 */
interface ProtectionLedger {
    Optional<Dataset> dataset(Connection db, UUID organization, UUID dataset) throws SQLException;

    Optional<DatasetVersion> latestVersion(Connection db, UUID organization, UUID dataset) throws SQLException;

    Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID dataset, int schemaVersion)
            throws SQLException;

    /** Transition de statut conditionnelle (verrou de ligne) : {@code false} si le statut a déjà changé. */
    boolean changeStatus(Connection db, UUID organization, UUID dataset, DatasetStatus from, DatasetStatus to)
            throws SQLException;

    void insertVersion(Connection db, NewDatasetVersion version) throws SQLException;

    void insertProtection(Connection db, NewDatasetProtection protection) throws SQLException;

    void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target, UUID correlation)
            throws SQLException;

    /** Clé SEAL active de l'organisation (signature du sceau), ou vide : le jeu est alors protégé sans sceau. */
    default Optional<ValidationRepository.SigningKey> sealKey(Connection db, UUID organization) throws SQLException {
        return Optional.empty();
    }

    /** Implémentation PostgreSQL. */
    final class Jdbc implements ProtectionLedger {
        private final DatasetRepository datasets = new DatasetRepository();
        private final DatasetVersionRepository versions = new DatasetVersionRepository();
        private final DatasetProtectionRepository protections = new DatasetProtectionRepository();

        @Override
        public Optional<Dataset> dataset(Connection db, UUID organization, UUID dataset) throws SQLException {
            return datasets.find(db, organization, dataset);
        }

        @Override
        public Optional<DatasetVersion> latestVersion(Connection db, UUID organization, UUID dataset)
                throws SQLException {
            return versions.latest(db, organization, dataset);
        }

        @Override
        public Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID dataset,
                                                        int schemaVersion) throws SQLException {
            return datasets.findSchema(db, organization, dataset, schemaVersion);
        }

        @Override
        public boolean changeStatus(Connection db, UUID organization, UUID dataset, DatasetStatus from,
                                    DatasetStatus to) throws SQLException {
            return datasets.changeStatus(db, organization, dataset, from, to);
        }

        @Override
        public void insertVersion(Connection db, NewDatasetVersion version) throws SQLException {
            versions.insert(db, version);
        }

        @Override
        public void insertProtection(Connection db, NewDatasetProtection protection) throws SQLException {
            protections.insert(db, protection);
        }

        @Override
        public void audit(Connection db, AccessTokens.Identity who, AuditTrail.Event event, UUID target,
                          UUID correlation) throws SQLException {
            AuditTrail.append(db, who, event, target, correlation);
        }

        @Override
        public Optional<ValidationRepository.SigningKey> sealKey(Connection db, UUID organization) throws SQLException {
            return protections.activeSealKey(db, organization);
        }
    }
}
