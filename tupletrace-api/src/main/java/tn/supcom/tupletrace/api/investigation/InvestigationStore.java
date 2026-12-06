package tn.supcom.tupletrace.api.investigation;

import tn.supcom.tupletrace.domain.dataset.DatasetSchemaDefinition;
import tn.supcom.tupletrace.domain.dataset.jdbc.DatasetRepository;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.domain.investigation.IssuedCopy;
import tn.supcom.tupletrace.domain.investigation.jdbc.InvestigationRepository;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Ce que l'enquête lit en base, sur la connexion de la transaction en cours, toujours filtré par
 * l'organisation. En production : {@link #jdbc()} (dépôts du module domain) ; en test : une version en
 * mémoire. L'écriture de l'événement d'audit passe par {@link InvestigationAudit}.
 */
interface InvestigationStore {
    boolean datasetExists(Connection db, UUID organization, UUID dataset) throws SQLException;

    List<InvestigationTarget> protections(Connection db, UUID organization, UUID dataset, int limit) throws SQLException;

    Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID dataset, int schemaVersion)
            throws SQLException;

    List<IssuedCopy> issuedCopies(Connection db, UUID organization, UUID dataset, UUID protectedVersion, int limit)
            throws SQLException;

    Optional<SigningKey> reportKey(Connection db, UUID organization) throws SQLException;

    /**
     * L'enquêteur a-t-il encore le rôle et la permission {@code investigations:run} ? Verrouille la liaison
     * jusqu'à la fin de la transaction : une révocation concurrente attend.
     */
    boolean investigationAllowed(Connection db, UUID subject, UUID organization) throws SQLException;

    /** Toutes les clés SEAL de l'organisation (actives ou retirées), pour vérifier un sceau retrouvé. */
    List<SigningKey> sealKeys(Connection db, UUID organization) throws SQLException;

    static InvestigationStore jdbc() {
        var investigations = new InvestigationRepository();
        var datasets = new DatasetRepository();
        return new InvestigationStore() {
            @Override
            public boolean datasetExists(Connection db, UUID organization, UUID dataset) throws SQLException {
                return investigations.datasetExists(db, organization, dataset);
            }

            @Override
            public List<InvestigationTarget> protections(Connection db, UUID organization, UUID dataset, int limit)
                    throws SQLException {
                return investigations.protections(db, organization, dataset, limit);
            }

            @Override
            public Optional<DatasetSchemaDefinition> schema(Connection db, UUID organization, UUID dataset,
                                                            int schemaVersion) throws SQLException {
                return datasets.findSchema(db, organization, dataset, schemaVersion);
            }

            @Override
            public List<IssuedCopy> issuedCopies(Connection db, UUID organization, UUID dataset, UUID protectedVersion,
                                                 int limit) throws SQLException {
                return investigations.issuedCopies(db, organization, dataset, protectedVersion, limit);
            }

            @Override
            public Optional<SigningKey> reportKey(Connection db, UUID organization) throws SQLException {
                return investigations.activeReportKey(db, organization);
            }

            @Override
            public boolean investigationAllowed(Connection db, UUID subject, UUID organization) throws SQLException {
                return investigations.investigationAllowed(db, subject, organization);
            }

            @Override
            public List<SigningKey> sealKeys(Connection db, UUID organization) throws SQLException {
                return investigations.sealKeys(db, organization);
            }
        };
    }
}
