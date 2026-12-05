package tn.supcom.tupletrace.domain.dataset.jdbc;

import tn.supcom.tupletrace.domain.dataset.DatasetProtection;
import tn.supcom.tupletrace.domain.dataset.NewDatasetProtection;
import tn.supcom.tupletrace.domain.dataset.Sha256Digest;
import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Accès PostgreSQL aux actes de protection (tt.dataset_protection, V12), en ajout seul. Mêmes
 * règles que {@link DatasetRepository} : connexion fournie par l'appelant, lectures filtrées par
 * organisation, requêtes paramétrées. La base revérifie elle-même la cohérence (trigger V12).
 */
public final class DatasetProtectionRepository {
    private static final String COLUMNS = """
            id, organization_id, dataset_id, source_version_id, protected_version_id, scheme_version,
            marking_key_version, gamma, source_sha256, quality_report::text, created_by, created_at""";

    public DatasetProtection insert(Connection connection, NewDatasetProtection protection) throws SQLException {
        Objects.requireNonNull(protection, "protection");
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.dataset_protection (id, organization_id, dataset_id, source_version_id,
                    protected_version_id, scheme_version, marking_key_version, gamma, source_sha256,
                    quality_report, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?)
                RETURNING created_at""")) {
            insert.setObject(1, protection.id());
            insert.setObject(2, protection.organizationId());
            insert.setObject(3, protection.datasetId());
            insert.setObject(4, protection.sourceVersionId());
            insert.setObject(5, protection.protectedVersionId());
            insert.setShort(6, (short) protection.schemeVersion());
            insert.setInt(7, protection.markingKeyVersion());
            insert.setShort(8, (short) protection.gamma());
            insert.setBytes(9, protection.sourceSha256().bytes());
            insert.setString(10, protection.qualityReport());
            insert.setObject(11, protection.createdBy());
            try (var rows = insert.executeQuery()) {
                rows.next();
                return new DatasetProtection(protection, DatasetRepository.instant(rows, 1));
            }
        }
    }

    /**
     * La clé SEAL active de l'organisation (V2, usage {@code SEAL}) : signature du sceau caché. Vide si
     * l'organisation n'en a pas déclaré ; le jeu est alors protégé sans sceau.
     */
    public Optional<ValidationRepository.SigningKey> activeSealKey(Connection connection, UUID organizationId)
            throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT key_id, store_alias FROM tt.signing_key_version
                WHERE organization_id = ? AND purpose = 'SEAL' AND status = 'ACTIVE'""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            try (var rows = query.executeQuery()) {
                return rows.next()
                        ? Optional.of(new ValidationRepository.SigningKey(rows.getObject(1, UUID.class), rows.getString(2)))
                        : Optional.empty();
            }
        }
    }

    /** La protection la plus récente d'un jeu, ou vide (jeu non protégé ou d'une autre organisation). */
    public Optional<DatasetProtection> latest(Connection connection, UUID organizationId, UUID datasetId)
            throws SQLException {
        try (var query = connection.prepareStatement("SELECT " + COLUMNS
                + " FROM tt.dataset_protection WHERE organization_id = ? AND dataset_id = ?"
                + " ORDER BY created_at DESC, id LIMIT 1")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            try (var rows = query.executeQuery()) {
                return rows.next() ? Optional.of(protection(rows)) : Optional.empty();
            }
        }
    }

    private static DatasetProtection protection(ResultSet rows) throws SQLException {
        var content = new NewDatasetProtection(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class),
                rows.getObject(3, UUID.class), rows.getObject(4, UUID.class), rows.getObject(5, UUID.class),
                rows.getShort(6), rows.getInt(7), rows.getShort(8), Sha256Digest.of(rows.getBytes(9)),
                rows.getString(10), rows.getObject(11, UUID.class));
        return new DatasetProtection(content, DatasetRepository.instant(rows, 12));
    }
}
