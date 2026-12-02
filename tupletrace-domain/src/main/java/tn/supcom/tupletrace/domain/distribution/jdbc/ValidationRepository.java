package tn.supcom.tupletrace.domain.distribution.jdbc;

import tn.supcom.tupletrace.domain.distribution.DistributionState;
import tn.supcom.tupletrace.domain.distribution.NewCopy;
import tn.supcom.tupletrace.domain.distribution.RegistryEntry;
import tn.supcom.tupletrace.domain.distribution.ValidationSource;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Validation et révocation d'une distribution (V14, V16) : lecture de la source, copies, registre
 * signé, transitions d'état. Connexion et transaction fournies par l'appelant ; toute lecture est filtrée
 * par l'organisation ; requêtes paramétrées uniquement. La base revérifie acteurs, destinataires, états
 * et signatures (déclencheurs et fonctions de V14 et V16).
 */
public final class ValidationRepository {

    /** Clé REGISTRY active de l'organisation : son identifiant et son alias (nom du fichier PKCS#12). */
    public record SigningKey(UUID keyId, String storeAlias) {
        public SigningKey {
            Objects.requireNonNull(keyId, "clé");
            Objects.requireNonNull(storeAlias, "alias");
        }
    }

    /** La source d'une distribution de l'organisation, ou vide si elle n'y existe pas. */
    public Optional<ValidationSource> source(Connection connection, UUID organizationId, UUID distributionId)
            throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT x.id, x.organization_id, x.dataset_id, x.state, x.prepared_by, v.id, v.storage_ref, v.key_version,
                       v.format_version, v.content_sha256, v.row_count, v.schema_version, p.id, p.source_version_id,
                       p.scheme_version, p.marking_key_version, p.gamma
                FROM tt.distribution x
                JOIN tt.dataset_version v ON v.id = x.version_id AND v.organization_id = x.organization_id
                LEFT JOIN tt.dataset_protection p ON p.protected_version_id = v.id AND p.organization_id = v.organization_id
                WHERE x.organization_id = ? AND x.id = ?""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(distributionId, "distribution"));
            try (var rows = query.executeQuery()) {
                if (!rows.next()) {
                    return Optional.empty();
                }
                boolean protection = rows.getObject(13) != null;
                var recipients = recipientIds(connection, organizationId, distributionId);
                return Optional.of(new ValidationSource(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class),
                        rows.getObject(3, UUID.class), DistributionState.valueOf(rows.getString(4)),
                        rows.getObject(5, UUID.class), rows.getObject(6, UUID.class), rows.getString(7), rows.getInt(8),
                        rows.getInt(9), rows.getBytes(10), rows.getLong(11), rows.getInt(12), protection,
                        protection ? rows.getObject(14, UUID.class) : null, protection ? rows.getInt(15) : 0,
                        protection ? rows.getInt(16) : 0, protection ? rows.getInt(17) : 0, recipients));
            }
        }
    }

    private static java.util.List<UUID> recipientIds(Connection connection, UUID organizationId, UUID distributionId)
            throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT recipient_id FROM tt.distribution_recipient
                WHERE organization_id = ? AND distribution_id = ? ORDER BY recipient_id""")) {
            query.setObject(1, organizationId);
            query.setObject(2, distributionId);
            try (var rows = query.executeQuery()) {
                var result = new ArrayList<UUID>();
                while (rows.next()) {
                    result.add(rows.getObject(1, UUID.class));
                }
                return result;
            }
        }
    }

    /** La clé REGISTRY active de l'organisation, ou vide. */
    public Optional<SigningKey> activeRegistryKey(Connection connection, UUID organizationId) throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT key_id, store_alias FROM tt.signing_key_version
                WHERE organization_id = ? AND purpose = 'REGISTRY' AND status = 'ACTIVE'""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            try (var rows = query.executeQuery()) {
                return rows.next()
                        ? Optional.of(new SigningKey(rows.getObject(1, UUID.class), rows.getString(2)))
                        : Optional.empty();
            }
        }
    }

    /** Enregistre une copie ; la base exige une distribution PENDING et un destinataire encore éligible. */
    public void insertCopy(Connection connection, NewCopy copy) throws SQLException {
        Objects.requireNonNull(copy, "copie");
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.distribution_copy (id, organization_id, distribution_id, recipient_id, dataset_id,
                    source_version_id, row_count, content_sha256, storage_ref, key_version, format_version,
                    scheme_version, marking_key_version)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""")) {
            insert.setObject(1, copy.id());
            insert.setObject(2, copy.organizationId());
            insert.setObject(3, copy.distributionId());
            insert.setObject(4, copy.recipientId());
            insert.setObject(5, copy.datasetId());
            insert.setObject(6, copy.sourceVersionId());
            insert.setLong(7, copy.rowCount());
            insert.setBytes(8, copy.contentSha256());
            insert.setString(9, copy.storageRef());
            insert.setInt(10, copy.keyVersion());
            insert.setShort(11, (short) copy.formatVersion());
            insert.setShort(12, (short) copy.schemeVersion());
            insert.setInt(13, copy.markingKeyVersion());
            insert.executeUpdate();
        }
    }

    /** Chaîne l'entrée COPY_ISSUED d'une copie (tt.append_registry_copy). */
    public RegistryEntry appendCopy(Connection connection, UUID organizationId, UUID copyId, UUID actor)
            throws SQLException {
        return append(connection, "SELECT sequence_no, entry_hash FROM tt.append_registry_copy(?, ?, ?)",
                organizationId, copyId, actor);
    }

    /** Chaîne l'entrée DISTRIBUTION_REVOKED (tt.append_registry_revocation). */
    public RegistryEntry appendRevocation(Connection connection, UUID organizationId, UUID distributionId, UUID actor)
            throws SQLException {
        return append(connection, "SELECT sequence_no, entry_hash FROM tt.append_registry_revocation(?, ?, ?)",
                organizationId, distributionId, actor);
    }

    private static RegistryEntry append(Connection connection, String sql, UUID organizationId, UUID target, UUID actor)
            throws SQLException {
        try (var call = connection.prepareStatement(sql)) {
            call.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            call.setObject(2, Objects.requireNonNull(target, "cible"));
            call.setObject(3, Objects.requireNonNull(actor, "acteur"));
            try (var rows = call.executeQuery()) {
                if (!rows.next()) {
                    throw new SQLException("entrée du registre non créée");
                }
                return new RegistryEntry(organizationId, rows.getLong(1), rows.getBytes(2));
            }
        }
    }

    /** Enregistre la signature Ed25519 (64 octets) d'une entrée ; la base vérifie la clé et la taille. */
    public void insertSignature(Connection connection, RegistryEntry entry, UUID keyId, byte[] signature)
            throws SQLException {
        try (var insert = connection.prepareStatement("""
                INSERT INTO tt.registry_signature (organization_id, sequence_no, key_id, signature)
                VALUES (?, ?, ?, ?)""")) {
            insert.setObject(1, entry.organizationId());
            insert.setLong(2, entry.sequenceNo());
            insert.setObject(3, Objects.requireNonNull(keyId, "clé"));
            insert.setBytes(4, Objects.requireNonNull(signature, "signature"));
            insert.executeUpdate();
        }
    }

    /** PENDING -> VALIDATED ; la base revérifie le validateur (PROPRIETAIRE actif, autre que le préparateur). */
    public boolean markValidated(Connection connection, UUID organizationId, UUID distributionId, UUID validator)
            throws SQLException {
        return update(connection, "UPDATE tt.distribution SET state = 'VALIDATED', validated_by = ?"
                + " WHERE organization_id = ? AND id = ? AND state = 'PENDING'", validator, organizationId, distributionId);
    }

    /** PENDING -> FAILED pour un échec système (ended_by reste NULL), avec un motif de V14. */
    public boolean markFailed(Connection connection, UUID organizationId, UUID distributionId, String failureCode)
            throws SQLException {
        try (var update = connection.prepareStatement("""
                UPDATE tt.distribution SET state = 'FAILED', failure_code = ?
                WHERE organization_id = ? AND id = ? AND state = 'PENDING'""")) {
            update.setString(1, Objects.requireNonNull(failureCode, "motif"));
            update.setObject(2, Objects.requireNonNull(organizationId, "organisation"));
            update.setObject(3, Objects.requireNonNull(distributionId, "distribution"));
            return update.executeUpdate() == 1;
        }
    }

    /** VALIDATED -> REVOKED ; la base exige une entrée DISTRIBUTION_REVOKED signée et un PROPRIETAIRE actif. */
    public boolean markRevoked(Connection connection, UUID organizationId, UUID distributionId, UUID actor)
            throws SQLException {
        return update(connection, "UPDATE tt.distribution SET state = 'REVOKED', ended_by = ?"
                + " WHERE organization_id = ? AND id = ? AND state = 'VALIDATED'", actor, organizationId, distributionId);
    }

    private static boolean update(Connection connection, String sql, UUID actor, UUID organizationId,
                                  UUID distributionId) throws SQLException {
        try (var update = connection.prepareStatement(sql)) {
            update.setObject(1, Objects.requireNonNull(actor, "acteur"));
            update.setObject(2, Objects.requireNonNull(organizationId, "organisation"));
            update.setObject(3, Objects.requireNonNull(distributionId, "distribution"));
            return update.executeUpdate() == 1;
        }
    }
}
