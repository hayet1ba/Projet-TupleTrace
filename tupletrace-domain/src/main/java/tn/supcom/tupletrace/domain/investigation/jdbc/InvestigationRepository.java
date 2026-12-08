package tn.supcom.tupletrace.domain.investigation.jdbc;

import tn.supcom.tupletrace.domain.distribution.jdbc.ValidationRepository.SigningKey;
import tn.supcom.tupletrace.domain.investigation.InvestigationTarget;
import tn.supcom.tupletrace.domain.investigation.IssuedCopy;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Lectures de l'enquête (V10, V12, V16), toutes en lecture seule et toutes filtrées par l'organisation :
 * le jeu, ses protections, les copies inscrites au registre signé pour une version protégée et la clé
 * REPORT active. Connexion et transaction fournies par l'appelant ; requêtes paramétrées uniquement.
 * Aucune migration : tt_app a déjà SELECT sur toutes ces tables.
 */
public final class InvestigationRepository {

    /** Le jeu existe-t-il dans l'organisation ? (sinon 404, comme un jeu d'une autre organisation). */
    public boolean datasetExists(Connection connection, UUID organizationId, UUID datasetId) throws SQLException {
        try (var query = connection.prepareStatement(
                "SELECT 1 FROM tt.dataset WHERE organization_id = ? AND id = ?")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            try (var rows = query.executeQuery()) {
                return rows.next();
            }
        }
    }

    /** Les protections du jeu, de la plus récente à la plus ancienne, au plus {@code limit}. */
    public List<InvestigationTarget> protections(Connection connection, UUID organizationId, UUID datasetId, int limit)
            throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT p.id, p.source_version_id, p.protected_version_id, v.version_no, v.schema_version,
                       p.scheme_version, p.marking_key_version, p.gamma, p.created_at, p.source_sha256
                FROM tt.dataset_protection p
                JOIN tt.dataset_version v ON v.id = p.protected_version_id AND v.organization_id = p.organization_id
                    AND v.dataset_id = p.dataset_id
                WHERE p.organization_id = ? AND p.dataset_id = ?
                ORDER BY p.created_at DESC, p.id
                LIMIT ?""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            query.setInt(3, positive(limit));
            try (var rows = query.executeQuery()) {
                var result = new ArrayList<InvestigationTarget>();
                while (rows.next()) {
                    result.add(new InvestigationTarget(rows.getObject(1, UUID.class), organizationId, datasetId,
                            rows.getObject(2, UUID.class), rows.getObject(3, UUID.class), rows.getInt(4),
                            rows.getInt(5), rows.getInt(6), rows.getInt(7), rows.getInt(8),
                            rows.getTimestamp(9).toInstant(), rows.getBytes(10)));
                }
                return List.copyOf(result);
            }
        }
    }

    /**
     * Les copies d'une version protégée inscrites au registre (entrées COPY_ISSUED), avec leur signature,
     * l'alias de la clé qui a signé et la présence d'une correction ; au plus {@code limit}, par numéro
     * d'entrée croissant. Les copies des distributions révoquées restent candidates : une copie obtenue
     * avant la révocation a pu fuiter.
     */
    public List<IssuedCopy> issuedCopies(Connection connection, UUID organizationId, UUID datasetId,
                                         UUID protectedVersionId, int limit) throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT e.copy_id, e.distribution_id, e.recipient_id, e.recipient_user_id, e.sequence_no, e.entry_hash,
                       e.content_sha256, s.signature, s.key_id, k.store_alias,
                       EXISTS (SELECT 1 FROM tt.registry_entry c
                               WHERE c.organization_id = e.organization_id AND c.entry_type = 'CORRECTION'
                                 AND c.corrects_sequence_no = e.sequence_no)
                FROM tt.registry_entry e
                LEFT JOIN tt.registry_signature s ON s.organization_id = e.organization_id AND s.sequence_no = e.sequence_no
                LEFT JOIN tt.signing_key_version k ON k.key_id = s.key_id AND k.organization_id = e.organization_id
                    AND k.purpose = 'REGISTRY'
                WHERE e.organization_id = ? AND e.entry_type = 'COPY_ISSUED' AND e.dataset_id = ?
                  AND e.source_version_id = ?
                ORDER BY e.sequence_no
                LIMIT ?""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            query.setObject(2, Objects.requireNonNull(datasetId, "jeu"));
            query.setObject(3, Objects.requireNonNull(protectedVersionId, "version protégée"));
            query.setInt(4, positive(limit));
            try (var rows = query.executeQuery()) {
                var result = new ArrayList<IssuedCopy>();
                while (rows.next()) {
                    result.add(new IssuedCopy(rows.getObject(1, UUID.class), rows.getObject(2, UUID.class),
                            rows.getObject(3, UUID.class), rows.getObject(4, UUID.class), rows.getLong(5),
                            rows.getBytes(6), rows.getBytes(7), rows.getBytes(8), rows.getObject(9, UUID.class),
                            rows.getString(10), rows.getBoolean(11)));
                }
                return List.copyOf(result);
            }
        }
    }

    /**
     * Toutes les clés SEAL de l'organisation, quel que soit leur statut : un sceau inséré avant une rotation
     * a été signé par une clé aujourd'hui retirée, qui doit rester vérifiable (SR-DEP-02).
     */
    public List<SigningKey> sealKeys(Connection connection, UUID organizationId) throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT key_id, store_alias FROM tt.signing_key_version
                WHERE organization_id = ? AND purpose = 'SEAL'
                ORDER BY version""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            try (var rows = query.executeQuery()) {
                var keys = new ArrayList<SigningKey>();
                while (rows.next()) {
                    keys.add(new SigningKey(rows.getObject(1, UUID.class), rows.getString(2)));
                }
                return List.copyOf(keys);
            }
        }
    }

    /**
     * Le compte a-t-il encore la permission {@code investigations:run} (V20) dans l'organisation ?
     * {@code tt.rbac_allowed} (V18) n'est vrai que pour un compte et une organisation actifs, par un rôle qui
     * porte la permission activée — V20 ne permet de la lier qu'au rôle ENQUETEUR — et verrouille ces lignes
     * jusqu'à la fin de la transaction : une révocation concurrente attend le commit.
     */
    public boolean investigationAllowed(Connection connection, UUID subject, UUID organizationId) throws SQLException {
        try (var query = connection.prepareStatement("SELECT tt.rbac_allowed(?, ?, 'investigations:run')")) {
            query.setObject(1, Objects.requireNonNull(subject, "acteur"));
            query.setObject(2, Objects.requireNonNull(organizationId, "organisation"));
            try (var rows = query.executeQuery()) {
                return rows.next() && rows.getBoolean(1);
            }
        }
    }

    /** La clé REPORT active de l'organisation (signature des rapports, SR-NRP-02), ou vide. */
    public Optional<SigningKey> activeReportKey(Connection connection, UUID organizationId) throws SQLException {
        try (var query = connection.prepareStatement("""
                SELECT key_id, store_alias FROM tt.signing_key_version
                WHERE organization_id = ? AND purpose = 'REPORT' AND status = 'ACTIVE'""")) {
            query.setObject(1, Objects.requireNonNull(organizationId, "organisation"));
            try (var rows = query.executeQuery()) {
                return rows.next()
                        ? Optional.of(new SigningKey(rows.getObject(1, UUID.class), rows.getString(2)))
                        : Optional.empty();
            }
        }
    }

    private static int positive(int limit) {
        if (limit < 1) {
            throw new IllegalArgumentException("limite positive attendue");
        }
        return limit;
    }
}
